//! Pure-Rust binary NTFS `$MFT` record parser, USA fixup validator, data-run decoder,
//! extension-record merger, and WinSxS hardlink deduplicator.
//!
//! Privacy invariant: unconditionally skips records without `MFT_RECORD_IN_USE` (`0x0001`)
//! and never reads resident `$DATA` payload bytes (sizes only).

use std::collections::HashMap;

use dclutr_core::{ExtId, FileTree, NO_PARENT, NodeId, NodeInput, node_flags};

use crate::is_record_in_use;

pub const FILE_RECORD_SIGNATURE: &[u8; 4] = b"FILE";
pub const MFT_RECORD_DIRECTORY: u16 = 0x0002;
pub const ROOT_MFT_RECORD: u64 = 5;

// NTFS attribute type codes
const ATTR_STANDARD_INFORMATION: u32 = 0x10;
const ATTR_FILE_NAME: u32 = 0x30;
const ATTR_DATA: u32 = 0x80;
const ATTR_END_MARKER: u32 = 0xFFFF_FFFF;

// NTFS FILE_NAME namespaces
const NS_POSIX: u8 = 0;
const NS_WIN32: u8 = 1;
const NS_DOS: u8 = 2;
const NS_WIN32_AND_DOS: u8 = 3;

// File attribute flags (matching Win32)
const ATTR_HIDDEN: u32 = 0x0000_0002;
const ATTR_SYSTEM: u32 = 0x0000_0004;
const ATTR_SPARSE: u32 = 0x0000_0200;
const ATTR_REPARSE_POINT: u32 = 0x0000_0400;
const ATTR_COMPRESSED: u32 = 0x0000_0800;
const ATTR_OFFLINE: u32 = 0x0000_1000;
const ATTR_RECALL_ON_OPEN: u32 = 0x0004_0000;
const ATTR_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;

/// One decoded physical extent (run) of a non-resident NTFS `$DATA` stream (such as `$MFT`).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct DataRun {
    /// Logical Cluster Number on the volume (`None` = sparse zero-filled run).
    pub lcn: Option<u64>,
    /// Length of this run in clusters.
    pub cluster_count: u64,
}

/// A single `$FILE_NAME` link on an MFT record (multiple links = hardlinks, e.g., WinSxS).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MftNameLink {
    pub parent_ref: u64,
    pub name: String,
    pub namespace: u8,
}

/// Compact metadata extracted from a single active MFT FILE record (or extension record).
#[derive(Clone, Debug)]
pub struct ParsedMftRecord {
    pub record_number: u64,
    /// Non-zero if this is an extension record belonging to a base MFT record (`$ATTRIBUTE_LIST`).
    pub base_record_ref: u64,
    pub is_dir: bool,
    pub modified_epoch_s: u32,
    pub win_attributes: u32,
    pub logical_size: u64,
    pub allocated_size: u64,
    pub has_data_attr: bool,
    pub links: Vec<MftNameLink>,
    /// Non-resident `$DATA` runlist (populated only when `extract_runs` is true, e.g., Record 0 `$MFT`).
    pub data_runs: Vec<DataRun>,
}

#[inline]
fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(buf.get(off..off + 2)?.try_into().ok()?))
}

#[inline]
fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(buf.get(off..off + 4)?.try_into().ok()?))
}

#[inline]
fn read_u64_le(buf: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(buf.get(off..off + 8)?.try_into().ok()?))
}

fn filetime_to_unix_s(ticks: u64) -> u32 {
    const WINDOWS_TO_UNIX_EPOCH_S: u64 = 11_644_473_600;
    let secs = ticks / 10_000_000;
    u32::try_from(secs.saturating_sub(WINDOWS_TO_UNIX_EPOCH_S)).unwrap_or(u32::MAX)
}

/// Applies NTFS Update Sequence Array (USA) fixups to a mutable MFT record buffer.
/// Returns `false` if the record header is malformed or a torn-write mismatch is detected.
pub fn apply_usa_fixup(record: &mut [u8], sector_size: usize) -> bool {
    if record.len() < 48 || &record[0..4] != FILE_RECORD_SIGNATURE || sector_size < 512 {
        return false;
    }
    let Some(usa_offset) = read_u16_le(record, 4).map(usize::from) else {
        return false;
    };
    let Some(usa_count) = read_u16_le(record, 6).map(usize::from) else {
        return false;
    };
    if usa_count < 2 || usa_offset + usa_count * 2 > record.len() {
        return false;
    }
    let usn = [record[usa_offset], record[usa_offset + 1]];
    let num_sectors = usa_count - 1;
    if num_sectors * sector_size > record.len() {
        return false;
    }

    for s in 0..num_sectors {
        let sector_end = (s + 1) * sector_size;
        let fixup_pos = usa_offset + (s + 1) * 2;
        if record[sector_end - 2] != usn[0] || record[sector_end - 1] != usn[1] {
            return false; // Torn write detected
        }
        record[sector_end - 2] = record[fixup_pos];
        record[sector_end - 1] = record[fixup_pos + 1];
    }
    true
}

/// Decodes an NTFS non-resident `$DATA` runlist into physical [`DataRun`] extents.
pub fn decode_data_runs(runlist: &[u8]) -> Vec<DataRun> {
    let mut runs = Vec::new();
    let mut pos = 0usize;
    let mut current_lcn: i64 = 0;

    while pos < runlist.len() {
        let header = runlist[pos];
        pos += 1;
        if header == 0 {
            break;
        }
        let len_size = (header & 0x0F) as usize;
        let off_size = ((header >> 4) & 0x0F) as usize;
        if len_size == 0
            || len_size > 8
            || off_size > 8
            || pos + len_size + off_size > runlist.len()
        {
            break;
        }

        let mut cluster_count = 0u64;
        for i in 0..len_size {
            cluster_count |= u64::from(runlist[pos + i]) << (i * 8);
        }
        pos += len_size;

        if off_size == 0 {
            runs.push(DataRun {
                lcn: None,
                cluster_count,
            });
            continue;
        }

        // Signed little-endian relative LCN offset
        let mut raw_delta = 0i64;
        for i in 0..off_size {
            raw_delta |= i64::from(runlist[pos + i]) << (i * 8);
        }
        // Sign-extend if MSB of last byte is set
        if (runlist[pos + off_size - 1] & 0x80) != 0 && off_size < 8 {
            raw_delta |= !0i64 << (off_size * 8);
        }
        pos += off_size;

        current_lcn = current_lcn.saturating_add(raw_delta);
        if current_lcn >= 0 {
            runs.push(DataRun {
                lcn: Some(current_lcn as u64),
                cluster_count,
            });
        }
    }
    runs
}

/// Parses a single MFT record buffer (applies USA fixup in-place).
/// Returns `None` for deleted/free records (missing `MFT_RECORD_IN_USE`) or corrupt records.
pub fn parse_mft_record(
    record: &mut [u8],
    record_number: u64,
    sector_size: usize,
    extract_runs: bool,
) -> Option<ParsedMftRecord> {
    if !apply_usa_fixup(record, sector_size) {
        return None;
    }

    let flags = read_u16_le(record, 22)?;
    if !is_record_in_use(flags) {
        return None; // Privacy invariant: skip deleted/unallocated records
    }

    let first_attr_off = usize::from(read_u16_le(record, 20)?);
    let base_record_ref = read_u64_le(record, 32)? & 0x0000_FFFF_FFFF_FFFF;
    let is_dir = (flags & MFT_RECORD_DIRECTORY) != 0;

    let mut out = ParsedMftRecord {
        record_number,
        base_record_ref,
        is_dir,
        modified_epoch_s: 0,
        win_attributes: 0,
        logical_size: 0,
        allocated_size: 0,
        has_data_attr: false,
        links: Vec::new(),
        data_runs: Vec::new(),
    };

    let mut off = first_attr_off;
    while off + 8 <= record.len() {
        let attr_type = read_u32_le(record, off)?;
        if attr_type == ATTR_END_MARKER || attr_type == 0 {
            break;
        }
        let attr_len = read_u32_le(record, off + 4)? as usize;
        if attr_len < 16 || off + attr_len > record.len() {
            break;
        }
        let attr = &record[off..off + attr_len];
        let non_resident = attr[8] != 0;
        let name_len = attr[9];

        match attr_type {
            ATTR_STANDARD_INFORMATION if !non_resident => {
                if let Some(val_off) = read_u16_le(attr, 20).map(usize::from)
                    && val_off + 36 <= attr.len()
                {
                    if let Some(mod_ft) = read_u64_le(attr, val_off + 8) {
                        out.modified_epoch_s = filetime_to_unix_s(mod_ft);
                    }
                    if let Some(dos_attrs) = read_u32_le(attr, val_off + 32) {
                        out.win_attributes = dos_attrs;
                    }
                }
            }
            ATTR_FILE_NAME if !non_resident => {
                if let Some(val_off) = read_u16_le(attr, 20).map(usize::from)
                    && val_off + 66 <= attr.len()
                {
                    let parent_ref = read_u64_le(attr, val_off)? & 0x0000_FFFF_FFFF_FFFF;
                    let fname_len = usize::from(attr[val_off + 64]);
                    let namespace = attr[val_off + 65];
                    let name_byte_end = val_off + 66 + fname_len * 2;
                    if name_byte_end <= attr.len() {
                        let utf16: Vec<u16> = attr[val_off + 66..name_byte_end]
                            .chunks_exact(2)
                            .map(|c| u16::from_le_bytes([c[0], c[1]]))
                            .collect();
                        let name = String::from_utf16_lossy(&utf16);
                        out.links.push(MftNameLink {
                            parent_ref,
                            name,
                            namespace,
                        });
                    }
                }
            }
            ATTR_DATA if name_len == 0 => {
                // Default unnamed data stream only (skip Alternate Data Streams for primary size).
                // Privacy invariant: NEVER read resident payload bytes — read length header only.
                out.has_data_attr = true;
                if !non_resident {
                    if let Some(val_len) = read_u32_le(attr, 16) {
                        out.logical_size = out.logical_size.max(u64::from(val_len));
                        // Resident files live inside the 1024 B MFT record (0 extra cluster allocation).
                    }
                } else if attr.len() >= 64 {
                    let lowest_vcn = read_u64_le(attr, 16).unwrap_or(0);
                    let runlist_off = usize::from(read_u16_le(attr, 32).unwrap_or(0));
                    let comp_unit = read_u16_le(attr, 34).unwrap_or(0);
                    if lowest_vcn == 0 {
                        let alloc_sz = read_u64_le(attr, 40).unwrap_or(0);
                        let real_sz = read_u64_le(attr, 48).unwrap_or(0);
                        let effective_alloc = if comp_unit > 0 && attr.len() >= 72 {
                            read_u64_le(attr, 64).unwrap_or(alloc_sz)
                        } else {
                            alloc_sz
                        };
                        out.logical_size = out.logical_size.max(real_sz);
                        out.allocated_size = out.allocated_size.max(effective_alloc);
                    }
                    if extract_runs && runlist_off < attr.len() {
                        out.data_runs.extend(decode_data_runs(&attr[runlist_off..]));
                    }
                }
            }
            _ => {}
        }

        off += attr_len;
    }

    Some(out)
}

fn namespace_rank(ns: u8) -> u8 {
    match ns {
        NS_WIN32_AND_DOS => 3,
        NS_WIN32 => 2,
        NS_POSIX => 1,
        NS_DOS => 0,
        _ => 0,
    }
}

/// Filters `$FILE_NAME` links per parent directory so DOS 8.3 short aliases are dropped whenever
/// a Win32/POSIX name exists in the same parent, while genuine cross-directory hardlinks remain.
fn deduplicate_links(links: &[MftNameLink]) -> Vec<&MftNameLink> {
    let mut best_by_parent: HashMap<u64, Vec<&MftNameLink>> = HashMap::new();
    for link in links {
        best_by_parent
            .entry(link.parent_ref)
            .or_default()
            .push(link);
    }

    let mut out = Vec::new();
    for (_, group) in best_by_parent {
        let has_non_dos = group.iter().any(|l| l.namespace != NS_DOS);
        let mut kept: Vec<&MftNameLink> = group
            .into_iter()
            .filter(|l| !has_non_dos || l.namespace != NS_DOS)
            .collect();
        kept.sort_by_key(|l| std::cmp::Reverse(namespace_rank(l.namespace)));
        out.extend(kept);
    }
    out
}

/// Assembles parsed MFT records (including `$ATTRIBUTE_LIST` extension records and WinSxS hardlinks)
/// into a finalized [`FileTree`].
pub struct MftTreeBuilder {
    volume_label: String,
    records: HashMap<u64, ParsedMftRecord>,
    extensions: Vec<ParsedMftRecord>,
}

impl MftTreeBuilder {
    pub fn new(volume_label: impl Into<String>, expected_records: usize) -> Self {
        Self {
            volume_label: volume_label.into(),
            records: HashMap::with_capacity(expected_records),
            extensions: Vec::new(),
        }
    }

    pub fn push(&mut self, rec: ParsedMftRecord) {
        if rec.base_record_ref != 0 && rec.base_record_ref != rec.record_number {
            self.extensions.push(rec);
        } else {
            self.records.insert(rec.record_number, rec);
        }
    }

    /// Merges extension records, deduplicates WinSxS hardlinks, and builds a finalized [`FileTree`].
    pub fn build(mut self) -> FileTree {
        // 1. Merge extension records into their base records.
        for ext in self.extensions {
            if let Some(base) = self.records.get_mut(&ext.base_record_ref) {
                base.links.extend(ext.links);
                if ext.has_data_attr {
                    base.logical_size = base.logical_size.max(ext.logical_size);
                    base.allocated_size = base.allocated_size.max(ext.allocated_size);
                }
            }
        }

        let estimated_nodes = self.records.len() + 1;
        let mut tree = FileTree::with_capacity(estimated_nodes, estimated_nodes * 18);

        // NodeId(0) is always the volume root (NTFS Record 5).
        let root_id = tree.push_node(NodeInput {
            parent: NO_PARENT,
            name: &self.volume_label,
            logical_size: 0,
            allocated_size: 0,
            modified_epoch_s: 0,
            ext_id: ExtId(0),
            flags: node_flags::DIRECTORY,
        });

        let mut mft_to_node: HashMap<u64, NodeId> = HashMap::with_capacity(estimated_nodes);
        mft_to_node.insert(ROOT_MFT_RECORD, root_id);

        // 2. Group directory records by parent_ref for clean O(N) top-down BFS insertion.
        let mut dir_children: HashMap<u64, Vec<(u64, String, u32, u32)>> = HashMap::new();
        for (&mft_id, rec) in &self.records {
            if mft_id < 16 || !rec.is_dir {
                continue;
            }
            let deduped = deduplicate_links(&rec.links);
            if let Some(primary) = deduped.first() {
                dir_children.entry(primary.parent_ref).or_default().push((
                    mft_id,
                    primary.name.clone(),
                    rec.modified_epoch_s,
                    rec.win_attributes,
                ));
            }
        }

        let mut queue = std::collections::VecDeque::from([ROOT_MFT_RECORD]);
        while let Some(parent_mft) = queue.pop_front() {
            let parent_node = mft_to_node[&parent_mft];
            if let Some(kids) = dir_children.remove(&parent_mft) {
                for (child_mft, name, mod_s, win_attrs) in kids {
                    let flags = map_ntfs_flags(win_attrs, true, false);
                    let cid = tree.push_node(NodeInput {
                        parent: parent_node,
                        name: &name,
                        logical_size: 0,
                        allocated_size: 0,
                        modified_epoch_s: mod_s,
                        ext_id: ExtId(0),
                        flags,
                    });
                    mft_to_node.insert(child_mft, cid);
                    queue.push_back(child_mft);
                }
            }
        }

        // 3. Insert all active files with WinSxS hardlink deduplication:
        //    Only the first link carries `allocated_size`; secondary hardlinks record `allocated_size = 0`
        //    and `node_flags::HARDLINKED` so physical disk usage is never double-counted.
        for (&mft_id, rec) in &self.records {
            if mft_id < 16 || rec.is_dir {
                continue;
            }
            let deduped = deduplicate_links(&rec.links);
            if deduped.is_empty() {
                continue;
            }
            let is_hardlinked = deduped.len() > 1;
            let is_cloud = (rec.win_attributes
                & (ATTR_OFFLINE | ATTR_RECALL_ON_DATA_ACCESS | ATTR_RECALL_ON_OPEN))
                != 0;
            let flags = map_ntfs_flags(rec.win_attributes, false, is_hardlinked);
            let mut allocated_assigned = false;

            for link in deduped {
                let Some(&parent_node) = mft_to_node.get(&link.parent_ref) else {
                    continue;
                };
                let alloc = if is_cloud || allocated_assigned {
                    0
                } else {
                    allocated_assigned = true;
                    rec.allocated_size
                };
                let ext_id = tree.intern_ext_for_name(&link.name);
                tree.push_node(NodeInput {
                    parent: parent_node,
                    name: &link.name,
                    logical_size: rec.logical_size,
                    allocated_size: alloc,
                    modified_epoch_s: rec.modified_epoch_s,
                    ext_id,
                    flags,
                });
            }
        }

        tree.finalize();
        tree
    }
}

fn map_ntfs_flags(win_attrs: u32, is_dir: bool, is_hardlinked: bool) -> u16 {
    let mut flags = 0u16;
    if is_dir {
        flags |= node_flags::DIRECTORY;
    }
    if (win_attrs & ATTR_HIDDEN) != 0 {
        flags |= node_flags::HIDDEN;
    }
    if (win_attrs & ATTR_SYSTEM) != 0 {
        flags |= node_flags::SYSTEM;
    }
    if (win_attrs & ATTR_REPARSE_POINT) != 0 {
        flags |= node_flags::REPARSE_POINT;
    }
    if (win_attrs & (ATTR_OFFLINE | ATTR_RECALL_ON_DATA_ACCESS | ATTR_RECALL_ON_OPEN)) != 0 {
        flags |= node_flags::CLOUD_PLACEHOLDER;
    }
    if (win_attrs & ATTR_COMPRESSED) != 0 {
        flags |= node_flags::COMPRESSED;
    }
    if (win_attrs & ATTR_SPARSE) != 0 {
        flags |= node_flags::SPARSE;
    }
    if is_hardlinked {
        flags |= node_flags::HARDLINKED;
    }
    flags
}

/// Helper to synthesize a valid 1024-byte MFT FILE record with USA fixups for unit tests.
#[cfg(test)]
pub(crate) fn build_synthetic_record(
    flags: u16,
    base_ref: u64,
    parent_ref: u64,
    name: &str,
    namespace: u8,
    logical_size: u64,
    allocated_size: u64,
) -> Vec<u8> {
    let mut buf = vec![0u8; 1024];
    buf[0..4].copy_from_slice(FILE_RECORD_SIGNATURE);
    let usa_off: u16 = 48;
    let usa_count: u16 = 3; // USN + 2 sectors (1024 B)
    buf[4..6].copy_from_slice(&usa_off.to_le_bytes());
    buf[6..8].copy_from_slice(&usa_count.to_le_bytes());
    let first_attr: u16 = 56;
    buf[20..22].copy_from_slice(&first_attr.to_le_bytes());
    buf[22..24].copy_from_slice(&flags.to_le_bytes());
    buf[32..40].copy_from_slice(&base_ref.to_le_bytes());

    let mut off = usize::from(first_attr);

    // $FILE_NAME attribute (resident)
    let utf16: Vec<u16> = name.encode_utf16().collect();
    let val_len = 66 + utf16.len() * 2;
    let attr_len = (24 + val_len + 7) & !7;
    buf[off..off + 4].copy_from_slice(&ATTR_FILE_NAME.to_le_bytes());
    buf[off + 4..off + 8].copy_from_slice(&(attr_len as u32).to_le_bytes());
    buf[off + 8] = 0; // resident
    buf[off + 16..off + 20].copy_from_slice(&(val_len as u32).to_le_bytes());
    buf[off + 20..off + 22].copy_from_slice(&24u16.to_le_bytes());
    let v = off + 24;
    buf[v..v + 8].copy_from_slice(&parent_ref.to_le_bytes());
    buf[v + 64] = utf16.len() as u8;
    buf[v + 65] = namespace;
    for (i, ch) in utf16.iter().enumerate() {
        buf[v + 66 + i * 2..v + 68 + i * 2].copy_from_slice(&ch.to_le_bytes());
    }
    off += attr_len;

    // $DATA attribute (non-resident when allocated_size > 0)
    if logical_size > 0 || allocated_size > 0 {
        let data_len = 64usize;
        buf[off..off + 4].copy_from_slice(&ATTR_DATA.to_le_bytes());
        buf[off + 4..off + 8].copy_from_slice(&(data_len as u32).to_le_bytes());
        buf[off + 8] = 1; // non-resident
        buf[off + 32..off + 34].copy_from_slice(&64u16.to_le_bytes());
        buf[off + 40..off + 48].copy_from_slice(&allocated_size.to_le_bytes());
        buf[off + 48..off + 56].copy_from_slice(&logical_size.to_le_bytes());
        off += data_len;
    }

    // End marker
    buf[off..off + 4].copy_from_slice(&ATTR_END_MARKER.to_le_bytes());

    // Stamp USA fixups for both 512-byte sectors
    let usn: [u8; 2] = [0xAB, 0xCD];
    buf[48..50].copy_from_slice(&usn);
    let s1_orig = [buf[510], buf[511]];
    let s2_orig = [buf[1022], buf[1023]];
    buf[50..52].copy_from_slice(&s1_orig);
    buf[52..54].copy_from_slice(&s2_orig);
    buf[510..512].copy_from_slice(&usn);
    buf[1022..1024].copy_from_slice(&usn);

    buf
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MFT_RECORD_IN_USE;

    #[test]
    fn decodes_fragmented_and_sparse_data_runs() {
        // Run 1: 16 clusters at LCN 0x100 (header 0x21: 1-byte len, 2-byte offset)
        // Run 2: 8 clusters at delta -0x20 -> LCN 0xE0 (header 0x11: 1-byte len, 1-byte signed offset)
        // Run 3: 4 sparse clusters (header 0x01: 1-byte len, 0-byte offset)
        // End: 0x00
        let runlist = [0x21, 0x10, 0x00, 0x01, 0x11, 0x08, 0xE0, 0x01, 0x04, 0x00];
        let runs = decode_data_runs(&runlist);
        assert_eq!(
            runs,
            vec![
                DataRun {
                    lcn: Some(0x100),
                    cluster_count: 16
                },
                DataRun {
                    lcn: Some(0xE0),
                    cluster_count: 8
                },
                DataRun {
                    lcn: None,
                    cluster_count: 4
                },
            ]
        );
    }

    #[test]
    fn parses_active_record_and_rejects_deleted_or_torn_writes() {
        let mut active = build_synthetic_record(
            MFT_RECORD_IN_USE,
            0,
            ROOT_MFT_RECORD,
            "movie.mp4",
            NS_WIN32,
            12_345,
            16_384,
        );
        let parsed = parse_mft_record(&mut active, 42, 512, false).expect("valid active record");
        assert_eq!(parsed.logical_size, 12_345);
        assert_eq!(parsed.allocated_size, 16_384);
        assert_eq!(parsed.links[0].name, "movie.mp4");

        // Deleted record (flags = 0) must be skipped
        let mut deleted =
            build_synthetic_record(0, 0, ROOT_MFT_RECORD, "secret.txt", NS_WIN32, 100, 4096);
        assert!(parse_mft_record(&mut deleted, 43, 512, false).is_none());

        // Torn write (corrupt sector 1 USN marker) must be rejected
        let mut torn = build_synthetic_record(
            MFT_RECORD_IN_USE,
            0,
            ROOT_MFT_RECORD,
            "bad.bin",
            NS_WIN32,
            100,
            4096,
        );
        torn[510] ^= 0xFF;
        assert!(parse_mft_record(&mut torn, 44, 512, false).is_none());
    }

    #[test]
    fn deduplicates_winsxs_hardlinks_and_merges_extension_records() {
        let mut builder = MftTreeBuilder::new("C:", 16);

        // Two directories: C:\Windows (rec 20) and C:\WinSxS (rec 21)
        let mut d1 = build_synthetic_record(
            MFT_RECORD_IN_USE | MFT_RECORD_DIRECTORY,
            0,
            ROOT_MFT_RECORD,
            "Windows",
            NS_WIN32,
            0,
            0,
        );
        let mut d2 = build_synthetic_record(
            MFT_RECORD_IN_USE | MFT_RECORD_DIRECTORY,
            0,
            ROOT_MFT_RECORD,
            "WinSxS",
            NS_WIN32,
            0,
            0,
        );
        builder.push(parse_mft_record(&mut d1, 20, 512, false).unwrap());
        builder.push(parse_mft_record(&mut d2, 21, 512, false).unwrap());

        // Base file record 30 in C:\Windows (100 KB allocated)
        let mut f_base = build_synthetic_record(
            MFT_RECORD_IN_USE,
            0,
            20,
            "kernel.dll",
            NS_WIN32,
            100_000,
            102_400,
        );
        // Extension record 31 adding a second hardlink in C:\WinSxS pointing to base record 30
        let mut f_ext =
            build_synthetic_record(MFT_RECORD_IN_USE, 30, 21, "kernel.dll", NS_WIN32, 0, 0);
        builder.push(parse_mft_record(&mut f_base, 30, 512, false).unwrap());
        builder.push(parse_mft_record(&mut f_ext, 31, 512, false).unwrap());

        let tree = builder.build();
        // Total physical allocated bytes on C: must be 102_400 (NOT 204_800!)
        assert_eq!(tree.node(NodeId(0)).unwrap().allocated_size, 102_400);
        assert_eq!(tree.descendant_file_count(NodeId(0)), 2);
    }
}
