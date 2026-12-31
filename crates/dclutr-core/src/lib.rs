//! Core data structures, arena-based `FileTree` with CSR sorted children, extension interner,
//! typo-tolerant fuzzy global search, offline HTML/JSON reports, and provenance types.

pub mod report;
pub mod search;

use std::collections::{BinaryHeap, HashMap};

pub use report::{export_html, export_json};
pub use search::{SearchHit, search_fuzzy};

/// Monotonic ABI version verified by `apps/Dclutr.Desktop` and `dclutr-cli`.
pub const DCLUTR_ABI_VERSION: u32 = 1;

/// Compact 32-bit node handle inside a [`FileTree`] arena.
#[repr(transparent)]
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct NodeId(pub u32);

/// Sentinel for the root node's parent.
pub const NO_PARENT: NodeId = NodeId(u32::MAX);

/// Interned lowercase file extension handle (`0` = directory or no extension).
#[repr(transparent)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
pub struct ExtId(pub u16);

/// Bitflags stored inside [`FileNode::flags`].
pub mod node_flags {
    pub const DIRECTORY: u16 = 1 << 0;
    pub const HIDDEN: u16 = 1 << 1;
    pub const SYSTEM: u16 = 1 << 2;
    pub const REPARSE_POINT: u16 = 1 << 3;
    pub const CLOUD_PLACEHOLDER: u16 = 1 << 4;
    pub const COMPRESSED: u16 = 1 << 5;
    pub const SPARSE: u16 = 1 << 6;
    pub const HARDLINKED: u16 = 1 << 7;
}

/// Compact cache-friendly node record (40 bytes).
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FileNode {
    pub logical_size: u64,
    pub allocated_size: u64,
    pub parent: NodeId,
    pub name_offset: u32,
    pub modified_epoch_s: u32,
    pub name_len: u16,
    pub ext_id: ExtId,
    pub flags: u16,
    pub _pad: u16,
}

const _: () = assert!(std::mem::size_of::<FileNode>() <= 40);

impl FileNode {
    pub const fn is_dir(&self) -> bool {
        (self.flags & node_flags::DIRECTORY) != 0
    }

    pub const fn is_reparse_point(&self) -> bool {
        (self.flags & node_flags::REPARSE_POINT) != 0
    }

    pub const fn is_cloud_placeholder(&self) -> bool {
        (self.flags & node_flags::CLOUD_PLACEHOLDER) != 0
    }
}

/// Confidence rating for cleanup candidates and app leftovers.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Confidence {
    High,
    Medium,
    Low,
}

/// Safety classification for paths, cleanup rules, and apps.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum RiskTier {
    Safe,
    Review,
    Caution,
    Protected,
}

/// Human-readable "Why It Was Found" explanation attached to every cleanup candidate.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MatchProvenance {
    pub rule_id: String,
    pub confidence: Confidence,
    pub summary: String,
    pub signals: Vec<String>,
}

/// Input metadata used to insert a node into [`FileTree`].
#[derive(Copy, Clone, Debug)]
pub struct NodeInput<'a> {
    pub parent: NodeId,
    pub name: &'a str,
    pub logical_size: u64,
    pub allocated_size: u64,
    pub modified_epoch_s: u32,
    pub ext_id: ExtId,
    pub flags: u16,
}

/// Interns unique lowercased file extensions to compact `ExtId(u16)` handles.
#[derive(Debug, Default)]
pub struct ExtTable {
    map: HashMap<String, ExtId>,
    names: Vec<String>,
}

impl ExtTable {
    pub fn new() -> Self {
        Self {
            map: HashMap::new(),
            names: vec![String::new()], // ExtId(0) = no extension / directory
        }
    }

    /// Extracts and interns the lowercased extension of `filename` (without leading `.`).
    pub fn intern_from_name(&mut self, filename: &str) -> ExtId {
        let Some(dot_idx) = filename.rfind('.') else {
            return ExtId(0);
        };
        if dot_idx == 0 || dot_idx + 1 >= filename.len() {
            return ExtId(0);
        }
        let ext = &filename[dot_idx + 1..];
        if ext.len() > 16 || !ext.is_ascii() {
            return ExtId(0);
        }
        let lower = ext.to_ascii_lowercase();
        if let Some(&id) = self.map.get(&lower) {
            return id;
        }
        if self.names.len() >= u16::MAX as usize {
            return ExtId(0);
        }
        let id = ExtId(self.names.len() as u16);
        self.names.push(lower.clone());
        self.map.insert(lower, id);
        id
    }

    pub fn name(&self, id: ExtId) -> Option<&str> {
        let s = self.names.get(id.0 as usize)?;
        if s.is_empty() { None } else { Some(s.as_str()) }
    }

    pub fn len(&self) -> usize {
        self.names.len()
    }

    pub fn is_empty(&self) -> bool {
        self.names.len() <= 1
    }
}

/// Aggregated statistics for a single file extension.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExtensionStat {
    pub ext_id: ExtId,
    pub extension: String,
    pub file_count: u64,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
}

/// File age distribution buckets for "Stale / Forgotten Space" analysis.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct AgeBuckets {
    pub under_30d_bytes: u64,
    pub d30_to_90d_bytes: u64,
    pub d90_to_1y_bytes: u64,
    pub y1_to_2y_bytes: u64,
    pub over_2y_bytes: u64,
}

/// Flat arena-allocated file tree with contiguous UTF-8 name slab and CSR sorted children.
#[derive(Debug)]
pub struct FileTree {
    nodes: Vec<FileNode>,
    name_slab: Vec<u8>,
    ext_table: ExtTable,
    /// Flattened child indices packed per parent directory, sorted descending by `allocated_size`.
    csr_children: Vec<NodeId>,
    /// `(start, len)` slice bounds into `csr_children` for each node.
    csr_ranges: Vec<(u32, u32)>,
    /// Recursive file count per node (1 for files, sum of descendants for directories).
    descendant_files: Vec<u32>,
    /// Recursive directory count per node.
    descendant_dirs: Vec<u32>,
    finalized: bool,
}

impl Default for FileTree {
    fn default() -> Self {
        Self::new()
    }
}

impl FileTree {
    pub fn new() -> Self {
        Self {
            nodes: Vec::new(),
            name_slab: Vec::new(),
            ext_table: ExtTable::new(),
            csr_children: Vec::new(),
            csr_ranges: Vec::new(),
            descendant_files: Vec::new(),
            descendant_dirs: Vec::new(),
            finalized: false,
        }
    }

    pub fn with_capacity(node_cap: usize, name_bytes_cap: usize) -> Self {
        Self {
            nodes: Vec::with_capacity(node_cap),
            name_slab: Vec::with_capacity(name_bytes_cap),
            ext_table: ExtTable::new(),
            csr_children: Vec::new(),
            csr_ranges: Vec::new(),
            descendant_files: Vec::new(),
            descendant_dirs: Vec::new(),
            finalized: false,
        }
    }

    pub fn intern_ext_for_name(&mut self, filename: &str) -> ExtId {
        self.ext_table.intern_from_name(filename)
    }

    pub fn ext_table(&self) -> &ExtTable {
        &self.ext_table
    }

    pub fn push_node(&mut self, input: NodeInput<'_>) -> NodeId {
        self.finalized = false;
        let name_offset = u32::try_from(self.name_slab.len()).expect("name slab overflow");
        let name_bytes = input.name.as_bytes();
        let name_len = u16::try_from(name_bytes.len()).expect("filename too long");
        self.name_slab.extend_from_slice(name_bytes);

        let id = NodeId(u32::try_from(self.nodes.len()).expect("node arena overflow"));
        self.nodes.push(FileNode {
            logical_size: input.logical_size,
            allocated_size: input.allocated_size,
            parent: input.parent,
            name_offset,
            modified_epoch_s: input.modified_epoch_s,
            name_len,
            ext_id: input.ext_id,
            flags: input.flags,
            _pad: 0,
        });
        id
    }

    /// Builds CSR child slices, computes bottom-up directory rollups (`logical_size`,
    /// `allocated_size`, file/dir counts), and sorts each directory's children descending by size.
    pub fn finalize(&mut self) {
        let n = self.nodes.len();
        if n == 0 {
            self.nodes.shrink_to_fit();
            self.name_slab.shrink_to_fit();
            self.csr_children.shrink_to_fit();
            self.csr_ranges.shrink_to_fit();
            self.descendant_files.shrink_to_fit();
            self.descendant_dirs.shrink_to_fit();
            self.finalized = true;
            return;
        }

        // 1. Count direct children per parent.
        let mut counts = vec![0u32; n];
        for (idx, node) in self.nodes.iter().enumerate() {
            let p = node.parent.0 as usize;
            if p < n && p != idx {
                counts[p] = counts[p].saturating_add(1);
            }
        }

        // 2. Prefix sum to compute CSR offsets.
        self.csr_ranges.clear();
        self.csr_ranges.reserve(n);
        let mut cursor = 0u32;
        for &c in &counts {
            self.csr_ranges.push((cursor, c));
            cursor = cursor.saturating_add(c);
        }

        // 3. Populate CSR children array.
        self.csr_children.clear();
        self.csr_children.resize(cursor as usize, NodeId(0));
        let mut write_pos: Vec<u32> = self.csr_ranges.iter().map(|&(s, _)| s).collect();
        for (idx, node) in self.nodes.iter().enumerate() {
            let p = node.parent.0 as usize;
            if p < n && p != idx {
                let pos = write_pos[p] as usize;
                self.csr_children[pos] = NodeId(idx as u32);
                write_pos[p] += 1;
            }
        }

        // 4. Compute iterative post-order traversal from all roots so parent/child order can be arbitrary.
        let mut post_order = Vec::with_capacity(n);
        let mut stack: Vec<(usize, bool)> = Vec::new();
        for (idx, node) in self.nodes.iter().enumerate() {
            let p = node.parent.0 as usize;
            if p >= n || p == idx {
                stack.push((idx, false));
            }
        }
        while let Some((idx, expanded)) = stack.pop() {
            if expanded {
                post_order.push(idx);
            } else {
                stack.push((idx, true));
                let (start, len) = self.csr_ranges[idx];
                let slice = &self.csr_children[start as usize..(start + len) as usize];
                for &child in slice {
                    stack.push((child.0 as usize, false));
                }
            }
        }

        // 5. Bottom-up rollup for sizes and descendant counts.
        self.descendant_files.clear();
        self.descendant_files.resize(n, 0);
        self.descendant_dirs.clear();
        self.descendant_dirs.resize(n, 0);

        for &idx in &post_order {
            if !self.nodes[idx].is_dir() {
                self.descendant_files[idx] = 1;
                continue;
            }
            let (start, len) = self.csr_ranges[idx];
            let mut sum_logical = 0u64;
            let mut sum_alloc = 0u64;
            let mut sum_files = 0u32;
            let mut sum_dirs = 0u32;
            for pos in start as usize..(start + len) as usize {
                let c = self.csr_children[pos].0 as usize;
                let cn = self.nodes[c];
                sum_logical = sum_logical.saturating_add(cn.logical_size);
                sum_alloc = sum_alloc.saturating_add(cn.allocated_size);
                sum_files = sum_files.saturating_add(self.descendant_files[c]);
                sum_dirs = sum_dirs.saturating_add(self.descendant_dirs[c]);
                if cn.is_dir() {
                    sum_dirs = sum_dirs.saturating_add(1);
                }
            }
            self.nodes[idx].logical_size = sum_logical;
            self.nodes[idx].allocated_size = sum_alloc;
            self.descendant_files[idx] = sum_files;
            self.descendant_dirs[idx] = sum_dirs;
        }

        // 6. Sort every parent's CSR child slice descending by allocated_size, then logical_size.
        let nodes_ref = &self.nodes;
        for &(start, len) in &self.csr_ranges {
            if len > 1 {
                let slice = &mut self.csr_children[start as usize..(start + len) as usize];
                slice.sort_unstable_by(|a, b| {
                    let na = nodes_ref[a.0 as usize];
                    let nb = nodes_ref[b.0 as usize];
                    nb.allocated_size
                        .cmp(&na.allocated_size)
                        .then_with(|| nb.logical_size.cmp(&na.logical_size))
                        .then_with(|| a.0.cmp(&b.0))
                });
            }
        }

        self.nodes.shrink_to_fit();
        self.name_slab.shrink_to_fit();
        self.csr_children.shrink_to_fit();
        self.csr_ranges.shrink_to_fit();
        self.descendant_files.shrink_to_fit();
        self.descendant_dirs.shrink_to_fit();
        self.finalized = true;
    }

    pub fn is_finalized(&self) -> bool {
        self.finalized
    }

    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    pub fn nodes(&self) -> &[FileNode] {
        &self.nodes
    }

    pub fn node(&self, id: NodeId) -> Option<&FileNode> {
        self.nodes.get(id.0 as usize)
    }

    pub fn node_name(&self, id: NodeId) -> Option<&str> {
        let node = self.node(id)?;
        let start = node.name_offset as usize;
        let end = start + node.name_len as usize;
        std::str::from_utf8(self.name_slab.get(start..end)?).ok()
    }

    /// Returns the O(1) sorted children slice (descending by `allocated_size`) after [`finalize`].
    pub fn children_of(&self, id: NodeId) -> &[NodeId] {
        let Some(&(start, len)) = self.csr_ranges.get(id.0 as usize) else {
            return &[];
        };
        &self.csr_children[start as usize..(start + len) as usize]
    }

    pub fn descendant_file_count(&self, id: NodeId) -> u32 {
        self.descendant_files
            .get(id.0 as usize)
            .copied()
            .unwrap_or(0)
    }

    pub fn descendant_dir_count(&self, id: NodeId) -> u32 {
        self.descendant_dirs
            .get(id.0 as usize)
            .copied()
            .unwrap_or(0)
    }

    /// Reconstructs the full Windows path for `id` by walking `parent` pointers to root.
    pub fn full_path(&self, id: NodeId) -> String {
        let mut parts: Vec<&str> = Vec::new();
        let mut cur = id;
        let mut guard = 0usize;
        while let Some(node) = self.node(cur) {
            if let Some(name) = self.node_name(cur) {
                parts.push(name);
            }
            if node.parent == NO_PARENT || node.parent == cur || guard > 512 {
                break;
            }
            cur = node.parent;
            guard += 1;
        }
        parts.reverse();
        let mut out = String::new();
        for (i, part) in parts.iter().enumerate() {
            if i > 0 && !out.ends_with('\\') {
                out.push('\\');
            }
            out.push_str(part);
        }
        out
    }

    /// Returns the top `limit` largest files across the entire tree (descending by `allocated_size`).
    pub fn top_files(&self, limit: usize) -> Vec<NodeId> {
        if limit == 0 {
            return Vec::new();
        }
        // Min-heap via Reverse((allocated_size, logical_size, NodeId))
        let mut heap: BinaryHeap<std::cmp::Reverse<(u64, u64, NodeId)>> =
            BinaryHeap::with_capacity(limit + 1);
        for (idx, node) in self.nodes.iter().enumerate() {
            if node.is_dir() {
                continue;
            }
            let entry =
                std::cmp::Reverse((node.allocated_size, node.logical_size, NodeId(idx as u32)));
            if heap.len() < limit {
                heap.push(entry);
            } else if let Some(&smallest) = heap.peek()
                && (node.allocated_size, node.logical_size) > (smallest.0.0, smallest.0.1)
            {
                heap.pop();
                heap.push(entry);
            }
        }
        let mut result: Vec<(u64, u64, NodeId)> = heap.into_iter().map(|r| r.0).collect();
        result.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
        result.into_iter().map(|(_, _, id)| id).collect()
    }

    /// Aggregates file counts and byte totals per extension, sorted descending by `allocated_bytes`.
    pub fn extension_stats(&self) -> Vec<ExtensionStat> {
        let count = self.ext_table.len();
        let mut file_counts = vec![0u64; count];
        let mut logical = vec![0u64; count];
        let mut alloc = vec![0u64; count];

        for node in &self.nodes {
            if node.is_dir() {
                continue;
            }
            let eid = (node.ext_id.0 as usize).min(count.saturating_sub(1));
            file_counts[eid] += 1;
            logical[eid] = logical[eid].saturating_add(node.logical_size);
            alloc[eid] = alloc[eid].saturating_add(node.allocated_size);
        }

        let mut stats = Vec::new();
        for eid in 0..count {
            if file_counts[eid] == 0 {
                continue;
            }
            let ext_id = ExtId(eid as u16);
            let extension = self
                .ext_table
                .name(ext_id)
                .map(|s| format!(".{s}"))
                .unwrap_or_else(|| "(no ext)".to_string());
            stats.push(ExtensionStat {
                ext_id,
                extension,
                file_count: file_counts[eid],
                logical_bytes: logical[eid],
                allocated_bytes: alloc[eid],
            });
        }
        stats.sort_unstable_by_key(|b| std::cmp::Reverse(b.allocated_bytes));
        stats
    }

    /// Buckets file allocated bytes by modification age relative to `now_epoch_s`.
    pub fn age_buckets(&self, now_epoch_s: u32) -> AgeBuckets {
        const DAY: u32 = 86_400;
        let mut b = AgeBuckets::default();
        for node in &self.nodes {
            if node.is_dir() {
                continue;
            }
            let age_s = now_epoch_s.saturating_sub(node.modified_epoch_s);
            if age_s < 30 * DAY {
                b.under_30d_bytes = b.under_30d_bytes.saturating_add(node.allocated_size);
            } else if age_s < 90 * DAY {
                b.d30_to_90d_bytes = b.d30_to_90d_bytes.saturating_add(node.allocated_size);
            } else if age_s < 365 * DAY {
                b.d90_to_1y_bytes = b.d90_to_1y_bytes.saturating_add(node.allocated_size);
            } else if age_s < 730 * DAY {
                b.y1_to_2y_bytes = b.y1_to_2y_bytes.saturating_add(node.allocated_size);
            } else {
                b.over_2y_bytes = b.over_2y_bytes.saturating_add(node.allocated_size);
            }
        }
        b
    }

    /// Approximate heap memory consumed by the core tree structures (bytes).
    pub fn estimated_memory_bytes(&self) -> usize {
        self.nodes.capacity() * std::mem::size_of::<FileNode>()
            + self.name_slab.capacity()
            + self.csr_children.capacity() * std::mem::size_of::<NodeId>()
            + self.csr_ranges.capacity() * std::mem::size_of::<(u32, u32)>()
            + self.descendant_files.capacity() * std::mem::size_of::<u32>()
            + self.descendant_dirs.capacity() * std::mem::size_of::<u32>()
    }
}

/// Options controlling offline HTML/JSON report generation.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct ReportExportOptions {
    /// Replaces `C:\Users\<Name>\...` with `C:\Users\<USER>\...` before exporting shareable reports.
    pub redact_personal_paths: bool,
    /// Maximum number of top files and top-level folders to include.
    pub top_limit: usize,
}

impl Default for ReportExportOptions {
    fn default() -> Self {
        Self {
            redact_personal_paths: true,
            top_limit: 25,
        }
    }
}

/// Redacts the Windows profile username from paths like `C:\Users\Alice\...` -> `C:\Users\<USER>\...`.
pub fn redact_user_path(path: &str) -> String {
    let lower = path.to_ascii_lowercase();
    let needle = "\\users\\";
    if let Some(pos) = lower.find(needle) {
        let user_start = pos + needle.len();
        let rest = &path[user_start..];
        let user_end = rest
            .find(['\\', '/'])
            .map(|rel| user_start + rel)
            .unwrap_or(path.len());
        let username = &path[user_start..user_end];
        if !username.is_empty()
            && !username.eq_ignore_ascii_case("public")
            && !username.eq_ignore_ascii_case("default")
        {
            let mut out = String::with_capacity(path.len());
            out.push_str(&path[..user_start]);
            out.push_str("<USER>");
            out.push_str(&path[user_end..]);
            return out;
        }
    }
    path.to_string()
}

/// Formats bytes into a clean human-readable string (`B`, `KB`, `MB`, `GB`, `TB`).
pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    const TB: f64 = GB * 1024.0;
    let b = bytes as f64;
    if b >= TB {
        format!("{:.2} TB", b / TB)
    } else if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

/// Formats a lightweight structured JSONL diagnostic line.
pub fn format_diag_event(level: &str, target: &str, message: &str) -> String {
    format!("{{\"level\":\"{level}\",\"target\":\"{target}\",\"msg\":\"{message}\"}}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_node_fits_memory_budget() {
        assert!(std::mem::size_of::<FileNode>() <= 40);
    }

    #[test]
    fn finalize_computes_rollups_csr_sort_and_top_files() {
        let mut tree = FileTree::with_capacity(8, 128);
        let root = tree.push_node(NodeInput {
            parent: NO_PARENT,
            name: "C:",
            logical_size: 0,
            allocated_size: 0,
            modified_epoch_s: 0,
            ext_id: ExtId(0),
            flags: node_flags::DIRECTORY,
        });
        let users = tree.push_node(NodeInput {
            parent: root,
            name: "Users",
            logical_size: 0,
            allocated_size: 0,
            modified_epoch_s: 0,
            ext_id: ExtId(0),
            flags: node_flags::DIRECTORY,
        });
        let small_dir = tree.push_node(NodeInput {
            parent: root,
            name: "Small",
            logical_size: 0,
            allocated_size: 0,
            modified_epoch_s: 0,
            ext_id: ExtId(0),
            flags: node_flags::DIRECTORY,
        });
        let ext_iso = tree.intern_ext_for_name("ubuntu.iso");
        let ext_txt = tree.intern_ext_for_name("notes.txt");
        let big = tree.push_node(NodeInput {
            parent: users,
            name: "ubuntu.iso",
            logical_size: 5_000_000,
            allocated_size: 5_001_216,
            modified_epoch_s: 1_700_000_000,
            ext_id: ext_iso,
            flags: 0,
        });
        let tiny = tree.push_node(NodeInput {
            parent: small_dir,
            name: "notes.txt",
            logical_size: 120,
            allocated_size: 4096,
            modified_epoch_s: 1_700_000_000,
            ext_id: ext_txt,
            flags: 0,
        });

        tree.finalize();

        assert_eq!(tree.node(root).expect("root").allocated_size, 5_005_312);
        assert_eq!(tree.descendant_file_count(root), 2);
        assert_eq!(tree.descendant_dir_count(root), 2);
        // Children of root sorted descending by allocated_size: Users before Small.
        assert_eq!(tree.children_of(root), &[users, small_dir]);
        assert_eq!(tree.top_files(1), vec![big]);
        assert_eq!(tree.top_files(5), vec![big, tiny]);
        assert_eq!(tree.full_path(big), r"C:\Users\ubuntu.iso");

        let exts = tree.extension_stats();
        assert_eq!(exts.len(), 2);
        assert_eq!(exts[0].extension, ".iso");
        assert_eq!(exts[0].allocated_bytes, 5_001_216);
    }

    #[test]
    fn redacts_windows_usernames_without_touching_public_or_system_paths() {
        assert_eq!(
            redact_user_path(r"C:\Users\Alice\Downloads\ubuntu.iso"),
            r"C:\Users\<USER>\Downloads\ubuntu.iso"
        );
        assert_eq!(
            redact_user_path(r"C:\Users\Public\Documents\readme.txt"),
            r"C:\Users\Public\Documents\readme.txt"
        );
        assert_eq!(
            redact_user_path(r"D:\Games\Starfield"),
            r"D:\Games\Starfield"
        );
    }
}
