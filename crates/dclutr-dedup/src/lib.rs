//! 3-stage duplicate file finder:
//! 1. Exact `logical_size` grouping (zero disk I/O — eliminates 90%+ of files immediately)
//! 2. Fast 4 KB head + 4 KB tail partial digest (eliminates non-matching same-size files)
//! 3. Full streaming cryptographic SHA-256 verification
//!
//! Strictly excludes NTFS hardlinks (`node_flags::HARDLINKED`) and OneDrive cloud placeholders
//! (`node_flags::CLOUD_PLACEHOLDER`) so already-deduplicated or cloud-only files are never touched.

use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::sync::atomic::{AtomicUsize, Ordering};

use dclutr_core::{FileTree, NodeId};

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct DedupConfig {
    pub min_file_bytes: u64,
    pub skip_cloud_placeholders: bool,
    pub exclude_hardlinks: bool,
    pub skip_system_paths: bool,
}

impl Default for DedupConfig {
    fn default() -> Self {
        Self {
            min_file_bytes: 1024 * 1024, // 1 MiB default floor
            skip_cloud_placeholders: true,
            exclude_hardlinks: true,
            skip_system_paths: true,
        }
    }
}

/// Returns `true` if `path` resides inside a protected Windows OS, system-managed, or
/// package-cache folder that should never be hashed or deduplicated during user duplicate scans.
fn is_system_managed_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase().replace('/', "\\");
    const SKIP_PREFIXES: &[&str] = &[
        "\\windows\\",
        "\\program files\\",
        "\\program files (x86)\\",
        "\\programdata\\",
        "\\$recycle.bin\\",
        "\\system volume information\\",
        "\\recovery\\",
        "\\appdata\\local\\packages\\",
        "\\node_modules\\",
        "\\.git\\",
        "\\appdata\\local\\temp\\",
    ];
    SKIP_PREFIXES.iter().any(|p| lower.contains(p))
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DuplicateGroup {
    pub file_size: u64,
    pub digest_hex: String,
    pub members: Vec<NodeId>,
}

impl DuplicateGroup {
    pub fn reclaimable_bytes(&self) -> u64 {
        let redundant = self.members.len().saturating_sub(1) as u64;
        self.file_size.saturating_mul(redundant)
    }
}

/// Runs the 3-stage duplicate pipeline over a finalized [`FileTree`].
pub fn find_duplicates(tree: &FileTree, config: DedupConfig) -> Vec<DuplicateGroup> {
    // Stage 1: Group candidate files by exact logical_size (zero disk I/O).
    let mut by_size: HashMap<u64, Vec<NodeId>> = HashMap::new();
    for (idx, node) in tree.nodes().iter().enumerate() {
        if node.is_dir() || node.logical_size < config.min_file_bytes {
            continue;
        }
        if config.skip_cloud_placeholders && node.is_cloud_placeholder() {
            continue;
        }
        if config.exclude_hardlinks && (node.flags & dclutr_core::node_flags::HARDLINKED) != 0 {
            continue;
        }
        by_size
            .entry(node.logical_size)
            .or_default()
            .push(NodeId(idx as u32));
    }

    // Collect candidate size buckets with >= 2 files, largest files first so the
    // most impactful reclaimable groups are processed immediately.
    let mut buckets: Vec<(u64, Vec<NodeId>)> =
        by_size.into_iter().filter(|(_, c)| c.len() >= 2).collect();
    buckets.sort_unstable_by_key(|(size, _)| std::cmp::Reverse(*size));

    let next_idx = AtomicUsize::new(0);
    let worker_count = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(1, 8)
        .min(buckets.len().max(1));

    let mut groups = Vec::new();
    std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            let buckets_ref = &buckets;
            let next_ref = &next_idx;
            handles.push(s.spawn(move || {
                let mut local_groups = Vec::new();
                let mut hasher_ctx = FastSha256Context::new();
                let mut io_buf = vec![0u8; 512 * 1024];
                loop {
                    let i = next_ref.fetch_add(1, Ordering::Relaxed);
                    if i >= buckets_ref.len() {
                        break;
                    }
                    let (size, ref candidates) = buckets_ref[i];

                    // Stage 2: Fast 3-point partial digest (head 4 KB + mid 4 KB + tail 4 KB).
                    let mut by_partial: HashMap<u64, Vec<(NodeId, String)>> = HashMap::new();
                    for &id in candidates {
                        let path = tree.full_path(id);
                        if config.skip_system_paths && is_system_managed_path(&path) {
                            continue;
                        }
                        if let Ok(partial) = partial_three_point_hash(&path, size) {
                            by_partial.entry(partial).or_default().push((id, path));
                        }
                    }

                    // Stage 3: Full hardware-accelerated SHA-256 only for partial-hash collisions.
                    for (_, partial_group) in by_partial {
                        if partial_group.len() < 2 {
                            continue;
                        }
                        let mut by_full: HashMap<[u8; 32], Vec<NodeId>> = HashMap::new();
                        for (id, path) in partial_group {
                            if let Ok(digest) = hasher_ctx.hash_file(&path, &mut io_buf) {
                                by_full.entry(digest).or_default().push(id);
                            }
                        }
                        for (digest, members) in by_full {
                            if members.len() >= 2 {
                                local_groups.push(DuplicateGroup {
                                    file_size: size,
                                    digest_hex: hex_digest(&digest),
                                    members,
                                });
                            }
                        }
                    }
                }
                local_groups
            }));
        }
        for h in handles {
            if let Ok(mut part) = h.join() {
                groups.append(&mut part);
            }
        }
    });

    groups.sort_unstable_by_key(|g| std::cmp::Reverse(g.reclaimable_bytes()));
    groups
}

/// Fast 3-point sample hash: first 4 KB + middle 4 KB + last 4 KB.
/// Eliminates virtually all non-duplicate large files (e.g. VM images / DBs) in ~12 KB of I/O.
fn partial_three_point_hash(path: &str, file_size: u64) -> std::io::Result<u64> {
    let mut f = File::open(path)?;
    let mut buf = [0u8; 4096];
    let n1 = f.read(&mut buf)?;
    let mut h = fnv1a_update(0xcbf2_9ce4_8422_2325, &buf[..n1]);
    if file_size > 12_288 {
        f.seek(SeekFrom::Start(file_size / 2 - 2048))?;
        let nm = f.read(&mut buf)?;
        h = fnv1a_update(h, &buf[..nm]);
    }
    if file_size > 4096 {
        f.seek(SeekFrom::Start(file_size - 4096))?;
        let n2 = f.read(&mut buf)?;
        h = fnv1a_update(h, &buf[..n2]);
    }
    Ok(h)
}

fn fnv1a_update(mut hash: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01B3);
    }
    hash
}

fn hex_digest(bytes: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Hardware-accelerated SHA-256 context using Windows CNG (`bcrypt.dll`, SHA-NI / AVX2)
/// with automatic fallback to the built-in pure-Rust FIPS 180-4 implementation.
struct FastSha256Context {
    #[cfg(windows)]
    alg: *mut std::ffi::c_void,
}

impl FastSha256Context {
    fn new() -> Self {
        #[cfg(windows)]
        {
            Self {
                alg: win_cng::open_sha256_provider(),
            }
        }
        #[cfg(not(windows))]
        {
            Self {}
        }
    }

    fn hash_file(&mut self, path: &str, buf: &mut [u8]) -> std::io::Result<[u8; 32]> {
        #[cfg(windows)]
        if !self.alg.is_null()
            && let Ok(digest) = win_cng::hash_file(self.alg, path, buf)
        {
            return Ok(digest);
        }
        sha256_file_scalar(path, buf)
    }
}

#[cfg(windows)]
impl Drop for FastSha256Context {
    fn drop(&mut self) {
        if !self.alg.is_null() {
            win_cng::close_provider(self.alg);
        }
    }
}

#[cfg(windows)]
mod win_cng {
    use std::ffi::c_void;
    use std::fs::File;
    use std::io::Read;

    #[link(name = "bcrypt")]
    unsafe extern "system" {
        fn BCryptOpenAlgorithmProvider(
            ph_algorithm: *mut *mut c_void,
            psz_alg_id: *const u16,
            psz_implementation: *const u16,
            dw_flags: u32,
        ) -> i32;
        fn BCryptCloseAlgorithmProvider(h_algorithm: *mut c_void, dw_flags: u32) -> i32;
        fn BCryptCreateHash(
            h_algorithm: *mut c_void,
            ph_hash: *mut *mut c_void,
            pb_hash_object: *mut u8,
            cb_hash_object: u32,
            pb_secret: *const u8,
            cb_secret: u32,
            dw_flags: u32,
        ) -> i32;
        fn BCryptHashData(
            h_hash: *mut c_void,
            pb_input: *const u8,
            cb_input: u32,
            dw_flags: u32,
        ) -> i32;
        fn BCryptFinishHash(
            h_hash: *mut c_void,
            pb_output: *mut u8,
            cb_output: u32,
            dw_flags: u32,
        ) -> i32;
        fn BCryptDestroyHash(h_hash: *mut c_void) -> i32;
    }

    pub fn open_sha256_provider() -> *mut c_void {
        // "SHA256\0" in UTF-16
        const SHA256_W: [u16; 7] = [
            b'S' as u16,
            b'H' as u16,
            b'A' as u16,
            b'2' as u16,
            b'5' as u16,
            b'6' as u16,
            0,
        ];
        let mut alg: *mut c_void = std::ptr::null_mut();
        // SAFETY: standard Win32 CNG provider open.
        let status = unsafe {
            BCryptOpenAlgorithmProvider(&mut alg, SHA256_W.as_ptr(), std::ptr::null(), 0)
        };
        if status >= 0 {
            alg
        } else {
            std::ptr::null_mut()
        }
    }

    pub fn close_provider(alg: *mut c_void) {
        // SAFETY: handle returned by BCryptOpenAlgorithmProvider.
        unsafe {
            let _ = BCryptCloseAlgorithmProvider(alg, 0);
        }
    }

    pub fn hash_file(alg: *mut c_void, path: &str, buf: &mut [u8]) -> std::io::Result<[u8; 32]> {
        let mut f = File::open(path)?;
        let mut hash: *mut c_void = std::ptr::null_mut();
        // SAFETY: `alg` is a valid SHA256 provider handle.
        let st = unsafe {
            BCryptCreateHash(
                alg,
                &mut hash,
                std::ptr::null_mut(),
                0,
                std::ptr::null(),
                0,
                0,
            )
        };
        if st < 0 || hash.is_null() {
            return Err(std::io::Error::other("BCryptCreateHash failed"));
        }

        let mut out = [0u8; 32];
        let res = (|| -> std::io::Result<[u8; 32]> {
            loop {
                let n = f.read(buf)?;
                if n == 0 {
                    break;
                }
                // SAFETY: `hash` is valid and `buf[..n]` is initialized.
                let hs = unsafe { BCryptHashData(hash, buf.as_ptr(), n as u32, 0) };
                if hs < 0 {
                    return Err(std::io::Error::other("BCryptHashData failed"));
                }
            }
            // SAFETY: `out` is 32 bytes for SHA-256.
            let fs = unsafe { BCryptFinishHash(hash, out.as_mut_ptr(), 32, 0) };
            if fs < 0 {
                return Err(std::io::Error::other("BCryptFinishHash failed"));
            }
            Ok(out)
        })();

        // SAFETY: always destroy the CNG hash handle.
        unsafe {
            let _ = BCryptDestroyHash(hash);
        }
        res
    }
}

/// Compact, zero-dependency FIPS 180-4 SHA-256 streaming file hasher (fallback).
fn sha256_file_scalar(path: &str, buf: &mut [u8]) -> std::io::Result<[u8; 32]> {
    let mut f = File::open(path)?;
    let mut hasher = Sha256::new();
    loop {
        let n = f.read(buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize())
}

struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bits: u64,
}

impl Sha256 {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_bits: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_bits = self.total_bits.wrapping_add((data.len() as u64) * 8);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let block: [u8; 64] = data[..64].try_into().unwrap();
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(block[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for (&wi, &ki) in w.iter().zip(Self::K.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(ki)
                .wrapping_add(wi);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        let deltas = [a, b, c, d, e, f, g, h];
        for (st, delta) in self.state.iter_mut().zip(deltas) {
            *st = st.wrapping_add(delta);
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..].fill(0);
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&self.total_bits.to_be_bytes());
        let block = self.buf;
        self.compress(&block);
        let mut out = [0u8; 32];
        for (i, &word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dclutr_core::{ExtId, NO_PARENT, NodeInput, node_flags};

    #[test]
    fn skips_protected_windows_system_paths_by_default() {
        assert!(is_system_managed_path(r"C:\Windows\System32\kernel32.dll"));
        assert!(is_system_managed_path(r"C:\Program Files\App\foo.dll"));
        assert!(is_system_managed_path(r"C:\ProgramData\Package\x.bin"));
        assert!(!is_system_managed_path(
            r"C:\Users\Alice\Downloads\video.mp4"
        ));
    }

    #[test]
    fn calculates_reclaimable_duplicate_bytes() {
        let g = DuplicateGroup {
            file_size: 500,
            digest_hex: String::new(),
            members: vec![NodeId(1), NodeId(2), NodeId(3)],
        };
        assert_eq!(g.reclaimable_bytes(), 1000);
    }

    #[test]
    fn finds_exact_duplicates_via_three_stage_pipeline() {
        let base = std::env::temp_dir().join(format!("dclutr_dedup_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        let payload_a = vec![0x42u8; 10_000];
        let mut payload_b = vec![0x42u8; 10_000];
        payload_b[5_000] = 0x99; // Same head & tail, different middle -> caught by Stage 3!

        std::fs::write(base.join("a1.bin"), &payload_a).unwrap();
        std::fs::write(base.join("a2.bin"), &payload_a).unwrap();
        std::fs::write(base.join("b1.bin"), &payload_b).unwrap();

        let mut tree = FileTree::with_capacity(8, 128);
        let root = tree.push_node(NodeInput {
            parent: NO_PARENT,
            name: &base.to_string_lossy(),
            logical_size: 0,
            allocated_size: 0,
            modified_epoch_s: 0,
            ext_id: ExtId(0),
            flags: node_flags::DIRECTORY,
        });
        for name in ["a1.bin", "a2.bin", "b1.bin"] {
            tree.push_node(NodeInput {
                parent: root,
                name,
                logical_size: 10_000,
                allocated_size: 12_288,
                modified_epoch_s: 0,
                ext_id: ExtId(1),
                flags: 0,
            });
        }
        tree.finalize();

        let groups = find_duplicates(
            &tree,
            DedupConfig {
                min_file_bytes: 1024,
                skip_system_paths: false,
                ..DedupConfig::default()
            },
        );
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].members.len(), 2);
        assert_eq!(groups[0].reclaimable_bytes(), 10_000);

        let _ = std::fs::remove_dir_all(&base);
    }
}
