//! Unified scan coordinator selecting direct NTFS `$MFT` (Phase 2) or parallel Win32 traversal
//! (`FindFirstFileExW` with `FindExInfoBasic` + `FIND_FIRST_EX_LARGE_FETCH`, SSD/HDD concurrency
//! tuning, junction loop prevention, and OneDrive cloud placeholder protection).

#[cfg(windows)]
mod win32;

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

use dclutr_core::{ExtId, FileTree, NO_PARENT, NodeId, NodeInput, node_flags};
use dclutr_ntfs::NtfsVolumeInfo;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ScanMode {
    Auto,
    MftDirect,
    Win32Parallel,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum DriveMediaKind {
    Ssd,
    Hdd,
    Unknown,
}

/// Recommends worker thread count based on drive seek penalty.
pub fn recommended_worker_threads(media: DriveMediaKind, logical_cpus: usize) -> usize {
    let cpus = logical_cpus.max(1);
    match media {
        DriveMediaKind::Ssd => cpus.min(16),
        DriveMediaKind::Hdd => 2.min(cpus),
        DriveMediaKind::Unknown => cpus.min(8),
    }
}

#[derive(Debug)]
pub struct ScanSummary {
    pub mode: ScanMode,
    pub media: DriveMediaKind,
    pub worker_threads: usize,
    pub cluster_bytes: u64,
    pub node_count: usize,
    pub skipped_dirs: u64,
    pub elapsed: Duration,
    pub volume_info: Option<NtfsVolumeInfo>,
    pub fallback_reason: Option<String>,
}

impl ScanSummary {
    pub fn from_tree(mode: ScanMode, tree: &FileTree) -> Self {
        Self {
            mode,
            media: DriveMediaKind::Unknown,
            worker_threads: 1,
            cluster_bytes: 4096,
            node_count: tree.len(),
            skipped_dirs: 0,
            elapsed: Duration::ZERO,
            volume_info: None,
            fallback_reason: None,
        }
    }
}

/// Complete result of a disk/directory scan.
#[derive(Debug)]
pub struct ScanResult {
    pub tree: FileTree,
    pub summary: ScanSummary,
}

struct WorkQueue {
    pending: VecDeque<(NodeId, PathBuf)>,
    active_workers: usize,
}

/// Extracts drive letter if `path` is a Windows drive root (`C:`, `C:\`, `D:\`).
fn drive_root_letter(path: &Path) -> Option<char> {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim_end_matches(['\\', '/']);
    let bytes = trimmed.as_bytes();
    if bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        Some((bytes[0] as char).to_ascii_uppercase())
    } else {
        None
    }
}

/// Scans `root_path` using direct NTFS `$MFT` when elevated on a drive root (for `Auto`/`MftDirect`),
/// falling back cleanly to the parallel Win32 `FindFirstFileExW` walker when unelevated or scanning a subfolder.
pub fn scan_path(root_path: &Path, requested_mode: ScanMode) -> Result<ScanResult, String> {
    let start = Instant::now();
    let canonical_root =
        std::fs::canonicalize(root_path).unwrap_or_else(|_| root_path.to_path_buf());
    let root_display = strip_verbatim_prefix(&canonical_root);

    #[cfg(windows)]
    let (media, cluster_bytes) = (
        win32::detect_drive_media(&root_display),
        win32::query_cluster_size(&root_display),
    );
    #[cfg(not(windows))]
    let (media, cluster_bytes) = (DriveMediaKind::Unknown, 4096u64);

    // Tier 1 Fast Path: Direct NTFS $MFT when targeting a drive root.
    #[cfg(windows)]
    let mut fallback_reason: Option<String> = None;
    #[cfg(not(windows))]
    let fallback_reason: Option<String> = None;

    #[cfg(windows)]
    if matches!(requested_mode, ScanMode::Auto | ScanMode::MftDirect)
        && let Some(letter) = drive_root_letter(&root_display)
    {
        match dclutr_ntfs::scan_ntfs_volume(letter) {
            Ok((tree, vol_info)) => {
                let summary = ScanSummary {
                    mode: ScanMode::MftDirect,
                    media,
                    worker_threads: 1,
                    cluster_bytes: u64::from(vol_info.bytes_per_cluster),
                    node_count: tree.len(),
                    skipped_dirs: 0,
                    elapsed: start.elapsed(),
                    volume_info: Some(vol_info),
                    fallback_reason: None,
                };
                return Ok(ScanResult { tree, summary });
            }
            Err(dclutr_ntfs::MftError::AccessDenied) if requested_mode == ScanMode::Auto => {
                fallback_reason = Some(
                    "Unelevated — fell back to Win32Parallel (run elevated for Fast NTFS $MFT)"
                        .into(),
                );
            }
            Err(dclutr_ntfs::MftError::NotNtfs) if requested_mode == ScanMode::Auto => {
                fallback_reason = Some("Non-NTFS volume — used Win32Parallel".into());
            }
            Err(err) if requested_mode == ScanMode::MftDirect => {
                return Err(format!(
                    "Direct NTFS $MFT scan failed for {letter}: ({err:?})"
                ));
            }
            Err(err) => {
                fallback_reason = Some(format!(
                    "NTFS $MFT unavailable ({err:?}) — used Win32Parallel"
                ));
            }
        }
    }

    let logical_cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    let workers = recommended_worker_threads(media, logical_cpus);

    let tree_mutex = Mutex::new(FileTree::with_capacity(4096, 65_536));
    let root_id = {
        let mut tree = tree_mutex.lock().expect("tree lock");
        tree.push_node(NodeInput {
            parent: NO_PARENT,
            name: &root_display.to_string_lossy(),
            logical_size: 0,
            allocated_size: 0,
            modified_epoch_s: 0,
            ext_id: ExtId(0),
            flags: node_flags::DIRECTORY,
        })
    };

    let queue_pair = (
        Mutex::new(WorkQueue {
            pending: VecDeque::from([(root_id, root_display.clone())]),
            active_workers: 0,
        }),
        Condvar::new(),
    );
    let skipped_dirs = AtomicU64::new(0);

    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                let (lock, cvar) = &queue_pair;
                loop {
                    let job = {
                        let mut q = lock.lock().expect("queue lock");
                        loop {
                            if let Some(item) = q.pending.pop_front() {
                                q.active_workers += 1;
                                break Some(item);
                            }
                            if q.active_workers == 0 {
                                break None;
                            }
                            q = cvar.wait(q).expect("condvar wait");
                        }
                    };

                    let Some((parent_id, dir_path)) = job else {
                        break;
                    };

                    let subdirs = scan_single_dir(
                        parent_id,
                        &dir_path,
                        cluster_bytes,
                        &tree_mutex,
                        &skipped_dirs,
                    );

                    let mut q = lock.lock().expect("queue lock");
                    for sub in subdirs {
                        q.pending.push_back(sub);
                    }
                    q.active_workers -= 1;
                    cvar.notify_all();
                }
            });
        }
    });

    let mut tree = tree_mutex.into_inner().expect("tree unwrap");
    tree.finalize();

    let summary = ScanSummary {
        mode: ScanMode::Win32Parallel,
        media,
        worker_threads: workers,
        cluster_bytes,
        node_count: tree.len(),
        skipped_dirs: skipped_dirs.load(Ordering::Relaxed),
        elapsed: start.elapsed(),
        volume_info: None,
        fallback_reason,
    };

    Ok(ScanResult { tree, summary })
}

#[cfg(windows)]
fn scan_single_dir(
    parent_id: NodeId,
    dir_path: &Path,
    cluster_bytes: u64,
    tree_mutex: &Mutex<FileTree>,
    skipped_dirs: &AtomicU64,
) -> Vec<(NodeId, PathBuf)> {
    let entries = match win32::enumerate_dir(dir_path, cluster_bytes) {
        Ok(e) => e,
        Err(_) => {
            skipped_dirs.fetch_add(1, Ordering::Relaxed);
            return Vec::new();
        }
    };

    let mut next_dirs = Vec::new();
    let mut tree = tree_mutex.lock().expect("tree lock");

    for entry in entries {
        let a = entry.attributes;
        let is_dir = (a & win32::FILE_ATTRIBUTE_DIRECTORY) != 0;
        let is_reparse = (a & win32::FILE_ATTRIBUTE_REPARSE_POINT) != 0;
        let is_cloud = (a
            & (win32::FILE_ATTRIBUTE_OFFLINE
                | win32::FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
                | win32::FILE_ATTRIBUTE_RECALL_ON_OPEN))
            != 0;

        let mut flags = 0u16;
        if is_dir {
            flags |= node_flags::DIRECTORY;
        }
        if (a & win32::FILE_ATTRIBUTE_HIDDEN) != 0 {
            flags |= node_flags::HIDDEN;
        }
        if (a & win32::FILE_ATTRIBUTE_SYSTEM) != 0 {
            flags |= node_flags::SYSTEM;
        }
        if is_reparse {
            flags |= node_flags::REPARSE_POINT;
        }
        if is_cloud {
            flags |= node_flags::CLOUD_PLACEHOLDER;
        }
        if (a & win32::FILE_ATTRIBUTE_COMPRESSED) != 0 {
            flags |= node_flags::COMPRESSED;
        }
        if (a & win32::FILE_ATTRIBUTE_SPARSE_FILE) != 0 {
            flags |= node_flags::SPARSE;
        }

        let ext_id = if is_dir {
            ExtId(0)
        } else {
            tree.intern_ext_for_name(&entry.name)
        };

        let id = tree.push_node(NodeInput {
            parent: parent_id,
            name: &entry.name,
            logical_size: entry.logical_size,
            allocated_size: entry.allocated_size,
            modified_epoch_s: entry.modified_epoch_s,
            ext_id,
            flags,
        });

        // Never recurse into directory junctions/symlinks or cloud placeholders.
        if is_dir && !is_reparse && !is_cloud {
            next_dirs.push((id, dir_path.join(&entry.name)));
        }
    }

    next_dirs
}

#[cfg(not(windows))]
fn scan_single_dir(
    parent_id: NodeId,
    dir_path: &Path,
    _cluster_bytes: u64,
    tree_mutex: &Mutex<FileTree>,
    skipped_dirs: &AtomicU64,
) -> Vec<(NodeId, PathBuf)> {
    let Ok(rd) = std::fs::read_dir(dir_path) else {
        skipped_dirs.fetch_add(1, Ordering::Relaxed);
        return Vec::new();
    };
    let mut next_dirs = Vec::new();
    let mut tree = tree_mutex.lock().expect("tree lock");
    for item in rd.flatten() {
        let Ok(meta) = item.metadata() else { continue };
        let name = item.file_name().to_string_lossy().into_owned();
        let is_dir = meta.is_dir();
        let size = if is_dir { 0 } else { meta.len() };
        let ext_id = if is_dir {
            ExtId(0)
        } else {
            tree.intern_ext_for_name(&name)
        };
        let flags = if is_dir { node_flags::DIRECTORY } else { 0 };
        let id = tree.push_node(NodeInput {
            parent: parent_id,
            name: &name,
            logical_size: size,
            allocated_size: size,
            modified_epoch_s: 0,
            ext_id,
            flags,
        });
        if is_dir {
            next_dirs.push((id, item.path()));
        }
    }
    next_dirs
}

fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(rest) = s.strip_prefix("\\\\?\\") {
        PathBuf::from(rest)
    } else {
        path.to_path_buf()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dclutr_core::search_fuzzy;

    #[test]
    fn throttles_hdd_workers_relative_to_ssd() {
        assert_eq!(recommended_worker_threads(DriveMediaKind::Hdd, 16), 2);
        assert_eq!(recommended_worker_threads(DriveMediaKind::Ssd, 16), 16);
    }

    #[test]
    fn scans_real_temp_directory_and_computes_rollups() {
        let base = std::env::temp_dir().join(format!("dclutr_scan_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let sub = base.join("nested");
        std::fs::create_dir_all(&sub).expect("create temp dirs");
        std::fs::write(base.join("alpha.txt"), vec![b'a'; 100]).expect("write alpha");
        std::fs::write(sub.join("big_video.mp4"), vec![b'v'; 12_000]).expect("write video");

        let res = scan_path(&base, ScanMode::Win32Parallel).expect("scan temp dir");
        assert!(res.tree.is_finalized());
        assert_eq!(res.tree.descendant_file_count(NodeId(0)), 2);
        assert_eq!(res.tree.descendant_dir_count(NodeId(0)), 1);
        assert_eq!(res.tree.node(NodeId(0)).expect("root").logical_size, 12_100);

        let top = res.tree.top_files(1);
        assert_eq!(res.tree.node_name(top[0]), Some("big_video.mp4"));

        let hits = search_fuzzy(&res.tree, "vidoe ext:mp4", 5);
        assert_eq!(hits.len(), 1);
        assert_eq!(res.tree.node_name(hits[0].node_id), Some("big_video.mp4"));

        let _ = std::fs::remove_dir_all(&base);
    }
}
