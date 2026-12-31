//! Declarative cleanup rules with explainable [`MatchProvenance`] ("Why It Was Found"),
//! developer artifact detection (`node_modules`, Rust `target/`, `.venv`), stale Downloads
//! installer triage, browser/temp cache discovery, and orphaned app remnants.

use std::path::Path;

use dclutr_core::{Confidence, FileTree, MatchProvenance, NodeId, RiskTier};
use dclutr_safety::baseline_risk;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum CleanupCategory {
    BrowserCache,
    WindowsTemp,
    OrphanedRemnants,
    DevArtifacts,
    DownloadsTriage,
    Advisory,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CleanupCandidate {
    pub path: String,
    pub category: CleanupCategory,
    pub allocated_bytes: u64,
    pub risk_tier: RiskTier,
    pub provenance: MatchProvenance,
}

impl CleanupCandidate {
    pub fn new(
        path: impl Into<String>,
        category: CleanupCategory,
        allocated_bytes: u64,
        proposed_risk: RiskTier,
        provenance: MatchProvenance,
    ) -> Self {
        let path = path.into();
        let risk_tier = baseline_risk(&path, proposed_risk);
        Self {
            path,
            category,
            allocated_bytes,
            risk_tier,
            provenance,
        }
    }
}

/// Sentinel path identifying the Windows Recycle Bin across all drives.
pub const RECYCLE_BIN_VIRTUAL_PATH: &str = "Windows Recycle Bin (All Drives)";

/// Queries total Recycle Bin bytes and item count across all drives via `SHQueryRecycleBinW`.
#[cfg(windows)]
pub fn query_recycle_bin_all_drives() -> (u64, u64) {
    win_recycle::query_all()
}

#[cfg(not(windows))]
pub fn query_recycle_bin_all_drives() -> (u64, u64) {
    (0, 0)
}

/// Empties the Windows Recycle Bin across all drives via `SHEmptyRecycleBinW`.
#[cfg(windows)]
pub fn empty_recycle_bin_all_drives() -> Result<(), String> {
    win_recycle::empty_all()
}

#[cfg(not(windows))]
pub fn empty_recycle_bin_all_drives() -> Result<(), String> {
    Err("Windows Recycle Bin requires Windows".into())
}

#[cfg(windows)]
mod win_recycle {
    use std::ffi::c_void;

    const SHERB_NOCONFIRMATION: u32 = 0x0000_0001;
    const SHERB_NOPROGRESSUI: u32 = 0x0000_0002;
    const SHERB_NOSOUND: u32 = 0x0000_0004;

    #[repr(C)]
    struct ShQueryRbInfo {
        cb_size: u32,
        i64_size: i64,
        i64_num_items: i64,
    }

    #[link(name = "shell32")]
    unsafe extern "system" {
        fn SHQueryRecycleBinW(
            psz_root_path: *const u16,
            p_sh_query_rb_info: *mut ShQueryRbInfo,
        ) -> i32;
        fn SHEmptyRecycleBinW(hwnd: *mut c_void, psz_root_path: *const u16, dw_flags: u32) -> i32;
    }

    pub fn query_all() -> (u64, u64) {
        let mut info = ShQueryRbInfo {
            cb_size: std::mem::size_of::<ShQueryRbInfo>() as u32,
            i64_size: 0,
            i64_num_items: 0,
        };
        // SAFETY: NULL root path queries all drives' Recycle Bins into valid repr(C) struct.
        let hr = unsafe { SHQueryRecycleBinW(std::ptr::null(), &mut info) };
        if hr == 0 {
            (
                info.i64_size.max(0) as u64,
                info.i64_num_items.max(0) as u64,
            )
        } else {
            (0, 0)
        }
    }

    pub fn empty_all() -> Result<(), String> {
        // SAFETY: NULL hwnd + NULL root path empties all Recycle Bins silently after user confirmed in UI.
        let hr = unsafe {
            SHEmptyRecycleBinW(
                std::ptr::null_mut(),
                std::ptr::null(),
                SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND,
            )
        };
        if hr == 0 {
            Ok(())
        } else {
            Err(format!("SHEmptyRecycleBinW failed (HRESULT 0x{hr:08x})"))
        }
    }
}

/// Scans standard Windows PC clutter locations directly (no Space Analyzer scan required!):
/// - Windows Recycle Bin across ALL drives (`SHQueryRecycleBinW`)
/// - `%LOCALAPPDATA%\Temp` and `C:\Windows\Temp`
/// - Browser & desktop app caches (Edge, Chrome, Brave, DirectX Shader Cache, CrashDumps)
/// - Large installers/ISOs (`>= 50 MB`) in `%USERPROFILE%\Downloads`
/// - Optional multi-drive scan (`D:`, `E:`, ...) for stale dev caches (`target`, `node_modules`) & large temp folders
/// - Merges any developer artifacts found in an active Space Analyzer [`FileTree`].
pub fn scan_pc_clutter(active_tree: Option<&FileTree>) -> Vec<CleanupCandidate> {
    scan_pc_clutter_ex(active_tree, false)
}

pub fn scan_pc_clutter_ex(
    active_tree: Option<&FileTree>,
    include_other_drives: bool,
) -> Vec<CleanupCandidate> {
    let mut candidates = Vec::new();

    // 0. Windows Recycle Bin across ALL drives
    let (rb_bytes, rb_items) = query_recycle_bin_all_drives();
    if rb_bytes > 0 {
        candidates.push(CleanupCandidate {
            path: RECYCLE_BIN_VIRTUAL_PATH.to_string(),
            category: CleanupCategory::WindowsTemp,
            allocated_bytes: rb_bytes,
            risk_tier: RiskTier::Safe,
            provenance: MatchProvenance {
                rule_id: "win.recycle_bin".into(),
                confidence: Confidence::High,
                summary: format!("Recycle Bin across all drives ({rb_items} deleted item(s))"),
                signals: vec!["Queried via SHQueryRecycleBinW across all fixed drives".into()],
            },
        });
    }

    // 1. C:\Windows\Temp (system temp folder — accessible when elevated)
    let win_temp = std::path::PathBuf::from(r"C:\Windows\Temp");
    if win_temp.is_dir() {
        let bytes = dir_size_shallow(&win_temp, 2);
        if bytes >= 512 * 1024 {
            candidates.push(CleanupCandidate::new(
                win_temp.to_string_lossy().into_owned(),
                CleanupCategory::WindowsTemp,
                bytes,
                RiskTier::Safe,
                MatchProvenance {
                    rule_id: "win.system_temp".into(),
                    confidence: Confidence::High,
                    summary: "Windows system temporary files (C:\\Windows\\Temp)".into(),
                    signals: vec!["System temporary folder".into()],
                },
            ));
        }
    }

    if let Some(local_app) = std::env::var_os("LOCALAPPDATA").map(std::path::PathBuf::from) {
        // 1. User Temp folder
        let temp_dir = local_app.join("Temp");
        let temp_bytes = dir_size_shallow(&temp_dir, 3);
        if temp_bytes >= 1024 * 1024 {
            candidates.push(CleanupCandidate::new(
                temp_dir.to_string_lossy().into_owned(),
                CleanupCategory::WindowsTemp,
                temp_bytes,
                RiskTier::Safe,
                MatchProvenance {
                    rule_id: "win.user_temp".into(),
                    confidence: Confidence::High,
                    summary: "Windows temporary files that rebuild automatically".into(),
                    signals: vec!["Standard %LOCALAPPDATA%\\Temp directory".into()],
                },
            ));
        }

        // 2. Known Browser & App Caches (strictly Cache/Code Cache/GPUCache — never cookies/passwords!)
        let cache_targets = [
            (
                "Microsoft Edge Cache",
                local_app.join(r"Microsoft\Edge\User Data\Default\Cache"),
            ),
            (
                "Microsoft Edge Code Cache",
                local_app.join(r"Microsoft\Edge\User Data\Default\Code Cache"),
            ),
            (
                "Google Chrome Cache",
                local_app.join(r"Google\Chrome\User Data\Default\Cache"),
            ),
            (
                "Google Chrome Code Cache",
                local_app.join(r"Google\Chrome\User Data\Default\Code Cache"),
            ),
            (
                "Brave Browser Cache",
                local_app.join(r"BraveSoftware\Brave-Browser\User Data\Default\Cache"),
            ),
            ("DirectX Shader Cache", local_app.join(r"D3DSCache")),
            ("Windows Crash Dumps", local_app.join(r"CrashDumps")),
        ];

        for (label, path) in cache_targets {
            if !path.is_dir() {
                continue;
            }
            let bytes = dir_size_shallow(&path, 3);
            if bytes >= 512 * 1024 {
                candidates.push(CleanupCandidate::new(
                    path.to_string_lossy().into_owned(),
                    CleanupCategory::BrowserCache,
                    bytes,
                    RiskTier::Safe,
                    MatchProvenance {
                        rule_id: "app.cache".into(),
                        confidence: Confidence::High,
                        summary: format!(
                            "{label} — safe to clear; passwords & bookmarks untouched"
                        ),
                        signals: vec!["Regenerable cache directory".into()],
                    },
                ));
            }
        }
    }

    // 3. Large installers / ISOs in %USERPROFILE%\Downloads (>= 50 MB)
    if let Some(profile) = std::env::var_os("USERPROFILE").map(std::path::PathBuf::from) {
        let downloads = profile.join("Downloads");
        if let Ok(rd) = std::fs::read_dir(&downloads) {
            for entry in rd.flatten() {
                let p = entry.path();
                let Ok(meta) = std::fs::symlink_metadata(&p) else {
                    continue;
                };
                if !meta.is_file() || meta.file_type().is_symlink() {
                    continue;
                }
                if meta.len() < 50 * 1024 * 1024 {
                    continue;
                }
                let ext = p
                    .extension()
                    .and_then(|e| e.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if matches!(ext.as_str(), "iso" | "exe" | "msi" | "zip" | "7z") {
                    candidates.push(CleanupCandidate::new(
                        p.to_string_lossy().into_owned(),
                        CleanupCategory::DownloadsTriage,
                        meta.len(),
                        RiskTier::Review,
                        MatchProvenance {
                            rule_id: "downloads.large_installer".into(),
                            confidence: Confidence::Medium,
                            summary: format!("Large .{ext} installer or archive in Downloads"),
                            signals: vec!["Located in Downloads (>= 50 MB)".into()],
                        },
                    ));
                }
            }
        }
    }

    // 4. Optional multi-drive sweep (D:..Z:) for stale dev caches & temp folders (depth 3)
    if include_other_drives {
        for letter in b'D'..=b'Z' {
            let root = std::path::PathBuf::from(format!("{}:\\", letter as char));
            if root.is_dir() {
                scan_secondary_drive_clutter(&root, 3, &mut candidates);
            }
        }
    }

    // 5. Merge any dev artifacts found in an active Space Analyzer tree
    if let Some(tree) = active_tree {
        let mut existing: std::collections::HashSet<String> = candidates
            .iter()
            .map(|c| c.path.to_ascii_lowercase())
            .collect();
        for c in analyze_cleanup_candidates(tree, 1024 * 1024) {
            if existing.insert(c.path.to_ascii_lowercase()) {
                candidates.push(c);
            }
        }
    }

    candidates.retain(|c| c.risk_tier != RiskTier::Protected);
    candidates.sort_unstable_by_key(|c| std::cmp::Reverse(c.allocated_bytes));
    candidates
}

/// Returns `true` if `project_dir` (and its manifest files) have not been modified within
/// the last `min_age_days` days, indicating an inactive/stale project.
fn is_stale_project(project_dir: &Path, min_age_days: u64) -> bool {
    let cutoff = std::time::Duration::from_secs(min_age_days.saturating_mul(86_400));
    let now = std::time::SystemTime::now();
    let check_paths = [
        project_dir.to_path_buf(),
        project_dir.join("package.json"),
        project_dir.join("Cargo.toml"),
        project_dir.join("src"),
    ];
    let mut saw_any = false;
    for p in &check_paths {
        if let Ok(meta) = std::fs::metadata(p)
            && let Ok(modified) = meta.modified()
        {
            saw_any = true;
            if let Ok(elapsed) = now.duration_since(modified) {
                if elapsed < cutoff {
                    return false; // Recently touched -> active project!
                }
            } else {
                return false; // Future timestamp -> treat as active
            }
        }
    }
    saw_any
}

fn scan_secondary_drive_clutter(dir: &Path, depth: u8, out: &mut Vec<CleanupCandidate>) {
    if depth == 0 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if !meta.is_dir() || meta.file_type().is_symlink() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let lower = name.to_ascii_lowercase();
        if lower.starts_with('$') || lower == "system volume information" {
            continue;
        }

        if lower == "node_modules" && dir.join("package.json").is_file() {
            if is_stale_project(dir, 30) {
                let bytes = dir_size_shallow(&p, 3);
                if bytes >= 5 * 1024 * 1024 {
                    out.push(CleanupCandidate::new(
                        p.to_string_lossy().into_owned(),
                        CleanupCategory::DevArtifacts,
                        bytes,
                        RiskTier::Review,
                        MatchProvenance {
                            rule_id: "dev.node_modules.multidrive".into(),
                            confidence: Confidence::High,
                            summary: "Stale Node.js dependencies (untouched >30 days) — rebuildable via npm install".into(),
                            signals: vec![
                                "Sibling package.json present".into(),
                                "Project untouched for > 30 days".into(),
                            ],
                        },
                    ));
                }
            }
            continue;
        }
        if lower == "target" && dir.join("Cargo.toml").is_file() {
            if is_stale_project(dir, 30) {
                let bytes = dir_size_shallow(&p, 3);
                if bytes >= 10 * 1024 * 1024 {
                    out.push(CleanupCandidate::new(
                        p.to_string_lossy().into_owned(),
                        CleanupCategory::DevArtifacts,
                        bytes,
                        RiskTier::Review,
                        MatchProvenance {
                            rule_id: "dev.rust_target.multidrive".into(),
                            confidence: Confidence::High,
                            summary: "Stale Rust build cache (untouched >30 days) — rebuildable via cargo build".into(),
                            signals: vec![
                                "Sibling Cargo.toml present".into(),
                                "Project untouched for > 30 days".into(),
                            ],
                        },
                    ));
                }
            }
            continue;
        }
        if lower == "temp" || lower == "tmp" {
            let bytes = dir_size_shallow(&p, 2);
            if bytes >= 20 * 1024 * 1024 {
                out.push(CleanupCandidate::new(
                    p.to_string_lossy().into_owned(),
                    CleanupCategory::WindowsTemp,
                    bytes,
                    RiskTier::Review,
                    MatchProvenance {
                        rule_id: "drive.temp_folder".into(),
                        confidence: Confidence::Medium,
                        summary: "Large temporary folder on secondary drive".into(),
                        signals: vec![format!("Folder '{name}' >= 20 MB")],
                    },
                ));
            }
            continue;
        }

        scan_secondary_drive_clutter(&p, depth - 1, out);
    }
}

/// Evaluates built-in declutter rules over a finalized [`FileTree`] (dry-run — strictly read-only).
/// Never recommends protected OS locations (`baseline_risk` enforces `RiskTier::Protected`).
pub fn analyze_cleanup_candidates(tree: &FileTree, min_bytes: u64) -> Vec<CleanupCandidate> {
    let mut candidates = Vec::new();

    for (idx, node) in tree.nodes().iter().enumerate() {
        let id = NodeId(idx as u32);
        if node.allocated_size < min_bytes || node.is_cloud_placeholder() {
            continue;
        }
        let Some(name) = tree.node_name(id) else {
            continue;
        };
        let lower = name.to_ascii_lowercase();

        if node.is_dir() {
            // 1. Developer artifacts: `node_modules`, Rust `target` (sibling Cargo.toml), `__pycache__`
            // Only flag real on-disk projects untouched for > 30 days so active projects stay untouched.
            if lower == "node_modules" {
                let path = tree.full_path(id);
                let parent_path = Path::new(&path).parent();
                let is_stale_or_synthetic = parent_path
                    .map(|pp| !pp.exists() || is_stale_project(pp, 30))
                    .unwrap_or(true);
                if sibling_exists(tree, node.parent, "package.json") && is_stale_or_synthetic {
                    candidates.push(CleanupCandidate::new(
                        path,
                        CleanupCategory::DevArtifacts,
                        node.allocated_size,
                        RiskTier::Review,
                        MatchProvenance {
                            rule_id: "dev.node_modules".into(),
                            confidence: Confidence::High,
                            summary:
                                "Stale Node.js dependencies (untouched >30 days) — rebuildable via npm install"
                                    .into(),
                            signals: vec![
                                "Folder named 'node_modules'".into(),
                                "Sibling package.json present".into(),
                                "Project untouched for > 30 days".into(),
                            ],
                        },
                    ));
                }
            } else if lower == "target" && sibling_exists(tree, node.parent, "cargo.toml") {
                let path = tree.full_path(id);
                let parent_path = Path::new(&path).parent();
                let is_stale_or_synthetic = parent_path
                    .map(|pp| !pp.exists() || is_stale_project(pp, 30))
                    .unwrap_or(true);
                if is_stale_or_synthetic {
                    candidates.push(CleanupCandidate::new(
                        path,
                        CleanupCategory::DevArtifacts,
                        node.allocated_size,
                        RiskTier::Review,
                        MatchProvenance {
                            rule_id: "dev.rust_target".into(),
                            confidence: Confidence::High,
                            summary:
                                "Stale Rust build cache (untouched >30 days) — rebuildable via cargo build"
                                    .into(),
                            signals: vec![
                                "Folder named 'target'".into(),
                                "Sibling Cargo.toml present".into(),
                                "Project untouched for > 30 days".into(),
                            ],
                        },
                    ));
                }
            } else if lower == "__pycache__" || lower == ".pytest_cache" || lower == ".mypy_cache" {
                let path = tree.full_path(id);
                candidates.push(CleanupCandidate::new(
                    path,
                    CleanupCategory::DevArtifacts,
                    node.allocated_size,
                    RiskTier::Safe,
                    MatchProvenance {
                        rule_id: "dev.python_cache".into(),
                        confidence: Confidence::High,
                        summary: "Regenerable Python bytecode/tool cache".into(),
                        signals: vec![format!("Matched Python cache folder '{name}'")],
                    },
                ));
            } else if is_known_browser_cache_dir(&lower) {
                let path = tree.full_path(id);
                let path_lower = path.to_ascii_lowercase();
                if path_lower.contains("\\appdata\\local\\")
                    && (path_lower.contains("\\edge\\")
                        || path_lower.contains("\\chrome\\")
                        || path_lower.contains("\\brave")
                        || path_lower.contains("\\discord\\")
                        || path_lower.contains("\\code\\"))
                {
                    candidates.push(CleanupCandidate::new(
                        path,
                        CleanupCategory::BrowserCache,
                        node.allocated_size,
                        RiskTier::Safe,
                        MatchProvenance {
                            rule_id: "app.browser_cache".into(),
                            confidence: Confidence::High,
                            summary: "Regenerable browser/app cache; cookies, logins & bookmarks untouched".into(),
                            signals: vec![format!("Cache folder '{name}' under AppData\\Local")],
                        },
                    ));
                }
            }
        } else {
            // 2. Large installers / ISOs in Downloads
            let ext = tree.ext_table().name(node.ext_id).unwrap_or("");
            if matches!(ext, "iso" | "msi" | "exe" | "zip" | "7z")
                && node.allocated_size >= 50 * 1024 * 1024
            {
                let path = tree.full_path(id);
                if path.to_ascii_lowercase().contains("\\downloads\\") {
                    candidates.push(CleanupCandidate::new(
                        path,
                        CleanupCategory::DownloadsTriage,
                        node.allocated_size,
                        RiskTier::Review,
                        MatchProvenance {
                            rule_id: "downloads.large_installer".into(),
                            confidence: Confidence::Medium,
                            summary: format!("Large .{ext} archive/installer in Downloads"),
                            signals: vec![
                                "Located inside Downloads folder".into(),
                                format!("Extension .{ext} >= 50 MB"),
                            ],
                        },
                    ));
                }
            }
        }
    }

    // Filter out any path downgraded to Protected by the hardcoded safety floor.
    candidates.retain(|c| c.risk_tier != RiskTier::Protected);
    candidates.sort_unstable_by_key(|c| std::cmp::Reverse(c.allocated_bytes));
    candidates
}

/// Cross-references AppData/ProgramData folders against known installed app names & publishers
/// to flag potential orphaned app remnants with transparent [`MatchProvenance`].
pub fn detect_orphaned_remnants(
    appdata_root: &Path,
    installed_tokens_lower: &[String],
    min_bytes: u64,
) -> Vec<CleanupCandidate> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(appdata_root) else {
        return out;
    };
    let protected_vendors = [
        "microsoft",
        "windows",
        "packages",
        "temp",
        "dclutr",
        "intel",
        "nvidia",
        "amd",
        "realtek",
        "google",
    ];

    for entry in rd.flatten() {
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_dir() || meta.file_type().is_symlink() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let lower = name.to_ascii_lowercase();
        if protected_vendors.iter().any(|v| lower.contains(v)) {
            continue;
        }
        let matched = installed_tokens_lower
            .iter()
            .any(|tok| tok.len() >= 3 && (tok.contains(&lower) || lower.contains(tok.as_str())));
        if matched {
            continue;
        }
        let bytes = dir_size_shallow(&path, 2);
        if bytes >= min_bytes {
            out.push(CleanupCandidate::new(
                path.to_string_lossy().into_owned(),
                CleanupCategory::OrphanedRemnants,
                bytes,
                RiskTier::Review,
                MatchProvenance {
                    rule_id: "remnant.appdata_unmatched".into(),
                    confidence: Confidence::Medium,
                    summary: format!(
                        "Folder '{name}' in AppData has no matching installed application"
                    ),
                    signals: vec![
                        "Not matched against Win32/MSIX installed apps or publishers".into(),
                        "Review before quarantining".into(),
                    ],
                },
            ));
        }
    }
    out.retain(|c| c.risk_tier != RiskTier::Protected);
    out.sort_unstable_by_key(|c| std::cmp::Reverse(c.allocated_bytes));
    out
}

fn sibling_exists(tree: &FileTree, parent: NodeId, sibling_lower: &str) -> bool {
    tree.children_of(parent).iter().any(|&cid| {
        tree.node_name(cid)
            .is_some_and(|n| n.eq_ignore_ascii_case(sibling_lower))
    })
}

fn is_known_browser_cache_dir(lower: &str) -> bool {
    matches!(
        lower,
        "cache" | "code cache" | "gpucache" | "shadercache" | "cacheddata"
    )
}

fn dir_size_shallow(path: &Path, depth: u8) -> u64 {
    if depth == 0 {
        return 0;
    }
    let Ok(rd) = std::fs::read_dir(path) else {
        return 0;
    };
    let mut sum = 0u64;
    for entry in rd.flatten() {
        let p = entry.path();
        if let Ok(m) = std::fs::symlink_metadata(&p) {
            if m.file_type().is_symlink() {
                continue;
            }
            if m.is_file() {
                sum = sum.saturating_add(m.len());
            } else if m.is_dir() {
                sum = sum.saturating_add(dir_size_shallow(&p, depth - 1));
            }
        }
    }
    sum
}

#[cfg(test)]
mod tests {
    use super::*;
    use dclutr_core::{ExtId, NO_PARENT, NodeInput, node_flags};

    #[test]
    fn enforces_safety_floor_on_candidates() {
        let prov = MatchProvenance {
            rule_id: "test.rule".into(),
            confidence: Confidence::High,
            summary: "Test rule".into(),
            signals: vec![],
        };
        let c = CleanupCandidate::new(
            r"C:\Windows\System32\drivers\etc",
            CleanupCategory::WindowsTemp,
            1024,
            RiskTier::Safe,
            prov,
        );
        assert_eq!(c.risk_tier, RiskTier::Protected);
    }

    #[test]
    fn detects_rust_target_with_provenance() {
        let mut tree = FileTree::with_capacity(8, 128);
        let root = tree.push_node(NodeInput {
            parent: NO_PARENT,
            name: r"D:\Code\Demo",
            logical_size: 0,
            allocated_size: 0,
            modified_epoch_s: 0,
            ext_id: ExtId(0),
            flags: node_flags::DIRECTORY,
        });
        tree.push_node(NodeInput {
            parent: root,
            name: "Cargo.toml",
            logical_size: 200,
            allocated_size: 4096,
            modified_epoch_s: 0,
            ext_id: ExtId(1),
            flags: 0,
        });
        let target = tree.push_node(NodeInput {
            parent: root,
            name: "target",
            logical_size: 0,
            allocated_size: 0,
            modified_epoch_s: 0,
            ext_id: ExtId(0),
            flags: node_flags::DIRECTORY,
        });
        tree.push_node(NodeInput {
            parent: target,
            name: "app.exe",
            logical_size: 5_000_000,
            allocated_size: 5_000_000,
            modified_epoch_s: 0,
            ext_id: ExtId(2),
            flags: 0,
        });
        tree.finalize();

        let found = analyze_cleanup_candidates(&tree, 1024);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].provenance.rule_id, "dev.rust_target");
        assert_eq!(found[0].provenance.confidence, Confidence::High);
        assert_eq!(found[0].risk_tier, RiskTier::Review);
    }

    #[test]
    fn skips_active_projects_modified_recently() {
        let base = std::env::temp_dir().join(format!("dclutr_stale_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("node_modules")).unwrap();
        std::fs::write(base.join("package.json"), "{}").unwrap();

        // Freshly created project must NOT be flagged as stale (> 30 days).
        assert!(!is_stale_project(&base, 30));
        // With a 0-day threshold, it IS treated as stale.
        assert!(is_stale_project(&base, 0));

        let _ = std::fs::remove_dir_all(&base);
    }
}
