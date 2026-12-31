//! Non-negotiable safety invariants: hardcoded OS denylist, whole-root blocks, TOCTOU guards,
//! Windows Recycle Bin (`FOF_ALLOWUNDO`), Timed Quarantine Vault (7/14/30d) with One-Click Restore,
//! and append-only JSONL audit logging.

pub mod quarantine;
#[cfg(windows)]
pub mod recycle;

use dclutr_core::RiskTier;

pub use quarantine::{QuarantineEntry, QuarantineVault};
#[cfg(windows)]
pub use recycle::send_to_recycle_bin;

/// Default hard cap for the local Quarantine Vault (10 GiB).
pub const MAX_QUARANTINE_CAP_BYTES: u64 = 10 * 1024 * 1024 * 1024;

/// Hardcoded critical OS path fragments unconditionally blocked from deletion.
pub const PROTECTED_OS_SEGMENTS: &[&str] = &[
    "\\windows\\system32",
    "\\windows\\syswow64",
    "\\windows\\winsxs",
    "\\windows\\boot",
    "\\system volume information",
    "\\$recycle.bin",
    "\\recovery",
    "\\efi\\",
    "\\ntuser.dat",
    "\\pagefile.sys",
    "\\hiberfil.sys",
    "\\swapfile.sys",
];

/// Top-level Windows roots blocked from whole-folder deletion (subfolders inside them may be
/// individually reviewed by rules or user actions unless also protected).
pub const PROTECTED_EXACT_ROOTS: &[&str] = &[
    "\\windows",
    "\\program files",
    "\\program files (x86)",
    "\\users",
    "\\programdata",
];

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SafetyError {
    ProtectedPath(String),
    SymlinkEscape(String),
    VaultQuotaExceeded {
        requested_bytes: u64,
        remaining_bytes: u64,
    },
    DestinationExists(String),
    NotFound(String),
    Io(String),
}

impl std::fmt::Display for SafetyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ProtectedPath(p) => write!(f, "blocked protected OS path: {p}"),
            Self::SymlinkEscape(p) => write!(f, "refused symlink/junction target: {p}"),
            Self::VaultQuotaExceeded {
                requested_bytes,
                remaining_bytes,
            } => write!(
                f,
                "quarantine quota exceeded (requested {requested_bytes} B, remaining {remaining_bytes} B)"
            ),
            Self::DestinationExists(p) => write!(f, "restore destination already exists: {p}"),
            Self::NotFound(id) => write!(f, "quarantine entry not found: {id}"),
            Self::Io(msg) => write!(f, "I/O error: {msg}"),
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum DeletionAction {
    RecycleBin,
    Quarantine { retention_days: u16 },
    PermanentConfirmed,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct QuarantinePolicy {
    pub default_retention_days: u16,
    pub max_cap_bytes: u64,
}

impl Default for QuarantinePolicy {
    fn default() -> Self {
        Self {
            default_retention_days: 14,
            max_cap_bytes: MAX_QUARANTINE_CAP_BYTES,
        }
    }
}

impl QuarantinePolicy {
    /// Computes the self-limiting vault quota: `min(10% of free space, max_cap_bytes)`.
    pub fn effective_cap_bytes(&self, drive_free_bytes: u64) -> u64 {
        let ten_percent = drive_free_bytes / 10;
        ten_percent.min(self.max_cap_bytes)
    }
}

/// Checks whether a normalized Windows path matches the hardcoded OS protection denylist
/// or a protected drive/system top-level root.
pub fn is_protected_path(path: &str) -> bool {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return true;
    }

    let mut normalized = trimmed.replace('/', "\\").to_ascii_lowercase();
    if let Some(stripped) = normalized.strip_prefix("\\\\?\\") {
        normalized = stripped.to_string();
    }

    let without_trailing = normalized.trim_end_matches('\\');

    // Block drive roots like `C:`, `C:\`, `D:\`.
    let bytes = without_trailing.as_bytes();
    if bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return true;
    }

    // Block exact top-level Windows roots like `C:\Windows`, `C:\Program Files`, `C:\Users`.
    if bytes.len() > 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let drive_rel = &without_trailing[2..];
        if PROTECTED_EXACT_ROOTS.contains(&drive_rel) {
            return true;
        }
    }

    PROTECTED_OS_SEGMENTS
        .iter()
        .any(|segment| normalized.contains(segment))
}

/// Permanently deletes a file or directory (bypasses Recycle Bin — frees disk space immediately)
/// AFTER enforcing the hardcoded OS/root denylist, symlink/junction escape check, and canonical
/// path re-verification. Never deletes protected OS locations or symlinks.
pub fn permanently_delete_confirmed(path: &std::path::Path) -> Result<u64, SafetyError> {
    let raw = path.to_string_lossy();
    if is_protected_path(&raw) {
        return Err(SafetyError::ProtectedPath(raw.into_owned()));
    }

    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| SafetyError::Io(format!("stat {}: {e}", path.display())))?;
    if meta.file_type().is_symlink() {
        return Err(SafetyError::SymlinkEscape(raw.into_owned()));
    }

    if let Ok(canon) = std::fs::canonicalize(path) {
        let canon_str = canon.to_string_lossy();
        if is_protected_path(&canon_str) {
            return Err(SafetyError::ProtectedPath(canon_str.into_owned()));
        }
    }

    let freed_bytes = if meta.is_file() {
        let len = meta.len();
        std::fs::remove_file(path)
            .map_err(|e| SafetyError::Io(format!("remove file {}: {e}", path.display())))?;
        len
    } else if meta.is_dir() {
        let keep_root = is_temp_container_dir(&raw);
        let (freed, removed_any) = remove_dir_best_effort(path, keep_root);
        if !keep_root && !removed_any && path.exists() {
            return Err(SafetyError::Io(format!(
                "all files in {} are locked or in use",
                path.display()
            )));
        }
        freed
    } else {
        0
    };

    Ok(freed_bytes)
}

/// Returns `true` for standard Windows Temp container directories whose *contents* should
/// be purged while keeping the empty directory itself intact for running apps.
fn is_temp_container_dir(raw: &str) -> bool {
    let lower = raw
        .trim_end_matches(['\\', '/'])
        .replace('/', "\\")
        .to_ascii_lowercase();
    lower.ends_with("\\windows\\temp") || lower.ends_with("\\appdata\\local\\temp")
}

/// Recursively deletes all unlocked files and subfolders under `dir` without following
/// symlinks/junctions, skipping any individual files currently locked by running processes.
/// Returns `(freed_bytes, removed_anything)`.
fn remove_dir_best_effort(dir: &std::path::Path, keep_root: bool) -> (u64, bool) {
    let mut freed = 0u64;
    let mut removed_any = false;
    let Ok(rd) = std::fs::read_dir(dir) else {
        return (0, false);
    };
    for entry in rd.flatten() {
        let p = entry.path();
        let Ok(m) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if m.file_type().is_symlink() {
            continue;
        }
        if m.is_dir() {
            let (sub_freed, sub_removed) = remove_dir_best_effort(&p, false);
            freed = freed.saturating_add(sub_freed);
            removed_any |= sub_removed;
        } else {
            let len = m.len();
            if remove_file_clearing_readonly(&p) {
                freed = freed.saturating_add(len);
                removed_any = true;
            }
        }
    }
    if !keep_root && std::fs::remove_dir(dir).is_ok() {
        removed_any = true;
    }
    (freed, removed_any)
}

/// Removes a file, clearing Windows `Read-Only` attribute and retrying if needed.
fn remove_file_clearing_readonly(path: &std::path::Path) -> bool {
    if std::fs::remove_file(path).is_ok() {
        return true;
    }
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        let mut perms = meta.permissions();
        if perms.readonly() {
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            let _ = std::fs::set_permissions(path, perms);
            return std::fs::remove_file(path).is_ok();
        }
    }
    false
}

/// Describes a running Windows process currently holding a file lock.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LockingProcess {
    pub pid: u32,
    pub app_name: String,
    pub closable: bool,
}

/// Identifies running apps/services holding open file locks inside `target` (file or directory)
/// using the native Windows Restart Manager API (`rstrtmgr.dll`).
#[cfg(windows)]
pub fn find_locking_processes(target: &std::path::Path) -> Vec<LockingProcess> {
    win_rm::find_locking_processes(target)
}

#[cfg(not(windows))]
pub fn find_locking_processes(_target: &std::path::Path) -> Vec<LockingProcess> {
    Vec::new()
}

#[cfg(windows)]
mod win_rm {
    use std::collections::HashMap;
    use std::os::windows::ffi::OsStrExt;
    use std::path::{Path, PathBuf};

    use super::LockingProcess;

    const ERROR_MORE_DATA: u32 = 234;
    const CCH_RM_SESSION_KEY: usize = 32;
    const RM_SERVICE: u32 = 3;
    const RM_EXPLORER: u32 = 4;
    const RM_CRITICAL: u32 = 1000;

    #[repr(C)]
    #[derive(Copy, Clone, Default)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    #[repr(C)]
    #[derive(Copy, Clone, Default)]
    struct RmUniqueProcess {
        dw_process_id: u32,
        process_start_time: FileTime,
    }

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct RmProcessInfo {
        process: RmUniqueProcess,
        str_app_name: [u16; 256],
        str_service_short_name: [u16; 64],
        application_type: u32,
        app_status: u32,
        ts_session_id: u32,
        b_restartable: i32,
    }

    impl Default for RmProcessInfo {
        fn default() -> Self {
            Self {
                process: RmUniqueProcess::default(),
                str_app_name: [0; 256],
                str_service_short_name: [0; 64],
                application_type: 0,
                app_status: 0,
                ts_session_id: 0,
                b_restartable: 0,
            }
        }
    }

    #[link(name = "rstrtmgr")]
    unsafe extern "system" {
        fn RmStartSession(
            p_session_handle: *mut u32,
            dw_session_flags: u32,
            str_session_key: *mut u16,
        ) -> u32;
        fn RmRegisterResources(
            dw_session_handle: u32,
            n_files: u32,
            rgs_file_names: *const *const u16,
            n_applications: u32,
            rg_applications: *const RmUniqueProcess,
            n_services: u32,
            rgs_service_names: *const *const u16,
        ) -> u32;
        fn RmGetList(
            dw_session_handle: u32,
            pn_proc_info_needed: *mut u32,
            pn_proc_info: *mut u32,
            rg_affected_apps: *mut RmProcessInfo,
            lpdw_reboot_reasons: *mut u32,
        ) -> u32;
        fn RmEndSession(dw_session_handle: u32) -> u32;
    }

    fn collect_sample_files(target: &Path, out: &mut Vec<PathBuf>, max_files: usize) {
        if out.len() >= max_files {
            return;
        }
        let Ok(m) = std::fs::symlink_metadata(target) else {
            return;
        };
        if m.file_type().is_symlink() {
            return;
        }
        if m.is_file() {
            out.push(target.to_path_buf());
            return;
        }
        if m.is_dir()
            && let Ok(rd) = std::fs::read_dir(target)
        {
            for entry in rd.flatten() {
                if out.len() >= max_files {
                    break;
                }
                collect_sample_files(&entry.path(), out, max_files);
            }
        }
    }

    fn utf16_to_string(buf: &[u16]) -> String {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len]).trim().to_string()
    }

    pub fn find_locking_processes(target: &Path) -> Vec<LockingProcess> {
        let mut files = Vec::new();
        collect_sample_files(target, &mut files, 96);
        if files.is_empty() {
            return Vec::new();
        }

        let wide_storage: Vec<Vec<u16>> = files
            .iter()
            .map(|p| p.as_os_str().encode_wide().chain(Some(0)).collect())
            .collect();
        let ptrs: Vec<*const u16> = wide_storage.iter().map(|v| v.as_ptr()).collect();

        let mut session: u32 = 0;
        let mut session_key = [0u16; CCH_RM_SESSION_KEY + 1];
        // SAFETY: standard Win32 Restart Manager session initialization.
        if unsafe { RmStartSession(&mut session, 0, session_key.as_mut_ptr()) } != 0 {
            return Vec::new();
        }

        let mut results: HashMap<u32, LockingProcess> = HashMap::new();
        let self_pid = std::process::id();

        // SAFETY: valid session handle and null-terminated UTF-16 path pointers.
        if unsafe {
            RmRegisterResources(
                session,
                ptrs.len() as u32,
                ptrs.as_ptr(),
                0,
                std::ptr::null(),
                0,
                std::ptr::null(),
            )
        } == 0
        {
            let mut needed: u32 = 0;
            let mut count: u32 = 0;
            let mut reason: u32 = 0;
            // SAFETY: querying required buffer size first.
            let rc = unsafe {
                RmGetList(
                    session,
                    &mut needed,
                    &mut count,
                    std::ptr::null_mut(),
                    &mut reason,
                )
            };
            if (rc == ERROR_MORE_DATA || rc == 0) && needed > 0 {
                let mut infos = vec![RmProcessInfo::default(); needed as usize];
                count = needed;
                // SAFETY: `infos` has `count` elements.
                if unsafe {
                    RmGetList(
                        session,
                        &mut needed,
                        &mut count,
                        infos.as_mut_ptr(),
                        &mut reason,
                    )
                } == 0
                {
                    for info in infos.into_iter().take(count as usize) {
                        let pid = info.process.dw_process_id;
                        if pid == 0 || pid == self_pid {
                            continue;
                        }
                        let name = utf16_to_string(&info.str_app_name);
                        if name.is_empty() {
                            continue;
                        }
                        let lower = name.to_ascii_lowercase();
                        let is_critical_name = lower.contains("windows explorer")
                            || lower.contains("dclutr")
                            || lower.contains("antimalware")
                            || lower.contains("defender")
                            || lower.contains("webview2")
                            || lower.contains("system");
                        let closable = !matches!(
                            info.application_type,
                            RM_SERVICE | RM_EXPLORER | RM_CRITICAL
                        ) && !is_critical_name;

                        results.entry(pid).or_insert(LockingProcess {
                            pid,
                            app_name: name,
                            closable,
                        });
                    }
                }
            }
        }

        // SAFETY: always close the Restart Manager session.
        unsafe {
            let _ = RmEndSession(session);
        }

        let mut list: Vec<LockingProcess> = results.into_values().collect();
        list.sort_by(|a, b| {
            b.closable
                .cmp(&a.closable)
                .then_with(|| a.app_name.cmp(&b.app_name))
        });
        list
    }
}

/// Classifies a path's baseline risk floor (protected paths always return [`RiskTier::Protected`]).
pub fn baseline_risk(path: &str, proposed: RiskTier) -> RiskTier {
    if is_protected_path(path) {
        RiskTier::Protected
    } else {
        proposed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_critical_windows_paths_and_roots() {
        assert!(is_protected_path(r"C:\"));
        assert!(is_protected_path(r"D:"));
        assert!(is_protected_path(r"C:\Windows"));
        assert!(is_protected_path(r"C:\Windows\"));
        assert!(is_protected_path(r"C:\Program Files"));
        assert!(is_protected_path(r"C:\Program Files (x86)"));
        assert!(is_protected_path(r"C:\Users"));
        assert!(is_protected_path(r"C:\ProgramData"));
        assert!(is_protected_path(r"C:\$Recycle.Bin\S-1-5-21"));
        assert!(is_protected_path(r"\\?\C:\Windows\System32\kernel32.dll"));
        assert!(is_protected_path(r"C:\Windows\WinSxS\amd64_foo"));
        assert!(is_protected_path(r"C:\pagefile.sys"));
        assert!(!is_protected_path(
            r"C:\Users\Alex\AppData\Local\Temp\foo.tmp"
        ));
        assert!(!is_protected_path(r"C:\Program Files\OldVideoEditor"));
        assert_eq!(
            baseline_risk(r"C:\Windows\System32\cmd.exe", RiskTier::Safe),
            RiskTier::Protected
        );
    }

    #[test]
    fn caps_quarantine_vault_to_ten_percent_or_ten_gib() {
        let policy = QuarantinePolicy::default();
        assert_eq!(
            policy.effective_cap_bytes(50 * 1024 * 1024 * 1024),
            5 * 1024 * 1024 * 1024
        );
        assert_eq!(
            policy.effective_cap_bytes(500 * 1024 * 1024 * 1024),
            MAX_QUARANTINE_CAP_BYTES
        );
    }

    #[test]
    fn quarantine_and_one_click_restore_round_trip() {
        let base = std::env::temp_dir().join(format!("dclutr_vault_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        let sample = base.join("stale_cache.tmp");
        std::fs::write(&sample, b"hello quarantine").unwrap();

        let vault = QuarantineVault::new(
            base.join("vault"),
            base.join("logs").join("cleanup-audit.jsonl"),
            QuarantinePolicy::default(),
        );

        let entry = vault
            .quarantine_item(
                &sample,
                "win.temp",
                "Test cache file",
                Some(14),
                100 * 1024 * 1024,
                Some("Windows Registry Editor Version 5.00\r\n"),
            )
            .expect("quarantine succeeded");

        assert!(!sample.exists());
        assert!(entry.has_reg_backup);
        assert_eq!(vault.list_entries().len(), 1);
        assert!(vault.audit_log_path().exists());

        // One-Click Restore puts the file right back!
        vault.restore_entry(&entry.id).expect("restore succeeded");
        assert!(sample.exists());
        assert_eq!(std::fs::read(&sample).unwrap(), b"hello quarantine");
        assert!(vault.list_entries().is_empty());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn permanent_delete_blocks_protected_paths_and_deletes_temp_files() {
        assert!(matches!(
            permanently_delete_confirmed(std::path::Path::new(r"C:\Windows\System32")),
            Err(SafetyError::ProtectedPath(_))
        ));
        assert!(matches!(
            permanently_delete_confirmed(std::path::Path::new(r"C:\")),
            Err(SafetyError::ProtectedPath(_))
        ));

        let tmp = std::env::temp_dir().join(format!("dclutr_perm_del_{}.tmp", std::process::id()));
        std::fs::write(&tmp, b"permanent delete test").unwrap();
        let freed = permanently_delete_confirmed(&tmp).expect("temp file deleted");
        assert_eq!(freed, 21);
        assert!(!tmp.exists());
    }

    #[test]
    fn quarantine_blocks_path_traversal_ids() {
        let base = std::env::temp_dir().join(format!("dclutr_trav_test_{}", std::process::id()));
        let vault = QuarantineVault::new(
            base.join("vault"),
            base.join("logs").join("cleanup-audit.jsonl"),
            QuarantinePolicy::default(),
        );
        assert!(matches!(
            vault.restore_entry("../escape"),
            Err(SafetyError::NotFound(_))
        ));
        assert!(matches!(
            vault.purge_entry("../escape"),
            Err(SafetyError::NotFound(_))
        ));
        assert!(matches!(
            vault.restore_entry(r"foo\bar"),
            Err(SafetyError::NotFound(_))
        ));
        assert!(matches!(
            vault.purge_entry("a/b"),
            Err(SafetyError::NotFound(_))
        ));
        let _ = std::fs::remove_dir_all(&base);
    }
}
