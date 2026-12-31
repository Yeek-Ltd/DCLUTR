//! Clean App Uninstaller: Win32/MSI/Inno/NSIS registry enumeration, unlisted/portable app
//! discovery, true `$MFT` footprint calculation, explainable leftover scanning with
//! [`MatchProvenance`], and Windows Registry Editor 5.00 (`.reg`) backup generation.

use std::collections::HashSet;

use dclutr_core::{Confidence, FileTree, MatchProvenance, NodeId};

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum AppSource {
    Win32,
    MsixStore,
    UnlistedPortable,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum LeftoverKind {
    Folder,
    File,
    Shortcut,
    RegistryKey,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InstalledApp {
    pub id: String,
    pub name: String,
    pub publisher: Option<String>,
    pub version: Option<String>,
    pub install_location: Option<String>,
    pub uninstall_string: Option<String>,
    pub display_icon: Option<String>,
    pub source: AppSource,
    pub mft_true_bytes: u64,
    pub protected: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppLeftover {
    pub kind: LeftoverKind,
    pub location: String,
    pub allocated_bytes: u64,
    pub provenance: MatchProvenance,
}

/// Returns `true` if an app entry is a critical OS component, security tool, or driver
/// that DCLUTR refuses to uninstall.
pub fn is_protected_app(name: &str, publisher: Option<&str>) -> bool {
    let n = name.to_ascii_lowercase();
    let p = publisher.unwrap_or("").to_ascii_lowercase();
    n.contains("windows defender")
        || n.contains("microsoft visual c++")
        || n.contains("windows software development kit")
        || n.contains("update for microsoft windows")
        || n.contains("security update")
        || n.contains("graphics driver")
        || n.contains("chipset")
        || (p.contains("microsoft") && n.contains("windows"))
}

/// Generates a valid Windows Registry Editor Version 5.00 (`.reg`) backup snapshot for Quarantine.
pub fn format_reg_backup(key_path: &str, string_values: &[(&str, &str)]) -> String {
    let mut out = String::from("Windows Registry Editor Version 5.00\r\n\r\n");
    out.push_str(&format!("[{key_path}]\r\n"));
    for (name, val) in string_values {
        let escaped = val.replace('\\', "\\\\").replace('"', "\\\"");
        out.push_str(&format!("\"{name}\"=\"{escaped}\"\r\n"));
    }
    out
}

/// Discovers unregistered / portable apps & games inside a scanned [`FileTree`] by locating
/// multi-MB directories containing local `uninstall.exe` / `unins000.exe` not in `known_install_dirs`.
pub fn discover_unlisted_portable_apps(
    tree: &FileTree,
    known_apps: &[InstalledApp],
    min_bytes: u64,
) -> Vec<InstalledApp> {
    let known_dirs: HashSet<String> = known_apps
        .iter()
        .filter_map(|a| a.install_location.as_ref())
        .map(|s| s.trim_end_matches(['\\', '/']).to_ascii_lowercase())
        .collect();

    let mut found = Vec::new();
    let mut seen_parents = HashSet::new();

    for (idx, node) in tree.nodes().iter().enumerate() {
        if node.is_dir() {
            continue;
        }
        let id = NodeId(idx as u32);
        let Some(name) = tree.node_name(id) else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        let is_local_uninst = lower == "uninstall.exe"
            || lower == "uninst.exe"
            || (lower.starts_with("unins") && lower.ends_with(".exe"));
        if !is_local_uninst || !seen_parents.insert(node.parent) {
            continue;
        }

        let Some(parent_node) = tree.node(node.parent) else {
            continue;
        };
        if parent_node.allocated_size < min_bytes {
            continue;
        }
        let dir_path = tree.full_path(node.parent);
        let norm = dir_path.trim_end_matches(['\\', '/']).to_ascii_lowercase();
        if known_dirs.contains(&norm) || norm.contains("\\windows\\") {
            continue;
        }

        let folder_name = tree
            .node_name(node.parent)
            .unwrap_or("Portable App")
            .to_string();
        found.push(InstalledApp {
            id: format!("portable:{norm}"),
            name: folder_name,
            publisher: Some("Unlisted / Portable Folder".into()),
            version: None,
            install_location: Some(dir_path),
            uninstall_string: Some(tree.full_path(id)),
            display_icon: None,
            source: AppSource::UnlistedPortable,
            mft_true_bytes: parent_node.allocated_size,
            protected: false,
        });
    }

    found.sort_unstable_by_key(|a| std::cmp::Reverse(a.mft_true_bytes));
    found
}

/// Scans a [`FileTree`] for explainable leftovers matching `app` (install folder + AppData folders).
pub fn scan_app_leftovers(app: &InstalledApp, tree: &FileTree) -> Vec<AppLeftover> {
    let mut leftovers = Vec::new();
    let app_tok = app.name.to_ascii_lowercase();
    if app_tok.len() < 3 {
        return leftovers;
    }

    for (idx, node) in tree.nodes().iter().enumerate() {
        if !node.is_dir() || node.allocated_size == 0 {
            continue;
        }
        let id = NodeId(idx as u32);
        let Some(name) = tree.node_name(id) else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        if lower == app_tok {
            let path = tree.full_path(id);
            let p_lower = path.to_ascii_lowercase();
            if p_lower.contains("\\appdata\\") || p_lower.contains("\\programdata\\") {
                leftovers.push(AppLeftover {
                    kind: LeftoverKind::Folder,
                    location: path,
                    allocated_bytes: node.allocated_size,
                    provenance: MatchProvenance {
                        rule_id: "uninst.leftover.exact_name".into(),
                        confidence: Confidence::High,
                        summary: format!(
                            "Exact app folder match for '{}' under AppData/ProgramData",
                            app.name
                        ),
                        signals: vec![format!("Folder name '{name}' matches '{}'", app.name)],
                    },
                });
            }
        }
    }

    leftovers.sort_unstable_by_key(|l| std::cmp::Reverse(l.allocated_bytes));
    leftovers
}

/// Enumerates installed Win32 applications from Windows `Uninstall` registry keys (read-only).
#[cfg(windows)]
pub fn enumerate_installed_win32_apps() -> Vec<InstalledApp> {
    win_reg::enumerate_uninstall_keys()
}

#[cfg(not(windows))]
pub fn enumerate_installed_win32_apps() -> Vec<InstalledApp> {
    Vec::new()
}

#[cfg(windows)]
mod win_reg {
    use super::{AppSource, InstalledApp, is_protected_app};
    use std::collections::HashSet;
    use std::ffi::{OsStr, OsString};
    use std::os::windows::ffi::{OsStrExt, OsStringExt};

    type HKey = isize;
    const HKEY_CURRENT_USER: HKey = -2147483647; // 0x80000001
    const HKEY_LOCAL_MACHINE: HKey = -2147483646; // 0x80000002
    const KEY_READ: u32 = 0x0002_0019;
    const REG_SZ: u32 = 1;
    const REG_EXPAND_SZ: u32 = 2;
    const REG_DWORD: u32 = 4;

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn RegOpenKeyExW(
            hkey: HKey,
            lp_sub_key: *const u16,
            ul_options: u32,
            sam_desired: u32,
            phk_result: *mut HKey,
        ) -> i32;

        fn RegEnumKeyExW(
            hkey: HKey,
            dw_index: u32,
            lp_name: *mut u16,
            lpcch_name: *mut u32,
            lp_reserved: *mut u32,
            lp_class: *mut u16,
            lpcch_class: *mut u32,
            lpft_last_write_time: *mut u8,
        ) -> i32;

        fn RegQueryValueExW(
            hkey: HKey,
            lp_value_name: *const u16,
            lp_reserved: *mut u32,
            lp_type: *mut u32,
            lp_data: *mut u8,
            lpcb_data: *mut u32,
        ) -> i32;

        fn RegCloseKey(hkey: HKey) -> i32;
    }

    fn wide(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn query_string(hkey: HKey, value: &str) -> Option<String> {
        let name_w = wide(value);
        let mut val_type = 0u32;
        let mut byte_len = 0u32;
        // SAFETY: read-only size query on valid open registry key.
        let r1 = unsafe {
            RegQueryValueExW(
                hkey,
                name_w.as_ptr(),
                std::ptr::null_mut(),
                &mut val_type,
                std::ptr::null_mut(),
                &mut byte_len,
            )
        };
        if r1 != 0 || byte_len < 2 || (val_type != REG_SZ && val_type != REG_EXPAND_SZ) {
            return None;
        }
        let mut buf = vec![0u16; (byte_len as usize).div_ceil(2)];
        // SAFETY: reading string value into appropriately sized UTF-16 buffer.
        let r2 = unsafe {
            RegQueryValueExW(
                hkey,
                name_w.as_ptr(),
                std::ptr::null_mut(),
                &mut val_type,
                buf.as_mut_ptr().cast::<u8>(),
                &mut byte_len,
            )
        };
        if r2 != 0 {
            return None;
        }
        let nul = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        let s = OsString::from_wide(&buf[..nul])
            .to_string_lossy()
            .trim()
            .to_string();
        if s.is_empty() { None } else { Some(s) }
    }

    fn query_dword(hkey: HKey, value: &str) -> Option<u32> {
        let name_w = wide(value);
        let mut val_type = 0u32;
        let mut data = 0u32;
        let mut byte_len = 4u32;
        // SAFETY: reading 4-byte REG_DWORD into local u32.
        let r = unsafe {
            RegQueryValueExW(
                hkey,
                name_w.as_ptr(),
                std::ptr::null_mut(),
                &mut val_type,
                (&raw mut data).cast::<u8>(),
                &mut byte_len,
            )
        };
        if r == 0 && val_type == REG_DWORD {
            Some(data)
        } else {
            None
        }
    }

    pub fn enumerate_uninstall_keys() -> Vec<InstalledApp> {
        let roots = [
            (
                HKEY_LOCAL_MACHINE,
                r"Software\Microsoft\Windows\CurrentVersion\Uninstall",
            ),
            (
                HKEY_LOCAL_MACHINE,
                r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
            ),
            (
                HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Uninstall",
            ),
        ];

        let mut apps = Vec::new();
        let mut seen = HashSet::new();

        for (hive, subkey) in roots {
            let mut root_key: HKey = 0;
            let sub_w = wide(subkey);
            // SAFETY: read-only open of standard Windows Uninstall key.
            if unsafe { RegOpenKeyExW(hive, sub_w.as_ptr(), 0, KEY_READ, &mut root_key) } != 0 {
                continue;
            }

            let mut idx = 0u32;
            let mut name_buf = [0u16; 256];
            loop {
                let mut name_len = name_buf.len() as u32;
                // SAFETY: enumerating child subkey names under open `root_key`.
                let rc = unsafe {
                    RegEnumKeyExW(
                        root_key,
                        idx,
                        name_buf.as_mut_ptr(),
                        &mut name_len,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    )
                };
                if rc != 0 {
                    break;
                }
                idx += 1;

                let child_name = OsString::from_wide(&name_buf[..name_len as usize])
                    .to_string_lossy()
                    .into_owned();
                let child_w = wide(&child_name);
                let mut child_key: HKey = 0;
                // SAFETY: opening enumerated child subkey read-only.
                if unsafe { RegOpenKeyExW(root_key, child_w.as_ptr(), 0, KEY_READ, &mut child_key) }
                    != 0
                {
                    continue;
                }

                // Skip hidden Windows SystemComponent entries
                let is_sys_comp = query_dword(child_key, "SystemComponent").unwrap_or(0) == 1;
                if !is_sys_comp && let Some(display_name) = query_string(child_key, "DisplayName") {
                    let dedup_key = display_name.to_ascii_lowercase();
                    if seen.insert(dedup_key) {
                        let publisher = query_string(child_key, "Publisher");
                        let version = query_string(child_key, "DisplayVersion");
                        let install_location = query_string(child_key, "InstallLocation");
                        let uninstall_string = query_string(child_key, "UninstallString");
                        let display_icon = query_string(child_key, "DisplayIcon");
                        let est_kb =
                            u64::from(query_dword(child_key, "EstimatedSize").unwrap_or(0));
                        let mut true_bytes = est_kb * 1024;
                        if true_bytes == 0
                            && let Some(ref loc) = install_location
                        {
                            true_bytes = estimate_install_dir_bytes(loc);
                        }
                        let protected = is_protected_app(&display_name, publisher.as_deref());

                        apps.push(InstalledApp {
                            id: child_name,
                            name: display_name,
                            publisher,
                            version,
                            install_location,
                            uninstall_string,
                            display_icon,
                            source: AppSource::Win32,
                            mft_true_bytes: true_bytes,
                            protected,
                        });
                    }
                }

                // SAFETY: closing opened child key.
                unsafe {
                    RegCloseKey(child_key);
                }
            }

            // SAFETY: closing opened root key.
            unsafe {
                RegCloseKey(root_key);
            }
        }

        apps.sort_unstable_by_key(|a| std::cmp::Reverse(a.mft_true_bytes));
        apps
    }

    fn estimate_install_dir_bytes(raw_path: &str) -> u64 {
        use std::path::Path;

        let trimmed = raw_path
            .trim()
            .trim_matches('"')
            .trim_end_matches(['\\', '/']);
        if trimmed.is_empty() {
            return 0;
        }
        let lower = trimmed.replace('/', "\\").to_ascii_lowercase();
        if lower.len() <= 2 && lower.ends_with(':') {
            return 0;
        }
        if lower.len() > 2 && lower.as_bytes()[1] == b':' {
            let rel = &lower[2..];
            if matches!(
                rel,
                "\\windows"
                    | "\\program files"
                    | "\\program files (x86)"
                    | "\\users"
                    | "\\programdata"
            ) {
                return 0;
            }
        }
        let path = Path::new(trimmed);
        if !path.is_dir() {
            return 0;
        }
        let mut remaining = 500usize;
        dir_bytes_capped(path, 3, &mut remaining)
    }

    fn dir_bytes_capped(dir: &std::path::Path, depth: u8, remaining: &mut usize) -> u64 {
        if depth == 0 || *remaining == 0 {
            return 0;
        }
        let Ok(rd) = std::fs::read_dir(dir) else {
            return 0;
        };
        let mut sum = 0u64;
        for entry in rd.flatten() {
            if *remaining == 0 {
                break;
            }
            let p = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                sum = sum.saturating_add(dir_bytes_capped(&p, depth - 1, remaining));
            } else {
                *remaining = remaining.saturating_sub(1);
                sum = sum.saturating_add(meta.len());
            }
        }
        sum
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protects_critical_os_components_and_formats_reg_backup() {
        assert!(is_protected_app(
            "Windows Defender Firewall",
            Some("Microsoft")
        ));
        assert!(is_protected_app(
            "Microsoft Visual C++ 2022 Redistributable",
            Some("Microsoft")
        ));
        assert!(!is_protected_app(
            "Old Video Editor Pro",
            Some("Legacy Media Corp")
        ));

        let reg = format_reg_backup(
            r"HKEY_CURRENT_USER\Software\LegacyMedia",
            &[("InstallDir", r"C:\Program Files\OldVideoEditor")],
        );
        assert!(reg.starts_with("Windows Registry Editor Version 5.00"));
        assert!(reg.contains(r#""InstallDir"="C:\\Program Files\\OldVideoEditor""#));
    }
}
