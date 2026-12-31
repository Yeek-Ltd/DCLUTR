//! Safe Windows OS integration wrappers: OS build detection (`RtlGetVersion`), DWM Mica/Acrylic
//! fallback, taskbar progress, Accessibility preference listeners, and read-only S.M.A.R.T. health.

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum WindowsGeneration {
    Windows11,
    Windows10,
    Unsupported,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum BackdropPreference {
    Mica,
    MicaAlt,
    Acrylic,
    Solid,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum SmartHealthStatus {
    Optimal,
    Caution,
    Unknown,
}

/// Standard, transparent Windows startup registration mechanisms (never hidden services/tasks).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum StartupRegistrationKind {
    /// Per-user `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\DCLUTR` (visible in Task Manager & Windows Settings).
    HkcuRunKey,
    /// MSIX packaged `Windows.ApplicationModel.StartupTask` (visible in Windows Settings -> Apps -> Startup).
    MsixStartupTask,
}

/// User-controlled background & startup preferences. Both are strictly OFF by default and
/// transparently surfaced in Settings, the System Tray menu, and Windows Startup Apps.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct BackgroundBehaviorConfig {
    /// When `true`, clicking Close minimizes DCLUTR to the Windows System Tray with a clear notification.
    pub close_to_tray: bool,
    /// When `true`, registers DCLUTR via standard Windows Startup (one-click reversible in-app or in Windows Settings).
    pub start_on_windows_startup: bool,
    /// When `true` alongside `start_on_windows_startup`, launches quietly to the tray on sign-in.
    pub start_minimized_to_tray: bool,
    /// Registration mechanism used for startup transparency display.
    pub startup_mechanism: StartupRegistrationKind,
}

impl Default for BackgroundBehaviorConfig {
    fn default() -> Self {
        Self {
            close_to_tray: false,
            start_on_windows_startup: false,
            start_minimized_to_tray: false,
            startup_mechanism: StartupRegistrationKind::HkcuRunKey,
        }
    }
}

/// Standard Windows URI that opens Settings -> Apps -> Startup directly.
pub const WINDOWS_STARTUP_SETTINGS_URI: &str = "ms-settings:startupapps";

/// Per-user registry path for transparent unpackaged startup registration.
pub const HKCU_RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
pub const HKCU_RUN_VALUE_NAME: &str = "DCLUTR";

/// Reads whether `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\DCLUTR` is currently registered.
#[cfg(windows)]
pub fn is_windows_startup_enabled() -> bool {
    win_startup::is_hkcu_run_registered()
}

#[cfg(not(windows))]
pub fn is_windows_startup_enabled() -> bool {
    false
}

/// Transparently enables or removes `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\DCLUTR`
/// (current user only — no Admin required, visible in Task Manager & Windows Settings -> Apps -> Startup).
#[cfg(windows)]
pub fn set_windows_startup(enable: bool, exe_path: Option<&str>) -> Result<(), String> {
    win_startup::set_hkcu_run(enable, exe_path)
}

#[cfg(not(windows))]
pub fn set_windows_startup(_enable: bool, _exe_path: Option<&str>) -> Result<(), String> {
    Err("Windows startup registration requires Windows".into())
}

#[cfg(windows)]
mod win_startup {
    use super::{HKCU_RUN_SUBKEY, HKCU_RUN_VALUE_NAME};
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    type HKey = isize;
    const HKEY_CURRENT_USER: HKey = -2147483647;
    const KEY_READ: u32 = 0x0002_0019;
    const KEY_SET_VALUE: u32 = 0x0002;
    const REG_SZ: u32 = 1;
    const ERROR_FILE_NOT_FOUND: i32 = 2;

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn RegOpenKeyExW(
            hkey: HKey,
            lp_sub_key: *const u16,
            ul_options: u32,
            sam_desired: u32,
            phk_result: *mut HKey,
        ) -> i32;
        fn RegQueryValueExW(
            hkey: HKey,
            lp_value_name: *const u16,
            lp_reserved: *mut u32,
            lp_type: *mut u32,
            lp_data: *mut u8,
            lpcb_data: *mut u32,
        ) -> i32;
        fn RegSetValueExW(
            hkey: HKey,
            lp_value_name: *const u16,
            reserved: u32,
            dw_type: u32,
            lp_data: *const u8,
            cb_data: u32,
        ) -> i32;
        fn RegDeleteValueW(hkey: HKey, lp_value_name: *const u16) -> i32;
        fn RegCloseKey(hkey: HKey) -> i32;
    }

    fn wide(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    pub fn is_hkcu_run_registered() -> bool {
        let mut hkey: HKey = 0;
        let sub_w = wide(HKCU_RUN_SUBKEY);
        // SAFETY: read-only open of HKCU\...\Run.
        if unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, sub_w.as_ptr(), 0, KEY_READ, &mut hkey) } != 0
        {
            return false;
        }
        let val_w = wide(HKCU_RUN_VALUE_NAME);
        let mut val_type = 0u32;
        let mut len = 0u32;
        // SAFETY: checking existence of DCLUTR startup value.
        let rc = unsafe {
            RegQueryValueExW(
                hkey,
                val_w.as_ptr(),
                std::ptr::null_mut(),
                &mut val_type,
                std::ptr::null_mut(),
                &mut len,
            )
        };
        // SAFETY: closing opened registry handle.
        unsafe {
            RegCloseKey(hkey);
        }
        rc == 0 && len > 2
    }

    pub fn set_hkcu_run(enable: bool, exe_path: Option<&str>) -> Result<(), String> {
        let mut hkey: HKey = 0;
        let sub_w = wide(HKCU_RUN_SUBKEY);
        // SAFETY: opening current-user Run key to update DCLUTR startup entry.
        let open_rc = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                sub_w.as_ptr(),
                0,
                KEY_SET_VALUE,
                &mut hkey,
            )
        };
        if open_rc != 0 {
            return Err(format!("RegOpenKeyExW failed ({open_rc})"));
        }

        let val_w = wide(HKCU_RUN_VALUE_NAME);
        let result = if enable {
            let cmd = match exe_path {
                Some(p) if !p.trim().is_empty() => format!("\"{p}\""),
                _ => {
                    let current =
                        std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
                    format!("\"{}\"", current.display())
                }
            };
            let data_w = wide(&cmd);
            let byte_len = (data_w.len() * 2) as u32;
            // SAFETY: writing null-terminated UTF-16 REG_SZ value.
            let rc = unsafe {
                RegSetValueExW(
                    hkey,
                    val_w.as_ptr(),
                    0,
                    REG_SZ,
                    data_w.as_ptr().cast::<u8>(),
                    byte_len,
                )
            };
            if rc == 0 {
                Ok(())
            } else {
                Err(format!("RegSetValueExW failed ({rc})"))
            }
        } else {
            // SAFETY: deleting DCLUTR startup value under HKCU\...\Run.
            let rc = unsafe { RegDeleteValueW(hkey, val_w.as_ptr()) };
            if rc == 0 || rc == ERROR_FILE_NOT_FOUND {
                Ok(())
            } else {
                Err(format!("RegDeleteValueW failed ({rc})"))
            }
        };

        // SAFETY: closing opened registry handle.
        unsafe {
            RegCloseKey(hkey);
        }
        result
    }
}

/// Maps Windows build number (`RtlGetVersion`) to supported generation (Win10 1809 = 17763, Win11 = 22000).
pub fn classify_windows_build(build_number: u32) -> WindowsGeneration {
    if build_number >= 22000 {
        WindowsGeneration::Windows11
    } else if build_number >= 17763 {
        WindowsGeneration::Windows10
    } else {
        WindowsGeneration::Unsupported
    }
}

/// Selects native backdrop style for Windows 11 with graceful Windows 10 fallback.
pub fn recommended_backdrop(generation: WindowsGeneration) -> BackdropPreference {
    match generation {
        WindowsGeneration::Windows11 => BackdropPreference::Mica,
        WindowsGeneration::Windows10 => BackdropPreference::Acrylic,
        WindowsGeneration::Unsupported => BackdropPreference::Solid,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selects_mica_on_win11_and_acrylic_on_win10() {
        assert_eq!(classify_windows_build(26200), WindowsGeneration::Windows11);
        assert_eq!(classify_windows_build(19045), WindowsGeneration::Windows10);
        assert_eq!(
            recommended_backdrop(WindowsGeneration::Windows11),
            BackdropPreference::Mica
        );
        assert_eq!(
            recommended_backdrop(WindowsGeneration::Windows10),
            BackdropPreference::Acrylic
        );
    }

    #[test]
    fn tray_and_startup_options_are_opt_in_by_default() {
        let cfg = BackgroundBehaviorConfig::default();
        assert!(!cfg.close_to_tray);
        assert!(!cfg.start_on_windows_startup);
        assert!(!cfg.start_minimized_to_tray);
        assert_eq!(cfg.startup_mechanism, StartupRegistrationKind::HkcuRunKey);
    }
}
