//! Windows Recycle Bin deletion via `shell32.dll` (`SHFileOperationW` with `FOF_ALLOWUNDO`),
//! strictly gated behind `is_protected_path` and symlink/TOCTOU checks.

#![cfg(windows)]

use std::ffi::{OsStr, c_void};
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;

use crate::{SafetyError, is_protected_path};

const FO_DELETE: u32 = 0x0003;
const FOF_SILENT: u16 = 0x0004;
const FOF_NOCONFIRMATION: u16 = 0x0010;
const FOF_ALLOWUNDO: u16 = 0x0040;
const FOF_NOERRORUI: u16 = 0x0400;

#[repr(C)]
struct ShFileOpStructW {
    hwnd: *mut c_void,
    w_func: u32,
    p_from: *const u16,
    p_to: *const u16,
    f_flags: u16,
    f_any_operations_aborted: i32,
    h_name_mappings: *mut c_void,
    lpsz_progress_title: *const u16,
}

#[link(name = "shell32")]
unsafe extern "system" {
    fn SHFileOperationW(lp_file_op: *mut ShFileOpStructW) -> i32;
}

/// Sends `path` to the Windows Recycle Bin (`FOF_ALLOWUNDO`) after verifying denylist & symlink safety.
pub fn send_to_recycle_bin(path: &Path) -> Result<(), SafetyError> {
    let raw = path.to_string_lossy();
    if is_protected_path(&raw) {
        return Err(SafetyError::ProtectedPath(raw.into_owned()));
    }
    let meta = fs::symlink_metadata(path)
        .map_err(|e| SafetyError::Io(format!("stat {}: {e}", path.display())))?;
    if meta.file_type().is_symlink() {
        return Err(SafetyError::SymlinkEscape(raw.into_owned()));
    }

    // SHFileOperationW requires a double-null-terminated UTF-16 string.
    let mut wide: Vec<u16> = OsStr::new(path).encode_wide().collect();
    wide.push(0);
    wide.push(0);

    let mut op = ShFileOpStructW {
        hwnd: std::ptr::null_mut(),
        w_func: FO_DELETE,
        p_from: wide.as_ptr(),
        p_to: std::ptr::null(),
        f_flags: FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_SILENT,
        f_any_operations_aborted: 0,
        h_name_mappings: std::ptr::null_mut(),
        lpsz_progress_title: std::ptr::null(),
    };

    // SAFETY: valid double-null-terminated UTF-16 buffer and valid repr(C) SHFILEOPSTRUCTW.
    let code = unsafe { SHFileOperationW(&mut op) };
    if code == 0 && op.f_any_operations_aborted == 0 {
        Ok(())
    } else {
        Err(SafetyError::Io(format!(
            "SHFileOperationW failed with code {code}"
        )))
    }
}
