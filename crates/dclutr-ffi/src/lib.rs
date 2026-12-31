//! C-ABI FFI boundary compiling the Rust engine into `dclutr_core.dll` for `apps/Dclutr.Desktop`
//! (WinUI 3 / C# NativeAOT via `[LibraryImport]` restricted to `ApplicationDirectory`).
//!
//! Only small `#[repr(C)]` viewport structs and UTF-8 slices cross the boundary — the full
//! 1M-node arena stays inside Rust memory for zero-copy paging and ~30-50 MB UI RAM.

use std::ffi::CStr;
use std::os::raw::c_char;
use std::path::Path;

use dclutr_cleaner::{
    CleanupCandidate, empty_recycle_bin_all_drives, scan_pc_clutter, scan_pc_clutter_ex,
};
use dclutr_core::{
    DCLUTR_ABI_VERSION, FileTree, NodeId, ReportExportOptions, export_html, export_json,
    search_fuzzy,
};
use dclutr_dedup::{DedupConfig, DuplicateGroup, find_duplicates};
use dclutr_inspect::{InspectLimits, inspect_file};
use dclutr_safety::{QuarantineEntry, QuarantinePolicy, QuarantineVault, is_protected_path};
use dclutr_scanner::{ScanMode, scan_path};
use dclutr_uninstaller::{InstalledApp, enumerate_installed_win32_apps};
use dclutr_win::{is_windows_startup_enabled, set_windows_startup};

/// Opaque session owning the active scanned [`FileTree`] and cached workspace views.
pub struct DclutrSession {
    tree: Option<FileTree>,
    last_elapsed_ms: f64,
    last_mode_code: u32,
    cleanup_candidates: Vec<CleanupCandidate>,
    installed_apps: Vec<InstalledApp>,
    duplicates: Vec<DuplicateGroup>,
    quarantine_entries: Vec<QuarantineEntry>,
}

/// Flat C-ABI summary returned after scanning a drive or folder.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct FfiRootSummary {
    pub node_count: u64,
    pub file_count: u64,
    pub dir_count: u64,
    pub allocated_bytes: u64,
    pub logical_bytes: u64,
    pub elapsed_ms: f64,
    /// `1` = Direct NTFS `$MFT`, `2` = Parallel Win32.
    pub engine_mode: u32,
}

/// Flat C-ABI row returned for virtualized TreeGrid / Strata viewport paging.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct FfiChildRow {
    pub node_id: u32,
    pub allocated_bytes: u64,
    pub logical_bytes: u64,
    pub descendant_files: u32,
    pub flags: u16,
    pub name_len: u16,
}

/// Helper to copy a Rust UTF-8 string into a caller-provided C buffer.
unsafe fn copy_str_to_buf(s: &str, buf: *mut u8, buf_len: u32) -> i32 {
    if buf.is_null() || buf_len == 0 {
        return 0;
    }
    let n = s.len().min(buf_len as usize);
    // SAFETY: caller provides writable `buf` of at least `buf_len` bytes.
    unsafe {
        std::ptr::copy_nonoverlapping(s.as_ptr(), buf, n);
    }
    n as i32
}

/// Returns the native `dclutr_core.dll` C-ABI version.
#[unsafe(no_mangle)]
pub extern "C" fn dclutr_abi_version() -> u32 {
    DCLUTR_ABI_VERSION
}

/// Computes the effective Quarantine Vault byte cap for a drive's free space.
#[unsafe(no_mangle)]
pub extern "C" fn dclutr_quarantine_cap_bytes(drive_free_bytes: u64) -> u64 {
    QuarantinePolicy::default().effective_cap_bytes(drive_free_bytes)
}

/// Returns whether DCLUTR is currently registered in `HKCU\...\Run\DCLUTR`.
#[unsafe(no_mangle)]
pub extern "C" fn dclutr_get_windows_startup() -> bool {
    is_windows_startup_enabled()
}

/// Enables or disables transparent `HKCU\...\Run\DCLUTR` startup registration. Returns `0` on success.
///
/// # Safety
/// `exe_path_utf8` may be null (uses current executable) or a valid null-terminated UTF-8 C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dclutr_set_windows_startup(
    enable: bool,
    exe_path_utf8: *const c_char,
) -> i32 {
    let exe_str = if exe_path_utf8.is_null() {
        None
    } else {
        // SAFETY: caller guarantees valid null-terminated C string when non-null.
        unsafe { CStr::from_ptr(exe_path_utf8) }.to_str().ok()
    };
    if set_windows_startup(enable, exe_str).is_ok() {
        0
    } else {
        -1
    }
}

/// Checks whether a UTF-8 path is unconditionally blocked by `dclutr-safety`.
///
/// # Safety
/// `path_utf8` must be a valid null-terminated UTF-8 C string (or null, which returns `true`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dclutr_is_protected_path(path_utf8: *const c_char) -> bool {
    if path_utf8.is_null() {
        return true;
    }
    // SAFETY: caller guarantees valid null-terminated string.
    let Ok(s) = unsafe { CStr::from_ptr(path_utf8) }.to_str() else {
        return true;
    };
    is_protected_path(s)
}

/// Allocates a new opaque [`DclutrSession`] owned by the caller (free with [`dclutr_session_free`]).
#[unsafe(no_mangle)]
pub extern "C" fn dclutr_session_new() -> *mut DclutrSession {
    Box::into_raw(Box::new(DclutrSession {
        tree: None,
        last_elapsed_ms: 0.0,
        last_mode_code: 0,
        cleanup_candidates: Vec::new(),
        installed_apps: Vec::new(),
        duplicates: Vec::new(),
        quarantine_entries: Vec::new(),
    }))
}

/// Frees a [`DclutrSession`] allocated by [`dclutr_session_new`].
///
/// # Safety
/// `session` must be null or a valid pointer previously returned by [`dclutr_session_new`]
/// that has not yet been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dclutr_session_free(session: *mut DclutrSession) {
    if !session.is_null() {
        // SAFETY: reconstructing Box from pointer previously returned by Box::into_raw.
        let _ = unsafe { Box::from_raw(session) };
    }
}

/// Scans `path_utf8` into `session` (`mode`: `0 = Auto`, `1 = MftDirect`, `2 = Win32Parallel`).
/// Returns `0` on success, non-zero on error.
///
/// # Safety
/// `session` must be a valid mutable pointer; `path_utf8` must be a valid null-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dclutr_scan_path(
    session: *mut DclutrSession,
    path_utf8: *const c_char,
    mode: u32,
) -> i32 {
    if session.is_null() || path_utf8.is_null() {
        return -1;
    }
    // SAFETY: pointers validated non-null and owned/valid per caller contract.
    let sess = unsafe { &mut *session };
    let Ok(path_str) = unsafe { CStr::from_ptr(path_utf8) }.to_str() else {
        return -2;
    };
    let scan_mode = match mode {
        1 => ScanMode::MftDirect,
        2 => ScanMode::Win32Parallel,
        _ => ScanMode::Auto,
    };
    // Free any previous scan tree immediately so two full trees are never alive at once.
    sess.tree = None;
    sess.duplicates.clear();
    match scan_path(Path::new(path_str), scan_mode) {
        Ok(res) => {
            sess.last_elapsed_ms = res.summary.elapsed.as_secs_f64() * 1000.0;
            sess.last_mode_code = match res.summary.mode {
                ScanMode::MftDirect => 1,
                _ => 2,
            };
            sess.cleanup_candidates = scan_pc_clutter(Some(&res.tree));
            sess.duplicates.clear();
            sess.tree = Some(res.tree);
            0
        }
        Err(_) => -3,
    }
}

/// Populates `out_summary` with root totals from the active scan. Returns `0` on success.
///
/// # Safety
/// `session` and `out_summary` must be valid non-null pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dclutr_root_summary(
    session: *const DclutrSession,
    out_summary: *mut FfiRootSummary,
) -> i32 {
    if session.is_null() || out_summary.is_null() {
        return -1;
    }
    // SAFETY: validated non-null pointers.
    let sess = unsafe { &*session };
    let Some(tree) = sess.tree.as_ref() else {
        return -2;
    };
    let root = NodeId(0);
    let Some(rn) = tree.node(root) else {
        return -2;
    };
    // SAFETY: caller provides writable FfiRootSummary.
    unsafe {
        *out_summary = FfiRootSummary {
            node_count: tree.len() as u64,
            file_count: u64::from(tree.descendant_file_count(root)),
            dir_count: u64::from(tree.descendant_dir_count(root)),
            allocated_bytes: rn.allocated_size,
            logical_bytes: rn.logical_size,
            elapsed_ms: sess.last_elapsed_ms,
            engine_mode: sess.last_mode_code,
        };
    }
    0
}

/// Returns the number of direct children under `parent_node_id` (already sorted largest-first).
///
/// # Safety
/// `session` must be null or a valid pointer to [`DclutrSession`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dclutr_children_count(
    session: *const DclutrSession,
    parent_node_id: u32,
) -> u32 {
    if session.is_null() {
        return 0;
    }
    // SAFETY: validated non-null pointer.
    let sess = unsafe { &*session };
    sess.tree
        .as_ref()
        .map(|t| t.children_of(NodeId(parent_node_id)).len() as u32)
        .unwrap_or(0)
}

/// Reads child metadata at `index` under `parent_node_id` and copies its UTF-8 name into `name_buf`.
///
/// # Safety
/// `session` and `out_row` must be valid non-null pointers; `name_buf` must be writable for `name_buf_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dclutr_get_child_at(
    session: *const DclutrSession,
    parent_node_id: u32,
    index: u32,
    out_row: *mut FfiChildRow,
    name_buf: *mut u8,
    name_buf_len: u32,
) -> i32 {
    if session.is_null() || out_row.is_null() {
        return -1;
    }
    // SAFETY: validated non-null pointers.
    let sess = unsafe { &*session };
    let Some(tree) = sess.tree.as_ref() else {
        return -2;
    };
    let children = tree.children_of(NodeId(parent_node_id));
    let Some(&cid) = children.get(index as usize) else {
        return -3;
    };
    let Some(node) = tree.node(cid) else {
        return -3;
    };
    let name = tree.node_name(cid).unwrap_or("");
    // SAFETY: caller provides writable `name_buf`.
    let copy_len = unsafe { copy_str_to_buf(name, name_buf, name_buf_len) };

    // SAFETY: caller provides writable `out_row`.
    unsafe {
        *out_row = FfiChildRow {
            node_id: cid.0,
            allocated_bytes: node.allocated_size,
            logical_bytes: node.logical_size,
            descendant_files: tree.descendant_file_count(cid),
            flags: node.flags,
            name_len: copy_len.max(0) as u16,
        };
    }
    0
}

/// Reads metadata for an arbitrary `node_id` (e.g. returned by [`dclutr_search_fuzzy`]).
///
/// # Safety
/// `session` and `out_row` must be valid non-null pointers; `name_buf` must be writable for `name_buf_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dclutr_get_node_row(
    session: *const DclutrSession,
    node_id: u32,
    out_row: *mut FfiChildRow,
    name_buf: *mut u8,
    name_buf_len: u32,
) -> i32 {
    if session.is_null() || out_row.is_null() {
        return -1;
    }
    // SAFETY: validated non-null pointers.
    let sess = unsafe { &*session };
    let Some(tree) = sess.tree.as_ref() else {
        return -2;
    };
    let cid = NodeId(node_id);
    let Some(node) = tree.node(cid) else {
        return -3;
    };
    let name = tree.node_name(cid).unwrap_or("");
    // SAFETY: caller provides writable `name_buf`.
    let copy_len = unsafe { copy_str_to_buf(name, name_buf, name_buf_len) };

    // SAFETY: caller provides writable `out_row`.
    unsafe {
        *out_row = FfiChildRow {
            node_id: cid.0,
            allocated_bytes: node.allocated_size,
            logical_bytes: node.logical_size,
            descendant_files: tree.descendant_file_count(cid),
            flags: node.flags,
            name_len: copy_len.max(0) as u16,
        };
    }
    0
}

/// Copies the reconstructed full Windows path for `node_id` into `out_buf`. Returns byte length or `< 0`.
///
/// # Safety
/// `session` must be valid; `out_buf` must be writable for `out_buf_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dclutr_get_full_path(
    session: *const DclutrSession,
    node_id: u32,
    out_buf: *mut u8,
    out_buf_len: u32,
) -> i32 {
    if session.is_null() {
        return -1;
    }
    // SAFETY: validated non-null pointer.
    let sess = unsafe { &*session };
    let Some(tree) = sess.tree.as_ref() else {
        return -2;
    };
    let path = tree.full_path(NodeId(node_id));
    // SAFETY: caller provides writable buffer.
    unsafe { copy_str_to_buf(&path, out_buf, out_buf_len) }
}

/// Executes a typo-tolerant fuzzy search over the active tree, writing matched `NodeId`s into `out_ids`.
///
/// # Safety
/// `session`, `query_utf8`, and `out_ids` (for `max_results` elements) must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dclutr_search_fuzzy(
    session: *const DclutrSession,
    query_utf8: *const c_char,
    out_ids: *mut u32,
    max_results: u32,
) -> u32 {
    if session.is_null() || query_utf8.is_null() || out_ids.is_null() || max_results == 0 {
        return 0;
    }
    // SAFETY: validated pointers.
    let sess = unsafe { &*session };
    let Some(tree) = sess.tree.as_ref() else {
        return 0;
    };
    let Ok(q) = unsafe { CStr::from_ptr(query_utf8) }.to_str() else {
        return 0;
    };
    let hits = search_fuzzy(tree, q, max_results as usize);
    for (i, hit) in hits.iter().enumerate() {
        // SAFETY: `i < max_results` and `out_ids` holds `max_results` u32s.
        unsafe {
            *out_ids.add(i) = hit.node_id.0;
        }
    }
    hits.len() as u32
}

/// Inspects magic bytes & ZIP central directory for `path_utf8`, writing a concise label into `out_buf`.
///
/// # Safety
/// `path_utf8` must be valid UTF-8 C string; `out_buf` writable for `out_buf_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dclutr_inspect_label(
    path_utf8: *const c_char,
    is_cloud_placeholder: bool,
    out_buf: *mut u8,
    out_buf_len: u32,
) -> i32 {
    if path_utf8.is_null() {
        return -1;
    }
    // SAFETY: validated pointer.
    let Ok(p) = unsafe { CStr::from_ptr(path_utf8) }.to_str() else {
        return -2;
    };
    match inspect_file(Path::new(p), is_cloud_placeholder, InspectLimits::default()) {
        Ok(res) => {
            let label = if let Some(arch) = res.archive {
                format!("{} ({} entries)", res.detected.label, arch.total_entries)
            } else {
                res.detected.label.to_string()
            };
            // SAFETY: caller provides writable `out_buf`.
            unsafe { copy_str_to_buf(&label, out_buf, out_buf_len) }
        }
        Err(_) => -3,
    }
}

/// Sends `path_utf8` to the Windows Recycle Bin (`FOF_ALLOWUNDO`) after verifying `dclutr-safety`.
///
/// # Safety
/// `path_utf8` must be a valid null-terminated UTF-8 C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dclutr_recycle_path(path_utf8: *const c_char) -> i32 {
    if path_utf8.is_null() {
        return -1;
    }
    // SAFETY: validated pointer.
    let Ok(p) = unsafe { CStr::from_ptr(path_utf8) }.to_str() else {
        return -2;
    };
    #[cfg(windows)]
    {
        if dclutr_safety::send_to_recycle_bin(Path::new(p)).is_ok() {
            0
        } else {
            -3
        }
    }
    #[cfg(not(windows))]
    {
        let _ = p;
        -4
    }
}

/// Moves `path_utf8` into the Timed Quarantine Vault (`7`/`14`/`30` days). Returns `0` on success.
///
/// # Safety
/// All non-null string pointers must be valid null-terminated UTF-8 C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dclutr_quarantine_path(
    path_utf8: *const c_char,
    rule_id_utf8: *const c_char,
    reason_utf8: *const c_char,
    retention_days: u16,
    drive_free_bytes: u64,
) -> i32 {
    if path_utf8.is_null() || rule_id_utf8.is_null() || reason_utf8.is_null() {
        return -1;
    }
    // SAFETY: validated non-null pointers.
    let (Ok(p), Ok(rule), Ok(reason)) = (
        unsafe { CStr::from_ptr(path_utf8) }.to_str(),
        unsafe { CStr::from_ptr(rule_id_utf8) }.to_str(),
        unsafe { CStr::from_ptr(reason_utf8) }.to_str(),
    ) else {
        return -2;
    };
    let vault = QuarantineVault::default_user_vault();
    if vault
        .quarantine_item(
            Path::new(p),
            rule,
            reason,
            Some(retention_days),
            drive_free_bytes,
            None,
        )
        .is_ok()
    {
        0
    } else {
        -3
    }
}

/// Refreshes installed Win32 apps in `session` and returns the discovered count.
///
/// # Safety
/// `session` must be a valid mutable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dclutr_refresh_apps(session: *mut DclutrSession) -> u32 {
    if session.is_null() {
        return 0;
    }
    // SAFETY: validated pointer.
    let sess = unsafe { &mut *session };
    sess.installed_apps = enumerate_installed_win32_apps();
    sess.installed_apps.len() as u32
}

/// Formats app at `index` as a tab-delimited line (`name\tpublisher\tbytes\tprotected\tlocation`) into `out_buf`.
///
/// # Safety
/// `session` and `out_buf` (for `out_buf_len` bytes) must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dclutr_get_app_tsv(
    session: *const DclutrSession,
    index: u32,
    out_buf: *mut u8,
    out_buf_len: u32,
) -> i32 {
    if session.is_null() {
        return -1;
    }
    // SAFETY: validated pointer.
    let sess = unsafe { &*session };
    let Some(app) = sess.installed_apps.get(index as usize) else {
        return -2;
    };
    let line = format!(
        "{}\t{}\t{}\t{}\t{}\t{}\t{}",
        app.name.replace('\t', " "),
        app.publisher
            .as_deref()
            .unwrap_or("Unknown")
            .replace('\t', " "),
        app.mft_true_bytes,
        if app.protected { 1 } else { 0 },
        app.install_location
            .as_deref()
            .unwrap_or("")
            .replace('\t', " "),
        app.uninstall_string
            .as_deref()
            .unwrap_or("")
            .replace('\t', " "),
        app.display_icon.as_deref().unwrap_or("").replace('\t', " "),
    );
    // SAFETY: caller provides writable `out_buf`.
    unsafe { copy_str_to_buf(&line, out_buf, out_buf_len) }
}

/// Permanently deletes `path_utf8` (bypasses Recycle Bin) after enforcing `dclutr-safety`
/// hardcoded OS/root denylist and symlink/TOCTOU checks. Returns `0` on success.
///
/// # Safety
/// `path_utf8` must be a valid null-terminated UTF-8 C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dclutr_permanent_delete_path(path_utf8: *const c_char) -> i32 {
    if path_utf8.is_null() {
        return -1;
    }
    // SAFETY: validated pointer.
    let Ok(p) = unsafe { CStr::from_ptr(path_utf8) }.to_str() else {
        return -2;
    };
    if dclutr_safety::permanently_delete_confirmed(Path::new(p)).is_ok() {
        0
    } else {
        -3
    }
}

/// Queries Windows Restart Manager (`rstrtmgr.dll`) for processes locking files under `path_utf8`.
/// Writes newline-separated TSV rows (`pid\tapp_name\tclosable_0_or_1`) into `out_buf`.
///
/// # Safety
/// `path_utf8` must be valid UTF-8 C string; `out_buf` writable for `out_buf_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dclutr_find_locking_apps(
    path_utf8: *const c_char,
    out_buf: *mut u8,
    out_buf_len: u32,
) -> i32 {
    if path_utf8.is_null() {
        return -1;
    }
    // SAFETY: validated pointer.
    let Ok(p) = unsafe { CStr::from_ptr(path_utf8) }.to_str() else {
        return -2;
    };
    let procs = dclutr_safety::find_locking_processes(Path::new(p));
    if procs.is_empty() {
        return 0;
    }
    let mut out = String::new();
    for proc in procs {
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&format!(
            "{}\t{}\t{}",
            proc.pid,
            proc.app_name.replace(['\t', '\r', '\n'], " "),
            if proc.closable { 1 } else { 0 }
        ));
    }
    // SAFETY: caller provides writable `out_buf`.
    unsafe { copy_str_to_buf(&out, out_buf, out_buf_len) }
}

/// Empties the Windows Recycle Bin across all drives. Returns `0` on success.
#[unsafe(no_mangle)]
pub extern "C" fn dclutr_empty_recycle_bin() -> i32 {
    if empty_recycle_bin_all_drives().is_ok() {
        0
    } else {
        -1
    }
}

/// Scans standard Windows PC clutter (Recycle Bin across all drives, Temp, Browser Caches,
/// Downloads, optional secondary drives `D:..Z:`, + active tree). Returns candidate count.
///
/// # Safety
/// `session` must be a valid mutable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dclutr_scan_pc_clutter(
    session: *mut DclutrSession,
    include_other_drives: bool,
) -> u32 {
    if session.is_null() {
        return 0;
    }
    // SAFETY: validated pointer.
    let sess = unsafe { &mut *session };
    sess.cleanup_candidates = scan_pc_clutter_ex(sess.tree.as_ref(), include_other_drives);
    sess.cleanup_candidates.len() as u32
}

/// Returns count of dry-run cleanup candidates computed from the active scan.
///
/// # Safety
/// `session` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dclutr_cleanup_count(session: *const DclutrSession) -> u32 {
    if session.is_null() {
        return 0;
    }
    // SAFETY: validated pointer.
    unsafe { &*session }.cleanup_candidates.len() as u32
}

/// Formats cleanup candidate at `index` as TSV (`risk\tconfidence\tbytes\tpath\tsummary`) into `out_buf`.
///
/// # Safety
/// `session` and `out_buf` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dclutr_get_cleanup_tsv(
    session: *const DclutrSession,
    index: u32,
    out_buf: *mut u8,
    out_buf_len: u32,
) -> i32 {
    if session.is_null() {
        return -1;
    }
    // SAFETY: validated pointer.
    let sess = unsafe { &*session };
    let Some(c) = sess.cleanup_candidates.get(index as usize) else {
        return -2;
    };
    let line = format!(
        "{:?}\t{:?}\t{}\t{}\t{}",
        c.risk_tier,
        c.provenance.confidence,
        c.allocated_bytes,
        c.path.replace('\t', " "),
        c.provenance.summary.replace('\t', " "),
    );
    // SAFETY: caller provides writable `out_buf`.
    unsafe { copy_str_to_buf(&line, out_buf, out_buf_len) }
}

/// Runs 3-stage duplicate detection over the active tree and returns duplicate group count.
///
/// # Safety
/// `session` must be a valid mutable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dclutr_refresh_duplicates(
    session: *mut DclutrSession,
    min_file_bytes: u64,
) -> u32 {
    if session.is_null() {
        return 0;
    }
    // SAFETY: validated pointer.
    let sess = unsafe { &mut *session };
    let Some(tree) = sess.tree.as_ref() else {
        return 0;
    };
    sess.duplicates = find_duplicates(
        tree,
        DedupConfig {
            min_file_bytes,
            ..DedupConfig::default()
        },
    );
    sess.duplicates.len() as u32
}

/// Formats duplicate group at `index` as TSV (`file_size\treclaimable\tcopies\tdigest12\tkeep_path\tduplicate_path`).
///
/// # Safety
/// `session` and `out_buf` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dclutr_get_duplicate_tsv(
    session: *const DclutrSession,
    index: u32,
    out_buf: *mut u8,
    out_buf_len: u32,
) -> i32 {
    if session.is_null() {
        return -1;
    }
    // SAFETY: validated pointer.
    let sess = unsafe { &*session };
    let (Some(tree), Some(g)) = (sess.tree.as_ref(), sess.duplicates.get(index as usize)) else {
        return -2;
    };
    let keep_path = g
        .members
        .first()
        .map(|&id| tree.full_path(id))
        .unwrap_or_default();
    let dup_path = g
        .members
        .get(1)
        .map(|&id| tree.full_path(id))
        .unwrap_or_default();
    let short_hash = &g.digest_hex[..g.digest_hex.len().min(12)];
    let line = format!(
        "{}\t{}\t{}\t{}\t{}\t{}",
        g.file_size,
        g.reclaimable_bytes(),
        g.members.len(),
        short_hash,
        keep_path.replace('\t', " "),
        dup_path.replace('\t', " "),
    );
    // SAFETY: caller provides writable `out_buf`.
    unsafe { copy_str_to_buf(&line, out_buf, out_buf_len) }
}

/// Refreshes Quarantine Vault entries in `session` and returns entry count.
///
/// # Safety
/// `session` must be a valid mutable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dclutr_refresh_quarantine(session: *mut DclutrSession) -> u32 {
    if session.is_null() {
        return 0;
    }
    // SAFETY: validated pointer.
    let sess = unsafe { &mut *session };
    sess.quarantine_entries = QuarantineVault::default_user_vault().list_entries();
    sess.quarantine_entries.len() as u32
}

/// Formats quarantine entry at `index` as TSV (`id\tbytes\thas_reg\tpath\treason`) into `out_buf`.
///
/// # Safety
/// `session` and `out_buf` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dclutr_get_quarantine_tsv(
    session: *const DclutrSession,
    index: u32,
    out_buf: *mut u8,
    out_buf_len: u32,
) -> i32 {
    if session.is_null() {
        return -1;
    }
    // SAFETY: validated pointer.
    let sess = unsafe { &*session };
    let Some(e) = sess.quarantine_entries.get(index as usize) else {
        return -2;
    };
    let line = format!(
        "{}\t{}\t{}\t{}\t{}",
        e.id,
        e.allocated_bytes,
        if e.has_reg_backup { 1 } else { 0 },
        e.original_path.to_string_lossy().replace('\t', " "),
        e.provenance_reason.replace('\t', " "),
    );
    // SAFETY: caller provides writable `out_buf`.
    unsafe { copy_str_to_buf(&line, out_buf, out_buf_len) }
}

/// Restores a Quarantine Vault entry by `id_utf8` back to its original path. Returns `0` on success.
///
/// # Safety
/// `id_utf8` must be a valid null-terminated UTF-8 C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dclutr_restore_quarantine(id_utf8: *const c_char) -> i32 {
    if id_utf8.is_null() {
        return -1;
    }
    // SAFETY: validated pointer.
    let Ok(id) = unsafe { CStr::from_ptr(id_utf8) }.to_str() else {
        return -2;
    };
    if QuarantineVault::default_user_vault()
        .restore_entry(id)
        .is_ok()
    {
        0
    } else {
        -3
    }
}

/// Permanently deletes a single Quarantine Vault entry by `id_utf8`. Returns `0` on success.
///
/// # Safety
/// `id_utf8` must be a valid null-terminated UTF-8 C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dclutr_purge_quarantine(id_utf8: *const c_char) -> i32 {
    if id_utf8.is_null() {
        return -1;
    }
    // SAFETY: validated pointer.
    let Ok(id) = unsafe { CStr::from_ptr(id_utf8) }.to_str() else {
        return -2;
    };
    if QuarantineVault::default_user_vault()
        .purge_entry(id)
        .is_ok()
    {
        0
    } else {
        -3
    }
}

/// Permanently deletes all entries in the Quarantine Vault, returning the number of purged items.
#[unsafe(no_mangle)]
pub extern "C" fn dclutr_empty_quarantine() -> u32 {
    QuarantineVault::default_user_vault().empty_vault() as u32
}

/// Sweeps and removes expired Quarantine Vault entries (past retention window). Returns removed count.
#[unsafe(no_mangle)]
pub extern "C" fn dclutr_sweep_expired_quarantine() -> u32 {
    let now_s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    QuarantineVault::default_user_vault().sweep_expired(now_s) as u32
}

/// Exports an offline HTML (`format_code == 0`) or JSON (`format_code == 1`) report from `session`.
///
/// # Safety
/// `session` and `out_path_utf8` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dclutr_export_report(
    session: *const DclutrSession,
    format_code: u32,
    out_path_utf8: *const c_char,
    redact_usernames: bool,
) -> i32 {
    if session.is_null() || out_path_utf8.is_null() {
        return -1;
    }
    // SAFETY: validated pointers.
    let sess = unsafe { &*session };
    let Some(tree) = sess.tree.as_ref() else {
        return -2;
    };
    let Ok(out_path) = unsafe { CStr::from_ptr(out_path_utf8) }.to_str() else {
        return -2;
    };
    let opts = ReportExportOptions {
        redact_personal_paths: redact_usernames,
        top_limit: 25,
    };
    let content = if format_code == 1 {
        export_json(tree, &opts)
    } else {
        export_html(tree, &opts)
    };
    if std::fs::write(out_path, content).is_ok() {
        0
    } else {
        -3
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    #[test]
    fn exposes_expected_abi_and_quarantine_cap() {
        assert_eq!(dclutr_abi_version(), 1);
        assert_eq!(
            dclutr_quarantine_cap_bytes(20 * 1024 * 1024 * 1024),
            2 * 1024 * 1024 * 1024
        );
    }

    #[test]
    fn session_lifecycle_and_safety_ffi_round_trip() {
        let protected = CString::new(r"C:\Windows\System32").unwrap();
        let safe = CString::new(r"C:\Users\Alex\Temp\a.tmp").unwrap();
        // SAFETY: valid CStrings.
        unsafe {
            assert!(dclutr_is_protected_path(protected.as_ptr()));
            assert!(!dclutr_is_protected_path(safe.as_ptr()));
        }

        let sess = dclutr_session_new();
        assert!(!sess.is_null());
        // SAFETY: freeing freshly created session.
        unsafe {
            assert_eq!(dclutr_children_count(sess, 0), 0);
            assert_eq!(dclutr_cleanup_count(sess), 0);
            dclutr_session_free(sess);
        }
    }
}
