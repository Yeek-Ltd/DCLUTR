//! Direct Win32 `kernel32.dll` bindings for high-throughput directory scanning (`FindFirstFileExW`
//! with `FindExInfoBasic` + `FIND_FIRST_EX_LARGE_FETCH`), cluster sizing, and SSD/HDD detection.

#![cfg(windows)]

use std::ffi::{OsStr, OsString, c_void};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::Path;

use crate::DriveMediaKind;

type Handle = isize;
const INVALID_HANDLE_VALUE: Handle = -1;

// FindFirstFileExW constants
const FIND_EX_INFO_BASIC: u32 = 1;
const FIND_EX_SEARCH_NAME_MATCH: u32 = 0;
const FIND_FIRST_EX_LARGE_FETCH: u32 = 0x0000_0002;

// File attributes
pub const FILE_ATTRIBUTE_HIDDEN: u32 = 0x0000_0002;
pub const FILE_ATTRIBUTE_SYSTEM: u32 = 0x0000_0004;
pub const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
pub const FILE_ATTRIBUTE_SPARSE_FILE: u32 = 0x0000_0200;
pub const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
pub const FILE_ATTRIBUTE_COMPRESSED: u32 = 0x0000_0800;
pub const FILE_ATTRIBUTE_OFFLINE: u32 = 0x0000_1000;
pub const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x0004_0000;
pub const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;

// Storage seek penalty IOCTL constants
const FILE_SHARE_READ: u32 = 0x0000_0001;
const FILE_SHARE_WRITE: u32 = 0x0000_0002;
const OPEN_EXISTING: u32 = 3;
const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002D_1400;
const STORAGE_DEVICE_SEEK_PENALTY_PROPERTY: u32 = 7;
const PROPERTY_STANDARD_QUERY: u32 = 0;

#[repr(C)]
#[derive(Copy, Clone)]
struct FileTime {
    low_date_time: u32,
    high_date_time: u32,
}

#[repr(C)]
struct Win32FindDataW {
    file_attributes: u32,
    creation_time: FileTime,
    last_access_time: FileTime,
    last_write_time: FileTime,
    file_size_high: u32,
    file_size_low: u32,
    reserved0: u32,
    reserved1: u32,
    file_name: [u16; 260],
    alternate_file_name: [u16; 14],
}

#[repr(C)]
struct StoragePropertyQuery {
    property_id: u32,
    query_type: u32,
    additional_parameters: [u8; 1],
}

#[repr(C)]
struct DeviceSeekPenaltyDescriptor {
    version: u32,
    size: u32,
    incurs_seek_penalty: u8,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn FindFirstFileExW(
        lp_file_name: *const u16,
        f_info_level_id: u32,
        lp_find_file_data: *mut Win32FindDataW,
        f_search_op: u32,
        lp_search_filter: *mut c_void,
        dw_additional_flags: u32,
    ) -> Handle;

    fn FindNextFileW(h_find_file: Handle, lp_find_file_data: *mut Win32FindDataW) -> i32;
    fn FindClose(h_find_file: Handle) -> i32;

    fn GetDiskFreeSpaceW(
        lp_root_path_name: *const u16,
        lp_sectors_per_cluster: *mut u32,
        lp_bytes_per_sector: *mut u32,
        lp_number_of_free_clusters: *mut u32,
        lp_total_number_of_clusters: *mut u32,
    ) -> i32;

    fn CreateFileW(
        lp_file_name: *const u16,
        dw_desired_access: u32,
        dw_share_mode: u32,
        lp_security_attributes: *mut c_void,
        dw_creation_disposition: u32,
        dw_flags_and_attributes: u32,
        h_template_file: Handle,
    ) -> Handle;

    fn DeviceIoControl(
        h_device: Handle,
        dw_io_control_code: u32,
        lp_in_buffer: *const c_void,
        n_in_buffer_size: u32,
        lp_out_buffer: *mut c_void,
        n_out_buffer_size: u32,
        lp_bytes_returned: *mut u32,
        lp_overlapped: *mut c_void,
    ) -> i32;

    fn CloseHandle(h_object: Handle) -> i32;
    fn GetLastError() -> u32;
}

/// Raw entry returned by [`enumerate_dir`].
pub struct DirEntryMeta {
    pub name: String,
    pub attributes: u32,
    pub logical_size: u64,
    pub allocated_size: u64,
    pub modified_epoch_s: u32,
}

fn to_wide_null(s: &OsStr) -> Vec<u16> {
    let mut v: Vec<u16> = s.encode_wide().collect();
    v.push(0);
    v
}

/// Converts a Windows FILETIME (100-ns ticks since 1601-01-01) to Unix epoch seconds (`u32`).
fn filetime_to_unix_s(ft: FileTime) -> u32 {
    const WINDOWS_TO_UNIX_EPOCH_S: u64 = 11_644_473_600;
    let ticks = (u64::from(ft.high_date_time) << 32) | u64::from(ft.low_date_time);
    let secs = ticks / 10_000_000;
    let unix = secs.saturating_sub(WINDOWS_TO_UNIX_EPOCH_S);
    u32::try_from(unix).unwrap_or(u32::MAX)
}

/// Formats a path with the extended-length `\\?\` prefix for paths exceeding MAX_PATH.
fn extended_pattern(dir: &Path) -> Vec<u16> {
    let raw = dir.to_string_lossy();
    let mut s = if raw.starts_with("\\\\?\\") || raw.starts_with("\\\\.\\") {
        raw.into_owned()
    } else if let Some(unc) = raw.strip_prefix("\\\\") {
        format!("\\\\?\\UNC\\{unc}")
    } else {
        format!("\\\\?\\{raw}")
    };
    if !s.ends_with('\\') {
        s.push('\\');
    }
    s.push('*');
    to_wide_null(OsStr::new(&s))
}

/// Rounds `logical_size` up to the volume's cluster size (returns 0 for 0-byte files).
pub const fn align_to_cluster(logical_size: u64, cluster_bytes: u64) -> u64 {
    if logical_size == 0 || cluster_bytes <= 1 {
        return logical_size;
    }
    let rem = logical_size % cluster_bytes;
    if rem == 0 {
        logical_size
    } else {
        logical_size.saturating_add(cluster_bytes - rem)
    }
}

/// Queries the NTFS/FAT cluster size for the volume containing `path` (defaults to 4096 B).
pub fn query_cluster_size(path: &Path) -> u64 {
    let raw = path.to_string_lossy();
    let bytes = raw.as_bytes();
    let root = if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        format!("{}:\\", bytes[0] as char)
    } else {
        return 4096;
    };
    let wide = to_wide_null(OsStr::new(&root));
    let mut spc = 0u32;
    let mut bps = 0u32;
    let mut free_c = 0u32;
    let mut total_c = 0u32;
    // SAFETY: valid null-terminated UTF-16 root path and valid mutable out pointers.
    let ok =
        unsafe { GetDiskFreeSpaceW(wide.as_ptr(), &mut spc, &mut bps, &mut free_c, &mut total_c) };
    if ok != 0 && spc > 0 && bps > 0 {
        u64::from(spc) * u64::from(bps)
    } else {
        4096
    }
}

/// Detects whether the volume containing `path` is an SSD (no seek penalty) or HDD.
/// Opens the volume with `dwDesiredAccess = 0` (metadata query only; no admin rights needed).
pub fn detect_drive_media(path: &Path) -> DriveMediaKind {
    let raw = path.to_string_lossy();
    let bytes = raw.as_bytes();
    if bytes.len() < 2 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
        return DriveMediaKind::Unknown;
    }
    let vol_path = format!("\\\\.\\{}:", bytes[0] as char);
    let wide = to_wide_null(OsStr::new(&vol_path));

    // SAFETY: `dwDesiredAccess = 0` requests device metadata only; handle closed immediately.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null_mut(),
            OPEN_EXISTING,
            0,
            0,
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return DriveMediaKind::Unknown;
    }

    let query = StoragePropertyQuery {
        property_id: STORAGE_DEVICE_SEEK_PENALTY_PROPERTY,
        query_type: PROPERTY_STANDARD_QUERY,
        additional_parameters: [0],
    };
    let mut desc = DeviceSeekPenaltyDescriptor {
        version: 0,
        size: 0,
        incurs_seek_penalty: 0,
    };
    let mut bytes_returned = 0u32;

    // SAFETY: valid open device handle and properly sized repr(C) input/output structs.
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            (&raw const query).cast::<c_void>(),
            std::mem::size_of::<StoragePropertyQuery>() as u32,
            (&raw mut desc).cast::<c_void>(),
            std::mem::size_of::<DeviceSeekPenaltyDescriptor>() as u32,
            &mut bytes_returned,
            std::ptr::null_mut(),
        )
    };
    // SAFETY: closing valid handle returned by CreateFileW.
    unsafe {
        CloseHandle(handle);
    }

    if ok != 0 {
        if desc.incurs_seek_penalty == 0 {
            DriveMediaKind::Ssd
        } else {
            DriveMediaKind::Hdd
        }
    } else {
        DriveMediaKind::Unknown
    }
}

/// Enumerates direct children of `dir` using `FindFirstFileExW` (`FindExInfoBasic` + `LARGE_FETCH`).
/// Returns `(entries, access_denied_or_error)`.
pub fn enumerate_dir(dir: &Path, cluster_bytes: u64) -> Result<Vec<DirEntryMeta>, u32> {
    let pattern = extended_pattern(dir);
    let mut data = std::mem::MaybeUninit::<Win32FindDataW>::zeroed();

    // SAFETY: valid null-terminated pattern and valid uninit Win32FindDataW pointer.
    let handle = unsafe {
        FindFirstFileExW(
            pattern.as_ptr(),
            FIND_EX_INFO_BASIC,
            data.as_mut_ptr(),
            FIND_EX_SEARCH_NAME_MATCH,
            std::ptr::null_mut(),
            FIND_FIRST_EX_LARGE_FETCH,
        )
    };

    if handle == INVALID_HANDLE_VALUE {
        // SAFETY: thread-local error code.
        return Err(unsafe { GetLastError() });
    }

    let mut entries = Vec::with_capacity(32);

    loop {
        // SAFETY: `FindFirstFileExW` / `FindNextFileW` succeeded and initialized `data`.
        let d = unsafe { data.assume_init_ref() };
        let nul_pos = d
            .file_name
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(d.file_name.len());
        let name_slice = &d.file_name[..nul_pos];

        // Skip "." and ".."
        let is_dot = (name_slice.len() == 1 && name_slice[0] == b'.' as u16)
            || (name_slice.len() == 2
                && name_slice[0] == b'.' as u16
                && name_slice[1] == b'.' as u16);

        if !is_dot {
            let name = OsString::from_wide(name_slice)
                .to_string_lossy()
                .into_owned();
            let attrs = d.file_attributes;
            let is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
            let is_cloud = (attrs
                & (FILE_ATTRIBUTE_OFFLINE
                    | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
                    | FILE_ATTRIBUTE_RECALL_ON_OPEN))
                != 0;
            let logical_size = if is_dir {
                0
            } else {
                (u64::from(d.file_size_high) << 32) | u64::from(d.file_size_low)
            };

            let allocated_size = if is_dir || is_cloud {
                0
            } else {
                // Avoid per-file GetCompressedFileSizeW syscalls (huge WinSxS bottleneck);
                // exact compressed/sparse allocation is read directly from NTFS $MFT when elevated.
                align_to_cluster(logical_size, cluster_bytes)
            };

            entries.push(DirEntryMeta {
                name,
                attributes: attrs,
                logical_size,
                allocated_size,
                modified_epoch_s: filetime_to_unix_s(d.last_write_time),
            });
        }

        // SAFETY: valid handle and valid mutable Win32FindDataW pointer.
        let more = unsafe { FindNextFileW(handle, data.as_mut_ptr()) };
        if more == 0 {
            break;
        }
    }

    // SAFETY: closing valid search handle.
    unsafe {
        FindClose(handle);
    }

    Ok(entries)
}
