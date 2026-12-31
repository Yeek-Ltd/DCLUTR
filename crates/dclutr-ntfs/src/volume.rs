//! Direct Windows NTFS volume reader (`\\.\X:`) using `FSCTL_GET_NTFS_VOLUME_DATA`,
//! Record 0 `$MFT` runlist decoding, and aligned 4 MB chunk streaming.

#![cfg(windows)]

use std::ffi::{OsStr, c_void};
use std::os::windows::ffi::OsStrExt;

use dclutr_core::FileTree;

use crate::NtfsVolumeInfo;
use crate::parser::{MftTreeBuilder, parse_mft_record};

type Handle = isize;
const INVALID_HANDLE_VALUE: Handle = -1;

const GENERIC_READ: u32 = 0x8000_0000;
const FILE_SHARE_READ: u32 = 0x0000_0001;
const FILE_SHARE_WRITE: u32 = 0x0000_0002;
const FILE_SHARE_DELETE: u32 = 0x0000_0004;
const OPEN_EXISTING: u32 = 3;
const FILE_FLAG_SEQUENTIAL_SCAN: u32 = 0x0800_0000;
const FILE_BEGIN: u32 = 0;

const FSCTL_GET_NTFS_VOLUME_DATA: u32 = 0x0009_0064;
const ERROR_ACCESS_DENIED: u32 = 5;

#[repr(C)]
#[derive(Default)]
struct NtfsVolumeDataBuffer {
    volume_serial_number: i64,
    number_sectors: i64,
    total_clusters: i64,
    free_clusters: i64,
    total_reserved: i64,
    bytes_per_sector: u32,
    bytes_per_cluster: u32,
    bytes_per_file_record_segment: u32,
    clusters_per_file_record_segment: u32,
    mft_valid_data_length: i64,
    mft_start_lcn: i64,
    mft2_start_lcn: i64,
    mft_zone_start: i64,
    mft_zone_end: i64,
}

#[link(name = "kernel32")]
unsafe extern "system" {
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

    fn SetFilePointerEx(
        h_file: Handle,
        li_distance_to_move: i64,
        lp_new_file_pointer: *mut i64,
        dw_move_method: u32,
    ) -> i32;

    fn ReadFile(
        h_file: Handle,
        lp_buffer: *mut c_void,
        n_number_of_bytes_to_read: u32,
        lp_number_of_bytes_read: *mut u32,
        lp_overlapped: *mut c_void,
    ) -> i32;

    fn CloseHandle(h_object: Handle) -> i32;
    fn GetLastError() -> u32;
}

/// Errors returned when attempting direct NTFS `$MFT` volume analysis.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MftError {
    AccessDenied,
    NotNtfs,
    InvalidMftHeader,
    IoError(u32),
}

struct OwnedHandle(Handle);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if self.0 != INVALID_HANDLE_VALUE && self.0 != 0 {
            // SAFETY: valid handle owned exclusively by this guard.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn read_exact_at(handle: Handle, offset: u64, buf: &mut [u8]) -> Result<usize, MftError> {
    let mut new_pos = 0i64;
    // SAFETY: valid open volume handle and aligned sector offset.
    let seek_ok = unsafe { SetFilePointerEx(handle, offset as i64, &mut new_pos, FILE_BEGIN) };
    if seek_ok == 0 {
        // SAFETY: reading thread-local Win32 error code.
        return Err(MftError::IoError(unsafe { GetLastError() }));
    }

    let mut total_read = 0usize;
    while total_read < buf.len() {
        let to_read = (buf.len() - total_read).min(u32::MAX as usize) as u32;
        let mut got = 0u32;
        // SAFETY: valid open volume handle and valid mutable buffer slice.
        let ok = unsafe {
            ReadFile(
                handle,
                buf[total_read..].as_mut_ptr().cast::<c_void>(),
                to_read,
                &mut got,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            // SAFETY: thread-local error code.
            return Err(MftError::IoError(unsafe { GetLastError() }));
        }
        if got == 0 {
            break;
        }
        total_read += got as usize;
    }
    Ok(total_read)
}

/// Performs a direct NTFS `$MFT` scan of `drive_letter` (e.g. `'C'`) and returns the finalized
/// [`FileTree`] plus [`NtfsVolumeInfo`]. Requires Administrator elevation; returns
/// [`MftError::AccessDenied`] cleanly when unelevated so the caller can fall back or prompt UAC.
pub fn scan_ntfs_volume(drive_letter: char) -> Result<(FileTree, NtfsVolumeInfo), MftError> {
    let letter = drive_letter.to_ascii_uppercase();
    let vol_path = format!("\\\\.\\{letter}:");
    let wide = to_wide_null(&vol_path);

    // SAFETY: read-only raw volume open; handle closed via `OwnedHandle` RAII guard.
    let raw_handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null_mut(),
            OPEN_EXISTING,
            FILE_FLAG_SEQUENTIAL_SCAN,
            0,
        )
    };
    if raw_handle == INVALID_HANDLE_VALUE {
        // SAFETY: reading thread-local Win32 error.
        let err = unsafe { GetLastError() };
        return Err(if err == ERROR_ACCESS_DENIED {
            MftError::AccessDenied
        } else {
            MftError::IoError(err)
        });
    }
    let handle = OwnedHandle(raw_handle);

    let mut vol_data = NtfsVolumeDataBuffer::default();
    let mut returned = 0u32;
    // SAFETY: valid volume handle and properly sized repr(C) output buffer.
    let ioctl_ok = unsafe {
        DeviceIoControl(
            handle.0,
            FSCTL_GET_NTFS_VOLUME_DATA,
            std::ptr::null(),
            0,
            (&raw mut vol_data).cast::<c_void>(),
            std::mem::size_of::<NtfsVolumeDataBuffer>() as u32,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    if ioctl_ok == 0 {
        return Err(MftError::NotNtfs);
    }

    let rec_size = vol_data.bytes_per_file_record_segment as usize;
    let sector_size = vol_data.bytes_per_sector as usize;
    let cluster_size = u64::from(vol_data.bytes_per_cluster);
    if rec_size < 512 || sector_size < 512 || cluster_size == 0 || vol_data.mft_start_lcn < 0 {
        return Err(MftError::InvalidMftHeader);
    }

    let info = NtfsVolumeInfo {
        bytes_per_sector: vol_data.bytes_per_sector,
        bytes_per_cluster: vol_data.bytes_per_cluster,
        bytes_per_file_record_segment: vol_data.bytes_per_file_record_segment,
        mft_valid_data_length: vol_data.mft_valid_data_length.max(0) as u64,
    };

    // Read Record 0 ($MFT itself) to decode all fragmented $MFT extents.
    let mft_start_offset = (vol_data.mft_start_lcn as u64).saturating_mul(cluster_size);
    let mut rec0_buf = vec![0u8; rec_size];
    let got = read_exact_at(handle.0, mft_start_offset, &mut rec0_buf)?;
    if got < rec_size {
        return Err(MftError::InvalidMftHeader);
    }
    let rec0 =
        parse_mft_record(&mut rec0_buf, 0, sector_size, true).ok_or(MftError::InvalidMftHeader)?;
    if rec0.data_runs.is_empty() {
        return Err(MftError::InvalidMftHeader);
    }

    let expected_records = info.estimated_record_count().min(8_000_000) as usize;
    let mut builder = MftTreeBuilder::new(format!("{letter}:"), expected_records);

    // Stream each $MFT extent in aligned 4 MiB chunks.
    let chunk_size = ((4 * 1024 * 1024) / rec_size) * rec_size;
    let mut chunk_buf = vec![0u8; chunk_size];
    let mut global_rec_num = 0u64;
    let mut remaining_mft_bytes = info.mft_valid_data_length;

    for run in &rec0.data_runs {
        if remaining_mft_bytes == 0 {
            break;
        }
        let run_bytes = run
            .cluster_count
            .saturating_mul(cluster_size)
            .min(remaining_mft_bytes);
        remaining_mft_bytes = remaining_mft_bytes.saturating_sub(run_bytes);

        let Some(lcn) = run.lcn else {
            global_rec_num += run_bytes / rec_size as u64;
            continue;
        };

        let mut run_off = 0u64;
        let base_disk_off = lcn.saturating_mul(cluster_size);
        while run_off < run_bytes {
            let to_read = ((run_bytes - run_off) as usize).min(chunk_size);
            let aligned_read = (to_read / rec_size) * rec_size;
            if aligned_read == 0 {
                break;
            }
            let n = read_exact_at(
                handle.0,
                base_disk_off + run_off,
                &mut chunk_buf[..aligned_read],
            )?;
            let valid_records = n / rec_size;
            for r in 0..valid_records {
                let slice = &mut chunk_buf[r * rec_size..(r + 1) * rec_size];
                if let Some(parsed) = parse_mft_record(slice, global_rec_num, sector_size, false) {
                    builder.push(parsed);
                }
                global_rec_num += 1;
            }
            if n < aligned_read {
                break;
            }
            run_off += aligned_read as u64;
        }
    }

    Ok((builder.build(), info))
}
