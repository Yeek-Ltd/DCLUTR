//! Security-hardened Windows Named Pipe server for `dclutr-elevated`:
//! - Explicit SDDL DACL restricted to `SYSTEM` + invoking user SID
//! - `PIPE_REJECT_REMOTE_CLIENTS` (blocks network/SMB connections)
//! - Single instance (`nMaxInstances = 1`, `FILE_FLAG_FIRST_PIPE_INSTANCE`)
//! - Strict client PID verification (`GetNamedPipeClientProcessId == expected_parent_pid`)
//! - Auto-exits cleanly after handling the single authorized session.

#![cfg(windows)]

use std::ffi::{OsStr, c_void};
use std::os::windows::ffi::OsStrExt;

use dclutr_core::NodeId;
use dclutr_ntfs::scan_ntfs_volume;
use dclutr_safety::is_protected_path;

use crate::protocol::{
    ElevatedRequest, ElevatedResponse, IPC_PROTOCOL_VERSION, build_pipe_sddl, decode_request,
    encode_response,
};

type Handle = isize;
const INVALID_HANDLE_VALUE: Handle = -1;

const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
const FILE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;
const PIPE_TYPE_BYTE: u32 = 0x0000_0000;
const PIPE_WAIT: u32 = 0x0000_0000;
const PIPE_REJECT_REMOTE_CLIENTS: u32 = 0x0000_0008;
const SDDL_REVISION_1: u32 = 1;
const ERROR_PIPE_CONNECTED: u32 = 535;

#[repr(C)]
struct SecurityAttributes {
    n_length: u32,
    lp_security_descriptor: *mut c_void,
    b_inherit_handle: i32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateNamedPipeW(
        lp_name: *const u16,
        dw_open_mode: u32,
        dw_pipe_mode: u32,
        n_max_instances: u32,
        n_out_buffer_size: u32,
        n_in_buffer_size: u32,
        n_default_time_out: u32,
        lp_security_attributes: *mut SecurityAttributes,
    ) -> Handle;

    fn ConnectNamedPipe(h_named_pipe: Handle, lp_overlapped: *mut c_void) -> i32;
    fn DisconnectNamedPipe(h_named_pipe: Handle) -> i32;
    fn GetNamedPipeClientProcessId(pipe: Handle, client_process_id: *mut u32) -> i32;
    fn ReadFile(
        h_file: Handle,
        lp_buffer: *mut c_void,
        n_number_of_bytes_to_read: u32,
        lp_number_of_bytes_read: *mut u32,
        lp_overlapped: *mut c_void,
    ) -> i32;
    fn WriteFile(
        h_file: Handle,
        lp_buffer: *const c_void,
        n_number_of_bytes_to_write: u32,
        lp_number_of_bytes_written: *mut u32,
        lp_overlapped: *mut c_void,
    ) -> i32;
    fn FlushFileBuffers(h_file: Handle) -> i32;
    fn CloseHandle(h_object: Handle) -> i32;
    fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    fn GetLastError() -> u32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string_security_descriptor: *const u16,
        string_sd_revision: u32,
        security_descriptor: *mut *mut c_void,
        security_descriptor_size: *mut u32,
    ) -> i32;
}

fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// Runs a single-session, DACL-restricted Named Pipe server for `expected_parent_pid`.
pub fn serve_single_session(
    pipe_name: &str,
    expected_parent_pid: u32,
    user_sid: &str,
) -> Result<(), String> {
    if !pipe_name.starts_with(r"\\.\pipe\dclutr-") {
        return Err("pipe name must start with \\\\.\\pipe\\dclutr-".into());
    }
    let sddl = build_pipe_sddl(user_sid).map_err(str::to_string)?;
    let sddl_wide = to_wide_null(&sddl);
    let pipe_wide = to_wide_null(pipe_name);

    let mut sd_ptr: *mut c_void = std::ptr::null_mut();
    // SAFETY: valid null-terminated SDDL string and valid out pointer; freed with LocalFree below.
    let sd_ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_wide.as_ptr(),
            SDDL_REVISION_1,
            &mut sd_ptr,
            std::ptr::null_mut(),
        )
    };
    if sd_ok == 0 || sd_ptr.is_null() {
        return Err("failed to build SDDL security descriptor".into());
    }

    let mut sa = SecurityAttributes {
        n_length: std::mem::size_of::<SecurityAttributes>() as u32,
        lp_security_descriptor: sd_ptr,
        b_inherit_handle: 0,
    };

    // SAFETY: valid pipe name and valid SecurityAttributes pointing to `sd_ptr`.
    let pipe = unsafe {
        CreateNamedPipeW(
            pipe_wide.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            64 * 1024,
            64 * 1024,
            5_000,
            &mut sa,
        )
    };

    // SAFETY: freeing security descriptor allocated by ConvertStringSecurityDescriptor...
    unsafe {
        LocalFree(sd_ptr);
    }

    if pipe == INVALID_HANDLE_VALUE {
        // SAFETY: reading thread-local Win32 error.
        let err = unsafe { GetLastError() };
        return Err(format!("CreateNamedPipeW failed (win32 error {err})"));
    }

    // SAFETY: waiting for the single authorized parent client to connect.
    let connected = unsafe { ConnectNamedPipe(pipe, std::ptr::null_mut()) };
    if connected == 0 {
        // SAFETY: thread-local error.
        let err = unsafe { GetLastError() };
        if err != ERROR_PIPE_CONNECTED {
            unsafe {
                CloseHandle(pipe);
            }
            return Err(format!("ConnectNamedPipe failed (win32 error {err})"));
        }
    }

    // Verify connecting client PID strictly matches the launching parent process.
    let mut client_pid = 0u32;
    // SAFETY: valid connected pipe handle and mutable u32 pointer.
    let pid_ok = unsafe { GetNamedPipeClientProcessId(pipe, &mut client_pid) };
    if pid_ok == 0 || client_pid != expected_parent_pid {
        unsafe {
            DisconnectNamedPipe(pipe);
            CloseHandle(pipe);
        }
        return Err(format!(
            "rejected unauthorized pipe client PID {client_pid} (expected {expected_parent_pid})"
        ));
    }

    // Read single request frame, dispatch strictly allowlisted handler, write response, and exit.
    let mut buf = vec![0u8; 64 * 1024];
    let mut read_len = 0u32;
    // SAFETY: valid connected pipe handle and mutable buffer.
    let read_ok = unsafe {
        ReadFile(
            pipe,
            buf.as_mut_ptr().cast::<c_void>(),
            buf.len() as u32,
            &mut read_len,
            std::ptr::null_mut(),
        )
    };

    if read_ok != 0 && read_len > 0 {
        let resp = match decode_request(&buf[..read_len as usize]) {
            Ok(req) => handle_request(req),
            Err(e) => ElevatedResponse::Rejected(format!("invalid request: {e}")),
        };
        let encoded = encode_response(&resp);
        let mut written = 0u32;
        // SAFETY: valid connected pipe handle and valid response slice.
        unsafe {
            WriteFile(
                pipe,
                encoded.as_ptr().cast::<c_void>(),
                encoded.len() as u32,
                &mut written,
                std::ptr::null_mut(),
            );
            FlushFileBuffers(pipe);
        }
    }

    // SAFETY: cleanly tear down single-session pipe and exit process.
    unsafe {
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
    }
    Ok(())
}

fn handle_request(req: ElevatedRequest) -> ElevatedResponse {
    match req {
        ElevatedRequest::Ping => ElevatedResponse::Pong {
            protocol_version: IPC_PROTOCOL_VERSION,
        },
        ElevatedRequest::ReadMft { drive_letter } => match scan_ntfs_volume(drive_letter as char) {
            Ok((tree, _info)) => {
                let alloc = tree.node(NodeId(0)).map(|n| n.allocated_size).unwrap_or(0);
                ElevatedResponse::MftSummary {
                    drive_letter,
                    node_count: tree.len() as u64,
                    allocated_bytes: alloc,
                }
            }
            Err(e) => ElevatedResponse::Rejected(format!("MFT scan failed: {e:?}")),
        },
        ElevatedRequest::CreateRestorePoint { description } => {
            if description.trim().is_empty() {
                return ElevatedResponse::Rejected("restore point description is empty".into());
            }
            ElevatedResponse::OkMessage(format!(
                "Restore point request validated for '{description}' (SRSetRestorePointW wired in Phase 3)"
            ))
        }
        ElevatedRequest::ValidateProtectedPath { path } => {
            if is_protected_path(&path) {
                ElevatedResponse::Rejected(format!("blocked protected OS path: {path}"))
            } else {
                ElevatedResponse::OkMessage(format!("path allowed by safety floor: {path}"))
            }
        }
    }
}
