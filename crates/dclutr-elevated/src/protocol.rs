//! Strictly allowlisted binary IPC framing between unelevated `Dclutr.exe` and `dclutr-elevated`.

pub const IPC_MAGIC: &[u8; 4] = b"DCLT";
pub const IPC_PROTOCOL_VERSION: u16 = 1;
pub const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Strictly allowlisted operations accepted by the elevated helper.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ElevatedRequest {
    Ping,
    ReadMft { drive_letter: u8 },
    CreateRestorePoint { description: String },
    ValidateProtectedPath { path: String },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ElevatedResponse {
    Pong {
        protocol_version: u16,
    },
    MftSummary {
        drive_letter: u8,
        node_count: u64,
        allocated_bytes: u64,
    },
    OkMessage(String),
    Rejected(String),
}

const OP_PING: u8 = 1;
const OP_READ_MFT: u8 = 2;
const OP_RESTORE_POINT: u8 = 3;
const OP_VALIDATE_PATH: u8 = 4;

const RESP_PONG: u8 = 1;
const RESP_MFT_SUMMARY: u8 = 2;
const RESP_OK_MSG: u8 = 3;
const RESP_REJECTED: u8 = 4;

/// Encodes a request into a length-prefixed binary frame:
/// `[4B magic][2B version][4B payload_len][1B opcode][payload...]`.
#[cfg(test)]
pub fn encode_request(req: &ElevatedRequest) -> Vec<u8> {
    let mut payload = Vec::new();
    match req {
        ElevatedRequest::Ping => payload.push(OP_PING),
        ElevatedRequest::ReadMft { drive_letter } => {
            payload.push(OP_READ_MFT);
            payload.push(drive_letter.to_ascii_uppercase());
        }
        ElevatedRequest::CreateRestorePoint { description } => {
            payload.push(OP_RESTORE_POINT);
            payload.extend_from_slice(description.as_bytes());
        }
        ElevatedRequest::ValidateProtectedPath { path } => {
            payload.push(OP_VALIDATE_PATH);
            payload.extend_from_slice(path.as_bytes());
        }
    }
    wrap_frame(&payload)
}

pub fn decode_request(frame: &[u8]) -> Result<ElevatedRequest, &'static str> {
    let payload = unwrap_frame(frame)?;
    let (&op, rest) = payload.split_first().ok_or("empty payload")?;
    match op {
        OP_PING => Ok(ElevatedRequest::Ping),
        OP_READ_MFT => {
            let &drive = rest.first().ok_or("missing drive letter")?;
            if !drive.is_ascii_alphabetic() {
                return Err("invalid drive letter");
            }
            Ok(ElevatedRequest::ReadMft {
                drive_letter: drive.to_ascii_uppercase(),
            })
        }
        OP_RESTORE_POINT => {
            let description = std::str::from_utf8(rest)
                .map_err(|_| "invalid utf-8")?
                .to_string();
            Ok(ElevatedRequest::CreateRestorePoint { description })
        }
        OP_VALIDATE_PATH => {
            let path = std::str::from_utf8(rest)
                .map_err(|_| "invalid utf-8")?
                .to_string();
            Ok(ElevatedRequest::ValidateProtectedPath { path })
        }
        _ => Err("unknown opcode"),
    }
}

pub fn encode_response(resp: &ElevatedResponse) -> Vec<u8> {
    let mut payload = Vec::new();
    match resp {
        ElevatedResponse::Pong { protocol_version } => {
            payload.push(RESP_PONG);
            payload.extend_from_slice(&protocol_version.to_le_bytes());
        }
        ElevatedResponse::MftSummary {
            drive_letter,
            node_count,
            allocated_bytes,
        } => {
            payload.push(RESP_MFT_SUMMARY);
            payload.push(*drive_letter);
            payload.extend_from_slice(&node_count.to_le_bytes());
            payload.extend_from_slice(&allocated_bytes.to_le_bytes());
        }
        ElevatedResponse::OkMessage(msg) => {
            payload.push(RESP_OK_MSG);
            payload.extend_from_slice(msg.as_bytes());
        }
        ElevatedResponse::Rejected(msg) => {
            payload.push(RESP_REJECTED);
            payload.extend_from_slice(msg.as_bytes());
        }
    }
    wrap_frame(&payload)
}

#[cfg(test)]
pub fn decode_response(frame: &[u8]) -> Result<ElevatedResponse, &'static str> {
    let payload = unwrap_frame(frame)?;
    let (&op, rest) = payload.split_first().ok_or("empty response")?;
    match op {
        RESP_PONG => {
            let bytes: [u8; 2] = rest.get(0..2).ok_or("truncated pong")?.try_into().unwrap();
            Ok(ElevatedResponse::Pong {
                protocol_version: u16::from_le_bytes(bytes),
            })
        }
        RESP_MFT_SUMMARY => {
            if rest.len() < 17 {
                return Err("truncated mft summary");
            }
            let drive_letter = rest[0];
            let node_count = u64::from_le_bytes(rest[1..9].try_into().unwrap());
            let allocated_bytes = u64::from_le_bytes(rest[9..17].try_into().unwrap());
            Ok(ElevatedResponse::MftSummary {
                drive_letter,
                node_count,
                allocated_bytes,
            })
        }
        RESP_OK_MSG => Ok(ElevatedResponse::OkMessage(
            std::str::from_utf8(rest)
                .map_err(|_| "invalid utf-8")?
                .to_string(),
        )),
        RESP_REJECTED => Ok(ElevatedResponse::Rejected(
            std::str::from_utf8(rest)
                .map_err(|_| "invalid utf-8")?
                .to_string(),
        )),
        _ => Err("unknown response opcode"),
    }
}

fn wrap_frame(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(10 + payload.len());
    out.extend_from_slice(IPC_MAGIC);
    out.extend_from_slice(&IPC_PROTOCOL_VERSION.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    out
}

fn unwrap_frame(frame: &[u8]) -> Result<&[u8], &'static str> {
    if frame.len() < 10 || &frame[0..4] != IPC_MAGIC {
        return Err("invalid frame header");
    }
    let ver = u16::from_le_bytes([frame[4], frame[5]]);
    if ver != IPC_PROTOCOL_VERSION {
        return Err("unsupported protocol version");
    }
    let len = u32::from_le_bytes([frame[6], frame[7], frame[8], frame[9]]) as usize;
    if len > MAX_FRAME_BYTES || frame.len() < 10 + len {
        return Err("truncated or oversized frame");
    }
    Ok(&frame[10..10 + len])
}

/// Validates a Windows SID string (`S-1-5-21-...`) before embedding it into an SDDL DACL.
pub fn is_valid_user_sid(sid: &str) -> bool {
    if !sid.starts_with("S-1-") || sid.len() > 128 {
        return false;
    }
    sid.split('-')
        .skip(1)
        .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}

/// Constructs an SDDL DACL granting access strictly to `SYSTEM` (`SY`) and the invoking user SID.
pub fn build_pipe_sddl(user_sid: &str) -> Result<String, &'static str> {
    if !is_valid_user_sid(user_sid) {
        return Err("invalid Windows user SID");
    }
    Ok(format!("D:(A;;GA;;;SY)(A;;GA;;;{user_sid})"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_requests_and_responses() {
        let req = ElevatedRequest::ReadMft { drive_letter: b'c' };
        let enc = encode_request(&req);
        assert_eq!(
            decode_request(&enc).unwrap(),
            ElevatedRequest::ReadMft { drive_letter: b'C' }
        );

        let resp = ElevatedResponse::MftSummary {
            drive_letter: b'C',
            node_count: 842_104,
            allocated_bytes: 312_000_000_000,
        };
        assert_eq!(decode_response(&encode_response(&resp)).unwrap(), resp);
    }

    #[test]
    fn validates_user_sid_before_building_sddl() {
        assert_eq!(
            build_pipe_sddl("S-1-5-21-3623811015-3361044348-30300820-1013").unwrap(),
            "D:(A;;GA;;;SY)(A;;GA;;;S-1-5-21-3623811015-3361044348-30300820-1013)"
        );
        assert!(build_pipe_sddl("S-1-5-21-123)(A;;GA;;;WD").is_err());
        assert!(build_pipe_sddl("EVERYONE").is_err());
    }
}
