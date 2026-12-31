//! Safe read-only file inspection: magic-byte detection (even on disguised `.tmp`/`.dat` files),
//! capped read-only ZIP Central-Directory Archive Peek (zero decompression), and bounded previewing
//! with strict OneDrive cloud placeholder protection.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// Hard safety limits guarding against huge files, malformed headers, and zip bombs.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct InspectLimits {
    pub max_preview_bytes: usize,
    pub max_archive_entries: usize,
    pub max_top_archive_items: usize,
}

impl Default for InspectLimits {
    fn default() -> Self {
        Self {
            max_preview_bytes: 64 * 1024,
            max_archive_entries: 10_000,
            max_top_archive_items: 20,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DetectedType {
    pub mime: &'static str,
    pub label: &'static str,
    pub is_archive: bool,
    pub is_text: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArchiveEntrySummary {
    pub name: String,
    pub compressed_bytes: u64,
    pub uncompressed_bytes: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArchiveSummary {
    pub total_entries: usize,
    pub truncated: bool,
    pub total_uncompressed_bytes: u64,
    pub top_entries: Vec<ArchiveEntrySummary>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InspectionResult {
    pub detected: DetectedType,
    pub skipped_cloud_placeholder: bool,
    pub text_preview: Option<String>,
    pub archive: Option<ArchiveSummary>,
}

/// Identifies true file format from leading header bytes (ignores untrusted file extensions).
pub fn detect_magic_bytes(buf: &[u8]) -> DetectedType {
    if buf.starts_with(b"PK\x03\x04") || buf.starts_with(b"PK\x05\x06") {
        return DetectedType {
            mime: "application/zip",
            label: "ZIP Archive / Office / JAR",
            is_archive: true,
            is_text: false,
        };
    }
    if buf.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) {
        return DetectedType {
            mime: "application/x-7z-compressed",
            label: "7-Zip Archive",
            is_archive: true,
            is_text: false,
        };
    }
    if buf.starts_with(b"Rar!\x1A\x07") {
        return DetectedType {
            mime: "application/vnd.rar",
            label: "RAR Archive",
            is_archive: true,
            is_text: false,
        };
    }
    if buf.starts_with(&[0x1F, 0x8B]) {
        return DetectedType {
            mime: "application/gzip",
            label: "GZIP Compressed Stream",
            is_archive: true,
            is_text: false,
        };
    }
    if buf.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) {
        return DetectedType {
            mime: "application/zstd",
            label: "Zstandard Compressed Stream",
            is_archive: true,
            is_text: false,
        };
    }
    if buf.starts_with(b"SQLite format 3\0") {
        return DetectedType {
            mime: "application/vnd.sqlite3",
            label: "SQLite 3 Database",
            is_archive: false,
            is_text: false,
        };
    }
    if buf.starts_with(b"%PDF-") {
        return DetectedType {
            mime: "application/pdf",
            label: "PDF Document",
            is_archive: false,
            is_text: false,
        };
    }
    if buf.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        return DetectedType {
            mime: "image/png",
            label: "PNG Image",
            is_archive: false,
            is_text: false,
        };
    }
    if buf.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return DetectedType {
            mime: "image/jpeg",
            label: "JPEG Image",
            is_archive: false,
            is_text: false,
        };
    }
    if buf.len() >= 12 && &buf[0..4] == b"RIFF" && &buf[8..12] == b"WEBP" {
        return DetectedType {
            mime: "image/webp",
            label: "WebP Image",
            is_archive: false,
            is_text: false,
        };
    }
    if buf.len() >= 12 && &buf[4..8] == b"ftyp" {
        return DetectedType {
            mime: "video/mp4",
            label: "MP4 / QuickTime Media",
            is_archive: false,
            is_text: false,
        };
    }
    if buf.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
        return DetectedType {
            mime: "video/x-matroska",
            label: "Matroska / WebM Video",
            is_archive: false,
            is_text: false,
        };
    }
    if buf.starts_with(b"MZ") {
        return DetectedType {
            mime: "application/vnd.microsoft.portable-executable",
            label: "Windows PE Executable / DLL",
            is_archive: false,
            is_text: false,
        };
    }
    if buf.len() >= 0x8006 && &buf[0x8001..0x8006] == b"CD001" {
        return DetectedType {
            mime: "application/x-iso9660-image",
            label: "ISO 9660 Disk Image",
            is_archive: true,
            is_text: false,
        };
    }

    // Heuristic UTF-8 text check (no NUL bytes in first 1 KB)
    let sample = &buf[..buf.len().min(1024)];
    if !sample.is_empty() && !sample.contains(&0) && std::str::from_utf8(sample).is_ok() {
        return DetectedType {
            mime: "text/plain",
            label: "UTF-8 Text / Source / Log",
            is_archive: false,
            is_text: true,
        };
    }

    DetectedType {
        mime: "application/octet-stream",
        label: "Binary Data",
        is_archive: false,
        is_text: false,
    }
}

/// Reads ONLY the ZIP End-of-Central-Directory & Central Directory entries (zero decompression,
/// hard capped at `limits.max_archive_entries` against zip bombs).
pub fn peek_zip_central_dir(file: &mut File, limits: InspectLimits) -> Option<ArchiveSummary> {
    let file_len = file.metadata().ok()?.len();
    if file_len < 22 {
        return None;
    }

    // Scan tail (up to 64 KiB + 22 B) for EOCD signature `PK\x05\x06`.
    let tail_len = file_len.min(65_557) as usize;
    file.seek(SeekFrom::Start(file_len - tail_len as u64))
        .ok()?;
    let mut tail = vec![0u8; tail_len];
    file.read_exact(&mut tail).ok()?;

    let mut eocd_pos = None;
    for i in (0..=tail.len().saturating_sub(22)).rev() {
        if &tail[i..i + 4] == b"PK\x05\x06" {
            eocd_pos = Some(i);
            break;
        }
    }
    let eocd = &tail[eocd_pos?..];
    let cd_size = u32::from_le_bytes(eocd[12..16].try_into().ok()?) as usize;
    let cd_offset = u32::from_le_bytes(eocd[16..20].try_into().ok()?) as u64;

    // Hard memory cap on Central Directory read (8 MiB max)
    let bounded_cd_size = cd_size.min(8 * 1024 * 1024);
    if cd_offset + bounded_cd_size as u64 > file_len {
        return None;
    }

    file.seek(SeekFrom::Start(cd_offset)).ok()?;
    let mut cd = vec![0u8; bounded_cd_size];
    file.read_exact(&mut cd).ok()?;

    let mut entries = Vec::new();
    let mut total_uncompressed = 0u64;
    let mut truncated = bounded_cd_size < cd_size;
    let mut pos = 0usize;

    while pos + 46 <= cd.len() {
        if &cd[pos..pos + 4] != b"PK\x01\x02" {
            break;
        }
        if entries.len() >= limits.max_archive_entries {
            truncated = true;
            break;
        }
        let comp_sz = u64::from(u32::from_le_bytes(cd[pos + 20..pos + 24].try_into().ok()?));
        let uncomp_sz = u64::from(u32::from_le_bytes(cd[pos + 24..pos + 28].try_into().ok()?));
        let name_len = usize::from(u16::from_le_bytes(cd[pos + 28..pos + 30].try_into().ok()?));
        let extra_len = usize::from(u16::from_le_bytes(cd[pos + 30..pos + 32].try_into().ok()?));
        let comment_len = usize::from(u16::from_le_bytes(cd[pos + 32..pos + 34].try_into().ok()?));

        let next_pos = pos + 46 + name_len + extra_len + comment_len;
        if next_pos > cd.len() {
            break;
        }
        let name = String::from_utf8_lossy(&cd[pos + 46..pos + 46 + name_len]).into_owned();
        total_uncompressed = total_uncompressed.saturating_add(uncomp_sz);
        entries.push(ArchiveEntrySummary {
            name,
            compressed_bytes: comp_sz,
            uncompressed_bytes: uncomp_sz,
        });
        pos = next_pos;
    }

    let total_entries = entries.len();
    entries.sort_unstable_by_key(|e| std::cmp::Reverse(e.uncompressed_bytes));
    entries.truncate(limits.max_top_archive_items);

    Some(ArchiveSummary {
        total_entries,
        truncated,
        total_uncompressed_bytes: total_uncompressed,
        top_entries: entries,
    })
}

/// Safely inspects a file: skips cloud placeholders, sniffs magic bytes, peeks ZIP central
/// directories without extraction, or returns a bounded UTF-8 text preview.
pub fn inspect_file(
    path: &Path,
    is_cloud_placeholder: bool,
    limits: InspectLimits,
) -> Result<InspectionResult, String> {
    if is_cloud_placeholder {
        return Ok(InspectionResult {
            detected: DetectedType {
                mime: "application/x-onedrive-placeholder",
                label: "Cloud-Only Placeholder (skipped to prevent download)",
                is_archive: false,
                is_text: false,
            },
            skipped_cloud_placeholder: true,
            text_preview: None,
            archive: None,
        });
    }

    let mut file = File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut header = vec![0u8; limits.max_preview_bytes.clamp(512, 65_536)];
    let n = file
        .read(&mut header)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    header.truncate(n);

    let detected = detect_magic_bytes(&header);
    let archive = if detected.mime == "application/zip" {
        peek_zip_central_dir(&mut file, limits)
    } else {
        None
    };

    let text_preview = if detected.is_text {
        let snippet = String::from_utf8_lossy(&header[..header.len().min(4096)]).into_owned();
        Some(snippet)
    } else {
        None
    };

    Ok(InspectionResult {
        detected,
        skipped_cloud_placeholder: false,
        text_preview,
        archive,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_default_inspection_caps() {
        let limits = InspectLimits::default();
        assert_eq!(limits.max_preview_bytes, 65_536);
        assert_eq!(limits.max_archive_entries, 10_000);
    }

    #[test]
    fn detects_disguised_magic_bytes_without_extensions() {
        assert_eq!(
            detect_magic_bytes(b"SQLite format 3\0extra").mime,
            "application/vnd.sqlite3"
        );
        assert_eq!(detect_magic_bytes(b"%PDF-1.7\n").mime, "application/pdf");
        assert_eq!(
            detect_magic_bytes(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]).mime,
            "image/png"
        );
        assert!(detect_magic_bytes(b"hello world\n").is_text);
    }

    #[test]
    fn skips_onedrive_cloud_placeholders() {
        let res = inspect_file(
            Path::new("nonexistent.cloud"),
            true,
            InspectLimits::default(),
        )
        .expect("cloud skip does not open file");
        assert!(res.skipped_cloud_placeholder);
    }
}
