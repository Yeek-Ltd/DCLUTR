//! Direct NTFS `$MFT` volume reader, binary record parser, and USN Journal refresh boundary.
//!
//! Privacy invariant: DCLUTR strictly ignores deleted/free MFT records (missing `IN_USE`) and
//! never reads resident `$DATA` file contents—only metadata, names, and byte lengths.

pub mod parser;
#[cfg(windows)]
pub mod volume;

pub use parser::{
    DataRun, MftNameLink, MftTreeBuilder, ParsedMftRecord, decode_data_runs, parse_mft_record,
};
#[cfg(windows)]
pub use volume::{MftError, scan_ntfs_volume};

/// NTFS FILE record header flag indicating an active, allocated entry.
pub const MFT_RECORD_IN_USE: u16 = 0x0001;

/// Privacy policy enforced during raw `$MFT` record parsing.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct MftPrivacyPolicy {
    /// Never surface deleted/unallocated MFT entries (prevents forensic snooping).
    pub skip_deleted_records: bool,
    /// Never read payload bytes of small resident `$DATA` attributes (sizes only).
    pub ignore_resident_data_contents: bool,
}

impl Default for MftPrivacyPolicy {
    fn default() -> Self {
        Self {
            skip_deleted_records: true,
            ignore_resident_data_contents: true,
        }
    }
}

/// Returns `true` only when a FILE record header is active (`MFT_RECORD_IN_USE`).
pub const fn is_record_in_use(record_flags: u16) -> bool {
    (record_flags & MFT_RECORD_IN_USE) != 0
}

/// Basic geometry queried from `FSCTL_GET_NTFS_VOLUME_DATA`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct NtfsVolumeInfo {
    pub bytes_per_sector: u32,
    pub bytes_per_cluster: u32,
    pub bytes_per_file_record_segment: u32,
    pub mft_valid_data_length: u64,
}

impl NtfsVolumeInfo {
    /// Estimated total number of MFT records on the volume.
    pub fn estimated_record_count(&self) -> u64 {
        if self.bytes_per_file_record_segment == 0 {
            return 0;
        }
        self.mft_valid_data_length / u64::from(self.bytes_per_file_record_segment)
    }
}

/// Extension hook reserved for v1.1+ USN Change Journal incremental updates.
pub trait UsnJournalHook {
    fn current_journal_id(&self) -> Option<u64>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn estimates_mft_record_count() {
        let info = NtfsVolumeInfo {
            bytes_per_sector: 512,
            bytes_per_cluster: 4096,
            bytes_per_file_record_segment: 1024,
            mft_valid_data_length: 1024 * 1_000_000,
        };
        assert_eq!(info.estimated_record_count(), 1_000_000);
    }

    #[test]
    fn skips_deleted_mft_records_by_default() {
        let policy = MftPrivacyPolicy::default();
        assert!(policy.skip_deleted_records);
        assert!(policy.ignore_resident_data_contents);
        assert!(is_record_in_use(0x0001));
        assert!(is_record_in_use(0x0003));
        assert!(!is_record_in_use(0x0000));
        assert!(!is_record_in_use(0x0002));
    }
}
