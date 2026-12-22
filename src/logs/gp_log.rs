pub const GENERAL_PURPOSE_LOG_DIRECTORY_ADDRESS: u8 = 0x00;
/// SMART comprehensive error log (General Purpose Logging log address 0x01).
pub const SMART_ERROR_LOG_ADDRESS: u8 = 0x01;
/// Extended SMART self-test log (General Purpose Logging log address 0x06).
pub const SMART_SELF_TEST_LOG_ADDRESS: u8 = 0x06;

/// Whether a GPL directory advertises at least one data sector for a log
/// address. `None` when the directory slice is too short to contain the
/// entry (directory unreadable/truncated), distinct from "advertised 0".
pub fn log_advertised(directory: &[u8], log_address: u8) -> Option<bool> {
    sector_count(directory, log_address).map(|n| n > 0)
}

/// Return the number of sectors advertised for a log address in the GPL
/// directory (one little-endian 16-bit entry per log address).
pub fn sector_count(directory: &[u8], log_address: u8) -> Option<u16> {
    let offset = usize::from(log_address) * 2;
    let entry = directory.get(offset..offset + 2)?;
    Some(u16::from_le_bytes([entry[0], entry[1]]))
}

#[cfg(test)]
mod tests {
    use super::sector_count;

    #[test]
    fn reads_sector_count_from_log_address_entry() {
        let mut directory = [0u8; 512];
        let offset = usize::from(0xA6u8) * 2;
        directory[offset..offset + 2].copy_from_slice(&12u16.to_le_bytes());

        assert_eq!(sector_count(&directory, 0xA6), Some(12));
        assert_eq!(sector_count(&directory, 0xA5), Some(0));
    }

    #[test]
    fn rejects_truncated_directory() {
        assert_eq!(sector_count(&[0u8; 4], 0xA6), None);
    }
}
