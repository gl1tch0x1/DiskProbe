pub const LID_SUPPORTED_LOG_PAGES: u8 = 0x00;
pub const LID_ERROR_INFO: u8 = 0x01;
pub const LID_SMART_HEALTH: u8 = 0x02;
pub const LID_FIRMWARE_SLOT_INFO: u8 = 0x03;
pub const LID_SANITIZE_STATUS: u8 = 0x81;

/// Error count from the first 64-byte entry of the Error Information log
/// (LID 0x01): bytes 0..8 hold the error count for that entry. `None` when
/// the returned log is shorter than one entry header.
pub fn error_info_first_error_count(log: &[u8]) -> Option<u64> {
    log.get(0..8)
        .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
}

/// Parse the Firmware Slot Information log (LID 0x03, 512 bytes): the
/// Active Firmware Information dword at bytes 0..4 has the active slot in
/// bits 2..0; each slot's firmware revision is a 48-byte ASCII field
/// starting at byte 16 (slot 1), 64 (slot 2), and so on. Returns
/// `(active_slot, revision)` for the active slot when present and nonempty.
pub fn parse_firmware_slot_info(log: &[u8]) -> (Option<u8>, Option<String>) {
    if log.len() < 64 {
        return (None, None);
    }
    let afi = u32::from_le_bytes(log[0..4].try_into().unwrap());
    let slot = (afi & 0x7) as u8;
    if slot == 0 || slot > 8 {
        return (None, None);
    }
    let start = 16 + (slot as usize - 1) * 48;
    let Some(bytes) = log.get(start..start + 48) else {
        return (Some(slot), None);
    };
    let s = String::from_utf8_lossy(bytes)
        .trim_matches(|c: char| c == '\0' || c == ' ')
        .to_string();
    (Some(slot), if s.is_empty() { None } else { Some(s) })
}

/// Parse the Supported Log Pages bitmap (1024 bytes = 8192 bits).
///
/// Log IDs are 8-bit, so only the first 256 bits (32 bytes) are meaningful;
/// anything beyond that is reserved and must not be wrapped into `u8` (which
/// would fabricate duplicate/incorrect IDs).
pub fn parse_supported_pages(buf: &[u8]) -> Vec<u8> {
    let mut seen = [false; 256];
    for (i, &byte) in buf.iter().enumerate().take(32) {
        for bit in 0..8 {
            if byte & (1 << bit) != 0 {
                seen[i * 8 + bit] = true;
            }
        }
    }
    (1u16..256)
        .filter(|&lid| seen[lid as usize])
        .map(|lid| lid as u8)
        .collect()
}

pub fn global_data_erased(sanitize_log: &[u8]) -> Option<bool> {
    if sanitize_log.len() < 2 {
        return None;
    }
    let sstat = u16::from_le_bytes([sanitize_log[0], sanitize_log[1]]);
    Some((sstat & 0x0100) != 0)
}
