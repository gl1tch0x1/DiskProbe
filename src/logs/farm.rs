use crate::model::FarmSection;

pub const FARM_LOG_ADDRESS: u8 = 0xA6;
pub const FARM_PAGE_HEADER: u8 = 0x00;
pub const FARM_PAGE_DRIVE_INFO: u8 = 0x01;

fn u64_at(page: &[u8], off: usize) -> Option<u64> {
    page.get(off..off + 8)
        .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
}

fn ascii_at(page: &[u8], off: usize, len: usize) -> Option<String> {
    let s = String::from_utf8_lossy(page.get(off..off + len)?)
        .trim_matches(|c: char| c == '\0' || c == ' ')
        .to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

pub fn parse_page1(page: &[u8]) -> FarmSection {
    if page.len() < 512 {
        return unavailable("FARM page 1 too short");
    }
    // An all-zero page means the bridge/controller returned an empty buffer
    // rather than a real log; do not surface it as parsed FARM data.
    if page[..512].iter().all(|&b| b == 0) {
        return unavailable("FARM page 1 is all zero (unsupported or bridge-masked)");
    }

    FarmSection {
        available: true,
        serial: ascii_at(page, 16, 8),
        firmware: ascii_at(page, 32, 8),
        wwn: u64_at(page, 24),
        power_on_hours: u64_at(page, 51),
        power_cycle_count: None,
        assembly_date_yyww: None,
        raw_pages_read: page.iter().copied().collect(),
        note: "FARM field offsets are firmware-dependent. Cross-check with IDENTIFY and SMART."
            .into(),
    }
}

pub fn unavailable(reason: &str) -> FarmSection {
    FarmSection {
        available: false,
        serial: None,
        firmware: None,
        wwn: None,
        power_on_hours: None,
        power_cycle_count: None,
        assembly_date_yyww: None,
        raw_pages_read: Vec::new(),
        note: reason.to_string(),
    }
}
