use crate::model::{NvmeSection, Psid, PsidStatus};

fn trim_ascii(b: &[u8]) -> Option<String> {
    let s = String::from_utf8_lossy(b)
        .trim_end_matches(['\0', ' '])
        .to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

pub fn parse_ctrl(id: &[u8; 4096]) -> NvmeSection {
    let vendor_id = u16::from_le_bytes([id[0], id[1]]);
    let ssvid = u16::from_le_bytes([id[2], id[3]]);
    let serial = trim_ascii(&id[4..24]);
    let model = trim_ascii(&id[24..64]);
    let firmware = trim_ascii(&id[64..72]);

    NvmeSection {
        serial,
        model,
        firmware,
        vendor_id: Some(vendor_id),
        subsystem_vendor_id: Some(ssvid),
        nguid: None,
        eui64: None,
        supported_log_ids: Vec::new(),
        global_data_erased: None,
        data_units_written: None,
        percentage_used: None,
        error_log_error_count: None,
        firmware_active_slot: None,
        firmware_active_slot_revision: None,
    }
}

fn hex_id(bytes: &[u8]) -> Option<String> {
    if bytes.iter().all(|&b| b == 0) {
        None
    } else {
        Some(bytes.iter().map(|b| format!("{b:02x}")).collect())
    }
}

pub fn apply_ns(section: &mut NvmeSection, ns: &[u8; 4096]) {
    section.nguid = hex_id(&ns[104..120]);
    section.eui64 = hex_id(&ns[120..128]);
}

pub fn ns_size_lba(ns: &[u8; 4096]) -> u64 {
    u64::from_le_bytes(ns[0..8].try_into().unwrap())
}

pub fn ns_sector_size(ns: &[u8; 4096]) -> Option<u32> {
    let flbas = ns[26] & 0x0F;
    let off = 128 + (flbas as usize) * 4;
    if off + 4 > 4096 {
        return None;
    }
    let lbads = ns[off + 2];
    if (9..=16).contains(&lbads) {
        Some(1u32 << lbads)
    } else {
        None
    }
}

pub fn psid_default() -> Psid {
    Psid {
        status: PsidStatus::LabelOnly,
        value: None,
        note: "PSID is a TCG/Opal label credential; not exposed by NVMe Identify.".into(),
    }
}
