use crate::model::HiddenAreaSection;

pub fn evaluate(
    addressable: Option<u64>,
    native_max: Option<u64>,
    dco_max: Option<u64>,
) -> HiddenAreaSection {
    let hidden = match (addressable, native_max) {
        (Some(a), Some(n)) if n > a => Some(n - a),
        _ => None,
    };
    HiddenAreaSection {
        addressable_lba: addressable,
        native_max_lba: native_max,
        dco_max_lba: dco_max,
        hpa_suspected: hidden.map(|h| h > 0).unwrap_or(false),
        dco_suspected: match (dco_max, native_max) {
            (Some(d), Some(n)) => d < n,
            _ => false,
        },
        hidden_sectors: hidden,
    }
}

pub fn dco_max_lba(dco: &[u8; 512]) -> Option<u64> {
    if dco.iter().all(|&b| b == 0) {
        return None;
    }
    // DCO Identify uses the same 48-bit LBA word layout as IDENTIFY (words
    // 100..103 at byte offsets 200..207).
    let w100 = u16::from_le_bytes([dco[200], dco[201]]);
    let w101 = u16::from_le_bytes([dco[202], dco[203]]);
    let w102 = u16::from_le_bytes([dco[204], dco[205]]);
    let w103 = u16::from_le_bytes([dco[206], dco[207]]);
    let lba48 =
        (w100 as u64) | ((w101 as u64) << 16) | ((w102 as u64) << 32) | ((w103 as u64) << 48);
    if lba48 != 0 {
        Some(lba48)
    } else {
        None
    }
}
