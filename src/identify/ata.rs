use crate::model::{IdentitySection, Psid, PsidStatus};

fn words(raw: &[u8; 512]) -> Vec<u16> {
    raw.as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect()
}

fn ata_string(w: &[u16], start: usize, count: usize) -> Option<String> {
    if start + count > w.len() {
        return None;
    }
    let mut b = Vec::with_capacity(count * 2);
    for &word in &w[start..start + count] {
        // ATA strings are stored big-endian within each 16-bit word.
        b.push((word >> 8) as u8);
        b.push((word & 0xff) as u8);
    }
    let s = String::from_utf8_lossy(&b)
        .trim_matches(|c: char| c == '\0' || c == ' ')
        .to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn lba48_supported(w: &[u16]) -> bool {
    w.get(83).map(|&v| v & 0x0400 != 0).unwrap_or(false)
}

/// Maximum addressable LBA (i.e. capacity - 1), choosing the 48-bit or 28-bit
/// field according to word 83.
fn max_lba(w: &[u16]) -> Option<u64> {
    if lba48_supported(w) && w.len() >= 104 {
        Some(
            (w[100] as u64)
                | ((w[101] as u64) << 16)
                | ((w[102] as u64) << 32)
                | ((w[103] as u64) << 48),
        )
    } else if w.len() >= 62 {
        Some((w[60] as u64) | ((w[61] as u64) << 16))
    } else {
        None
    }
}

fn logical_sector_size(w: &[u16]) -> Option<u32> {
    let word106 = *w.get(106)?;
    if word106 & 0xC000 != 0x4000 {
        return None;
    }

    if word106 & 0x1000 == 0 {
        return Some(512);
    }

    let logical_sector_words = u32::from(*w.get(117)?) | (u32::from(*w.get(118)?) << 16);
    let logical_sector_bytes = logical_sector_words.checked_mul(2)?;
    (logical_sector_bytes >= 512).then_some(logical_sector_bytes)
}

pub fn parse(raw: &[u8; 512]) -> IdentitySection {
    let w = words(raw);

    let serial = ata_string(&w, 10, 10);
    let firmware = ata_string(&w, 23, 4);
    let model = ata_string(&w, 27, 20);

    let wwn = if w.len() >= 112 && (w[108] >> 12) == 0x5 {
        let val: u64 = ((w[108] as u64) << 48)
            | ((w[109] as u64) << 32)
            | ((w[110] as u64) << 16)
            | (w[111] as u64);
        Some(format!("0x{val:016x}"))
    } else {
        None
    };

    // Store capacity as a count of LBAs (max LBA + 1) so it can be multiplied
    // by the sector size directly. `addressable_lba` keeps the raw max LBA for
    // HPA comparison.
    let capacity_lba = max_lba(&w).map(|m| m.saturating_add(1));

    let logical_sector_size = logical_sector_size(&w);

    let rotation_rate_rpm = w.get(217).and_then(|&r| match r {
        0 => None,    // not reported
        1 => Some(0), // non-rotating (SSD)
        x => Some(x as u32),
    });

    IdentitySection {
        model,
        firmware,
        serial,
        part_number: None,
        wwn,
        capacity_lba,
        logical_sector_size,
        rotation_rate_rpm,
        psid: Psid {
            status: PsidStatus::LabelOnly,
            value: None,
            note: "PSID is a TCG/Opal label credential; not exposed by ATA IDENTIFY.".into(),
        },
    }
}

pub fn addressable_lba(raw: &[u8; 512]) -> Option<u64> {
    max_lba(&words(raw))
}

#[cfg(test)]
mod tests {
    use super::logical_sector_size;

    #[test]
    fn sector_size_uses_validity_and_identify_words_117_118() {
        let mut words = vec![0u16; 256];
        words[106] = 0x5000;
        words[117] = 2048;
        assert_eq!(logical_sector_size(&words), Some(4096));

        words[106] = 0x6000;
        assert_eq!(logical_sector_size(&words), Some(512));

        words[106] = 0x1000;
        assert_eq!(logical_sector_size(&words), None);
    }
}
