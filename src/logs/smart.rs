use crate::model::{SmartAttribute, SmartSection};

pub fn attr_name(id: u8) -> &'static str {
    match id {
        1 => "Raw_Read_Error_Rate",
        3 => "Spin_Up_Time",
        4 => "Start_Stop_Count",
        5 => "Reallocated_Sector_Ct",
        7 => "Seek_Error_Rate",
        9 => "Power_On_Hours",
        10 => "Spin_Retry_Count",
        12 => "Power_Cycle_Count",
        184 => "End-to-End_Error",
        187 => "Reported_Uncorrect",
        188 => "Command_Timeout",
        190 => "Airflow_Temperature_Cel",
        191 => "G-Sense_Error_Rate",
        192 => "Power-Off_Retract_Count",
        193 => "Load_Cycle_Count",
        194 => "Temperature_Celsius",
        196 => "Reallocated_Event_Count",
        197 => "Current_Pending_Sector",
        198 => "Offline_Uncorrectable",
        199 => "UDMA_CRC_Error_Count",
        200 => "Multi_Zone_Error_Rate",
        240 => "Head_Flying_Hours",
        241 => "Total_LBAs_Written",
        242 => "Total_LBAs_Read",
        _ => "Vendor_Specific",
    }
}

pub fn parse_smart_data(raw: &[u8; 512], thresholds: Option<&[u8; 512]>) -> SmartSection {
    let mut attrs = Vec::new();
    let mut poh = None;
    let mut power_cycles = None;
    let mut realloc = None;
    let mut pending = None;
    let mut uncorr = None;
    let mut crc = None;
    let mut temp = None;
    let mut total_written = None;
    let mut total_read = None;

    for i in 0..30 {
        let off = 2 + i * 12;
        if off + 12 > 512 {
            break;
        }
        let id = raw[off];
        if id == 0 {
            continue;
        }
        let value = raw[off + 3];
        let worst = raw[off + 4];
        let rb = &raw[off + 5..off + 11];
        let raw_val = rb[0] as u64
            | (rb[1] as u64) << 8
            | (rb[2] as u64) << 16
            | (rb[3] as u64) << 24
            | (rb[4] as u64) << 32
            | (rb[5] as u64) << 40;
        let raw_hex = rb.iter().map(|b| format!("{b:02x}")).collect::<String>();

        let thresh = thresholds.and_then(|t| {
            let toff = 2 + i * 12;
            if toff + 12 <= 512 && t[toff] == id {
                Some(t[toff + 1])
            } else {
                None
            }
        });

        let attr = SmartAttribute {
            id,
            name: attr_name(id).to_string(),
            value,
            worst,
            threshold: thresh,
            raw: raw_val,
            raw_hex,
        };

        match id {
            9 => poh = Some(raw_val),
            12 => power_cycles = Some(raw_val),
            5 => realloc = Some(raw_val),
            197 => pending = Some(raw_val),
            198 => uncorr = Some(raw_val),
            199 => crc = Some(raw_val),
            // The current temperature is the low byte; the next byte is min/max.
            194 | 190 => temp = Some((raw_val & 0xFF) as u16),
            241 => total_written = Some(raw_val),
            242 => total_read = Some(raw_val),
            _ => {}
        }
        attrs.push(attr);
    }

    SmartSection {
        power_on_hours: poh,
        power_cycle_count: power_cycles,
        reallocated_sectors: realloc,
        pending_sectors: pending,
        uncorrectable_sectors: uncorr,
        crc_error_count: crc,
        temperature_celsius: temp,
        // Presence of the GPL error/self-test logs is filled in by the scan
        // orchestrator from the General Purpose Log Directory; the SMART
        // data page itself does not answer it, so it starts unknown.
        self_test_log_present: None,
        error_log_present: None,
        error_log_sector_count: None,
        self_test_log_sector_count: None,
        self_test_last_status: None,
        total_lbas_written: total_written,
        total_lbas_read: total_read,
        attributes: attrs,
    }
}

/// NVMe SMART / Health log page (LID 0x02).
/// Returns (data_units_written_512B, percentage_used, critical_warning).
pub fn parse_nvme_smart(log: &[u8]) -> (Option<u64>, Option<u8>, Option<u8>) {
    if log.len() < 512 {
        return (None, None, None);
    }
    let crit = log[0];
    let pct = log[5];
    let duw = u128::from_le_bytes(log[48..64].try_into().unwrap());
    // NVMe reports data units in thousands of 512-byte sectors.
    let duw512 = u64::try_from(duw.saturating_mul(1000)).unwrap_or(u64::MAX);
    (Some(duw512), Some(pct), Some(crit))
}
