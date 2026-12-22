use crate::error::Result;
use chrono::{DateTime, TimeZone, Utc};

#[derive(Debug, Clone, Default)]
#[allow(dead_code)]
pub struct UsbStorTimes {
    pub first_install: Option<DateTime<Utc>>,
    pub last_install: Option<DateTime<Utc>>,
    pub last_arrival: Option<DateTime<Utc>>,
    pub last_removal: Option<DateTime<Utc>>,
}

/// Device property store GUID that holds the install/arrival/removal FILETIMEs.
#[cfg(windows)]
const PROP_GUID: &str = "{83da6326-97a6-4088-9453-a1923f573b29}";

#[cfg(windows)]
fn filetime_to_dt(ft: i64) -> Option<DateTime<Utc>> {
    if ft <= 0 {
        return None;
    }
    // FILETIME is 100-ns intervals since 1601-01-01.
    let unix_ns = (ft as i128) * 100 - 11_644_473_600i128 * 1_000_000_000i128;
    let secs = (unix_ns / 1_000_000_000) as i64;
    Utc.timestamp_opt(secs, 0).single()
}

#[cfg(windows)]
pub fn read_usbstor_times(serial: &str) -> Result<UsbStorTimes> {
    use winreg::enums::*;
    use winreg::RegKey;

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let usbstor = match hklm.open_subkey(r"SYSTEM\CurrentControlSet\Enum\USBSTOR") {
        Ok(k) => k,
        Err(_) => return Ok(UsbStorTimes::default()),
    };

    let needle = serial.to_lowercase();
    for name in usbstor.enum_keys().filter_map(std::result::Result::ok) {
        let dev = match usbstor.open_subkey(&name) {
            Ok(k) => k,
            Err(_) => continue,
        };
        for inst in dev.enum_keys().filter_map(std::result::Result::ok) {
            // The serial lives in the instance ID, not the class key name.
            if !inst.to_lowercase().contains(&needle) {
                continue;
            }
            let props = match dev.open_subkey(format!(r"{}\Properties\{}", inst, PROP_GUID)) {
                Ok(k) => k,
                Err(_) => continue,
            };
            let out = UsbStorTimes {
                first_install: read_ft(&props, "0065"),
                last_install: read_ft(&props, "0064"),
                last_arrival: read_ft(&props, "0066"),
                last_removal: read_ft(&props, "0067"),
            };
            if out.first_install.is_some() || out.last_arrival.is_some() {
                return Ok(out);
            }
        }
    }
    Ok(UsbStorTimes::default())
}

#[cfg(windows)]
fn read_ft(props: &winreg::RegKey, id: &str) -> Option<DateTime<Utc>> {
    let key = props.open_subkey(id).ok()?;
    // The timestamp is the default (unnamed) REG_BINARY value of the key.
    for value_name in ["", "Data"] {
        if let Ok(v) = key.get_raw_value(value_name) {
            if v.bytes.len() >= 8 {
                let mut b = [0u8; 8];
                b.copy_from_slice(&v.bytes[..8]);
                return filetime_to_dt(i64::from_le_bytes(b));
            }
        }
    }
    None
}

#[cfg(not(windows))]
pub fn read_usbstor_times(_serial: &str) -> Result<UsbStorTimes> {
    Ok(UsbStorTimes::default())
}
