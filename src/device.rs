//! Device discovery and management for storage devices.
//!
//! This module handles enumeration and metadata collection for block devices.
//! It uses unsafe code for platform-specific ioctl calls.

#![allow(unsafe_code)]

use crate::error::{Error, Result};
use crate::model::DeviceSummary;
use std::fs::File;
use std::path::Path;

/// A block device / disk discovered on the host, with as much descriptive
/// metadata as the platform exposes without opening the device exclusively.
#[derive(Debug, Clone)]
pub struct DeviceEntry {
    pub path: String,
    /// `"nvme"` or `"ata"` (the high-level probe path).
    pub transport: String,
    pub size_bytes: Option<u64>,
    pub model: Option<String>,
    pub serial: Option<String>,
    pub removable: bool,
    /// Underlying interface name when known (NVMe, USB, SATA, ...).
    pub bus: Option<String>,
}

impl DeviceEntry {
    pub fn summary(&self) -> DeviceSummary {
        DeviceSummary {
            path: self.path.clone(),
            transport: self.transport.clone(),
            size_bytes: self.size_bytes,
            // Enumeration sizes come from the OS, so they are recorded as
            // OS-reported capacity (device-reported capacity is collected
            // during a scan).
            os_size_bytes: self.size_bytes,
        }
    }
}

fn non_empty(s: String) -> Option<String> {
    let t = s.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_string())
    }
}

#[cfg(any(windows, test))]
fn windows_bus_type(code: u64) -> (&'static str, &'static str) {
    match code {
        0 => ("Unknown", "ata"),
        1 => ("SCSI", "ata"),
        2 => ("ATAPI", "ata"),
        3 => ("ATA", "ata"),
        4 => ("1394", "ata"),
        5 => ("SSA", "ata"),
        6 => ("Fibre", "ata"),
        7 => ("USB", "ata"),
        8 => ("RAID", "ata"),
        9 => ("iSCSI", "ata"),
        10 => ("SAS", "ata"),
        11 => ("SATA", "ata"),
        12 => ("SD", "ata"),
        13 => ("MMC", "ata"),
        14 => ("Virtual", "ata"),
        15 => ("File-backed virtual", "ata"),
        16 => ("Spaces", "ata"),
        17 => ("NVMe", "nvme"),
        18 => ("SCM", "ata"),
        19 => ("UFS", "ata"),
        // Newer/less common bus types must not make a physical disk vanish
        // from the device list: show it as Unknown and let the probe's
        // transport detection decide how to talk to it.
        _ => ("Unknown", "ata"),
    }
}

// ---------------------------------------------------------------------------
// Linux
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
pub fn list_devices() -> Result<Vec<DeviceEntry>> {
    use std::fs;
    use std::path::PathBuf;

    let mut out = Vec::new();
    let dir = match fs::read_dir("/sys/block") {
        Ok(d) => d,
        Err(e) => return Err(Error::Io(e)),
    };
    for entry in dir.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with("loop")
            || name.starts_with("ram")
            || name.starts_with("zram")
            || name.starts_with("dm-")
            || name.starts_with("md")
        {
            continue;
        }
        let dev_path = PathBuf::from(format!("/dev/{name}"));
        if !dev_path.exists() {
            continue;
        }
        let sys = entry.path();
        let read_attr = |p: &Path| fs::read_to_string(p).ok();
        let size_bytes = read_attr(&sys.join("size"))
            .and_then(|s| s.trim().parse::<u64>().ok())
            .map(|sectors| sectors.saturating_mul(512));
        let dev = sys.join("device");
        let model = read_attr(&dev.join("model")).and_then(non_empty);
        let vendor = read_attr(&dev.join("vendor")).and_then(non_empty);
        let serial = read_attr(&dev.join("serial"))
            .or_else(|| read_attr(&sys.join("serial")))
            .and_then(non_empty);
        let removable = read_attr(&sys.join("removable"))
            .or_else(|| read_attr(&dev.join("removable")))
            .map(|s| s.trim() == "1")
            .unwrap_or(false);

        let is_nvme = name.starts_with("nvme");
        let transport = if is_nvme { "nvme" } else { "ata" }.to_string();
        let mut parts: Vec<String> = Vec::new();
        if let Some(v) = vendor {
            parts.push(v);
        }
        if let Some(m) = model {
            parts.push(m);
        }
        let model = if parts.is_empty() {
            read_attr(&sys.join("device/model")).and_then(non_empty)
        } else {
            Some(parts.join(" "))
        };

        out.push(DeviceEntry {
            path: dev_path.to_string_lossy().to_string(),
            transport,
            size_bytes,
            model,
            serial,
            removable,
            bus: Some(if is_nvme { "NVMe" } else { "ATA" }.to_string()),
        });
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(out)
}

// ---------------------------------------------------------------------------
// Windows
// ---------------------------------------------------------------------------

/// Run a PowerShell snippet without showing a console window, with a bounded
/// wait so a stuck WMI/CIM provider cannot hang device enumeration forever.
#[cfg(windows)]
fn run_powershell(script: &str) -> Result<String> {
    use std::io::Read;
    use std::os::windows::process::CommandExt;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    // GUI processes have no console; without CREATE_NO_WINDOW every refresh
    // would flash a console window on the user's desktop.
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const ENUMERATION_TIMEOUT: Duration = Duration::from_secs(15);

    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(root) = std::env::var_os("SystemRoot") {
        candidates.push(
            PathBuf::from(root)
                .join("System32")
                .join("WindowsPowerShell")
                .join("v1.0")
                .join("powershell.exe"),
        );
    }
    candidates.push(PathBuf::from("powershell"));

    let mut last_err = None;
    for exe in candidates {
        let spawned = Command::new(&exe)
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn();
        let mut child = match spawned {
            Ok(c) => c,
            Err(e) => {
                last_err = Some(e);
                continue;
            }
        };
        // Drain pipes on helper threads so a chatty provider cannot block on
        // a full pipe while we watch the timeout.
        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();
        let out_thread = std::thread::spawn(move || {
            let mut s = String::new();
            if let Some(mut p) = stdout_pipe {
                let _ = p.read_to_string(&mut s);
            }
            s
        });
        let err_thread = std::thread::spawn(move || {
            let mut s = String::new();
            if let Some(mut p) = stderr_pipe {
                let _ = p.read_to_string(&mut s);
            }
            s
        });

        let started = Instant::now();
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {
                    if started.elapsed() >= ENUMERATION_TIMEOUT {
                        let _ = child.kill();
                        let _ = child.wait();
                        let _ = out_thread.join();
                        let _ = err_thread.join();
                        return Err(Error::Unsupported(format!(
                            "PowerShell/CIM device enumeration did not finish within {} s",
                            ENUMERATION_TIMEOUT.as_secs()
                        )));
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = out_thread.join();
                    let _ = err_thread.join();
                    return Err(Error::Io(e));
                }
            }
        };
        let stdout = out_thread.join().unwrap_or_default();
        let stderr = err_thread.join().unwrap_or_default();
        if !status.success() {
            return Err(Error::Unsupported(format!(
                "could not enumerate physical drives via PowerShell/CIM: {}",
                stderr.trim()
            )));
        }
        return Ok(stdout);
    }
    Err(Error::Io(last_err.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "powershell.exe was not found",
        )
    })))
}

#[cfg(windows)]
pub fn list_devices() -> Result<Vec<DeviceEntry>> {
    use serde_json::Value;

    // MSFT_Disk (Storage management namespace) exposes a numeric BusType that
    // matches STORAGE_BUS_TYPE (7=USB, 11=SATA, 17=NVMe, ...). Win32_DiskDrive
    // reports InterfaceType="IDE" for SATA drives, which is useless for
    // choosing the transport, so it is only used as a fallback.
    let script = r#"Get-CimInstance -Namespace root/Microsoft/Windows/Storage -ClassName MSFT_Disk | Select-Object Number,Model,SerialNumber,Size,BusType | ConvertTo-Json -Compress"#;
    let stdout = run_powershell(script)?;
    let text = stdout.trim();
    if text.is_empty() {
        return Ok(Vec::new());
    }
    let value: Value = serde_json::from_str(text)
        .map_err(|e| Error::Parse(format!("could not parse disk list: {e}")))?;
    let items: Vec<&Value> = match &value {
        Value::Array(a) => a.iter().collect(),
        Value::Object(_) => vec![&value],
        _ => Vec::new(),
    };

    let as_u64 = |v: &Value| -> Option<u64> {
        v.as_u64()
            .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
    };
    let as_str =
        |v: &Value| -> Option<String> { v.as_str().and_then(|s| non_empty(s.to_string())) };

    let mut out = Vec::new();
    for item in items {
        let Some(number) = item.get("Number").and_then(as_u64) else {
            continue;
        };
        let bus_code = item.get("BusType").and_then(as_u64).unwrap_or(0);
        let (bus, transport) = windows_bus_type(bus_code);
        out.push(DeviceEntry {
            path: format!(r"\\.\PhysicalDrive{number}"),
            transport: transport.to_string(),
            size_bytes: item.get("Size").and_then(as_u64),
            model: item.get("Model").and_then(as_str),
            serial: item
                .get("SerialNumber")
                .and_then(as_str)
                .map(|s| s.trim().to_string()),
            removable: matches!(bus, "USB" | "SD" | "MMC"),
            bus: Some(bus.to_string()),
        });
    }

    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(out)
}

// ---------------------------------------------------------------------------
// macOS
// ---------------------------------------------------------------------------

#[cfg(target_os = "macos")]
fn diskutil_info(path: &str) -> Option<std::collections::HashMap<String, String>> {
    let output = std::process::Command::new("diskutil")
        .args(["info", path])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut map = std::collections::HashMap::new();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once(':') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    Some(map)
}

#[cfg(target_os = "macos")]
fn mac_disk_size(info: &std::collections::HashMap<String, String>) -> Option<u64> {
    let raw = info.get("Disk Size")?;
    // Example: "500.3 GB (500277790720 Bytes) (exactly ... 512-Byte-Units)"
    let open = raw.find('(')?;
    let close = raw[open..].find(" Bytes)")? + open;
    raw[open + 1..close].trim().parse::<u64>().ok()
}

#[cfg(target_os = "macos")]
pub fn list_devices() -> Result<Vec<DeviceEntry>> {
    use std::fs;
    let mut names: Vec<(u32, String)> = Vec::new();
    for entry in fs::read_dir("/dev").map_err(Error::Io)?.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if let Some(rest) = name.strip_prefix("disk") {
            if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
                if let Ok(n) = rest.parse::<u32>() {
                    names.push((n, name));
                }
            }
        }
    }
    names.sort();
    let mut out = Vec::new();
    for (_, name) in names {
        let path = format!("/dev/{name}");
        let info = diskutil_info(&path).unwrap_or_default();
        let removable = info
            .get("Removable Media")
            .map(|v| {
                let l = v.to_lowercase();
                l.contains("removable") || l.contains("yes") || l.contains("external")
            })
            .unwrap_or(false);
        let protocol = info.get("Protocol").cloned();
        let is_nvme = protocol
            .as_deref()
            .map(|s| s.to_lowercase().contains("nvme"))
            .unwrap_or(false);
        out.push(DeviceEntry {
            path,
            transport: if is_nvme { "nvme" } else { "ata" }.to_string(),
            size_bytes: mac_disk_size(&info),
            model: info
                .get("Device / Media Name")
                .and_then(|s| non_empty(s.clone())),
            serial: None,
            removable,
            bus: protocol,
        });
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Other targets
// ---------------------------------------------------------------------------

#[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
pub fn list_devices() -> Result<Vec<DeviceEntry>> {
    Err(Error::Unsupported(
        "device enumeration is not implemented on this platform".into(),
    ))
}

pub fn list_block_devices() -> Result<Vec<DeviceSummary>> {
    Ok(list_devices()?.into_iter().map(|d| d.summary()).collect())
}

pub fn open_device(path: &Path) -> Result<File> {
    // On Windows the ATA/NVMe pass-through ioctls are declared with
    // FILE_READ_ACCESS | FILE_WRITE_ACCESS, so the handle must be opened
    // for reading *and* writing even though diskprobe never writes data.
    // Everywhere else a read-only handle is enough.
    #[cfg(windows)]
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .or_else(|_| std::fs::OpenOptions::new().read(true).open(path));
    #[cfg(not(windows))]
    let file = std::fs::OpenOptions::new().read(true).open(path);

    let file = file.map_err(|e| {
        if e.kind() == std::io::ErrorKind::PermissionDenied {
            Error::Permission(format!(
                "cannot open {}: {}. {}",
                path.display(),
                e,
                crate::privilege::elevation_hint()
            ))
        } else {
            Error::Io(e)
        }
    })?;
    Ok(file)
}

/// Basic identity metadata exposed by the OS storage stack without requiring
/// raw ATA/NVMe pass-through (used as a fallback when pass-through is blocked
/// by a USB bridge, RAID controller, virtual disk, or restrictive driver).
#[derive(Debug, Clone, Default)]
pub struct OsDeviceIdentity {
    pub model: Option<String>,
    pub firmware: Option<String>,
    pub serial: Option<String>,
    pub bus_type: Option<String>,
    pub transport: Option<String>,
}

/// Query OS-level device identity metadata for an opened device handle.
/// On Windows this issues `IOCTL_STORAGE_QUERY_PROPERTY` (`StorageDeviceProperty`),
/// which works over USB, SATA, NVMe, RAID, and virtual storage handles even when
/// ATA/NVMe pass-through fails.
pub fn query_os_identity(file: &File) -> Option<OsDeviceIdentity> {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::Ioctl::{
            PropertyStandardQuery, StorageDeviceProperty, IOCTL_STORAGE_QUERY_PROPERTY,
            STORAGE_DEVICE_DESCRIPTOR, STORAGE_PROPERTY_QUERY,
        };
        use windows_sys::Win32::System::IO::DeviceIoControl;

        let query = STORAGE_PROPERTY_QUERY {
            PropertyId: StorageDeviceProperty,
            QueryType: PropertyStandardQuery,
            AdditionalParameters: [0],
        };
        let mut buf = [0u8; 4096];
        let mut returned: u32 = 0;
        // SAFETY: `query` is a valid repr(C) input struct and `buf` is a valid
        // output buffer for the duration of the ioctl call.
        let ok = unsafe {
            DeviceIoControl(
                file.as_raw_handle() as _,
                IOCTL_STORAGE_QUERY_PROPERTY,
                &query as *const _ as *const core::ffi::c_void,
                std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32,
                buf.as_mut_ptr() as *mut core::ffi::c_void,
                buf.len() as u32,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        let desc_size = std::mem::size_of::<STORAGE_DEVICE_DESCRIPTOR>();
        if ok == 0 || (returned as usize) < desc_size {
            return None;
        }
        let valid_len = (returned as usize).min(buf.len());
        // SAFETY: `returned >= size_of::<STORAGE_DEVICE_DESCRIPTOR>()` and we
        // copy out the header with `read_unaligned` to avoid alignment UB.
        let desc = unsafe {
            std::ptr::read_unaligned(buf.as_ptr() as *const STORAGE_DEVICE_DESCRIPTOR)
        };

        let read_cstr = |offset: u32| -> Option<String> {
            let off = offset as usize;
            if off == 0 || off >= valid_len {
                return None;
            }
            let slice = &buf[off..valid_len];
            let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
            let s = String::from_utf8_lossy(&slice[..end]).trim().to_string();
            if s.is_empty() {
                None
            } else {
                Some(s)
            }
        };

        let vendor = read_cstr(desc.VendorIdOffset);
        let product = read_cstr(desc.ProductIdOffset);
        let model = match (vendor, product) {
            (Some(v), Some(p)) if !p.to_lowercase().starts_with(&v.to_lowercase()) => {
                Some(format!("{v} {p}"))
            }
            (_, Some(p)) => Some(p),
            (Some(v), None) => Some(v),
            (None, None) => None,
        };
        let firmware = read_cstr(desc.ProductRevisionOffset);
        let serial = read_cstr(desc.SerialNumberOffset);
        let (bus, transport) = windows_bus_type(desc.BusType as u64);

        if model.is_none() && firmware.is_none() && serial.is_none() && desc.BusType == 0 {
            return None;
        }
        Some(OsDeviceIdentity {
            model,
            firmware,
            serial,
            bus_type: Some(bus.to_string()),
            transport: Some(transport.to_string()),
        })
    }
    #[cfg(not(windows))]
    {
        let _ = file;
        None
    }
}

/// Best-effort byte capacity for an opened device. Used for the media scan
/// when the transport does not expose an IDENTIFY capacity (e.g. on Windows
/// or macOS, where ATA/NVMe pass-through is not available).
pub fn file_size(file: &File, path: &Path) -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        const BLKGETSIZE64: std::os::raw::c_ulong = 0x80081272;
        extern "C" {
            fn ioctl(fd: i32, request: std::os::raw::c_ulong, ...) -> i32;
        }
        let mut size: u64 = 0;
        // SAFETY: BLKGETSIZE64 writes a u64 to the supplied pointer.
        let rc = unsafe { ioctl(file.as_raw_fd(), BLKGETSIZE64, &mut size) };
        if rc == 0 && size > 0 {
            return Some(size);
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::IO::DeviceIoControl;
        const IOCTL_DISK_GET_LENGTH_INFO: u32 = 0x0007_405C;
        let mut size: i64 = 0;
        let mut returned: u32 = 0;
        // SAFETY: DeviceIoControl writes an 8-byte length into `size`.
        let ok = unsafe {
            DeviceIoControl(
                file.as_raw_handle() as _,
                IOCTL_DISK_GET_LENGTH_INFO,
                std::ptr::null(),
                0,
                &mut size as *mut i64 as *mut _,
                std::mem::size_of::<i64>() as u32,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        if ok != 0 && size > 0 {
            return Some(size as u64);
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(info) = diskutil_info(&path.to_string_lossy()) {
            if let Some(size) = mac_disk_size(&info) {
                return Some(size);
            }
        }
    }

    let _ = file;
    std::fs::metadata(path)
        .ok()
        .map(|m| m.len())
        .filter(|&n| n > 0)
}

#[cfg(test)]
mod windows_bus_type_tests {
    use super::windows_bus_type;

    #[test]
    fn windows_storage_bus_types_map_to_the_correct_bus() {
        assert_eq!(windows_bus_type(8), ("RAID", "ata"));
        assert_eq!(windows_bus_type(10), ("SAS", "ata"));
        assert_eq!(windows_bus_type(13), ("MMC", "ata"));
        assert_eq!(windows_bus_type(17), ("NVMe", "nvme"));
        assert_eq!(windows_bus_type(19), ("UFS", "ata"));
        assert_eq!(windows_bus_type(20), ("Unknown", "ata"));
    }
}
