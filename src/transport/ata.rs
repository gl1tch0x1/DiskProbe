//! ATA command transport for identifying and reading SMART/FARM data.
//!
//! This module contains platform-specific implementations for sending ATA
//! commands to storage devices. It uses unsafe code for direct system calls
//! which is necessary for low-level disk operations.

#![allow(unsafe_code)]

use crate::error::{Error, Result};

fn validate_log_page_range(page: u8, count: u16) -> Result<()> {
    if count == 0 {
        return Err(Error::Ata(
            "READ LOG EXT sector count must be greater than zero".into(),
        ));
    }

    let last_page = u32::from(page) + u32::from(count) - 1;
    if last_page > u32::from(u8::MAX) {
        return Err(Error::Ata(format!(
            "READ LOG EXT page range {}..={last_page} exceeds the 8-bit page number",
            page
        )));
    }

    Ok(())
}

fn ata_status_error(what: &str, status: u8, error: u8) -> Error {
    let abort_note = if error & 0x04 != 0 {
        " (ABRT: command aborted by device)"
    } else {
        ""
    };
    Error::AtaStatus(format!(
        "{what}: ATA status 0x{status:02X}, error register 0x{error:02X}{abort_note}"
    ))
}

#[cfg(target_os = "linux")]
mod imp {
    use super::{Error, Result};
    use std::os::unix::io::AsRawFd;

    extern "C" {
        fn dp_ata_identify(fd: i32, out: *mut u16) -> i32;
        fn dp_ata_read_log_ext(
            fd: i32,
            log_address: u8,
            page: u8,
            count: u16,
            out: *mut u8,
            out_len: usize,
        ) -> i32;
        fn dp_ata_read_native_max(fd: i32, native_lba: *mut u64) -> i32;
        fn dp_ata_dco_identify(fd: i32, out: *mut u8, out_len: usize) -> i32;
        fn dp_ata_smart_read_data(fd: i32, out: *mut u8, out_len: usize) -> i32;
        fn dp_ata_smart_read_thresholds(fd: i32, out: *mut u8, out_len: usize) -> i32;
    }

    pub fn identify(fd: &impl AsRawFd) -> Result<[u8; 512]> {
        let mut raw = [0u16; 256];
        let rc = unsafe { dp_ata_identify(fd.as_raw_fd(), raw.as_mut_ptr()) };
        if rc != 0 {
            return Err(Error::Ata(format!("identify ioctl rc={rc}")));
        }
        let mut bytes = [0u8; 512];
        for (i, w) in raw.iter().enumerate() {
            bytes[i * 2] = (w & 0xff) as u8;
            bytes[i * 2 + 1] = (w >> 8) as u8;
        }
        Ok(bytes)
    }

    pub fn read_log_ext(
        fd: &impl AsRawFd,
        log_address: u8,
        page: u8,
        count: u16,
    ) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; (count as usize) * 512];
        let rc = unsafe {
            dp_ata_read_log_ext(
                fd.as_raw_fd(),
                log_address,
                page,
                count,
                buf.as_mut_ptr(),
                buf.len(),
            )
        };
        if rc != 0 {
            return Err(Error::Ata(format!(
                "read_log_ext log=0x{log_address:02x} page={page} rc={rc}"
            )));
        }
        Ok(buf)
    }

    pub fn read_native_max(fd: &impl AsRawFd) -> Result<Option<u64>> {
        let mut lba = 0u64;
        let rc = unsafe { dp_ata_read_native_max(fd.as_raw_fd(), &mut lba) };
        if rc == 0 {
            Ok(Some(lba))
        } else {
            Err(Error::Ata(format!(
                "READ NATIVE MAX ADDRESS EXT failed (native return code {rc})"
            )))
        }
    }

    pub fn dco_identify(fd: &impl AsRawFd) -> Result<Option<[u8; 512]>> {
        let mut buf = [0u8; 512];
        let rc = unsafe { dp_ata_dco_identify(fd.as_raw_fd(), buf.as_mut_ptr(), buf.len()) };
        if rc == 0 {
            Ok(Some(buf))
        } else {
            Err(Error::Ata(format!(
                "DEVICE CONFIGURATION IDENTIFY failed (native return code {rc})"
            )))
        }
    }

    pub fn smart_read_data(fd: &impl AsRawFd) -> Result<[u8; 512]> {
        let mut buf = [0u8; 512];
        let rc = unsafe { dp_ata_smart_read_data(fd.as_raw_fd(), buf.as_mut_ptr(), buf.len()) };
        if rc != 0 {
            return Err(Error::Ata(format!("smart_read_data rc={rc}")));
        }
        Ok(buf)
    }

    pub fn smart_read_thresholds(fd: &impl AsRawFd) -> Result<Option<[u8; 512]>> {
        let mut buf = [0u8; 512];
        let rc =
            unsafe { dp_ata_smart_read_thresholds(fd.as_raw_fd(), buf.as_mut_ptr(), buf.len()) };
        if rc == 0 {
            Ok(Some(buf))
        } else {
            Err(Error::Ata(format!(
                "SMART READ THRESHOLDS failed (native return code {rc})"
            )))
        }
    }
}

#[cfg(windows)]
mod imp {
    //! ATA pass-through on Windows uses `IOCTL_ATA_PASS_THROUGH`
    //! (`ATA_PASS_THROUGH_EX`), the same mechanism smartmontools uses for
    //! SATA drives: the 8-byte task file carries the ATA registers, and the
    //! transfer data lives in the same METHOD_BUFFERED allocation, right
    //! after the header.
    //!
    //! The ioctl is declared with FILE_READ_ACCESS | FILE_WRITE_ACCESS, so
    //! the device handle must have been opened with read+write access (see
    //! `device::open_device`, which tries that first).

    use super::{Error, Result};
    use std::mem::{offset_of, size_of};
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::Storage::IscsiDisc::{
        ATA_FLAGS_48BIT_COMMAND, ATA_FLAGS_DATA_IN, ATA_FLAGS_NO_MULTIPLE, ATA_PASS_THROUGH_EX,
        IOCTL_ATA_PASS_THROUGH,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;

    // Register order (IDEREGS) inside CurrentTaskFile / PreviousTaskFile.
    // On input index 6 holds the command; on output index 0 holds the error
    // register and index 6 the status register.
    const TF_FEATURES: usize = 0;
    const TF_SECTOR_COUNT: usize = 1;
    const TF_LBA_LOW: usize = 2;
    const TF_LBA_MID: usize = 3;
    const TF_LBA_HIGH: usize = 4;
    const TF_DEVICE: usize = 5;
    const TF_COMMAND_STATUS: usize = 6;

    const ATA_IDENTIFY_DEVICE: u8 = 0xEC;
    const ATA_READ_LOG_EXT: u8 = 0x2F;
    const ATA_READ_NATIVE_MAX_EXT: u8 = 0x27;
    const ATA_DEVICE_CONFIG_IDENTIFY: u8 = 0xB1;
    const ATA_SMART_CMD: u8 = 0xB0;
    const SMART_READ_DATA: u8 = 0xD0;
    const SMART_READ_THRESHOLDS: u8 = 0xD1;
    const SMART_CYL_LOW: u8 = 0x4F;
    const SMART_CYL_HIGH: u8 = 0xC2;

    /// Drive 0 selected; the LBA bit (0x40) is added for 48-bit commands.
    const DEVICE_SELECT: u8 = 0xA0;

    const STATUS_ERR: u8 = 0x01;
    const STATUS_DRQ: u8 = 0x08;
    const STATUS_BSY: u8 = 0x80;

    /// READ LOG EXT is issued one sector per ioctl because Windows storage
    /// drivers may only complete one interrupt/DRQ transfer per command.
    const SECTOR_SIZE: usize = 512;

    #[repr(C)]
    struct AtaPassThroughBuffer {
        apt: ATA_PASS_THROUGH_EX,
        data: [u8; SECTOR_SIZE],
    }

    fn ioctl_error(what: &str) -> Error {
        // SAFETY: GetLastError reads thread-local state.
        let code = unsafe { GetLastError() };
        let reason = match code {
            5 => "access denied (run as Administrator; the device handle needs read+write access)",
            1 | 50 => "not supported by this driver or device",
            87 => "invalid parameter",
            _ => "ioctl failed",
        };
        Error::Ata(format!("{what}: Windows error {code} ({reason})"))
    }

    /// Issue one ATA command. `current` is the input task file; on return it
    /// holds the output registers. `previous` (48-bit commands) carries the
    /// upper bytes of the 16-bit registers. `data_len` is the DATA-IN size.
    fn run_command(
        fd: &impl AsRawHandle,
        what: &str,
        current: &mut [u8; 8],
        previous: Option<&mut [u8; 8]>,
        data_len: usize,
        extra_flags: u32,
    ) -> Result<AtaPassThroughBuffer> {
        if data_len > SECTOR_SIZE {
            return Err(Error::Ata(format!(
                "{what}: transfer size {data_len} exceeds the {SECTOR_SIZE}-byte Windows ATA pass-through buffer"
            )));
        }

        let mut ab = AtaPassThroughBuffer {
            apt: ATA_PASS_THROUGH_EX {
                Length: size_of::<ATA_PASS_THROUGH_EX>() as u16,
                AtaFlags: 0,
                PathId: 0,
                TargetId: 0,
                Lun: 0,
                ReservedAsUchar: 0,
                DataTransferLength: 0,
                TimeOutValue: 30,
                ReservedAsUlong: 0,
                DataBufferOffset: offset_of!(AtaPassThroughBuffer, data),
                PreviousTaskFile: [0; 8],
                CurrentTaskFile: [0; 8],
            },
            data: [0; SECTOR_SIZE],
        };
        ab.apt.CurrentTaskFile = *current;
        let mut flags = extra_flags;
        if data_len > 0 {
            flags |= ATA_FLAGS_DATA_IN;
            ab.apt.DataTransferLength = data_len as u32;
        }
        if let Some(ref prev) = previous {
            ab.apt.PreviousTaskFile = **prev;
            flags |= ATA_FLAGS_48BIT_COMMAND;
        }
        ab.apt.AtaFlags = flags as u16;

        let total = size_of::<AtaPassThroughBuffer>() as u32;
        let mut returned = 0u32;
        // SAFETY: `ab` is a valid read/write buffer of `total` bytes for the
        // duration of the call; the output registers are written back into it.
        let ok = unsafe {
            DeviceIoControl(
                fd.as_raw_handle(),
                IOCTL_ATA_PASS_THROUGH,
                &ab as *const _ as *const core::ffi::c_void,
                total,
                &mut ab as *mut _ as *mut core::ffi::c_void,
                total,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(ioctl_error(what));
        }

        *current = ab.apt.CurrentTaskFile;
        if let Some(prev) = previous {
            *prev = ab.apt.PreviousTaskFile;
        }
        let status = current[TF_COMMAND_STATUS];
        if status & (STATUS_ERR | STATUS_DRQ | STATUS_BSY) != 0 {
            return Err(super::ata_status_error(what, status, current[TF_FEATURES]));
        }
        Ok(ab)
    }

    pub fn identify(fd: &impl AsRawHandle) -> Result<[u8; 512]> {
        let mut tf = [0u8; 8];
        tf[TF_SECTOR_COUNT] = 1;
        tf[TF_DEVICE] = DEVICE_SELECT;
        tf[TF_COMMAND_STATUS] = ATA_IDENTIFY_DEVICE;
        let ab = run_command(fd, "ATA IDENTIFY DEVICE", &mut tf, None, 512, 0)?;
        let mut out = [0u8; 512];
        out.copy_from_slice(&ab.data[..512]);
        if out.iter().all(|&b| b == 0) {
            return Err(Error::Ata(
                "IDENTIFY DEVICE returned an all-zero page".into(),
            ));
        }
        Ok(out)
    }

    pub fn read_log_ext(
        fd: &impl AsRawHandle,
        log_address: u8,
        page: u8,
        count: u16,
    ) -> Result<Vec<u8>> {
        super::validate_log_page_range(page, count)?;
        // 48-bit READ LOG EXT (ACS): log address in LBA low, page number in
        // LBA mid, Features zero — matching libata's ata_read_log_page and
        // smartmontools' ataReadLogExt.
        //
        // IOCTL_ATA_PASS_THROUGH completes a single interrupt/DRQ data
        // transfer per command (smartmontools hit the same limit), so each
        // sector is fetched with its own ioctl: consecutive pages are
        // addressed through the page-number register.
        let mut out = Vec::with_capacity(count as usize * 512);
        for i in 0..count {
            let cur_page = (u16::from(page) + i) as u8;
            let mut tf = [0u8; 8];
            tf[TF_SECTOR_COUNT] = 1;
            tf[TF_LBA_LOW] = log_address;
            tf[TF_LBA_MID] = cur_page;
            tf[TF_DEVICE] = DEVICE_SELECT | 0x40;
            tf[TF_COMMAND_STATUS] = ATA_READ_LOG_EXT;
            let mut prev = [0u8; 8];
            let ab = match run_command(
                fd,
                "ATA READ LOG EXT",
                &mut tf,
                Some(&mut prev),
                512,
                ATA_FLAGS_NO_MULTIPLE,
            ) {
                Ok(ab) => ab,
                Err(Error::Ata(message)) => {
                    return Err(Error::Ata(format!(
                        "READ LOG EXT log=0x{log_address:02X} page={cur_page} ({} of {count}): {message}",
                        i + 1
                    )));
                }
                Err(Error::AtaStatus(message)) => {
                    return Err(Error::AtaStatus(format!(
                        "READ LOG EXT log=0x{log_address:02X} page={cur_page} ({} of {count}): {message}",
                        i + 1
                    )));
                }
                Err(error) => return Err(error),
            };
            out.extend_from_slice(&ab.data[..512]);
        }
        Ok(out)
    }

    pub fn read_native_max(fd: &impl AsRawHandle) -> Result<Option<u64>> {
        // READ NATIVE MAX ADDRESS EXT (48-bit): the native LBA comes back in
        // the output task files — current = LBA 23:0, previous = LBA 47:24.
        let mut tf = [0u8; 8];
        tf[TF_DEVICE] = DEVICE_SELECT | 0x40;
        tf[TF_COMMAND_STATUS] = ATA_READ_NATIVE_MAX_EXT;
        let mut prev = [0u8; 8];
        match run_command(
            fd,
            "ATA READ NATIVE MAX ADDRESS EXT",
            &mut tf,
            Some(&mut prev),
            0,
            0,
        ) {
            Ok(_) => Ok(Some(
                ((prev[TF_LBA_HIGH] as u64) << 40)
                    | ((prev[TF_LBA_MID] as u64) << 32)
                    | ((prev[TF_LBA_LOW] as u64) << 24)
                    | ((tf[TF_LBA_HIGH] as u64) << 16)
                    | ((tf[TF_LBA_MID] as u64) << 8)
                    | (tf[TF_LBA_LOW] as u64),
            )),
            Err(error) => Err(error),
        }
    }

    pub fn dco_identify(fd: &impl AsRawHandle) -> Result<Option<[u8; 512]>> {
        let mut tf = [0u8; 8];
        tf[TF_FEATURES] = 0xC2;
        tf[TF_SECTOR_COUNT] = 1;
        tf[TF_DEVICE] = DEVICE_SELECT;
        tf[TF_COMMAND_STATUS] = ATA_DEVICE_CONFIG_IDENTIFY;
        match run_command(
            fd,
            "ATA DEVICE CONFIGURATION IDENTIFY",
            &mut tf,
            None,
            512,
            0,
        ) {
            Ok(ab) => {
                let mut out = [0u8; 512];
                out.copy_from_slice(&ab.data[..512]);
                Ok(Some(out))
            }
            Err(error) => Err(error),
        }
    }

    pub fn smart_read_data(fd: &impl AsRawHandle) -> Result<[u8; 512]> {
        let mut tf = [0u8; 8];
        tf[TF_FEATURES] = SMART_READ_DATA;
        tf[TF_SECTOR_COUNT] = 1;
        tf[TF_LBA_MID] = SMART_CYL_LOW;
        tf[TF_LBA_HIGH] = SMART_CYL_HIGH;
        tf[TF_DEVICE] = DEVICE_SELECT;
        tf[TF_COMMAND_STATUS] = ATA_SMART_CMD;
        let ab = run_command(fd, "ATA SMART READ DATA", &mut tf, None, 512, 0)?;
        let mut out = [0u8; 512];
        out.copy_from_slice(&ab.data[..512]);
        Ok(out)
    }

    pub fn smart_read_thresholds(fd: &impl AsRawHandle) -> Result<Option<[u8; 512]>> {
        let mut tf = [0u8; 8];
        tf[TF_FEATURES] = SMART_READ_THRESHOLDS;
        tf[TF_SECTOR_COUNT] = 1;
        tf[TF_LBA_MID] = SMART_CYL_LOW;
        tf[TF_LBA_HIGH] = SMART_CYL_HIGH;
        tf[TF_DEVICE] = DEVICE_SELECT;
        tf[TF_COMMAND_STATUS] = ATA_SMART_CMD;
        match run_command(fd, "ATA SMART READ THRESHOLD", &mut tf, None, 512, 0) {
            Ok(ab) => {
                let mut out = [0u8; 512];
                out.copy_from_slice(&ab.data[..512]);
                Ok(Some(out))
            }
            Err(error) => Err(error),
        }
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
mod imp {
    use super::{Error, Result};

    fn unsupported<T>() -> Result<T> {
        Err(Error::Unsupported(
            "ATA pass-through is not implemented on this platform".into(),
        ))
    }

    pub fn identify<T>(_fd: &T) -> Result<[u8; 512]> {
        unsupported()
    }
    pub fn read_log_ext<T>(_fd: &T, _log: u8, _page: u8, _count: u16) -> Result<Vec<u8>> {
        unsupported()
    }
    pub fn read_native_max<T>(_fd: &T) -> Result<Option<u64>> {
        unsupported()
    }
    pub fn dco_identify<T>(_fd: &T) -> Result<Option<[u8; 512]>> {
        unsupported()
    }
    pub fn smart_read_data<T>(_fd: &T) -> Result<[u8; 512]> {
        unsupported()
    }
    pub fn smart_read_thresholds<T>(_fd: &T) -> Result<Option<[u8; 512]>> {
        unsupported()
    }
}

pub use imp::*;

#[cfg(test)]
mod tests {
    use super::{ata_status_error, validate_log_page_range};

    #[test]
    fn ata_abort_status_is_identified_as_a_device_response() {
        let error = ata_status_error("SMART READ DATA", 0x51, 0x04);
        assert!(matches!(
            error,
            crate::error::Error::AtaStatus(message) if message.contains("ABRT")
        ));
    }

    #[test]
    fn log_page_range_accepts_last_page_and_full_range() {
        assert!(validate_log_page_range(255, 1).is_ok());
        assert!(validate_log_page_range(254, 2).is_ok());
        assert!(validate_log_page_range(0, 256).is_ok());
    }

    #[test]
    fn log_page_range_rejects_zero_count_and_page_wrap() {
        assert!(validate_log_page_range(0, 0).is_err());
        assert!(validate_log_page_range(255, 2).is_err());
        assert!(validate_log_page_range(0, 257).is_err());
    }
}
