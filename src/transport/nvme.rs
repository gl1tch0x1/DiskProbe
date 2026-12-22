//! NVMe admin command transport for reading logs and identification data.
//!
//! This module contains platform-specific implementations for NVMe admin
//! commands. It uses unsafe code for direct system calls which is necessary
//! for low-level NVMe operations.

#![allow(unsafe_code)]

use crate::error::{Error, Result};

#[cfg(target_os = "linux")]
mod imp {
    use super::{Error, Result};
    use std::os::unix::io::AsRawFd;

    extern "C" {
        fn dp_nvme_get_log(
            fd: i32,
            nsid: u32,
            log_id: u8,
            offset: u32,
            len: u32,
            out: *mut u8,
        ) -> i32;
        fn dp_nvme_identify(fd: i32, nsid: u32, cns: u8, out: *mut u8, len: u32) -> i32;
    }

    pub fn identify_ctrl(fd: &impl AsRawFd) -> Result<[u8; 4096]> {
        let mut buf = [0u8; 4096];
        let rc = unsafe { dp_nvme_identify(fd.as_raw_fd(), 0, 1, buf.as_mut_ptr(), 4096) };
        if rc != 0 {
            return Err(Error::Nvme(format!("identify_ctrl rc={rc}")));
        }
        Ok(buf)
    }

    pub fn identify_ns(fd: &impl AsRawFd, nsid: u32) -> Result<[u8; 4096]> {
        let mut buf = [0u8; 4096];
        let rc = unsafe { dp_nvme_identify(fd.as_raw_fd(), nsid, 0, buf.as_mut_ptr(), 4096) };
        if rc != 0 {
            return Err(Error::Nvme(format!("identify_ns nsid={nsid} rc={rc}")));
        }
        Ok(buf)
    }

    pub fn get_log(fd: &impl AsRawFd, nsid: u32, log_id: u8, len: u32) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; len as usize];
        let rc = unsafe { dp_nvme_get_log(fd.as_raw_fd(), nsid, log_id, 0, len, buf.as_mut_ptr()) };
        if rc != 0 {
            return Err(Error::Nvme(format!(
                "get_log log_id=0x{log_id:02x} len={len} rc={rc}"
            )));
        }
        Ok(buf)
    }
}

#[cfg(windows)]
mod imp {
    //! NVMe on Windows goes through `IOCTL_STORAGE_QUERY_PROPERTY` with
    //! "protocol specific" queries (`STORAGE_PROTOCOL_SPECIFIC_DATA`), the
    //! pass-through route smartmontools uses on Windows 10 and later:
    //! Identify Controller / Identify Namespace / Get Log Page are expressed
    //! as protocol data requests and the storport/stornvme driver translates
    //! them to NVMe admin commands.
    //!
    //! Layout of the METHOD_BUFFERED allocation we build:
    //!
    //! ```text
    //!   [0..8)    STORAGE_PROPERTY_QUERY header (PropertyId, QueryType)
    //!   [8..48)   STORAGE_PROTOCOL_SPECIFIC_DATA
    //!   [48..)    data payload (in and out)
    //! ```
    //!
    //! The data payload offset is `sizeof(STORAGE_PROTOCOL_SPECIFIC_DATA)`
    //! counted from the start of the protocol data structure, i.e. byte 48
    //! of the buffer — the same in-place convention smartmontools relies on.

    use super::{Error, Result};
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::System::Ioctl::{
        NVMeDataTypeIdentify, NVMeDataTypeLogPage, PropertyStandardQuery, ProtocolTypeNvme,
        StorageAdapterProtocolSpecificProperty, StorageDeviceProtocolSpecificProperty,
        IOCTL_STORAGE_QUERY_PROPERTY, STORAGE_PROPERTY_ID, STORAGE_PROPERTY_QUERY,
        STORAGE_PROTOCOL_SPECIFIC_DATA,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;

    const PSD_SIZE: usize = std::mem::size_of::<STORAGE_PROTOCOL_SPECIFIC_DATA>();
    /// Offset of `AdditionalParameters` in `STORAGE_PROPERTY_QUERY`; the
    /// 1-byte array plus alignment padding is replaced by the protocol
    /// data, exactly like smartmontools' `STORAGE_PROTOCOL_SPECIFIC_QUERY_WITH_BUFFER`.
    const HDR_SIZE: usize = std::mem::offset_of!(STORAGE_PROPERTY_QUERY, AdditionalParameters);
    const DATA_OFFSET: usize = HDR_SIZE + PSD_SIZE;

    fn query_error(what: &str) -> Error {
        // SAFETY: GetLastError reads thread-local state.
        let code = unsafe { GetLastError() };
        let reason = match code {
            5 => "access denied (run as Administrator)",
            1 | 50 => "not supported (Windows 10+ and an NVMe device required)",
            87 => "invalid parameter",
            _ => "ioctl failed",
        };
        Error::Nvme(format!("{what}: Windows error {code} ({reason})"))
    }

    /// Run one protocol-specific query and return the payload.
    fn protocol_query(
        fd: &impl AsRawHandle,
        what: &str,
        property_id: STORAGE_PROPERTY_ID,
        data_type: u32,
        request_value: u32,     // Identify: CNS value; Log page: LID
        request_sub_value: u32, // Identify: NSID; Log page: 0 (LPOL, always 0 here)
        payload_len: usize,
    ) -> Result<Vec<u8>> {
        assert_eq!(
            PSD_SIZE, 40,
            "STORAGE_PROTOCOL_SPECIFIC_DATA layout changed"
        );
        debug_assert_eq!(HDR_SIZE, 8);

        let mut buf = vec![0u8; DATA_OFFSET + payload_len];

        // Header: PropertyId + QueryType. `AdditionalParameters` is where the
        // protocol-specific data begins (smartmontools overlays the PSD there).
        buf[0..4].copy_from_slice(&property_id.to_le_bytes());
        buf[4..8].copy_from_slice(&PropertyStandardQuery.to_le_bytes());

        // Protocol-specific data.
        let psd = STORAGE_PROTOCOL_SPECIFIC_DATA {
            ProtocolType: ProtocolTypeNvme,
            DataType: data_type,
            ProtocolDataRequestValue: request_value,
            ProtocolDataRequestSubValue: request_sub_value,
            ProtocolDataOffset: PSD_SIZE as u32,
            ProtocolDataLength: payload_len as u32,
            FixedProtocolReturnData: 0,
            ProtocolDataRequestSubValue2: 0,
            ProtocolDataRequestSubValue3: 0,
            ProtocolDataRequestSubValue4: 0,
        };
        // SAFETY: `psd` is a plain repr(C) struct; copying its bytes into
        // the buffer is a raw memory read with no invariants.
        unsafe {
            std::ptr::copy_nonoverlapping(
                &psd as *const _ as *const u8,
                buf.as_mut_ptr().add(HDR_SIZE),
                PSD_SIZE,
            );
        }

        let total = buf.len() as u32;
        let mut returned = 0u32;
        // SAFETY: `buf` is a valid read/write buffer for the duration of the
        // call; the driver fills the protocol data and payload in place.
        let ok = unsafe {
            DeviceIoControl(
                fd.as_raw_handle(),
                IOCTL_STORAGE_QUERY_PROPERTY,
                buf.as_ptr() as *const core::ffi::c_void,
                total,
                buf.as_mut_ptr() as *mut core::ffi::c_void,
                total,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(query_error(what));
        }

        let out = &buf[..];
        // A driver that reports fewer bytes than requested may have filled
        // only a prefix; the zero-initialized tail is not device data.
        if out.len() < DATA_OFFSET || (returned as usize) < DATA_OFFSET + payload_len {
            return Err(Error::Nvme(format!(
                "{what}: short reply ({returned} of {} bytes)",
                DATA_OFFSET + payload_len
            )));
        }
        // Sanity-check the echoed protocol type; a driver that does not
        // understand protocol queries may return the generic descriptor.
        let echo_type = i32::from_le_bytes(out[HDR_SIZE..HDR_SIZE + 4].try_into().unwrap());
        if echo_type != ProtocolTypeNvme {
            return Err(Error::Nvme(format!(
                "{what}: driver replied with protocol type {echo_type} (expected NVMe)"
            )));
        }
        let mut payload = out[DATA_OFFSET..].to_vec();
        payload.truncate(payload_len);
        Ok(payload)
    }

    pub fn identify_ctrl(fd: &impl AsRawHandle) -> Result<[u8; 4096]> {
        // Identify Controller: CNS=0x01, NSID=0 → adapter-scoped property.
        let payload = protocol_query(
            fd,
            "NVMe Identify Controller",
            StorageAdapterProtocolSpecificProperty,
            NVMeDataTypeIdentify as u32,
            1, // CNS 0x01 = controller
            0,
            4096,
        )?;
        let mut out = [0u8; 4096];
        out.copy_from_slice(&payload);
        if out.iter().all(|&b| b == 0) {
            return Err(Error::Nvme(
                "Identify Controller returned an all-zero page".into(),
            ));
        }
        Ok(out)
    }

    pub fn identify_ns(fd: &impl AsRawHandle, nsid: u32) -> Result<[u8; 4096]> {
        // Identify Namespace: CNS=0x00, NSID → device-scoped property.
        let payload = protocol_query(
            fd,
            "NVMe Identify Namespace",
            StorageDeviceProtocolSpecificProperty,
            NVMeDataTypeIdentify as u32,
            0, // CNS 0x00 = active namespace
            nsid,
            4096,
        )?;
        let mut out = [0u8; 4096];
        out.copy_from_slice(&payload);
        Ok(out)
    }

    pub fn get_log(fd: &impl AsRawHandle, _nsid: u32, log_id: u8, len: u32) -> Result<Vec<u8>> {
        // Get Log Page: the protocol query carries only the LID; the log
        // offset (LPOL) is passed through ProtocolDataRequestSubValue on newer
        // drivers — all pages we read start at offset 0, so 0 is correct.
        let payload = protocol_query(
            fd,
            "NVMe Get Log Page",
            StorageDeviceProtocolSpecificProperty,
            NVMeDataTypeLogPage as u32,
            log_id as u32,
            0,
            len as usize,
        )?;
        Ok(payload)
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
mod imp {
    use super::{Error, Result};

    fn unsupported<T>() -> Result<T> {
        Err(Error::Unsupported(
            "NVMe admin commands are not implemented on this platform".into(),
        ))
    }

    pub fn identify_ctrl<T>(_fd: &T) -> Result<[u8; 4096]> {
        unsupported()
    }
    pub fn identify_ns<T>(_fd: &T, _nsid: u32) -> Result<[u8; 4096]> {
        unsupported()
    }
    pub fn get_log<T>(_fd: &T, _nsid: u32, _log_id: u8, _len: u32) -> Result<Vec<u8>> {
        unsupported()
    }
}

pub use imp::*;
