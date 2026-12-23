//! End-to-end device probe with structured progress and log events.
//!
//! The CLI and GUI both drive [`scan_device_with_progress`], so every step of
//! the process can be surfaced to the user instead of being hidden behind
//! `eprintln!` warnings.

use crate::error::{Error, Result};
use crate::model;
use crate::privilege;
use crate::{
    device, health, hidden_area, identify, logs, media, partitions, scoring, timeline, transport,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanStage {
    Prepare,
    Identify,
    Logs,
    Timeline,
    Partitions,
    Media,
    Manifest,
    Score,
}

impl ScanStage {
    pub fn label(self) -> &'static str {
        match self {
            ScanStage::Prepare => "Preparing device",
            ScanStage::Identify => "Identify / HPA / DCO",
            ScanStage::Logs => "SMART / FARM / NVMe logs",
            ScanStage::Timeline => "Timeline",
            ScanStage::Partitions => "Partition tables",
            ScanStage::Media => "Media scan",
            ScanStage::Manifest => "Building manifest",
            ScanStage::Score => "Scoring",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    Info,
    Warn,
    Error,
}

impl LogLevel {
    pub fn tag(self) -> &'static str {
        match self {
            LogLevel::Info => "INFO",
            LogLevel::Warn => "WARN",
            LogLevel::Error => "ERROR",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ScanLog {
    pub level: LogLevel,
    pub stage: ScanStage,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct ScanProgress {
    pub stage: ScanStage,
    pub detail: String,
    /// Progress within the current stage.
    pub stage_fraction: f32,
    /// Progress across the whole scan, 0.0..=1.0.
    pub overall: f32,
    pub current: u64,
    pub total: u64,
    /// "bytes", "steps" or "" (unquantified stage).
    pub unit: &'static str,
}

#[derive(Debug, Clone)]
pub enum ScanEvent {
    Progress(ScanProgress),
    Log(ScanLog),
}

/// Evidence source labels used in provenance records.
pub const ATA_PASSTHROUGH_SOURCE: &str =
    "ATA pass-through (Linux SG_IO / Windows IOCTL_ATA_PASS_THROUGH)";
pub const NVME_ADMIN_SOURCE: &str =
    "NVMe admin (Linux NVME_IOCTL_ADMIN_CMD / Windows IOCTL_STORAGE_QUERY_PROPERTY)";
pub const RAW_READ_SOURCE: &str = "streamed raw read (read-only device handle)";
pub const OS_SOURCE: &str = "OS device metadata";

#[derive(Debug, Clone, Default)]
pub struct ScanOptions {
    /// Also write a block-granularity manifest to this path. With the media
    /// scan enabled the manifest is built in the same single read pass.
    pub manifest_path: Option<PathBuf>,
    /// Skip the full media scan and manifest.
    pub no_media: bool,
    /// Transport hint from device enumeration (`"nvme"` / `"ata"`). Useful on
    /// platforms whose device names do not contain `nvme`.
    pub transport_hint: Option<String>,
    /// Extra whole-segment read attempts before smaller-read fallback during
    /// the media scan. `0` (the `Default`) means the recommended value (2);
    /// callers that offer an explicit control should pass their value here.
    pub read_retries: u32,
}

/// Upper bound on extra whole-segment attempts. Without a cap, an extreme
/// `--retries` value would keep retrying a failing chunk for hours.
pub const MAX_SCAN_RETRIES: u32 = 16;

pub fn effective_retries(opts: &ScanOptions) -> u32 {
    if opts.read_retries == 0 {
        2
    } else {
        opts.read_retries.min(MAX_SCAN_RETRIES)
    }
}

fn prov_failed(
    list: &mut Vec<model::SourceStatus>,
    source: &str,
    command: impl Into<String>,
    status: model::CollectionStatus,
    detail: impl Into<String>,
) {
    let mut s = model::SourceStatus::new(source, command, status);
    s.detail = Some(detail.into());
    list.push(s);
}

fn prov_collected(
    list: &mut Vec<model::SourceStatus>,
    source: &str,
    command: impl Into<String>,
    bytes: u64,
    detail: impl Into<String>,
) {
    let mut s = model::SourceStatus::collected(source, command, bytes);
    let d = detail.into();
    if !d.is_empty() {
        s.detail = Some(d);
    }
    list.push(s);
}

/// Run a full scan, discarding progress events.
pub fn scan_device(path: &Path, opts: &ScanOptions) -> Result<model::Report> {
    scan_device_with_progress(path, opts, |_| {})
}

pub fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = n as f64;
    let mut idx = 0;
    while value >= 1024.0 && idx < UNITS.len() - 1 {
        value /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{n} B")
    } else {
        format!("{value:.2} {}", UNITS[idx])
    }
}

fn verdict_text(label: &model::VerdictLabel) -> &'static str {
    label.label()
}

fn farm_pages_to_read(directory_sector_count: Option<u16>) -> Option<u16> {
    match directory_sector_count {
        // The advertised sector count includes FARM page 0 (the header);
        // this scan collects the data pages starting at page 1.
        Some(count) if count > 1 => Some(count.saturating_sub(1).min(u16::from(u8::MAX))),
        Some(_) => None,
        // If the directory itself could not be read, retain the legacy
        // compatibility probe for page 1.
        None => Some(1),
    }
}

struct Emitter<'a, F: FnMut(ScanEvent)> {
    emit: &'a mut F,
    /// (stage, overall_start, overall_end)
    ranges: Vec<(ScanStage, f32, f32)>,
}

impl<'a, F: FnMut(ScanEvent)> Emitter<'a, F> {
    fn new(emit: &'a mut F, has_media: bool, has_manifest: bool) -> Self {
        let mut weights: Vec<(ScanStage, f32)> = vec![
            (ScanStage::Prepare, 0.02),
            (ScanStage::Identify, 0.10),
            (ScanStage::Logs, 0.08),
            (ScanStage::Timeline, 0.03),
            (ScanStage::Partitions, 0.02),
        ];
        if has_media {
            // One-pass: the media scan also builds any requested manifest
            // from the same bytes, so the manifest stage is only the final
            // write step.
            weights.push((ScanStage::Media, 0.75));
            if has_manifest {
                weights.push((ScanStage::Manifest, 0.03));
            }
        }
        weights.push((ScanStage::Score, 0.02));

        let total: f32 = weights.iter().map(|(_, w)| *w).sum();
        let mut ranges = Vec::with_capacity(weights.len());
        let mut cursor = 0.0f32;
        for (stage, weight) in weights {
            let start = cursor;
            let end = (cursor + weight / total).min(1.0);
            ranges.push((stage, start, end));
            cursor = end;
        }
        Emitter { emit, ranges }
    }

    fn overall(&self, stage: ScanStage, fraction: f32) -> f32 {
        let f = fraction.clamp(0.0, 1.0);
        if let Some((_, start, end)) = self.ranges.iter().find(|(s, _, _)| *s == stage) {
            (start + (end - start) * f).clamp(0.0, 1.0)
        } else {
            f
        }
    }

    fn progress(
        &mut self,
        stage: ScanStage,
        fraction: f32,
        detail: impl Into<String>,
        current: u64,
        total: u64,
        unit: &'static str,
    ) {
        let stage_fraction = fraction.clamp(0.0, 1.0);
        let overall = self.overall(stage, stage_fraction);
        (self.emit)(ScanEvent::Progress(ScanProgress {
            stage,
            detail: detail.into(),
            stage_fraction,
            overall,
            current,
            total,
            unit,
        }));
    }

    fn log(&mut self, level: LogLevel, stage: ScanStage, message: impl Into<String>) {
        (self.emit)(ScanEvent::Log(ScanLog {
            level,
            stage,
            message: message.into(),
        }));
    }
}

/// Probe a device end to end. Requires elevated privileges (root on Unix,
/// Administrator on Windows); every meaningful step emits a [`ScanEvent`].
pub fn scan_device_with_progress<F>(
    path: &Path,
    opts: &ScanOptions,
    emit: F,
) -> Result<model::Report>
where
    F: FnMut(ScanEvent),
{
    scan_device_inner(path, opts, emit, None)
}

/// Like [`scan_device_with_progress`], with cooperative cancellation.
///
/// When `cancel` is set, the scan stops at the next read segment or stage
/// boundary and returns [`Error::Cancelled`]. A cancelled scan produces no
/// report, so partial work can never be mistaken for a completed probe.
pub fn scan_device_cancellable<F>(
    path: &Path,
    opts: &ScanOptions,
    emit: F,
    cancel: &AtomicBool,
) -> Result<model::Report>
where
    F: FnMut(ScanEvent),
{
    scan_device_inner(path, opts, emit, Some(cancel))
}

fn is_cancelled(cancel: Option<&AtomicBool>) -> bool {
    cancel
        .map(|c| c.load(Ordering::Relaxed))
        .unwrap_or(false)
}

fn scan_cancelled_error() -> Error {
    Error::Cancelled("scan cancelled by user".into())
}

fn scan_device_inner<F>(
    path: &Path,
    opts: &ScanOptions,
    mut emit: F,
    cancel: Option<&AtomicBool>,
) -> Result<model::Report>
where
    F: FnMut(ScanEvent),
{
    privilege::require_elevated()?;
    if is_cancelled(cancel) {
        return Err(scan_cancelled_error());
    }

    let has_media = !opts.no_media;
    let has_manifest = has_media && opts.manifest_path.is_some();
    let mut em = Emitter::new(&mut emit, has_media, has_manifest);

    // ---------------------------------------------------------------- Prepare
    em.progress(ScanStage::Prepare, 0.0, "Opening device", 0, 1, "steps");
    em.log(
        LogLevel::Info,
        ScanStage::Prepare,
        format!("Opening device {}", path.display()),
    );
    let file = match device::open_device(path) {
        Ok(f) => f,
        Err(e) => {
            em.log(LogLevel::Error, ScanStage::Prepare, e.to_string());
            return Err(e);
        }
    };
    em.log(
        LogLevel::Info,
        ScanStage::Prepare,
        format!(
            "Device opened read-only; privileges: {}",
            if privilege::is_elevated() {
                "elevated"
            } else {
                "normal"
            }
        ),
    );

    let name_is_nvme = path
        .file_name()
        .map(|n| n.to_string_lossy().to_lowercase().contains("nvme"))
        .unwrap_or(false);
    let is_nvme = name_is_nvme || opts.transport_hint.as_deref() == Some("nvme");
    let transport_kind = if is_nvme { "nvme" } else { "ata" };
    // Controller-scoped log pages are addressed with NSID 0xFFFFFFFF.
    const CONTROLLER_NSID: u32 = u32::MAX;
    em.log(
        LogLevel::Info,
        ScanStage::Prepare,
        format!("Selected transport probe: {transport_kind}"),
    );
    em.progress(ScanStage::Prepare, 1.0, "Device opened", 1, 1, "steps");

    let mut identity = model::IdentitySection {
        model: None,
        firmware: None,
        serial: None,
        part_number: None,
        wwn: None,
        capacity_lba: None,
        logical_sector_size: None,
        rotation_rate_rpm: None,
        psid: model::Psid {
            status: model::PsidStatus::Unavailable,
            value: None,
            note: "not yet collected".into(),
        },
    };

    let mut smart: Option<model::SmartSection> = None;
    let mut farm: Option<model::FarmSection> = None;
    let mut nvme: Option<model::NvmeSection> = None;
    let mut hidden: Option<model::HiddenAreaSection> = None;
    let mut provenance: Vec<model::SourceStatus> = Vec::new();
    // GPL directory sector counts collected during the Logs stage, applied
    // to the SMART section afterwards (SMART data is read first).
    let mut gpl_error_sectors: Option<u16> = None;
    let mut gpl_selftest_sectors: Option<u16> = None;
    let mut gpl_selftest_last_status: Option<u8> = None;

    // --------------------------------------------------------------- Identify
    if is_cancelled(cancel) {
        return Err(scan_cancelled_error());
    }
    em.progress(ScanStage::Identify, 0.0, "Reading identity", 0, 1, "steps");
    if !is_nvme {
        em.log(
            LogLevel::Info,
            ScanStage::Identify,
            "Sending ATA IDENTIFY DEVICE (0xEC)",
        );
        match transport::ata::identify(&file) {
            Ok(raw) => {
                prov_collected(
                    &mut provenance,
                    ATA_PASSTHROUGH_SOURCE,
                    "ATA IDENTIFY DEVICE (0xEC)",
                    512,
                    "",
                );
                identity = identify::ata::parse(&raw);
                let addr_lba = identify::ata::addressable_lba(&raw);
                em.log(
                    LogLevel::Info,
                    ScanStage::Identify,
                    format!(
                        "ATA IDENTIFY: model={} firmware={} serial={} capacity_lba={} sector_size={}",
                        identity.model.as_deref().unwrap_or("n/a"),
                        identity.firmware.as_deref().unwrap_or("n/a"),
                        identity.serial.as_deref().unwrap_or("n/a"),
                        identity
                            .capacity_lba
                            .map(|v| v.to_string())
                            .unwrap_or_else(|| "n/a".into()),
                        identity
                            .logical_sector_size
                            .map(|v| v.to_string())
                            .unwrap_or_else(|| "n/a".into())
                    ),
                );
                em.progress(
                    ScanStage::Identify,
                    0.6,
                    "Identity parsed; checking HPA/DCO",
                    1,
                    2,
                    "steps",
                );

                let native = match transport::ata::read_native_max(&file) {
                    Ok(value) => {
                        prov_collected(
                            &mut provenance,
                            ATA_PASSTHROUGH_SOURCE,
                            "ATA READ NATIVE MAX ADDRESS EXT (0x27)",
                            0,
                            format!(
                                "register response, no data buffer; native max LBA {}",
                                value.map(|v| v.to_string()).unwrap_or_else(|| "n/a".into())
                            ),
                        );
                        value
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        prov_failed(
                            &mut provenance,
                            ATA_PASSTHROUGH_SOURCE,
                            "ATA READ NATIVE MAX ADDRESS EXT (0x27)",
                            model::CollectionStatus::Unavailable,
                            msg.clone(),
                        );
                        em.log(
                            LogLevel::Warn,
                            ScanStage::Identify,
                            format!("READ NATIVE MAX ADDRESS EXT failed: {e}"),
                        );
                        None
                    }
                };
                em.log(
                    LogLevel::Info,
                    ScanStage::Identify,
                    format!(
                        "READ NATIVE MAX ADDRESS EXT: {}",
                        native
                            .map(|v| v.to_string())
                            .unwrap_or_else(|| "unavailable".into())
                    ),
                );
                let (dco_raw, dco_status) = match transport::ata::dco_identify(&file) {
                    Ok(Some(value)) => {
                        prov_collected(
                            &mut provenance,
                            ATA_PASSTHROUGH_SOURCE,
                            "ATA DEVICE CONFIGURATION IDENTIFY (0xB1, features 0xC2)",
                            512,
                            "",
                        );
                        (Some(value), "read successfully")
                    }
                    Ok(None) => {
                        prov_failed(
                            &mut provenance,
                            ATA_PASSTHROUGH_SOURCE,
                            "ATA DEVICE CONFIGURATION IDENTIFY (0xB1, features 0xC2)",
                            model::CollectionStatus::Unavailable,
                            "command completed but no DCO identify page was reported",
                        );
                        (None, "not reported")
                    }
                    Err(e) => {
                        prov_failed(
                            &mut provenance,
                            ATA_PASSTHROUGH_SOURCE,
                            "ATA DEVICE CONFIGURATION IDENTIFY (0xB1, features 0xC2)",
                            model::CollectionStatus::Unavailable,
                            e.to_string(),
                        );
                        em.log(
                            LogLevel::Warn,
                            ScanStage::Identify,
                            format!("DEVICE CONFIGURATION IDENTIFY failed: {e}"),
                        );
                        (None, "unavailable because the command failed")
                    }
                };
                let dco_max = dco_raw.as_ref().and_then(hidden_area::dco_max_lba);
                em.log(
                    LogLevel::Info,
                    ScanStage::Identify,
                    format!(
                        "DCO IDENTIFY: {dco_status}{}",
                        if dco_raw.is_some() {
                            format!(
                                "; max LBA {}",
                                dco_max
                                    .map(|v| v.to_string())
                                    .unwrap_or_else(|| "unavailable".into())
                            )
                        } else {
                            String::new()
                        }
                    ),
                );
                let h = hidden_area::evaluate(addr_lba, native, dco_max);
                if h.hpa_suspected {
                    em.log(
                        LogLevel::Warn,
                        ScanStage::Identify,
                        format!(
                            "HPA suspected: addressable LBA {:?} < native max {:?}",
                            h.addressable_lba, h.native_max_lba
                        ),
                    );
                }
                if h.dco_suspected {
                    em.log(
                        LogLevel::Warn,
                        ScanStage::Identify,
                        format!(
                            "DCO suspected: DCO max LBA {:?} < native max {:?}",
                            h.dco_max_lba, h.native_max_lba
                        ),
                    );
                }
                hidden = Some(h);
            }
            Err(e) => {
                prov_failed(
                    &mut provenance,
                    ATA_PASSTHROUGH_SOURCE,
                    "ATA IDENTIFY DEVICE (0xEC)",
                    model::CollectionStatus::Unavailable,
                    e.to_string(),
                );
                em.log(
                    LogLevel::Warn,
                    ScanStage::Identify,
                    format!("ATA IDENTIFY failed: {e}"),
                );
            }
        }
        em.progress(
            ScanStage::Identify,
            1.0,
            "ATA identity and hidden-area checks complete",
            1,
            1,
            "steps",
        );
    } else {
        em.log(
            LogLevel::Info,
            ScanStage::Identify,
            "Sending NVMe Identify Controller (CNS=1)",
        );
        match transport::nvme::identify_ctrl(&file) {
            Ok(id) => {
                prov_collected(
                    &mut provenance,
                    NVME_ADMIN_SOURCE,
                    "NVMe Identify Controller (CNS=0x01)",
                    4096,
                    "",
                );
                let mut s = identify::nvme::parse_ctrl(&id);
                em.log(
                    LogLevel::Info,
                    ScanStage::Identify,
                    format!(
                        "NVMe controller: model={} firmware={} serial={}",
                        s.model.as_deref().unwrap_or("n/a"),
                        s.firmware.as_deref().unwrap_or("n/a"),
                        s.serial.as_deref().unwrap_or("n/a"),
                    ),
                );
                em.progress(
                    ScanStage::Identify,
                    0.7,
                    "Reading NVMe namespace 1 identity",
                    1,
                    2,
                    "steps",
                );

                identity.model = s.model.clone();
                identity.firmware = s.firmware.clone();
                identity.serial = s.serial.clone();
                identity.psid = identify::nvme::psid_default();
                identity.logical_sector_size = Some(512);

                match transport::nvme::identify_ns(&file, 1) {
                    Ok(ns) => {
                        prov_collected(
                            &mut provenance,
                            NVME_ADMIN_SOURCE,
                            "NVMe Identify Namespace 1 (CNS=0x00, NSID=1)",
                            4096,
                            "",
                        );
                        identify::nvme::apply_ns(&mut s, &ns);
                        identity.capacity_lba = Some(identify::nvme::ns_size_lba(&ns));
                        if let Some(ss) = identify::nvme::ns_sector_size(&ns) {
                            identity.logical_sector_size = Some(ss);
                        }
                        em.log(
                            LogLevel::Info,
                            ScanStage::Identify,
                            format!(
                                "NVMe namespace 1: capacity_lba={} sector_size={}",
                                identity.capacity_lba.unwrap_or(0),
                                identity.logical_sector_size.unwrap_or(512)
                            ),
                        );
                    }
                    Err(e) => {
                        prov_failed(
                            &mut provenance,
                            NVME_ADMIN_SOURCE,
                            "NVMe Identify Namespace 1 (CNS=0x00, NSID=1)",
                            model::CollectionStatus::Unavailable,
                            e.to_string(),
                        );
                        em.log(
                            LogLevel::Warn,
                            ScanStage::Identify,
                            "NVMe Identify Namespace 1 failed",
                        );
                    }
                }

                nvme = Some(s);
            }
            Err(e) => {
                prov_failed(
                    &mut provenance,
                    NVME_ADMIN_SOURCE,
                    "NVMe Identify Controller (CNS=0x01)",
                    model::CollectionStatus::Unavailable,
                    e.to_string(),
                );
                em.log(
                    LogLevel::Warn,
                    ScanStage::Identify,
                    format!("NVMe Identify failed: {e}"),
                );
            }
        }
        em.progress(
            ScanStage::Identify,
            1.0,
            "NVMe identity complete",
            1,
            1,
            "steps",
        );
    }

    // Fallback to OS-level device descriptor when low-level pass-through did
    // not return model, firmware, or serial (common over USB bridges, RAID,
    // virtual disks, or restrictive Windows storage drivers).
    if identity.model.is_none() || identity.firmware.is_none() || identity.serial.is_none() {
        if let Some(os_id) = device::query_os_identity(&file) {
            let mut filled: Vec<&str> = Vec::new();
            if identity.model.is_none() {
                if let Some(m) = os_id.model {
                    identity.model = Some(m);
                    filled.push("model");
                }
            }
            if identity.firmware.is_none() {
                if let Some(f) = os_id.firmware {
                    identity.firmware = Some(f);
                    filled.push("firmware");
                }
            }
            if identity.serial.is_none() {
                if let Some(s) = os_id.serial {
                    identity.serial = Some(s);
                    filled.push("serial");
                }
            }
            if !filled.is_empty() {
                let detail = format!(
                    "fallback filled {} (bus={}; model={} firmware={} serial={})",
                    filled.join(", "),
                    os_id.bus_type.as_deref().unwrap_or("unknown"),
                    identity.model.as_deref().unwrap_or("n/a"),
                    identity.firmware.as_deref().unwrap_or("n/a"),
                    identity.serial.as_deref().unwrap_or("n/a"),
                );
                prov_collected(
                    &mut provenance,
                    OS_SOURCE,
                    "IOCTL_STORAGE_QUERY_PROPERTY (StorageDeviceProperty)",
                    0,
                    detail.clone(),
                );
                em.log(
                    LogLevel::Info,
                    ScanStage::Identify,
                    format!("OS identity fallback: {detail}"),
                );
            }
        }
    }

    // ------------------------------------------------------------------- Logs
    if is_cancelled(cancel) {
        return Err(scan_cancelled_error());
    }
    em.progress(
        ScanStage::Logs,
        0.0,
        "Collecting health logs",
        0,
        1,
        "steps",
    );
    if is_nvme {
        // Even if Identify Controller failed, still try to query Supported Log
        // Pages (0x00) and mandatory SMART/Health (0x02) on NVMe handles.
        if nvme.is_none() {
            em.log(
                LogLevel::Warn,
                ScanStage::Logs,
                "NVMe controller identity unavailable; probing supported/SMART log pages directly",
            );
            nvme = Some(model::NvmeSection {
                serial: identity.serial.clone(),
                model: identity.model.clone(),
                firmware: identity.firmware.clone(),
                vendor_id: None,
                subsystem_vendor_id: None,
                nguid: None,
                eui64: None,
                supported_log_ids: Vec::new(),
                global_data_erased: None,
                data_units_written: None,
                percentage_used: None,
                error_log_error_count: None,
                firmware_active_slot: None,
                firmware_active_slot_revision: None,
            });
        }
        if let Some(ref mut s) = nvme {
            em.log(
                LogLevel::Info,
                ScanStage::Logs,
                "Reading NVMe Supported Log Pages (LID 0x00)",
            );
            // Discover supported log pages first; downstream log queries are
            // gated on this list when it is known.
            let mut supported_known = false;
            match transport::nvme::get_log(
                &file,
                CONTROLLER_NSID,
                logs::nvme_logs::LID_SUPPORTED_LOG_PAGES,
                1024,
            ) {
                Ok(sup) => {
                    supported_known = true;
                    s.supported_log_ids = logs::nvme_logs::parse_supported_pages(&sup);
                    prov_collected(
                        &mut provenance,
                        NVME_ADMIN_SOURCE,
                        "NVMe Get Log Page LID 0x00 (Supported Log Pages), NSID 0xFFFFFFFF",
                        sup.len() as u64,
                        format!("supported LIDs: {:?}", s.supported_log_ids),
                    );
                    em.log(
                        LogLevel::Info,
                        ScanStage::Logs,
                        format!("NVMe supported log IDs: {:?}", s.supported_log_ids),
                    );
                }
                Err(e) => {
                    prov_failed(
                        &mut provenance,
                        NVME_ADMIN_SOURCE,
                        "NVMe Get Log Page LID 0x00 (Supported Log Pages), NSID 0xFFFFFFFF",
                        model::CollectionStatus::Unavailable,
                        e.to_string(),
                    );
                    em.log(
                        LogLevel::Warn,
                        ScanStage::Logs,
                        format!("NVMe Supported Log Pages failed: {e}"),
                    );
                }
            }
            // Decide whether a log page may be queried: when the supported
            // list is known, query only advertised pages; when it is
            // unknown, query only the mandatory SMART/Health page (0x02).
            // Precompute decisions (and record non-queries) before mutating
            // `s` any further.
            let (q_sanitize, q_smart, q_error, q_firmware) = if supported_known {
                (
                    s.supported_log_ids
                        .contains(&logs::nvme_logs::LID_SANITIZE_STATUS),
                    s.supported_log_ids
                        .contains(&logs::nvme_logs::LID_SMART_HEALTH),
                    s.supported_log_ids
                        .contains(&logs::nvme_logs::LID_ERROR_INFO),
                    s.supported_log_ids
                        .contains(&logs::nvme_logs::LID_FIRMWARE_SLOT_INFO),
                )
            } else {
                (false, true, false, false)
            };
            for (lid, query, name) in [
                (
                    logs::nvme_logs::LID_SANITIZE_STATUS,
                    q_sanitize,
                    "Sanitize Status",
                ),
                (logs::nvme_logs::LID_SMART_HEALTH, q_smart, "SMART / Health"),
                (
                    logs::nvme_logs::LID_ERROR_INFO,
                    q_error,
                    "Error Information",
                ),
                (
                    logs::nvme_logs::LID_FIRMWARE_SLOT_INFO,
                    q_firmware,
                    "Firmware Slot Information",
                ),
            ] {
                if !query {
                    let (status, why) = if supported_known {
                        (
                            model::CollectionStatus::NotSupported,
                            "device did not advertise this LID in Supported Log Pages; not queried",
                        )
                    } else {
                        (
                            model::CollectionStatus::NotQueried,
                            "Supported Log Pages unavailable; only mandatory SMART/Health (LID 0x02) is queried blindly",
                        )
                    };
                    prov_failed(
                        &mut provenance,
                        NVME_ADMIN_SOURCE,
                        format!("NVMe Get Log Page LID 0x{lid:02X} ({name}), NSID 0xFFFFFFFF"),
                        status,
                        why,
                    );
                }
            }
            em.progress(
                ScanStage::Logs,
                0.35,
                "Reading NVMe Sanitize Status log",
                1,
                3,
                "steps",
            );

            if q_sanitize {
                em.log(
                    LogLevel::Info,
                    ScanStage::Logs,
                    "Reading NVMe Sanitize Status (LID 0x81)",
                );
                match transport::nvme::get_log(
                    &file,
                    CONTROLLER_NSID,
                    logs::nvme_logs::LID_SANITIZE_STATUS,
                    512,
                ) {
                    Ok(san) => {
                        prov_collected(
                            &mut provenance,
                            NVME_ADMIN_SOURCE,
                            "NVMe Get Log Page LID 0x81 (Sanitize Status), NSID 0xFFFFFFFF",
                            san.len() as u64,
                            "",
                        );
                        s.global_data_erased = logs::nvme_logs::global_data_erased(&san);
                        em.log(
                            LogLevel::Info,
                            ScanStage::Logs,
                            format!("NVMe Global Data Erased: {:?}", s.global_data_erased),
                        );
                    }
                    Err(e) => {
                        prov_failed(
                            &mut provenance,
                            NVME_ADMIN_SOURCE,
                            "NVMe Get Log Page LID 0x81 (Sanitize Status), NSID 0xFFFFFFFF",
                            model::CollectionStatus::Unavailable,
                            e.to_string(),
                        );
                        em.log(
                            LogLevel::Warn,
                            ScanStage::Logs,
                            format!("NVMe Sanitize Status failed: {e}"),
                        );
                    }
                }
            }
            em.progress(
                ScanStage::Logs,
                0.7,
                "Reading NVMe SMART / Health log",
                2,
                3,
                "steps",
            );

            if q_smart {
                em.log(
                    LogLevel::Info,
                    ScanStage::Logs,
                    "Reading NVMe SMART / Health (LID 0x02)",
                );
                match transport::nvme::get_log(
                    &file,
                    CONTROLLER_NSID,
                    logs::nvme_logs::LID_SMART_HEALTH,
                    512,
                ) {
                    Ok(sm) => {
                        prov_collected(
                            &mut provenance,
                            NVME_ADMIN_SOURCE,
                            "NVMe Get Log Page LID 0x02 (SMART / Health), NSID 0xFFFFFFFF",
                            sm.len() as u64,
                            "",
                        );
                        let (duw, pct, crit) = logs::smart::parse_nvme_smart(&sm);
                        s.data_units_written = duw;
                        s.percentage_used = pct;
                        em.log(
                            LogLevel::Info,
                            ScanStage::Logs,
                            format!(
                                "NVMe SMART: data_units_written={:?} percentage_used={:?} critical_warning={:?}",
                                s.data_units_written, s.percentage_used, crit
                            ),
                        );
                    }
                    Err(e) => {
                        prov_failed(
                            &mut provenance,
                            NVME_ADMIN_SOURCE,
                            "NVMe Get Log Page LID 0x02 (SMART / Health), NSID 0xFFFFFFFF",
                            model::CollectionStatus::Unavailable,
                            e.to_string(),
                        );
                        em.log(
                            LogLevel::Warn,
                            ScanStage::Logs,
                            format!("NVMe SMART / Health failed: {e}"),
                        );
                    }
                }
            }
            if q_error {
                em.log(
                    LogLevel::Info,
                    ScanStage::Logs,
                    "Reading NVMe Error Information log (LID 0x01)",
                );
                match transport::nvme::get_log(
                    &file,
                    CONTROLLER_NSID,
                    logs::nvme_logs::LID_ERROR_INFO,
                    512,
                ) {
                    Ok(log) => {
                        s.error_log_error_count =
                            logs::nvme_logs::error_info_first_error_count(&log);
                        prov_collected(
                            &mut provenance,
                            NVME_ADMIN_SOURCE,
                            "NVMe Get Log Page LID 0x01 (Error Information), NSID 0xFFFFFFFF",
                            log.len() as u64,
                            format!(
                                "first entry error_count={:?} (8 entries requested; only first entry parsed)",
                                s.error_log_error_count
                            ),
                        );
                        em.log(
                            LogLevel::Info,
                            ScanStage::Logs,
                            format!(
                                "NVMe Error Information: first entry error_count={:?}",
                                s.error_log_error_count
                            ),
                        );
                    }
                    Err(e) => {
                        prov_failed(
                            &mut provenance,
                            NVME_ADMIN_SOURCE,
                            "NVMe Get Log Page LID 0x01 (Error Information), NSID 0xFFFFFFFF",
                            model::CollectionStatus::Unavailable,
                            e.to_string(),
                        );
                        em.log(
                            LogLevel::Warn,
                            ScanStage::Logs,
                            format!("NVMe Error Information failed: {e}"),
                        );
                    }
                }
            }
            if q_firmware {
                em.log(
                    LogLevel::Info,
                    ScanStage::Logs,
                    "Reading NVMe Firmware Slot Information log (LID 0x03)",
                );
                match transport::nvme::get_log(
                    &file,
                    CONTROLLER_NSID,
                    logs::nvme_logs::LID_FIRMWARE_SLOT_INFO,
                    512,
                ) {
                    Ok(log) => {
                        let (slot, revision) = logs::nvme_logs::parse_firmware_slot_info(&log);
                        s.firmware_active_slot = slot;
                        s.firmware_active_slot_revision = revision;
                        prov_collected(
                            &mut provenance,
                            NVME_ADMIN_SOURCE,
                            "NVMe Get Log Page LID 0x03 (Firmware Slot Information), NSID 0xFFFFFFFF",
                            log.len() as u64,
                            format!(
                                "active slot={:?} revision={:?}",
                                s.firmware_active_slot, s.firmware_active_slot_revision
                            ),
                        );
                        em.log(
                            LogLevel::Info,
                            ScanStage::Logs,
                            format!(
                                "NVMe Firmware Slot: active={:?} revision={:?}",
                                s.firmware_active_slot, s.firmware_active_slot_revision
                            ),
                        );
                    }
                    Err(e) => {
                        prov_failed(
                            &mut provenance,
                            NVME_ADMIN_SOURCE,
                            "NVMe Get Log Page LID 0x03 (Firmware Slot Information), NSID 0xFFFFFFFF",
                            model::CollectionStatus::Unavailable,
                            e.to_string(),
                        );
                        em.log(
                            LogLevel::Warn,
                            ScanStage::Logs,
                            format!("NVMe Firmware Slot Information failed: {e}"),
                        );
                    }
                }
            }
        } else {
            em.log(
                LogLevel::Warn,
                ScanStage::Logs,
                "NVMe controller identity unavailable; log pages skipped",
            );
        }
        if let Some(ref s) = nvme {
            let any_nvme_data = s.vendor_id.is_some()
                || s.subsystem_vendor_id.is_some()
                || s.nguid.is_some()
                || s.eui64.is_some()
                || !s.supported_log_ids.is_empty()
                || s.global_data_erased.is_some()
                || s.data_units_written.is_some()
                || s.percentage_used.is_some()
                || s.error_log_error_count.is_some()
                || s.firmware_active_slot.is_some()
                || s.firmware_active_slot_revision.is_some();
            if !any_nvme_data {
                nvme = None;
            }
        }
        em.progress(ScanStage::Logs, 1.0, "NVMe logs complete", 1, 1, "steps");
    } else {
        em.log(
            LogLevel::Info,
            ScanStage::Logs,
            "Reading ATA SMART DATA and thresholds",
        );
        match transport::ata::smart_read_data(&file) {
            Ok(data) => {
                prov_collected(
                    &mut provenance,
                    ATA_PASSTHROUGH_SOURCE,
                    "ATA SMART READ DATA (0xB0/0xD0, signature 0x4F/0xC2)",
                    512,
                    "",
                );
                let thresh = match transport::ata::smart_read_thresholds(&file) {
                    Ok(value) => {
                        let bytes = value.as_ref().map(|_| 512u64).unwrap_or(0);
                        prov_collected(
                            &mut provenance,
                            ATA_PASSTHROUGH_SOURCE,
                            "ATA SMART READ THRESHOLDS (0xB0/0xD1, signature 0x4F/0xC2)",
                            bytes,
                            if value.is_some() {
                                ""
                            } else {
                                "no thresholds page reported"
                            },
                        );
                        value
                    }
                    Err(e) => {
                        prov_failed(
                            &mut provenance,
                            ATA_PASSTHROUGH_SOURCE,
                            "ATA SMART READ THRESHOLDS (0xB0/0xD1, signature 0x4F/0xC2)",
                            model::CollectionStatus::Unavailable,
                            e.to_string(),
                        );
                        em.log(
                            LogLevel::Warn,
                            ScanStage::Logs,
                            format!("SMART READ THRESHOLDS failed: {e}"),
                        );
                        None
                    }
                };
                let parsed = logs::smart::parse_smart_data(&data, thresh.as_ref());
                em.log(
                    LogLevel::Info,
                    ScanStage::Logs,
                    format!(
                        "SMART: POH={:?} power_cycles={:?} reallocated={:?} pending={:?} uncorrectable={:?} temp={:?}C attributes={}",
                        parsed.power_on_hours,
                        parsed.power_cycle_count,
                        parsed.reallocated_sectors,
                        parsed.pending_sectors,
                        parsed.uncorrectable_sectors,
                        parsed.temperature_celsius,
                        parsed.attributes.len()
                    ),
                );
                smart = Some(parsed);
            }
            Err(e) => {
                prov_failed(
                    &mut provenance,
                    ATA_PASSTHROUGH_SOURCE,
                    "ATA SMART READ DATA (0xB0/0xD0, signature 0x4F/0xC2)",
                    model::CollectionStatus::Unavailable,
                    e.to_string(),
                );
                em.log(
                    LogLevel::Warn,
                    ScanStage::Logs,
                    format!("SMART read failed: {e}"),
                );
            }
        }
        em.progress(
            ScanStage::Logs,
            0.5,
            "SMART complete; reading the GPL directory and FARM log",
            1,
            2,
            "steps",
        );

        let farm_sector_count = match transport::ata::read_log_ext(
            &file,
            logs::gp_log::GENERAL_PURPOSE_LOG_DIRECTORY_ADDRESS,
            0,
            1,
        ) {
            Ok(directory) => {
                prov_collected(
                    &mut provenance,
                    ATA_PASSTHROUGH_SOURCE,
                    "ATA READ LOG EXT log=0x00 (General Purpose Log Directory) page=0",
                    directory.len() as u64,
                    "",
                );
                gpl_error_sectors =
                    logs::gp_log::sector_count(&directory, logs::gp_log::SMART_ERROR_LOG_ADDRESS);
                gpl_selftest_sectors = logs::gp_log::sector_count(
                    &directory,
                    logs::gp_log::SMART_SELF_TEST_LOG_ADDRESS,
                );
                let count = logs::gp_log::sector_count(&directory, logs::farm::FARM_LOG_ADDRESS);
                match count {
                    Some(n) if n > 1 => {
                        em.log(
                            LogLevel::Info,
                            ScanStage::Logs,
                            format!("GPL directory reports {n} FARM sectors"),
                        );
                        if n > u16::from(u8::MAX) + 1 {
                            em.log(
                                LogLevel::Warn,
                                ScanStage::Logs,
                                format!(
                                    "FARM advertises {n} sectors; only pages 1 through 255 are addressable"
                                ),
                            );
                        }
                        count
                    }
                    Some(_) => count,
                    None => {
                        em.log(
                            LogLevel::Warn,
                            ScanStage::Logs,
                            "GPL directory response is too short; attempting FARM page 1",
                        );
                        None
                    }
                }
            }
            Err(e) => {
                prov_failed(
                    &mut provenance,
                    ATA_PASSTHROUGH_SOURCE,
                    "ATA READ LOG EXT log=0x00 (General Purpose Log Directory) page=0",
                    model::CollectionStatus::Unavailable,
                    e.to_string(),
                );
                em.log(
                    LogLevel::Warn,
                    ScanStage::Logs,
                    format!("GPL directory read failed; attempting FARM page 1: {e}"),
                );
                None
            }
        };
        // SMART comprehensive error log (GPL 0x01) and extended self-test
        // log (GPL 0x06): presence comes from the directory above; when the
        // directory advertises data sectors, page 0 is collected as a probe
        // (status/count evidence only — this scan does not claim to have
        // collected complete multi-sector logs).
        for (addr, sectors, name) in [
            (
                logs::gp_log::SMART_ERROR_LOG_ADDRESS,
                gpl_error_sectors,
                "SMART comprehensive error log",
            ),
            (
                logs::gp_log::SMART_SELF_TEST_LOG_ADDRESS,
                gpl_selftest_sectors,
                "extended SMART self-test log",
            ),
        ] {
            let command = format!("ATA READ LOG EXT log=0x{addr:02X} ({name}) page=0");
            match sectors {
                Some(0) => prov_failed(
                    &mut provenance,
                    ATA_PASSTHROUGH_SOURCE,
                    &command,
                    model::CollectionStatus::NotQueried,
                    "GPL directory advertises 0 sectors for this log; not queried",
                ),
                Some(n) => {
                    match transport::ata::read_log_ext(&file, addr, 0, 1) {
                        Ok(page) => {
                            if addr == logs::gp_log::SMART_SELF_TEST_LOG_ADDRESS {
                                gpl_selftest_last_status = page.first().copied();
                            }
                            prov_collected(
                                &mut provenance,
                                ATA_PASSTHROUGH_SOURCE,
                                &command,
                                page.len() as u64,
                                format!(
                                    "GPL directory advertises {n} sector(s); page 0 collected as probe (complete log not claimed)"
                                ),
                            );
                            em.log(
                                LogLevel::Info,
                                ScanStage::Logs,
                                format!(
                                    "{name}: directory advertises {n} sector(s); page 0 collected"
                                ),
                            );
                        }
                        Err(e) => {
                            prov_failed(
                                &mut provenance,
                                ATA_PASSTHROUGH_SOURCE,
                                &command,
                                model::CollectionStatus::Unavailable,
                                format!(
                                    "GPL directory advertises {n} sector(s) but page 0 read failed: {e}"
                                ),
                            );
                            em.log(
                                LogLevel::Warn,
                                ScanStage::Logs,
                                format!("{name} page 0 read failed: {e}"),
                            );
                        }
                    }
                }
                None => prov_failed(
                    &mut provenance,
                    ATA_PASSTHROUGH_SOURCE,
                    &command,
                    model::CollectionStatus::NotQueried,
                    "GPL directory unavailable or too short; log presence unknown and not probed blindly",
                ),
            }
        }
        match farm_pages_to_read(farm_sector_count) {
            Some(farm_pages) => {
                em.log(
                    LogLevel::Info,
                    ScanStage::Logs,
                    format!(
                        "Reading FARM page 1 and up to {} additional page(s)",
                        farm_pages.saturating_sub(1)
                    ),
                );
                match transport::ata::read_log_ext(&file, logs::farm::FARM_LOG_ADDRESS, 1, 1) {
                    Ok(mut pages) => {
                        let mut later_page_error = None;
                        if farm_pages > 1 {
                            match transport::ata::read_log_ext(
                                &file,
                                logs::farm::FARM_LOG_ADDRESS,
                                2,
                                farm_pages - 1,
                            ) {
                                Ok(rest) => pages.extend_from_slice(&rest),
                                Err(e) => {
                                    let message =
                                        format!("FARM pages 2 onward could not be read: {e}");
                                    em.log(LogLevel::Warn, ScanStage::Logs, message.clone());
                                    later_page_error = Some(message);
                                }
                            }
                        }

                        let mut parsed = logs::farm::parse_page1(&pages);
                        if let Some(error) = later_page_error {
                            prov_collected(
                                &mut provenance,
                                ATA_PASSTHROUGH_SOURCE,
                                "ATA READ LOG EXT log=0xA6 (FARM) pages 1..",
                                pages.len() as u64,
                                format!("page 1 collected; subsequent pages incomplete: {error}"),
                            );
                            parsed.note.push_str("; ");
                            parsed.note.push_str(&error);
                        } else {
                            prov_collected(
                                &mut provenance,
                                ATA_PASSTHROUGH_SOURCE,
                                "ATA READ LOG EXT log=0xA6 (FARM) pages 1..",
                                pages.len() as u64,
                                format!(
                                    "{} page(s) collected{}",
                                    pages.len() / 512,
                                    if parsed.available {
                                        ""
                                    } else {
                                        "; page 1 not recognized as FARM data"
                                    }
                                ),
                            );
                        }
                        if parsed.available {
                            em.log(
                                LogLevel::Info,
                                ScanStage::Logs,
                                format!(
                                    "FARM page 1 parsed ({} page(s) read): serial={:?} firmware={:?} POH={:?}",
                                    pages.len() / 512,
                                    parsed.serial, parsed.firmware, parsed.power_on_hours
                                ),
                            );
                        } else {
                            em.log(
                                LogLevel::Warn,
                                ScanStage::Logs,
                                format!("FARM page 1 unavailable: {}", parsed.note),
                            );
                        }
                        farm = Some(parsed);
                    }
                    Err(e) => {
                        prov_failed(
                            &mut provenance,
                            ATA_PASSTHROUGH_SOURCE,
                            "ATA READ LOG EXT log=0xA6 (FARM) page=1",
                            model::CollectionStatus::Unavailable,
                            e.to_string(),
                        );
                        let note = format!(
                            "FARM log 0xA6 not readable (non-Seagate or unsupported transport): {e}"
                        );
                        em.log(LogLevel::Warn, ScanStage::Logs, note.clone());
                        farm = Some(logs::farm::unavailable(&note));
                    }
                }
            }
            None => {
                let note = match farm_sector_count {
                    Some(0) => "GPL directory reports no FARM sectors".to_string(),
                    Some(_) => {
                        "GPL directory advertises only the FARM header; no data pages are available"
                            .to_string()
                    }
                    None => "FARM data pages were not advertised".to_string(),
                };
                prov_failed(
                    &mut provenance,
                    ATA_PASSTHROUGH_SOURCE,
                    "ATA READ LOG EXT log=0xA6 (FARM) pages 1..",
                    model::CollectionStatus::NotQueried,
                    note.clone(),
                );
                em.log(
                    LogLevel::Info,
                    ScanStage::Logs,
                    format!("{note}; skipping FARM read"),
                );
                farm = Some(logs::farm::unavailable(&note));
            }
        }
        // Apply GPL directory findings to the SMART section (unknown stays
        // unknown when the directory could not be read).
        if let Some(ref mut s) = smart {
            s.error_log_sector_count = gpl_error_sectors;
            s.error_log_present = gpl_error_sectors.map(|n| n > 0);
            s.self_test_log_sector_count = gpl_selftest_sectors;
            s.self_test_log_present = gpl_selftest_sectors.map(|n| n > 0);
            s.self_test_last_status = gpl_selftest_last_status;
        }
        em.progress(ScanStage::Logs, 1.0, "Health logs complete", 1, 1, "steps");
    }

    // --------------------------------------------------------------- Timeline
    if is_cancelled(cancel) {
        return Err(scan_cancelled_error());
    }
    em.progress(
        ScanStage::Timeline,
        0.0,
        "Reading filesystem timestamps",
        0,
        1,
        "steps",
    );
    em.log(
        LogLevel::Info,
        ScanStage::Timeline,
        "Reading ext2/3/4 superblock timestamp (offset 1024)",
    );
    let path_label = path.to_string_lossy().to_string();
    let fs_times = timeline::filesystem::read_ext_superblock_from(&file, &path_label);
    match fs_times.as_ref() {
        Some(f) => prov_collected(
            &mut provenance,
            RAW_READ_SOURCE,
            "ext2/3/4 superblock read at offset 1024",
            1024,
            format!("fstype={} mkfs_time_utc={:?}", f.fstype, f.mkfs_time_utc),
        ),
        None => prov_failed(
            &mut provenance,
            RAW_READ_SOURCE,
            "ext2/3/4 superblock read at offset 1024",
            model::CollectionStatus::Unavailable,
            "no ext superblock found at offset 1024",
        ),
    }
    if let Some(ref f) = fs_times {
        em.log(
            LogLevel::Info,
            ScanStage::Timeline,
            format!(
                "Filesystem: {} mkfs_time={:?}",
                f.fstype,
                f.mkfs_time_utc
                    .map(|t| t.to_string())
                    .unwrap_or_else(|| "n/a".into())
            ),
        );
    } else {
        em.log(
            LogLevel::Info,
            ScanStage::Timeline,
            "No ext superblock found at offset 1024; this is expected for whole-disk paths or non-ext filesystems",
        );
    }

    let (first_install, last_connected) = match identity.serial.as_deref() {
        Some(sn) => {
            #[cfg(windows)]
            em.log(
                LogLevel::Info,
                ScanStage::Timeline,
                format!("Reading Windows USBSTOR timestamps for serial {sn}"),
            );
            let usb = timeline::windows_registry::read_usbstor_times(sn).unwrap_or_default();
            #[cfg(windows)]
            {
                if usb.first_install.is_some() || usb.last_arrival.is_some() {
                    prov_collected(
                        &mut provenance,
                        "Windows registry (USBSTOR device property store)",
                        format!("USBSTOR timestamps for serial {sn} (property IDs 0064-0067)"),
                        0,
                        format!(
                            "first_install={:?} last_arrival={:?}",
                            usb.first_install, usb.last_arrival
                        ),
                    );
                } else {
                    prov_failed(
                        &mut provenance,
                        "Windows registry (USBSTOR device property store)",
                        format!("USBSTOR timestamps for serial {sn} (property IDs 0064-0067)"),
                        model::CollectionStatus::Unavailable,
                        "no USBSTOR timestamps found for this serial",
                    );
                }
            }
            #[cfg(windows)]
            em.log(
                LogLevel::Info,
                ScanStage::Timeline,
                format!(
                    "USBSTOR: first_install={:?} last_arrival={:?}",
                    usb.first_install.map(|t| t.to_string()),
                    usb.last_arrival.map(|t| t.to_string())
                ),
            );
            (usb.first_install, usb.last_arrival)
        }
        None => {
            #[cfg(not(windows))]
            {
                prov_failed(
                    &mut provenance,
                    "Windows registry (USBSTOR device property store)",
                    "USBSTOR timestamps",
                    model::CollectionStatus::NotSupported,
                    "USBSTOR registry timestamps are only available on Windows",
                );
                em.log(
                    LogLevel::Info,
                    ScanStage::Timeline,
                    "USBSTOR registry timestamps are only available on Windows",
                );
            }
            (None, None)
        }
    };
    let farm_date = farm.as_ref().and_then(|f| f.assembly_date_yyww.clone());
    let timeline_section = timeline::build(fs_times, first_install, last_connected, farm_date);
    em.progress(ScanStage::Timeline, 1.0, "Timeline complete", 1, 1, "steps");

    // ------------------------------------------------------------------ Media
    if is_cancelled(cancel) {
        return Err(scan_cancelled_error());
    }
    let logical = identity
        .logical_sector_size
        .map(|s| s as u64)
        .unwrap_or(512);
    let identity_capacity = identity
        .capacity_lba
        .and_then(|l| l.checked_mul(logical))
        .filter(|&c| c > 0);
    // OS-reported capacity is collected independently (including during a
    // Metadata Probe) so partition analysis can run even when pass-through
    // IDENTIFY fails, and so identity-vs-OS discrepancies stay visible.
    let os_capacity: Option<u64> = {
        let v = device::file_size(&file, path).filter(|&c| c > 0);
        match v {
            Some(c) => {
                prov_collected(
                    &mut provenance,
                    OS_SOURCE,
                    "OS block-device size (BLKGETSIZE64 / IOCTL_DISK_GET_LENGTH_INFO / file metadata)",
                    8,
                    format!("os_capacity_bytes={c}"),
                );
                Some(c)
            }
            None => {
                prov_failed(
                    &mut provenance,
                    OS_SOURCE,
                    "OS block-device size (BLKGETSIZE64 / IOCTL_DISK_GET_LENGTH_INFO / file metadata)",
                    model::CollectionStatus::Unavailable,
                    "OS did not report a positive device size",
                );
                None
            }
        }
    };
    let capacity = identity_capacity.or(os_capacity);
    if identity_capacity.is_none() {
        if let Some(c) = capacity {
            em.log(
                LogLevel::Info,
                ScanStage::Media,
                format!(
                    "Capacity not reported by transport; using OS device size {} ({} bytes)",
                    human_bytes(c),
                    c
                ),
            );
        }
    }

    let mut media_section: Option<model::MediaSection> = None;
    let mut media_anomalies: Vec<model::Anomaly> = Vec::new();

    if opts.no_media {
        if opts.manifest_path.is_some() {
            em.log(
                LogLevel::Warn,
                ScanStage::Media,
                "Manifest output was requested but is disabled because the media scan is disabled",
            );
        }
        em.log(
            LogLevel::Info,
            ScanStage::Media,
            "Media scan and manifest disabled by options",
        );
    } else if let Some(cap) = capacity {
        em.log(
            LogLevel::Info,
            ScanStage::Media,
            format!(
                "Scanning {} ({} bytes) in 1 MiB chunks",
                human_bytes(cap),
                cap
            ),
        );
        em.progress(
            ScanStage::Media,
            0.0,
            format!("Starting media scan of {}", human_bytes(cap)),
            0,
            cap,
            "bytes",
        );
        // One pass: media hashes and (when requested) the block manifest are
        // computed from the same streamed bytes; the device is read once.
        let want_manifest = opts.manifest_path.is_some();
        let config = media::scan::MediaScanConfig {
            chunk_size: 1024 * 1024,
            block_size: media::diff::BLOCK_SIZE,
            max_retries: effective_retries(opts),
            // Fallback reads at the device logical sector size when known.
            fallback_unit: if (512..=65536).contains(&logical) {
                logical
            } else {
                512
            },
        };
        let serial_for_manifest = identity.serial.clone().unwrap_or_else(|| "unknown".into());
        let mut res = media::scan::scan_reader_one_pass_cancellable(
            &file,
            cap,
            &config,
            want_manifest,
            &serial_for_manifest,
            &mut |done, total| {
                em.progress(
                    ScanStage::Media,
                    if total > 0 {
                        done as f32 / total as f32
                    } else {
                        1.0
                    },
                    format!(
                        "Hashing media: {} / {}",
                        human_bytes(done),
                        human_bytes(total)
                    ),
                    done,
                    total,
                    "bytes",
                );
            },
            cancel,
        );
        if is_cancelled(cancel) {
            // The media scan stopped early at our request. Discard the
            // partial result: a cancelled run must not be logged or reported
            // as a completed (or partial) media scan.
            return Err(scan_cancelled_error());
        }
        let built_manifest = res.manifest.take();
        {
            if res.media.is_complete() {
                prov_collected(
                        &mut provenance,
                        RAW_READ_SOURCE,
                        format!(
                            "streamed media scan, range 0..{} ({}-byte chunks, {} retries, {}-byte fallback)",
                            cap,
                            config.chunk_size,
                            config.max_retries,
                            config.fallback_unit
                        ),
                        res.media.bytes_scanned,
                        format!(
                            "complete; {} sectors, {} nonzero; sha256={}",
                            res.media.sectors_scanned,
                            res.media.nonzero_sectors,
                            res.media.device_sha256.as_deref().unwrap_or("n/a")
                        ),
                    );
                em.log(
                    LogLevel::Info,
                    ScanStage::Media,
                    format!(
                        "Media scan complete: {} bytes, {} sectors, {} nonzero, sha256={}",
                        res.media.bytes_scanned,
                        res.media.sectors_scanned,
                        res.media.nonzero_sectors,
                        res.media.device_sha256.as_deref().unwrap_or("n/a")
                    ),
                );
            } else {
                prov_failed(
                        &mut provenance,
                        RAW_READ_SOURCE,
                        format!(
                            "streamed media scan, range 0..{} ({}-byte chunks, {} retries, {}-byte fallback)",
                            cap,
                            config.chunk_size,
                            config.max_retries,
                            config.fallback_unit
                        ),
                        res.media.status,
                        format!(
                            "partial: {} of {} planned bytes read, {} unreadable range(s) covering {} bytes; no whole-device SHA-256 (readable-ranges sha256={:?})",
                            res.media.bytes_scanned,
                            cap,
                            res.media.unreadable_ranges.len(),
                            res.media.bytes_failed,
                            res.media.read_ranges_sha256
                        ),
                    );
                em.log(
                        LogLevel::Warn,
                        ScanStage::Media,
                        format!(
                            "Media scan PARTIAL: {} of {} bytes read, {} unreadable range(s) ({} bytes); no whole-device SHA-256 exists for this scan",
                            res.media.bytes_scanned,
                            cap,
                            res.media.unreadable_ranges.len(),
                            res.media.bytes_failed
                        ),
                    );
            }
            if !res.media.residual_signatures.is_empty() {
                em.log(
                    LogLevel::Info,
                    ScanStage::Media,
                    format!("Residual signatures: {:?}", res.media.residual_signatures),
                );
            }
            media_anomalies = res.anomalies.clone();
            media_section = Some(res.media.clone());
        }

        if let Some(ref mp) = opts.manifest_path {
            // The manifest was built during the same read pass above; this
            // stage only writes it out.
            em.log(
                LogLevel::Info,
                ScanStage::Manifest,
                format!("Writing block manifest at {}", mp.display()),
            );
            em.progress(
                ScanStage::Manifest,
                0.5,
                format!("Writing manifest {}", mp.display()),
                0,
                cap,
                "bytes",
            );
            match built_manifest {
                Some(m) => {
                    let blocks = m.entries.len();
                    let complete = m.complete;
                    let unreadable = m.unreadable_block_indexes().len();
                    match media::diff::save_manifest(mp, &m) {
                        Ok(()) => {
                            let written_bytes =
                                std::fs::metadata(mp).map(|md| md.len()).unwrap_or(0);
                            if complete {
                                prov_collected(
                                    &mut provenance,
                                    "local file write",
                                    format!("block manifest JSON -> {}", mp.display()),
                                    written_bytes,
                                    format!(
                                        "{} blocks, block_size={}; built in the same single read pass as the media scan",
                                        blocks, m.block_size
                                    ),
                                );
                            } else {
                                prov_failed(
                                    &mut provenance,
                                    "local file write",
                                    format!("block manifest JSON -> {}", mp.display()),
                                    model::CollectionStatus::Partial,
                                    format!(
                                        "{} blocks ({} unreadable), block_size={}; manifest is incomplete and must not be treated as fully comparable",
                                        blocks, unreadable, m.block_size
                                    ),
                                );
                            }
                            em.log(
                                LogLevel::Info,
                                ScanStage::Manifest,
                                format!(
                                    "Manifest written: {} ({} blocks, block_size={}, complete={})",
                                    mp.display(),
                                    blocks,
                                    m.block_size,
                                    complete
                                ),
                            );
                            if let Some(ref mut ms) = media_section {
                                ms.manifest_path = Some(mp.to_string_lossy().to_string());
                            }
                        }
                        Err(e) => {
                            prov_failed(
                                &mut provenance,
                                "local file write",
                                format!("block manifest JSON -> {}", mp.display()),
                                model::CollectionStatus::Unavailable,
                                e.to_string(),
                            );
                            em.log(
                                LogLevel::Warn,
                                ScanStage::Manifest,
                                format!("Manifest write failed: {e}"),
                            );
                        }
                    }
                }
                None => {
                    prov_failed(
                        &mut provenance,
                        RAW_READ_SOURCE,
                        "block manifest generation (one-pass)",
                        model::CollectionStatus::Unavailable,
                        "media scan produced no manifest",
                    );
                    em.log(
                        LogLevel::Warn,
                        ScanStage::Manifest,
                        "Manifest build failed: media scan produced no manifest",
                    );
                }
            }
            em.progress(
                ScanStage::Manifest,
                1.0,
                format!("Manifest written to {}", mp.display()),
                cap,
                cap,
                "bytes",
            );
        }
    } else {
        em.log(
            LogLevel::Warn,
            ScanStage::Media,
            "Media scan skipped: capacity could not be determined",
        );
        em.progress(ScanStage::Media, 1.0, "Media scan skipped", 0, 0, "bytes");
    }

    // ----------------------------------------------------------- Partitions
    if is_cancelled(cancel) {
        return Err(scan_cancelled_error());
    }
    let mut partitions_section: Option<partitions::PartitionSection> = None;
    if let Some(cap) = capacity {
        em.progress(
            ScanStage::Partitions,
            0.0,
            "Reading MBR/GPT tables",
            0,
            1,
            "steps",
        );
        let popts = partitions::PartitionOptions {
            sector_size: if (512..=65536).contains(&logical) {
                logical as u32
            } else {
                512
            },
            scan_bytes: partitions::DEFAULT_SCAN_BYTES,
        };
        match partitions::analyze_file(&file, cap, &popts) {
            Ok(p) => {
                prov_collected(
                    &mut provenance,
                    "read-only raw read of MBR/GPT structures",
                    "MBR LBA 0, GPT LBA 1 + backup, first 8 MiB signature scan",
                    p.bytes_scanned_for_signatures,
                    format!(
                        "scheme={:?}, {} table entries, {} lost-partition candidate(s), {} issue(s)",
                        p.scheme,
                        p.entries.len(),
                        p.recovered_candidates.len(),
                        p.issues.len()
                    ),
                );
                em.log(
                    LogLevel::Info,
                    ScanStage::Partitions,
                    format!(
                        "Partitions: scheme={:?}, {} entries, {} candidate(s), {} issue(s)",
                        p.scheme,
                        p.entries.len(),
                        p.recovered_candidates.len(),
                        p.issues.len()
                    ),
                );
                partitions_section = Some(p);
            }
            Err(e) => {
                prov_failed(
                    &mut provenance,
                    "read-only raw read of MBR/GPT structures",
                    "MBR LBA 0, GPT LBA 1 + backup, first 8 MiB signature scan",
                    model::CollectionStatus::Unavailable,
                    e.to_string(),
                );
                em.log(
                    LogLevel::Warn,
                    ScanStage::Partitions,
                    format!("Partition analysis failed: {e}"),
                );
            }
        }
        em.progress(
            ScanStage::Partitions,
            1.0,
            "Partition analysis complete",
            1,
            1,
            "steps",
        );
    } else {
        em.log(
            LogLevel::Warn,
            ScanStage::Partitions,
            "Partition analysis skipped: capacity could not be determined",
        );
        em.progress(
            ScanStage::Partitions,
            1.0,
            "Partition analysis skipped",
            1,
            1,
            "steps",
        );
    }

    let size_bytes = identity
        .capacity_lba
        .and_then(|l| l.checked_mul(identity.logical_sector_size.unwrap_or(512) as u64));

    // ------------------------------------------------------------------ Score
    em.progress(
        ScanStage::Score,
        0.0,
        "Computing anomalies and prior-use score",
        0,
        1,
        "steps",
    );
    let mut preliminary = model::Report {
        schema: "diskprobe/v0.4".into(),
        app_version: env!("CARGO_PKG_VERSION").into(),
        provenance,
        generated_utc: chrono::Utc::now(),
        device: model::DeviceSummary {
            path: path.to_string_lossy().to_string(),
            transport: transport_kind.to_string(),
            // Device-reported capacity only; the OS-reported capacity is
            // kept separately so discrepancies remain visible.
            size_bytes,
            os_size_bytes: os_capacity,
        },
        identity,
        farm,
        hidden_area: hidden,
        nvme,
        smart,
        timeline: timeline_section,
        media: media_section,
        partitions: partitions_section,
        health: None,
        anomalies: Vec::new(),
        verdict: model::Verdict {
            prior_use_score: 0,
            label: model::VerdictLabel::Inconclusive,
            reasons: Vec::new(),
        },
    };

    let mut all_anomalies = media_anomalies;
    all_anomalies.extend(scoring::detect_anomalies(&preliminary));
    preliminary.anomalies = all_anomalies;
    preliminary.health = Some(health::assess(&preliminary));
    preliminary.verdict = scoring::score(&preliminary);
    em.log(
        LogLevel::Info,
        ScanStage::Score,
        format!(
            "Verdict: {} (score {}/100), {} anomaly(ies), {} scoring reason(s)",
            verdict_text(&preliminary.verdict.label),
            preliminary.verdict.prior_use_score,
            preliminary.anomalies.len(),
            preliminary.verdict.reasons.len()
        ),
    );
    for a in &preliminary.anomalies {
        em.log(
            LogLevel::Warn,
            ScanStage::Score,
            format!("[{}] {}: {}", a.severity.tag(), a.code, a.detail),
        );
    }
    em.progress(ScanStage::Score, 1.0, "Scan complete", 1, 1, "steps");

    Ok(preliminary)
}

#[cfg(test)]
mod tests {
    use super::farm_pages_to_read;

    #[test]
    fn farm_page_count_excludes_header_and_stays_within_page_range() {
        assert_eq!(farm_pages_to_read(Some(16)), Some(15));
        assert_eq!(farm_pages_to_read(Some(2)), Some(1));
        assert_eq!(farm_pages_to_read(Some(1)), None);
        assert_eq!(farm_pages_to_read(Some(0)), None);
        assert_eq!(farm_pages_to_read(None), Some(1));
        assert_eq!(farm_pages_to_read(Some(257)), Some(255));
    }
}
