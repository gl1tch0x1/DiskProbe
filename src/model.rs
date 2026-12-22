use crate::partitions::PartitionSection;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Collection outcome for one evidence source. `Unavailable` means the source
/// was queried but the device/transport did not provide data; `NotSupported`
/// means the platform or device does not support the query; `NotQueried`
/// means DiskProbe deliberately did not issue the query (for example because
/// the device did not advertise the log page).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum CollectionStatus {
    Collected,
    #[default]
    Partial,
    Unavailable,
    NotSupported,
    NotQueried,
}

impl CollectionStatus {
    pub fn tag(&self) -> &'static str {
        match self {
            CollectionStatus::Collected => "collected",
            CollectionStatus::Partial => "partial",
            CollectionStatus::Unavailable => "unavailable",
            CollectionStatus::NotSupported => "not_supported",
            CollectionStatus::NotQueried => "not_queried",
        }
    }
}

/// Provenance record for a single device/OS query: what was asked, through
/// which interface, when, how many bytes came back, and how it ended.
/// A record with status other than `collected` never implies data exists.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceStatus {
    /// Human-readable source, e.g. "ATA pass-through (IOCTL_ATA_PASS_THROUGH)".
    pub source: String,
    /// Exact command or OS query, e.g. "ATA READ LOG EXT log=0xA6 page=1".
    pub command: String,
    pub status: CollectionStatus,
    #[serde(default)]
    pub timestamp_utc: Option<DateTime<Utc>>,
    #[serde(default)]
    pub bytes_collected: Option<u64>,
    #[serde(default)]
    pub detail: Option<String>,
}

impl SourceStatus {
    pub fn new(
        source: impl Into<String>,
        command: impl Into<String>,
        status: CollectionStatus,
    ) -> Self {
        SourceStatus {
            source: source.into(),
            command: command.into(),
            status,
            timestamp_utc: Some(Utc::now()),
            bytes_collected: None,
            detail: None,
        }
    }

    pub fn collected(
        source: impl Into<String>,
        command: impl Into<String>,
        bytes_collected: u64,
    ) -> Self {
        let mut s = SourceStatus::new(source, command, CollectionStatus::Collected);
        s.bytes_collected = Some(bytes_collected);
        s
    }
}

/// One maximal contiguous byte range that could not be read from the source
/// during a media scan. Ranges are exact: no bytes inside are substituted,
/// zero-filled, or silently omitted from the accounting.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnreadableRange {
    /// First unreadable byte offset (inclusive).
    pub start: u64,
    /// End of the unreadable range (exclusive).
    pub end: u64,
    /// Read attempts made for the failing unit(s) before giving up.
    pub attempts: u32,
    /// Final error message, when the reader reported one.
    #[serde(default)]
    pub error: Option<String>,
    /// Always `false` for diagnostic media scans: DiskProbe never substitutes
    /// placeholder bytes and presents them as source data.
    #[serde(default)]
    pub substituted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    pub schema: String,
    /// DiskProbe version that produced this report (`CARGO_PKG_VERSION`).
    #[serde(default)]
    pub app_version: String,
    pub generated_utc: DateTime<Utc>,
    /// Per-query provenance: one entry per device/OS query issued (or
    /// deliberately not issued). Empty in reports written before this field
    /// existed.
    #[serde(default)]
    pub provenance: Vec<SourceStatus>,
    pub device: DeviceSummary,
    pub identity: IdentitySection,
    pub farm: Option<FarmSection>,
    pub hidden_area: Option<HiddenAreaSection>,
    pub nvme: Option<NvmeSection>,
    pub smart: Option<SmartSection>,
    pub timeline: TimelineSection,
    pub media: Option<MediaSection>,
    /// Partition-table analysis (MBR/GPT) and lost-partition candidates.
    #[serde(default)]
    pub partitions: Option<PartitionSection>,
    /// Rule-based sector-health summary derived from SMART plus the media
    /// scan. Separate from `anomalies`: it describes device condition, not
    /// prior-use/tamper evidence.
    #[serde(default)]
    pub health: Option<SectorHealthSection>,
    pub anomalies: Vec<Anomaly>,
    pub verdict: Verdict,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HealthGrade {
    Healthy,
    Caution,
    Degraded,
    Critical,
    Unknown,
}

impl HealthGrade {
    pub fn tag(self) -> &'static str {
        match self {
            HealthGrade::Healthy => "healthy",
            HealthGrade::Caution => "caution",
            HealthGrade::Degraded => "degraded",
            HealthGrade::Critical => "critical",
            HealthGrade::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthObservation {
    pub code: String,
    pub severity: Severity,
    pub detail: String,
    pub source: String,
    pub confidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthDelta {
    pub field: String,
    pub before: Option<u64>,
    pub after: Option<u64>,
    pub delta: Option<i64>,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SectorHealthSection {
    pub grade: HealthGrade,
    #[serde(default)]
    pub reallocated_sectors: Option<u64>,
    #[serde(default)]
    pub pending_sectors: Option<u64>,
    #[serde(default)]
    pub uncorrectable_sectors: Option<u64>,
    #[serde(default)]
    pub reported_uncorrectable: Option<u64>,
    #[serde(default)]
    pub command_timeouts: Option<u64>,
    #[serde(default)]
    pub crc_errors: Option<u64>,
    #[serde(default)]
    pub scan_unreadable_ranges: u64,
    #[serde(default)]
    pub scan_unreadable_bytes: u64,
    #[serde(default)]
    pub read_error_ratio: Option<f64>,
    /// Reported wear (NVMe percentage used, or SMART 231/233).
    #[serde(default)]
    pub wear_indicator_percent: Option<f64>,
    #[serde(default)]
    pub temperature_celsius: Option<u16>,
    #[serde(default)]
    pub power_on_hours: Option<u64>,
    pub observations: Vec<HealthObservation>,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceSummary {
    pub path: String,
    pub transport: String,
    /// Capacity reported by the device itself (IDENTIFY / NVMe namespace),
    /// when collected.
    pub size_bytes: Option<u64>,
    /// Capacity reported by the OS for the opened device (block-device
    /// size ioctls / file metadata), when it differs from the collection
    /// path above. Kept separate so identity-vs-OS discrepancies stay
    /// visible instead of being silently overwritten.
    #[serde(default)]
    pub os_size_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentitySection {
    pub model: Option<String>,
    pub firmware: Option<String>,
    pub serial: Option<String>,
    pub part_number: Option<String>,
    pub wwn: Option<String>,
    pub capacity_lba: Option<u64>,
    pub logical_sector_size: Option<u32>,
    pub rotation_rate_rpm: Option<u32>,
    pub psid: Psid,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Psid {
    pub status: PsidStatus,
    pub value: Option<String>,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PsidStatus {
    LabelOnly,
    VendorOem,
    UserSupplied,
    Unavailable,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FarmSection {
    pub available: bool,
    pub serial: Option<String>,
    pub firmware: Option<String>,
    pub wwn: Option<u64>,
    pub power_on_hours: Option<u64>,
    pub power_cycle_count: Option<u64>,
    pub assembly_date_yyww: Option<String>,
    pub raw_pages_read: Vec<u8>,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HiddenAreaSection {
    pub addressable_lba: Option<u64>,
    pub native_max_lba: Option<u64>,
    pub dco_max_lba: Option<u64>,
    pub hpa_suspected: bool,
    pub dco_suspected: bool,
    pub hidden_sectors: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NvmeSection {
    pub serial: Option<String>,
    pub model: Option<String>,
    pub firmware: Option<String>,
    pub vendor_id: Option<u16>,
    pub subsystem_vendor_id: Option<u16>,
    pub nguid: Option<String>,
    pub eui64: Option<String>,
    pub supported_log_ids: Vec<u8>,
    pub global_data_erased: Option<bool>,
    pub data_units_written: Option<u64>,
    pub percentage_used: Option<u8>,
    /// Error count from the first entry of the NVMe Error Information log
    /// (LID 0x01), when that log was collected. `None` = not collected.
    #[serde(default)]
    pub error_log_error_count: Option<u64>,
    /// Which firmware slot the Firmware Slot Information log (LID 0x03)
    /// reported as active, when that log was collected.
    #[serde(default)]
    pub firmware_active_slot: Option<u8>,
    /// Firmware revision string of the active slot from LID 0x03.
    #[serde(default)]
    pub firmware_active_slot_revision: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmartSection {
    pub power_on_hours: Option<u64>,
    pub power_cycle_count: Option<u64>,
    pub reallocated_sectors: Option<u64>,
    pub pending_sectors: Option<u64>,
    pub uncorrectable_sectors: Option<u64>,
    pub crc_error_count: Option<u64>,
    pub temperature_celsius: Option<u16>,
    pub self_test_log_present: Option<bool>,
    pub error_log_present: Option<bool>,
    /// Sector count advertised for the SMART comprehensive error log
    /// (GPL log 0x01) in the General Purpose Log Directory, when the
    /// directory was read. `None` = directory not read.
    #[serde(default)]
    pub error_log_sector_count: Option<u16>,
    /// Sector count advertised for the extended self-test log
    /// (GPL log 0x06) in the General Purpose Log Directory.
    #[serde(default)]
    pub self_test_log_sector_count: Option<u16>,
    /// Self-test status byte (page 0, byte 0) of the most recent test from
    /// the extended self-test log page 0, when that page was collected.
    /// `None` = not collected. Semantics are device-reported status codes,
    /// not proof of test history beyond the last reported test.
    #[serde(default)]
    pub self_test_last_status: Option<u8>,
    /// Device lifetime totals from SMART attributes 241/242
    /// (Total LBAs Written/Read), when the device exposes them. Units are
    /// device logical blocks, not bytes; not all devices report these.
    #[serde(default)]
    pub total_lbas_written: Option<u64>,
    #[serde(default)]
    pub total_lbas_read: Option<u64>,
    pub attributes: Vec<SmartAttribute>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmartAttribute {
    pub id: u8,
    pub name: String,
    pub value: u8,
    pub worst: u8,
    pub threshold: Option<u8>,
    pub raw: u64,
    pub raw_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TimelineSection {
    pub allocation_time_estimate: Option<AllocationEstimate>,
    pub filesystem: Option<FilesystemTimes>,
    #[serde(default)]
    pub host_first_install: Option<DateTime<Utc>>,
    #[serde(default)]
    pub host_last_connected: Option<DateTime<Utc>>,
    pub farm_assembly_date: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AllocationEstimate {
    pub estimated_utc: DateTime<Utc>,
    pub source: String,
    pub confidence: f32,
    pub cross_checks: Vec<CrossCheck>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrossCheck {
    pub source: String,
    pub value: String,
    pub role: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilesystemTimes {
    pub fstype: String,
    pub device: String,
    pub mkfs_time_utc: Option<DateTime<Utc>>,
}

fn default_true() -> bool {
    true
}

fn default_sha256_algorithm() -> String {
    "SHA-256".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MediaSection {
    /// Bytes successfully read (and hashed). Equals the planned range length
    /// only when the scan is complete.
    pub bytes_scanned: u64,
    /// Planned range length in bytes (`total_bytes - range_start_bytes`).
    #[serde(default)]
    pub total_bytes: u64,
    #[serde(default)]
    pub range_start_bytes: u64,
    #[serde(default = "default_sha256_algorithm")]
    pub algorithm: String,
    #[serde(default)]
    pub chunk_size_bytes: u64,
    pub sectors_scanned: u64,
    pub nonzero_sectors: u64,
    /// Number of maximal unreadable ranges (see `unreadable_ranges`).
    #[serde(default)]
    pub read_errors: u64,
    /// Bytes inside `unreadable_ranges`.
    #[serde(default)]
    pub bytes_failed: u64,
    /// Exact unreadable ranges with attempts and final errors. Empty only
    /// when every planned byte was read.
    #[serde(default)]
    pub unreadable_ranges: Vec<UnreadableRange>,
    /// Completion status of the whole planned range.
    #[serde(default)]
    pub status: CollectionStatus,
    /// True only when every byte of the planned range was read. A partial
    /// scan always has `complete == false`, an empty `unreadable_ranges`
    /// invariant does not hold, and `device_sha256` is `None`.
    #[serde(default = "default_true")]
    pub complete: bool,
    /// SHA-256 over the entire planned byte range. `Some` only when the
    /// scan is complete; `None` means no whole-device digest exists for
    /// this scan and any digest field must not be read as one.
    pub device_sha256: Option<String>,
    /// SHA-256 over the concatenation of successfully read bytes only.
    /// This is **not** a whole-device digest when the scan is partial; it
    /// exists so two partial scans over identical readable bytes can be
    /// compared deliberately, with the unreadable ranges in view.
    #[serde(default)]
    pub read_ranges_sha256: Option<String>,
    #[serde(default)]
    pub duration_ms: u64,
    #[serde(default)]
    pub started_utc: Option<DateTime<Utc>>,
    #[serde(default)]
    pub finished_utc: Option<DateTime<Utc>>,
    pub residual_signatures: Vec<String>,
    pub manifest_path: Option<String>,
}

impl MediaSection {
    /// True only if every planned byte was read and hashed.
    pub fn is_complete(&self) -> bool {
        self.complete && self.unreadable_ranges.is_empty()
    }
}

/// A single integrity observation. Findings are evidence, not proof: every
/// finding carries its source, a confidence label, plausible benign
/// explanations, and limitations. The absence of a finding is likewise not
/// proof that no tampering or abstraction occurred.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Anomaly {
    pub code: String,
    pub severity: Severity,
    pub detail: String,
    /// Evidence source that produced the observation (e.g.
    /// "ATA IDENTIFY vs readout_natural_max").
    #[serde(default)]
    pub source: String,
    /// Confidence label: "high", "medium", or "low".
    #[serde(default)]
    pub confidence: String,
    /// Plausible benign explanations for the same observation.
    #[serde(default)]
    pub benign_explanations: Vec<String>,
    /// What this observation cannot establish.
    #[serde(default)]
    pub limitations: Vec<String>,
}

impl Anomaly {
    pub fn new(code: impl Into<String>, severity: Severity, detail: impl Into<String>) -> Self {
        Anomaly {
            code: code.into(),
            severity,
            detail: detail.into(),
            source: String::new(),
            confidence: "medium".into(),
            benign_explanations: Vec::new(),
            limitations: Vec::new(),
        }
    }

    pub fn with_evidence(
        code: impl Into<String>,
        severity: Severity,
        detail: impl Into<String>,
        source: impl Into<String>,
        confidence: impl Into<String>,
        benign_explanations: Vec<String>,
        limitations: Vec<String>,
    ) -> Self {
        Anomaly {
            code: code.into(),
            severity,
            detail: detail.into(),
            source: source.into(),
            confidence: confidence.into(),
            benign_explanations,
            limitations,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
}

impl Severity {
    pub fn tag(&self) -> &'static str {
        match self {
            Severity::Info => "INFO",
            Severity::Low => "LOW",
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Verdict {
    pub prior_use_score: u32,
    pub label: VerdictLabel,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum VerdictLabel {
    Fresh,
    Inconclusive,
    LikelyPreviouslyUsed,
    StrongEvidenceOfPriorUse,
}

impl VerdictLabel {
    /// Stable snake_case identifier matching the JSON serialization.
    pub fn tag(&self) -> &'static str {
        match self {
            VerdictLabel::Fresh => "fresh",
            VerdictLabel::Inconclusive => "inconclusive",
            VerdictLabel::LikelyPreviouslyUsed => "likely_previously_used",
            VerdictLabel::StrongEvidenceOfPriorUse => "strong_evidence_of_prior_use",
        }
    }

    /// Human-readable label for reports and UI.
    pub fn label(&self) -> &'static str {
        match self {
            VerdictLabel::Fresh => "Fresh",
            VerdictLabel::Inconclusive => "Inconclusive",
            VerdictLabel::LikelyPreviouslyUsed => "Likely previously used",
            VerdictLabel::StrongEvidenceOfPriorUse => "Strong evidence of prior use",
        }
    }
}
