//! Deep read-only analysis orchestrator: partition tables, sampled
//! wipe/entropy statistics, signature carving, and multi-pass re-read of
//! unreadable ranges.
//!
//! This is separate from [`crate::scan`]: the one-pass scan produces the
//! evidence report and whole-device digest; deep analysis is an explicitly
//! requested, supplementary read-only pass over a device or image file.

use crate::carve::{self, CarveOptions, CarveReport};
use crate::entropy::{self, WipeAssessment};
use crate::media::recover::{self, ByteRange, RecoveryOptions, RecoveryReport};
use crate::media::PositionalRead;
use crate::partitions::{self, PartitionOptions, PartitionSection};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct DeepOptions {
    pub partitions: bool,
    /// Number of entropy sample regions; 0 disables the wipe assessment.
    pub entropy_samples: u32,
    pub sample_bytes: u64,
    pub carve: bool,
    pub carve_start: u64,
    /// `None` = to the end of the target.
    pub carve_end: Option<u64>,
    pub carve_options: CarveOptions,
    /// 0 disables multi-pass re-read.
    pub recovery_passes: u32,
    pub recovery_unit: u64,
    /// Unreadable ranges from a prior scan manifest.
    pub recovery_ranges: Vec<ByteRange>,
    pub sector_size_hint: u32,
}

impl Default for DeepOptions {
    fn default() -> Self {
        DeepOptions {
            partitions: true,
            entropy_samples: 0,
            sample_bytes: 1024 * 1024,
            carve: false,
            carve_start: 0,
            carve_end: None,
            carve_options: CarveOptions::default(),
            recovery_passes: 0,
            recovery_unit: 512,
            recovery_ranges: Vec::new(),
            sector_size_hint: 512,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeepAnalysis {
    pub schema: String,
    pub app_version: String,
    pub generated_utc: DateTime<Utc>,
    pub target: String,
    pub size_bytes: Option<u64>,
    #[serde(default)]
    pub partitions: Option<PartitionSection>,
    #[serde(default)]
    pub wipe: Option<WipeAssessment>,
    #[serde(default)]
    pub carving: Option<CarveReport>,
    #[serde(default)]
    pub recovery: Option<RecoveryReport>,
    pub limitations: Vec<String>,
}

/// Run the requested analyses against an abstract reader.
pub fn analyze_reader<R: PositionalRead + ?Sized>(
    reader: &R,
    target: &str,
    capacity: Option<u64>,
    opts: &DeepOptions,
) -> DeepAnalysis {
    let mut limitations = vec![
        "Deep analysis reads the target through a read-only handle and is independent of the one-pass scan report; no whole-device digest is recomputed here.".to_string(),
        "Entropy/wipe and carving results are statistical or signature-based indicators, not proof of prior content or intent.".to_string(),
    ];

    let mut partitions_out = None;
    if opts.partitions {
        match capacity {
            Some(cap) => {
                let popts = PartitionOptions {
                    sector_size: opts.sector_size_hint,
                    scan_bytes: partitions::DEFAULT_SCAN_BYTES,
                };
                match partitions::analyze(reader, cap, &popts) {
                    Ok(p) => partitions_out = Some(p),
                    Err(e) => limitations.push(format!("Partition analysis failed: {e}")),
                }
            }
            None => {
                limitations.push("Partition analysis skipped: target capacity is unknown.".into())
            }
        }
    }

    let mut wipe_out = None;
    if opts.entropy_samples > 0 {
        match capacity {
            Some(cap) if cap > 0 => {
                wipe_out = Some(entropy::sample_reader(
                    reader,
                    cap,
                    opts.entropy_samples,
                    opts.sample_bytes,
                ));
            }
            _ => limitations
                .push("Wipe/entropy sampling skipped: target capacity is unknown or zero.".into()),
        }
    }

    let mut recovery_out = None;
    if opts.recovery_passes > 0 {
        match capacity {
            Some(cap) if !opts.recovery_ranges.is_empty() => {
                let ropts = RecoveryOptions {
                    passes: opts.recovery_passes,
                    unit: opts.recovery_unit,
                    max_retries_per_unit: 1,
                };
                recovery_out = Some(recover::recover_reader(
                    reader,
                    cap,
                    &opts.recovery_ranges,
                    &ropts,
                ));
            }
            Some(_) => limitations.push(
                "Multi-pass re-read was requested but no unreadable ranges were supplied; the manifest of the prior scan may have recorded none, or no manifest was given. Nothing was re-read."
                    .into(),
            ),
            None => limitations.push("Multi-pass re-read skipped: target capacity is unknown.".into()),
        }
    }

    let mut carving_out = None;
    if opts.carve {
        match capacity {
            Some(cap) => {
                let end = opts.carve_end.unwrap_or(cap).min(cap);
                let start = opts.carve_start.min(end);
                if opts.carve_end.is_none() && cap > 64 * 1024 * 1024 {
                    limitations.push(format!(
                        "Carving scanned the full {} bytes; for large targets prefer --start/--length to bound the range.",
                        cap
                    ));
                }
                carving_out = Some(carve::carve_reader(reader, start, end, &opts.carve_options));
            }
            None => limitations.push("Carving skipped: target capacity is unknown.".into()),
        }
    }

    DeepAnalysis {
        schema: "diskprobe/deep-v1".into(),
        app_version: env!("CARGO_PKG_VERSION").into(),
        generated_utc: Utc::now(),
        target: target.to_string(),
        size_bytes: capacity,
        partitions: partitions_out,
        wipe: wipe_out,
        carving: carving_out,
        recovery: recovery_out,
        limitations,
    }
}

/// Open `path` read-only and run deep analysis. Regular image files need no
/// elevation; raw devices need the OS permissions of the calling user.
pub fn analyze_path(path: &Path, opts: &DeepOptions) -> crate::Result<DeepAnalysis> {
    let file: File = std::fs::OpenOptions::new()
        .read(true)
        .open(path)
        .map_err(|e| {
            if e.kind() == io::ErrorKind::PermissionDenied {
                crate::Error::Permission(format!(
                    "cannot open {} read-only: {}. {}",
                    path.display(),
                    e,
                    crate::privilege::elevation_hint()
                ))
            } else {
                crate::Error::Io(e)
            }
        })?;
    let capacity = crate::device::file_size(&file, path).filter(|&c| c > 0);
    Ok(analyze_reader(
        &file,
        &path.to_string_lossy(),
        capacity,
        opts,
    ))
}
