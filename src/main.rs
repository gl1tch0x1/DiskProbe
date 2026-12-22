use clap::{Parser, Subcommand};
use diskprobe::media::recover::ByteRange;
use diskprobe::scan::{self, LogLevel, ScanEvent, ScanOptions};
use diskprobe::{carve, custody, deep, device, error, media, privilege, report, report_html};
use serde_json::json;
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(name = "diskprobe", version, about = "Low-level disk forensic probe")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// List block devices on this host (requires root/Administrator)
    List,

    /// Scan a device and emit a JSON forensic report (requires root/Administrator)
    Scan {
        /// Device path, e.g. /dev/sda, /dev/nvme0 or \\.\PhysicalDrive0
        device: PathBuf,
        /// Write report to this path (defaults to stdout)
        #[arg(long)]
        out: Option<PathBuf>,
        /// Also write a block-granularity manifest
        #[arg(long)]
        manifest: Option<PathBuf>,
        /// Skip the full media scan (much faster)
        #[arg(long)]
        no_media: bool,
        /// Extra whole-segment read attempts before smaller-read fallback
        /// during the media scan
        #[arg(long, default_value_t = 2)]
        retries: u32,
        /// Also write a static, self-contained HTML report to this path
        #[arg(long)]
        html: Option<PathBuf>,
        /// Append scan/report entries to a hash-chained audit log (JSONL)
        #[arg(long)]
        custody: Option<PathBuf>,
    },

    /// Diff two manifests (no elevation required)
    Diff { old: PathBuf, new: PathBuf },

    /// Deep read-only analysis of a device or image: partition tables,
    /// sampled wipe/entropy indicators, signature carving, and multi-pass
    /// re-read of unreadable ranges from a prior manifest
    Analyze {
        /// Device path or disk-image file
        device: PathBuf,
        /// Write the JSON result to this path (defaults to stdout)
        #[arg(long)]
        out: Option<PathBuf>,
        /// Also write a static HTML report
        #[arg(long)]
        html: Option<PathBuf>,
        /// Run signature-based carving (metadata only unless --recovered-dir is set)
        #[arg(long)]
        carve: bool,
        /// Write carved bytes into this directory (never to the source)
        #[arg(long)]
        recovered_dir: Option<PathBuf>,
        /// Byte offset where carving starts
        #[arg(long, default_value_t = 0)]
        start: u64,
        /// Number of bytes to carve (default: to end of target)
        #[arg(long)]
        length: Option<u64>,
        /// Stop carving after this many candidates
        #[arg(long, default_value_t = 5000)]
        max_carve_items: usize,
        /// Run sampled entropy / wipe-pattern assessment
        #[arg(long)]
        entropy: bool,
        /// Number of entropy sample regions
        #[arg(long, default_value_t = 8)]
        samples: u32,
        /// Size of each entropy sample in MiB
        #[arg(long, default_value_t = 1)]
        sample_mib: u64,
        /// Re-read unreadable ranges from --manifest this many passes
        #[arg(long, default_value_t = 0)]
        recover_passes: u32,
        /// Manifest from a prior scan (supplies the unreadable ranges)
        #[arg(long)]
        manifest: Option<PathBuf>,
        /// Re-read unit in bytes (defaults to 512, raised to the manifest block
        /// size up to 4096 when a manifest is supplied; capped at 64 MiB)
        #[arg(long)]
        unit: Option<u64>,
        /// Skip partition-table analysis
        #[arg(long)]
        no_partitions: bool,
        /// Logical sector size used for partition-table LBAs (a power of two
        /// from 512 to 65536; use 4096 for 4Kn media)
        #[arg(long, default_value_t = 512)]
        sector_size: u32,
    },

    /// Verify a report's digest sidecar and/or audit-log chain
    Verify {
        /// Report JSON (scan report or deep-analysis result)
        report: PathBuf,
        /// Digest sidecar to check (defaults to <report>.sha256 when present)
        #[arg(long)]
        digest: Option<PathBuf>,
        /// Hash-chained audit log (JSONL) to verify
        #[arg(long)]
        custody: Option<PathBuf>,
    },
}

fn main() {
    env_logger::init();
    let cli = Cli::parse();
    if let Err(e) = run(cli) {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn emit_cli(event: ScanEvent) {
    if let ScanEvent::Log(log) = event {
        if log.level != LogLevel::Info {
            eprintln!("[{}] {}", log.level.tag(), log.message);
        }
    }
}

/// Resolve a path to a comparable absolute form. Paths that do not exist yet
/// are resolved through their parent directory so a new output file can still
/// be compared with the target and with other outputs.
fn resolve_for_compare(path: &std::path::Path) -> Option<PathBuf> {
    if let Ok(p) = std::fs::canonicalize(path) {
        return Some(p);
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let name = path.file_name()?;
    std::fs::canonicalize(parent).ok().map(|d| d.join(name))
}

fn comparison_key(path: &std::path::Path) -> Option<String> {
    let resolved = resolve_for_compare(path)?;
    let text = resolved.to_string_lossy().to_string();
    #[cfg(windows)]
    {
        Some(text.to_lowercase())
    }
    #[cfg(not(windows))]
    {
        Some(text)
    }
}

/// Refuse output paths that would overwrite the read-only target (or each
/// other). The target may be a disk image file; a careless `--out` pointing
/// at it would destroy the very evidence being analysed.
fn ensure_distinct_outputs(
    target: &std::path::Path,
    outputs: &[(&str, PathBuf)],
) -> error::Result<()> {
    let target_key = comparison_key(target);
    let mut seen: Vec<(&str, String)> = Vec::new();
    for (flag, path) in outputs {
        let Some(key) = comparison_key(path) else {
            continue;
        };
        if target_key.as_deref() == Some(key.as_str()) {
            return Err(error::Error::Parse(format!(
                "{flag} resolves to the same file as the target {}; refusing to overwrite the read-only source",
                target.display()
            )));
        }
        if let Some((other, _)) = seen.iter().find(|(_, k)| *k == key) {
            return Err(error::Error::Parse(format!(
                "{flag} and {other} resolve to the same file ({}); use distinct paths",
                path.display()
            )));
        }
        seen.push((flag, key));
    }
    Ok(())
}

fn ensure_safe_recovered_dir(target: &std::path::Path, dir: &std::path::Path) -> error::Result<()> {
    if dir.exists() && !dir.is_dir() {
        return Err(error::Error::Parse(format!(
            "--recovered-dir {} exists and is not a directory",
            dir.display()
        )));
    }
    let dir_key = comparison_key(dir);
    let target_parent = std::fs::canonicalize(target)
        .ok()
        .and_then(|t| t.parent().map(|p| p.to_path_buf()))
        .and_then(|p| comparison_key(&p));
    if dir_key.is_some() && dir_key == target_parent {
        return Err(error::Error::Parse(format!(
            "--recovered-dir {} is the directory that contains the source {}; choose a different output directory",
            dir.display(),
            target.display()
        )));
    }
    Ok(())
}

fn run(cli: Cli) -> error::Result<()> {
    match cli.cmd {
        Cmd::List => {
            privilege::require_elevated()?;
            let devs = device::list_devices()?;
            if devs.is_empty() {
                eprintln!("no block devices found");
            }
            for d in devs {
                println!(
                    "{:<22} transport={:<6} size={:<14} model={}",
                    d.path,
                    d.transport,
                    d.size_bytes
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| "?".into()),
                    d.model.unwrap_or_else(|| "?".into())
                );
            }
            Ok(())
        }
        Cmd::Scan {
            device: path,
            out,
            manifest,
            no_media,
            retries,
            html,
            custody: custody_log,
        } => {
            if retries > scan::MAX_SCAN_RETRIES {
                eprintln!(
                    "warning: --retries {retries} exceeds the cap of {}; using {}",
                    scan::MAX_SCAN_RETRIES,
                    scan::MAX_SCAN_RETRIES
                );
            }
            // Write nothing until the scan is done, and never to the source.
            let mut outputs: Vec<(&str, PathBuf)> = Vec::new();
            if let Some(p) = out.as_deref() {
                outputs.push(("--out", p.to_path_buf()));
                outputs.push(("the --out digest sidecar", custody::sidecar_path(p)));
            }
            if let Some(p) = manifest.as_deref() {
                outputs.push(("--manifest", p.to_path_buf()));
            }
            if let Some(p) = html.as_deref() {
                outputs.push(("--html", p.to_path_buf()));
            }
            if let Some(p) = custody_log.as_deref() {
                outputs.push(("--custody", p.to_path_buf()));
            }
            ensure_distinct_outputs(&path, &outputs)?;

            let opts = ScanOptions {
                manifest_path: manifest,
                no_media,
                transport_hint: None,
                read_retries: retries,
            };
            let r = scan::scan_device_with_progress(&path, &opts, emit_cli)?;
            let json_text = report::to_json_pretty(&r)?;
            let report_sha = custody::sha256_hex(json_text.as_bytes());
            let html_path_text = html.as_ref().map(|p| p.to_string_lossy().to_string());
            let mut written_report: Option<PathBuf> = None;

            if let Some(p) = out {
                custody::write_atomic(&p, json_text.as_bytes())?;
                eprintln!("report written to {}", p.display());
                let (sidecar, digest) = custody::write_sidecar_digest(&p)?;
                eprintln!("report SHA-256 {digest} (sidecar {})", sidecar.display());
                written_report = Some(p);
            } else {
                println!("{json_text}");
            }

            if let Some(hp) = html {
                let doc = report_html::render_report_html(&r);
                custody::write_atomic(&hp, doc.as_bytes())?;
                eprintln!("HTML report written to {}", hp.display());
            }

            if let Some(cp) = custody_log {
                let mut log = custody::AuditLog::open(&cp)?;
                let detail = json!({
                    "device": r.device.path,
                    "schema": r.schema,
                    "report_sha256": report_sha,
                    "report_path": written_report
                        .as_ref()
                        .map(|p| p.to_string_lossy().to_string()),
                    "html_path": html_path_text,
                    "media_complete": r.media.as_ref().map(|m| m.is_complete()),
                    "verdict_score": r.verdict.prior_use_score,
                });
                log.append("scan_report", &detail.to_string())?;
                eprintln!("audit entry appended to {}", cp.display());
            }
            Ok(())
        }
        Cmd::Diff { old, new } => {
            let o = media::diff::load_manifest(&old)?;
            let n = media::diff::load_manifest(&new)?;
            let d = media::diff::diff(&o, &n);
            println!("{}", serde_json::to_string_pretty(&d)?);
            Ok(())
        }
        Cmd::Analyze {
            device: path,
            out,
            html,
            carve: do_carve,
            recovered_dir,
            start,
            length,
            max_carve_items,
            entropy,
            samples,
            sample_mib,
            recover_passes,
            manifest,
            unit,
            no_partitions,
            sector_size,
        } => {
            if recover_passes > 0 && manifest.is_none() {
                return Err(error::Error::Parse(
                    "--recover-passes requires --manifest (the manifest of a prior scan supplies the unreadable ranges)"
                        .into(),
                ));
            }
            if recovered_dir.is_some() && !do_carve {
                return Err(error::Error::Parse(
                    "--recovered-dir requires --carve".into(),
                ));
            }
            if !(512..=65536).contains(&sector_size) || !sector_size.is_power_of_two() {
                return Err(error::Error::Parse(format!(
                    "--sector-size must be a power of two between 512 and 65536 (got {sector_size})"
                )));
            }
            if let Some(u) = unit {
                if u == 0 || u > diskprobe::media::recover::MAX_UNIT_BYTES {
                    return Err(error::Error::Parse(format!(
                        "--unit must be between 1 and {} bytes (got {u})",
                        diskprobe::media::recover::MAX_UNIT_BYTES
                    )));
                }
            }
            if max_carve_items == 0 {
                return Err(error::Error::Parse(
                    "--max-carve-items must be at least 1".into(),
                ));
            }
            if entropy && samples == 0 {
                return Err(error::Error::Parse(
                    "--samples must be at least 1 when --entropy is set".into(),
                ));
            }
            if entropy && sample_mib == 0 {
                return Err(error::Error::Parse(
                    "--sample-mib must be at least 1 when --entropy is set".into(),
                ));
            }
            if let Some(len) = length {
                if start.checked_add(len).is_none() {
                    return Err(error::Error::Parse(
                        "--start + --length overflows a 64-bit byte offset".into(),
                    ));
                }
            }
            let mut outputs: Vec<(&str, PathBuf)> = Vec::new();
            if let Some(p) = out.as_deref() {
                outputs.push(("--out", p.to_path_buf()));
                outputs.push(("the --out digest sidecar", custody::sidecar_path(p)));
            }
            if let Some(p) = html.as_deref() {
                outputs.push(("--html", p.to_path_buf()));
            }
            ensure_distinct_outputs(&path, &outputs)?;
            if let Some(dir) = recovered_dir.as_deref() {
                ensure_safe_recovered_dir(&path, dir)?;
            }
            let mut ranges: Vec<ByteRange> = Vec::new();
            let mut unit_default = 512u64;
            let mut passes = recover_passes;
            if let Some(mp) = manifest.as_ref() {
                let m = media::diff::load_manifest(mp)?;
                ranges = m
                    .unreadable_ranges
                    .iter()
                    .map(|u| ByteRange {
                        start: u.start,
                        end: u.end,
                    })
                    .collect();
                eprintln!(
                    "loaded {} unreadable range(s) from {}",
                    ranges.len(),
                    mp.display()
                );
                // Re-read at the manifest's block granularity when it is
                // coarser than the 512-byte default.
                unit_default = unit_default.max(m.block_size.min(4096));
                if ranges.is_empty() && passes > 0 {
                    eprintln!(
                        "manifest records no unreadable ranges; nothing to re-read (skipping recovery)"
                    );
                    passes = 0;
                }
            }
            let sample_bytes = sample_mib
                .max(1)
                .checked_mul(1024 * 1024)
                .ok_or_else(|| error::Error::Parse("--sample-mib is too large".into()))?;
            let carve_options = carve::CarveOptions {
                write_dir: recovered_dir,
                max_items: max_carve_items,
                ..carve::CarveOptions::default()
            };
            let opts = deep::DeepOptions {
                partitions: !no_partitions,
                entropy_samples: if entropy { samples } else { 0 },
                sample_bytes,
                carve: do_carve,
                carve_start: start,
                carve_end: length.map(|l| start.saturating_add(l)),
                carve_options,
                recovery_passes: passes,
                recovery_unit: unit.unwrap_or(unit_default),
                recovery_ranges: ranges,
                sector_size_hint: sector_size,
            };
            let result = deep::analyze_path(&path, &opts)?;
            let json_text = serde_json::to_string_pretty(&result)?;
            if let Some(p) = out {
                custody::write_atomic(&p, json_text.as_bytes())?;
                eprintln!("deep analysis written to {}", p.display());
                let (sidecar, digest) = custody::write_sidecar_digest(&p)?;
                eprintln!("analysis SHA-256 {digest} (sidecar {})", sidecar.display());
            } else {
                println!("{json_text}");
            }
            if let Some(hp) = html {
                let doc = report_html::render_deep_html(&result);
                custody::write_atomic(&hp, doc.as_bytes())?;
                eprintln!("HTML report written to {}", hp.display());
            }
            Ok(())
        }
        Cmd::Verify {
            report: report_path,
            digest,
            custody: custody_path,
        } => {
            let bytes = std::fs::read(&report_path)?;
            let computed = custody::sha256_hex(&bytes);
            let parsed: serde_json::Value = serde_json::from_slice(&bytes)?;
            let schema = parsed
                .get("schema")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            // Only schemas this build understands count as recognized; an
            // arbitrary "diskprobe/" prefix is not enough.
            let schema_ok = matches!(
                schema.as_str(),
                "diskprobe/v0.3" | "diskprobe/v0.4" | "diskprobe/deep-v1"
            );

            let sidecar = digest.or_else(|| {
                let default = custody::sidecar_path(&report_path);
                default.exists().then_some(default)
            });
            let mut digest_ok: Option<bool> = None;
            let mut digest_value = serde_json::Value::Null;
            if let Some(sp) = sidecar {
                let text = std::fs::read_to_string(&sp)?;
                let expected = text.split_whitespace().next().unwrap_or("").to_lowercase();
                let ok = !expected.is_empty() && expected == computed;
                digest_ok = Some(ok);
                digest_value = json!({
                    "path": sp.to_string_lossy(),
                    "expected": expected,
                    "computed": computed,
                    "ok": ok,
                });
            }

            let mut chain_ok: Option<bool> = None;
            let mut chain_value = serde_json::Value::Null;
            if let Some(cp) = custody_path {
                let v = custody::verify_chain(&cp)?;
                chain_ok = Some(v.valid);
                chain_value = serde_json::to_value(&v)?;
            }

            let all_ok = schema_ok && digest_ok.unwrap_or(true) && chain_ok.unwrap_or(true);
            let summary = json!({
                "report": report_path.to_string_lossy(),
                "schema": schema,
                "schema_recognized": schema_ok,
                "report_sha256": computed,
                "digest": digest_value,
                "custody_chain": chain_value,
                "ok": all_ok,
            });
            println!("{}", serde_json::to_string_pretty(&summary)?);
            if !all_ok {
                return Err(error::Error::Parse(
                    "verification failed; see the summary above".into(),
                ));
            }
            Ok(())
        }
    }
}
