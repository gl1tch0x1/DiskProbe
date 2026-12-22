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
        /// Re-read unit in bytes (defaults to 512, or the manifest block size if smaller)
        #[arg(long)]
        unit: Option<u64>,
        /// Skip partition-table analysis
        #[arg(long)]
        no_partitions: bool,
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
                std::fs::write(&p, &json_text)?;
                eprintln!("report written to {}", p.display());
                let (sidecar, digest) = custody::write_sidecar_digest(&p)?;
                eprintln!("report SHA-256 {digest} (sidecar {})", sidecar.display());
                written_report = Some(p);
            } else {
                println!("{json_text}");
            }

            if let Some(hp) = html {
                let doc = report_html::render_report_html(&r);
                std::fs::write(&hp, doc.as_bytes())?;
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
        } => {
            let mut ranges: Vec<ByteRange> = Vec::new();
            let mut unit_default = 512u64;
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
            }
            let carve_options = carve::CarveOptions {
                write_dir: recovered_dir,
                max_items: max_carve_items.max(1),
                ..carve::CarveOptions::default()
            };
            let opts = deep::DeepOptions {
                partitions: !no_partitions,
                entropy_samples: if entropy { samples.max(1) } else { 0 },
                sample_bytes: sample_mib.max(1) * 1024 * 1024,
                carve: do_carve,
                carve_start: start,
                carve_end: length.map(|l| start.saturating_add(l)),
                carve_options,
                recovery_passes: recover_passes,
                recovery_unit: unit.unwrap_or(unit_default),
                recovery_ranges: ranges,
                sector_size_hint: 512,
            };
            let result = deep::analyze_path(&path, &opts)?;
            let json_text = serde_json::to_string_pretty(&result)?;
            if let Some(p) = out {
                std::fs::write(&p, &json_text)?;
                eprintln!("deep analysis written to {}", p.display());
                let (sidecar, digest) = custody::write_sidecar_digest(&p)?;
                eprintln!("analysis SHA-256 {digest} (sidecar {})", sidecar.display());
            } else {
                println!("{json_text}");
            }
            if let Some(hp) = html {
                let doc = report_html::render_deep_html(&result);
                std::fs::write(&hp, doc.as_bytes())?;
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
            let schema_ok = schema.starts_with("diskprobe/");

            let sidecar = digest.or_else(|| {
                let default = PathBuf::from(format!("{}.sha256", report_path.display()));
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
