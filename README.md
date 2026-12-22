# DiskProbe

<p align="center">
  <img src="gui/assets/diskprobe.ico" alt="DiskProbe Logo" width="128" height="128">
</p>

<div align="center">

**Low-level storage forensics for ATA, NVMe, and raw media analysis**

`CLI + Desktop GUI` | `Linux, Windows, and macOS` | `Rust`

</div>

DiskProbe is a cross-platform storage diagnostics and forensic inspection tool.
It combines ATA/NVMe identification, SMART/FARM logs, hidden-area detection,
filesystem and host timeline evidence, raw-media hashing, block manifests,
and prior-use scoring into a structured JSON report.

The project provides two native interfaces:

- **`diskprobe`** - command-line interface for automation and scripting.
- **`diskprobe-gui`** - desktop interface for device browsing, live scan progress,
  report inspection, elevation management, and manifest comparison.

Both interfaces use the same core Rust library and the same end-to-end scan engine.

---

## Table of Contents

- [Key Features](#key-features)
- [Architecture](#architecture)
- [Scan Workflow](#scan-workflow)
- [GUI](#gui)
- [CLI](#cli)
- [Report Schema](#report-schema)
- [Manifest and Differential Analysis](#manifest-and-differential-analysis)
- [Prior-Use Assessment](#prior-use-assessment)
- [Integrity / Inconsistency Assessment](#integrity--inconsistency-assessment)
- [Deep Analysis, Carving, Recovery and Custody](#deep-analysis-carving-recovery-and-custody)
- [Platform Support](#platform-support)
- [Privileges and Safety](#privileges-and-safety)
- [Build Instructions](#build-instructions)
- [Quick Start](#quick-start)
- [Project Layout](#project-layout)
- [Known Boundaries and Limitations](#known-boundaries-and-limitations)
- [Roadmap and Non-Goals](#roadmap-and-non-goals)
- [Troubleshooting](#troubleshooting)
- [Author / Developer](#author--developer)

---

## Key Features

### ATA

- ATA IDENTIFY DEVICE data:
  - Model
  - Firmware
  - Serial number
  - WWN
  - Addressable capacity
  - Logical sector size
  - Rotation rate
- SMART data and thresholds
- SMART comprehensive error log (GPL 0x01) and extended self-test log
  (GPL 0x06) presence from the General Purpose Log Directory, with page 0
  collected as a probe when advertised
- Power-on hours and power-cycle counts
- Reallocated, pending, and uncorrectable sectors
- Temperature and UDMA CRC error attributes
- HPA and DCO analysis
- Seagate FARM log 0xA6, with the General Purpose Log Directory used to discover
  how many FARM sectors to collect

### NVMe

- NVMe Identify Controller
- NVMe Identify Namespace 1
- Controller and namespace serial/model/firmware
- Vendor and subsystem vendor IDs
- NGUID and EUI64 identifiers
- Supported log-page IDs (discovered first; optional log pages are queried
  only when advertised, otherwise recorded as not supported/not queried)
- Sanitize Status / Global Data Erased
- SMART / Health information
- Error Information log first-entry error count
- Firmware Slot Information active slot and revision
- Data units written and percentage used

### Raw Media Analysis

- One-pass streamed scan: whole-range SHA-256, per-block manifest hashes,
  sector counters, and signature detection computed from the same single
  read pass (the device is never read twice for scan + manifest)
- 1 MiB chunked scanning with controlled retries (`--retries`, default 2)
  and smaller-read (logical-sector) fallback for bad regions
- Exact unreadable byte ranges with attempt counts and final errors
- Honest completeness: if any byte is unreadable the scan is reported as
  **partial**, `device_sha256` is `null` (no whole-device digest exists),
  and a separate clearly-labelled digest of only the successfully read
  ranges is provided instead. Placeholder bytes are never substituted.
- Nonzero-sector counts over successfully read bytes
- Residual MBR, GPT, and ext filesystem signature detection
- 1 MiB block manifests for repeatable comparison; unreadable blocks are
  recorded as such and make the manifest not fully comparable
- Changed, added, removed, unchanged, and changed-byte calculations

### Timeline and Cross-Checks

- ext2/3/4 `s_mkfs_time` extraction from offset 1024
- Allocation-time estimate based on filesystem timestamps
- Windows USBSTOR first-install and last-arrival timeline fields
- Cross-source serial, firmware, and power-on-hour comparisons

### Prior-Use Scoring

- Generates a bounded prior-use score from `0` to `100`
- Provides human-readable scoring reasons
- Categorizes results as:
  - `Fresh`
  - `Inconclusive`
  - `LikelyPreviouslyUsed`
  - `StrongEvidenceOfPriorUse`
- This is heuristic evidence, not a definitive forensic certification.

### Phase 2 Read-Only Analysis

All of the following are **read-only** and either part of the scan report or an
explicit `diskprobe analyze` pass. None writes to the source device.

- **Partition tables** (`partitions` in the scan report): MBR including
  extended/EBR chains, and GPT primary + backup headers with CRC-32 validation
  and damaged-primary fallback to the backup. A bounded signature scan (first
  8 MiB by default) reports filesystem signatures found outside declared
  partitions as **lost-partition candidates** (indicators, not recovered or
  mountable partitions).
- **Wipe / entropy indicators** (`analyze --entropy`): evenly spaced samples
  are classified by byte statistics (all-zero, all-FF, repeating pattern,
  low-entropy, structured, high-entropy with chi-square uniformity test).
  LUKS1/2 and BitLocker (`-FVE-FS-`) container headers are detected. Results
  are statistical indicators, not proof of a wipe or its pass count.
- **Signature carving** (`analyze --carve`): a curated database of ~50
  documented formats with terminator or size-field validation. Each candidate
  carries a confidence of `size_validated`, `footer_matched`, or `header_only`.
  Header-only candidates claim no extent and are never extracted. Bytes are
  written only when `--recovered-dir` is supplied, and only there.
- **Multi-pass re-read** (`analyze --recover-passes N --manifest prior.json`):
  retries the exact unreadable ranges from a prior scan manifest in forward,
  reverse, and deterministic pseudo-random sector order, with progressively
  smaller units. Recovered and still-unreadable ranges are reported per pass.
  Recovered bytes are **not** folded into the original digest; re-run `scan`
  for an updated whole-device digest.
- **Sector health** (`health` in the scan report): rule-based grade
  (`healthy` / `caution` / `degraded` / `critical` / `unknown`) from SMART/NVMe
  counters and the media scan, with per-observation source, confidence, and
  limitations. It is not a failure-prediction model.
- **Tamper-evident audit log** (`--custody audit.jsonl`): append-only JSONL
  where each entry's SHA-256 covers its contents and the previous entry's hash.
  Editing, reordering, or deleting an interior entry is detected by
  `diskprobe verify --custody`. Without an external anchor it is
  tamper-*evident*, not tamper-proof.
- **Static HTML reports** (`--html out.html`): self-contained HTML with no
  scripts, remote resources, or external stylesheets; every dynamic value is
  HTML-escaped.
- **Digest sidecars**: `--out report.json` also writes `report.json.sha256`
  in `sha256sum` format; `diskprobe verify report.json` recomputes and checks it.

---

## Architecture

```mermaid
flowchart LR
    CLI["diskprobe CLI"] --> Core["diskprobe core library"]
    GUI["diskprobe-gui"] --> Core

    subgraph Core["Shared Rust Core"]
        Device["Device Discovery"] --> Scan["Scan Engine"]
        Scan --> ATA["ATA / SMART / FARM"]
        Scan --> NVME["NVMe Identify / Logs"]
        Scan --> Timeline["Filesystem / USBSTOR Timeline"]
        Scan --> Media["Media SHA-256 / Manifest"]
        ATA --> Model["Structured Report Model"]
        NVME --> Model
        Timeline --> Model
        Media --> Model
        Model --> Score["Anomaly + Verdict Scoring"]
        Score --> JSON["Pretty / Compact JSON"]
    end

    ATA -. Linux SG_IO / Windows IOCTL_ATA_PASS_THROUGH .-> OS["OS Kernel / Driver"]
    NVME -. Linux NVMe ioctl / Windows Storage Query .-> OS
    Media --> Raw["Raw Read-Only Device File"]
    WinReg["Windows Registry"] -. USBSTOR .-> Timeline
```

### Core Components

| Module | Responsibility |
|---|---|
| `src/scan.rs` | Shared end-to-end scan orchestration and progress/log events |
| `src/device.rs` | Platform device enumeration and OS-level capacity detection |
| `src/privilege.rs` | Elevated privilege detection and required-access checks |
| `src/transport/` | ATA and NVMe transport interfaces (Linux SG_IO/ioctl, Windows ATA passthrough/Storage Query) |
| `native/ata_passthrough.c` | Linux SG_IO SATA/NVMe ioctl implementation (compiled on Linux only) |
| `src/identify/` | ATA IDENTIFY and NVMe structure parsing |
| `src/logs/` | SMART, NVMe health, and Seagate FARM parsing |
| `src/hidden_area.rs` | HPA and DCO detection |
| `src/timeline/` | ext filesystem and Windows USBSTOR timeline evidence |
| `src/media/scan.rs` | Chunked media scanning and signature detection |
| `src/media/diff.rs` | 1 MiB manifests and differential comparisons |
| `src/media/recover.rs` | Multi-pass re-read of unreadable ranges (forward/reverse/pseudo-random) |
| `src/partitions.rs` | MBR/EBR and GPT parsing, CRC-32 validation, lost-partition signature scan |
| `src/entropy.rs` | Sampled byte statistics, wipe indicators, LUKS/BitLocker header detection |
| `src/carve/` | Curated signature database and bounded carving with extent validation |
| `src/health.rs` | Rule-based sector-health classification and snapshot comparison |
| `src/custody.rs` | Hash-chained JSONL audit log and SHA-256 digest sidecars |
| `src/report_html.rs` | Self-contained, escaped static HTML renderer |
| `src/deep.rs` | Orchestration for `diskprobe analyze` (partitions/entropy/carve/recover) |
| `src/scoring.rs` | Anomalies and prior-use score calculation |
| `src/model.rs` | Serializable report data structures |
| `src/report.rs` | JSON report serialization |
| `gui/src/` | egui desktop application, report tabs (incl. Partitions, Sector health), and file picker |

---

## Scan Workflow

```mermaid
sequenceDiagram
    actor User
    participant UI as CLI / GUI
    participant Core as DiskProbe Core
    participant Device as Raw Device
    participant OS as OS Metadata
    participant Output as Report / Manifest

    User->>UI: Select device and options
    UI->>Core: scan_device_with_progress()
    Core->>Core: Require elevated privileges
    Core->>Device: Open read-only

    alt ATA device
        Core->>Device: ATA IDENTIFY (0xEC)
        Core->>Device: Native max / DCO Identify
        Core->>Device: SMART data and thresholds
        Core->>Device: Seagate FARM log 0xA6
    else NVMe device
        Core->>Device: Identify Controller (CNS=1)
        Core->>Device: Identify Namespace 1
        Core->>Device: Supported pages, Sanitize, SMART/Health logs
    end

    Core->>OS: Read ext superblock or USBSTOR timeline
    alt Full media scan enabled
        Core->>Device: Read 1 MiB chunks (one pass)
        Core->>Core: SHA-256, sector/signature analysis, per-block hashes
        opt Manifest enabled
            Core->>Output: Write block manifest JSON (same pass, no re-read)
        end
    end

    Core->>Core: Detect anomalies and calculate verdict
    Core->>Output: Create forensic report JSON
    Core-->>UI: Progress, logs, and completed report
```

The scan stages are:

1. Prepare and open the device read-only.
2. Detect ATA or NVMe identity.
3. Read HPA/DCO or NVMe namespace information.
4. Read SMART data, the GPL directory and its advertised FARM pages, or NVMe
   health logs.
5. Collect filesystem and Windows timeline evidence.
6. Read the MBR/GPT structures and run the bounded lost-partition signature
   scan (`partitions` section; failures are recorded in `provenance` as
   `unavailable` and do not abort the scan).
7. Read raw media once, in 1 MiB chunks, computing the whole-range hash,
   readable-range hash, sector counters, signatures, and — when requested —
   the block manifest from the same bytes.
8. Write the manifest (if requested) without re-reading the device.
9. Derive the sector-health summary and calculate the verdict.
10. Emit the final JSON (and optionally a static HTML report and/or audit-log
    entry).

If a read fails, DiskProbe retries the segment, then falls back to
logical-sector reads. Bytes that still fail are recorded in
`media.unreadable_ranges` with attempt counts and the final error; scanning
continues with later bytes. A scan with any unreadable byte is **partial**:
`media.device_sha256` is `null` and no whole-device digest is claimed. A
short read at end-of-device (capacity beyond EOF) is likewise recorded as an
unreadable tail range instead of silently discarding the whole scan.

---

## GUI

The GUI is built with Rust, `eframe`, and `egui`. It does not require GTK or Qt.

### Elevation Gate

The GUI detects root/Administrator status at startup.

If elevation is unavailable, the application presents an elevation gate with:

- **Restart with elevated privileges**
  - Linux: `pkexec`
  - macOS: `osascript` administrator prompt
  - Windows: PowerShell `Start-Process -Verb RunAs`
- **Continue in manifest-diff-only mode**

Manifest comparison remains available without elevation. Device discovery and
scanning require elevated privileges.

### Scan Device Tab

- Browse platform-detected storage devices.
- Enter or manually select a block device or disk-image path.
- Choose a metadata-and-health probe or a full-media SHA-256 scan.
- Optionally create a block-granularity manifest during a full media scan.
- Review the selected device details and planned evidence sources before scanning.
- Run the scan in a background thread.
- View stage progress, byte counters, elapsed time, and structured process logs.
- Switch between dark and light themes.
- Inspect the completed report through:
  - Overview
  - Evidence inventory with source status and collection details
  - Identity
  - SMART
  - FARM
  - HPA / DCO
  - NVMe
  - Timeline
  - Media
  - Anomalies
  - Raw JSON
- Save the report JSON with an in-app file picker.
- Export the timestamped process log separately, including when a scan fails
  before a structured report can be produced.
- Use the raw JSON tab for the complete structured report, including unabridged
  FARM page bytes and source-specific notes.

### Manifest Diff Tab

- Select baseline and comparison manifests.
- Swap baseline/comparison paths.
- Clear the inputs.
- View changed, added, removed, and unchanged blocks.
- Compare manifest metadata and device serials.
- See changed block indexes, byte offsets, and block sizes.

---

## CLI

### Build or locate the binary

After a workspace build:

```text
target/release/diskprobe
target/release/diskprobe-gui
```

On Windows, the binaries end in `.exe`.

### List Devices

```bash
sudo diskprobe list
```

Linux examples:

```bash
sudo ./target/release/diskprobe list
sudo ./target/release/diskprobe scan /dev/sda --out report.json
sudo ./target/release/diskprobe scan /dev/nvme0n1 --out nvme-report.json --manifest nvme-manifest.json
```

Skip the full media scan:

```bash
sudo ./target/release/diskprobe scan /dev/sda --no-media --out report.json
```

Control media-scan retries before smaller-read fallback (default `2`):

```bash
sudo ./target/release/diskprobe scan /dev/sda --retries 3 --out report.json
```

Compare two manifests:

```bash
./target/release/diskprobe diff baseline.json comparison.json
```

Emit a static HTML report and append to a hash-chained audit log during a scan:

```bash
sudo ./target/release/diskprobe scan /dev/sda --out report.json \
    --manifest manifest.json --html report.html --custody audit.jsonl
```

Deep read-only analysis of a device or image file (partition tables, entropy
samples, carving, and multi-pass re-read of a prior manifest's unreadable
ranges):

```bash
# Partition tables + sampled entropy + carving metadata only
diskprobe analyze image.dd --entropy --samples 8 --sample-mib 1 --carve \
    --out deep.json --html deep.html

# Extract validated candidates into a separate directory (source is never written)
diskprobe analyze image.dd --carve --recovered-dir ./recovered --out deep.json

# Bound the carve range and stop after 500 candidates
diskprobe analyze image.dd --carve --start 1048576 --length 67108864 \
    --max-carve-items 500 --out deep.json

# Re-read unreadable ranges recorded in a prior scan manifest
sudo diskprobe analyze /dev/sda --recover-passes 3 --manifest manifest.json --out recovery.json
```

`analyze` opens the target read-only; raw devices require elevation, image
files do not. When `--out` is used, a `.sha256` sidecar is written alongside
the JSON.

Verify a report against its sidecar digest and/or verify an audit-log chain:

```bash
diskprobe verify deep.json
diskprobe verify report.json --custody audit.jsonl
```

`verify` exits non-zero when the schema is unrecognised, the digest does not
match, or the audit chain is broken, and prints a JSON summary of what was
checked.

The `list` and `scan` commands require elevation. `diff`, `analyze` on an
image file, and `verify` read local files only and do not require elevation.

### CLI Workflow

```text
list    -> enumerate readable device summaries
scan    -> open device -> collect data -> partition tables + health -> score -> JSON report
           (optional static HTML report, audit-log entry, SHA-256 sidecar)
diff    -> load two manifests -> calculate block differences
analyze -> open device or image read-only -> partitions / entropy samples / carve / re-read -> JSON
verify  -> recompute report SHA-256 against its sidecar; verify audit-log hash chain
```

---

## Report Schema

The scan report is emitted with the schema identifier `diskprobe/v0.4`.
Reports written by older versions (`diskprobe/v0.2`, `diskprobe/v0.3`) still
deserialize: new fields carry serde defaults (`provenance` empty, `partitions`
and `health` `null`, legacy manifest entries readable, legacy
`device_sha256` string read as `Some`). Sections that were never collected are
omitted from rendered reports rather than fabricated.

Deep-analysis output (`diskprobe analyze`) uses the separate schema identifier
`diskprobe/deep-v1` and reuses the `partitions` section shape.

### Top-Level Fields

| Field | Description |
|---|---|
| `schema` | Report schema identifier |
| `app_version` | DiskProbe version that collected this report |
| `generated_utc` | Report generation timestamp |
| `provenance` | Per-query collection records: source interface, exact command/OS query, status (`collected`/`partial`/`unavailable`/`not_supported`/`not_queried`), timestamp, bytes collected, and detail |
| `device` | Device path, transport hint, device-reported size, and separately OS-reported size |
| `identity` | ATA or NVMe identity fields |
| `farm` | Seagate FARM information or unavailable status |
| `hidden_area` | HPA/DCO values and detection flags |
| `nvme` | NVMe controller, namespace, and health fields |
| `smart` | ATA SMART attributes and derived counters |
| `timeline` | Filesystem and host timeline evidence |
| `media` | Media completeness (`complete`/`status`), algorithm, planned range, chunk size, bytes read/failed, exact `unreadable_ranges`, whole-range digest (`device_sha256`, `null` when partial), readable-ranges digest, duration, sector counts, signatures, and manifest path |
| `partitions` | MBR/GPT scheme, protective MBR, primary/backup GPT validity, table entries with source/type/LBA/size/confidence, lost-partition candidates, issues, tables read, bytes scanned, and limitations (`null` when not analysed) |
| `health` | Rule-based sector-health grade, SMART/NVMe counters, media-scan unreadable ranges/bytes, wear/temperature, observations with source and confidence, and limitations (`null` when not assessed) |
| `anomalies` | Integrity findings: code, severity, observed values, evidence source, confidence, plausible benign explanations, and limitations. Findings are indicators, not proof of tampering |
| `verdict` | Prior-use score, label, and reasoning |

### Example Report Shape

```json
{
  "schema": "diskprobe/v0.4",
  "app_version": "0.4.0",
  "provenance": [
    {
      "source": "ATA pass-through (Linux SG_IO / Windows IOCTL_ATA_PASS_THROUGH)",
      "command": "ATA IDENTIFY DEVICE (0xEC)",
      "status": "collected",
      "timestamp_utc": "2026-01-01T12:00:00+00:00",
      "bytes_collected": 512,
      "detail": null
    }
  ],
  "device": {
    "path": "/dev/sda",
    "transport": "ata",
    "size_bytes": 1000204886016,
    "os_size_bytes": 1000204886016
  },
  "identity": {
    "model": "Example SSD",
    "serial": "SERIAL123",
    "capacity_lba": 1953525168,
    "logical_sector_size": 512
  },
  "media": {
    "bytes_scanned": 1000204886016,
    "total_bytes": 1000204886016,
    "range_start_bytes": 0,
    "algorithm": "SHA-256",
    "chunk_size_bytes": 1048576,
    "sectors_scanned": 1953525168,
    "nonzero_sectors": 0,
    "read_errors": 0,
    "bytes_failed": 0,
    "unreadable_ranges": [],
    "status": "collected",
    "complete": true,
    "device_sha256": "0123456789abcdef...",
    "read_ranges_sha256": "0123456789abcdef...",
    "duration_ms": 12345,
    "residual_signatures": []
  },
  "verdict": {
    "prior_use_score": 0,
    "label": "fresh",
    "reasons": []
  }
}
```

The example is illustrative; omitted fields and platform-dependent values vary
by device and operating system.

ATA SMART error/self-test log presence comes from the General Purpose Log
Directory: advertised sectors give `true`, an advertised `0` gives `false`,
and an unreadable directory leaves presence `unknown` (`null`) rather than
incorrectly reporting absence. When a log is advertised, page 0 is collected
as a probe; DiskProbe does not claim to have collected complete multi-sector
GPL logs. NVMe optional log pages are queried only when advertised in
Supported Log Pages; otherwise they are recorded as `not_supported` /
`not_queried` in `provenance`.

---

## Manifest and Differential Analysis

A manifest records:

- Device serial, when known
- Scan timestamp
- Block size
- One entry per 1 MiB block: SHA-256 of the block's bytes when fully read
  (empty string when unreadable — there is no digest of bytes never read),
  whether any read byte was nonzero, whether the block is `readable`, and
  how many of its bytes were read
- Whether the manifest is `complete`, the exact `unreadable_ranges`, and
  the planned `total_bytes`

The default block size is `1,048,576` bytes.

The diff engine calculates:

| Result | Meaning |
|---|---|
| `compatible` | Whether the manifests can be compared reliably |
| `compatibility_note` | Reason comparison was rejected, if any |
| `changed_blocks` | Existing blocks with different hashes |
| `changed_bytes` | Changed and added blocks multiplied by block size |
| `unchanged_blocks` | Existing blocks with identical hashes |
| `added_blocks` | Blocks present only in the comparison manifest |
| `removed_blocks` | Blocks present only in the baseline manifest |

Manifests must use the same block size and have unique block indexes to be
compared. Structurally incompatible results set `compatible` to `false` with
zero counts that must not be interpreted as comparison results.

When either manifest contains unreadable blocks, the result is also **not
fully comparable**: `compatible` and `fully_comparable` are `false`,
`incomparable_blocks` lists the affected indexes, and the changed/unchanged/
added/removed counts cover only blocks readable on both sides. Unreadable
blocks are never reported as unchanged.

### Manifest Example

```json
{
  "device_serial": "SERIAL123",
  "scan_utc": "2026-01-01T12:00:00+00:00",
  "block_size": 1048576,
  "entries": [
    {
      "index": 0,
      "sha256": "0123456789abcdef...",
      "nonzero": true
    }
  ]
}
```

For a repeatable baseline:

```bash
sudo diskprobe scan /dev/sda --manifest baseline.json
# Later, after the tested or inspection action:
sudo diskprobe scan /dev/sda --manifest comparison.json
diskprobe diff baseline.json comparison.json
```

> The full scan and the manifest are produced in **one** streamed read pass;
> the device is not read twice. `--no-media` disables the media pass;
> manifests require the media scan path to be enabled. A manifest built over
> unreadable regions is written with `complete: false` and unreadable entries
> so it cannot be mistaken for a fully comparable baseline.

---

## Prior-Use Assessment

DiskProbe combines several independent indicators:

- SMART power-on hours
- SMART power-cycle count
- Reallocated, pending, and uncorrectable sectors
- SMART/FARM logs
- Serial and firmware cross-source mismatches
- HPA and DCO indicators
- NVMe percentage used and data units written
- NVMe sanitize / Global Data Erased status
- Filesystem and host timelines
- Residual signatures
- Nonzero media fraction
- Explicit anomaly severity

The score is clamped to `0..100` and mapped to labels:

| Score | Label |
|---:|---|
| 0-30 | `fresh` |
| 31-60 | `inconclusive` |
| 61-85 | `likely previously used` |
| 86-100 | `strong evidence of prior use` |

NVMe Global Data Erased can reduce the score. A positive media fraction,
residual signatures, HPA/DCO, or cross-source inconsistencies can increase it.

This score is a heuristic. It must be interpreted with its reasons and the
underlying evidence, especially in environments where firmware, bridges,
virtual disks, or drive erasure policies alter device behavior.

---

## Integrity / Inconsistency Assessment

Beyond the prior-use score, DiskProbe records cross-source integrity
findings in `anomalies` (GUI: **Integrity / inconsistencies** tab). Each
finding includes the observed values, its evidence source, a confidence
label, plausible benign explanations, and limitations. Current checks:

- FARM vs IDENTIFY serial, WWN, and power-on-hours mismatches
- HPA/DCO capacity discrepancies
- Device-reported vs OS-reported capacity mismatch
- Partial media coverage (unreadable ranges; no whole-device digest)

Findings are **indicators, not proof**. Counter resets, firmware
refurbishment, bridges/virtualization layers, and ordinary vendor behaviour
can produce the same observations; conversely, the absence of a finding does
not prove that no tampering or abstraction occurred. DiskProbe makes no such
claim from a single snapshot. Per-query provenance (`provenance` in the
report, and the GUI overview table) attributes every value to its source
interface, exact command, collection time, byte count, and status, so
`not supported`, `not queried`, `unavailable`, `partial`, and `collected`
are never conflated.

Lifetime reads/writes are reported only when the device exposes credible
counters (e.g. SMART attributes 241/242, in device logical blocks, labelled
as such). OS counters that reset at boot are not presented as lifetime
statistics.

## Deep Analysis, Carving, Recovery and Custody

### Partition analysis (`src/partitions.rs`)

- Parses the MBR (including extended/EBR chains) and both GPT copies. GPT
  header and partition-array CRC-32 values are validated; if the primary
  header or table fails its CRC the backup at the last LBA is parsed and an
  issue (`GPT_PRIMARY_DAMAGED_BACKUP_USED`) is recorded.
- Reports overlapping/out-of-range entries, missing protective MBR, invalid
  GPT signatures, and other table issues with a severity.
- Signature-scans a bounded prefix (8 MiB by default, 512-byte sectors) for
  NTFS, exFAT, FAT, ext2/3/4, XFS, APFS, HFS+, Btrfs, ReFS, LUKS, BitLocker,
  LVM2 and mdadm metadata located **outside** any declared partition. These
  are listed as `recovered_candidates` with confidence and are indicators
  only — DiskProbe does not mount filesystems or reconstruct partitions.

### Wipe / entropy indicators (`src/entropy.rs`)

- Reads `--samples` evenly spaced regions of `--sample-mib` MiB each (start
  and end included, 4 KiB aligned) and computes a 256-bin byte histogram,
  Shannon entropy (bits/byte), a chi-square statistic against a uniform byte
  distribution (255 degrees of freedom; `uniform_compatible` is `null` for
  samples under 256 bytes), and repeating-period detection for common
  alignments.
- Classifies each sampled region as `zero_fill`, `one_fill`, `repetitive`,
  `low_entropy`, `structured`, or `high_entropy`, and detects LUKS1/2 and
  BitLocker (`-FVE-FS-`) headers inside the samples.
- Every indicator carries its alternative benign explanations; regions
  between samples and unreadable regions are not assessed.

### Signature carving (`src/carve/`)

- The curated database covers ~50 common formats (images, documents, video,
  audio, archives, databases, email containers, executables, disk images).
  It is not a claim of exhaustive format coverage.
- Extents are claimed only from a validated size field (`size_validated`,
  e.g. BMP, RIFF/WAV/AVI/WebP) or a terminator within the format's limit
  (`footer_matched`, e.g. PNG `IEND`, JPEG EOI, PDF `%%EOF`, ZIP EOCD). A
  header without either is listed as `header_only` with no `end`/`size` and
  is never extracted.
- Candidates whose known extent covers a later header suppress the contained
  candidate. Fragmented files are not reassembled. `--recovered-dir` writes
  extracted bytes (with SHA-256 per file) only to that directory.
- Size totals larger than the format limit are rejected as out-of-bounds
  rather than clamped.

### Multi-pass re-read (`src/media/recover.rs`)

- Takes the exact unreadable ranges from a prior manifest (`--manifest`) and
  re-reads them in up to `--recover-passes` passes: pass 0 forward, pass 1
  reverse, pass 2+ deterministic pseudo-random sector order (stride coprime
  to the unit count); from pass 3 onward the unit size is halved down to 512
  bytes when the base unit is larger. Each unit gets one extra on-the-spot
  retry.
- Reports per pass: strategy, unit size, units attempted/recovered, exact
  recovered and remaining ranges, and byte totals. A permanently bad sector
  stays in `remaining_ranges`.
- Recovered bytes are **not** folded into the original scan's digest; the
  report states this explicitly. Re-run `scan` for an updated whole-device
  digest.

### Sector health (`src/health.rs`)

- `unknown` when no SMART, NVMe, or media source exists; otherwise the worst
  observation sets the grade: pending/uncorrectable sectors and media read
  failures are `critical`; reallocated sectors, reported uncorrectable
  errors, and wear ≥ 90% are `degraded`; wear ≥ 80%, temperature ≥ 55 °C,
  command timeouts, and CRC errors are `caution`.
- Each observation lists its source attribute/page and a confidence label;
  limitations note vendor encoding differences, hidden or reset counters, and
  that one snapshot shows no trend. `health::compare` computes per-field
  deltas between two snapshots and flags increases as adverse and decreases as
  possible counter resets.

### Chain-of-custody audit log (`src/custody.rs`)

- JSONL entries: `seq`, `timestamp_utc`, `action`, `detail`, `prev_hash`,
  `entry_hash`. `entry_hash` is SHA-256 over the canonical JSON array
  `[seq, timestamp_utc, action, detail, prev_hash]`; the first entry's
  `prev_hash` is 64 zeros.
- `AuditLog::open` verifies an existing log before appending and refuses to
  extend a broken chain. `diskprobe verify --custody` recomputes the whole
  chain and reports the first problem (invalid JSON, sequence gap, `prev_hash`
  mismatch, or content hash mismatch).
- A hash chain alone cannot detect truncation of the newest entries or a
  complete rewrite by someone with write access. Anchor the latest
  `entry_hash` externally (or sign it) when that threat matters; this is
  tamper-evident, not tamper-proof or non-repudiating.

### Static HTML reports (`src/report_html.rs`)

- One self-contained document per report: inline CSS only, no JavaScript, no
  remote fonts/images/links. Every dynamic string (device path, serial,
  observation text, extracted paths, errors) passes through HTML escaping.
- Reports without the new `partitions`/`health` sections simply omit those
  headings; an unreadable media scan shows “none — scan is partial; no
  whole-device digest exists” rather than a placeholder digest.

---

## Forensic Image Acquisition — Assessment (Not Implemented)

DiskProbe's current workflow is **diagnostics and inspection only**: it
never writes evidence to a source device and it does not produce a forensic
disk image. A media scan + manifest is *not* image acquisition and must not
be presented as verification of a written image.

A separate acquisition mode was assessed and deliberately **not** shipped in
this change: a safe implementation is a substantial feature (destination
safety, image format, verification pass) and a partial or unsafe version
would be worse than none. Phased design for a future change:

1. **Format and metadata first.** Choose a documented format (raw image +
   sidecar JSON, or E01/AFF4 via a reviewed library — no new ad-hoc format).
   Define acquisition metadata: source identity/capacity, destination,
   start/end times, operator/tool version, per-block hashes, bad-sector
   map, and the image digest. The one-pass streamed reader already built
   for scanning is the reusable acquisition core (same retry/fallback
   policy), with placeholder bytes for unreadable regions only if the
   chosen format requires them — always explicit in the bad-sector map,
   never presented as original source data.
2. **Destination safeguards.** Refuse destinations that are the source
   device, on the source device, or without verified free space; write to
   a new file only; never overwrite an existing image silently.
3. **Acquisition run.** Stream source → image in the same pass that hashes,
   recording exact unreadable ranges (physical layout preserved with the
   explicit placeholder policy) and progress/cancellation.
4. **Independent verification.** Re-read the *image* (not just trusting the
   write) and compare per-block hashes and the image digest against the
   acquisition pass; report partial sectors distinctly. Source
   re-verification (re-reading the source) is a separate, optional step.
5. **Separate UI/workflow.** Acquisition stays a distinct mode from
   read-only diagnostics, with its own confirmation, destination picker,
   and metadata output — diagnostics never gain write capabilities.

Until all of that exists and is tested (including fault-injection tests
against temp files, never real devices), DiskProbe intentionally offers no
acquisition command.

## Platform Support

| Capability | Linux | Windows | macOS | Other |
|---|:---:|:---:|:---:|:---:|
| CLI | Yes | Yes | Limited | Depends on build |
| GUI | Yes | Yes | Yes | No automatic elevation support |
| Device enumeration | `/sys/block` | CIM `MSFT_Disk` (Storage) | `/dev/diskN` via `diskutil` | Not implemented |
| ATA IDENTIFY/SMART/FARM/HPA/DCO | Yes | Yes (IOCTL_ATA_PASS_THROUGH) | Not implemented | Not implemented |
| NVMe Identify/logs | Yes | Yes (Storage Query / protocol-specific) | Not implemented | Not implemented |
| Raw media scan | Yes | Yes | Yes | POSIX/Windows fallback |
| Manifest/diff | Yes | Yes | Yes | Yes, with a local file |
| Windows USBSTOR timeline | N/A | Yes | N/A | N/A |
| ext superblock timeline | Yes | Where path supports reads | Where path supports reads | Where supported |

### Linux

ATA passthrough uses `SG_IO` with SAT ATA PASS-THROUGH(16) (48-bit capable, used
for READ LOG EXT / READ NATIVE MAX EXT and for SMART/DCO with the required
`0x4F/0xC2` signature). NVMe passthrough uses `NVME_IOCTL_ADMIN_CMD`. The
native C shim is compiled automatically by `build.rs`.

Build dependencies include a C compiler and Linux kernel headers.

### Windows

The GUI/CLI enumerates physical drives using PowerShell CIM (`MSFT_Disk` in the
Storage namespace, which reports the real `BusType`: SATA/NVMe/USB). Raw device
paths use `\\.\PhysicalDriveN`.

ATA passthrough uses `IOCTL_ATA_PASS_THROUGH` (ATA PASS-THROUGH EX, 48-bit
taskfile) with read+write device access. Supported on Windows: IDENTIFY, SMART
READ DATA/THRESHOLDS, READ LOG EXT (GP Log Directory, SMART error/self-test
log page 0 probes, and FARM log), READ NATIVE MAX ADDRESS EXT (HPA), and
DEVICE CONFIGURATION IDENTIFY (DCO).
The scan reads the General Purpose Log Directory and uses its FARM sector count
to fetch FARM pages starting at page 1. If the directory advertises no data
pages, the FARM read is skipped; page 1 is only probed as a compatibility
fallback when the directory itself could not be read. READ LOG EXT uses one
ioctl per 512-byte page because Windows storage drivers may limit each command
to one DRQ transfer. Multi-page log reads are supported, but take longer; an
unsupported 48-bit taskfile is reported as an ATA source error rather than
terminating the scan.

NVMe passthrough uses `IOCTL_STORAGE_QUERY_PROPERTY` with
`STORAGE_PROTOCOL_SPECIFIC_DATA` (Windows 10+ storport/stornvme path), covering
Identify Controller/Namespace and Get Log Page (Supported Log Pages, then
SMART/health, Error Information, Firmware Slot Information, and Sanitize
Status when the device advertises them). Note the Windows protocol-query
route carries the log ID only (log offset 0); controller logs are therefore
read from offset 0. Raw media access and manifest operations also work with
elevated Administrator access. Per-query outcomes — including
device-rejected or not-advertised log pages — are recorded in the report's
`provenance` rather than aborting the scan.

USBSTOR registry history is read from the Windows Device Property Store GUID:

```text
{83da6326-97a6-4088-9453-a1923f573b29}
```

Property IDs `0064`, `0065`, `0066`, and `0067` provide install and arrival/removal
timestamps.

### macOS

The GUI enumerates whole disks under `/dev/diskN` using `diskutil`. ATA/NVMe
pass-through is currently unsupported, while raw media and manifest operations
remain available to an elevated process.

---

## Privileges and Safety

### Why Elevation Is Required

DiskProbe opens physical storage read-only and can issue ATA/NVMe administrative
commands. The core engine enforces elevation before meaningful raw-device
access, in addition to the GUI elevation gate.

| Platform | Elevation |
|---|---|
| Linux | Root or `CAP_SYS_RAWIO` |
| Windows | Administrator |
| macOS | Root |

### Safe Operation

DiskProbe opens devices with `read(true), write(false)`.

The application does not:

- Format or partition devices
- Write to scanned devices
- Issue ATA Secure Erase or sanitize commands
- Expose or collect the TCG/Opal PSID
- Modify firmware or drive configuration

The media scan is read-only, but full scans can take significant time and may
generate heavy I/O. Stop scans by closing the application if needed.

### PSID Boundary

The PSID is a TCG/Opal label credential. It is not exposed by ATA IDENTIFY or
NVMe Identify. DiskProbe reports `label_only` or unavailable status rather than
fabricating a value.

---

## Build Instructions

### Prerequisites

#### Linux

```bash
sudo apt update
sudo apt install -y build-essential pkg-config
```

Rust and Cargo are required. The GUI uses egui/eframe and OpenGL via `glow`.
A graphical session with X11 or Wayland is required.

#### Windows

- Install Rust with MSVC or the official Rust toolchain.
- Use an elevated terminal for raw-drive operations.
- PowerShell is used for device enumeration and elevation relaunch.
- The GUI executable embeds `gui/assets/diskprobe.ico` as its main
  (ID 1) application icon via `rc.exe` (Windows SDK / Visual Studio Build
  Tools) through `gui/build.rs` on MSVC targets, so the logo shows in
  Explorer, shortcuts, and the taskbar when the app is executed. The same
  artwork also sets the running window icon (`gui/assets/diskprobe-128.rgba`
  via the egui viewport builder in `gui/src/main.rs`). If `rc.exe` is
  unavailable the build still succeeds with a warning and no embedded
  PE icon (the runtime window icon still applies).

#### macOS

- Install Rust and Xcode command-line tools.
- Run as root for raw-media operations.
- `osascript` is used for elevation relaunch.

### Build the Workspace

```bash
cargo build --release --workspace
```

Build only the core and CLI:

```bash
cargo build --release
```

Build only the GUI:

```bash
cargo build --release -p diskprobe-gui
```

The debug profile enables `opt-level = 2` because unoptimized SHA-256 loops make
full-media scans unnecessarily slow.

### Run Tests

```bash
cargo test --workspace
```

The integration tests cover selected ATA, FARM, HPA, NVMe, and manifest-related
behaviors.

---

## Quick Start

### Linux CLI

```bash
cargo build --release --workspace
sudo ./target/release/diskprobe list
sudo ./target/release/diskprobe scan /dev/sda \
  --out diskprobe-report.json \
  --manifest diskprobe-manifest.json
./target/release/diskprobe diff old-manifest.json diskprobe-manifest.json
```

### Linux GUI

```bash
sudo ./target/release/diskprobe-gui
```

For a desktop launch through policy-kit:

```bash
./target/release/diskprobe-gui
```

If elevation is not active, use the elevation gate or restart with `sudo`.

### Disk-Image Test

You can test a regular image file with the elevated pipeline:

```bash
sudo ./target/release/diskprobe scan ./disk-image.bin --out report.json
```

The core scan engine is privilege-gated even for regular files, and the media
scan can hash a full image in the same way as a physical disk.

---

## Project Layout

```text
diskprobe/
├── Cargo.toml                 Workspace and core package
├── build.rs                   Native C build configuration
├── native/
│   ├── ata_passthrough.c      Linux ATA/NVMe ioctl shim
│   └── ata_passthrough.h
├── src/
│   ├── main.rs                CLI entry point
│   ├── lib.rs                 Core library exports
│   ├── scan.rs                Shared scan orchestration
│   ├── device.rs              Device discovery and capacity
│   ├── privilege.rs           Elevation checks
│   ├── model.rs               Report data model
│   ├── scoring.rs             Verdict and anomaly scoring
│   ├── transport/             ATA and NVMe transport
│   ├── identify/              ATA/NVMe parsers
│   ├── logs/                  SMART/FARM parsers
│   ├── media/                 Media scanner, manifest diff, multi-pass re-read
│   ├── timeline/              Filesystem and USBSTOR timeline
│   ├── partitions.rs          MBR/EBR/GPT parsing and lost-partition scan
│   ├── entropy.rs             Wipe/entropy indicators and container headers
│   ├── carve/                 Signature database and carving engine
│   ├── health.rs              Rule-based sector-health assessment
│   ├── custody.rs             Hash-chained audit log and digest sidecars
│   ├── report_html.rs         Self-contained static HTML reports
│   ├── deep.rs                `analyze` orchestration
│   └── report.rs              JSON serialization
├── gui/
│   ├── Cargo.toml
│   ├── build.rs                   Windows icon/resource embedding (rc.exe, MSVC)
│   ├── diskprobe.rc               Windows icon + version-info resources
│   ├── assets/
│   │   └── diskprobe.ico          Original DiskProbe application icon
│   └── src/
│       ├── main.rs            eframe entry point
│       ├── app.rs             Main GUI state and workflows
│       ├── platform.rs        Elevation relaunch
│       ├── report_view.rs     Report tab rendering
│       ├── file_picker.rs     In-app file selection
│       └── format.rs          Formatting helpers
└── tests/
    └── integration.rs          Core behavior tests
```

---

## Known Boundaries and Limitations

- **ATA/NVMe pass-through depends on platform drivers and device support**;
  Linux uses SG_IO/ioctls, Windows uses the ATA pass-through and Storage Query
  interfaces, and macOS pass-through is not implemented.
- **ATA commands can be rejected by the drive** (for example with ABRT); these
  optional-source failures are logged and do not abort the scan.
- **FARM is Seagate-specific** and may be masked by bridges or firmware.
- **FARM field offsets are firmware-dependent** and are treated as heuristics.
- **USB bridges are unreliable** for ATA pass-through and vendor log pages.
- **Internal NAND remapping is not observable** from user space.
- **Media scans describe the current accessible state**, not hidden NAND state.
- **HPA/DCO results can be affected** by firmware reporting and controller behavior.
- **Filesystem timeline timestamps are cross-check data**, not proof of allocation
  or activation.
- **No internal activation timestamp exists**. Any allocation estimate is derived
  from filesystem or host evidence and includes provenance/confidence.
- **Windows ATA/NVMe transport support depends on the device and storage
  driver**; macOS ATA/NVMe pass-through is not implemented. Media and manifest
  features remain available independently of transport support.
- **Prior-use scoring is heuristic**, not legal or forensic certification.
  Partial-media findings are excluded from the score (incomplete coverage is
  a data-quality issue, not usage evidence).
- **Read failures** leave exact unreadable ranges in the report/manifest and
  make the media section partial (`device_sha256: null`). Sector counts and
  the readable-ranges digest then cover only successfully read bytes.
- **GPL SMART error/self-test logs** are probed at page 0 only (presence and
  last-status evidence); complete multi-sector logs are not claimed.
- **Integrity findings are indicators, not proof** — see the integrity
  section above for benign explanations and limitations.
- **No forensic image acquisition** exists yet; see the phased design under
  “Forensic Image Acquisition — Assessment”.
- **Partition recovery is signature-based**: lost-partition candidates are
  indicators from a bounded prefix scan, not mounted or reconstructed
  filesystems; filesystems whose superblock lacks a recognised magic are not
  detected, and a signature inside a declared partition is not reported.
- **Wipe/entropy results are statistical**: zero-fill may be unallocated
  media, high entropy may be encryption or compression; no tool name or pass
  count can be inferred, and unsampled regions are not assessed.
- **Carving is signature-based and contiguous**: false positives are
  possible, fragmented files are not reassembled, and header-only candidates
  claim no extent. The signature database is curated (~50 formats), not
  exhaustive.
- **Multi-pass re-read** cannot change device-level timeouts or modes; it
  only retries through the portable read interface. It does not update the
  original scan digest and cannot verify the correctness of bytes that had no
  prior good copy.
- **Sector health is rule-based**, not a predictive model. SMART attribute
  meanings vary by vendor/firmware, counters can be reset, and USB/RAID
  bridges may hide or synthesise attributes.
- **Audit-chain limitations**: a hash chain detects interior edits and
  reordering, but not truncation of trailing entries or a full rewrite by
  someone with write access; there are no digital signatures or trusted
  timestamps. Digest sidecars detect accidental or post-hoc modification of a
  report only if the sidecar's own digest is trusted.
- **HTML reports** are static and script-free; they are a rendering of the
  JSON evidence and never add claims not present in the report.

---

## Roadmap and Non-Goals

### Deliberately deferred

The broad enhancement program also proposed items that this codebase does
**not** claim to implement, because shipping them without the appropriate
validation would be unsafe or misleading:

- **Kernel-mode drivers (C/C++)** for raw device access: user-space
  documented interfaces (SG_IO, IOCTLs, Storage Query) already provide
  read-only access. A custom kernel driver would add crash/security risk and
  require signed-driver testing on real hardware, which this project cannot
  validate here. No driver is included.
- **GPU (CUDA/OpenCL) acceleration**: hashing and scanning are I/O-bound for
  real devices; unvalidated GPU kernels also risk silently wrong digests.
  No GPU code is included.
- **ML-based content detection or failure prediction**: no trained,
  validated model exists here; presenting heuristic scores as ML would be
  overclaiming. Statistical classification is explicitly rule-based and its
  limitations are reported with every result.
- **Multi-language rewrite (Rust core + Assembly + Python + TypeScript + Go)**:
  the workspace remains a pure-Rust core library, Rust CLI, and Rust GUI
  (with one small C shim for Linux ioctls and the Windows resource file for
  the icon). Additional languages would duplicate logic without a validated
  need.
- **“>90% coverage” and “NIST-aligned” claims**: no coverage measurement or
  formal NIST validation has been performed. Tests cover parsers, fault
  injection, and synthetic images; they do not touch real devices and do not
  substitute for laboratory validation or court-admissibility review.

### Possible next steps

- Coverage measurement in CI (e.g. `cargo llvm-cov`) once a target threshold
  can be honestly reported.
- External anchoring or signing of the audit-log head (e.g. detached
  signature over the final `entry_hash`).
- Larger, documented signature sets with explicit provenance per entry.
- Optional deeper partition-candidate validation (boot-sector backup checks,
  filesystem geometry cross-checks) without mounting.

---

## Troubleshooting

### Permission denied

Run the CLI or GUI with root/Administrator privileges.

```bash
sudo ./target/release/diskprobe-gui
```

Linux can sometimes be configured with `CAP_SYS_RAWIO` instead of a complete
root shell, subject to host policy.

### ATA or NVMe probe unavailable

Confirm that the device is directly accessible and not hidden behind a USB
bridge or virtual storage layer. USB bridges frequently block ATA pass-through
and vendor-specific log pages.

### GUI reports unsupported transport

ATA/NVMe pass-through is implemented on Linux (SG_IO/ioctls) and Windows
(`IOCTL_ATA_PASS_THROUGH` / storage protocol queries). On macOS pass-through
is not implemented: enumeration and raw media/manifest operations still work
elevated, but ATA/NVMe identity and log sections will be unavailable and the
report's `provenance` records them as such.

### GUI has no graphical session

The GUI requires X11 or Wayland on Linux. Elevate from a desktop session or
provide the required display environment to `pkexec`.

### Cargo build fails while linking native code

On Linux, install the C build toolchain and headers:

```bash
sudo apt install -y build-essential pkg-config linux-libc-dev
```

### No media capacity detected

For physical devices, DiskProbe falls back to OS-reported capacity. If that
fails, use `--no-media` or verify that the path is a readable raw device.

---

## Author / Developer

**Author / Developer: MrAashish0x1 (gl1tch0x1)**
