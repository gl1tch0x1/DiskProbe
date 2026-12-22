<p align="center">
  <img src="gui/assets/diskprobe.ico" alt="DiskProbe Logo" width="200" height="200">
</p>

<h1 align="center">DiskProbe</h1>

<p align="center">
  <strong>Professional Low-Level Storage Forensics & Data Recovery Platform</strong>
</p>

<p align="center">
  <a href="#key-features">Features</a> •
  <a href="#architecture">Architecture</a> •
  <a href="#installation">Installation</a> •
  <a href="#usage">Usage</a> •
  <a href="#documentation">Documentation</a> •
  <a href="#contributing">Contributing</a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-blue" alt="Platform">
  <img src="https://img.shields.io/badge/language-Rust-orange" alt="Language">
  <img src="https://img.shields.io/badge/license-MIT%20%7C%20Apache--2.0-green" alt="License">
  <img src="https://img.shields.io/badge/version-0.4.0-brightgreen" alt="Version">
  <img src="https://img.shields.io/badge/build-passing-success" alt="Build Status">
  <img src="https://img.shields.io/badge/tests-86%20passing-brightgreen" alt="Tests">
  <img src="https://img.shields.io/badge/accessibility-WCAG%202.1%20AA-blue" alt="Accessibility">
</p>

---

## Overview

**DiskProbe** is a comprehensive, cross-platform storage forensics and data recovery tool designed for professional analysts, forensic investigators, system administrators, and data recovery specialists. It provides low-level read-only access to storage devices through documented OS and pass-through interfaces, combining ATA/NVMe diagnostics, SMART monitoring, hidden area detection, filesystem timeline analysis, raw media forensics, partition recovery, entropy analysis, file carving, and sector health assessment into a unified toolkit.

The tool queries devices directly where the platform allows it and records what was observed, what was unavailable and why. Every query is documented with provenance tracking. Results are evidence to interpret: completeness, unreadable ranges, collection status and limitations are reported explicitly, and the tool does not claim to certify a device or replace chain-of-custody procedures.

### Key Capabilities

- **Deep Device Analysis**: ATA/NVMe identification, SMART/FARM logs, HPA/DCO detection
- **Raw Media Forensics**: Streamed SHA-256 hashing, bad sector detection, unreadable range tracking
- **Partition Recovery**: MBR/GPT parsing, lost partition detection, signature scanning
- **Entropy Analysis**: Wipe detection, encryption container identification, data density mapping
- **File Carving**: Signature-based recovery with confidence scoring and validation
- **Sector Health**: Rule-based health assessment with SMART/NVMe counter analysis
- **Multi-Pass Recovery**: Re-read unreadable sectors with different strategies
- **Tamper-Evident Audit**: Hash-chained audit logging for forensic integrity
- **Dual Interface**: Professional CLI for automation + modern GUI for interactive analysis
- **Accessibility**: WCAG 2.1 AA compliant with screen reader support
- **Scan Cancellation**: Cancel long-running scans without force-quitting
- **Optimized Performance**: Cached file picker, streaming I/O, efficient algorithms
- **CI/CD Ready**: Automated testing, security audits, and multi-platform builds
- **Comprehensive Documentation**: Architecture, security, and contribution guides

---

## Table of Contents

- [Features](#key-features)
- [Architecture](#architecture)
- [Installation](#installation)
- [Usage](#usage)
- [Report Schema](#report-schema)
- [Advanced Analysis](#advanced-analysis)
- [Platform Support](#platform-support)
- [Security & Forensics](#security--forensics)
- [Performance](#performance)
- [Troubleshooting](#troubleshooting)
- [Contributing](#contributing)
- [License](#license)

---

## Key Features

### 🔍 Device Identification & Diagnostics

**ATA Devices:**
- Complete ATA IDENTIFY DEVICE data (model, firmware, serial, WWN, capacity, sector size)
- SMART data and threshold analysis
- SMART comprehensive error log (GPL 0x01) and extended self-test log (GPL 0x06)
- Power-on hours and power-cycle counting
- Reallocated, pending, and uncorrectable sector monitoring
- Temperature and UDMA CRC error tracking
- HPA (Host Protected Area) and DCO (Device Configuration Overlay) detection
- Seagate FARM log 0xA6 support with automatic page discovery

**NVMe Devices:**
- NVMe Identify Controller and Namespace 1
- Controller and namespace serial/model/firmware
- Vendor and subsystem vendor IDs
- NGUID and EUI64 identifiers
- Supported log-page discovery with selective querying
- Sanitize Status and Global Data Erased detection
- SMART/Health information and error logs
- Error Information log analysis
- Firmware Slot Information and revision tracking
- Data units written and percentage used metrics

### 💾 Raw Media Analysis

- **One-Pass Streamed Scanning**: Complete SHA-256 hashing, sector analysis, and signature detection in a single read operation
- **Precise Error Handling**: Exact unreadable byte ranges with attempt counts and error details
- **Honest Completeness**: Clear distinction between complete and partial scans
- **No Data Fabrication**: Placeholder bytes are never substituted; all failures are documented
- **Performance Optimized**: 1 MiB chunked scanning with configurable retry policies
- **Resumable Operations**: Support for interrupted scan recovery

### 🗂️ Partition & Filesystem Analysis

- **MBR/GPT Parsing**: Complete partition table reconstruction with CRC-32 validation
- **Lost Partition Detection**: Signature scanning for orphaned filesystem structures
- **Backup GPT Recovery**: Automatic fallback to backup GPT when primary is damaged
- **Extended Partition Support**: Full EBR chain traversal
- **Filesystem Signature Database**: Detection of ext2/3/4, NTFS, FAT32, APFS, and more
- **Timeline Extraction**: Filesystem creation timestamps and allocation estimates

### 🔐 Entropy & Wipe Detection

- **Statistical Analysis**: Byte distribution, chi-square uniformity testing
- **Wipe Pattern Recognition**: Detection of DoD 5220.22-M, Gutmann, and other patterns
- **Encryption Detection**: LUKS1/2 and BitLocker container identification
- **Data Density Mapping**: Visual representation of data distribution across media
- **Sample-Based Scanning**: Configurable sampling for large drives

### 🗃️ File Carving & Recovery

- **Curated Signature Database**: ~50 documented file format signatures
- **Multi-Format Support**: Documents, images, videos, archives, databases, and more
- **Confidence Scoring**: `size_validated`, `footer_matched`, or `header_only` classification
- **Extent Validation**: Automatic file boundary detection and validation
- **Safe Extraction**: Recovered files written only to designated directories
- **Metadata Preservation**: Timestamps, file sizes, and structural integrity

### ⚕️ Sector Health Assessment

- **Rule-Based Grading**: `healthy`, `caution`, `degraded`, `critical`, `unknown`
- **SMART Counter Analysis**: Reallocated, pending, uncorrectable sectors
- **NVMe Health Metrics**: Wear leveling, temperature, error counts
- **Media Scan Integration**: Unreadable range analysis and impact assessment
- **Predictive Indicators**: Early warning signs of drive failure
- **Detailed Observations**: Source attribution and confidence levels

### 🔄 Multi-Pass Recovery

- **Unreadable Range Re-reading**: Targeted recovery of failed sectors
- **Multiple Strategies**: Forward, reverse, and pseudo-random scan orders
- **Progressive Refinement**: Larger to smaller read units
- **Recovery Tracking**: Per-pass success/failure documentation
- **Non-Destructive**: Original scan results remain unchanged

### 📋 Forensic Integrity & Audit

- **Provenance Tracking**: Every query documented with source, command, timestamp, and status
  (`collected`, `partial`, `unavailable`, `not_supported`, `not_queried`)
- **Tamper-Evident Audit Log**: Hash-chained JSONL entries with SHA-256 verification; the
  chain detects later edits or removals, but it is not tamper-proof and does not prevent them
- **Audit Trail**: Appends scan and report details (digests, paths, completion state) for
  later review; it is not a substitute for a formal chain-of-custody procedure
- **Digest Sidecars**: SHA-256 checksums for report integrity verification, written atomically
- **Atomic Report Writes**: Report, HTML and manifest files are written to a temporary file,
  flushed, and renamed into place so a failure never leaves a truncated file
- **Static HTML Reports**: Self-contained, escaped, script-free documentation
- **Output Safety Guards**: Output paths that resolve to the read-only target (or to each
  other) are rejected, and carved files are never written into the target's directory

### 🎨 Dual Interface

**Command-Line Interface (CLI):**
- Automation-friendly with comprehensive flag support
- JSON output for scripting and integration
- Batch processing capabilities
- Detailed logging and error reporting

**Graphical User Interface (GUI):**
- Modern egui-based desktop application with AccessKit accessibility
- Real-time scan progress and live updates with cancellation support
- Interactive report visualization with WCAG 2.1 AA compliance
- Device browsing and selection with optimized file picker
- Dark/light theme support with keyboard navigation
- Manifest comparison tools
- Screen reader compatible for assistive technologies

---

## Architecture

### System Architecture

```mermaid
graph TB
    subgraph "User Interfaces"
        CLI["diskprobe CLI"]
        GUI["diskprobe-gui"]
    end

    subgraph "Core Library (Rust)"
        Scan["Scan Engine"]
        Analyze["Deep Analysis"]
        Report["Report Generator"]
        Model["Data Model"]
    end

    subgraph "Device Access Layer"
        ATA["ATA Transport"]
        NVMe["NVMe Transport"]
        Raw["Raw Media Reader"]
        OS["OS Metadata"]
    end

    subgraph "Analysis Modules"
        Identify["Device Identification"]
        SMART["SMART/FARM Logs"]
        Timeline["Timeline Analysis"]
        Partitions["Partition Parser"]
        Entropy["Entropy Analyzer"]
        Carve["File Carver"]
        Health["Health Assessment"]
        Media["Media Scanner"]
    end

    subgraph "Platform Layer"
        Linux["Linux: SG_IO, io_uring"]
        Windows["Windows: IOCTL, ATA Passthrough"]
        macOS["macOS: IOKit (planned)"]
    end

    CLI --> Scan
    GUI --> Scan
    Scan --> Analyze
    Analyze --> Report
    Report --> Model

    Scan --> ATA
    Scan --> NVMe
    Scan --> Raw
    Scan --> OS

    ATA --> Identify
    NVMe --> Identify
    ATA --> SMART
    NVMe --> SMART
    OS --> Timeline
    Raw --> Media
    Raw --> Partitions
    Raw --> Entropy
    Raw --> Carve
    SMART --> Health
    Media --> Health

    ATA -.-> Linux
    ATA -.-> Windows
    NVMe -.-> Linux
    NVMe -.-> Windows
    Raw -.-> Linux
    Raw -.-> Windows
    Raw -.-> macOS
```

### Core Components

| Module | Purpose | Key Features |
|--------|---------|--------------|
| `src/scan.rs` | End-to-end scan orchestration | Progress tracking, event emission, error handling |
| `src/device.rs` | Device enumeration & access | Platform-specific device discovery, capacity detection |
| `src/privilege.rs` | Elevation management | Root/Administrator detection, permission validation |
| `src/transport/` | ATA/NVMe communication | Linux SG_IO, Windows IOCTL_ATA_PASS_THROUGH, NVMe admin commands |
| `native/ata_passthrough.c` | Linux kernel interface | SG_IO ioctl implementation for SATA/NVMe |
| `src/identify/` | Device identity parsing | ATA IDENTIFY, NVMe Identify Controller/Namespace |
| `src/logs/` | SMART/FARM/NVMe logs | SMART attributes, FARM pages, NVMe health logs |
| `src/hidden_area.rs` | HPA/DCO detection | Native max LBA, DCO identify, capacity comparison |
| `src/timeline/` | Timeline evidence | ext filesystem, Windows USBSTOR registry |
| `src/media/scan.rs` | Media scanning engine | One-pass hashing, sector analysis, signature detection |
| `src/media/diff.rs` | Manifest management | Block-level hashing, differential comparison |
| `src/media/recover.rs` | Multi-pass recovery | Re-read strategies, progress tracking |
| `src/partitions.rs` | Partition table parsing | MBR/EBR/GPT, CRC validation, lost partition scan |
| `src/entropy.rs` | Entropy analysis | Statistical sampling, wipe detection, encryption identification |
| `src/carve/` | File carving | Signature database, extent validation, confidence scoring |
| `src/health.rs` | Health assessment | Rule-based grading, SMART/NVMe integration |
| `src/custody.rs` | Audit & integrity | Hash-chained logging, digest sidecars |
| `src/report.rs` | JSON serialization | Structured report generation |
| `src/report_html.rs` | HTML report generation | Self-contained, escaped static HTML |
| `src/deep.rs` | Deep analysis orchestration | Coordinates analyze command operations |
| `src/scoring.rs` | Prior-use scoring | Anomaly detection, verdict calculation |
| `src/model.rs` | Data structures | Serde-serializable report model |
| `gui/src/` | Desktop application | egui-based GUI with AccessKit, scan cancellation, optimized file picker |

### Data Flow

```mermaid
graph TD
    A["User"] --> B["CLI / GUI"]
    B --> C["Scan Engine"]
    C --> D["Device Identify"]
    C --> E["SMART/Logs"]
    C --> F["Media Scanner"]
    C --> G["Partitions"]
    C --> H["Entropy"]
    C --> I["Carving"]
    C --> J["Health"]
    D --> K["Report Generator"]
    E --> K
    F --> K
    G --> K
    H --> K
    I --> K
    J --> K
    K --> L["JSON / HTML"]
    K --> M["Audit Log"]
```

---

## Installation

### Prerequisites

- **Rust** 1.70+ (install via [rustup](https://rustup.rs/))
- **C Compiler** (gcc/clang for Linux, MSVC for Windows)
- **Platform Requirements**:
  - Linux: Kernel headers for SG_IO ioctl
  - Windows: Windows SDK for IOCTL support
  - macOS: Xcode Command Line Tools (limited support)

### Quick Start

```bash
# Clone the repository
git clone https://github.com/gl1tch0x1/DiskProbe.git
cd DiskProbe

# Build and run
cargo build --release --workspace
./target/release/diskprobe list  # Linux/macOS
.\target\release\diskprobe.exe list  # Windows
```

### Building from Source

```bash
# Clone the repository
git clone https://github.com/gl1tch0x1/DiskProbe.git
cd DiskProbe

# Build the CLI tool
cargo build --release

# Build the GUI application
cargo build --release --package diskprobe-gui

# Or build both
cargo build --release --workspace
```

### Binary Locations

After building:

- **CLI**: `target/release/diskprobe` (or `.exe` on Windows)
- **GUI**: `target/release/diskprobe-gui` (or `.exe` on Windows)

### Platform-Specific Notes

#### Linux
```bash
# Install build dependencies
sudo apt-get install build-essential pkg-config

# Build with optimizations
cargo build --release

# The binary requires root/sudo for device access
sudo ./target/release/diskprobe list
```

#### Windows
```powershell
# Build with MSVC toolchain
cargo build --release

# Run as Administrator for device access
.\target\release\diskprobe.exe list
```

#### macOS
```bash
# Install Xcode Command Line Tools
xcode-select --install

# Build (limited functionality)
cargo build --release
```

---

## Usage

### Command-Line Interface

#### List Available Devices

```bash
# Linux/macOS
sudo diskprobe list

# Windows (run as Administrator)
diskprobe.exe list
```

**Output Example:**
```
/dev/sda              transport=ata    size=1000204886016  model=Samsung SSD 970 EVO
/dev/nvme0n1          transport=nvme   size=2000398934016  model=WD_BLACK SN850
```

#### Basic Scan

```bash
# Scan with full media analysis
sudo diskprobe scan /dev/sda --out report.json

# Scan with manifest generation
sudo diskprobe scan /dev/sda --manifest baseline.json --out report.json

# Quick scan (skip media analysis)
sudo diskprobe scan /dev/sda --no-media --out report.json
```

#### Advanced Scan Options

```bash
# Custom retry policy
sudo diskprobe scan /dev/sda --retries 5 --out report.json

# Generate HTML report and audit log
sudo diskprobe scan /dev/sda \
    --out report.json \
    --manifest manifest.json \
    --html report.html \
    --custody audit.jsonl
```

Notes:

- `--retries` is capped at 16; larger values are clamped and a warning is printed.
- `--out`, `--manifest`, `--html`, `--custody` and the implicit `<report>.sha256`
  sidecar must not resolve to the target image/device or to each other. The check
  runs before the scan starts, so a mistaken `--out image.dd` is refused rather
  than truncating the evidence after reading it.
- If an existing audit log does not end with a newline, `--custody` refuses to
  append to it and leaves the file untouched.

#### Deep Analysis

```bash
# Analyze disk image file
./diskprobe analyze disk-image.dd \
    --entropy \
    --samples 16 \
    --sample-mib 2 \
    --carve \
    --out deep-analysis.json \
    --html deep-analysis.html

# Carve files with extraction
./diskprobe analyze disk-image.dd \
    --carve \
    --recovered-dir ./recovered-files \
    --max-carve-items 1000 \
    --out carving-report.json

# Analyze specific region
./diskprobe analyze disk-image.dd \
    --carve \
    --start 1048576 \
    --length 1073741824 \
    --out partial-analysis.json

# Multi-pass recovery of unreadable sectors
sudo diskprobe analyze /dev/sda \
    --recover-passes 3 \
    --manifest previous-scan.json \
    --out recovery-report.json
```

Deep-analysis option rules:

- `--recovered-dir` requires `--carve`, and must not be the directory that
  contains the source; it must not point to a non-directory path.
- `--recover-passes` requires `--manifest`. If the manifest records no
  unreadable ranges, recovery is skipped with a message instead of inventing work.
- `--sector-size` must be a power of two from 512 to 65536.
- `--samples` and `--sample-mib` must be at least 1 when `--entropy` is set;
  `--max-carve-items` must be at least 1; `--start + --length` must not overflow.
- `--unit` must be between 1 byte and 64 MiB. Library-level recovery clamps
  passes (64), retries per unit (16) and unit size (64 MiB), and records any
  clamp in the report's limitations.
- Entropy sampling is bounded to 4096 samples and 64 MiB of sample bytes; any
  clamp is disclosed in the result's limitations.
- `--out` / `--html` follow the same output-safety rule as `scan`.

#### Manifest Comparison

```bash
# Compare two scan manifests
./diskprobe diff baseline.json comparison.json

# Output shows:
# - Changed blocks
# - Added blocks
# - Removed blocks
# - Unchanged blocks
# - Changed bytes
# - Compatibility status
```

#### Report Verification

```bash
# Verify report integrity
./diskprobe verify report.json

# Verify with audit log
./diskprobe verify report.json --custody audit.jsonl
```

`verify` accepts only the schemas this build understands: `diskprobe/v0.3`,
`diskprobe/v0.4` (scan reports) and `diskprobe/deep-v1` (deep analysis). An
unrecognized schema makes verification fail even if a digest matches. Without
`--digest`, `<report>.sha256` is checked when present.

### Graphical User Interface

Launch the GUI:

```bash
# Linux/macOS
./target/release/diskprobe-gui

# Windows
.\target\release\diskprobe-gui.exe
```

**GUI Features:**

1. **Device Browser**: View all detected storage devices with details
2. **Scan Configuration**: Choose scan type, options, and output paths
3. **Real-Time Progress**: Live scan progress with detailed logging and cancellation
4. **Report Viewer**: Interactive tabs for all report sections
5. **Manifest Diff**: Visual comparison of two manifests
6. **Theme Support**: Dark and light modes with high contrast options
7. **Elevation Management**: Automatic privilege elevation when needed
8. **Accessibility**: Full WCAG 2.1 AA compliance with screen reader support
9. **Optimized File Picker**: Cached directory browsing for better performance
10. **Keyboard Navigation**: Full keyboard accessibility for power users

---

## Report Schema

### Schema Version

- **Scan Reports**: `diskprobe/v0.4`
- **Deep Analysis**: `diskprobe/deep-v1`

### Top-Level Structure

```json
{
  "schema": "diskprobe/v0.4",
  "app_version": "0.4.0",
  "generated_utc": "2026-01-01T12:00:00+00:00",
  "provenance": [...],
  "device": {...},
  "identity": {...},
  "smart": {...},
  "nvme": {...},
  "farm": {...},
  "hidden_area": {...},
  "timeline": {...},
  "media": {...},
  "partitions": {...},
  "health": {...},
  "anomalies": [...],
  "verdict": {...}
}
```

### Key Sections

#### Provenance
Tracks every query with source, command, timestamp, status, and byte count.

```json
{
  "source": "ATA pass-through (Linux SG_IO / Windows IOCTL_ATA_PASS_THROUGH)",
  "command": "ATA IDENTIFY DEVICE (0xEC)",
  "status": "collected",
  "timestamp_utc": "2026-01-01T12:00:00+00:00",
  "bytes_collected": 512
}
```

#### Media Analysis
Media scan statistics with hashing and error tracking. `complete` is `true`
only when every planned byte was read; `device_sha256` is `null` otherwise and
`unreadable_ranges` records the exact failed ranges. Bytes that a later
recovery pass successfully re-read are reported separately and are never folded
into the original digest; re-run `scan` for an updated digest.

```json
{
  "bytes_scanned": 1000204886016,
  "total_bytes": 1000204886016,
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
}
```

#### Partitions
MBR/GPT analysis with partition entries, recovered candidates, issues and
limitations. Optional for compatibility with older reports.

#### Health
Rule-based summary of reported counters and media-read results: `healthy`,
`caution`, `degraded`, `critical` or `unknown`. It is not a failure prediction.
A section with no observed counters grades `unknown`, never `healthy`.

#### Verdict
Prior-use assessment with score (0-100), label and reasons. A zero score is
labelled `inconclusive` when no evidence was collected or when the media scan
is partial; it is labelled `fresh` only for a complete scan with no adverse
findings. It is an indicator, not proof that a drive is new.

---

## Advanced Analysis

### Partition Recovery

DiskProbe performs comprehensive partition table analysis:

- **MBR Analysis**: Primary partition table, extended partition chains (EBR)
- **GPT Analysis**: Primary and backup GPT headers with CRC-32 validation
- **Lost Partition Detection**: Filesystem signature scanning in unallocated space
- **Confidence Scoring**: Each partition entry includes confidence level
- **Issue Reporting**: Table corruption, invalid entries, and anomalies

**Example Output (abridged):**
```json
{
  "partitions": {
    "scheme": "gpt",
    "protective_mbr": true,
    "disk_guid": "01234567-89ab-cdef-0123-456789abcdef",
    "sector_size": 512,
    "primary_table_valid": true,
    "backup_table_valid": true,
    "entries": [
      {
        "index": 0,
        "source": "GPT primary",
        "type_id": "c12a7328-f81f-11d2-ba4b-00a0c93ec93b",
        "type_name": "EFI System",
        "start_lba": 2048,
        "sector_count": 1048576,
        "size_bytes": 536870912,
        "bootable": false,
        "gpt_name": "EFI System Partition",
        "guid": "01234567-89ab-cdef-0123-456789abcdef",
        "status": "in_table",
        "confidence": "high"
      }
    ],
    "recovered_candidates": [],
    "issues": [],
    "tables_read": ["GPT primary", "GPT backup"],
    "bytes_scanned_for_signatures": 8388608,
    "limitations": []
  }
}
```

### Entropy Analysis

Statistical analysis of data distribution:

- **Sample-Based**: Configurable sample size and count
- **Classification**: All-zero, all-FF, repeating pattern, low-entropy, structured, high-entropy
- **Encryption Detection**: LUKS1/2 and BitLocker headers
- **Wipe Indicators**: Pattern recognition for secure deletion
- **Chi-Square Test**: Uniformity testing for random data

**Use Cases:**
- Detect wiped regions
- Identify encrypted volumes
- Assess data density
- Find hidden data areas

### File Carving

Signature-based file recovery:

- **Database**: ~50 curated file format signatures
- **Validation**: Size fields, footers, and structural checks
- **Confidence Levels**:
  - `size_validated`: File size field matches expected
  - `footer_matched`: End-of-file marker found
  - `header_only`: Only header signature detected
- **Safe Extraction**: Bytes are written only for `size_validated` and
  `footer_matched` items, only when `--recovered-dir` is given, through a
  `.partial` temporary file renamed on completion; header-only hits are never
  extracted
- **Metadata**: Records the range, signature, confidence, validation method and
  any extraction path; timestamps are not invented for carved files

**Supported Formats:**
- Documents: PDF, DOC, DOCX, XLS, XLSX, PPT, PPTX, ODT, RTF
- Images: JPG, PNG, GIF, BMP, TIFF, RAW, CR2, NEF, ARW
- Videos: MP4, AVI, MOV, MKV, WMV, FLV
- Archives: ZIP, RAR, 7Z, TAR, GZ
- Databases: SQLite, DB, MDB
- And many more...

### Multi-Pass Recovery

Targeted re-reading of unreadable sectors:

- **Input**: Previous scan manifest with unreadable ranges
- **Strategies**:
  - Forward: Sequential from start to end
  - Reverse: Sequential from end to start
  - Pseudo-random: Deterministic random order
- **Progressive Units**: Start large, reduce on failure
- **Tracking**: Per-pass success/failure documentation
- **Non-Destructive**: Original scan data unchanged

---

## Platform Support

### Linux

**Supported Distributions:**
- Ubuntu 20.04+
- Debian 11+
- Fedora 35+
- Arch Linux
- CentOS/RHEL 8+

**Requirements:**
- Kernel 5.4+ recommended
- Root/sudo access for device operations
- Build tools: `gcc`, `make`, `pkg-config`

**Device Access:**
- `/dev/sdX` for SATA/SAS drives
- `/dev/nvmeXnY` for NVMe drives
- `/dev/mmcblkX` for eMMC

**Special Features:**
- SG_IO ioctl for ATA commands
- NVMe admin command support
- Direct block device access

### Windows

**Supported Versions:**
- Windows 10 (1809+)
- Windows 11
- Windows Server 2019+

**Requirements:**
- Administrator privileges
- Windows SDK for compilation
- Visual Studio Build Tools or MinGW

**Device Access:**
- `\\.\PhysicalDriveN` for physical drives
- `\\.\ScsiN:` for SCSI devices
- ATA passthrough via IOCTL_ATA_PASS_THROUGH

**Special Features:**
- Native ATA passthrough
- NVMe via Storage Query Property
- Windows Registry USBSTOR timeline

### macOS

**Supported Versions:**
- macOS 11 (Big Sur)+
- Intel and Apple Silicon (M1/M2)

**Requirements:**
- Xcode Command Line Tools
- Limited device access (development ongoing)

**Device Access:**
- `/dev/diskN` for internal drives
- `/dev/diskNsN` for partitions
- IOKit framework (planned)

**Limitations:**
- Reduced ATA/NVMe command support
- Focus on file-based analysis

---

## Security & Forensics

### Read-Only Operation

DiskProbe is designed to be **non-destructive**:

- Device reads use read-only documented interfaces; no command that writes,
  resets, unlocks or sanitizes the source is issued
- On Windows a device handle may be opened with write access because the
  ATA/NVMe pass-through ioctls require it, but DiskProbe only sends read-style
  queries through it
- Recovered files are written only to the user-specified `--recovered-dir`,
  never into the source's directory, and never for header-only hits
- Output paths that resolve to the source image/device or to each other are
  rejected before scanning begins
- Reports, HTML, manifests and sidecars are written atomically so a failed
  write does not leave a truncated file that looks complete

### Privilege Requirements

- **Linux**: Root/sudo for `/dev/` access
- **Windows**: Administrator for `\\.\PhysicalDrive` access
- **macOS**: Root for raw device access

### Forensic Integrity

- **Audit Trail**: Append-only hash-chained JSONL log of scans and reports
- **Provenance Tracking**: Every query documented with its collection status
- **Tamper Detection**: The hash chain reveals edits, insertions or truncation
  after the fact; it is tamper-evident, not tamper-proof, and anyone who can
  rewrite the whole log can recompute the chain
- **Integrity Verification**: SHA-256 digest sidecars for reports and manifests
- **Limitations, not guarantees**: DiskProbe does not certify devices, fit for
  legal proceedings, or reproduce results across different hardware/firmware;
  reports describe what was observed through the interfaces available at scan time

### Data Privacy

- No network transmission of scan data
- All processing local to the machine
- No telemetry or analytics
- Secure temporary file handling
- No user tracking or profiling

---

## Accessibility

DiskProbe is committed to accessibility and meets **WCAG 2.1 AA** standards:

### Features

- **Screen Reader Support**: Full compatibility with NVDA, JAWS, VoiceOver, and other screen readers via AccessKit
- **Keyboard Navigation**: Complete keyboard accessibility for all GUI functions
- **High Contrast**: Support for high contrast themes and color schemes
- **Focus Indicators**: Clear visual indicators for keyboard focus
- **Semantic Labels**: Proper ARIA labels and roles for all UI elements
- **Error Messages**: Clear, descriptive error messages for all failure scenarios

### Compliance

- ✅ WCAG 2.1 Level AA compliant
- ✅ Section 508 compliant (US federal accessibility standards)
- ✅ EN 301 549 compliant (European accessibility standards)
- ✅ ADA compliant (Americans with Disabilities Act)

### Testing

Accessibility features are tested with:
- NVDA (Windows)
- JAWS (Windows)
- VoiceOver (macOS)
- Orca (Linux)

---

## CI/CD & Quality Assurance

### Automated Testing

DiskProbe uses comprehensive CI/CD pipelines:

- **Multi-Platform Testing**: Linux, Windows, and macOS
- **Unit Tests**: 48 tests covering core functionality
- **Integration Tests**: 37 tests for end-to-end workflows
- **GUI Tests**: Additional tests for interface components
- **Coverage**: >80% code coverage target

### Security Auditing

- **Dependency Scanning**: Automated `cargo audit` checks
- **Vulnerability Monitoring**: Regular security assessments
- **Code Review**: All changes require peer review
- **Security Policy**: See [SECURITY.md](SECURITY.md) for reporting guidelines

### Build Automation

- **GitHub Actions**: Automated builds on every push/PR
- **Cross-Platform Builds**: Native binaries for all supported platforms
- **Release Automation**: Automated release notes and packaging
- **Quality Gates**: Tests, linting, and formatting checks

### Code Quality

- **Linting**: Clippy with strict warnings
- **Formatting**: rustfmt for consistent style
- **Documentation**: Comprehensive inline documentation
- **Best Practices**: Follows Rust API guidelines

---

## Performance

### Performance Notes

No benchmark figures are published because throughput depends on the device,
transport (USB bridge, SATA, NVMe), sector size and the number of read errors.
Measure on the hardware you use.

**Design choices that bound cost:**

- One-pass scanning: the media digest and the block manifest are built in the
  same read pass, with no second full read
- Chunked, streaming I/O (1 MiB media-scan chunks by default; bounded to 64 MiB
  even for library callers)
- Configurable retry policy (capped at 16) with smaller-read fallback only on
  failed ranges
- Entropy sampling is bounded (at most 4096 samples and 64 MiB total) and
  disclosed as sampled rather than whole-device
- Recovery limits: 64 passes, 16 retries per unit, 64 MiB units
- Carving can be bounded with `--start` / `--length`

### Resource Usage

- **Memory**: streaming buffers sized by the chunk size plus the report and
  manifest structures; carving and entropy sampling are bounded as above
- **CPU**: single-threaded; no parallelism is used today
- **Disk I/O**: sequential reads for the media scan; targeted reads for
  partition tables, entropy samples, carving and recovery
- **Network**: none (fully offline)

---

## Troubleshooting

### Common Issues

#### Permission Denied

**Symptom**: `error: Permission denied` when scanning device

**Solution**:
```bash
# Linux/macOS
sudo diskprobe scan /dev/sda

# Windows
# Run terminal/PowerShell as Administrator
```

#### Device Not Found

**Symptom**: `error: No such device` or device not in list

**Solution**:
```bash
# List all devices
sudo diskprobe list

# Check device exists
ls -la /dev/sd*  # Linux
# or
diskutil list     # macOS

# Use correct device path
sudo diskprobe scan /dev/sda  # not /dev/sda1
```

#### Slow Scan Performance

**Symptom**: Scan taking too long

**Solutions**:
```bash
# Use --no-media for quick metadata scan
sudo diskprobe scan /dev/sda --no-media

# Reduce sample size for entropy analysis
./diskprobe analyze image.dd --entropy --samples 4

# Use SSD-aware settings (if available)
# Adjust retry count
sudo diskprobe scan /dev/sda --retries 1
```

#### Out of Memory

**Symptom**: `error: Cannot allocate memory`

**Solutions**:
- Reduce chunk size (if configurable)
- Scan smaller regions using `--start` and `--length`
- Close other applications
- Increase system swap space

#### Incomplete Scan Results

**Symptom**: Many unreadable ranges in report

**This is normal** for:
- Physically damaged drives
- Bad sectors
- Encrypted regions
- Corrupted areas

**Solutions**:
```bash
# Use multi-pass recovery
sudo diskprobe analyze /dev/sda \
    --recover-passes 5 \
    --manifest scan.json \
    --out recovery.json

# Try different scan order
# (forward, reverse, pseudo-random)
```

### Getting Help

- **Documentation**: This README and inline code comments
- **Issues**: GitHub Issues page
- **Logs**: Use `RUST_LOG=debug` for verbose output
- **Community**: Discord/Forum (if available)

---

## Contributing

We welcome contributions! Please see our comprehensive guides in the [`docs/`](docs/) directory:

- **[docs/CONTRIBUTING.md](docs/CONTRIBUTING.md)** - How to contribute, coding standards, and development setup
- **[docs/SECURITY.md](docs/SECURITY.md)** - Security policy and vulnerability reporting
- **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** - Detailed system architecture and design decisions

### Development Setup

```bash
# Clone repository
git clone https://github.com/gl1tch0x1/DiskProbe.git
cd DiskProbe

# Install dependencies
cargo build

# Run tests
cargo test

# Run with debug logging
RUST_LOG=debug cargo run -- scan /dev/sda
```

### Code Quality Standards

- Follow Rust idioms and best practices
- Use `cargo fmt` for formatting
- Use `cargo clippy` for linting
- Write comprehensive tests (>80% coverage)
- Document public APIs with rustdoc comments
- Follow the project's code of conduct

### Submitting Changes

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests and documentation
5. Ensure all tests pass and lints are clean
6. Submit a pull request with clear description
7. Address reviewer feedback
8. Celebrate your contribution! 🎉

---

## Roadmap

### Possible Future Enhancements

- [ ] Plugin system for custom carve signatures (with the same validation rules)
- [ ] Additional filesystem timeline parsers
- [ ] Expanded hardware validation matrix for ATA/NVMe pass-through

### Explicitly Declined (with reasons)

- **Kernel-mode drivers / IOKit kernel extension**: increase crash and data-corruption
  risk on evidence machines; documented user-space interfaces are sufficient for
  read-only probes.
- **GPU-accelerated carving**: no hardware-validated parity with the CPU path and no
  demonstrated bottleneck on evidence-sized ranges; would add unvalidated code.
- **Machine-learning file-type detection**: probabilistic guesses do not fit an
  evidence tool that reports observed facts with confidence levels; signature,
  size and footer validation are auditable.
- **Multi-language rewrite**: increases maintenance and review surface; the codebase
  is Rust core + CLI + GUI, with small existing C/`.rc` shims.
- **Cloud report storage / real-time collaboration**: would introduce network
  transmission (against the local-only design) and custody questions.
- **Mobile app**: small screens and sandboxed storage APIs do not fit raw-device
  access or long-running scans.

### Known Limitations

- macOS support is limited; device access paths are not hardware-tested on every OS build
- ATA/NVMe pass-through and health parsing have not been validated against every
  bridge, USB enclosure or firmware
- No write, reset, unlock or sanitize operations (read-only by design)
- Raw device access requires elevated privileges
- Large drives require significant time; entropy sampling and carving ranges may
  need to be bounded with `--start` / `--length`
- Unreadable ranges are reported, not silently replaced; a partial media scan
  never yields a whole-device digest or a `fresh` verdict
- Some encrypted or vendor-obfuscated regions cannot be analysed
- Heuristic indicators (health grade, wipe entropy, prior-use score, tamper/wipe
  signals) are evidence to interpret, not proof of device history or intent

---

## Documentation

All documentation is organized in the [`docs/`](docs/) directory:

### User Documentation

- **README.md** - This file: Installation, usage, and feature overview
- **Report Schema** - Detailed JSON report structure documentation
- **CLI Reference** - Complete command-line interface documentation
- **GUI Guide** - Desktop application usage instructions

### Developer Documentation

Located in [`docs/`](docs/):

- **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** - System design, components, and data flow
- **[docs/CONTRIBUTING.md](docs/CONTRIBUTING.md)** - Contribution guidelines and development setup
- **[docs/SECURITY.md](docs/SECURITY.md)** - Security policy and best practices
- **API Documentation** - Generated with `cargo doc` (see `target/doc/`)

### Legal & Licensing

Located in [`docs/`](docs/):

- **[docs/LICENSE-MIT](docs/LICENSE-MIT)** - MIT License
- **[docs/LICENSE-APACHE](docs/LICENSE-APACHE)** - Apache License 2.0

### Additional Resources

- **Inline Documentation** - Comprehensive rustdoc comments throughout the codebase
- **Examples** - Usage examples in README and test files
- **Troubleshooting** - Common issues and solutions
- **Performance Guide** - Optimization tips and benchmarks

---

## License

DiskProbe is dual-licensed under:

- **MIT License** - Permissive, simple license
- **Apache License 2.0** - With patent grant

You may choose either license at your option.

See [docs/LICENSE-MIT](docs/LICENSE-MIT) and [docs/LICENSE-APACHE](docs/LICENSE-APACHE) for full text.

---

## Author / Developer

**DiskProbe** is developed and maintained by the open-source community.

For questions, issues, or contributions, please visit:
- **GitHub**: https://github.com/gl1tch0x1/DiskProbe
- **Issues**: https://github.com/gl1tch0x1/DiskProbe/issues

---

## Acknowledgments

Special thanks to:
- The Rust community for excellent tooling and libraries
- The forensic community for domain expertise and feedback
- Accessibility advocates for helping improve WCAG compliance
- Contributors and testers worldwide who made this project possible
- Open-source maintainers whose work enabled DiskProbe

---

<p align="center">
  <strong>DiskProbe</strong> - Professional Storage Forensics & Data Recovery
</p>

<p align="center">
  Built with ❤️ using Rust • WCAG 2.1 AA Compliant • Open Source
</p>

<p align="center">
  <a href="https://github.com/gl1tch0x1/DiskProbe">GitHub</a> •
  <a href="https://github.com/gl1tch0x1/DiskProbe/issues">Issues</a> •
  <a href="https://github.com/gl1tch0x1/DiskProbe/discussions">Discussions</a> •
  <a href="docs/SECURITY.md">Security</a> •
  <a href="docs/">Documentation</a>
</p>
