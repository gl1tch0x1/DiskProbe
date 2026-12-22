# DiskProbe Architecture

This document describes the architecture of DiskProbe, a cross-platform storage forensics and data recovery tool.

## Overview

DiskProbe is built with a layered architecture that separates concerns and enables both CLI and GUI interfaces to share the same core functionality.

```
┌─────────────────────────────────────────────────────────────┐
│                    User Interfaces                          │
├──────────────────────┬──────────────────────────────────────┤
│   CLI (diskprobe)    │      GUI (diskprobe-gui)             │
└──────────────────────┴──────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────┐
│                      Core Library                            │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐      │
│  │ Scan Engine  │  │ Deep Analysis│  │ Report Gen   │      │
│  └──────────────┘  └──────────────┘  └──────────────┘      │
└─────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────┐
│                   Device Access Layer                       │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐      │
│  │ ATA Transport│  │ NVMe Transport│ │ Raw Media    │      │
│  └──────────────┘  └──────────────┘  └──────────────┘      │
└─────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────┐
│                    Platform Layer                           │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐      │
│  │    Linux     │  │   Windows    │  │    macOS     │      │
│  │  SG_IO/ioctl │  │  IOCTL/ATA   │  │   IOKit      │      │
│  └──────────────┘  └──────────────┘  └──────────────┘      │
└─────────────────────────────────────────────────────────────┘
```

## Core Components

### 1. Scan Engine (`src/scan.rs`)

The scan engine orchestrates the entire device analysis process:

- **Device Preparation**: Opens device read-only, validates privileges
- **Identity Collection**: ATA/NVMe identification data
- **Log Collection**: SMART, FARM, NVMe health logs
- **Timeline Analysis**: Filesystem and host timeline evidence
- **Media Scanning**: Raw media analysis with hashing
- **Partition Analysis**: MBR/GPT parsing and lost partition detection
- **Health Assessment**: Sector health grading
- **Report Generation**: Structured JSON/HTML output

**Key Features:**
- Event-driven progress reporting
- Structured logging
- Error recovery and partial results
- Provenance tracking for all queries

### 2. Device Access Layer

#### ATA Transport (`src/transport/ata.rs`)

Handles ATA command communication:

- **Linux**: SG_IO ioctl interface
- **Windows**: IOCTL_ATA_PASS_THROUGH
- **Commands**: IDENTIFY, SMART READ DATA, READ LOG EXT, etc.

#### NVMe Transport (`src/transport/nvme.rs`)

Handles NVMe admin commands:

- **Linux**: NVME_IOCTL_ADMIN_CMD
- **Windows**: IOCTL_STORAGE_QUERY_PROPERTY
- **Commands**: Identify Controller, Identify Namespace, Get Log Page

#### Raw Media Reader (`src/media/`)

Handles raw device reading:

- **Streaming**: Chunked reads for large devices
- **Error Handling**: Retry logic and fallback strategies
- **Hashing**: SHA-256 computation during read
- **Manifest**: Block-level hash tracking

### 3. Analysis Modules

#### Identification (`src/identify/`)

Parses device identification data:

- **ATA**: Model, firmware, serial, WWN, capacity
- **NVMe**: Controller and namespace identification
- **PSID**: Product identification parsing

#### Logs (`src/logs/`)

Parses device health logs:

- **SMART**: Attributes, thresholds, error logs
- **FARM**: Seagate-specific log data
- **NVMe**: Health, error, and firmware logs
- **GPL**: General Purpose Log directory

#### Timeline (`src/timeline/`)

Collects temporal evidence:

- **Filesystem**: ext2/3/4 superblock timestamps
- **Windows**: USBSTOR registry entries
- **Estimation**: Allocation time calculation

#### Partitions (`src/partitions/`)

Parses partition tables:

- **MBR**: Primary and extended partitions
- **GPT**: Primary and backup GPT headers
- **Lost Partitions**: Signature-based detection
- **Validation**: CRC-32 verification

#### Entropy (`src/entropy/`)

Analyzes data distribution:

- **Sampling**: Configurable sample regions
- **Classification**: Zero, FF, pattern, random, structured
- **Encryption Detection**: LUKS, BitLocker headers
- **Wipe Indicators**: Secure deletion patterns

#### Carving (`src/carve/`)

File signature-based recovery:

- **Database**: ~50 file format signatures
- **Validation**: Size fields, footers, structure checks
- **Confidence**: size_validated, footer_matched, header_only
- **Extraction**: Safe file recovery to designated directories

#### Health (`src/health/`)

Sector health assessment:

- **Rule-Based**: Transparent grading logic
- **Sources**: SMART attributes, NVMe metrics, media scan
- **Grades**: healthy, caution, degraded, critical, unknown
- **Comparison**: Delta analysis between scans

#### Custody (`src/custody/`)

Forensic integrity:

- **Audit Log**: Hash-chained JSONL entries
- **Digest Sidecars**: SHA-256 checksums
- **Verification**: Chain integrity validation
- **Atomic Writes**: Safe file operations

### 4. Data Model (`src/model.rs`)

Defines report structure:

- **Report**: Top-level report container
- **Sections**: Device, identity, SMART, NVMe, media, partitions, health
- **Provenance**: Query tracking and status
- **Serialization**: JSON/HTML output formats

### 5. CLI Interface (`src/main.rs`)

Command-line interface:

- **Commands**: list, scan, analyze, diff, verify
- **Options**: Extensive flag support
- **Output**: JSON, HTML, manifest, audit log
- **Automation**: Scriptable with structured output

### 6. GUI Interface (`gui/`)

Desktop application:

- **Framework**: egui/eframe (Rust GUI)
- **Features**: Device browser, scan launcher, report viewer, manifest diff
- **Progress**: Real-time scan progress and logging
- **Themes**: Dark and light modes

## Data Flow

### Scan Workflow

```
1. User initiates scan (CLI or GUI)
   ↓
2. Privilege check and device opening
   ↓
3. Device identification (ATA/NVMe)
   ↓
4. Log collection (SMART/FARM/NVMe)
   ↓
5. Timeline analysis (filesystem/registry)
   ↓
6. Partition table parsing (MBR/GPT)
   ↓
7. Media scanning (if enabled)
   ├─ Streaming reads
   ├─ SHA-256 hashing
   ├─ Sector analysis
   ├─ Signature detection
   └─ Manifest generation (if enabled)
   ↓
8. Health assessment
   ↓
9. Anomaly detection
   ↓
10. Prior-use scoring
    ↓
11. Report generation (JSON/HTML)
    ↓
12. Optional: Audit log entry, digest sidecar
```

### Deep Analysis Workflow

```
1. User initiates analyze command
   ↓
2. Open device or image file
   ↓
3. Partition table analysis
   ↓
4. Entropy sampling (if enabled)
   ↓
5. File carving (if enabled)
   ├─ Signature scanning
   ├─ Extent validation
   └─ File extraction (if --recovered-dir)
   ↓
6. Multi-pass recovery (if --recover-passes)
   ├─ Read unreadable ranges
   ├─ Forward/reverse/random order
   └─ Progress tracking
   ↓
7. Report generation
```

## Platform Abstraction

### Conditional Compilation

The codebase uses Rust's `cfg` attributes for platform-specific code:

```rust
#[cfg(target_os = "linux")]
mod linux_specific { ... }

#[cfg(target_os = "windows")]
mod windows_specific { ... }

#[cfg(target_os = "macos")]
mod macos_specific { ... }
```

### Transport Layer

Each transport implements a common interface:

```rust
pub trait Transport {
    fn identify(&self) -> Result<IdentifyData>;
    fn read_logs(&self) -> Result<LogData>;
    fn read_raw(&self, offset: u64, buffer: &mut [u8]) -> Result<usize>;
}
```

## Error Handling

### Error Types

Custom error enum for consistent handling:

```rust
pub enum Error {
    Io(io::Error),
    Parse(String),
    Permission(String),
    Device(String),
    Ata(String),
    Nvme(String),
    // ...
}
```

### Error Propagation

- Use `?` operator for error propagation
- Provide context with error messages
- Handle errors at appropriate boundaries
- Never panic in production code

## Security Model

### Read-Only Operations

- All device access is read-only
- No writes to source devices
- Recovered files written only to user-specified directories
- Original data integrity preserved

### Privilege Management

- Elevated privileges required for raw device access
- Privilege checks before device operations
- Clear error messages for permission issues

### Input Validation

- Validate all user inputs
- Bounds checking for all buffer operations
- Safe parsing of external data
- No unsafe operations without justification

### Audit Trail

- Hash-chained audit logs
- SHA-256 digest sidecars
- Provenance tracking for all queries
- Tamper detection capabilities

## Performance Considerations

### Streaming Architecture

- Chunked reads (1 MiB default)
- One-pass scanning (no redundant reads)
- Memory-efficient processing
- Configurable chunk sizes

### Parallelization

- Multi-threaded hashing where beneficial
- Async I/O where supported
- Background processing for GUI

### Resource Management

- Bounded memory usage
- Configurable sample sizes
- Lazy loading where possible
- Efficient data structures

## Testing Strategy

### Unit Tests

- Individual function testing
- Edge case coverage
- Error condition testing

### Integration Tests

- End-to-end workflows
- Cross-module interactions
- Platform-specific testing

### Fault Injection

- Simulated read failures
- Malformed data handling
- Resource exhaustion testing

## Extensibility

### Adding New File Signatures

1. Add signature to `src/carve/signatures.rs`
2. Define validation rules
3. Add tests
4. Update documentation

### Adding New Platforms

1. Implement transport layer
2. Add platform-specific code with `cfg`
3. Update device discovery
4. Add platform documentation

### Adding New Analysis Modules

1. Create module in `src/`
2. Implement analysis logic
3. Integrate with scan engine
4. Add report section
5. Update GUI/CLI

## Dependencies

### Core Dependencies

- **serde/serde_json**: Serialization
- **chrono**: DateTime handling
- **sha2**: Cryptographic hashing
- **thiserror**: Error handling
- **clap**: CLI argument parsing

### GUI Dependencies

- **eframe/egui**: GUI framework
- **AccessKit**: Accessibility support

### Platform Dependencies

- **windows-sys**: Windows API bindings
- **winreg**: Windows registry access
- **libc**: C library bindings (Linux)

## Build System

### Cargo Workspace

```
[workspace]
members = ["gui"]
default-members = ["."]
```

### Build Profiles

- **dev**: Optimized for development (opt-level = 2)
- **release**: Full optimization
- **test**: Test configuration

### Native Code

- C code compiled via `cc` crate
- Platform-specific build scripts
- Conditional compilation

## Future Enhancements

### Planned Features

- macOS IOKit integration
- GPU acceleration for carving
- Machine learning file detection
- Distributed scanning
- Plugin system
- Mobile applications

### Performance Improvements

- SIMD optimization
- Parallel processing
- Memory mapping
- Cache optimization

### Feature Additions

- RAID reconstruction
- Encrypted volume support
- Cloud storage integration
- Team collaboration
- Advanced reporting

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines on contributing to DiskProbe.

## License

DiskProbe is dual-licensed under MIT OR Apache-2.0. See LICENSE-MIT and LICENSE-APACHE for details.
