//! Read-only partition-table analysis and lost-partition detection.
//!
//! Parses MBR (including extended/EBR chains) and GPT (primary + backup,
//! with CRC verification), then scans the first `scan_bytes` at 512-byte
//! sector boundaries for filesystem boot signatures that are not referenced
//! by any table entry. Those are reported as *candidates*, never as
//! recovered data: a boot-sector magic can survive a deleted partition, but
//! it can also be a stale copy, a nested image, or a coincidence.
//!
//! Nothing here writes to the source: every access goes through
//! [`PositionalRead`].

use crate::media::PositionalRead;
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io;

pub const DEFAULT_SCAN_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PartitionStatus {
    InTable,
    RecoveredCandidate,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PartitionEntry {
    pub index: u32,
    /// Where the entry came from: "MBR", "MBR extended", "GPT primary",
    /// "GPT backup" or "signature scan".
    pub source: String,
    pub type_id: String,
    pub type_name: String,
    pub start_lba: u64,
    pub sector_count: u64,
    pub size_bytes: u64,
    pub bootable: bool,
    #[serde(default)]
    pub gpt_name: Option<String>,
    #[serde(default)]
    pub guid: Option<String>,
    pub status: PartitionStatus,
    /// "high", "medium" or "low" — how much the evidence supports this
    /// entry, not whether the partition is usable.
    pub confidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PartitionIssue {
    pub code: String,
    pub detail: String,
    pub severity: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PartitionSection {
    pub scheme: Option<String>,
    pub protective_mbr: bool,
    #[serde(default)]
    pub disk_guid: Option<String>,
    pub sector_size: u32,
    #[serde(default)]
    pub primary_table_valid: Option<bool>,
    #[serde(default)]
    pub backup_table_valid: Option<bool>,
    pub entries: Vec<PartitionEntry>,
    pub recovered_candidates: Vec<PartitionEntry>,
    pub issues: Vec<PartitionIssue>,
    /// Which tables were actually read (provenance for this section).
    pub tables_read: Vec<String>,
    pub bytes_scanned_for_signatures: u64,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct PartitionOptions {
    pub sector_size: u32,
    pub scan_bytes: u64,
}

impl Default for PartitionOptions {
    fn default() -> Self {
        PartitionOptions {
            sector_size: 512,
            scan_bytes: DEFAULT_SCAN_BYTES,
        }
    }
}

fn read_exact_at<R: PositionalRead + ?Sized>(
    reader: &R,
    mut offset: u64,
    len: usize,
) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; len];
    let mut done = 0usize;
    while done < len {
        let n = reader.read_at(&mut buf[done..], offset)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("short read at offset {offset}"),
            ));
        }
        done += n;
        offset += n as u64;
    }
    Ok(buf)
}

/// IEEE 802.3 CRC-32 (the polynomial GPT specifies).
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn guid_to_string(b: &[u8]) -> String {
    if b.len() < 16 {
        return String::new();
    }
    let d1 = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    let d2 = u16::from_le_bytes([b[4], b[5]]);
    let d3 = u16::from_le_bytes([b[6], b[7]]);
    format!(
        "{d1:08X}-{d2:04X}-{d3:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

fn utf16_name(bytes: &[u8]) -> String {
    let mut units = Vec::new();
    for chunk in bytes.as_chunks::<2>().0 {
        let u = u16::from_le_bytes(*chunk);
        if u == 0 {
            break;
        }
        units.push(u);
    }
    String::from_utf16_lossy(&units).trim().to_string()
}

#[derive(Debug, Clone, Copy)]
struct MbrEntry {
    status: u8,
    type_id: u8,
    start_lba: u32,
    sectors: u32,
}

fn parse_mbr(sector: &[u8]) -> Option<[MbrEntry; 4]> {
    if sector.len() < 512 || sector[510] != 0x55 || sector[511] != 0xAA {
        return None;
    }
    let mut out = [MbrEntry {
        status: 0,
        type_id: 0,
        start_lba: 0,
        sectors: 0,
    }; 4];
    for (i, slot) in out.iter_mut().enumerate() {
        let o = 446 + i * 16;
        *slot = MbrEntry {
            status: sector[o],
            type_id: sector[o + 4],
            start_lba: u32::from_le_bytes([
                sector[o + 8],
                sector[o + 9],
                sector[o + 10],
                sector[o + 11],
            ]),
            sectors: u32::from_le_bytes([
                sector[o + 12],
                sector[o + 13],
                sector[o + 14],
                sector[o + 15],
            ]),
        };
    }
    Some(out)
}

fn mbr_type_name(t: u8) -> &'static str {
    match t {
        0x01 => "FAT12",
        0x04 => "FAT16 <32M",
        0x05 => "Extended (CHS)",
        0x06 => "FAT16",
        0x07 => "NTFS/exFAT/HPFS",
        0x0B => "FAT32 (CHS)",
        0x0C => "FAT32 (LBA)",
        0x0E => "FAT16 (LBA)",
        0x0F => "Extended (LBA)",
        0x11 => "Hidden FAT12",
        0x12 => "OEM recovery",
        0x27 => "Windows RE",
        0x42 => "Windows LDM",
        0x63 => "Unix (SVR4)",
        0x82 => "Linux swap",
        0x83 => "Linux",
        0x85 => "Linux extended",
        0x8E => "Linux LVM",
        0xA5 => "FreeBSD",
        0xA6 => "OpenBSD",
        0xA8 => "macOS UFS",
        0xAB => "macOS boot",
        0xAF => "HFS+",
        0xEE => "GPT protective",
        0xEF => "EFI System",
        0xFD => "Linux RAID",
        _ => "unknown",
    }
}

fn gpt_type_name(guid: &str) -> &'static str {
    match guid {
        "C12A7328-F81F-11D2-BA4B-00A0C93EC93B" => "EFI System",
        "21686148-6449-6E6F-744E-656564454649" => "BIOS boot",
        "E3C9E316-0B5C-4DB8-817D-F92DF00215AE" => "Microsoft Reserved",
        "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7" => "Microsoft basic data",
        "DE94BBA4-06D1-4D40-A16A-BFD50179D6AC" => "Windows Recovery",
        "E75CAF8F-F680-4CEE-AFA3-B001E56EFC2D" => "Windows LDM metadata",
        "5808C8AA-7E8F-42E0-85D2-E1E90434CFB3" => "Windows LDM data",
        "0FC63DAF-8483-4772-8E79-3D69D8477DE4" => "Linux filesystem",
        "0657FD6D-A4AB-43C4-84E5-0933C84B4F4F" => "Linux swap",
        "A19D880F-05FC-4D3B-A006-743F0F84911E" => "Linux RAID",
        "E6D6D379-F507-44C2-A23C-238F2A3DF928" => "Linux LVM",
        "48465300-0000-11AA-AA11-00306543ECAC" => "Apple HFS+",
        "7C3457EF-0000-11AA-AA11-00306543ECAC" => "Apple APFS",
        "426F6F74-0000-11AA-AA11-00306543ECAC" => "Apple boot",
        "53746F72-6167-11AA-AA11-00306543ECAC" => "Apple Core Storage",
        "6A898CC3-1DD2-11B2-99A6-080020736631" => "Solaris / ZFS",
        _ => "unknown",
    }
}

#[derive(Debug, Clone)]
struct GptHeader {
    crc_ok: bool,
    alt_lba: u64,
    disk_guid: String,
    entries_lba: u64,
    num_entries: u32,
    entry_size: u32,
    entries_crc32: u32,
}

fn parse_gpt_header(buf: &[u8]) -> Option<GptHeader> {
    if buf.len() < 92 || &buf[0..8] != b"EFI PART" {
        return None;
    }
    let header_size = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);
    if !(92..=512).contains(&header_size) || header_size as usize > buf.len() {
        return None;
    }
    let stored_crc = u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]);
    let mut copy = buf[..header_size as usize].to_vec();
    copy[16..20].fill(0);
    Some(GptHeader {
        crc_ok: crc32(&copy) == stored_crc,
        alt_lba: u64::from_le_bytes(buf[32..40].try_into().unwrap()),
        disk_guid: guid_to_string(&buf[56..72]),
        entries_lba: u64::from_le_bytes(buf[72..80].try_into().unwrap()),
        num_entries: u32::from_le_bytes(buf[80..84].try_into().unwrap()),
        entry_size: u32::from_le_bytes(buf[84..88].try_into().unwrap()),
        entries_crc32: u32::from_le_bytes(buf[88..92].try_into().unwrap()),
    })
}

/// Byte length of a GPT entry array, or `None` when the header's geometry is
/// implausible (guards every division/slice in the entry parser).
fn gpt_array_len(h: &GptHeader) -> Option<usize> {
    if h.num_entries == 0 || h.num_entries > 1024 || !(128..=4096).contains(&h.entry_size) {
        return None;
    }
    (h.num_entries as usize).checked_mul(h.entry_size as usize)
}

fn parse_gpt_entries(
    buf: &[u8],
    header: &GptHeader,
    source: &str,
    sector_size: u64,
) -> Vec<PartitionEntry> {
    let entry_size = header.entry_size as usize;
    let count = header.num_entries as usize;
    // Tolerate a short tail: parse as many complete entries as are present.
    let mut out = Vec::new();
    if entry_size < 128 {
        return out;
    }
    let usable = buf.len() / entry_size;
    for i in 0..count.min(usable) {
        let e = &buf[i * entry_size..i * entry_size + 128];
        if e[0..16].iter().all(|&b| b == 0) {
            continue;
        }
        let type_guid = guid_to_string(&e[0..16]);
        let unique = guid_to_string(&e[16..32]);
        let first = u64::from_le_bytes(e[32..40].try_into().unwrap());
        let last = u64::from_le_bytes(e[40..48].try_into().unwrap());
        // An inverted range is malformed and skipped. A span that covers the
        // whole 64-bit LBA space saturates instead of wrapping/panicking.
        let Some(span) = last.checked_sub(first) else {
            continue;
        };
        let sector_count = span.saturating_add(1);
        out.push(PartitionEntry {
            index: i as u32,
            source: source.to_string(),
            type_id: type_guid.clone(),
            type_name: gpt_type_name(&type_guid).to_string(),
            start_lba: first,
            sector_count,
            size_bytes: sector_count.saturating_mul(sector_size),
            bootable: false,
            gpt_name: {
                let n = utf16_name(&e[56..128]);
                if n.is_empty() {
                    None
                } else {
                    Some(n)
                }
            },
            guid: Some(unique),
            status: PartitionStatus::InTable,
            confidence: "high".into(),
        });
    }
    out
}

#[derive(Debug, Clone, Copy)]
struct FsSignature {
    name: &'static str,
    offset: usize,
    magic: &'static [u8],
    confidence: &'static str,
}

const FS_SIGNATURES: &[FsSignature] = &[
    FsSignature {
        name: "NTFS",
        offset: 3,
        magic: b"NTFS    ",
        confidence: "high",
    },
    FsSignature {
        name: "exFAT",
        offset: 3,
        magic: b"EXFAT   ",
        confidence: "high",
    },
    FsSignature {
        name: "FAT32",
        offset: 82,
        magic: b"FAT32   ",
        confidence: "high",
    },
    FsSignature {
        name: "FAT16",
        offset: 54,
        magic: b"FAT16   ",
        confidence: "medium",
    },
    FsSignature {
        name: "FAT12",
        offset: 54,
        magic: b"FAT12   ",
        confidence: "medium",
    },
    FsSignature {
        name: "ext2/3/4",
        offset: 1080,
        magic: &[0x53, 0xEF],
        confidence: "high",
    },
    FsSignature {
        name: "XFS",
        offset: 0,
        magic: b"XFSB",
        confidence: "high",
    },
    FsSignature {
        name: "APFS",
        offset: 32,
        magic: b"NXSB",
        confidence: "high",
    },
    FsSignature {
        name: "HFS+",
        offset: 1024,
        magic: b"H+",
        confidence: "medium",
    },
    FsSignature {
        name: "Btrfs",
        offset: 0x10040,
        magic: b"_BHRfS_M",
        confidence: "high",
    },
    FsSignature {
        name: "ReFS",
        offset: 3,
        magic: b"ReFS",
        confidence: "medium",
    },
    FsSignature {
        name: "LUKS",
        offset: 0,
        magic: b"LUKS\xba\xbe",
        confidence: "high",
    },
    FsSignature {
        name: "BitLocker",
        offset: 3,
        magic: b"-FVE-FS-",
        confidence: "high",
    },
    FsSignature {
        name: "LVM2 PV",
        offset: 0x218,
        magic: b"LABELONE",
        confidence: "medium",
    },
    FsSignature {
        name: "mdadm 1.x",
        offset: 4096,
        magic: &[0xFC, 0x4E, 0x2B, 0xA9],
        confidence: "medium",
    },
];

fn signature_at(sector: &[u8], sig: &FsSignature) -> bool {
    let end = sig.offset + sig.magic.len();
    if sector.len() < end || &sector[sig.offset..end] != sig.magic {
        return false;
    }
    // Short magics (2 bytes for ext, 2 for HFS+, 4 for mdadm) would otherwise
    // match by chance in random data. Apply cheap plausibility checks on
    // adjacent header fields before calling it a candidate.
    match sig.name {
        "ext2/3/4" => {
            let inodes = u32::from_le_bytes([sector[0], sector[1], sector[2], sector[3]]);
            let blocks = u32::from_le_bytes([sector[4], sector[5], sector[6], sector[7]]);
            let log_block = u32::from_le_bytes([sector[24], sector[25], sector[26], sector[27]]);
            inodes > 0 && blocks > 0 && log_block <= 6
        }
        "HFS+" => sector.len() > 1026 && (sector[1026] == 4 || sector[1026] == 5),
        "mdadm 1.x" => {
            sector.len() >= 4104
                && u32::from_le_bytes([sector[4100], sector[4101], sector[4102], sector[4103]]) == 1
        }
        _ => true,
    }
}

/// Detect filesystem/volume signatures in sectors not covered by any table
/// entry.
fn scan_for_candidates<R: PositionalRead + ?Sized>(
    reader: &R,
    capacity: u64,
    sector_size: u64,
    scan_bytes: u64,
    known: &[PartitionEntry],
    out: &mut Vec<PartitionEntry>,
    issues: &mut Vec<PartitionIssue>,
) -> u64 {
    let limit = capacity.min(scan_bytes);
    let sector_len = sector_size as usize;
    if sector_len == 0 || limit < sector_len as u64 {
        return 0;
    }
    // Filesystem magics live up to ~64 KiB into a volume (Btrfs), so each
    // ~1 MiB window is read with a tail overlap wide enough to contain the
    // largest signature. Sectors are then examined at their absolute
    // offsets inside the window.
    let max_sig_end = FS_SIGNATURES
        .iter()
        .map(|s| s.offset + s.magic.len())
        .max()
        .unwrap_or(0);
    let sectors_per_window = (1024usize * 1024 / sector_len).max(1);
    let stride_bytes = sectors_per_window * sector_len;
    let mut scanned = 0u64;
    let mut base_lba = 0u64;
    while let Some(off) = base_lba.checked_mul(sector_size) {
        if off >= limit {
            break;
        }
        let want = ((limit - off) as usize).min(stride_bytes + max_sig_end);
        let buf = match read_exact_at(reader, off, want) {
            Ok(b) => b,
            Err(e) => {
                issues.push(PartitionIssue {
                    code: "SIGNATURE_SCAN_READ_ERROR".into(),
                    detail: format!("window at offset {off} unreadable: {e}"),
                    severity: "medium".into(),
                });
                match base_lba.checked_add(sectors_per_window as u64) {
                    Some(next) => base_lba = next,
                    None => break,
                }
                continue;
            }
        };
        let sectors = (buf.len() / sector_len).min(sectors_per_window);
        for i in 0..sectors {
            let lba = base_lba + i as u64;
            // The volume starts at this sector; signatures may sit beyond
            // the first 512 bytes (ext at 1080, HFS+ at 1024, Btrfs at
            // 64 KiB), so expose the rest of the window.
            let sector = &buf[i * sector_len..];
            scanned += sector_size;
            for sig in FS_SIGNATURES {
                if !signature_at(sector, sig) {
                    continue;
                }
                let covered = known
                    .iter()
                    .any(|p| lba >= p.start_lba && lba - p.start_lba < p.sector_count.max(1));
                if covered {
                    continue;
                }
                if out
                    .iter()
                    .any(|c| c.start_lba == lba && c.type_name == sig.name)
                {
                    continue;
                }
                out.push(PartitionEntry {
                    index: out.len() as u32,
                    source: "signature scan".into(),
                    type_id: sig.name.to_string(),
                    type_name: sig.name.to_string(),
                    start_lba: lba,
                    sector_count: 0,
                    size_bytes: 0,
                    bootable: false,
                    gpt_name: None,
                    guid: None,
                    status: PartitionStatus::RecoveredCandidate,
                    confidence: sig.confidence.to_string(),
                });
            }
        }
        if sectors == 0 {
            break;
        }
        match base_lba.checked_add(sectors as u64) {
            Some(next) => base_lba = next,
            None => break,
        }
    }
    scanned
}

/// Analyse the partition layout of `reader`.
///
/// `capacity` is the number of addressable bytes; the backup GPT is looked
/// up at the last sector. `opts.sector_size` is a hint (DiskProbe cannot
/// query it through [`PositionalRead`] alone); 512 is used when the hint is
/// not a plausible power of two.
pub fn analyze<R: PositionalRead + ?Sized>(
    reader: &R,
    capacity: u64,
    opts: &PartitionOptions,
) -> io::Result<PartitionSection> {
    let sector_size =
        if opts.sector_size.is_power_of_two() && (512..=65536).contains(&opts.sector_size) {
            opts.sector_size as u64
        } else {
            512
        };
    let mut issues = Vec::new();
    let mut tables_read = Vec::new();
    let mut entries: Vec<PartitionEntry> = Vec::new();
    let mut scheme: Option<String> = None;
    let mut protective = false;
    let mut disk_guid = None;
    let mut primary_valid: Option<bool> = None;
    let mut backup_valid: Option<bool> = None;

    let mbr = match read_exact_at(reader, 0, sector_size as usize) {
        Ok(sector) => {
            tables_read.push("LBA 0 (MBR / protective MBR)".into());
            parse_mbr(&sector)
        }
        Err(e) => {
            issues.push(PartitionIssue {
                code: "MBR_UNREADABLE".into(),
                detail: format!("LBA 0 could not be read: {e}"),
                severity: "high".into(),
            });
            None
        }
    };

    let mut mbr_entries: Vec<PartitionEntry> = Vec::new();
    if let Some(mbr) = mbr {
        protective = mbr.iter().any(|e| e.type_id == 0xEE);
        for (i, e) in mbr.iter().enumerate() {
            if e.type_id == 0 || e.sectors == 0 {
                continue;
            }
            if e.type_id == 0xEE {
                continue;
            }
            mbr_entries.push(PartitionEntry {
                index: i as u32,
                source: "MBR".into(),
                type_id: format!("0x{:02X}", e.type_id),
                type_name: mbr_type_name(e.type_id).to_string(),
                start_lba: e.start_lba as u64,
                sector_count: e.sectors as u64,
                size_bytes: (e.sectors as u64).saturating_mul(sector_size),
                bootable: e.status == 0x80,
                gpt_name: None,
                guid: None,
                status: PartitionStatus::InTable,
                confidence: "high".into(),
            });
        }
        // Extended partition chain (EBRs). Bounded to avoid loops on a
        // malformed table.
        let mut extended: Vec<(u64, u8)> = Vec::new();
        for e in mbr.iter() {
            if e.type_id == 0x05 || e.type_id == 0x0F {
                extended.push((e.start_lba as u64, e.type_id));
            }
        }
        let mut visited = std::collections::HashSet::new();
        for (base, _) in extended {
            let mut ebr_lba = base;
            let mut guard = 0;
            while guard < 128 && visited.insert(ebr_lba) {
                guard += 1;
                let ebr = ebr_lba
                    .checked_mul(sector_size)
                    .map(|off| read_exact_at(reader, off, sector_size as usize));
                let Some(Ok(ebr)) = ebr else {
                    issues.push(PartitionIssue {
                        code: "EBR_UNREADABLE".into(),
                        detail: format!("EBR at LBA {ebr_lba} could not be read"),
                        severity: "warning".into(),
                    });
                    break;
                };
                let Some(parts) = parse_mbr(&ebr) else {
                    break;
                };
                let first = parts[0];
                if first.type_id != 0 && first.sectors != 0 {
                    let start = ebr_lba + first.start_lba as u64;
                    mbr_entries.push(PartitionEntry {
                        index: mbr_entries.len() as u32,
                        source: "MBR extended".into(),
                        type_id: format!("0x{:02X}", first.type_id),
                        type_name: mbr_type_name(first.type_id).to_string(),
                        start_lba: start,
                        sector_count: first.sectors as u64,
                        size_bytes: (first.sectors as u64).saturating_mul(sector_size),
                        bootable: first.status == 0x80,
                        gpt_name: None,
                        guid: None,
                        status: PartitionStatus::InTable,
                        confidence: "high".into(),
                    });
                }
                let next = parts[1];
                if (next.type_id == 0x05 || next.type_id == 0x0F) && next.start_lba != 0 {
                    match base.checked_add(next.start_lba as u64) {
                        Some(next_lba) => ebr_lba = next_lba,
                        None => break,
                    }
                } else {
                    break;
                }
            }
        }
        if !protective {
            scheme = Some("mbr".into());
            entries = mbr_entries.clone();
        }
    }

    // GPT: primary at LBA 1, backup at the last sector.
    let total_sectors = capacity / sector_size;
    let primary = match read_exact_at(reader, sector_size, 512) {
        Ok(buf) => Some(buf),
        Err(e) => {
            if protective && total_sectors >= 2 {
                issues.push(PartitionIssue {
                    code: "GPT_PRIMARY_HEADER_UNREADABLE".into(),
                    detail: format!("LBA 1 (GPT primary header) could not be read: {e}"),
                    severity: "high".into(),
                });
            }
            None
        }
    };
    let mut gpt_parsed = false;
    let mut gpt_geometry_flagged = false;
    if let Some(buf) = primary.as_deref() {
        if let Some(h) = parse_gpt_header(buf) {
            tables_read.push("LBA 1 (GPT primary header)".into());
            primary_valid = Some(h.crc_ok);
            if !h.crc_ok {
                issues.push(PartitionIssue {
                    code: "GPT_PRIMARY_HEADER_CRC_MISMATCH".into(),
                    detail: "Primary GPT header CRC-32 does not match its contents".into(),
                    severity: "high".into(),
                });
            }
            if let Some(arr_len) = gpt_array_len(&h) {
                let arr_read = h
                    .entries_lba
                    .checked_mul(sector_size)
                    .ok_or_else(|| io::Error::other("entry-array LBA overflows the byte address"))
                    .and_then(|off| read_exact_at(reader, off, arr_len));
                if let Ok(arr) = arr_read {
                    tables_read.push(format!(
                        "GPT entry array at LBA {} ({} entries)",
                        h.entries_lba, h.num_entries
                    ));
                    let crc_ok = crc32(&arr) == h.entries_crc32;
                    if !crc_ok {
                        issues.push(PartitionIssue {
                            code: "GPT_PRIMARY_ENTRIES_CRC_MISMATCH".into(),
                            detail: "Primary GPT entry-array CRC-32 does not match the header"
                                .into(),
                            severity: "high".into(),
                        });
                    }
                    if h.crc_ok && crc_ok {
                        scheme = Some("gpt".into());
                        disk_guid = Some(h.disk_guid.clone());
                        entries = parse_gpt_entries(&arr, &h, "GPT primary", sector_size);
                        gpt_parsed = true;
                    } else {
                        // Keep the entries as candidates; a CRC failure means
                        // the table is damaged, not that the partitions do
                        // not exist.
                        for mut e in parse_gpt_entries(&arr, &h, "GPT primary", sector_size) {
                            e.status = PartitionStatus::RecoveredCandidate;
                            e.confidence = "low".into();
                            entries.push(e);
                        }
                    }
                } else {
                    issues.push(PartitionIssue {
                        code: "GPT_ENTRIES_UNREADABLE".into(),
                        detail: format!(
                            "GPT entry array at LBA {} could not be read",
                            h.entries_lba
                        ),
                        severity: "high".into(),
                    });
                }
            } else {
                gpt_geometry_flagged = true;
                issues.push(PartitionIssue {
                    code: "GPT_ENTRY_GEOMETRY_IMPLAUSIBLE".into(),
                    detail: format!(
                        "GPT header declares {} entries of {} bytes each; expected 1..=1024 entries of 128..=4096 bytes. Entries were not parsed.",
                        h.num_entries, h.entry_size
                    ),
                    severity: "medium".into(),
                });
            }
        }
    }

    // Backup GPT. Prefer the alternate LBA from a parsed header; otherwise
    // assume the last sector.
    let last_lba = total_sectors;
    let backup_lba = primary
        .as_deref()
        .and_then(parse_gpt_header)
        .map(|h| h.alt_lba)
        .filter(|&l| l > 1 && l < last_lba)
        .unwrap_or_else(|| last_lba.saturating_sub(1));
    if backup_lba > 1 {
        if let Some(buf) = backup_lba
            .checked_mul(sector_size)
            .and_then(|off| read_exact_at(reader, off, 512).ok())
        {
            if let Some(h) = parse_gpt_header(&buf) {
                tables_read.push(format!("LBA {backup_lba} (GPT backup header)"));
                backup_valid = Some(h.crc_ok);
                if !h.crc_ok {
                    issues.push(PartitionIssue {
                        code: "GPT_BACKUP_HEADER_CRC_MISMATCH".into(),
                        detail: "Backup GPT header CRC-32 does not match its contents".into(),
                        severity: "medium".into(),
                    });
                }
                if !gpt_parsed && h.crc_ok {
                    if let Some(arr_len) = gpt_array_len(&h) {
                        if let Some(arr) = h
                            .entries_lba
                            .checked_mul(sector_size)
                            .and_then(|off| read_exact_at(reader, off, arr_len).ok())
                        {
                            if crc32(&arr) == h.entries_crc32 {
                                scheme = Some("gpt".into());
                                disk_guid = Some(h.disk_guid.clone());
                                entries = parse_gpt_entries(&arr, &h, "GPT backup", sector_size);
                                issues.push(PartitionIssue {
                                    code: "GPT_PRIMARY_DAMAGED_BACKUP_USED".into(),
                                    detail: "Primary GPT was damaged; entries were taken from the verified backup table".into(),
                                    severity: "high".into(),
                                });
                            }
                        }
                    } else if !gpt_geometry_flagged {
                        issues.push(PartitionIssue {
                            code: "GPT_ENTRY_GEOMETRY_IMPLAUSIBLE".into(),
                            detail: format!(
                                "Backup GPT header declares {} entries of {} bytes each; expected 1..=1024 entries of 128..=4096 bytes. Entries were not parsed.",
                                h.num_entries, h.entry_size
                            ),
                            severity: "medium".into(),
                        });
                    }
                }
            }
        }
    }

    if scheme.is_none() && !mbr_entries.is_empty() {
        scheme = Some("mbr".into());
        entries = mbr_entries;
    }

    // Cross-check table geometry against the reported device end. A damaged
    // or stale table frequently points past the end of the medium.
    let mut beyond = 0u64;
    let mut spans: Vec<(u64, u64)> = Vec::new();
    for e in &entries {
        if e.sector_count == 0 || e.status != PartitionStatus::InTable {
            continue;
        }
        let end = e.start_lba.saturating_add(e.sector_count);
        if e.start_lba >= total_sectors || end > total_sectors {
            beyond += 1;
        }
        spans.push((e.start_lba, end));
    }
    if beyond > 0 {
        issues.push(PartitionIssue {
            code: "PARTITION_BEYOND_DEVICE_END".into(),
            detail: format!(
                "{beyond} table entr{} extend beyond the reported device end (LBA {total_sectors})",
                if beyond == 1 { "y" } else { "ies" }
            ),
            severity: "medium".into(),
        });
    }
    spans.sort_unstable();
    // Sweep line: count entries that start before the furthest end seen so
    // far. This counts every overlapping entry once, including several
    // entries nested inside one large partition.
    let mut overlaps = 0u64;
    let mut max_end = 0u64;
    for &(start, end) in &spans {
        if start < max_end {
            overlaps += 1;
        }
        max_end = max_end.max(end);
    }
    if overlaps > 0 {
        issues.push(PartitionIssue {
            code: "PARTITION_ENTRIES_OVERLAP".into(),
            detail: format!(
                "{overlaps} table entr{} overlap an earlier partition",
                if overlaps == 1 { "y" } else { "ies" }
            ),
            severity: "medium".into(),
        });
    }

    // Cross-check: a GPT disk whose protective MBR is missing is suspicious
    // but not impossible.
    if protective && scheme.as_deref() != Some("gpt") {
        issues.push(PartitionIssue {
            code: "PROTECTIVE_MBR_WITHOUT_VALID_GPT".into(),
            detail: "MBR declares a GPT protective partition but no valid GPT table was found"
                .into(),
            severity: "high".into(),
        });
    }

    let mut recovered_candidates = Vec::new();
    let scanned = scan_for_candidates(
        reader,
        capacity,
        sector_size,
        opts.scan_bytes,
        &entries,
        &mut recovered_candidates,
        &mut issues,
    );

    let scan_limit = capacity.min(opts.scan_bytes);
    let mut limitations = vec![
        "Signature-based candidates are indicators, not recovered partitions: a boot-sector magic can survive deletion, belong to a nested image, or occur by chance.".to_string(),
        format!(
            "The signature scan covered only the first {scan_limit} byte(s) of the media; partitions starting beyond that prefix are not enumerated here."
        ),
        "Short filesystem signatures (ext, HFS+, mdadm) are accepted only when adjacent header fields are also plausible; other formats rely on their documented magic alone.".to_string(),
        "DiskProbe does not mount, repair, or write partition tables.".to_string(),
    ];
    if !entries.is_empty() && scheme.is_none() {
        limitations
            .push("Partition entries were parsed but the scheme could not be verified.".into());
    }

    Ok(PartitionSection {
        scheme,
        protective_mbr: protective,
        disk_guid,
        sector_size: sector_size as u32,
        primary_table_valid: primary_valid,
        backup_table_valid: backup_valid,
        entries,
        recovered_candidates,
        issues,
        tables_read,
        bytes_scanned_for_signatures: scanned,
        limitations,
    })
}

pub fn analyze_file(
    file: &File,
    capacity: u64,
    opts: &PartitionOptions,
) -> io::Result<PartitionSection> {
    analyze(file, capacity, opts)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct SliceReader<'a>(&'a [u8]);

    impl PositionalRead for SliceReader<'_> {
        fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
            let start = offset as usize;
            if start >= self.0.len() {
                return Ok(0);
            }
            let n = buf.len().min(self.0.len() - start);
            buf[..n].copy_from_slice(&self.0[start..start + n]);
            Ok(n)
        }
    }

    fn put_gpt_header(img: &mut [u8], lba: u64, alt: u64, entries_lba: u64, entries_crc: u32) {
        let off = (lba * 512) as usize;
        let h = &mut img[off..off + 512];
        h[..8].copy_from_slice(b"EFI PART");
        h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        h[12..16].copy_from_slice(&92u32.to_le_bytes());
        h[24..32].copy_from_slice(&lba.to_le_bytes());
        h[32..40].copy_from_slice(&alt.to_le_bytes());
        h[40..48].copy_from_slice(&34u64.to_le_bytes());
        h[48..56].copy_from_slice(&(lba.saturating_sub(34)).to_le_bytes());
        h[56..72].copy_from_slice(&[0x11; 16]);
        h[72..80].copy_from_slice(&entries_lba.to_le_bytes());
        h[80..84].copy_from_slice(&128u32.to_le_bytes());
        h[84..88].copy_from_slice(&128u32.to_le_bytes());
        h[88..92].copy_from_slice(&entries_crc.to_le_bytes());
        h[16..20].fill(0);
        let crc = crc32(&h[..92]);
        h[16..20].copy_from_slice(&crc.to_le_bytes());
    }

    fn build_disk() -> Vec<u8> {
        let sectors = 8192u64;
        let mut img = vec![0u8; (sectors * 512) as usize];
        // MBR with a protective entry.
        img[446 + 4] = 0xEE;
        img[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
        img[446 + 12..446 + 16].copy_from_slice(&(sectors as u32 - 1).to_le_bytes());
        img[510] = 0x55;
        img[511] = 0xAA;
        // One GPT entry: basic data, LBA 2048..4095.
        let e = 1024usize; // LBA 2
        img[e..e + 16].copy_from_slice(&[
            0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26,
            0x99, 0xC7,
        ]);
        img[e + 16..e + 32].copy_from_slice(&[0x22; 16]);
        img[e + 32..e + 40].copy_from_slice(&2048u64.to_le_bytes());
        img[e + 40..e + 48].copy_from_slice(&4095u64.to_le_bytes());
        let name: Vec<u8> = "Test"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        img[e + 56..e + 56 + name.len()].copy_from_slice(&name);
        let entries_crc = crc32(&img[1024..1024 + 128 * 128]);
        put_gpt_header(&mut img, 1, sectors - 1, 2, entries_crc);
        // Backup entry array at LBA sectors-33, same contents as the primary.
        let backup_off = ((sectors - 33) * 512) as usize;
        let primary_arr = img[1024..1024 + 128 * 128].to_vec();
        img[backup_off..backup_off + primary_arr.len()].copy_from_slice(&primary_arr);
        put_gpt_header(&mut img, sectors - 1, 1, sectors - 33, entries_crc);
        // NTFS boot sector inside the declared partition, and an ext
        // superblock in unallocated space.
        img[2048 * 512 + 3..2048 * 512 + 11].copy_from_slice(b"NTFS    ");
        let ext = 5000 * 512;
        img[ext..ext + 4].copy_from_slice(&1024u32.to_le_bytes()); // s_inodes_count
        img[ext + 4..ext + 8].copy_from_slice(&4096u32.to_le_bytes()); // s_blocks_count
        img[ext + 24..ext + 28].copy_from_slice(&2u32.to_le_bytes()); // s_log_block_size
        img[ext + 1080..ext + 1082].copy_from_slice(&[0x53, 0xEF]);
        img
    }

    #[test]
    fn bare_short_magic_does_not_become_an_ext_candidate() {
        let mut img = build_disk();
        // Remove the plausibility fields but keep the 2-byte 0x53EF magic at
        // a sector boundary: this is what a random coincidence looks like.
        let ext = 5000 * 512;
        img[ext..ext + 8].fill(0);
        img[ext + 24..ext + 28].fill(0);
        let r = SliceReader(&img);
        let s = analyze(&r, img.len() as u64, &PartitionOptions::default()).unwrap();
        assert!(!s
            .recovered_candidates
            .iter()
            .any(|c| c.type_name == "ext2/3/4"));
    }

    #[test]
    fn malformed_gpt_entry_geometry_does_not_panic() {
        let mut img = build_disk();
        // Set entry_size = 0 and num_entries = u32::MAX in a CRC-valid header.
        let h = &mut img[512..1024];
        h[80..84].copy_from_slice(&u32::MAX.to_le_bytes());
        h[84..88].copy_from_slice(&0u32.to_le_bytes());
        h[16..20].fill(0);
        let crc = crc32(&h[..92]);
        h[16..20].copy_from_slice(&crc.to_le_bytes());
        let r = SliceReader(&img);
        let s = analyze(&r, img.len() as u64, &PartitionOptions::default()).unwrap();
        // Falls back to the valid backup table instead of crashing, and the
        // implausible geometry is reported instead of being silently ignored.
        assert_eq!(s.scheme.as_deref(), Some("gpt"));
        assert_eq!(s.entries.len(), 1);
        assert!(s
            .issues
            .iter()
            .any(|i| i.code == "GPT_ENTRY_GEOMETRY_IMPLAUSIBLE"));
    }

    #[test]
    fn gpt_entry_covering_the_whole_lba_space_does_not_overflow() {
        let mut img = build_disk();
        // Entry 0 now starts at LBA 0 and ends at u64::MAX. Recompute both
        // entry-array CRCs and both header CRCs.
        let e = 1024usize;
        img[e + 32..e + 40].copy_from_slice(&0u64.to_le_bytes());
        img[e + 40..e + 48].copy_from_slice(&u64::MAX.to_le_bytes());
        let entries_crc = crc32(&img[1024..1024 + 128 * 128]);
        let sectors = (img.len() / 512) as u64;
        put_gpt_header(&mut img, 1, sectors - 1, 2, entries_crc);
        let backup_off = ((sectors - 33) * 512) as usize;
        let primary_arr = img[1024..1024 + 128 * 128].to_vec();
        img[backup_off..backup_off + primary_arr.len()].copy_from_slice(&primary_arr);
        put_gpt_header(&mut img, sectors - 1, 1, sectors - 33, entries_crc);

        let r = SliceReader(&img);
        let s = analyze(&r, img.len() as u64, &PartitionOptions::default()).unwrap();
        assert_eq!(s.scheme.as_deref(), Some("gpt"));
        assert_eq!(s.entries.len(), 1);
        assert_eq!(s.entries[0].start_lba, 0);
        assert_eq!(s.entries[0].sector_count, u64::MAX);
        assert!(s
            .issues
            .iter()
            .any(|i| i.code == "PARTITION_BEYOND_DEVICE_END"));
    }

    #[test]
    fn entry_past_device_end_is_reported() {
        // MBR-only disk whose single entry claims far too many sectors for
        // the 1 MiB image.
        let mut small = vec![0u8; 1024 * 1024];
        small[446 + 4] = 0x07;
        small[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
        small[446 + 12..446 + 16].copy_from_slice(&(1u32 << 20).to_le_bytes());
        small[510] = 0x55;
        small[511] = 0xAA;
        let r = SliceReader(&small);
        let s = analyze(&r, small.len() as u64, &PartitionOptions::default()).unwrap();
        assert!(s
            .issues
            .iter()
            .any(|i| i.code == "PARTITION_BEYOND_DEVICE_END"));
    }

    #[test]
    fn parses_gpt_and_detects_lost_ext_partition() {
        let img = build_disk();
        let r = SliceReader(&img);
        let s = analyze(&r, img.len() as u64, &PartitionOptions::default()).unwrap();
        assert_eq!(s.scheme.as_deref(), Some("gpt"));
        assert!(s.protective_mbr);
        assert_eq!(s.entries.len(), 1);
        assert_eq!(s.entries[0].type_name, "Microsoft basic data");
        assert_eq!(s.entries[0].gpt_name.as_deref(), Some("Test"));
        assert_eq!(s.entries[0].start_lba, 2048);
        assert_eq!(s.primary_table_valid, Some(true));
        assert!(s
            .recovered_candidates
            .iter()
            .any(|c| c.type_name == "ext2/3/4" && c.start_lba == 5000));
        // The NTFS signature is inside a declared partition, so it must not
        // be reported as a lost-partition candidate.
        assert!(!s.recovered_candidates.iter().any(|c| c.type_name == "NTFS"));
    }

    #[test]
    fn corrupted_primary_header_falls_back_to_backup() {
        let mut img = build_disk();
        img[512 + 16] ^= 0xFF; // break the primary header CRC
        let r = SliceReader(&img);
        let s = analyze(&r, img.len() as u64, &PartitionOptions::default()).unwrap();
        assert_eq!(s.primary_table_valid, Some(false));
        assert_eq!(s.backup_table_valid, Some(true));
        assert_eq!(s.scheme.as_deref(), Some("gpt"));
        assert_eq!(s.entries.len(), 1);
        assert!(s
            .issues
            .iter()
            .any(|i| i.code == "GPT_PRIMARY_DAMAGED_BACKUP_USED"));
    }

    #[test]
    fn crc32_matches_known_vector() {
        // CRC-32 of "123456789" is 0xCBF43926.
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }
}
