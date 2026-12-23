//! One-pass streamed media scan.
//!
//! A single read pass over the planned byte range computes, from the same
//! bytes: the whole-range SHA-256 (only when every byte was read), a
//! readable-ranges SHA-256, per-block manifest hashes, sector counters, and
//! signature detection. The device is never read twice to produce a scan
//! plus a manifest.
//!
//! Read failures follow a controlled policy: retry the segment, then fall
//! back to smaller (`fallback_unit`) reads. Bytes that still cannot be read
//! are recorded as exact [`UnreadableRange`]s with attempt counts and the
//! final error. No placeholder bytes are ever substituted, and a digest
//! over only the readable bytes is never presented as a whole-device
//! digest: when any byte is unreadable, `device_sha256` is `None` and
//! `status` is `Partial`.

use crate::media::diff::{BlockEntry, Manifest};
use crate::media::PositionalRead;
use crate::model::{Anomaly, CollectionStatus, MediaSection, Severity, UnreadableRange};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

/// Upper bound on the streamed read buffer. A library caller cannot force an
/// unbounded allocation through `chunk_size`.
pub const MAX_SCAN_CHUNK: u64 = 64 * 1024 * 1024;

fn effective_chunk(config: &MediaScanConfig) -> u64 {
    config.chunk_size.clamp(1, MAX_SCAN_CHUNK)
}

/// Tunables for a media scan / one-pass manifest build.
#[derive(Debug, Clone)]
pub struct MediaScanConfig {
    /// Streamed read segment size in bytes. Segments never cross a
    /// manifest block boundary, so a segment may be shortened to the
    /// remaining bytes of the current block.
    pub chunk_size: u64,
    /// Manifest block size in bytes.
    pub block_size: u64,
    /// Additional whole-segment attempts after the first failure, before
    /// falling back to smaller reads.
    pub max_retries: u32,
    /// Smallest read unit used by the bad-sector fallback. Should match the
    /// device logical sector size when known (reads below the device
    /// sector size may fail on 4Kn devices; those failures are recorded).
    pub fallback_unit: u64,
}

impl Default for MediaScanConfig {
    fn default() -> Self {
        MediaScanConfig {
            chunk_size: 1024 * 1024,
            block_size: crate::media::diff::BLOCK_SIZE,
            max_retries: 2,
            fallback_unit: 512,
        }
    }
}

pub struct ScanResult {
    pub media: MediaSection,
    pub anomalies: Vec<Anomaly>,
}

/// Result of the one-pass scan: media accounting plus, when requested, the
/// block manifest built from the same streamed bytes.
pub struct OnePassResult {
    pub media: MediaSection,
    pub manifest: Option<Manifest>,
    pub anomalies: Vec<Anomaly>,
}

/// Fill `buf` from `offset` as far as possible.
///
/// Returns `(bytes_read, failure)` where `failure` is
/// `Some((error, hit_eof))`. `hit_eof` is true only when the reader
/// returned `Ok(0)` (device ended) before `buf` was full. Bytes before the
/// failure point are valid source bytes already placed into `buf`.
fn fill_segment<R: PositionalRead>(
    reader: &R,
    buf: &mut [u8],
    offset: u64,
) -> (usize, Option<(io::Error, bool)>) {
    let mut total = 0usize;
    while total < buf.len() {
        let current = match offset.checked_add(total as u64) {
            Some(o) => o,
            None => {
                return (
                    total,
                    Some((
                        io::Error::new(io::ErrorKind::InvalidInput, "read offset overflow"),
                        false,
                    )),
                )
            }
        };
        match reader.read_at(&mut buf[total..], current) {
            Ok(0) => {
                return (
                    total,
                    Some((
                        io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            format!(
                                "device ended after {total} bytes at offset {current}, expected {}",
                                buf.len()
                            ),
                        ),
                        true,
                    )),
                )
            }
            Ok(n) => total += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return (total, Some((e, false))),
        }
    }
    (total, None)
}

fn err_text(e: &io::Error) -> String {
    format!("{e} (kind={:?})", e.kind())
}

struct Scanner<'a> {
    config: &'a MediaScanConfig,
    want_manifest: bool,
    capacity: u64,
    started: Instant,

    // Read buffer is kept outside `Scanner` inside the scan loop so each
    // segment can be fed as a borrowed slice without cloning 1 MiB per chunk.
    // Whole-range hashing stays valid only while a contiguous prefix from
    // offset 0 has been read without any gap.
    complete_hasher: Sha256,
    complete_prefix_ok: bool,
    // Hash over every successfully read byte, in offset order. Clearly not
    // a whole-device digest when the scan is partial.
    read_ranges_hasher: Sha256,
    bytes_read: u64,
    bytes_failed: u64,
    sectors: u64,
    nonzero: u64,
    unreadable: Vec<UnreadableRange>,

    signal_buf: Vec<u8>,
    prefix_intact: bool,

    // Current manifest block. Invariant: block_start <= block_cursor <=
    // block_end, and every byte in [block_start, block_cursor) has been
    // accounted exactly once (read into block_hasher, or failed).
    block_index: u64,
    block_start: u64,
    block_cursor: u64,
    block_hasher: Sha256,
    block_bytes_read: u64,
    block_failed: bool,
    block_nonzero: bool,
    entries: Vec<BlockEntry>,
}

impl<'a> Scanner<'a> {
    fn new(config: &'a MediaScanConfig, want_manifest: bool, capacity: u64) -> Self {
        Scanner {
            config,
            want_manifest,
            capacity,
            started: Instant::now(),
            complete_hasher: Sha256::new(),
            complete_prefix_ok: true,
            read_ranges_hasher: Sha256::new(),
            bytes_read: 0,
            bytes_failed: 0,
            sectors: 0,
            nonzero: 0,
            unreadable: Vec::new(),
            signal_buf: Vec::new(),
            prefix_intact: true,
            block_index: 0,
            block_start: 0,
            block_cursor: 0,
            block_hasher: Sha256::new(),
            block_bytes_read: 0,
            block_failed: false,
            block_nonzero: false,
            entries: Vec::new(),
        }
    }

    fn block_size(&self) -> u64 {
        self.config.block_size.max(1)
    }

    fn block_end(&self) -> u64 {
        let end = self.block_start.saturating_add(self.block_size());
        if self.capacity > 0 {
            end.min(self.capacity)
        } else {
            end
        }
    }

    /// Feed successfully read bytes starting at absolute `start`. The range
    /// must lie inside the current block (segments are aligned so), start
    /// exactly at `block_cursor`, and follow all previous accounting.
    fn feed(&mut self, bytes: &[u8], start: u64) {
        if bytes.is_empty() {
            return;
        }
        debug_assert_eq!(start, self.block_cursor, "feed out of order");
        if self.complete_prefix_ok && start == self.bytes_read {
            self.complete_hasher.update(bytes);
        } else {
            self.complete_prefix_ok = false;
        }
        self.read_ranges_hasher.update(bytes);
        self.bytes_read += bytes.len() as u64;

        // Sector accounting over 512-byte sectors fully contained in this
        // read. With sector-aligned reads (the default) every sector is
        // counted exactly once; a sector straddling an unreadable gap is
        // not counted as scanned.
        let skip = ((512 - (start % 512)) % 512) as usize;
        if skip < bytes.len() {
            let (sectors, _) = bytes[skip..].as_chunks::<512>();
            for sec in sectors {
                self.sectors += 1;
                if sec.iter().any(|&b| b != 0) {
                    self.nonzero += 1;
                }
            }
        }

        if self.prefix_intact && start == self.signal_buf.len() as u64 {
            let take = (4096usize.saturating_sub(self.signal_buf.len())).min(bytes.len());
            self.signal_buf.extend_from_slice(&bytes[..take]);
        } else if (self.signal_buf.len() as u64) < 4096 {
            self.prefix_intact = false;
        }

        if bytes.iter().any(|&b| b != 0) {
            self.block_nonzero = true;
        }
        self.block_hasher.update(bytes);
        self.block_bytes_read += bytes.len() as u64;
        self.block_cursor += bytes.len() as u64;
        if self.block_cursor >= self.block_end() {
            self.finalize_block();
        }
    }

    /// Record an unreadable range `[start, end)` inside the current block,
    /// or (for EOF truncation) from the current block to `capacity`.
    fn note_unreadable(&mut self, start: u64, end: u64, attempts: u32, error: Option<String>) {
        if end <= start {
            return;
        }
        debug_assert!(
            start >= self.block_start,
            "unreadable range before current block"
        );
        self.bytes_failed = self.bytes_failed.saturating_add(end - start);
        self.complete_prefix_ok = false;
        self.prefix_intact = false;
        self.block_failed = true;
        if end <= self.block_end() {
            self.block_cursor = end.max(self.block_cursor);
            if self.block_cursor >= self.block_end() {
                self.finalize_block();
            }
        }
        // For an EOF truncation range extending past this block, the caller
        // invokes `finalize_remaining_blocks_failed`, which marks every
        // remaining block failed. `block_cursor` is left at `end` here and
        // reset by finalization.
        match self.unreadable.last_mut() {
            Some(last) if last.end == start => {
                last.end = end;
                last.attempts += attempts;
                last.error = error;
            }
            _ => self.unreadable.push(UnreadableRange {
                start,
                end,
                attempts,
                error,
                substituted: false,
            }),
        }
    }

    fn finalize_block(&mut self) {
        if self.want_manifest {
            self.entries.push(BlockEntry {
                index: self.block_index,
                sha256: if self.block_failed {
                    String::new()
                } else {
                    let hasher = std::mem::replace(&mut self.block_hasher, Sha256::new());
                    format!("{:x}", hasher.finalize())
                },
                nonzero: !self.block_failed && self.block_nonzero,
                readable: !self.block_failed,
                bytes_read: self.block_bytes_read,
            });
        } else {
            self.block_hasher = Sha256::new();
        }
        self.block_index += 1;
        self.block_start = self.block_start.saturating_add(self.block_size());
        self.block_cursor = self.block_start;
        self.block_bytes_read = 0;
        self.block_failed = false;
        self.block_nonzero = false;
    }

    /// Finalize the current (partially read, already marked failed) block
    /// and every remaining block up to capacity as unreadable.
    fn finalize_remaining_blocks_failed(&mut self) {
        while self.block_start < self.capacity {
            self.block_failed = true;
            self.finalize_block();
        }
    }

    fn finish(mut self, serial: &str, started_utc: chrono::DateTime<chrono::Utc>) -> OnePassResult {
        // Normal completion: emit the final partial block, if any.
        while self.block_start < self.capacity {
            self.finalize_block();
        }
        let complete = self.unreadable.is_empty() && self.bytes_read == self.capacity;
        let media = MediaSection {
            bytes_scanned: self.bytes_read,
            total_bytes: self.capacity,
            range_start_bytes: 0,
            algorithm: "SHA-256".into(),
            chunk_size_bytes: effective_chunk(self.config),
            sectors_scanned: self.sectors,
            nonzero_sectors: self.nonzero,
            read_errors: self.unreadable.len() as u64,
            bytes_failed: self.bytes_failed,
            unreadable_ranges: self.unreadable.clone(),
            status: if complete {
                CollectionStatus::Collected
            } else if self.bytes_read > 0 {
                CollectionStatus::Partial
            } else {
                CollectionStatus::Unavailable
            },
            complete,
            device_sha256: if complete {
                Some(format!("{:x}", self.complete_hasher.clone().finalize()))
            } else {
                None
            },
            read_ranges_sha256: if self.bytes_read > 0 {
                Some(format!("{:x}", self.read_ranges_hasher.clone().finalize()))
            } else {
                None
            },
            duration_ms: self.started.elapsed().as_millis() as u64,
            started_utc: Some(started_utc),
            finished_utc: Some(chrono::Utc::now()),
            residual_signatures: {
                let mut sig = Vec::new();
                detect_signatures(&self.signal_buf, &mut sig);
                sig
            },
            manifest_path: None,
        };
        let anomalies = residual_anomaly(&media);
        let manifest = if self.want_manifest {
            Some(Manifest {
                device_serial: serial.to_string(),
                scan_utc: started_utc.to_string(),
                block_size: self.block_size(),
                entries: std::mem::take(&mut self.entries),
                complete,
                unreadable_ranges: self.unreadable.clone(),
                total_bytes: self.capacity,
            })
        } else {
            None
        };
        OnePassResult {
            media,
            manifest,
            anomalies,
        }
    }
}

fn residual_anomaly(media: &MediaSection) -> Vec<Anomaly> {
    let mut anomalies = Vec::new();
    if !media.residual_signatures.is_empty()
        && media.sectors_scanned > 0
        && media.nonzero_sectors < media.sectors_scanned / 100
    {
        anomalies.push(Anomaly::with_evidence(
            "RESIDUAL_SIGNATURE_ON_NEAR_BLANK_MEDIA",
            Severity::Medium,
            format!(
                "Signatures {:?} found but only {} of {} sectors are nonzero.",
                media.residual_signatures, media.nonzero_sectors, media.sectors_scanned
            ),
            "media scan of offset 0 (first successfully read prefix)",
            "medium",
            vec![
                "A freshly partitioned or formatted image retains boot/filesystem signatures while most sectors are zero".into(),
                "Signature bytes inside otherwise erased space left by partitioning tools".into(),
            ],
            vec![
                "Residual signatures alone do not prove prior user data existed".into(),
                "Sectors inside unreadable ranges were not assessed".into(),
            ],
        ));
    }
    anomalies
}

/// One-pass scan of `capacity` bytes from offset 0 with an abstract reader.
/// `progress(processed, total)` is called after each segment, where
/// `processed` is the scan position (read plus unreadable bytes accounted).
pub fn scan_reader_one_pass<R: PositionalRead>(
    reader: &R,
    capacity: u64,
    config: &MediaScanConfig,
    want_manifest: bool,
    serial: &str,
    progress: &mut dyn FnMut(u64, u64),
) -> OnePassResult {
    scan_reader_one_pass_cancellable(
        reader, capacity, config, want_manifest, serial, progress, None,
    )
}

/// Like [`scan_reader_one_pass`], but stops between read segments (and before
/// each retry attempt) once `cancel` becomes true. In that case the returned
/// result is only partial work and must not be reported as a completed scan.
pub fn scan_reader_one_pass_cancellable<R: PositionalRead>(
    reader: &R,
    capacity: u64,
    config: &MediaScanConfig,
    want_manifest: bool,
    serial: &str,
    progress: &mut dyn FnMut(u64, u64),
    cancel: Option<&AtomicBool>,
) -> OnePassResult {
    let is_cancelled = || cancel.map(|c| c.load(Ordering::Relaxed)).unwrap_or(false);
    let started_utc = chrono::Utc::now();
    let chunk = effective_chunk(config);
    let mut buf = vec![0u8; chunk as usize];
    let mut sc = Scanner::new(config, want_manifest, capacity);
    progress(0, capacity);

    // Fallback reads are never larger than a streamed segment.
    let unit = config.fallback_unit.clamp(1, chunk);
    let block_size = config.block_size.max(1);
    let mut offset: u64 = 0;

    'segments: while offset < capacity {
        if is_cancelled() {
            break;
        }
        // Segments never cross a manifest block boundary.
        let next_block = ((offset / block_size) + 1).saturating_mul(block_size);
        let segment_end = offset.saturating_add(chunk).min(next_block).min(capacity);
        let want = (segment_end - offset) as usize;

        // First attempt plus controlled retries of the whole segment.
        let mut attempts: u32 = 0;
        let mut filled = 0usize;
        let mut failure: Option<(io::Error, bool)> = None;
        for _ in 0..=config.max_retries {
            if is_cancelled() {
                break 'segments;
            }
            attempts += 1;
            let (n, f) = fill_segment(reader, &mut buf[..want], offset);
            filled = n;
            failure = f;
            if failure.is_none() {
                break;
            }
        }

        let Some((error, hit_eof)) = failure else {
            sc.feed(&buf[..want], offset);
            offset = segment_end;
            progress(offset, capacity);
            continue;
        };
        let error_text = err_text(&error);

        // Bytes read before the failure in the last fill are real source
        // bytes: feed that prefix, then handle the remainder.
        if filled > 0 {
            sc.feed(&buf[..filled], offset);
            offset += filled as u64;
        }

        if hit_eof {
            // Device ended before the planned range did. Everything from
            // here to capacity is unreadable because the reader reports no
            // more data; record one exact range and stop.
            sc.note_unreadable(offset, capacity, attempts, Some(error_text));
            sc.finalize_remaining_blocks_failed();
            progress(capacity, capacity);
            break;
        }

        // Fallback: smaller reads over the remainder of the segment, one
        // extra attempt per unit.
        let mut truncated = false;
        while offset < segment_end {
            if is_cancelled() {
                break 'segments;
            }
            let unit_end = offset.saturating_add(unit).min(segment_end);
            let uwant = (unit_end - offset) as usize;
            let mut unit_attempts: u32 = 0;
            let mut ufilled = 0usize;
            let mut ufailure: Option<(io::Error, bool)> = None;
            for _ in 0..=config.max_retries.min(1) {
                if is_cancelled() {
                    break 'segments;
                }
                unit_attempts += 1;
                let (n, f) = fill_segment(reader, &mut buf[..uwant], offset);
                ufilled = n;
                ufailure = f;
                if ufailure.is_none() {
                    break;
                }
            }
            match ufailure {
                None => {
                    sc.feed(&buf[..uwant], offset);
                    offset = unit_end;
                }
                Some((uerror, ueof)) => {
                    let utext = err_text(&uerror);
                    if ueof {
                        if ufilled > 0 {
                            sc.feed(&buf[..ufilled], offset);
                            offset += ufilled as u64;
                        }
                        sc.note_unreadable(offset, capacity, unit_attempts, Some(utext));
                        sc.finalize_remaining_blocks_failed();
                        truncated = true;
                        break;
                    }
                    // Give up on this unit. Any partial fill is deliberately
                    // discarded: the unit as a whole is unreadable, and
                    // accounting stale buffer content as source bytes would
                    // fabricate evidence.
                    sc.note_unreadable(offset, unit_end, unit_attempts, Some(utext));
                    offset = unit_end;
                }
            }
        }
        if truncated {
            progress(capacity, capacity);
            break;
        }
        progress(offset, capacity);
    }

    sc.finish(serial, started_utc)
}

pub fn scan_all(file: &File, capacity_bytes: u64) -> io::Result<ScanResult> {
    let r = scan_one_pass_with_progress(
        file,
        capacity_bytes,
        false,
        &MediaScanConfig::default(),
        &mut |_, _| {},
    );
    Ok(ScanResult {
        media: r.media,
        anomalies: r.anomalies,
    })
}

pub fn scan_all_with_progress(
    file: &File,
    capacity_bytes: u64,
    progress: &mut dyn FnMut(u64, u64),
) -> io::Result<ScanResult> {
    let r = scan_one_pass_with_progress(
        file,
        capacity_bytes,
        false,
        &MediaScanConfig::default(),
        progress,
    );
    Ok(ScanResult {
        media: r.media,
        anomalies: r.anomalies,
    })
}

/// Streamed one-pass scan over a real file/device. When `want_manifest` is
/// set, per-block hashes are computed from the same bytes as the media
/// hashes; the device is read exactly once.
pub fn scan_one_pass_with_progress(
    file: &File,
    capacity_bytes: u64,
    want_manifest: bool,
    config: &MediaScanConfig,
    progress: &mut dyn FnMut(u64, u64),
) -> OnePassResult {
    scan_reader_one_pass(file, capacity_bytes, config, want_manifest, "", progress)
}

/// One-pass scan with a serial for the generated manifest.
pub fn scan_one_pass(
    file: &File,
    capacity_bytes: u64,
    want_manifest: bool,
    config: &MediaScanConfig,
    serial: &str,
) -> OnePassResult {
    scan_reader_one_pass(
        file,
        capacity_bytes,
        config,
        want_manifest,
        serial,
        &mut |_, _| {},
    )
}

/// Inspect prefix bytes read contiguously from offset 0 for boot /
/// filesystem signatures. Indices equal absolute byte offsets.
fn detect_signatures(buf: &[u8], out: &mut Vec<String>) {
    if buf.len() >= 512 && buf[510] == 0x55 && buf[511] == 0xAA {
        out.push("MBR boot signature at LBA 0".into());
    }
    if buf.len() >= 520 && &buf[512..520] == b"EFI PART" {
        out.push("GPT primary header at LBA 1".into());
    }
    if buf.len() >= 1082 {
        let magic = u16::from_le_bytes([buf[1080], buf[1081]]);
        if magic == 0xEF53 {
            out.push("ext superblock at offset 1024".into());
        }
    }
}
