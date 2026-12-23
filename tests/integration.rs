#[test]
fn identify_ata_serial_parse_does_not_panic() {
    let raw = [0u8; 512];
    let id = diskprobe::identify::ata::parse(&raw);
    assert!(id.model.is_none());
    assert!(id.serial.is_none());
}

#[test]
fn farm_unavailable_note_is_set() {
    let f = diskprobe::logs::farm::unavailable("no log");
    assert!(!f.available);
    assert!(f.note.contains("no log"));
}

#[test]
fn farm_all_zero_page_is_unavailable() {
    let f = diskprobe::logs::farm::parse_page1(&[0u8; 512]);
    assert!(!f.available);
}

#[test]
fn farm_page_one_stays_unavailable_when_only_later_pages_have_data() {
    let mut pages = [0u8; 1024];
    pages[512] = 1;
    let f = diskprobe::logs::farm::parse_page1(&pages);
    assert!(!f.available);
}

#[test]
fn farm_parser_retains_all_pages_but_parses_page_one() {
    let mut pages = [0u8; 1024];
    pages[16..24].copy_from_slice(b"SN123456");
    pages[512] = 1;

    let f = diskprobe::logs::farm::parse_page1(&pages);
    assert!(f.available);
    assert_eq!(f.serial.as_deref(), Some("SN123456"));
    assert_eq!(f.raw_pages_read.len(), pages.len());
}

#[test]
fn hidden_area_detects_hpa_when_native_exceeds_addressable() {
    let h = diskprobe::hidden_area::evaluate(Some(1000), Some(1200), None);
    assert!(h.hpa_suspected);
    assert_eq!(h.hidden_sectors, Some(200));
}

#[test]
fn nvme_global_data_erased_bit() {
    let mut log = [0u8; 512];
    log[0] = 0x00;
    log[1] = 0x01;
    assert_eq!(
        diskprobe::logs::nvme_logs::global_data_erased(&log),
        Some(true)
    );
    let log2 = [0u8; 512];
    assert_eq!(
        diskprobe::logs::nvme_logs::global_data_erased(&log2),
        Some(false)
    );
}

#[test]
fn supported_pages_parsing() {
    // NVMe LID 0x00 is 256 4-byte LE descriptors; bit 0 (LSUPP) marks support.
    let mut buf = [0u8; 1024];
    for lid in [1usize, 2, 9] {
        buf[lid * 4..lid * 4 + 4].copy_from_slice(&0x0000_0001u32.to_le_bytes());
    }
    let lids = diskprobe::logs::nvme_logs::parse_supported_pages(&buf);
    assert!(lids.contains(&1));
    assert!(lids.contains(&2));
    assert!(lids.contains(&9));
}

#[test]
fn supported_pages_ignores_bits_beyond_lid_range() {
    let mut buf = vec![0u8; 2048];
    buf[4] = 0x01; // LID 1: LSUPP bit set
    buf[20] = 0x02; // LID 5: bit 1 set, not LSUPP
    buf[1200] = 0xFF; // beyond 256*4 = 1024 bytes, must be ignored
    let lids = diskprobe::logs::nvme_logs::parse_supported_pages(&buf);
    assert_eq!(lids, vec![1]);
}

fn set_word(raw: &mut [u8; 512], idx: usize, val: u16) {
    raw[idx * 2] = (val & 0xff) as u8;
    raw[idx * 2 + 1] = (val >> 8) as u8;
}

#[test]
fn ata_capacity_is_count_of_lbas_lba48() {
    let mut raw = [0u8; 512];
    set_word(&mut raw, 83, 0x0400); // LBA48 supported
    set_word(&mut raw, 100, 1000); // max LBA = 1000
    let id = diskprobe::identify::ata::parse(&raw);
    assert_eq!(id.capacity_lba, Some(1001));
    assert_eq!(diskprobe::identify::ata::addressable_lba(&raw), Some(1000));
}

#[test]
fn ata_capacity_falls_back_to_28_bit() {
    let mut raw = [0u8; 512];
    set_word(&mut raw, 83, 0); // no LBA48
    set_word(&mut raw, 60, 500);
    let id = diskprobe::identify::ata::parse(&raw);
    assert_eq!(id.capacity_lba, Some(501));
    assert_eq!(diskprobe::identify::ata::addressable_lba(&raw), Some(500));
}

#[test]
fn ata_sector_size_respects_word_106_and_extended_size_words() {
    let mut raw = [0u8; 512];
    set_word(&mut raw, 106, 0x5000); // valid word, logical sector size is extended
    set_word(&mut raw, 117, 2048); // 2048 words = 4096 bytes
    let id = diskprobe::identify::ata::parse(&raw);
    assert_eq!(id.logical_sector_size, Some(4096));

    set_word(&mut raw, 106, 0x6000); // valid word, multiple logical sectors per physical
    let id = diskprobe::identify::ata::parse(&raw);
    assert_eq!(id.logical_sector_size, Some(512));

    set_word(&mut raw, 106, 0x1000); // invalid word 106 validity bits
    let id = diskprobe::identify::ata::parse(&raw);
    assert_eq!(id.logical_sector_size, None);
}

fn be(index: u64, sha: &str) -> diskprobe::media::diff::BlockEntry {
    diskprobe::media::diff::BlockEntry::readable_entry(
        index,
        sha.to_string(),
        true,
        diskprobe::media::diff::BLOCK_SIZE,
    )
}

fn manifest(
    serial: &str,
    utc: &str,
    block_size: u64,
    entries: Vec<diskprobe::media::diff::BlockEntry>,
) -> diskprobe::media::diff::Manifest {
    diskprobe::media::diff::Manifest {
        device_serial: serial.to_string(),
        scan_utc: utc.to_string(),
        block_size,
        entries,
        complete: true,
        unreadable_ranges: Vec::new(),
        total_bytes: 0,
    }
}

#[test]
fn manifest_diff_is_block_granular() {
    use diskprobe::media::diff::{diff, BLOCK_SIZE};

    let old = manifest("x", "t0", BLOCK_SIZE, vec![be(0, "a"), be(1, "b")]);
    let new = manifest(
        "x",
        "t1",
        BLOCK_SIZE,
        vec![be(0, "a"), be(1, "c"), be(2, "d")],
    );

    let d = diff(&old, &new);
    assert_eq!(d.changed_blocks, vec![1, 2]);
    assert_eq!(d.unchanged_blocks, 1);
    assert_eq!(d.added_blocks, 1);
    assert_eq!(d.removed_blocks, 0);
    assert_eq!(d.changed_bytes, 2 * BLOCK_SIZE);
}

#[test]
fn manifest_diff_counts_removed_blocks() {
    use diskprobe::media::diff::{diff, BLOCK_SIZE};

    let old = manifest(
        "x",
        "t0",
        BLOCK_SIZE,
        vec![be(0, "a"), be(1, "b"), be(2, "c")],
    );
    let new = manifest("x", "t1", BLOCK_SIZE, vec![be(0, "a"), be(1, "b")]);
    let d = diff(&old, &new);
    assert!(d.changed_blocks.is_empty());
    assert_eq!(d.unchanged_blocks, 2);
    assert_eq!(d.added_blocks, 0);
    assert_eq!(d.removed_blocks, 1);
    assert_eq!(d.changed_bytes, 0);
}

#[test]
fn manifest_diff_rejects_different_block_sizes() {
    use diskprobe::media::diff::diff;

    let old = manifest("x", "t0", 512, vec![be(0, "same")]);
    let new = manifest("x", "t1", 1024, vec![be(0, "same")]);

    let report = diff(&old, &new);
    assert!(!report.compatible);
    assert!(report.compatibility_note.is_some());
    assert!(report.changed_blocks.is_empty());
}

#[test]
fn manifest_diff_rejects_duplicate_block_indexes() {
    use diskprobe::media::diff::{diff, BLOCK_SIZE};

    let old = manifest("x", "t0", BLOCK_SIZE, vec![be(0, "a"), be(0, "b")]);
    let new = manifest("x", "t1", BLOCK_SIZE, Vec::new());

    let report = diff(&old, &new);
    assert!(!report.compatible);
    assert!(matches!(
        report.compatibility_note.as_deref(),
        Some(note) if note.contains("duplicate")
    ));
}

#[test]
fn smart_unread_log_status_is_unknown_not_absent() {
    let smart = diskprobe::logs::smart::parse_smart_data(&[0; 512], None);
    assert_eq!(smart.self_test_log_present, None);
    assert_eq!(smart.error_log_present, None);
}

fn unique_temp_file(tag: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "diskprobe_{tag}_{}_{nanos}.bin",
        std::process::id()
    ))
}

#[test]
fn media_scan_detects_signatures_and_reports_progress() {
    use std::io::{Seek, SeekFrom, Write};

    let path = unique_temp_file("scan");
    let cap = 2 * 1024 * 1024u64;
    {
        let mut f = std::fs::File::create(&path).unwrap();
        f.set_len(cap).unwrap();
        f.seek(SeekFrom::Start(510)).unwrap();
        f.write_all(&[0x55, 0xAA]).unwrap();
        f.seek(SeekFrom::Start(1080)).unwrap();
        f.write_all(&0xEF53u16.to_le_bytes()).unwrap();
    }
    let file = std::fs::File::open(&path).unwrap();
    let mut events: Vec<(u64, u64)> = Vec::new();
    let res = diskprobe::media::scan::scan_all_with_progress(&file, cap, &mut |done, total| {
        events.push((done, total))
    })
    .unwrap();
    let _ = std::fs::remove_file(&path);

    assert_eq!(res.media.bytes_scanned, cap);
    assert_eq!(res.media.sectors_scanned, cap / 512);
    assert_eq!(res.media.read_errors, 0);
    assert!(res.media.is_complete());
    assert!(res.media.device_sha256.is_some());
    assert_eq!(
        res.media.read_ranges_sha256, res.media.device_sha256,
        "on a complete scan both digests describe the same bytes"
    );
    assert!(res
        .media
        .residual_signatures
        .iter()
        .any(|s| s.contains("MBR")));
    assert!(res
        .media
        .residual_signatures
        .iter()
        .any(|s| s.contains("ext superblock")));
    assert_eq!(res.anomalies.len(), 1);
    assert_eq!(
        res.anomalies[0].code,
        "RESIDUAL_SIGNATURE_ON_NEAR_BLANK_MEDIA"
    );
    assert_eq!(events.first().copied(), Some((0, cap)));
    assert_eq!(events.last().copied(), Some((cap, cap)));
}

#[test]
fn media_scan_records_eof_beyond_capacity_as_unreadable_range() {
    // P0: capacity beyond EOF must not abort into silence nor produce a
    // whole-device digest. The unreadable tail is recorded exactly.
    let path = unique_temp_file("short_scan");
    {
        let f = std::fs::File::create(&path).unwrap();
        f.set_len(512).unwrap();
    }
    let file = std::fs::File::open(&path).unwrap();
    let res = diskprobe::media::scan::scan_all(&file, 1024).unwrap();
    assert!(
        res.media.device_sha256.is_none(),
        "partial scan must have no whole-device digest"
    );
    assert!(!res.media.is_complete());
    assert_eq!(res.media.bytes_scanned, 512);
    assert_eq!(res.media.bytes_failed, 512);
    assert_eq!(res.media.unreadable_ranges.len(), 1);
    assert_eq!(res.media.unreadable_ranges[0].start, 512);
    assert_eq!(res.media.unreadable_ranges[0].end, 1024);

    let m = diskprobe::media::diff::build_manifest(&file, 1024, "SN-TEST").unwrap();
    assert!(!m.complete);
    assert_eq!(m.entries.len(), 1);
    assert!(!m.entries[0].readable);
    assert!(m.entries[0].sha256.is_empty());
    let _ = std::fs::remove_file(&path);
}

#[test]
fn manifest_build_is_block_granular_and_progresses() {
    use diskprobe::media::diff::{build_manifest_with_progress, BLOCK_SIZE};
    use std::io::{Seek, SeekFrom, Write};

    let path = unique_temp_file("manifest");
    let cap = 2 * BLOCK_SIZE + BLOCK_SIZE / 2;
    {
        let mut f = std::fs::File::create(&path).unwrap();
        f.set_len(cap).unwrap();
        for block in 0..3u64 {
            f.seek(SeekFrom::Start(block * BLOCK_SIZE)).unwrap();
            f.write_all(&[0xA5]).unwrap();
        }
    }
    let file = std::fs::File::open(&path).unwrap();
    let mut events: Vec<(u64, u64)> = Vec::new();
    let m = build_manifest_with_progress(&file, cap, "SN-TEST", &mut |done, total| {
        events.push((done, total))
    })
    .unwrap();
    let _ = std::fs::remove_file(&path);

    assert_eq!(m.device_serial, "SN-TEST");
    assert_eq!(m.block_size, BLOCK_SIZE);
    assert_eq!(m.entries.len(), 3);
    assert_eq!(
        m.entries.iter().map(|e| e.index).collect::<Vec<_>>(),
        vec![0, 1, 2]
    );
    assert!(m.entries.iter().all(|e| e.nonzero));
    assert_eq!(events.first().copied(), Some((0, cap)));
    assert_eq!(events.last().copied(), Some((cap, cap)));
}

// ---------------------------------------------------------------------------
// Fault-injection media scan tests (P0/P1/P2). No real devices are touched:
// failures are injected through the PositionalRead trait.
// ---------------------------------------------------------------------------

use diskprobe::media::scan::{scan_reader_one_pass, MediaScanConfig};
use diskprobe::media::PositionalRead;
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::collections::HashMap;
use std::io;

struct FaultyReader {
    data: Vec<u8>,
    /// Always-failing byte ranges (matched by read start offset).
    fail_ranges: Vec<(u64, u64)>,
    /// Remaining transient failures per read-start offset.
    transient: RefCell<HashMap<u64, u32>>,
    /// Cap on bytes returned per read_at call (short-read simulation).
    max_per_call: usize,
}

impl FaultyReader {
    fn new(data: Vec<u8>) -> Self {
        FaultyReader {
            data,
            fail_ranges: Vec::new(),
            transient: RefCell::new(HashMap::new()),
            max_per_call: usize::MAX,
        }
    }
    fn failing(data: Vec<u8>, ranges: &[(u64, u64)]) -> Self {
        let mut r = Self::new(data);
        r.fail_ranges = ranges.to_vec();
        r
    }
}

impl PositionalRead for FaultyReader {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        if offset >= self.data.len() as u64 {
            return Ok(0);
        }
        let mut t = self.transient.borrow_mut();
        if let Some(remaining) = t.get_mut(&offset) {
            if *remaining > 0 {
                *remaining -= 1;
                return Err(io::Error::other("injected transient failure"));
            }
        }
        drop(t);
        if self
            .fail_ranges
            .iter()
            .any(|&(s, e)| offset >= s && offset < e)
        {
            return Err(io::Error::other("injected bad sector"));
        }
        let avail = (self.data.len() as u64 - offset) as usize;
        let mut n = buf.len().min(avail).min(self.max_per_call);
        // A read never crosses into a failing range: like a real transfer
        // hitting a bad sector, it stops at the boundary first.
        for &(s, _) in &self.fail_ranges {
            if offset < s && offset + n as u64 > s {
                n = (s - offset) as usize;
            }
        }
        buf[..n].copy_from_slice(&self.data[offset as usize..offset as usize + n]);
        Ok(n)
    }
}

fn test_config() -> MediaScanConfig {
    MediaScanConfig {
        chunk_size: 4096,
        block_size: 4096,
        max_retries: 1,
        fallback_unit: 512,
    }
}

fn pattern_data(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn ranges_of(media: &diskprobe::model::MediaSection) -> Vec<(u64, u64)> {
    media
        .unreadable_ranges
        .iter()
        .map(|r| (r.start, r.end))
        .collect()
}

#[test]
fn scan_failure_at_beginning_is_partial_with_exact_range() {
    let data = pattern_data(8192);
    let reader = FaultyReader::failing(data.clone(), &[(0, 512)]);
    let res = scan_reader_one_pass(&reader, 8192, &test_config(), true, "SN", &mut |_, _| {});
    assert!(!res.media.is_complete());
    assert!(res.media.device_sha256.is_none());
    assert_eq!(ranges_of(&res.media), vec![(0, 512)]);
    assert_eq!(res.media.bytes_failed, 512);
    assert_eq!(res.media.bytes_scanned, 8192 - 512);
    assert_eq!(
        res.media.read_ranges_sha256.as_deref(),
        Some(sha256_hex(&data[512..]).as_str()),
        "read-ranges digest covers only successfully read bytes, in order"
    );
    assert!(res.media.unreadable_ranges[0].attempts >= 1);
    assert!(res.media.unreadable_ranges[0].error.is_some());
    assert!(!res.media.unreadable_ranges[0].substituted);
    let m = res.manifest.unwrap();
    assert!(!m.complete);
    assert!(!m.entries[0].readable && m.entries[0].sha256.is_empty());
    assert!(m.entries[1].is_readable());
}

#[test]
fn scan_failure_in_middle_marks_only_that_region() {
    let data = pattern_data(8192);
    let reader = FaultyReader::failing(data.clone(), &[(4608, 5120)]);
    let res = scan_reader_one_pass(&reader, 8192, &test_config(), true, "SN", &mut |_, _| {});
    assert!(res.media.device_sha256.is_none());
    assert_eq!(ranges_of(&res.media), vec![(4608, 5120)]);
    let m = res.manifest.unwrap();
    assert!(m.entries[0].is_readable());
    assert!(!m.entries[1].readable);
    assert_eq!(m.entries[0].sha256, sha256_hex(&data[..4096]));
}

#[test]
fn scan_failure_at_end_is_partial() {
    let data = pattern_data(8192);
    let reader = FaultyReader::failing(data, &[(7680, 8192)]);
    let res = scan_reader_one_pass(&reader, 8192, &test_config(), false, "SN", &mut |_, _| {});
    assert!(res.media.device_sha256.is_none());
    assert_eq!(ranges_of(&res.media), vec![(7680, 8192)]);
    assert_eq!(res.media.bytes_scanned, 7680);
    assert!(res.manifest.is_none());
}

#[test]
fn cancellable_media_scan_stops_between_segments() {
    use diskprobe::media::scan::scan_reader_one_pass_cancellable;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct CountingReader<'a> {
        data: &'a [u8],
        reads: std::cell::Cell<u64>,
    }
    impl PositionalRead for CountingReader<'_> {
        fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
            self.reads.set(self.reads.get() + 1);
            let off = offset as usize;
            if off >= self.data.len() {
                return Ok(0);
            }
            let n = buf.len().min(self.data.len() - off);
            buf[..n].copy_from_slice(&self.data[off..off + n]);
            Ok(n)
        }
    }

    let data = pattern_data(65536);
    let reader = CountingReader {
        data: &data,
        reads: std::cell::Cell::new(0),
    };
    let cancel = AtomicBool::new(false);
    // Request cancellation once the first segment (4096 bytes) is reported.
    let res = scan_reader_one_pass_cancellable(
        &reader,
        65536,
        &test_config(),
        true,
        "SN",
        &mut |done, _total| {
            if done > 0 {
                cancel.store(true, Ordering::Relaxed);
            }
        },
        Some(&cancel),
    );
    assert_eq!(reader.reads.get(), 1, "no segment may be read after cancel");
    assert_eq!(res.media.bytes_scanned, 4096);
    assert!(
        !res.media.is_complete(),
        "a cancelled pass must not look like a completed scan"
    );
}

#[test]
fn scan_multiple_failed_ranges_are_all_recorded() {
    let data = pattern_data(8192);
    let reader = FaultyReader::failing(data, &[(512, 1024), (7168, 7680)]);
    let res = scan_reader_one_pass(&reader, 8192, &test_config(), false, "SN", &mut |_, _| {});
    assert_eq!(ranges_of(&res.media), vec![(512, 1024), (7168, 7680)]);
    assert_eq!(res.media.read_errors, 2);
    assert_eq!(res.media.bytes_failed, 1024);
}

#[test]
fn scan_short_reads_still_complete_with_correct_digest() {
    let data = pattern_data(8192);
    let mut reader = FaultyReader::new(data.clone());
    reader.max_per_call = 100;
    let res = scan_reader_one_pass(&reader, 8192, &test_config(), true, "SN", &mut |_, _| {});
    assert!(res.media.is_complete());
    assert_eq!(
        res.media.device_sha256.as_deref(),
        Some(sha256_hex(&data).as_str())
    );
    let m = res.manifest.unwrap();
    assert!(m.complete);
    assert_eq!(m.entries[0].sha256, sha256_hex(&data[..4096]));
    assert_eq!(m.entries[1].sha256, sha256_hex(&data[4096..]));
}

#[test]
fn scan_transient_failures_recover_via_retries() {
    let data = pattern_data(8192);
    let reader = FaultyReader::new(data.clone());
    // First segment attempt at offset 4096 fails twice overall (spanning
    // segment retries with max_retries=2), then succeeds.
    reader.transient.borrow_mut().insert(4096, 2);
    let mut cfg = test_config();
    cfg.max_retries = 2;
    let res = scan_reader_one_pass(&reader, 8192, &cfg, false, "SN", &mut |_, _| {});
    assert!(
        res.media.is_complete(),
        "ranges: {:?}",
        ranges_of(&res.media)
    );
    assert_eq!(
        res.media.device_sha256.as_deref(),
        Some(sha256_hex(&data).as_str())
    );
}

#[test]
fn scan_all_unreadable_records_full_range_and_no_digests_of_data() {
    let data = pattern_data(4096);
    let reader = FaultyReader::failing(data, &[(0, 4096)]);
    let res = scan_reader_one_pass(&reader, 4096, &test_config(), true, "SN", &mut |_, _| {});
    assert!(!res.media.is_complete());
    assert_eq!(res.media.bytes_scanned, 0);
    assert!(res.media.device_sha256.is_none());
    assert!(res.media.read_ranges_sha256.is_none());
    assert_eq!(ranges_of(&res.media), vec![(0, 4096)]);
    let m = res.manifest.unwrap();
    assert_eq!(m.entries.len(), 1);
    assert!(!m.entries[0].readable);
}

#[test]
fn one_pass_manifest_matches_separate_scan_and_manifest() {
    use std::io::{Seek, SeekFrom, Write};
    let path = unique_temp_file("onepass");
    let cap = 2 * 1024 * 1024u64 + 512 * 1024;
    {
        let mut f = std::fs::File::create(&path).unwrap();
        f.set_len(cap).unwrap();
        for (i, block) in (0..5u64).enumerate() {
            f.seek(SeekFrom::Start(block * 512 * 1024)).unwrap();
            f.write_all(&[0xA5u8.wrapping_add(i as u8); 4096]).unwrap();
        }
    }
    let file = std::fs::File::open(&path).unwrap();
    let one = diskprobe::media::scan::scan_one_pass(
        &file,
        cap,
        true,
        &MediaScanConfig::default(),
        "SN-1PASS",
    );
    let separate_scan = diskprobe::media::scan::scan_all(&file, cap).unwrap();
    let separate_manifest = diskprobe::media::diff::build_manifest(&file, cap, "SN-1PASS").unwrap();
    let _ = std::fs::remove_file(&path);

    assert!(one.media.is_complete());
    assert_eq!(one.media.device_sha256, separate_scan.media.device_sha256);
    let m = one.manifest.unwrap();
    assert!(m.complete);
    assert_eq!(m.entries.len(), separate_manifest.entries.len());
    for (a, b) in m.entries.iter().zip(separate_manifest.entries.iter()) {
        assert_eq!(a.index, b.index);
        assert_eq!(a.sha256, b.sha256);
        assert_eq!(a.nonzero, b.nonzero);
        assert_eq!(a.readable, b.readable);
    }
}

#[test]
fn manifest_diff_with_unreadable_blocks_is_not_fully_comparable() {
    use diskprobe::media::diff::{diff, BlockEntry, BLOCK_SIZE};
    let old = manifest(
        "x",
        "t0",
        BLOCK_SIZE,
        vec![be(0, "a"), be(1, "same"), be(2, "z")],
    );
    let mut new = manifest(
        "x",
        "t1",
        BLOCK_SIZE,
        vec![
            be(0, "changed"),
            be(1, "same"),
            BlockEntry::unreadable_entry(2, 0),
        ],
    );
    new.complete = false;
    let d = diff(&old, &new);
    assert!(
        !d.compatible,
        "unreadable blocks must not read as fully comparable"
    );
    assert!(!d.fully_comparable);
    assert_eq!(d.incomparable_blocks, vec![2]);
    assert_eq!(d.unreadable_blocks, 1);
    assert_eq!(d.changed_blocks, vec![0]);
    assert_eq!(d.unchanged_blocks, 1);
    assert!(d
        .compatibility_note
        .unwrap()
        .contains("not fully comparable"));
}

#[test]
fn manifest_diff_legacy_json_without_new_fields_is_comparable() {
    let legacy = r#"{
      "device_serial": "x",
      "scan_utc": "t0",
      "block_size": 1048576,
      "entries": [
        {"index": 0, "sha256": "a", "nonzero": true},
        {"index": 1, "sha256": "b", "nonzero": false}
      ]
    }"#;
    let m: diskprobe::media::diff::Manifest = serde_json::from_str(legacy).unwrap();
    assert!(m.complete);
    assert!(m.entries.iter().all(|e| e.readable));
    let d = diskprobe::media::diff::diff(&m, &m.clone());
    assert!(d.compatible && d.fully_comparable);
    assert_eq!(d.unchanged_blocks, 2);
}

#[test]
fn legacy_media_section_json_deserializes_with_complete_digest() {
    let legacy = r#"{
      "bytes_scanned": 1024,
      "sectors_scanned": 2,
      "nonzero_sectors": 1,
      "read_errors": 0,
      "device_sha256": "abc123",
      "residual_signatures": [],
      "manifest_path": null
    }"#;
    let m: diskprobe::model::MediaSection = serde_json::from_str(legacy).unwrap();
    assert_eq!(m.device_sha256.as_deref(), Some("abc123"));
    assert!(m.is_complete());
    assert!(m.unreadable_ranges.is_empty());
}

#[test]
fn nvme_error_info_and_firmware_slot_parsing() {
    use diskprobe::logs::nvme_logs;
    let mut log = [0u8; 512];
    log[0..8].copy_from_slice(&42u64.to_le_bytes());
    assert_eq!(nvme_logs::error_info_first_error_count(&log), Some(42));
    assert_eq!(nvme_logs::error_info_first_error_count(&log[..4]), None);

    let mut fw = [0u8; 512];
    fw[0] = 2; // active slot 2 (bits 2..0)
    // FRS2 occupies bytes 16..24 (8-byte ASCII starting at byte 8 + (slot-1)*8).
    fw[16..16 + 5].copy_from_slice(b"FW2.0");
    let (slot, rev) = nvme_logs::parse_firmware_slot_info(&fw);
    assert_eq!(slot, Some(2));
    assert_eq!(rev.as_deref(), Some("FW2.0"));
    assert_eq!(nvme_logs::parse_firmware_slot_info(&fw[..10]), (None, None));
}

#[test]
fn gpl_directory_log_advertised_distinguishes_unknown_from_zero() {
    use diskprobe::logs::gp_log;
    let mut dir = [0u8; 512];
    dir[2..4].copy_from_slice(&0u16.to_le_bytes()); // log 0x01: 0 sectors
    dir[12..14].copy_from_slice(&16u16.to_le_bytes()); // log 0x06: 16 sectors
    assert_eq!(gp_log::log_advertised(&dir, 0x01), Some(false));
    assert_eq!(gp_log::log_advertised(&dir, 0x06), Some(true));
    assert_eq!(gp_log::log_advertised(&dir[..4], 0x06), None);
}

// ---------------------------------------------------------------------------
// Phase 2: deep analysis, carving, recovery, custody, HTML
// ---------------------------------------------------------------------------

#[test]
fn deep_analysis_end_to_end_on_synthetic_image() {
    use diskprobe::carve::{CarveConfidence, CarveOptions};
    use diskprobe::deep::{analyze_path, DeepOptions};

    let dir = std::env::temp_dir().join(format!("diskprobe_deep_it_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let img_path = dir.join("image.bin");

    let mut img = vec![0u8; 2 * 1024 * 1024];
    // LUKS2 magic at the very start: the first entropy sample must see it.
    img[..6].copy_from_slice(b"LUKS\xba\xbe");
    img[6..8].copy_from_slice(&2u16.to_be_bytes());
    // PNG with a terminator 24 bytes after the header.
    let png_off = 0x1000usize;
    img[png_off..png_off + 8].copy_from_slice(b"\x89PNG\r\n\x1a\n");
    img[png_off + 24..png_off + 32].copy_from_slice(b"IEND\xae\x42\x60\x82");
    // PDF with %%EOF 64 bytes after the header.
    let pdf_off = 0x2000usize;
    img[pdf_off..pdf_off + 8].copy_from_slice(b"%PDF-1.7");
    img[pdf_off + 64..pdf_off + 69].copy_from_slice(b"%%EOF");
    std::fs::write(&img_path, &img).unwrap();

    let out_dir = dir.join("recovered");
    let opts = DeepOptions {
        partitions: false,
        entropy_samples: 4,
        sample_bytes: 64 * 1024,
        carve: true,
        carve_start: 0,
        carve_end: None,
        carve_options: CarveOptions {
            write_dir: Some(out_dir.clone()),
            ..CarveOptions::default()
        },
        recovery_passes: 0,
        recovery_unit: 512,
        recovery_ranges: Vec::new(),
        sector_size_hint: 512,
    };
    let res = analyze_path(&img_path, &opts).unwrap();
    assert_eq!(res.schema, "diskprobe/deep-v1");
    assert_eq!(res.size_bytes, Some(img.len() as u64));
    assert!(res.recovery.is_none());

    let carve = res.carving.as_ref().expect("carving result");
    let png = carve.items.iter().find(|i| i.signature == "PNG").unwrap();
    assert_eq!(png.offset, png_off as u64);
    assert_eq!(png.size, Some(32));
    assert_eq!(png.confidence, CarveConfidence::FooterMatched);
    let extracted = png.written_path.as_ref().expect("extracted path");
    let bytes = std::fs::read(extracted).unwrap();
    assert_eq!(bytes.len(), 32);
    assert_eq!(&bytes[..8], b"\x89PNG\r\n\x1a\n");
    let sha = diskprobe::custody::file_sha256(std::path::Path::new(extracted)).unwrap();
    assert_eq!(png.sha256.as_deref(), Some(sha.as_str()));

    let pdf = carve.items.iter().find(|i| i.signature == "PDF").unwrap();
    assert_eq!(pdf.offset, pdf_off as u64);
    assert_eq!(pdf.size, Some(69));

    let wipe = res.wipe.as_ref().expect("wipe assessment");
    assert!(wipe.containers.iter().any(|c| c.kind.starts_with("LUKS2")));
    assert!(wipe.regions.iter().any(|r| r.offset == 0));
    assert!(!wipe.limitations.is_empty());

    let html = diskprobe::report_html::render_deep_html(&res);
    assert!(html.contains("LUKS2"));
    assert!(html.contains("PNG"));
    assert!(!html.contains("<script"));
    assert!(!html.contains("http://") && !html.contains("https://"));

    // Digest sidecar written next to the report matches the report bytes.
    let report_path = dir.join("deep.json");
    std::fs::write(&report_path, serde_json::to_vec_pretty(&res).unwrap()).unwrap();
    let (sidecar, digest) = diskprobe::custody::write_sidecar_digest(&report_path).unwrap();
    assert_eq!(
        digest,
        diskprobe::custody::file_sha256(&report_path).unwrap()
    );
    let text = std::fs::read_to_string(&sidecar).unwrap();
    assert!(text.starts_with(&digest));
    assert!(text.contains("deep.json"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn deep_analysis_recovers_flaky_ranges_and_reports_remaining() {
    use diskprobe::deep::{analyze_reader, DeepOptions};
    use diskprobe::media::recover::ByteRange;
    use diskprobe::media::PositionalRead;
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::io;

    /// Fails the first access to each offset, then succeeds; offsets at or
    /// beyond `permanent_from` always fail.
    struct Flaky {
        len: u64,
        permanent_from: u64,
        seen: RefCell<HashMap<u64, u32>>,
    }
    impl PositionalRead for Flaky {
        fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
            if offset >= self.permanent_from {
                return Err(io::Error::other("permanent bad sector"));
            }
            if offset >= self.len {
                return Ok(0);
            }
            let mut seen = self.seen.borrow_mut();
            let n = seen.entry(offset).or_insert(0);
            *n += 1;
            if *n == 1 {
                return Err(io::Error::other("transient failure"));
            }
            let count = (buf.len() as u64).min(self.len - offset) as usize;
            for (i, b) in buf[..count].iter_mut().enumerate() {
                *b = ((offset + i as u64) % 251) as u8;
            }
            Ok(count)
        }
    }

    let flaky = Flaky {
        len: 4096,
        permanent_from: 3072,
        seen: RefCell::new(HashMap::new()),
    };
    let opts = DeepOptions {
        partitions: false,
        recovery_passes: 3,
        recovery_ranges: vec![ByteRange {
            start: 0,
            end: 4096,
        }],
        ..DeepOptions::default()
    };
    let res = analyze_reader(&flaky, "flaky-test", Some(4096), &opts);
    let rec = res.recovery.as_ref().expect("recovery result");
    assert_eq!(rec.initial_bytes, 4096);
    assert_eq!(rec.recovered_bytes, 3072);
    assert_eq!(rec.remaining_bytes, 1024);
    assert_eq!(
        rec.remaining_ranges,
        vec![ByteRange {
            start: 3072,
            end: 4096
        }]
    );
    assert!(rec.passes.len() >= 2);
    // Recovered bytes are reported separately, never folded into a digest.
    assert!(rec.note.contains("not folded"));
    assert!(res.carving.is_none());
}

#[test]
fn custody_log_appends_continues_and_detects_a_removed_middle_entry() {
    use diskprobe::custody::{verify_chain, AuditLog};

    let dir = std::env::temp_dir().join(format!("diskprobe_custody_it_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("audit.jsonl");

    {
        let mut log = AuditLog::open(&path).unwrap();
        log.append("scan_started", "device=test").unwrap();
        log.append("scan_finished", "bytes=1024").unwrap();
    }
    {
        // Re-opening verifies the existing chain and continues the sequence.
        let mut log = AuditLog::open(&path).unwrap();
        let e = log.append("report_exported", "sha256=abc").unwrap();
        assert_eq!(e.seq, 3);
        assert_ne!(e.prev_hash, diskprobe::custody::GENESIS_HASH);
    }
    let v = verify_chain(&path).unwrap();
    assert!(v.valid);
    assert_eq!(v.entries, 3);

    // Remove the middle entry: sequence and prev_hash checks must fail.
    let text = std::fs::read_to_string(&path).unwrap();
    let kept: Vec<&str> = text
        .lines()
        .enumerate()
        .filter(|(i, _)| *i != 1)
        .map(|(_, l)| l)
        .collect();
    let broken = dir.join("broken.jsonl");
    std::fs::write(&broken, kept.join("\n") + "\n").unwrap();
    let v2 = verify_chain(&broken).unwrap();
    assert!(!v2.valid);
    let problem = v2.first_problem.unwrap();
    assert!(problem.contains("sequence") || problem.contains("prev_hash"));
    assert!(AuditLog::open(&broken).is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn v03_shaped_reports_still_deserialize_and_get_no_invented_sections() {
    let legacy = serde_json::json!({
        "schema": "diskprobe/v0.3",
        "app_version": "0.3.0",
        "generated_utc": "2026-01-01T00:00:00Z",
        "device": {"path": "test", "transport": "ata", "size_bytes": 1000, "os_size_bytes": 1000},
        "identity": {"model": null, "firmware": null, "serial": null, "part_number": null, "wwn": null,
                     "capacity_lba": null, "logical_sector_size": null, "rotation_rate_rpm": null,
                     "psid": {"status": "unavailable", "value": null, "note": ""}},
        "farm": null, "hidden_area": null, "nvme": null, "smart": null,
        "timeline": {}, "media": null,
        "anomalies": [],
        "verdict": {"prior_use_score": 0, "label": "inconclusive", "reasons": []}
    });
    let report: diskprobe::model::Report = serde_json::from_value(legacy).unwrap();
    assert!(report.partitions.is_none());
    assert!(report.health.is_none());
    let html = diskprobe::report_html::render_report_html(&report);
    // Sections that were never collected must not be fabricated.
    assert!(!html.contains("Sector health"));
    assert!(!html.contains("Partitions</h2>"));
    // The empty health assessment reports Unknown, not Healthy.
    let h = diskprobe::health::assess(&report);
    assert_eq!(h.grade, diskprobe::model::HealthGrade::Unknown);
}
