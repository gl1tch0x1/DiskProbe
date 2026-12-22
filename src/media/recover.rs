//! Multi-pass re-read of previously unreadable ranges (read-only).
//!
//! A one-pass media scan records exact unreadable ranges. Some of those
//! failures are transient (controller hiccups, spin-up delay, bridge
//! timeouts), so re-reading the same bytes in a different order and at a
//! smaller granularity can recover them. This module does exactly that and
//! records, per pass, which byte ranges were recovered and which remain
//! unreadable.
//!
//! Recovered bytes are **not** folded into the original scan's digest: that
//! digest was computed during the one-pass scan and no longer describes the
//! media once more bytes are known. To obtain a complete whole-device
//! digest, re-run the media scan (the recovered ranges may now read
//! successfully).

use crate::media::PositionalRead;
use serde::{Deserialize, Serialize};
use std::io;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct ByteRange {
    pub start: u64,
    pub end: u64,
}

impl ByteRange {
    pub fn len(&self) -> u64 {
        self.end.saturating_sub(self.start)
    }
    pub fn is_empty(&self) -> bool {
        self.end <= self.start
    }
}

/// Hard caps applied to library-supplied recovery options so an extreme
/// argument cannot trigger an unbounded loop or allocation. When a cap is
/// hit, the report records it under `limitations`.
pub const MAX_RECOVERY_PASSES: u32 = 64;
pub const MAX_RETRIES_PER_UNIT: u32 = 16;
pub const MAX_UNIT_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct RecoveryOptions {
    /// Number of re-read passes. Pass 0 forward, pass 1 reverse, pass 2+
    /// pseudo-random order. Pass 3+ halve the unit size (down to 512) when
    /// possible.
    pub passes: u32,
    /// Smallest read unit, typically the device logical sector size.
    pub unit: u64,
    /// Extra attempts per unit inside one pass.
    pub max_retries_per_unit: u32,
}

impl Default for RecoveryOptions {
    fn default() -> Self {
        RecoveryOptions {
            passes: 3,
            unit: 512,
            max_retries_per_unit: 1,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryPass {
    pub index: u32,
    pub strategy: String,
    pub unit_bytes: u64,
    pub units_attempted: u64,
    pub units_recovered: u64,
    pub recovered_bytes: u64,
    pub recovered_ranges: Vec<ByteRange>,
    pub remaining_ranges: Vec<ByteRange>,
    pub remaining_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryReport {
    pub initial_ranges: Vec<ByteRange>,
    pub initial_bytes: u64,
    pub passes: Vec<RecoveryPass>,
    pub recovered_bytes: u64,
    pub remaining_bytes: u64,
    pub remaining_ranges: Vec<ByteRange>,
    pub note: String,
    pub limitations: Vec<String>,
}

/// Sort, drop empty ranges, and merge overlapping or adjacent ranges.
pub fn merge_ranges(mut ranges: Vec<ByteRange>) -> Vec<ByteRange> {
    ranges.retain(|r| r.end > r.start);
    ranges.sort_by_key(|r| (r.start, r.end));
    let mut out: Vec<ByteRange> = Vec::new();
    for r in ranges {
        match out.last_mut() {
            Some(last) if r.start <= last.end => {
                if r.end > last.end {
                    last.end = r.end;
                }
            }
            _ => out.push(r),
        }
    }
    out
}

fn total_bytes(ranges: &[ByteRange]) -> u64 {
    ranges.iter().map(|r| r.len()).sum()
}

fn gcd(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a
}

fn try_read_unit<R: PositionalRead + ?Sized>(
    reader: &R,
    offset: u64,
    len: usize,
    retries: u32,
) -> bool {
    let mut buf = vec![0u8; len];
    for _ in 0..=retries {
        let mut done = 0usize;
        let mut ok = true;
        while done < len {
            match reader.read_at(&mut buf[done..], offset + done as u64) {
                Ok(0) => {
                    ok = false;
                    break;
                }
                Ok(n) => done += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    ok = false;
                    break;
                }
            }
        }
        if ok && done == len {
            return true;
        }
    }
    false
}

/// Re-read the union of `initial_ranges` (clipped to `capacity`) with up to
/// `opts.passes` passes using different visit orders.
pub fn recover_reader<R: PositionalRead + ?Sized>(
    reader: &R,
    capacity: u64,
    initial_ranges: &[ByteRange],
    opts: &RecoveryOptions,
) -> RecoveryReport {
    let initial: Vec<ByteRange> = merge_ranges(
        initial_ranges
            .iter()
            .filter_map(|r| {
                let s = r.start.min(capacity);
                let e = r.end.min(capacity);
                (e > s).then_some(ByteRange { start: s, end: e })
            })
            .collect(),
    );
    let initial_bytes = total_bytes(&initial);
    let mut remaining = initial.clone();
    let mut passes = Vec::new();
    let mut recovered_total = 0u64;

    let mut limitations = vec![
        "Re-read strategies are sequential forward, reverse, and a deterministic pseudo-random sector order; DiskProbe cannot change device-level read timeouts or PIO/DMA modes through the portable read interface.".into(),
        "A sector that fails every pass may still be recoverable with firmware/vendor tools; this report only reflects attempts made here.".into(),
        "Recovered ranges are verified only by a successful read; no independent data-integrity check is possible for bytes that had no previous good copy.".into(),
    ];
    if opts.unit == 0 || opts.unit > MAX_UNIT_BYTES {
        limitations.push(format!(
            "Requested read unit {} bytes is outside 1..={MAX_UNIT_BYTES}; it was clamped.",
            opts.unit
        ));
    }
    let base_unit = opts.unit.clamp(1, MAX_UNIT_BYTES);
    if opts.passes > MAX_RECOVERY_PASSES {
        limitations.push(format!(
            "Requested {} passes exceeds the cap of {MAX_RECOVERY_PASSES}; only {MAX_RECOVERY_PASSES} passes were run.",
            opts.passes
        ));
    }
    let retries = opts.max_retries_per_unit.min(MAX_RETRIES_PER_UNIT);
    if opts.max_retries_per_unit > MAX_RETRIES_PER_UNIT {
        limitations.push(format!(
            "Requested {} retries per unit exceeds the cap of {MAX_RETRIES_PER_UNIT}; {retries} were used.",
            opts.max_retries_per_unit
        ));
    }
    let passes_requested = opts.passes.min(MAX_RECOVERY_PASSES);

    for pass_idx in 0..passes_requested {
        // Pass strategies: 0 forward, 1 reverse, 2 pseudo-random, 3 forward
        // with a smaller unit, 4 reverse with a smaller unit, 5 random with
        // a smaller unit, ...
        let (order, unit) = match pass_idx {
            0 => (0u8, base_unit),
            1 => (1u8, base_unit),
            2 => (2u8, base_unit),
            p => (
                ((p - 3) % 3) as u8,
                if base_unit > 512 {
                    // Halve from the base size, never below 512 or above
                    // the configured unit.
                    (base_unit >> ((p - 2).min(6))).max(512).min(base_unit)
                } else {
                    base_unit
                },
            ),
        };
        let strategy = match order {
            0 => "forward",
            1 => "reverse",
            _ => "pseudo_random",
        };
        let strategy_label = format!(
            "{} sector order, {}-byte unit, {} retries/unit",
            strategy, unit, retries
        );

        let mut units_attempted = 0u64;
        let mut units_recovered = 0u64;
        let mut recovered_this: Vec<ByteRange> = Vec::new();
        let mut still_remaining: Vec<ByteRange> = Vec::new();

        for range in &remaining {
            let len = range.len();
            let unit_len = unit.min(len);
            let n_units = len.div_ceil(unit_len);
            // Stride coprime to n_units for the pseudo-random visit order.
            let stride = if order == 2 && n_units > 1 {
                let mut a = 7919u64 % n_units;
                if a == 0 {
                    a = 1;
                }
                while gcd(a, n_units) != 1 {
                    a += 1;
                    if a >= n_units {
                        a = 1;
                    }
                }
                a
            } else {
                1
            };
            let seed = (pass_idx as u64)
                .wrapping_mul(0x9E37_79B9_7F4A_7C15)
                .wrapping_add(range.start.rotate_left(17));
            let offset_c = if n_units > 1 { seed % n_units } else { 0 };

            for i in 0..n_units {
                let idx = match order {
                    0 => i,
                    1 => n_units - 1 - i,
                    _ => ((i as u128 * stride as u128 + offset_c as u128) % n_units as u128) as u64,
                };
                let s = range
                    .start
                    .saturating_add(idx.saturating_mul(unit_len))
                    .min(range.end);
                let e = s.saturating_add(unit_len).min(range.end);
                let ulen = (e - s) as usize;
                units_attempted += 1;
                if try_read_unit(reader, s, ulen, retries) {
                    units_recovered += 1;
                    recovered_this.push(ByteRange { start: s, end: e });
                } else {
                    still_remaining.push(ByteRange { start: s, end: e });
                }
            }
        }

        let recovered_merged = merge_ranges(recovered_this);
        let remaining_merged = merge_ranges(still_remaining);
        let recovered_bytes = total_bytes(&recovered_merged);
        recovered_total += recovered_bytes;
        remaining = remaining_merged.clone();
        passes.push(RecoveryPass {
            index: pass_idx,
            strategy: strategy_label,
            unit_bytes: unit,
            units_attempted,
            units_recovered,
            recovered_bytes,
            recovered_ranges: recovered_merged,
            remaining_ranges: remaining_merged,
            remaining_bytes: total_bytes(&remaining),
        });
        if remaining.is_empty() {
            break;
        }
    }

    let remaining_bytes = total_bytes(&remaining);
    RecoveryReport {
        initial_ranges: initial,
        initial_bytes,
        passes,
        recovered_bytes: recovered_total,
        remaining_bytes,
        remaining_ranges: remaining,
        note: "Recovered bytes were read successfully in a later pass and are reported separately; they were not folded into the original one-pass digest. Re-run a media scan to obtain an updated whole-device digest.".into(),
        limitations,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;

    /// Fails the first `fail_first` accesses to every offset, then returns
    /// deterministic bytes.
    struct FlakyReader {
        len: u64,
        fail_first: u32,
        always_fail_from: Option<u64>,
        seen: RefCell<HashMap<u64, u32>>,
    }

    impl PositionalRead for FlakyReader {
        fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
            if let Some(limit) = self.always_fail_from {
                if offset >= limit {
                    return Err(io::Error::other("permanent bad sector"));
                }
            }
            if offset >= self.len {
                return Ok(0);
            }
            let mut seen = self.seen.borrow_mut();
            let count = seen.entry(offset).or_insert(0);
            *count += 1;
            if *count <= self.fail_first {
                return Err(io::Error::other("transient failure"));
            }
            let n = (buf.len() as u64).min(self.len - offset) as usize;
            for (i, b) in buf[..n].iter_mut().enumerate() {
                *b = ((offset as usize + i) % 251) as u8;
            }
            Ok(n)
        }
    }

    #[test]
    fn reverse_pass_recovers_after_forward_pass_fails() {
        let reader = FlakyReader {
            len: 4096,
            fail_first: 1,
            always_fail_from: None,
            seen: RefCell::new(HashMap::new()),
        };
        let initial = [ByteRange {
            start: 0,
            end: 4096,
        }];
        let opts = RecoveryOptions {
            passes: 3,
            unit: 512,
            max_retries_per_unit: 0,
        };
        let r = recover_reader(&reader, 4096, &initial, &opts);
        assert_eq!(r.initial_bytes, 4096);
        assert!(r.passes.len() >= 2);
        assert_eq!(r.passes[0].recovered_bytes, 0);
        assert_eq!(r.passes[1].strategy.split(' ').next(), Some("reverse"));
        assert_eq!(r.recovered_bytes, 4096);
        assert_eq!(r.remaining_bytes, 0);
        assert!(r.remaining_ranges.is_empty());
    }

    #[test]
    fn permanent_bad_sector_stays_in_remaining_ranges() {
        let reader = FlakyReader {
            len: 4096,
            fail_first: 0,
            always_fail_from: Some(2048),
            seen: RefCell::new(HashMap::new()),
        };
        let initial = [ByteRange {
            start: 0,
            end: 4096,
        }];
        let opts = RecoveryOptions {
            passes: 3,
            unit: 512,
            max_retries_per_unit: 1,
        };
        let r = recover_reader(&reader, 4096, &initial, &opts);
        assert_eq!(r.recovered_bytes, 2048);
        assert_eq!(r.remaining_bytes, 2048);
        assert_eq!(
            r.remaining_ranges,
            vec![ByteRange {
                start: 2048,
                end: 4096
            }]
        );
        // The original ranges are never modified.
        assert_eq!(initial[0].end, 4096);
    }

    #[test]
    fn extreme_options_are_capped_and_disclosed() {
        let reader = FlakyReader {
            len: 1024,
            fail_first: 0,
            always_fail_from: Some(0), // every read fails
            seen: RefCell::new(HashMap::new()),
        };
        let initial = [ByteRange {
            start: 0,
            end: 1024,
        }];
        let opts = RecoveryOptions {
            passes: u32::MAX,
            unit: u64::MAX,
            max_retries_per_unit: u32::MAX,
        };
        let r = recover_reader(&reader, 1024, &initial, &opts);
        assert_eq!(r.passes.len() as u32, MAX_RECOVERY_PASSES);
        assert!(r.limitations.iter().any(|l| l.contains("passes")));
        assert!(r.limitations.iter().any(|l| l.contains("read unit")));
        assert!(r.limitations.iter().any(|l| l.contains("retries")));
        assert!(r.passes.iter().all(|p| p.unit_bytes <= MAX_UNIT_BYTES));
        assert_eq!(r.remaining_bytes, 1024);
        assert_eq!(r.recovered_bytes, 0);
    }

    #[test]
    fn merge_ranges_joins_adjacent_and_overlapping() {
        let m = merge_ranges(vec![
            ByteRange { start: 10, end: 20 },
            ByteRange { start: 0, end: 10 },
            ByteRange { start: 15, end: 25 },
            ByteRange { start: 40, end: 50 },
            ByteRange { start: 60, end: 60 },
        ]);
        assert_eq!(
            m,
            vec![
                ByteRange { start: 0, end: 25 },
                ByteRange { start: 40, end: 50 }
            ]
        );
    }
}
