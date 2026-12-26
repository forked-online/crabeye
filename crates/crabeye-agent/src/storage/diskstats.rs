//! `/proc/diskstats` two-sample rates (plan section 4, decisions D3-D5).
//!
//! Rows are whole hardware disks only (the `/sys/block` list, `is_io_disk`):
//! partitions, dm, md, loop, ram, zram, sr and fd are left out so nothing is
//! counted twice. Sectors are 512 bytes whatever `logical_block_size` says.
//! A device that appears or disappears, or whose counter goes backwards
//! (32-bit wrap, hot-replug), has no row that interval.

use std::collections::{HashMap, HashSet};
use std::time::Instant;

use crabeye_proto::{DiskCounters, DiskIoSample};

/// Counters per device name from a diskstats text (lines with fewer than 14
/// fields or non-numeric counters are skipped; extra fields are ignored).
pub fn parse_diskstats(text: &str) -> HashMap<String, DiskCounters> {
    let mut out = HashMap::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 14 {
            continue;
        }
        let n = |i: usize| f[i].parse::<u64>().ok();
        let counters = (|| {
            // Every counter field must be numeric, even the ones not used.
            for i in 3..14 {
                n(i)?;
            }
            Some(DiskCounters {
                reads_completed: n(3)?,
                sectors_read: n(5)?,
                writes_completed: n(7)?,
                sectors_written: n(9)?,
                in_flight: n(11)?,
                io_ticks_ms: n(12)?,
            })
        })();
        if let Some(c) = counters {
            out.insert(f[2].to_string(), c);
        }
    }
    out
}

/// Rates for the `disks` present in both samples, sorted by name.
pub fn rates_between(
    prev: &HashMap<String, DiskCounters>,
    cur: &HashMap<String, DiskCounters>,
    elapsed_ms: u64,
    disks: &HashSet<String>,
) -> Vec<crabeye_proto::DiskIoRates> {
    let mut names: Vec<&String> = disks
        .iter()
        .filter(|n| crabeye_proto::is_io_disk(n))
        .collect();
    names.sort();
    names
        .into_iter()
        .filter_map(|n| {
            let (p, c) = (prev.get(n)?, cur.get(n)?);
            crabeye_proto::disk_io_rates(n, p, c, elapsed_ms)
        })
        .collect()
}

/// Keeps the previous read; the first sample has no rows.
#[derive(Debug, Default)]
pub struct DiskIoTracker {
    prev: Option<(Instant, HashMap<String, DiskCounters>)>,
}

impl DiskIoTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// One sample from a fresh read taken at `at` (monotonic).
    pub fn sample(
        &mut self,
        cur: HashMap<String, DiskCounters>,
        at: Instant,
        ts_unix_ms: i64,
        disks: &HashSet<String>,
    ) -> DiskIoSample {
        let (interval_ms, rows) = match &self.prev {
            Some((then, prev)) => {
                let ms = u64::try_from(at.saturating_duration_since(*then).as_millis()).unwrap_or(u64::MAX);
                (ms, rates_between(prev, &cur, ms, disks))
            }
            None => (0, Vec::new()),
        };
        self.prev = Some((at, cur));
        DiskIoSample {
            ts_unix_ms,
            interval_ms,
            disks: rows,
        }
    }
}
