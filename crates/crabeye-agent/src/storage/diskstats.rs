//! `/proc/diskstats` two-sample rates (plan section 4, decisions D3-D5).
//!
//! Rows are whole hardware disks only (the `/sys/block` list, `is_io_disk`):
//! partitions, dm, md, loop, ram, zram, sr and fd are left out so nothing is
//! counted twice. Sectors are 512 bytes whatever `logical_block_size` says.
//! A device that appears or disappears, or whose counter goes backwards
//! (32-bit wrap, hot-replug), has no row that interval.

use std::collections::{HashMap, HashSet};
use std::time::Instant;

use crabeye_proto::{DiskCounters, DiskIoRates, DiskIoSample};

/// Counters per device name from a diskstats text (lines with fewer than 14
/// fields or non-numeric counters are skipped; extra fields are ignored).
pub fn parse_diskstats(text: &str) -> HashMap<String, DiskCounters> {
    let _ = text;
    todo!("P4-M2 parse_diskstats")
}

/// Rates for the `disks` present in both samples, sorted by name.
pub fn rates_between(
    prev: &HashMap<String, DiskCounters>,
    cur: &HashMap<String, DiskCounters>,
    elapsed_ms: u64,
    disks: &HashSet<String>,
) -> Vec<crabeye_proto::DiskIoRates> {
    let _ = (prev, cur, elapsed_ms, disks);
    todo!("P4-M2 rates_between")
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
        let _ = (cur, at, ts_unix_ms, disks, &self.prev);
        let _: Option<DiskIoRates> = None;
        todo!("P4-M2 DiskIoTracker::sample")
    }
}
