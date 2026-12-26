//! Host identity and live host vitals.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Static-ish identity of a node, sent once per connection in `Hello`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct HostInfo {
    pub hostname: String,
    /// `PRETTY_NAME` from `/etc/os-release` (falls back to `NAME`).
    pub os_name: String,
    /// `/proc/sys/kernel/osrelease`.
    pub kernel: String,
    pub arch: String,
    /// First local address inside `100.64.0.0/10`, if any.
    pub tailscale_ip: Option<String>,
    pub cpu_count: u32,
}

/// One live vitals sample (streamed every 2s).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct HostVitals {
    pub ts_unix_ms: i64,
    /// Busy CPU percentage across all cores since the previous sample, 0..=100.
    pub cpu_pct: f32,
    pub load_1m: f32,
    pub load_5m: f32,
    pub load_15m: f32,
    pub mem_used_bytes: u64,
    pub mem_total_bytes: u64,
    pub swap_used_bytes: u64,
    pub swap_total_bytes: u64,
    pub uptime_secs: u64,
}

/// One persisted (downsampled) vitals row, as returned by `GET /api/nodes/:id/vitals`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct VitalsSample {
    pub ts_ms: i64,
    pub cpu_pct: f32,
    pub load_1m: f32,
    pub mem_used_bytes: u64,
    pub mem_total_bytes: u64,
    pub swap_used_bytes: u64,
    pub uptime_secs: u64,
}
