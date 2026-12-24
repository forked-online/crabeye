//! Host vitals: `/proc/stat`, `/proc/meminfo`, `/proc/loadavg`, `/proc/uptime`,
//! `/etc/os-release`, `/proc/sys/kernel/{osrelease,hostname}`.

use std::net::IpAddr;

use crabeye_proto::{classify_exposure, Exposure, HostInfo, HostVitals};

use super::{ProcError, ProcFs};

/// Aggregate CPU jiffies from the first `cpu ` line of `/proc/stat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuTimes {
    pub total: u64,
    pub idle: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemInfo {
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub swap_total_bytes: u64,
    pub swap_free_bytes: u64,
}

pub fn parse_cpu_times(_stat: &str) -> Result<CpuTimes, ProcError> {
    todo!()
}

pub fn count_cpus(_stat: &str) -> u32 {
    todo!()
}

pub fn cpu_percent(_prev: CpuTimes, _cur: CpuTimes) -> f32 {
    todo!()
}

pub fn parse_meminfo(_text: &str) -> Result<MemInfo, ProcError> {
    todo!()
}

pub fn parse_loadavg(_text: &str) -> Result<(f32, f32, f32), ProcError> {
    todo!()
}

pub fn parse_uptime(_text: &str) -> Result<u64, ProcError> {
    todo!()
}

pub fn parse_os_release(_text: &str) -> Option<String> {
    todo!()
}

pub fn first_tailscale_ip(_addrs: impl IntoIterator<Item = IpAddr>) -> Option<IpAddr> {
    let _ = (classify_exposure, Exposure::Tailscale);
    todo!()
}

/// Stateful sampler: CPU% needs two `/proc/stat` readings.
#[derive(Debug)]
pub struct VitalsSampler {
    fs: ProcFs,
    prev: Option<CpuTimes>,
}

impl VitalsSampler {
    pub fn new(fs: ProcFs) -> Self {
        Self { fs, prev: None }
    }

    pub fn sample(&mut self, _ts_unix_ms: i64) -> Result<HostVitals, ProcError> {
        todo!()
    }
}

impl ProcFs {
    pub fn host_info(&self) -> HostInfo {
        todo!()
    }
}
