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

/// Sum `user nice system idle iowait irq softirq steal`. `guest`/`guest_nice`
/// are already counted inside `user`/`nice`, so they are excluded.
pub fn parse_cpu_times(stat: &str) -> Result<CpuTimes, ProcError> {
    let line = stat
        .lines()
        .find(|l| l.starts_with("cpu ") || l.starts_with("cpu\t"))
        .ok_or_else(|| ProcError::parse("/proc/stat", "no aggregate cpu line"))?;
    let fields: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .take(8)
        .map(|f| f.parse::<u64>())
        .collect::<Result<_, _>>()
        .map_err(|e| ProcError::parse("/proc/stat", e.to_string()))?;
    if fields.len() < 4 {
        return Err(ProcError::parse(
            "/proc/stat",
            "cpu line has fewer than 4 fields",
        ));
    }
    let total = fields.iter().fold(0u64, |acc, v| acc.saturating_add(*v));
    let idle = fields[3].saturating_add(fields.get(4).copied().unwrap_or(0));
    Ok(CpuTimes { total, idle })
}

/// Number of `cpuN` lines in `/proc/stat` (at least 1).
pub fn count_cpus(stat: &str) -> u32 {
    let n = stat
        .lines()
        .filter(|l| {
            l.strip_prefix("cpu")
                .and_then(|rest| rest.split(char::is_whitespace).next())
                .is_some_and(|idx| !idx.is_empty() && idx.bytes().all(|b| b.is_ascii_digit()))
        })
        .count();
    u32::try_from(n).unwrap_or(u32::MAX).max(1)
}

/// Busy percentage between two readings; 0 on zero or negative delta, clamped to 0..=100.
pub fn cpu_percent(prev: CpuTimes, cur: CpuTimes) -> f32 {
    let total = cur.total.saturating_sub(prev.total);
    if total == 0 {
        return 0.0;
    }
    let idle = cur.idle.saturating_sub(prev.idle).min(total);
    let busy = total - idle;
    let pct = (busy as f64 / total as f64) * 100.0;
    if pct.is_finite() {
        pct.clamp(0.0, 100.0) as f32
    } else {
        0.0
    }
}

fn meminfo_kb(text: &str, key: &str) -> Option<u64> {
    text.lines().find_map(|l| {
        let rest = l.strip_prefix(key)?.strip_prefix(':')?;
        rest.split_whitespace().next()?.parse::<u64>().ok()
    })
}

pub fn parse_meminfo(text: &str) -> Result<MemInfo, ProcError> {
    let kb = |k: &str| meminfo_kb(text, k);
    let total = kb("MemTotal").ok_or_else(|| ProcError::parse("/proc/meminfo", "no MemTotal"))?;
    let available = match kb("MemAvailable") {
        Some(v) => v,
        None => kb("MemFree")
            .unwrap_or(0)
            .saturating_add(kb("Buffers").unwrap_or(0))
            .saturating_add(kb("Cached").unwrap_or(0)),
    };
    let to_bytes = |v: u64| v.saturating_mul(1024);
    Ok(MemInfo {
        total_bytes: to_bytes(total),
        available_bytes: to_bytes(available.min(total)),
        swap_total_bytes: to_bytes(kb("SwapTotal").unwrap_or(0)),
        swap_free_bytes: to_bytes(kb("SwapFree").unwrap_or(0)),
    })
}

pub fn parse_loadavg(text: &str) -> Result<(f32, f32, f32), ProcError> {
    let mut it = text.split_whitespace().map(|f| f.parse::<f32>());
    match (it.next(), it.next(), it.next()) {
        (Some(Ok(a)), Some(Ok(b)), Some(Ok(c))) => Ok((a, b, c)),
        _ => Err(ProcError::parse("/proc/loadavg", "expected three floats")),
    }
}

pub fn parse_uptime(text: &str) -> Result<u64, ProcError> {
    let first = text
        .split_whitespace()
        .next()
        .ok_or_else(|| ProcError::parse("/proc/uptime", "empty"))?;
    let whole = first.split('.').next().unwrap_or(first);
    whole
        .parse::<u64>()
        .map_err(|e| ProcError::parse("/proc/uptime", e.to_string()))
}

/// `PRETTY_NAME`, falling back to `NAME`; quotes stripped.
pub fn parse_os_release(text: &str) -> Option<String> {
    let value = |key: &str| {
        text.lines().find_map(|l| {
            let v = l.trim().strip_prefix(key)?.strip_prefix('=')?;
            let v = v.trim().trim_matches('"').trim_matches('\'').trim();
            (!v.is_empty()).then(|| v.to_string())
        })
    };
    value("PRETTY_NAME").or_else(|| value("NAME"))
}

pub fn first_tailscale_ip(addrs: impl IntoIterator<Item = IpAddr>) -> Option<IpAddr> {
    addrs
        .into_iter()
        .find(|a| classify_exposure(*a) == Exposure::Tailscale)
}

/// Local interface addresses via `getifaddrs(3)` (no shell, no `ip addr`).
fn local_addresses() -> Vec<IpAddr> {
    let Ok(ifaces) = nix::ifaddrs::getifaddrs() else {
        return Vec::new();
    };
    ifaces
        .filter_map(|i| i.address)
        .filter_map(|a| {
            if let Some(v4) = a.as_sockaddr_in() {
                Some(IpAddr::V4(v4.ip()))
            } else {
                a.as_sockaddr_in6().map(|v6| IpAddr::V6(v6.ip()))
            }
        })
        .collect()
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

    pub fn sample(&mut self, ts_unix_ms: i64) -> Result<HostVitals, ProcError> {
        let cpu = parse_cpu_times(&self.fs.read_proc("stat")?)?;
        let cpu_pct = self.prev.map_or(0.0, |prev| cpu_percent(prev, cpu));
        self.prev = Some(cpu);
        let mem = parse_meminfo(&self.fs.read_proc("meminfo")?)?;
        let (load_1m, load_5m, load_15m) = parse_loadavg(&self.fs.read_proc("loadavg")?)?;
        let uptime_secs = parse_uptime(&self.fs.read_proc("uptime")?)?;
        Ok(HostVitals {
            ts_unix_ms,
            cpu_pct,
            load_1m,
            load_5m,
            load_15m,
            mem_used_bytes: mem.total_bytes.saturating_sub(mem.available_bytes),
            mem_total_bytes: mem.total_bytes,
            swap_used_bytes: mem.swap_total_bytes.saturating_sub(mem.swap_free_bytes),
            swap_total_bytes: mem.swap_total_bytes,
            uptime_secs,
        })
    }
}

impl ProcFs {
    pub fn host_info(&self) -> HostInfo {
        let trimmed =
            |r: Result<String, ProcError>| r.map(|s| s.trim().to_string()).unwrap_or_default();
        let os_name = self
            .read_etc("os-release")
            .ok()
            .and_then(|t| parse_os_release(&t))
            .unwrap_or_else(|| "Linux".to_string());
        let cpu_count = self.read_proc("stat").map(|s| count_cpus(&s)).unwrap_or(1);
        // Interface addresses only make sense for the real host, not fixtures.
        let tailscale_ip = if self.proc_root() == std::path::Path::new("/proc") {
            first_tailscale_ip(local_addresses()).map(|ip| ip.to_string())
        } else {
            None
        };
        HostInfo {
            hostname: trimmed(self.read_proc("sys/kernel/hostname")),
            os_name,
            kernel: trimmed(self.read_proc("sys/kernel/osrelease")),
            arch: std::env::consts::ARCH.to_string(),
            tailscale_ip,
            cpu_count,
        }
    }
}
