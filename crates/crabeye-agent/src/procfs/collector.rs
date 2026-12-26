//! Builds `ProcessInfo` rows (with ports, risk tier and the protected flag).

use std::collections::HashMap;

use crabeye_proto::{
    classify_risk_tier, decode_caps, is_protected_process, ProcessInfo, RiskInputs, SocketVisibility,
};

use super::process::is_kernel_thread;
use super::sockets::FdScan;
use super::users::UserDb;
use super::vitals::parse_cpu_times;
use super::ProcFs;

/// Hard cap on rows per snapshot so a frame stays far below the 4 MiB limit.
pub const MAX_SNAPSHOT_PROCESSES: usize = 2000;

/// Page size used to turn `rss` pages into bytes.
const PAGE_SIZE: u64 = 4096;

/// Who the agent itself is, for the protected flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelfIdentity {
    pub pid: u32,
    pub ppid: u32,
}

impl SelfIdentity {
    pub fn current() -> Self {
        Self {
            pid: std::process::id(),
            ppid: std::os::unix::process::parent_id(),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Snapshot {
    pub socket_visibility: SocketVisibility,
    pub processes: Vec<ProcessInfo>,
}

/// Stateful collector (per-process CPU% needs the previous sample).
#[derive(Debug)]
pub struct ProcessCollector {
    fs: ProcFs,
    me: SelfIdentity,
    users: UserDb,
    prev_ticks: HashMap<(u32, u64), u64>,
    prev_total: Option<u64>,
    cpus: u32,
}

impl ProcessCollector {
    pub fn new(fs: ProcFs, me: SelfIdentity) -> Self {
        let users = UserDb::load(&fs);
        let cpus = fs
            .read_proc("stat")
            .map(|s| super::vitals::count_cpus(&s))
            .unwrap_or(1);
        Self {
            fs,
            me,
            users,
            prev_ticks: HashMap::new(),
            prev_total: None,
            cpus,
        }
    }

    /// Whether the agent refuses to act on this process (advisory for the UI).
    fn is_protected(&self, pid: u32, comm: &str, owner: &crabeye_proto::CgroupOwner, kernel_thread: bool) -> bool {
        pid <= 1
            || pid == self.me.pid
            || pid == self.me.ppid
            || kernel_thread
            || is_protected_process(comm, owner)
    }

    pub fn snapshot(&mut self) -> Snapshot {
        let total_now = self
            .fs
            .read_proc("stat")
            .ok()
            .and_then(|s| parse_cpu_times(&s).ok())
            .map(|t| t.total);
        let total_delta = match (self.prev_total, total_now) {
            (Some(prev), Some(now)) => now.saturating_sub(prev),
            _ => 0,
        };

        let sockets = self.fs.listening_sockets();
        let mut visibility = SocketVisibility::Full;
        let mut ticks_now = HashMap::new();
        let mut processes = Vec::new();

        let mut pids = self.fs.list_pids();
        pids.sort_unstable();
        for pid in pids {
            // A process may exit at any point during the scan: skip it quietly.
            let Ok(stat) = self.fs.read_stat(pid) else {
                continue;
            };
            let Ok(status) = self.fs.read_status(pid) else {
                continue;
            };
            let cmdline = self.fs.read_cmdline(pid).unwrap_or_default();
            let kernel_thread = is_kernel_thread(&cmdline, &status);
            if kernel_thread {
                continue;
            }
            let cgroup_owner = self
                .fs
                .read_cgroup(pid)
                .unwrap_or(crabeye_proto::CgroupOwner::Other(String::new()));

            let (proc_visibility, listening_ports) = match self.fs.socket_inodes(pid) {
                FdScan::Restricted => {
                    visibility = SocketVisibility::Restricted;
                    (SocketVisibility::Restricted, Vec::new())
                }
                FdScan::Inodes(inodes) => {
                    let mut ports: Vec<_> = inodes
                        .iter()
                        .filter_map(|i| sockets.get(i).cloned())
                        .collect();
                    ports.sort_by(|a, b| (a.port, &a.bind_addr).cmp(&(b.port, &b.bind_addr)));
                    ports.dedup();
                    (SocketVisibility::Full, ports)
                }
            };

            let ticks = stat.utime.saturating_add(stat.stime);
            let key = (pid, stat.start_time_ticks);
            ticks_now.insert(key, ticks);
            let cpu_percent = match self.prev_ticks.get(&key) {
                Some(prev) if total_delta > 0 => {
                    let d = ticks.saturating_sub(*prev) as f64;
                    let pct = d / total_delta as f64 * 100.0 * f64::from(self.cpus);
                    if pct.is_finite() {
                        pct.max(0.0) as f32
                    } else {
                        0.0
                    }
                }
                _ => 0.0,
            };

            let cap_eff = decode_caps(status.cap_eff);
            let risk_tier = classify_risk_tier(RiskInputs {
                euid: status.euid,
                cap_eff: &cap_eff,
                listening_ports: &listening_ports,
                no_new_privs: status.no_new_privs,
                seccomp: status.seccomp,
            });
            let protected = self.is_protected(pid, &stat.comm, &cgroup_owner, kernel_thread);

            processes.push(ProcessInfo {
                pid,
                ppid: stat.ppid,
                start_time_ticks: stat.start_time_ticks,
                name: stat.comm,
                cmdline,
                state: stat.state.to_string(),
                ruid: status.ruid,
                euid: status.euid,
                rgid: status.rgid,
                egid: status.egid,
                user: self.users.user_name(status.euid),
                group: self.users.group_name(status.egid),
                cgroup_owner,
                cpu_percent,
                rss_bytes: stat.rss_pages.saturating_mul(PAGE_SIZE),
                threads: stat.num_threads,
                cap_eff_mask: status.cap_eff,
                cap_prm_mask: status.cap_prm,
                cap_eff,
                no_new_privs: status.no_new_privs,
                seccomp: status.seccomp,
                socket_visibility: proc_visibility,
                listening_ports,
                risk_tier,
                protected,
            });
        }

        self.prev_ticks = ticks_now;
        self.prev_total = total_now;
        processes.truncate(MAX_SNAPSHOT_PROCESSES);
        Snapshot {
            socket_visibility: visibility,
            processes,
        }
    }
}
