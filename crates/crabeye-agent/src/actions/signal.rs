//! `SignalProcess` with agent-side guardrails (PID reuse, protected daemons,
//! kernel threads, self/parent, pid <= 1). No shell is ever involved.

use crabeye_proto::{is_protected_process, CgroupOwner, ActionRequest, Signal};
use nix::errno::Errno;
use nix::sys::signal::{kill, Signal as NixSignal};
use nix::unistd::Pid;

use super::{ActionHandler, Verdict};
use crate::procfs::process::is_kernel_thread;
use crate::procfs::{ProcFs, SelfIdentity};

fn signal_name(signal: Signal) -> &'static str {
    match signal {
        Signal::SigTerm => "SIGTERM",
        Signal::SigKill => "SIGKILL",
    }
}

/// Delivers a signal. Real implementation is `kill(2)` via `nix`; tests inject fakes.
pub trait SignalSender: Send + Sync {
    fn send(&self, pid: u32, signal: Signal) -> Result<(), Errno>;
}

/// `kill(2)` through `nix`.
#[derive(Debug, Default, Clone, Copy)]
pub struct NixSignalSender;

impl SignalSender for NixSignalSender {
    fn send(&self, pid: u32, signal: Signal) -> Result<(), Errno> {
        // A pid that does not fit in pid_t cannot name a real process.
        let raw = i32::try_from(pid).map_err(|_| Errno::ESRCH)?;
        if raw <= 1 {
            // Defence in depth: kill(0)/kill(-1)/kill(1) are never acceptable.
            return Err(Errno::EPERM);
        }
        let sig = match signal {
            Signal::SigTerm => NixSignal::SIGTERM,
            Signal::SigKill => NixSignal::SIGKILL,
        };
        kill(Pid::from_raw(raw), sig)
    }
}

/// Guarded `SignalProcess` handler.
pub struct SignalGuard<S: SignalSender> {
    fs: ProcFs,
    me: SelfIdentity,
    sender: S,
}

impl<S: SignalSender> SignalGuard<S> {
    pub fn new(fs: ProcFs, me: SelfIdentity, sender: S) -> Self {
        Self { fs, me, sender }
    }

    /// Run every guardrail, then signal.
    ///
    /// Order: cheap identity checks, then a fresh read of `/proc/<pid>` (stat,
    /// status, cmdline) immediately before `kill(2)`.
    pub fn signal(&self, pid: u32, start_time_ticks: u64, signal: Signal) -> Verdict {
        let sig = signal_name(signal);
        if pid <= 1 {
            return Verdict::denied(format!("blocked: pid {pid} is init or invalid"));
        }
        if pid == self.me.pid {
            return Verdict::denied(format!("blocked: pid {pid} is crabeye-agent itself"));
        }
        if pid == self.me.ppid {
            return Verdict::denied(format!(
                "blocked: pid {pid} is the agent's parent/supervisor"
            ));
        }

        let stat = match self.fs.read_stat(pid) {
            Ok(s) => s,
            Err(e) if e.is_not_found() => {
                return Verdict::failed(format!("ESRCH: pid {pid} does not exist"));
            }
            Err(e) => return Verdict::failed(format!("could not read /proc/{pid}/stat: {e}")),
        };
        if stat.start_time_ticks != start_time_ticks {
            return Verdict::denied(format!(
                "blocked: start_time_ticks mismatch for pid {pid} (expected {start_time_ticks}, found {}); pid was reused",
                stat.start_time_ticks
            ));
        }
        let status = match self.fs.read_status(pid) {
            Ok(s) => s,
            Err(e) if e.is_not_found() => {
                return Verdict::failed(format!("ESRCH: pid {pid} exited before signalling"));
            }
            Err(e) => return Verdict::failed(format!("could not read /proc/{pid}/status: {e}")),
        };
        let cmdline = self.fs.read_cmdline(pid).unwrap_or_default();
        if is_kernel_thread(&cmdline, &status) {
            return Verdict::denied(format!(
                "blocked: pid {pid} ({}) is a kernel thread",
                stat.comm
            ));
        }
        let owner = self.fs.read_cgroup(pid).unwrap_or(CgroupOwner::Other(String::new()));
        if is_protected_process(&stat.comm, &owner) {
            return Verdict::denied(format!(
                "blocked: protected daemon or unit member '{}' (pid {pid})",
                stat.comm
            ));
        }

        match self.sender.send(pid, signal) {
            Ok(()) => Verdict::succeeded(format!(
                "{sig} delivered to pid {pid} ({}), start_time_ticks={start_time_ticks} verified",
                stat.comm
            )),
            Err(Errno::EPERM) => Verdict::denied(format!(
                "EPERM: agent is not permitted to signal pid {pid} ({}); grant CAP_KILL to the agent",
                stat.comm
            )),
            Err(Errno::ESRCH) => Verdict::failed(format!("ESRCH: pid {pid} exited before {sig}")),
            Err(e) => Verdict::failed(format!("kill({pid}, {sig}) failed: {e}")),
        }
    }
}

impl<S: SignalSender> ActionHandler for SignalGuard<S> {
    fn handle(&self, request: &ActionRequest) -> Option<Verdict> {
        match request {
            ActionRequest::SignalProcess {
                pid,
                start_time_ticks,
                signal,
            } => Some(self.signal(*pid, *start_time_ticks, *signal)),
            // Units, containers and stacks belong to the Phase 2 handlers.
            _ => None,
        }
    }
}
