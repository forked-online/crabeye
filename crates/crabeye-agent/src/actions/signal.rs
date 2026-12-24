//! `SignalProcess` with agent-side guardrails (PID reuse, protected daemons,
//! kernel threads, self/parent, pid <= 1). No shell is ever involved.

use crabeye_proto::{ActionRequest, Signal};
use nix::errno::Errno;

use super::{ActionHandler, Verdict};
use crate::procfs::{ProcFs, SelfIdentity};

/// Delivers a signal. Real implementation is `kill(2)` via `nix`; tests inject fakes.
pub trait SignalSender: Send + Sync {
    fn send(&self, pid: u32, signal: Signal) -> Result<(), Errno>;
}

/// `kill(2)` through `nix`.
#[derive(Debug, Default, Clone, Copy)]
pub struct NixSignalSender;

impl SignalSender for NixSignalSender {
    fn send(&self, _pid: u32, _signal: Signal) -> Result<(), Errno> {
        todo!("M3 green: NixSignalSender::send")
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
    pub fn signal(&self, _pid: u32, _start_time_ticks: u64, _signal: Signal) -> Verdict {
        let _ = (&self.fs, self.me, &self.sender);
        todo!("M3 green: SignalGuard::signal")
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
        }
    }
}
