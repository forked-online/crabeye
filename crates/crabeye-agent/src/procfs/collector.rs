//! Builds `ProcessInfo` rows (with ports, risk tier and the protected flag).

use crabeye_proto::{ProcessInfo, SocketVisibility};

use super::ProcFs;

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
}

impl ProcessCollector {
    pub fn new(fs: ProcFs, me: SelfIdentity) -> Self {
        Self { fs, me }
    }

    pub fn snapshot(&mut self) -> Snapshot {
        let _ = (&self.fs, self.me);
        todo!()
    }
}
