//! Idle helper processes standing in for daemons (real PIDs, recognisable
//! names). Spawned directly (no shell) from a symlink named after the daemon.

use std::path::Path;

use crate::catalog::ProcessSpec;

/// Set in a helper's environment to the simulator's PID: the binary then
/// idles instead of serving (and exits when that parent goes away).
pub const IDLE_PARENT_ENV: &str = "CRABEYE_SIM_IDLE_PARENT";

pub struct Helper {
    child: std::process::Child,
}

impl Helper {
    pub fn spawn(_dir: &Path, _exe: &Path, _p: &ProcessSpec) -> std::io::Result<Self> {
        Err(std::io::Error::other("not implemented"))
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }
}

/// The helper body: idle until the parent is gone or a signal ends us.
pub fn run_idle(_parent: &str) -> ! {
    std::process::exit(1)
}
