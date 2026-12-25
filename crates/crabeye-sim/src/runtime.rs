//! Boot and tear down the whole simulated VPS in one directory.

use std::future::Future;
use std::path::{Path, PathBuf};

/// Every path the simulator creates under its directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimPaths {
    pub dir: PathBuf,
    /// The simulated system bus socket (`system_bus_path` for the agent).
    pub system_bus: PathBuf,
    /// The simulated user bus socket (`user_bus_paths` for the agent).
    pub user_bus: PathBuf,
    /// The simulated Docker Engine socket (`docker_socket`).
    pub docker_socket: PathBuf,
    /// The journalctl stand-in (`journalctl_path`), a symlink.
    pub journalctl: PathBuf,
    pub journal_dir: PathBuf,
    /// Symlinks named after each daemon, all pointing at the helper binary.
    pub helper_dir: PathBuf,
    /// One line per state-changing call that reached the simulator.
    pub calls_log: PathBuf,
    /// Written by the demo: the showcase agent's PID (crabeye-agent.service MainPID).
    pub agent_pid_file: PathBuf,
    /// Created once everything is served.
    pub ready_file: PathBuf,
}

impl SimPaths {
    pub fn new(dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
            system_bus: dir.join("system_bus_socket"),
            user_bus: dir.join("user").join("bus"),
            docker_socket: dir.join("docker.sock"),
            journalctl: dir.join("bin").join("journalctl"),
            journal_dir: dir.join("journal"),
            helper_dir: dir.join("helpers"),
            calls_log: dir.join("calls.log"),
            agent_pid_file: dir.join("agent.pid"),
            ready_file: dir.join("ready"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct SimOptions {
    pub dir: PathBuf,
    /// The binary helpers run (`crabeye-sim` itself, idling).
    pub helper_exe: PathBuf,
    /// The journalctl stand-in binary.
    pub journalctl_exe: PathBuf,
}

/// Serve until `shutdown`, then stop every helper and bus and remove sockets.
pub async fn run(_opts: SimOptions, _shutdown: impl Future<Output = ()>) -> anyhow::Result<()> {
    anyhow::bail!("not implemented")
}
