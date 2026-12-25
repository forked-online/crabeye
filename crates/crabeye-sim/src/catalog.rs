//! What the simulated VPS runs: systemd units and Docker containers.

use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SimScope {
    System,
    /// The user manager of the uid the simulator runs as.
    User,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnitKind {
    Service,
    Oneshot,
    Timer,
    Socket,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Initial {
    Running,
    Inactive,
    Failed,
    /// A timer waiting for its next elapse.
    Waiting,
    Listening,
}

/// The idle helper process standing in for a daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessSpec {
    /// `/proc/<pid>/comm` (at most 15 bytes).
    pub comm: &'static str,
    /// `argv[0]`, what the Processes tab shows as the command line.
    pub argv0: &'static str,
}

/// One log line template; `{n}` is a counter and `{ip}`, `{path}`, `{user}`
/// rotate through small lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogTemplate {
    /// syslog priority (0 emerg .. 7 debug). For containers, `<= 3` is stderr.
    pub priority: u8,
    pub text: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitSpec {
    pub scope: SimScope,
    pub name: &'static str,
    pub description: &'static str,
    pub kind: UnitKind,
    pub initial: Initial,
    pub unit_file_state: &'static str,
    pub process: Option<ProcessSpec>,
    /// MainPID is the showcase agent's PID (from `agent.pid`), not a helper.
    pub main_pid_from_agent: bool,
    /// Every start fails (a oneshot that keeps failing).
    pub start_fails: bool,
    pub log_identifier: &'static str,
    pub chatter: &'static [LogTemplate],
    pub chatter_every_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortSpec {
    pub private: u16,
    pub public: Option<u16>,
    pub ip: Option<&'static str>,
    pub proto: &'static str,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ContainerSpec {
    pub name: &'static str,
    pub image: &'static str,
    pub project: Option<&'static str>,
    pub service: Option<&'static str>,
    /// Extra labels besides the Compose ones.
    pub labels: &'static [(&'static str, &'static str)],
    pub ports: &'static [PortSpec],
    pub initial_running: bool,
    pub exit_code: i64,
    pub health: Option<&'static str>,
    pub process: ProcessSpec,
    pub chatter: &'static [LogTemplate],
    pub chatter_every_ms: u64,
    pub cpu_pct: f64,
    pub mem_mb: u64,
    pub pids: u32,
}

impl ContainerSpec {
    /// Every label, Compose ones included.
    pub fn labels_map(&self) -> HashMap<String, String> {
        HashMap::new()
    }
}

pub fn units() -> Vec<UnitSpec> {
    Vec::new()
}

pub fn containers() -> Vec<ContainerSpec> {
    Vec::new()
}

/// A deterministic 64-hex container id for `name`.
pub fn container_id(_name: &str) -> String {
    String::new()
}

/// Fill a [`LogTemplate`] text for counter `n`.
pub fn render(text: &str, _n: u64) -> String {
    text.to_string()
}
