//! Agent TOML config (`/etc/crabeye/agent.toml`).

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crabeye_proto::HostInfo;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    /// e.g. `ws://100.85.184.35:7474/ws/agent`
    pub hub_url: String,
    /// Per-node enrollment token from `crabeye-hub token create`.
    pub token: String,
    /// D-Bus system bus socket (PID 1's systemd).
    #[serde(default = "default_system_bus_path")]
    pub system_bus_path: PathBuf,
    /// User buses to probe, besides `$XDG_RUNTIME_DIR/bus` when that is set.
    #[serde(default)]
    pub user_bus_paths: Vec<PathBuf>,
    /// Docker Engine socket.
    #[serde(default = "default_docker_socket")]
    pub docker_socket: PathBuf,
    /// Units refused for stop/restart on top of the built-in list (full names or stems).
    #[serde(default)]
    pub extra_protected_units: Vec<String>,
    /// Container names refused for stop/restart on top of `crabeye-*` and the label.
    #[serde(default)]
    pub extra_protected_containers: Vec<String>,
    /// The journalctl program for unit logs: `journalctl` (found on `PATH`) or
    /// an absolute path (the `--showcase` demo points it at a simulator).
    #[serde(default = "default_journalctl_path")]
    pub journalctl_path: PathBuf,
    /// Values shown instead of the probed host identity (simulated nodes).
    #[serde(default)]
    pub host_info_override: Option<HostInfoOverride>,
}

/// Replaces parts of the probed [`HostInfo`] in `Hello` (the `--showcase`
/// simulated VPS node uses it to show its own OS, kernel and Tailscale IP).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostInfoOverride {
    pub hostname: Option<String>,
    pub os_name: Option<String>,
    pub kernel: Option<String>,
    pub tailscale_ip: Option<String>,
}

impl HostInfoOverride {
    /// `info` with every overridden field replaced.
    pub fn apply(&self, info: HostInfo) -> HostInfo {
        info
    }
}

pub const DEFAULT_SYSTEM_BUS_PATH: &str = "/run/dbus/system_bus_socket";
pub const DEFAULT_DOCKER_SOCKET: &str = "/var/run/docker.sock";
pub const DEFAULT_JOURNALCTL: &str = "journalctl";

fn default_journalctl_path() -> PathBuf {
    PathBuf::from(DEFAULT_JOURNALCTL)
}

fn default_system_bus_path() -> PathBuf {
    PathBuf::from(DEFAULT_SYSTEM_BUS_PATH)
}

fn default_docker_socket() -> PathBuf {
    PathBuf::from(DEFAULT_DOCKER_SOCKET)
}

impl AgentConfig {
    /// A config with every optional key at its default.
    pub fn new(hub_url: impl Into<String>, token: impl Into<String>) -> Self {
        Self {
            hub_url: hub_url.into(),
            token: token.into(),
            system_bus_path: default_system_bus_path(),
            user_bus_paths: Vec::new(),
            docker_socket: default_docker_socket(),
            extra_protected_units: Vec::new(),
            extra_protected_containers: Vec::new(),
            journalctl_path: default_journalctl_path(),
            host_info_override: None,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("reading {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid config: {0}")]
    Invalid(String),
}

pub fn parse_config(text: &str) -> Result<AgentConfig, ConfigError> {
    let cfg: AgentConfig = toml::from_str(text).map_err(|e| ConfigError::Invalid(e.to_string()))?;
    if !(cfg.hub_url.starts_with("ws://") || cfg.hub_url.starts_with("wss://")) {
        return Err(ConfigError::Invalid(
            "hub_url must start with ws:// or wss://".into(),
        ));
    }
    if cfg.token.trim().is_empty() {
        return Err(ConfigError::Invalid("token must not be empty".into()));
    }
    Ok(cfg)
}

/// Warning text when the token file is readable by group/others.
pub fn permission_warning(mode: u32) -> Option<String> {
    let mode = mode & 0o7777;
    (mode & 0o077 != 0).then(|| {
        format!("agent config is mode {mode:04o} but holds the node token; restrict it to 0600 (chmod 600)")
    })
}

/// Load config; second value is a permission warning to log, if any.
pub fn load_config(path: &Path) -> Result<(AgentConfig, Option<String>), ConfigError> {
    let io = |source| ConfigError::Io {
        path: path.display().to_string(),
        source,
    };
    let meta = std::fs::metadata(path).map_err(io)?;
    let text = std::fs::read_to_string(path).map_err(io)?;
    Ok((
        parse_config(&text)?,
        permission_warning(meta.permissions().mode()),
    ))
}
