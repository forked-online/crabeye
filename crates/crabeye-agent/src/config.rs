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
    /// Phase 3: how the agent runs `crabeye-sec-helper` (`[sec_helper]`).
    #[serde(default)]
    pub sec_helper: SecHelperConfig,
    /// Phase 4: `[storage]` (showcase-only simulated root).
    #[serde(default)]
    pub storage: StorageConfig,
}

/// The file a simulated storage root must contain (so a typo can never
/// point the agent at a real tree).
pub const STORAGE_TEST_ROOT_MARKER: &str = "CRABEYE-SIMULATED-STORAGE";

/// `[storage]` table.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageConfig {
    /// Showcase and tests only: read mountinfo, diskstats, `/sys` and
    /// `/dev` under this simulated tree instead of `/`, and statvfs answers
    /// from `<test_root>/statvfs.json`. Unset (the default) = the real host.
    #[serde(default)]
    pub test_root: Option<PathBuf>,
}

impl StorageConfig {
    /// `test_root`: absolute, no `..`, no whitespace or control characters,
    /// not `/`, an existing directory owned by `uid`, holding the marker file.
    pub fn validate(&self, uid: u32) -> Result<(), String> {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::MetadataExt;
        let Some(root) = &self.test_root else {
            return Ok(());
        };
        let shown = root.display();
        if !root.is_absolute() {
            return Err(format!("storage.test_root '{shown}' must be an absolute path"));
        }
        if root.as_os_str().as_bytes().iter().any(|b| b.is_ascii_control() || b.is_ascii_whitespace()) {
            return Err("storage.test_root contains whitespace or control characters".into());
        }
        if root.components().any(|c| matches!(c, std::path::Component::ParentDir)) {
            return Err(format!("storage.test_root '{shown}' contains '..'"));
        }
        if root == Path::new("/") {
            return Err("storage.test_root must not be / (leave it unset to read the real host)".into());
        }
        let meta = match std::fs::metadata(root) {
            Ok(m) if m.is_dir() => m,
            _ => return Err(format!("storage.test_root '{shown}' is not an existing directory")),
        };
        if meta.uid() != uid {
            return Err(format!(
                "storage.test_root '{shown}' is owned by uid {}, not by the agent's uid {uid}",
                meta.uid()
            ));
        }
        if !root.join(STORAGE_TEST_ROOT_MARKER).is_file() {
            return Err(format!(
                "storage.test_root '{shown}' has no {STORAGE_TEST_ROOT_MARKER} marker file (it must be a simulated tree)"
            ));
        }
        Ok(())
    }
}

/// How the helper is run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SecHelperMode {
    /// `/usr/bin/sudo -n /usr/local/libexec/crabeye-sec-helper` (production).
    #[default]
    Sudo,
    /// The helper at `path` directly, without sudo (the `--showcase` demo runs
    /// the real helper unprivileged against simulated tools with a
    /// `test_config`; run unprivileged for real it answers Restricted).
    Direct,
}

/// `[sec_helper]` table.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecHelperConfig {
    #[serde(default)]
    pub mode: SecHelperMode,
    /// The helper binary; in sudo mode it must be the shipped path (the one
    /// the sudoers rule names).
    #[serde(default = "default_sec_helper_path")]
    pub path: PathBuf,
    /// Direct mode only: the helper test config (`CRABEYE_SEC_HELPER_TEST_CONFIG`).
    #[serde(default)]
    pub test_config: Option<PathBuf>,
    /// The dead-man's switch window (10 000 to 300 000 ms).
    #[serde(default = "default_confirm_timeout")]
    pub firewall_confirm_timeout_ms: u64,
}

impl Default for SecHelperConfig {
    fn default() -> Self {
        Self {
            mode: SecHelperMode::Sudo,
            path: default_sec_helper_path(),
            test_config: None,
            firewall_confirm_timeout_ms: default_confirm_timeout(),
        }
    }
}

/// Allowed `firewall_confirm_timeout_ms`.
pub const CONFIRM_TIMEOUT_RANGE_MS: std::ops::RangeInclusive<u64> = 10_000..=300_000;

fn default_sec_helper_path() -> PathBuf {
    PathBuf::from(crabeye_proto::sec_helper::SEC_HELPER_PATH)
}

fn default_confirm_timeout() -> u64 {
    crabeye_proto::FIREWALL_CONFIRM_TIMEOUT_MS
}

fn absolute_clean(path: &Path, key: &str) -> Result<(), String> {
    use std::os::unix::ffi::OsStrExt;
    let bytes = path.as_os_str().as_bytes();
    if !path.is_absolute() {
        return Err(format!("sec_helper.{key} '{}' must be an absolute path", path.display()));
    }
    if bytes.iter().any(|b| b.is_ascii_control() || b.is_ascii_whitespace()) {
        return Err(format!("sec_helper.{key} contains whitespace or control characters"));
    }
    if path.components().any(|c| matches!(c, std::path::Component::ParentDir)) {
        return Err(format!("sec_helper.{key} '{}' contains '..'", path.display()));
    }
    Ok(())
}

impl SecHelperConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !CONFIRM_TIMEOUT_RANGE_MS.contains(&self.firewall_confirm_timeout_ms) {
            return Err(format!(
                "sec_helper.firewall_confirm_timeout_ms must be {} to {}",
                CONFIRM_TIMEOUT_RANGE_MS.start(),
                CONFIRM_TIMEOUT_RANGE_MS.end()
            ));
        }
        absolute_clean(&self.path, "path")?;
        match self.mode {
            SecHelperMode::Sudo => {
                if self.path != default_sec_helper_path() {
                    return Err(format!(
                        "sec_helper.path must be {} in sudo mode (the path the sudoers rule allows)",
                        crabeye_proto::sec_helper::SEC_HELPER_PATH
                    ));
                }
                if self.test_config.is_some() {
                    return Err("sec_helper.test_config is only allowed with mode = \"direct\"".into());
                }
            }
            SecHelperMode::Direct => {
                if let Some(t) = &self.test_config {
                    absolute_clean(t, "test_config")?;
                }
            }
        }
        Ok(())
    }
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

/// Longest override value (os_name, kernel).
pub const HOST_OVERRIDE_MAX_LEN: usize = 128;

impl HostInfoOverride {
    /// `info` with every overridden field replaced.
    pub fn apply(&self, mut info: HostInfo) -> HostInfo {
        if let Some(h) = &self.hostname {
            info.hostname = h.clone();
        }
        if let Some(o) = &self.os_name {
            info.os_name = o.clone();
        }
        if let Some(k) = &self.kernel {
            info.kernel = k.clone();
        }
        if let Some(t) = &self.tailscale_ip {
            info.tailscale_ip = Some(t.clone());
        }
        info
    }

    fn validate(&self) -> Result<(), String> {
        let text = |key: &str, v: &Option<String>| -> Result<(), String> {
            match v {
                Some(v) if v.trim().is_empty() => Err(format!("host_info_override.{key} is empty")),
                Some(v) if v.chars().count() > HOST_OVERRIDE_MAX_LEN => Err(format!(
                    "host_info_override.{key} is longer than {HOST_OVERRIDE_MAX_LEN} characters"
                )),
                Some(v) if v.chars().any(char::is_control) => {
                    Err(format!("host_info_override.{key} contains control characters"))
                }
                _ => Ok(()),
            }
        };
        text("hostname", &self.hostname)?;
        text("os_name", &self.os_name)?;
        text("kernel", &self.kernel)?;
        if let Some(h) = &self.hostname {
            let ok = h.len() <= 253
                && h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
                && !h.starts_with(['-', '.']);
            if !ok {
                return Err("host_info_override.hostname must be a DNS-style host name".into());
            }
        }
        if let Some(ip) = &self.tailscale_ip {
            let parsed: std::net::IpAddr = ip
                .parse()
                .map_err(|_| format!("host_info_override.tailscale_ip '{ip}' is not an IP address"))?;
            let tailscale = match parsed {
                std::net::IpAddr::V4(_) => {
                    crabeye_proto::classify_exposure(parsed) == crabeye_proto::Exposure::Tailscale
                }
                // Tailscale's IPv6 range, fd7a:115c:a1e0::/48.
                std::net::IpAddr::V6(v6) => v6.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0],
            };
            if !tailscale {
                return Err(format!(
                    "host_info_override.tailscale_ip '{ip}' is not a Tailscale address \
                     (100.64.0.0/10 or fd7a:115c:a1e0::/48)"
                ));
            }
        }
        Ok(())
    }
}

/// `journalctl_path`: an absolute path, or a bare program name looked up on
/// `PATH` (letters, digits, `.`, `_`, `+`, `-`; not starting with `-` or `.`).
/// Relative paths with a `/` would depend on the working directory and are
/// refused, as is anything that could read as an option.
pub fn validate_program_path(path: &Path) -> Result<(), String> {
    use std::os::unix::ffi::OsStrExt;
    let bytes = path.as_os_str().as_bytes();
    let shown = path.display();
    if bytes.is_empty() {
        return Err("journalctl_path is empty".into());
    }
    if bytes.iter().any(|b| b.is_ascii_control()) {
        return Err(format!("journalctl_path '{}' contains control characters", shown.to_string().escape_debug()));
    }
    if path.is_absolute() {
        if bytes.iter().any(|b| b.is_ascii_whitespace()) {
            return Err(format!("journalctl_path '{shown}' contains whitespace"));
        }
        return Ok(());
    }
    let bare = bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
        && !bytes.starts_with(b"-")
        && !bytes.starts_with(b".");
    if bare {
        Ok(())
    } else {
        Err(format!(
            "journalctl_path '{shown}' must be an absolute path or a bare program name on PATH"
        ))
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
            sec_helper: SecHelperConfig::default(),
            storage: StorageConfig::default(),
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
    validate_program_path(&cfg.journalctl_path).map_err(ConfigError::Invalid)?;
    if let Some(o) = &cfg.host_info_override {
        o.validate().map_err(ConfigError::Invalid)?;
    }
    cfg.sec_helper.validate().map_err(ConfigError::Invalid)?;
    cfg.storage
        .validate(nix::unistd::geteuid().as_raw())
        .map_err(ConfigError::Invalid)?;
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
