//! Agent TOML config (`/etc/crabeye/agent.toml`).

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use serde::Deserialize;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    /// e.g. `ws://100.85.184.35:7474/ws/agent`
    pub hub_url: String,
    /// Per-node enrollment token from `crabeye-hub token create`.
    pub token: String,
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
