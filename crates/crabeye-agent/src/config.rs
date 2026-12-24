//! Agent TOML config (`/etc/crabeye/agent.toml`).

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

pub fn parse_config(_text: &str) -> Result<AgentConfig, ConfigError> {
    todo!()
}

/// Warning text when the token file is readable by group/others.
pub fn permission_warning(_mode: u32) -> Option<String> {
    todo!()
}

/// Load config; second value is a permission warning to log, if any.
pub fn load_config(_path: &Path) -> Result<(AgentConfig, Option<String>), ConfigError> {
    todo!()
}
