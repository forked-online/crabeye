//! Outbound WebSocket client: dials the Hub, streams vitals (2s), heartbeats
//! (10s), on-demand process snapshots and runs `ExecuteAction` requests.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use crate::actions::ActionRunner;
use crate::config::AgentConfig;
use crate::procfs::{ProcFs, SelfIdentity};

/// Everything a session needs besides the config.
#[derive(Clone)]
pub struct AgentRuntime {
    pub fs: ProcFs,
    pub me: SelfIdentity,
    pub runner: Arc<ActionRunner>,
    pub heartbeat_every: Duration,
}

impl AgentRuntime {
    /// Real host `/proc`, real `kill(2)`.
    pub fn host() -> Self {
        todo!()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionEnd {
    /// Hub closed the socket (or it dropped).
    Closed,
}

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("hub rejected the agent token (401)")]
    Unauthorized,
    #[error("connect failed: {0}")]
    Connect(String),
    #[error("protocol error: {0}")]
    Protocol(String),
}

/// One connection lifetime.
pub async fn run_session(_cfg: &AgentConfig, _rt: &AgentRuntime) -> Result<SessionEnd, ClientError> {
    todo!()
}

/// Reconnect forever with exponential backoff + jitter until `shutdown`.
pub async fn run_forever(_cfg: AgentConfig, _rt: AgentRuntime, _shutdown: impl Future<Output = ()>) {
    todo!()
}

/// Delay before reconnect `attempt` (0-based): 1s doubling to 30s, scaled by
/// `jitter` in `[0, 1)` to between 80% and 120%.
pub fn backoff_delay(_attempt: u32, _jitter: f64) -> Duration {
    todo!()
}
