//! Axum router: `/ws/agent`, `/ws/ui`, `/api/*` (Bearer auth) and the static UI.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;

use crate::broker::Broker;
use crate::db::Db;

/// Tunables (defaults follow the Phase 1 spec).
#[derive(Debug, Clone)]
pub struct HubOptions {
    pub ui_dist: Option<PathBuf>,
    pub heartbeat_timeout: Duration,
    pub hello_timeout: Duration,
    pub action_timeout: Duration,
    pub vitals_interval_ms: u64,
    pub process_interval_ms: u64,
    pub vitals_persist_every_ms: i64,
    pub fleet_push_every: Duration,
}

impl Default for HubOptions {
    fn default() -> Self {
        Self {
            ui_dist: None,
            heartbeat_timeout: Duration::from_secs(30),
            hello_timeout: Duration::from_secs(10),
            action_timeout: Duration::from_secs(10),
            vitals_interval_ms: 2000,
            process_interval_ms: 2000,
            vitals_persist_every_ms: 10_000,
            fleet_push_every: Duration::from_secs(2),
        }
    }
}

#[derive(Clone)]
pub struct AppState {
    pub db: Arc<Db>,
    pub broker: Arc<Broker>,
    pub opts: Arc<HubOptions>,
}

pub fn router(_state: AppState) -> Router {
    todo!("M4 green: router")
}
