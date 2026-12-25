//! Axum router: `/ws/agent`, `/ws/ui`, `/api/*` (Bearer auth) and the static UI.

pub mod agent_ws;
pub mod rest;
pub mod ui_ws;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::Router;
use tokio::sync::watch;
use tower_http::services::{ServeDir, ServeFile};

use crabeye_proto::NodeSummary;
use crabeye_proto::UiServerMessage;

use crate::broker::Broker;
use crate::db::Db;

/// Tunables (defaults follow the Phase 1 spec).
#[derive(Debug, Clone)]
pub struct HubOptions {
    pub ui_dist: Option<PathBuf>,
    pub heartbeat_timeout: Duration,
    pub hello_timeout: Duration,
    pub action_timeout: Duration,
    pub action_timeout_stack: Duration,
    pub ws_ticket_ttl: Duration,
    pub ws_ticket_cap: usize,
    pub vitals_interval_ms: u64,
    pub process_interval_ms: u64,
    pub vitals_persist_every_ms: i64,
    pub fleet_push_every: Duration,
    pub vitals_retention_ms: i64,
}

impl Default for HubOptions {
    fn default() -> Self {
        Self {
            ui_dist: None,
            heartbeat_timeout: Duration::from_secs(30),
            hello_timeout: Duration::from_secs(10),
            action_timeout: Duration::from_secs(10),
            // P2-M5 red: not used yet.
            action_timeout_stack: Duration::from_secs(10),
            ws_ticket_ttl: Duration::from_secs(30),
            ws_ticket_cap: 1024,
            vitals_interval_ms: 2000,
            process_interval_ms: 2000,
            vitals_persist_every_ms: 10_000,
            fleet_push_every: Duration::from_secs(2),
            vitals_retention_ms: 7 * 24 * 60 * 60 * 1000,
        }
    }
}

#[derive(Clone)]
pub struct AppState {
    pub db: Arc<Db>,
    pub broker: Arc<Broker>,
    pub opts: Arc<HubOptions>,
    pub shutdown: watch::Receiver<bool>,
}

impl AppState {
    /// Fleet rows: registered, non-revoked nodes with live vitals. A database
    /// error is returned (and logged), never turned into an empty fleet, which
    /// would tell every UI that all nodes vanished.
    pub fn fleet(&self) -> Result<Vec<NodeSummary>, crate::db::DbError> {
        let nodes = self.db.list_nodes().inspect_err(|e| {
            tracing::error!("could not list nodes for the fleet view: {e}");
        })?;
        Ok(nodes
            .into_iter()
            .filter(|n| !n.revoked)
            .map(|n| {
                let online = n.online && self.broker.is_connected(&n.id);
                NodeSummary {
                    latest_vitals: self.broker.latest_vitals(&n.id),
                    id: n.id,
                    name: n.name,
                    online,
                    last_seen_ms: n.last_seen_ms,
                    host_info: n.host_info,
                    capabilities: n.capabilities,
                }
            })
            .collect())
    }

    /// Push the current fleet to every UI; skipped (already logged) on a database error.
    pub fn publish_fleet(&self) {
        if let Ok(nodes) = self.fleet() {
            self.broker.publish(UiServerMessage::Fleet { nodes });
        }
    }
}

/// `Authorization: Bearer <token>` value, if present.
pub(crate) fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
        .map(str::trim)
        .filter(|t| !t.is_empty())
}

pub(crate) fn unauthorized() -> Response {
    (StatusCode::UNAUTHORIZED, "unauthorized").into_response()
}

/// A database fault while checking a token: not the caller's fault, and not a
/// reason for clients to discard their token (they sign out / give up on 401).
pub(crate) fn auth_unavailable(what: &str, e: &crate::db::DbError) -> Response {
    tracing::error!("{what} authentication failed on a database error: {e}");
    (StatusCode::SERVICE_UNAVAILABLE, "token store unavailable").into_response()
}

/// Extractor: a valid, non-revoked UI token. Yields the actor string.
pub struct UiActor(pub String);

impl FromRequestParts<AppState> for UiActor {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let token = bearer(&parts.headers).ok_or_else(unauthorized)?;
        match state.db.authenticate_ui(token) {
            Ok(Some(label)) => Ok(UiActor(format!("ui-token:{label}"))),
            Ok(None) => Err(unauthorized()),
            Err(e) => Err(auth_unavailable("UI", &e)),
        }
    }
}

async fn api_not_found() -> Response {
    (StatusCode::NOT_FOUND, "not found").into_response()
}

pub fn router(state: AppState) -> Router {
    let api = Router::new()
        .route("/api/nodes", get(rest::list_nodes))
        .route("/api/nodes/{id}/vitals", get(rest::node_vitals))
        .route("/api/nodes/{id}/actions", post(rest::submit_action))
        .route("/api/audit", get(rest::list_audit))
        .route("/api/{*rest}", any(api_not_found))
        .route("/ws/agent", get(agent_ws::handler))
        .route("/ws/ui", get(ui_ws::handler));

    let app = match &state.opts.ui_dist {
        Some(dist) => {
            let index = dist.join("index.html");
            api.fallback_service(ServeDir::new(dist).fallback(ServeFile::new(index)))
        }
        None => api,
    };
    app.with_state(state)
}
