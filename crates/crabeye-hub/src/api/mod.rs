//! Axum router: `/ws/agent`, `/ws/ui`, `/api/*` (Bearer auth) and the static UI.

pub mod agent_ws;
pub mod rest;
pub mod ticket;
pub mod ui_ws;

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::Router;
use tokio::sync::{watch, Notify};
use tower_http::services::{ServeDir, ServeFile};

use crabeye_proto::NodeSummary;
use crabeye_proto::UiServerMessage;
use crabeye_proto::WS_TICKET_TTL_MS;

use crate::broker::Broker;
use crate::db::{Db, DbError};
use ticket::TicketStore;

/// Tunables (defaults follow the Phase 1 spec).
#[derive(Debug, Clone)]
pub struct HubOptions {
    pub ui_dist: Option<PathBuf>,
    pub heartbeat_timeout: Duration,
    pub hello_timeout: Duration,
    pub action_timeout: Duration,
    /// Single Docker container start/stop/restart: above the agent's 10 s
    /// Docker stop grace (`t=10`) plus the inspect and the call itself.
    pub action_timeout_container: Duration,
    /// Stack restarts run one container at a time (open question Q3): the
    /// wait when the hub does not know the stack's size, and the minimum.
    pub action_timeout_stack: Duration,
    /// Per container the stack restart will restart (its non-protected
    /// members, from the cached Docker snapshot).
    pub action_timeout_stack_per_member: Duration,
    /// The longest stack restart wait, however many members.
    pub action_timeout_stack_max: Duration,
    pub ws_ticket_ttl: Duration,
    pub ws_ticket_cap: usize,
    pub vitals_interval_ms: u64,
    pub process_interval_ms: u64,
    pub vitals_persist_every_ms: i64,
    pub fleet_push_every: Duration,
    pub vitals_retention_ms: i64,
    /// Firewall apply / confirm / rollback ([`firewall_action_timeout`]).
    pub action_timeout_firewall: Duration,
    /// Phase 4 `DockerPrune` (containers one by one, image and build-cache
    /// prunes): `DOCKER_PRUNE_WAIT_MS`.
    pub action_timeout_prune: Duration,
    /// Phase 4: at most one `RefreshSmart` forwarded per node this often.
    pub refresh_smart_every: Duration,
    /// Fail2ban ban / unban / whitelist ([`fail2ban_action_timeout`]).
    pub action_timeout_fail2ban: Duration,
    /// The hub's own addresses (its bound address, `--public-ip`): passed
    /// with every security action and never banned or denied.
    pub hub_ips: Vec<std::net::IpAddr>,
    /// How long a graceful stop waits for action tasks still finalizing
    /// their audit rows (a client may have walked away); what is left is
    /// failed by the startup sweep of the next start (R4-L1).
    pub shutdown_grace: Duration,
}

impl Default for HubOptions {
    fn default() -> Self {
        Self {
            ui_dist: None,
            heartbeat_timeout: Duration::from_secs(30),
            hello_timeout: Duration::from_secs(10),
            action_timeout: Duration::from_secs(10),
            action_timeout_container: Duration::from_secs(25),
            action_timeout_stack: Duration::from_secs(60),
            action_timeout_stack_per_member: Duration::from_secs(25),
            action_timeout_stack_max: Duration::from_secs(300),
            ws_ticket_ttl: Duration::from_millis(WS_TICKET_TTL_MS),
            ws_ticket_cap: 1024,
            vitals_interval_ms: 2000,
            process_interval_ms: 2000,
            vitals_persist_every_ms: 10_000,
            fleet_push_every: Duration::from_secs(2),
            vitals_retention_ms: 7 * 24 * 60 * 60 * 1000,
            action_timeout_firewall: firewall_action_timeout(),
            action_timeout_prune: Duration::from_millis(crabeye_proto::DOCKER_PRUNE_WAIT_MS),
            refresh_smart_every: Duration::from_secs(10),
            action_timeout_fail2ban: fail2ban_action_timeout(),
            hub_ips: Vec::new(),
            shutdown_grace: Duration::from_secs(10),
        }
    }
}

/// How long the hub waits for a stack restart's verdict: `members` (the
/// containers it will restart) times the per-member wait, at least
/// `action_timeout_stack` and at most `action_timeout_stack_max`; with an
/// unknown size, `action_timeout_stack`.
pub fn stack_action_timeout(opts: &HubOptions, members: Option<usize>) -> Duration {
    let floor = opts.action_timeout_stack;
    let Some(n) = members else { return floor };
    let scaled = opts
        .action_timeout_stack_per_member
        .saturating_mul(u32::try_from(n).unwrap_or(u32::MAX));
    scaled.max(floor).min(opts.action_timeout_stack_max.max(floor))
}

/// How long the hub waits for a firewall action's verdict (P3-M1): the
/// agent may run two helper calls (status for its guard, then the apply),
/// each up to its wait plus the kill grace, and after an apply without an
/// answer read the helper's records; plus a margin. 70 s with the defaults.
pub fn firewall_action_timeout() -> Duration {
    use crabeye_proto::sec_helper::{
        SEC_HELPER_KILL_GRACE_MS, SEC_HELPER_RECONCILE_TIMEOUT_MS, SEC_HELPER_TIMEOUT_MS,
    };
    let per_call = SEC_HELPER_TIMEOUT_MS + SEC_HELPER_KILL_GRACE_MS;
    Duration::from_millis(2 * per_call + SEC_HELPER_RECONCILE_TIMEOUT_MS + 6_000)
}

/// How long the hub waits for a Fail2ban action's verdict (P3R2-M5): one
/// helper call, up to its wait plus the kill grace, plus a margin. 30 s with
/// the defaults (the generic 10 s ended the row "timed out" for a ban that
/// then completed).
pub fn fail2ban_action_timeout() -> Duration {
    use crabeye_proto::sec_helper::{SEC_HELPER_KILL_GRACE_MS, SEC_HELPER_TIMEOUT_MS};
    Duration::from_millis(SEC_HELPER_TIMEOUT_MS + SEC_HELPER_KILL_GRACE_MS + 3_000)
}

/// The audit message of a row the startup sweep finalizes (R4-L1).
pub const STRANDED_AUDIT_MESSAGE: &str = "hub restarted before the verdict; outcome unknown";

/// The audit message of a firewall change row the startup sweep finalizes:
/// older than [`STRANDED_FIREWALL_HORIZON`], so no dead-man's switch can
/// still be running for it. A late `FirewallResolved` still replaces it.
pub const STRANDED_FIREWALL_MESSAGE: &str =
    "hub restarted and the agent never reported how this firewall change ended (an unconfirmed change rolls back on the node)";

/// A pending firewall change row younger than this survives the startup
/// sweep: its switch may still run (the helper accepts windows up to 600 s,
/// plus the apply itself), and the agent re-sends its resolution.
pub const STRANDED_FIREWALL_HORIZON: Duration = Duration::from_secs(15 * 60);

/// Action tasks still running (pending row, dispatch, wait, finalize), so a
/// graceful stop can wait for them (R4-L1).
#[derive(Default)]
pub struct ActionTasks {
    running: AtomicUsize,
    idle: Notify,
}

/// Held by one action task; dropping it marks the task done.
pub struct ActionTaskGuard(Arc<ActionTasks>);

impl Drop for ActionTaskGuard {
    fn drop(&mut self) {
        if self.0.running.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.0.idle.notify_waiters();
        }
    }
}

impl ActionTasks {
    pub fn enter(self: &Arc<Self>) -> ActionTaskGuard {
        self.running.fetch_add(1, Ordering::SeqCst);
        ActionTaskGuard(self.clone())
    }

    pub fn running(&self) -> usize {
        self.running.load(Ordering::SeqCst)
    }

    /// Wait until no action task runs, at most `limit`; true when idle.
    pub async fn wait_idle(&self, limit: Duration) -> bool {
        tokio::time::timeout(limit, async {
            loop {
                let notified = self.idle.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if self.running() == 0 {
                    return;
                }
                notified.await;
            }
        })
        .await
        .is_ok()
    }
}

#[derive(Clone)]
pub struct AppState {
    pub db: Arc<Db>,
    pub broker: Arc<Broker>,
    pub opts: Arc<HubOptions>,
    pub shutdown: watch::Receiver<bool>,
    pub tickets: Arc<TicketStore>,
    pub actions: Arc<ActionTasks>,
}

impl AppState {
    /// Run a synchronous rusqlite call on the blocking pool, never on the
    /// async runtime (a busy database must not stall sockets and timers).
    pub async fn db<T, F>(&self, f: F) -> Result<T, DbError>
    where
        T: Send + 'static,
        F: FnOnce(&Db) -> Result<T, DbError> + Send + 'static,
    {
        run_db(self.db.clone(), f).await
    }

    /// Fleet rows: registered, non-revoked nodes with live vitals. A database
    /// error is returned (and logged), never turned into an empty fleet, which
    /// would tell every UI that all nodes vanished.
    pub async fn fleet(&self) -> Result<Vec<NodeSummary>, DbError> {
        let nodes = self.db(|db| db.list_nodes()).await.inspect_err(|e| {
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
    pub async fn publish_fleet(&self) {
        if let Ok(nodes) = self.fleet().await {
            self.broker.publish(UiServerMessage::Fleet { nodes });
        }
    }
}

/// [`AppState::db`] without the state (startup and background tasks).
pub async fn run_db<T, F>(db: Arc<Db>, f: F) -> Result<T, DbError>
where
    T: Send + 'static,
    F: FnOnce(&Db) -> Result<T, DbError> + Send + 'static,
{
    tokio::task::spawn_blocking(move || f(&db))
        .await
        .map_err(|e| DbError::Task(e.to_string()))?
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

/// Extractor: the TCP peer of the request (the operator's address as the
/// hub sees it). `X-Forwarded-For` is ignored on purpose: there are no
/// trusted proxies in the MVP. `None` when the server runs without
/// connect info.
pub struct PeerAddr(pub Option<std::net::IpAddr>);

impl<S: Send + Sync> FromRequestParts<S> for PeerAddr {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(PeerAddr(
            parts
                .extensions
                .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
                .map(|c| crabeye_proto::security::canonical_ip(c.0.ip())),
        ))
    }
}

/// Extractor: a valid, non-revoked UI token. Yields the actor string.
pub struct UiActor(pub String);

impl FromRequestParts<AppState> for UiActor {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let token = bearer(&parts.headers).ok_or_else(unauthorized)?.to_string();
        match state.db(move |db| db.authenticate_ui(&token)).await {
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
        .route("/api/ws-ticket", post(ticket::issue))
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
