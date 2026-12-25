//! REST endpoints (all require a UI bearer token).

use std::collections::HashMap;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;

use crabeye_proto::{ActionStatus, ActionSubmission, AuditEntry, UiServerMessage};

use super::{AppState, UiActor};
use crate::broker::BrokerError;
use crate::db::now_ms;

const MAX_REASON_CHARS: usize = 500;

/// Audit message for a Phase 2 action aimed at a Phase 1 agent (P2-M5 red: unused).
pub const AGENT_TOO_OLD: &str = "agent too old for this action; nothing was dispatched";

fn internal(e: impl std::fmt::Display) -> Response {
    tracing::error!("internal error: {e}");
    (StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response()
}

pub async fn list_nodes(_actor: UiActor, State(st): State<AppState>) -> Response {
    match st.fleet() {
        Ok(nodes) => Json(nodes).into_response(),
        // Logged in fleet(); the client gets no database detail.
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not read the fleet",
        )
            .into_response(),
    }
}

pub async fn node_vitals(
    _actor: UiActor,
    State(st): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let now = now_ms();
    let from = q
        .get("from")
        .and_then(|v| v.parse().ok())
        .unwrap_or(now - 3_600_000);
    let to = q.get("to").and_then(|v| v.parse().ok()).unwrap_or(now);
    match st.db.query_vitals(&id, from, to) {
        Ok(rows) => Json(rows).into_response(),
        Err(e) => internal(e),
    }
}

pub async fn list_audit(
    _actor: UiActor,
    State(st): State<AppState>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let limit = q
        .get("limit")
        .and_then(|v| v.parse().ok())
        .unwrap_or(200usize);
    match st.db.audit_list(limit) {
        Ok(rows) => Json(rows).into_response(),
        Err(e) => internal(e),
    }
}

/// Write `audit_log(pending)`, dispatch to the agent, then finalize with its verdict.
pub async fn submit_action(
    UiActor(actor): UiActor,
    State(st): State<AppState>,
    Path(node_id): Path<String>,
    Json(body): Json<ActionSubmission>,
) -> Response {
    let reason = body.reason.trim();
    if reason.is_empty() || reason.chars().count() > MAX_REASON_CHARS {
        return (StatusCode::BAD_REQUEST, "reason must be 1-500 characters").into_response();
    }
    match st.db.get_node(&node_id) {
        Ok(Some(n)) if !n.revoked => {}
        Ok(_) => return (StatusCode::NOT_FOUND, "unknown node").into_response(),
        Err(e) => return internal(e),
    }

    // Audit first: nothing is dispatched unless the pending row is durable.
    let pending = match st
        .db
        .audit_create_pending(&actor, &node_id, &body.request, reason)
    {
        Ok(p) => p,
        Err(e) => return internal(e),
    };
    st.broker.publish(UiServerMessage::Audit(pending.clone()));

    let (status, message, finished) = match st.broker.dispatch(&node_id, &pending.id, body.request)
    {
        Err(BrokerError::NotConnected(_)) => (
            ActionStatus::Failed,
            "node not connected; nothing was dispatched".to_string(),
            now_ms(),
        ),
        Ok(rx) => match tokio::time::timeout(st.opts.action_timeout, rx).await {
            Ok(Ok(res)) if res.status != ActionStatus::Pending => {
                (res.status, res.message, res.finished_at_ms)
            }
            Ok(Ok(_)) => (
                ActionStatus::Failed,
                "agent returned an invalid pending verdict".to_string(),
                now_ms(),
            ),
            Ok(Err(_)) => (
                ActionStatus::Failed,
                "agent disconnected before replying".to_string(),
                now_ms(),
            ),
            Err(_) => {
                st.broker.cancel(&pending.id);
                (
                    ActionStatus::Failed,
                    "timed out waiting for the agent's verdict".to_string(),
                    now_ms(),
                )
            }
        },
    };

    let entry: AuditEntry = match st
        .db
        .audit_finalize(&pending.id, status, &message, finished)
    {
        Ok(e) => e,
        Err(e) => return internal(e),
    };
    st.broker.publish(UiServerMessage::Audit(entry.clone()));
    Json(entry).into_response()
}
