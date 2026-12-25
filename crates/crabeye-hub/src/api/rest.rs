//! REST endpoints (all require a UI bearer token). Every database call runs on
//! the blocking pool through `AppState::db`.

use std::collections::HashMap;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;

use crabeye_proto::{
    ActionReport, ActionRequest, ActionStatus, ActionSubmission, AuditEntry, UiServerMessage,
    MIN_PROTOCOL_PHASE2,
};

use super::{AppState, UiActor};
use crate::broker::BrokerError;
use crate::db::now_ms;

const MAX_REASON_CHARS: usize = 500;

/// Audit message for a Phase 2 action aimed at a Phase 1 agent.
pub const AGENT_TOO_OLD: &str = "agent too old for this action; nothing was dispatched";

fn internal(e: impl std::fmt::Display) -> Response {
    tracing::error!("internal error: {e}");
    (StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response()
}

pub async fn list_nodes(_actor: UiActor, State(st): State<AppState>) -> Response {
    match st.fleet().await {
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
    match st.db(move |db| db.query_vitals(&id, from, to)).await {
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
    match st.db(move |db| db.audit_list(limit)).await {
        Ok(rows) => Json(rows).into_response(),
        Err(e) => internal(e),
    }
}

/// Write `audit_log(pending)`, dispatch to the agent, then finalize with its
/// verdict (and report). Validation is the typed body (an invalid unit name or
/// container id never decodes: 422, nothing audited) plus the reason check.
pub async fn submit_action(
    UiActor(actor): UiActor,
    State(st): State<AppState>,
    Path(node_id): Path<String>,
    Json(body): Json<ActionSubmission>,
) -> Response {
    let reason = body.reason.trim().to_string();
    if reason.is_empty() || reason.chars().count() > MAX_REASON_CHARS {
        return (StatusCode::BAD_REQUEST, "reason must be 1-500 characters").into_response();
    }
    let id = node_id.clone();
    match st.db(move |db| db.get_node(&id)).await {
        Ok(Some(n)) if !n.revoked => {}
        Ok(_) => return (StatusCode::NOT_FOUND, "unknown node").into_response(),
        Err(e) => return internal(e),
    }

    // The pending row, dispatch, wait and finalize run in their own task: the
    // request future is dropped when the client goes away, and the row must
    // still end with the agent's verdict (or "timed out") rather than stay
    // pending forever (R3-M2). The handler only awaits the task's result.
    // The task is tracked so a graceful stop waits for it (R4-L1).
    let tracked = st.actions.enter();
    let run = tokio::spawn(async move {
        let _tracked = tracked;
        run_action(st, actor, node_id, body.request, reason).await
    });
    match run.await {
        Ok(Ok(entry)) => Json(entry).into_response(),
        Ok(Err(e)) => internal(e),
        Err(e) => internal(e),
    }
}

/// Write `audit_log(pending)`, dispatch, wait for the verdict and finalize,
/// publishing both rows. Runs detached from the HTTP request.
async fn run_action(
    st: AppState,
    actor: String,
    node_id: String,
    request: ActionRequest,
    reason: String,
) -> Result<AuditEntry, String> {
    // Audit first: nothing is dispatched unless the pending row is durable.
    let (a, n, r, why) = (actor, node_id.clone(), request.clone(), reason);
    let pending = st
        .db(move |db| db.audit_create_pending(&a, &n, &r, &why))
        .await
        .map_err(|e| e.to_string())?;
    st.broker.publish(UiServerMessage::Audit(pending.clone()));

    let phase2 = !matches!(request, ActionRequest::SignalProcess { .. });
    let too_old = phase2
        && st
            .broker
            .agent_protocol(&node_id)
            .is_some_and(|v| v < MIN_PROTOCOL_PHASE2);
    let timeout = match &request {
        ActionRequest::DockerStackRestart(r) => super::stack_action_timeout(
            &st.opts,
            st.broker.stack_restart_members(&node_id, r.project.as_str()),
        ),
        ActionRequest::DockerContainer { .. } => st.opts.action_timeout_container,
        _ => st.opts.action_timeout,
    };

    let (status, message, finished, report): (ActionStatus, String, i64, Option<ActionReport>) =
        if too_old {
            (ActionStatus::Failed, AGENT_TOO_OLD.to_string(), now_ms(), None)
        } else {
            match st.broker.dispatch(&node_id, &pending.id, request) {
                Err(BrokerError::NotConnected(_)) => (
                    ActionStatus::Failed,
                    "node not connected; nothing was dispatched".to_string(),
                    now_ms(),
                    None,
                ),
                Ok(rx) => match tokio::time::timeout(timeout, rx).await {
                    Ok(Ok(res)) if res.status != ActionStatus::Pending => {
                        (res.status, res.message, res.finished_at_ms, res.report)
                    }
                    Ok(Ok(_)) => (
                        ActionStatus::Failed,
                        "agent returned an invalid pending verdict".to_string(),
                        now_ms(),
                        None,
                    ),
                    Ok(Err(_)) => (
                        ActionStatus::Failed,
                        "agent disconnected before replying".to_string(),
                        now_ms(),
                        None,
                    ),
                    Err(_) => {
                        st.broker.cancel(&pending.id);
                        (
                            ActionStatus::Failed,
                            "timed out waiting for the agent's verdict".to_string(),
                            now_ms(),
                            None,
                        )
                    }
                },
            }
        };

    let pid = pending.id.clone();
    let entry: AuditEntry = st
        .db(move |db| {
            db.audit_finalize_with_report(&pid, status, &message, finished, report.as_ref())
        })
        .await
        .map_err(|e| e.to_string())?;
    st.broker.publish(UiServerMessage::Audit(entry.clone()));
    Ok(entry)
}
