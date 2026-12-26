//! REST endpoints (all require a UI bearer token). Every database call runs on
//! the blocking pool through `AppState::db`.

use std::collections::HashMap;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;

use crabeye_proto::fail2ban::{whitelist_add_refusal, whitelist_remove_refusal};
use crabeye_proto::security::ip_protection_reason;
use crabeye_proto::{
    blocking_rule_refusal, firewall_change_refusal, ActionReport, ActionRequest, ActionStatus,
    ActionSubmission, AuditEntry, FirewallChange, ModuleState, ProtectedIps, UiServerMessage,
    DEFAULT_SSH_PORT,
};

use super::{AppState, PeerAddr, UiActor};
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

/// The hub's own check of a security action, before anything is dispatched
/// (the agent and the helper check again). Uses the cached Security snapshot
/// when one exists; without it, blocking rules are checked against port 22.
pub fn hub_security_refusal(
    st: &AppState,
    node_id: &str,
    request: &ActionRequest,
    protected: &ProtectedIps,
) -> Option<String> {
    match request {
        ActionRequest::BanIp { ip, .. } => ip_protection_reason(*ip, protected),
        ActionRequest::AddWhitelist { cidr, .. } => whitelist_add_refusal(cidr),
        ActionRequest::RemoveWhitelist { cidr, .. } => whitelist_remove_refusal(cidr, protected),
        ActionRequest::FirewallChange { change } => {
            if let Some(p) = st.broker.firewall_pending(node_id) {
                return Some(format!(
                    "another firewall change ({}) is awaiting confirmation",
                    p.change_id
                ));
            }
            match st.broker.cached_firewall(node_id) {
                Some(fw) if fw.state == ModuleState::Available => {
                    firewall_change_refusal(change, &fw, protected)
                }
                cached => match change {
                    FirewallChange::AddRule { rule } => {
                        let ssh = cached
                            .map(|fw| fw.ssh_ports)
                            .filter(|p| !p.is_empty())
                            .unwrap_or_else(|| vec![DEFAULT_SSH_PORT]);
                        blocking_rule_refusal(rule, &ssh, protected)
                    }
                    _ => None,
                },
            }
        }
        _ => None,
    }
}

/// Write `audit_log(pending)`, dispatch to the agent, then finalize with its
/// verdict (and report). Validation is the typed body (an invalid unit name or
/// container id never decodes: 422, nothing audited) plus the reason check.
/// Security actions also carry the hub's and the operators' addresses (the
/// request's TCP peer and every open UI socket; `X-Forwarded-For` is
/// ignored); a firewall change the agent applied answers 202 with the row
/// still pending (it is finalized by the agent's `FirewallResolved`).
pub async fn submit_action(
    UiActor(actor): UiActor,
    PeerAddr(peer): PeerAddr,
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
        run_action(st, actor, node_id, peer, body.request, reason).await
    });
    match run.await {
        Ok(Ok(RunOutcome::Final(entry))) => Json(*entry).into_response(),
        Ok(Ok(RunOutcome::FirewallPending(entry))) => {
            (StatusCode::ACCEPTED, Json(*entry)).into_response()
        }
        Ok(Err(e)) => internal(e),
        Err(e) => internal(e),
    }
}

/// How a detached action run ended.
enum RunOutcome {
    /// The row is final (verdict, refusal, timeout or not dispatched).
    Final(Box<AuditEntry>),
    /// The agent applied a firewall change and its timer runs: the row stays
    /// pending (with the countdown report) until the agent's `FirewallResolved`.
    FirewallPending(Box<AuditEntry>),
}

/// Write `audit_log(pending)`, dispatch, wait for the verdict and finalize,
/// publishing both rows. Runs detached from the HTTP request.
async fn run_action(
    st: AppState,
    actor: String,
    node_id: String,
    peer: Option<std::net::IpAddr>,
    request: ActionRequest,
    reason: String,
) -> Result<RunOutcome, String> {
    // Audit first: nothing is dispatched unless the pending row is durable.
    let (a, n, r, why) = (actor, node_id.clone(), request.clone(), reason);
    let pending = st
        .db(move |db| db.audit_create_pending(&a, &n, &r, &why))
        .await
        .map_err(|e| e.to_string())?;
    st.broker.publish(UiServerMessage::Audit(pending.clone()));

    let too_old = st
        .broker
        .agent_protocol(&node_id)
        .is_some_and(|v| v < request.min_protocol());
    let timeout = match &request {
        ActionRequest::DockerStackRestart(r) => super::stack_action_timeout(
            &st.opts,
            st.broker.stack_restart_members(&node_id, r.project.as_str()),
        ),
        ActionRequest::DockerContainer { .. } => st.opts.action_timeout_container,
        ActionRequest::DockerPrune { .. } => st.opts.action_timeout_prune,
        ActionRequest::FirewallChange { .. }
        | ActionRequest::ConfirmFirewallChange { .. }
        | ActionRequest::RollbackFirewallChange { .. } => st.opts.action_timeout_firewall,
        ActionRequest::BanIp { .. }
        | ActionRequest::UnbanIp { .. }
        | ActionRequest::AddWhitelist { .. }
        | ActionRequest::RemoveWhitelist { .. } => st.opts.action_timeout_fail2ban,
        _ => st.opts.action_timeout,
    };
    let is_firewall_change = matches!(request, ActionRequest::FirewallChange { .. });
    let protected = if request.is_security() {
        ProtectedIps {
            hub: st.opts.hub_ips.clone(),
            operators: peer.into_iter().chain(st.broker.ui_peer_ips()).collect(),
        }
        .normalized()
    } else {
        ProtectedIps::default()
    };
    let hub_refusal = if request.is_security() && !too_old {
        hub_security_refusal(&st, &node_id, &request, &protected)
    } else {
        None
    };

    let (status, message, finished, report): (ActionStatus, String, i64, Option<ActionReport>) =
        if too_old {
            (ActionStatus::Failed, AGENT_TOO_OLD.to_string(), now_ms(), None)
        } else if let Some(why) = hub_refusal {
            (ActionStatus::Denied, why, now_ms(), None)
        } else {
            match st.broker.dispatch_with(&node_id, &pending.id, request, protected) {
                Err(BrokerError::NotConnected(_)) => (
                    ActionStatus::Failed,
                    "node not connected; nothing was dispatched".to_string(),
                    now_ms(),
                    None,
                ),
                Ok(rx) => match tokio::time::timeout(timeout, rx).await {
                    Ok(Ok(res))
                        if res.status == ActionStatus::Pending
                            && is_firewall_change
                            && matches!(res.report, Some(ActionReport::FirewallPending(_))) =>
                    {
                        let entry = record_firewall_pending(&st, &node_id, &pending.id, res.report).await?;
                        // The resolution may have overtaken the verdict (B-L3).
                        if entry.status != ActionStatus::Pending {
                            return Ok(RunOutcome::Final(Box::new(entry)));
                        }
                        return Ok(RunOutcome::FirewallPending(Box::new(entry)));
                    }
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
    Ok(RunOutcome::Final(Box::new(entry)))
}

/// The agent applied a firewall change and its timer runs: keep the row
/// pending with the countdown report, cache the countdown (the hub's guard
/// and late UIs read it) and tell every UI; a row the agent's resolution
/// already finalized is returned as it is (B-L3). Runs in the detached task,
/// so a client that walked away does not skip it.
async fn record_firewall_pending(
    st: &AppState,
    node_id: &str,
    id: &str,
    report: Option<ActionReport>,
) -> Result<AuditEntry, String> {
    let (p, report) = match report {
        Some(ActionReport::FirewallPending(p)) => (p.clone(), ActionReport::FirewallPending(p)),
        _ => return Err("firewall pending report missing".to_string()),
    };
    let rid = id.to_string();
    let entry = st
        .db(move |db| db.audit_attach_report(&rid, &report))
        .await
        .map_err(|e| e.to_string())?;
    // A row the agent's resolution already finalized (it overtook this
    // verdict) gets no countdown: caching it would refuse the node's next
    // change and show a dead countdown (B-L3).
    if entry.status == ActionStatus::Pending {
        st.broker.on_firewall_pending(node_id, p);
        st.broker.publish(UiServerMessage::Audit(entry.clone()));
    }
    Ok(entry)
}
