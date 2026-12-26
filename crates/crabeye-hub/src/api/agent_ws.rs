//! `/ws/agent`: per-node token auth, 4 MiB frame cap, heartbeat timeout.

use std::time::Duration;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::Response;
use futures_util::{SinkExt, StreamExt};
use tokio::sync::mpsc;
use tokio::time::Instant;

use crabeye_proto::{
    decode, encode, AgentMessage, FirewallChangeResolution, HubMessage,
    UiServerMessage, MAX_WS_FRAME_BYTES,
};

use super::{auth_unavailable, bearer, unauthorized, AppState};
use crate::db::{now_ms, NodeRow};

pub async fn handler(
    State(st): State<AppState>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let Some(token) = bearer(&headers).map(str::to_string) else {
        return unauthorized();
    };
    let node = match st.db(move |db| db.authenticate_agent(&token)).await {
        Ok(Some(n)) => n,
        Ok(None) => return unauthorized(),
        // A database fault is not a bad token: 503 (logged), so the agent keeps its token and retries.
        Err(e) => return auth_unavailable("agent", &e),
    };
    ws.max_message_size(MAX_WS_FRAME_BYTES)
        .max_frame_size(MAX_WS_FRAME_BYTES)
        .on_upgrade(move |socket| session(st, node, socket))
}

fn text(msg: &HubMessage) -> Option<Message> {
    match encode(msg) {
        Ok(t) => Some(Message::Text(t.into())),
        Err(e) => {
            tracing::warn!("could not encode hub frame: {e}");
            None
        }
    }
}

/// Persisting vitals/online state is best effort (the live stream goes on),
/// but a failure must be visible in the hub log.
fn log_db_err<T>(what: &str, node: &str, r: Result<T, crate::db::DbError>) {
    if let Err(e) = r {
        tracing::warn!(node, "could not {what}: {e}");
    }
}

async fn set_online(st: &AppState, node: &NodeRow, online: bool) -> Result<(), crate::db::DbError> {
    let id = node.id.clone();
    st.db(move |db| db.set_online(&id, online, now_ms())).await
}

/// What the hub does with an agent's `FirewallResolved` once its audit row
/// was written (or not).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolutionDisposition {
    /// Send `FirewallResolvedAck` (the agent and the helper forget it).
    pub ack: bool,
    /// Tell every UI (`FirewallResolved`: banner, countdown closes).
    pub announce: bool,
}

/// `write`: the audit row's update; `countdown_cached`: the hub still holds
/// this change's countdown.
///
/// - Written: acked and announced.
/// - Refused (`Conflict`: the row is already final; `NotFound`: no such row):
///   acked so the agent forgets it, announced only to close a countdown the
///   hub still shows for it (B-L1: a late, contradicting resolution is never
///   broadcast as if the change had just ended).
/// - Any other error (busy, I/O, a failed task): the row is still pending,
///   so the UIs hear that the change ended, but no ack: the agent keeps the
///   resolution and sends it again (B-L2).
pub fn resolution_disposition(
    write: &Result<crabeye_proto::AuditEntry, crate::db::DbError>,
    countdown_cached: bool,
) -> ResolutionDisposition {
    use crate::db::DbError;
    match write {
        Ok(_) => ResolutionDisposition { ack: true, announce: true },
        Err(DbError::Conflict(_) | DbError::NotFound(_)) => ResolutionDisposition {
            ack: true,
            announce: countdown_cached,
        },
        Err(_) => ResolutionDisposition { ack: false, announce: true },
    }
}

/// Record a firewall change's resolution on its audit row: finalizes a
/// pending row, replaces a provisional failure (P3-M1) or a rollback_failed
/// (G2-L1), otherwise changes nothing (a repeat).
async fn finalize_firewall_change(
    st: &AppState,
    node: &NodeRow,
    r: FirewallChangeResolution,
) -> Result<crabeye_proto::AuditEntry, crate::db::DbError> {
    let id = r.change_id.as_str().to_string();
    let node_id = node.id.clone();
    let result = st
        .db(move |db| db.audit_resolve_firewall_change(&id, &node_id, &r))
        .await;
    match &result {
        Ok(entry) => st.broker.publish(UiServerMessage::Audit(entry.clone())),
        Err(crate::db::DbError::Conflict(m)) => {
            tracing::debug!(node = %node.name, "firewall resolution already recorded: {m}");
        }
        Err(e) => tracing::warn!(node = %node.name, "could not record a firewall resolution: {e}"),
    }
    result
}

async fn session(st: AppState, node: NodeRow, socket: WebSocket) {
    let (mut sink, mut stream) = socket.split();

    // 1. Hello (bounded wait).
    let hello = tokio::time::timeout(st.opts.hello_timeout, stream.next()).await;
    let (host_info, capabilities, protocol_version) = match hello {
        Ok(Some(Ok(Message::Text(t)))) => match decode::<AgentMessage>(t.as_str()) {
            Ok(AgentMessage::Hello {
                host_info,
                capabilities,
                protocol_version,
                ..
            }) => (host_info, capabilities, protocol_version),
            _ => {
                tracing::warn!(node = %node.name, "first frame was not Hello; closing");
                return;
            }
        },
        _ => {
            tracing::warn!(node = %node.name, "no Hello before timeout; closing");
            return;
        }
    };
    let id = node.id.clone();
    if let Err(e) = st
        .db(move |db| db.record_hello(&id, &host_info, &capabilities, now_ms()))
        .await
    {
        tracing::error!(node = %node.name, "could not record Hello, closing: {e}");
        return;
    }
    if let Err(e) = set_online(&st, &node, true).await {
        tracing::error!(node = %node.name, "could not mark node online, closing: {e}");
        return;
    }
    let welcome = HubMessage::Welcome {
        node_id: node.id.clone(),
        vitals_interval_ms: st.opts.vitals_interval_ms,
    };
    let Some(welcome) = text(&welcome) else {
        log_db_err("mark node offline", &node.name, set_online(&st, &node, false).await);
        return;
    };
    if sink.send(welcome).await.is_err() {
        log_db_err("mark node offline", &node.name, set_online(&st, &node, false).await);
        return;
    }

    let (tx, mut rx) = mpsc::unbounded_channel::<HubMessage>();
    let ack_tx = tx.clone();
    let conn_id = st
        .broker
        .register_agent_with_protocol(&node.id, tx, protocol_version);
    st.publish_fleet().await;
    tracing::info!(node = %node.name, "agent online");

    let mut shutdown = st.shutdown.clone();
    let mut last_seen = Instant::now();
    let mut last_persist_ms: i64 = i64::MIN;
    loop {
        let deadline = last_seen + st.opts.heartbeat_timeout;
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => {
                tracing::warn!(node = %node.name, "heartbeat timeout");
                break;
            }
            _ = shutdown.changed() => break,
            out = rx.recv() => {
                let Some(msg) = out else { break };
                let Some(frame) = text(&msg) else { continue };
                if sink.send(frame).await.is_err() {
                    break;
                }
            }
            incoming = stream.next() => {
                let msg = match incoming {
                    Some(Ok(Message::Text(t))) => t,
                    Some(Ok(Message::Ping(_) | Message::Pong(_))) => {
                        last_seen = Instant::now();
                        continue;
                    }
                    Some(Ok(Message::Binary(_))) => {
                        tracing::warn!(node = %node.name, "binary frame rejected");
                        break;
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Err(e)) => {
                        tracing::warn!(node = %node.name, "agent socket error: {e}");
                        break;
                    }
                };
                last_seen = Instant::now();
                match decode::<AgentMessage>(msg.as_str()) {
                    Ok(AgentMessage::Heartbeat { .. }) | Ok(AgentMessage::Hello { .. }) => {}
                    Ok(AgentMessage::Vitals(v)) => {
                        if v.ts_unix_ms.saturating_sub(last_persist_ms) >= st.opts.vitals_persist_every_ms {
                            last_persist_ms = v.ts_unix_ms;
                            let (id, sample) = (node.id.clone(), v.clone());
                            log_db_err("persist vitals", &node.name, st.db(move |db| db.insert_vitals(&id, &sample)).await);
                            log_db_err("mark node online", &node.name, set_online(&st, &node, true).await);
                        }
                        st.broker.on_vitals(&node.id, v);
                    }
                    Ok(AgentMessage::ProcessSnapshot { ts_unix_ms, socket_visibility, processes }) => {
                        st.broker.on_snapshot(&node.id, ts_unix_ms, socket_visibility, processes);
                    }
                    Ok(AgentMessage::ActionResult(r)) => {
                        st.broker.on_action_result(r);
                    }
                    Ok(AgentMessage::CapabilitiesChanged { capabilities }) => {
                        let id = node.id.clone();
                        log_db_err("record capabilities", &node.name, st.db(move |db| db.set_capabilities(&id, &capabilities)).await);
                        st.publish_fleet().await;
                    }
                    Ok(AgentMessage::SystemdUnits(s)) => st.broker.on_units(&node.id, s),
                    Ok(AgentMessage::DockerSnapshot(s)) => st.broker.on_docker(&node.id, s),
                    Ok(AgentMessage::LogBatch(b)) => st.broker.on_log_batch(&node.id, b),
                    Ok(AgentMessage::ContainerStats(s)) => st.broker.on_stats(&node.id, s),
                    Ok(AgentMessage::StreamError { topic, message }) => {
                        st.broker.on_stream_error(&node.id, topic, message);
                    }
                    Ok(AgentMessage::SecuritySnapshot(s)) => st.broker.on_security(&node.id, *s),
                    Ok(AgentMessage::FirewallPending(p)) => st.broker.on_firewall_pending(&node.id, p),
                    Ok(AgentMessage::FirewallResolved(r)) => {
                        let write = finalize_firewall_change(&st, &node, r.clone()).await;
                        let cached = st.broker.firewall_pending(&node.id).is_some_and(|p| p.change_id == r.change_id);
                        let d = resolution_disposition(&write, cached);
                        if d.announce {
                            st.broker.on_firewall_resolved(&node.id, r.clone());
                        }
                        // The agent re-sends until it hears this.
                        if d.ack {
                            let _ = ack_tx.send(HubMessage::FirewallResolvedAck { change_id: r.change_id });
                        }
                    }
                    Ok(AgentMessage::StorageSnapshot(s)) => st.broker.on_storage(&node.id, *s),
                    Ok(AgentMessage::DiskIo(s)) => st.broker.on_disk_io(&node.id, s),
                    Err(e) => {
                        tracing::warn!(node = %node.name, "invalid agent frame: {e}");
                        break;
                    }
                }
            }
        }
    }

    if st.broker.unregister_agent(&node.id, conn_id) {
        log_db_err("mark node offline", &node.name, set_online(&st, &node, false).await);
        st.publish_fleet().await;
        tracing::info!(node = %node.name, "agent offline");
    }
    let _ = tokio::time::timeout(Duration::from_secs(1), sink.close()).await;
}
