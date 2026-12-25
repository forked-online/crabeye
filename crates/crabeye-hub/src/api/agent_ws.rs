//! `/ws/agent`: per-node token auth, 4 MiB frame cap, heartbeat timeout.

use std::time::Duration;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::Response;
use futures_util::{SinkExt, StreamExt};
use tokio::sync::mpsc;
use tokio::time::Instant;

use crabeye_proto::{decode, encode, AgentMessage, HubMessage, MAX_WS_FRAME_BYTES};

use super::{auth_unavailable, bearer, unauthorized, AppState};
use crate::db::{now_ms, NodeRow};

pub async fn handler(
    State(st): State<AppState>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let Some(token) = bearer(&headers) else {
        return unauthorized();
    };
    let node = match st.db.authenticate_agent(token) {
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

async fn session(st: AppState, node: NodeRow, socket: WebSocket) {
    let (mut sink, mut stream) = socket.split();

    // 1. Hello (bounded wait).
    let hello = tokio::time::timeout(st.opts.hello_timeout, stream.next()).await;
    let (host_info, capabilities) = match hello {
        Ok(Some(Ok(Message::Text(t)))) => match decode::<AgentMessage>(t.as_str()) {
            Ok(AgentMessage::Hello {
                host_info,
                capabilities,
                ..
            }) => (host_info, capabilities),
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
    let now = now_ms();
    if let Err(e) = st.db.record_hello(&node.id, &host_info, &capabilities, now) {
        tracing::error!(node = %node.name, "could not record Hello, closing: {e}");
        return;
    }
    if let Err(e) = st.db.set_online(&node.id, true, now) {
        tracing::error!(node = %node.name, "could not mark node online, closing: {e}");
        return;
    }
    let welcome = HubMessage::Welcome {
        node_id: node.id.clone(),
        vitals_interval_ms: st.opts.vitals_interval_ms,
    };
    let Some(welcome) = text(&welcome) else {
        log_db_err(
            "mark node offline",
            &node.name,
            st.db.set_online(&node.id, false, now_ms()),
        );
        return;
    };
    if sink.send(welcome).await.is_err() {
        log_db_err(
            "mark node offline",
            &node.name,
            st.db.set_online(&node.id, false, now_ms()),
        );
        return;
    }

    let (tx, mut rx) = mpsc::unbounded_channel::<HubMessage>();
    let conn_id = st.broker.register_agent(&node.id, tx);
    st.publish_fleet();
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
                            log_db_err("persist vitals", &node.name, st.db.insert_vitals(&node.id, &v));
                            log_db_err("mark node online", &node.name, st.db.set_online(&node.id, true, now_ms()));
                        }
                        st.broker.on_vitals(&node.id, v);
                    }
                    Ok(AgentMessage::ProcessSnapshot { ts_unix_ms, socket_visibility, processes }) => {
                        st.broker.on_snapshot(&node.id, ts_unix_ms, socket_visibility, processes);
                    }
                    Ok(AgentMessage::ActionResult(r)) => {
                        st.broker.on_action_result(r);
                    }
                    // Phase 2 frames: broker routing lands with the hub milestone.
                    Ok(AgentMessage::CapabilitiesChanged { .. }
                        | AgentMessage::SystemdUnits(_)
                        | AgentMessage::DockerSnapshot(_)
                        | AgentMessage::LogBatch(_)
                        | AgentMessage::ContainerStats(_)
                        | AgentMessage::StreamError { .. }) => {}
                    Err(e) => {
                        tracing::warn!(node = %node.name, "invalid agent frame: {e}");
                        break;
                    }
                }
            }
        }
    }

    if st.broker.unregister_agent(&node.id, conn_id) {
        log_db_err(
            "mark node offline",
            &node.name,
            st.db.set_online(&node.id, false, now_ms()),
        );
        st.publish_fleet();
        tracing::info!(node = %node.name, "agent offline");
    }
    let _ = tokio::time::timeout(Duration::from_secs(1), sink.close()).await;
}
