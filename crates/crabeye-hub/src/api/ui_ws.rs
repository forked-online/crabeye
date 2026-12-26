//! `/ws/ui`: live fleet push, refcounted per-node process subscriptions and
//! Phase 2 topic subscriptions (unit lists, Docker, logs, container stats).
//!
//! Auth: a single-use `?ticket=` from `POST /api/ws-ticket` (browsers cannot
//! set headers on a WebSocket), or an `Authorization: Bearer` header for
//! non-browser clients. The long-lived UI token is never accepted in the URL.

use std::collections::{HashMap, HashSet};

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::Response;
use futures_util::{SinkExt, StreamExt};
use tokio::sync::broadcast::error::RecvError;

use crabeye_proto::{decode, encode, StreamTopic, UiClientMessage, UiServerMessage};

use super::{auth_unavailable, bearer, unauthorized, AppState, PeerAddr};

/// UI -> Hub frames are tiny; anything bigger is hostile.
const MAX_UI_FRAME: usize = 64 * 1024;
/// Topic subscriptions one socket may hold at once.
pub const MAX_TOPICS_PER_SOCKET: usize = 64;

pub async fn handler(
    State(st): State<AppState>,
    PeerAddr(peer): PeerAddr,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
    ws: WebSocketUpgrade,
) -> Response {
    let actor = if let Some(ticket) = q.get("ticket") {
        match st.tickets.redeem(ticket) {
            Some(actor) => actor,
            None => return unauthorized(),
        }
    } else if let Some(token) = bearer(&headers) {
        let token = token.to_string();
        match st.db(move |db| db.authenticate_ui(&token)).await {
            Ok(Some(label)) => format!("ui-token:{label}"),
            Ok(None) => return unauthorized(),
            Err(e) => return auth_unavailable("UI socket", &e),
        }
    } else {
        // `?token=` (Phase 1) is gone: tokens must not appear in URLs.
        return unauthorized();
    };
    ws.max_message_size(MAX_UI_FRAME)
        .max_frame_size(MAX_UI_FRAME)
        .on_upgrade(move |socket| session(st, socket, actor, peer))
}

fn frame(msg: &UiServerMessage) -> Option<Message> {
    match encode(msg) {
        Ok(t) => Some(Message::Text(t.into())),
        Err(e) => {
            tracing::warn!("could not encode UI frame: {e}");
            None
        }
    }
}

/// The `(node, topic)` a frame belongs to, if it is a topic frame.
fn topic_of(msg: &UiServerMessage) -> Option<(&str, StreamTopic)> {
    match msg {
        UiServerMessage::SystemdUnits { node_id, .. } => Some((node_id, StreamTopic::SystemdUnits)),
        UiServerMessage::DockerSnapshot { node_id, .. } => Some((node_id, StreamTopic::Docker)),
        UiServerMessage::LogBatch { node_id, batch } => Some((
            node_id,
            StreamTopic::Logs {
                source: batch.source.clone(),
            },
        )),
        UiServerMessage::ContainerStats { node_id, stats } => Some((
            node_id,
            StreamTopic::ContainerStats {
                id: stats.id.clone(),
            },
        )),
        UiServerMessage::StreamError { node_id, topic, .. } => Some((node_id, topic.clone())),
        UiServerMessage::SecuritySnapshot { node_id, .. } => Some((node_id, StreamTopic::Security)),
        UiServerMessage::StorageSnapshot { node_id, .. } | UiServerMessage::DiskIo { node_id, .. } => {
            Some((node_id, StreamTopic::Storage))
        }
        _ => None,
    }
}

async fn session(st: AppState, socket: WebSocket, actor: String, peer: Option<std::net::IpAddr>) {
    let (mut sink, mut stream) = socket.split();
    // An open UI socket marks an active operator (protected from bans/denies).
    let peer_id = peer.map(|ip| st.broker.register_ui_peer(ip));
    // A countdown already running reaches a UI that opens late.
    for msg in st.broker.firewall_pending_frames() {
        let Some(f) = frame(&msg) else { continue };
        if sink.send(f).await.is_err() {
            if let Some(id) = peer_id {
                st.broker.unregister_ui_peer(id);
            }
            return;
        }
    }
    let mut events = st.broker.ui_events();
    let mut subs: HashSet<String> = HashSet::new();
    let mut topics: HashSet<(String, StreamTopic)> = HashSet::new();
    let mut ticker = tokio::time::interval(st.opts.fleet_push_every);
    let mut shutdown = st.shutdown.clone();

    loop {
        let out: Option<UiServerMessage> = tokio::select! {
            _ = shutdown.changed() => break,
            // A database error never sends an empty fleet (logged in fleet()); a
            // heartbeat goes instead, so the UI's silence watchdog only fires
            // for a hub that really stopped answering.
            _ = ticker.tick() => Some(match st.fleet().await {
                Ok(nodes) => UiServerMessage::Fleet { nodes },
                Err(_) => UiServerMessage::Heartbeat { ts_unix_ms: crate::db::now_ms() },
            }),
            ev = events.recv() => match ev {
                Ok(UiServerMessage::ProcessSnapshot { ref node_id, .. }) if !subs.contains(node_id) => None,
                Ok(msg) => {
                    let wanted = topic_of(&msg).is_none_or(|(node, topic)| topics.contains(&(node.to_string(), topic)));
                    wanted.then_some(msg)
                }
                Err(RecvError::Lagged(n)) => {
                    // Lost log batches show up in the UI as a seq gap.
                    tracing::warn!(actor = %actor, "UI socket lagged; {n} broadcast frames skipped");
                    None
                }
                Err(RecvError::Closed) => break,
            },
            incoming = stream.next() => match incoming {
                Some(Ok(Message::Text(t))) => match decode::<UiClientMessage>(t.as_str()) {
                    Ok(UiClientMessage::SubscribeNode { node_id }) => {
                        if subs.insert(node_id.clone()) {
                            st.broker.subscribe(&node_id);
                            st.broker.latest_snapshot(&node_id)
                        } else {
                            None
                        }
                    }
                    Ok(UiClientMessage::UnsubscribeNode { node_id }) => {
                        if subs.remove(&node_id) {
                            st.broker.unsubscribe(&node_id);
                        }
                        None
                    }
                    Ok(UiClientMessage::Subscribe { node_id, topic }) => {
                        let key = (node_id.clone(), topic.clone());
                        if topics.contains(&key) {
                            None
                        } else if topics.len() >= MAX_TOPICS_PER_SOCKET {
                            tracing::warn!(actor = %actor, "UI socket hit {MAX_TOPICS_PER_SOCKET} topics; subscription ignored");
                            None
                        } else {
                            topics.insert(key);
                            // Every cached frame but the last goes out here
                            // (Storage: the snapshot before the I/O sample).
                            let mut replay = st.broker.subscribe_topic_replay(&node_id, &topic);
                            let last = replay.pop();
                            let mut closed = false;
                            for msg in replay {
                                let Some(f) = frame(&msg) else { continue };
                                if sink.send(f).await.is_err() {
                                    closed = true;
                                    break;
                                }
                            }
                            if closed {
                                break;
                            }
                            last
                        }
                    }
                    Ok(UiClientMessage::Unsubscribe { node_id, topic }) => {
                        if topics.remove(&(node_id.clone(), topic.clone())) {
                            st.broker.unsubscribe_topic(&node_id, &topic);
                        }
                        None
                    }
                    // Only from a socket that holds the node's Storage topic.
                    Ok(UiClientMessage::RefreshSmart { node_id }) => {
                        if topics.contains(&(node_id.clone(), StreamTopic::Storage))
                            && !st.broker.refresh_smart(&node_id, st.opts.refresh_smart_every)
                        {
                            tracing::debug!(actor = %actor, node = %node_id, "RefreshSmart not forwarded (agent too old or within the flood guard)");
                        }
                        None
                    }
                    Err(_) => break,
                },
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => None,
                _ => break,
            },
        };
        if let Some(msg) = out {
            let Some(f) = frame(&msg) else { continue };
            if sink.send(f).await.is_err() {
                break;
            }
        }
    }

    if let Some(id) = peer_id {
        st.broker.unregister_ui_peer(id);
    }
    for node_id in subs {
        st.broker.unsubscribe(&node_id);
    }
    for (node_id, topic) in topics {
        st.broker.unsubscribe_topic(&node_id, &topic);
    }
}
