//! `/ws/ui`: live fleet push + refcounted per-node process subscriptions.
//!
//! Browsers cannot set headers on a WebSocket, so the UI token may also be
//! passed as `?token=` (loopback/Tailscale only; never logged).

use std::collections::{HashMap, HashSet};

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::Response;
use futures_util::{SinkExt, StreamExt};
use tokio::sync::broadcast::error::RecvError;

use crabeye_proto::{decode, encode, UiClientMessage, UiServerMessage};

use super::{auth_unavailable, bearer, unauthorized, AppState};

/// UI -> Hub frames are tiny; anything bigger is hostile.
const MAX_UI_FRAME: usize = 64 * 1024;

pub async fn handler(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
    ws: WebSocketUpgrade,
) -> Response {
    let token = bearer(&headers).or_else(|| q.get("token").map(String::as_str));
    match token.map(|t| st.db.authenticate_ui(t)) {
        Some(Ok(Some(_))) => {}
        Some(Err(e)) => return auth_unavailable("UI socket", &e),
        _ => return unauthorized(),
    }
    ws.max_message_size(MAX_UI_FRAME)
        .max_frame_size(MAX_UI_FRAME)
        .on_upgrade(move |socket| session(st, socket))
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

async fn session(st: AppState, socket: WebSocket) {
    let (mut sink, mut stream) = socket.split();
    let mut events = st.broker.ui_events();
    let mut subs: HashSet<String> = HashSet::new();
    let mut ticker = tokio::time::interval(st.opts.fleet_push_every);
    let mut shutdown = st.shutdown.clone();

    loop {
        let out: Option<UiServerMessage> = tokio::select! {
            _ = shutdown.changed() => break,
            // A database error skips this tick (logged in fleet()) rather than sending an empty fleet.
            _ = ticker.tick() => st.fleet().ok().map(|nodes| UiServerMessage::Fleet { nodes }),
            ev = events.recv() => match ev {
                Ok(UiServerMessage::ProcessSnapshot { ref node_id, .. }) if !subs.contains(node_id) => None,
                Ok(msg) => Some(msg),
                Err(RecvError::Lagged(_)) => None,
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
                    // Phase 2 topics: refcounted routing lands with the hub milestone.
                    Ok(UiClientMessage::Subscribe { .. } | UiClientMessage::Unsubscribe { .. }) => None,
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

    for node_id in subs {
        st.broker.unsubscribe(&node_id);
    }
}
