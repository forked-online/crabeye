//! Outbound WebSocket client: dials the Hub, streams vitals (2s), heartbeats
//! (10s), on-demand process snapshots and runs `ExecuteAction` requests.

use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use rand::Rng;
use tokio::sync::mpsc;
use tokio::time::{interval, Interval, MissedTickBehavior};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};

use crabeye_proto::{
    decode, encode, AgentMessage, HubMessage, ModuleState, NodeCapabilities, MAX_WS_FRAME_BYTES,
    PROTOCOL_VERSION,
};

use crate::actions::{now_unix_ms, ActionRunner, NixSignalSender, SignalGuard};
use crate::config::AgentConfig;
use crate::procfs::vitals::VitalsSampler;
use crate::procfs::{ProcFs, ProcessCollector, SelfIdentity};

/// Everything a session needs besides the config.
#[derive(Clone)]
pub struct AgentRuntime {
    pub fs: ProcFs,
    pub me: SelfIdentity,
    pub runner: Arc<ActionRunner>,
    pub heartbeat_every: Duration,
}

impl AgentRuntime {
    /// Real host `/proc`, real `kill(2)`.
    pub fn host() -> Self {
        let fs = ProcFs::host();
        let me = SelfIdentity::current();
        let guard = SignalGuard::new(fs.clone(), me, NixSignalSender);
        Self {
            fs,
            me,
            runner: Arc::new(ActionRunner::new(vec![Box::new(guard)])),
            heartbeat_every: Duration::from_secs(10),
        }
    }

    /// `Restricted` when other users' `fd/` tables are unreadable (no CAP_DAC_READ_SEARCH).
    fn process_module_state(&self) -> ModuleState {
        match std::fs::read_dir(self.fs.proc_path("1/fd")) {
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => ModuleState::Restricted,
            _ => ModuleState::Available,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionEnd {
    /// Hub closed the socket (or it dropped).
    Closed,
}

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("hub rejected the agent token (401)")]
    Unauthorized,
    #[error("connect failed: {0}")]
    Connect(String),
    #[error("protocol error: {0}")]
    Protocol(String),
}

fn text(msg: &AgentMessage) -> Result<Message, ClientError> {
    encode(msg)
        .map(Message::text)
        .map_err(|e| ClientError::Protocol(e.to_string()))
}

async fn tick_opt(i: &mut Option<Interval>) {
    match i {
        Some(i) => {
            i.tick().await;
        }
        None => std::future::pending().await,
    }
}

fn ticker(every: Duration) -> Interval {
    let mut i = interval(every.max(Duration::from_millis(200)));
    i.set_missed_tick_behavior(MissedTickBehavior::Delay);
    i
}

/// One connection lifetime.
pub async fn run_session(cfg: &AgentConfig, rt: &AgentRuntime) -> Result<SessionEnd, ClientError> {
    let mut req = cfg
        .hub_url
        .as_str()
        .into_client_request()
        .map_err(|e| ClientError::Connect(e.to_string()))?;
    let auth = HeaderValue::from_str(&format!("Bearer {}", cfg.token))
        .map_err(|_| ClientError::Connect("token is not a valid header value".into()))?;
    req.headers_mut().insert("Authorization", auth);
    let ws_cfg = WebSocketConfig::default()
        .max_message_size(Some(MAX_WS_FRAME_BYTES))
        .max_frame_size(Some(MAX_WS_FRAME_BYTES));
    let (ws, _) = tokio_tungstenite::connect_async_with_config(req, Some(ws_cfg), true)
        .await
        .map_err(|e| match e {
            WsError::Http(resp) if resp.status().as_u16() == 401 => ClientError::Unauthorized,
            other => ClientError::Connect(other.to_string()),
        })?;
    let (mut sink, mut stream) = ws.split();

    // Hello -> Welcome.
    let fs = rt.fs.clone();
    let host_info = tokio::task::spawn_blocking(move || fs.host_info())
        .await
        .map_err(|e| ClientError::Protocol(e.to_string()))?;
    let hello = AgentMessage::Hello {
        agent_version: env!("CARGO_PKG_VERSION").to_string(),
        protocol_version: PROTOCOL_VERSION,
        host_info,
        capabilities: NodeCapabilities::phase1(rt.process_module_state()),
    };
    sink.send(text(&hello)?)
        .await
        .map_err(|e| ClientError::Connect(e.to_string()))?;
    let vitals_every = match tokio::time::timeout(Duration::from_secs(10), stream.next()).await {
        Ok(Some(Ok(Message::Text(t)))) => match decode::<HubMessage>(t.as_str()) {
            Ok(HubMessage::Welcome {
                vitals_interval_ms, ..
            }) => Duration::from_millis(vitals_interval_ms),
            _ => return Err(ClientError::Protocol("expected Welcome".into())),
        },
        _ => return Err(ClientError::Protocol("no Welcome from hub".into())),
    };

    // Writer task: everything outbound goes through one channel.
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<AgentMessage>();
    let writer = tokio::spawn(async move {
        while let Some(msg) = out_rx.recv().await {
            let frame = match text(&msg) {
                Ok(frame) => frame,
                Err(e) => {
                    tracing::warn!("could not encode agent frame: {e}");
                    continue;
                }
            };
            if sink.send(frame).await.is_err() {
                break;
            }
        }
        let _ = sink.close().await;
    });

    let sampler = Arc::new(Mutex::new(VitalsSampler::new(rt.fs.clone())));
    let collector = Arc::new(Mutex::new(ProcessCollector::new(rt.fs.clone(), rt.me)));
    let mut vitals_tick = ticker(vitals_every);
    let mut hb_tick = ticker(rt.heartbeat_every);
    let mut proc_tick: Option<Interval> = None;

    let snapshot = |collector: Arc<Mutex<ProcessCollector>>,
                    tx: mpsc::UnboundedSender<AgentMessage>| {
        tokio::task::spawn_blocking(move || {
            let snap = collector
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .snapshot();
            let _ = tx.send(AgentMessage::ProcessSnapshot {
                ts_unix_ms: now_unix_ms(),
                socket_visibility: snap.socket_visibility,
                processes: snap.processes,
            });
        })
    };

    let end = loop {
        tokio::select! {
            _ = vitals_tick.tick() => {
                let s = sampler.clone();
                let tx = out_tx.clone();
                tokio::task::spawn_blocking(move || {
                    let v = s.lock().unwrap_or_else(|e| e.into_inner()).sample(now_unix_ms());
                    match v {
                        Ok(v) => { let _ = tx.send(AgentMessage::Vitals(v)); }
                        Err(e) => tracing::warn!("vitals sample failed: {e}"),
                    }
                });
            }
            _ = hb_tick.tick() => {
                let _ = out_tx.send(AgentMessage::Heartbeat { ts_unix_ms: now_unix_ms() });
            }
            _ = tick_opt(&mut proc_tick) => {
                snapshot(collector.clone(), out_tx.clone());
            }
            incoming = stream.next() => {
                let t = match incoming {
                    Some(Ok(Message::Text(t))) => t,
                    Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => continue,
                    Some(Ok(Message::Binary(_))) => break Err(ClientError::Protocol("unexpected binary frame".into())),
                    Some(Ok(Message::Close(_))) | None => break Ok(SessionEnd::Closed),
                    Some(Err(e)) => break Err(ClientError::Connect(e.to_string())),
                };
                match decode::<HubMessage>(t.as_str()) {
                    Ok(HubMessage::SetProcessStream { enabled, interval_ms }) => {
                        if enabled {
                            proc_tick = Some(ticker(Duration::from_millis(interval_ms)));
                        } else {
                            proc_tick = None;
                        }
                    }
                    Ok(HubMessage::ExecuteAction { action_id, request }) => {
                        let runner = rt.runner.clone();
                        let tx = out_tx.clone();
                        tokio::task::spawn_blocking(move || {
                            let result = runner.execute(&action_id, &request);
                            tracing::info!(action_id = %result.action_id, status = ?result.status, "{}", result.message);
                            if tx.send(AgentMessage::ActionResult(result)).is_err() {
                                tracing::warn!("hub connection closed before the action result could be sent; the hub times the action out");
                            }
                        });
                    }
                    Ok(HubMessage::Welcome { .. }) => {}
                    // Phase 2 topics: the hub only sends these to agents that advertise
                    // the module, which this agent does not do yet.
                    Ok(HubMessage::SetStream { topic, enabled }) => {
                        tracing::debug!(?topic, enabled, "stream topic not handled by this agent yet");
                    }
                    Err(e) => break Err(ClientError::Protocol(e.to_string())),
                }
            }
        }
    };
    drop(out_tx);
    writer.abort();
    end
}

/// Reconnect forever with exponential backoff + jitter until `shutdown`.
pub async fn run_forever(cfg: AgentConfig, rt: AgentRuntime, shutdown: impl Future<Output = ()>) {
    tokio::pin!(shutdown);
    let mut attempt: u32 = 0;
    loop {
        let result = tokio::select! {
            r = run_session(&cfg, &rt) => r,
            _ = &mut shutdown => return,
        };
        match result {
            Ok(SessionEnd::Closed) => {
                tracing::warn!("hub connection closed; reconnecting");
                attempt = 0;
            }
            Err(ClientError::Unauthorized) => {
                tracing::error!(
                    "hub rejected this node's token (revoked or wrong); retrying with backoff"
                );
            }
            Err(e) => tracing::warn!("{e}"),
        }
        let delay = backoff_delay(attempt, rand::rng().random::<f64>());
        attempt = attempt.saturating_add(1);
        tokio::select! {
            _ = tokio::time::sleep(delay) => {}
            _ = &mut shutdown => return,
        }
    }
}

/// Delay before reconnect `attempt` (0-based): 1s doubling to 30s, scaled by
/// `jitter` in `[0, 1)` to between 80% and 120%.
pub fn backoff_delay(attempt: u32, jitter: f64) -> Duration {
    const CAP_MS: u64 = 30_000;
    let base_ms = if attempt >= 5 {
        CAP_MS
    } else {
        (1_000u64 << attempt).min(CAP_MS)
    };
    let jitter = if jitter.is_finite() {
        jitter.clamp(0.0, 1.0)
    } else {
        0.5
    };
    let factor = 0.8 + 0.4 * jitter;
    let ms = (base_ms as f64 * factor).round();
    Duration::from_millis(if ms.is_finite() && ms >= 0.0 {
        ms as u64
    } else {
        base_ms
    })
}
