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
    decode, encode, AgentMessage, HostInfo, HubMessage, ModuleState, NodeCapabilities, MAX_WS_FRAME_BYTES,
    PROTOCOL_VERSION,
};

use crate::actions::{now_unix_ms, ActionRunner, NixSignalSender, SignalGuard};
use crate::config::{AgentConfig, HostInfoOverride};
use crate::docker::{DockerActionHandler, DockerModule, DockerSettings};
use crate::procfs::vitals::VitalsSampler;
use crate::procfs::{ProcFs, ProcessCollector, SelfIdentity};
use crate::security::SecurityModule;
use crate::storage::StorageModule;
use crate::streams::{LatestLane, Lanes, StreamContext, TopicManager, STREAM_LANE_CAPACITY};
use crate::systemd::{SystemdActionHandler, SystemdModule, SystemdSettings};

/// How often bus/socket probes re-run (a `CapabilitiesChanged` goes out on change).
pub const REPROBE_EVERY: Duration = Duration::from_secs(30);

/// Everything a session needs besides the config.
#[derive(Clone)]
pub struct AgentRuntime {
    pub fs: ProcFs,
    pub me: SelfIdentity,
    pub runner: Arc<ActionRunner>,
    pub heartbeat_every: Duration,
    pub systemd: Option<Arc<SystemdModule>>,
    pub docker: Option<Arc<DockerModule>>,
    pub streams: Arc<StreamContext>,
    pub reprobe_every: Duration,
    /// Shown instead of the probed host identity (config `[host_info_override]`).
    pub host_info_override: Option<HostInfoOverride>,
    /// Phase 3: Fail2ban, firewall and Effective Exposure through the helper.
    pub security: Option<Arc<SecurityModule>>,
    /// Phase 4: storage pools, disk I/O (and SMART, Docker df).
    pub storage: Option<Arc<StorageModule>>,
}

/// Session ids for the dead-man's switch (a change belongs to the session that applied it).
static NEXT_SESSION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

impl AgentRuntime {
    /// Real host `/proc`, real `kill(2)`, the default bus and Docker paths.
    pub fn host() -> Self {
        Self::for_config(&AgentConfig::new("ws://127.0.0.1:7474/ws/agent", "unused"))
    }

    /// Real host `/proc` and `kill(2)`; systemd and Docker at the paths in `cfg`.
    pub fn for_config(cfg: &AgentConfig) -> Self {
        let systemd = Arc::new(SystemdModule::new(SystemdSettings::from_config(cfg)));
        let docker = Arc::new(DockerModule::new(DockerSettings::from_config(cfg)));
        let mut rt = Self::with_modules(Some(systemd.clone()), Some(docker.clone()));
        let security = Arc::new(SecurityModule::for_config(cfg, rt.fs.clone(), rt.me, Some(docker.clone())));
        let mut streams = StreamContext::new(Some(systemd), Some(docker.clone()));
        streams.journalctl = cfg.journalctl_path.clone().into_os_string();
        streams.security = Some(security.clone());
        let storage = Arc::new(StorageModule::for_root(cfg.storage.test_root.clone())
                .with_helper(security.helper())
                .with_docker(docker.clone()));
        if let Some(root) = &cfg.storage.test_root {
            tracing::warn!(
                "storage reads a SIMULATED tree at {} ([storage] test_root, showcase only)",
                root.display()
            );
        }
        streams.storage = Some(storage.clone());
        rt.storage = Some(storage);
        rt.streams = Arc::new(streams);
        rt.host_info_override = cfg.host_info_override.clone();
        rt.security = Some(security);
        rt
    }

    /// Real `/proc` and `kill(2)` with the given modules (tests pass fakes).
    pub fn with_modules(
        systemd: Option<Arc<SystemdModule>>,
        docker: Option<Arc<DockerModule>>,
    ) -> Self {
        let fs = ProcFs::host();
        let me = SelfIdentity::current();
        let guard = SignalGuard::new(fs.clone(), me, NixSignalSender);
        let mut runner = ActionRunner::new(vec![Box::new(guard)]);
        if let Some(s) = &systemd {
            runner = runner.with_async(Arc::new(SystemdActionHandler::new(s.clone())));
        }
        if let Some(d) = &docker {
            runner = runner.with_async(Arc::new(DockerActionHandler::new(d.clone())));
        }
        Self {
            fs,
            me,
            runner: Arc::new(runner),
            heartbeat_every: Duration::from_secs(10),
            streams: Arc::new(StreamContext::new(systemd.clone(), docker.clone())),
            systemd,
            docker,
            reprobe_every: REPROBE_EVERY,
            host_info_override: None,
            security: None,
            storage: None,
        }
    }

    /// The host identity sent in `Hello` (probed, then the config override).
    pub fn host_info(&self) -> HostInfo {
        let info = self.fs.host_info();
        match &self.host_info_override {
            Some(o) => o.apply(info),
            None => info,
        }
    }

    /// Probe every module now and build the capability set.
    pub async fn probe_capabilities(&self) -> NodeCapabilities {
        let processes = self.process_module_state();
        let (sys, user) = match &self.systemd {
            Some(s) => {
                s.probe().await;
                s.capabilities().await
            }
            None => (ModuleState::Unavailable, ModuleState::Unavailable),
        };
        let docker = match &self.docker {
            Some(d) => d.probe().await.0,
            None => ModuleState::Unavailable,
        };
        let phase2 = NodeCapabilities::phase2(processes, sys, user, docker);
        let phase3 = match &self.security {
            Some(sec) => {
                let p = sec.probe().await;
                if let Some(st) = &self.storage {
                    st.set_smart_probe(p.smart, p.smart_detail.clone());
                }
                NodeCapabilities::phase3(phase2, p.helper, p.fail2ban, p.firewall)
            }
            None => phase2,
        };
        match &self.storage {
            Some(st) => NodeCapabilities::phase4(phase3, st.capability().await, st.smart_capability().await),
            None => phase3,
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
    let hub_ip = match ws.get_ref() {
        tokio_tungstenite::MaybeTlsStream::Plain(tcp) => tcp.peer_addr().ok().map(|a| a.ip()),
        _ => None,
    };
    let (mut sink, mut stream) = ws.split();

    // Hello -> Welcome.
    let rt_info = rt.clone();
    let host_info = tokio::task::spawn_blocking(move || rt_info.host_info())
        .await
        .map_err(|e| ClientError::Protocol(e.to_string()))?;
    let capabilities = rt.probe_capabilities().await;
    let hello = AgentMessage::Hello {
        agent_version: env!("CARGO_PKG_VERSION").to_string(),
        protocol_version: PROTOCOL_VERSION,
        host_info,
        capabilities,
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

    // Writer task: two lanes. The unbounded lane (vitals, heartbeats,
    // snapshots, results) goes first; the bounded lane carries log batches and
    // stats, so a slow hub fills the agent's log rings instead of its memory.
    // Unit and Docker snapshots go through a latest-only lane between the two.
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<AgentMessage>();
    let (stream_tx, mut stream_rx) = mpsc::channel::<AgentMessage>(STREAM_LANE_CAPACITY);
    let latest = LatestLane::new();
    let writer_latest = latest.clone();
    let writer = tokio::spawn(async move {
        'write: loop {
            let next: Vec<AgentMessage> = tokio::select! {
                biased;
                m = out_rx.recv() => match m {
                    Some(m) => vec![m],
                    None => break,
                },
                () = writer_latest.ready() => writer_latest.take(),
                m = stream_rx.recv() => match m {
                    Some(m) => vec![m],
                    None => break,
                },
            };
            for msg in next {
                let frame = match text(&msg) {
                    Ok(frame) => frame,
                    Err(e) => {
                        tracing::warn!("could not encode agent frame: {e}");
                        continue;
                    }
                };
                if sink.send(frame).await.is_err() {
                    break 'write;
                }
            }
        }
        let _ = sink.close().await;
    });

    let sampler = Arc::new(Mutex::new(VitalsSampler::new(rt.fs.clone())));
    let collector = Arc::new(Mutex::new(ProcessCollector::new(rt.fs.clone(), rt.me)));
    let mut vitals_tick = ticker(vitals_every);
    let mut hb_tick = ticker(rt.heartbeat_every);
    let mut proc_tick: Option<Interval> = None;
    let mut topics = TopicManager::with_latest(
        rt.streams.clone(),
        Lanes {
            out: out_tx.clone(),
            stream: stream_tx.clone(),
        },
        latest,
    );
    drop(stream_tx);
    let session_id = NEXT_SESSION.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if let Some(sec) = &rt.security {
        sec.set_hub_ips(hub_ip.map(|ip| vec![crabeye_proto::security::canonical_ip(ip)]).unwrap_or_default());
        sec.deadman.attach(session_id, out_tx.clone()).await;
    }
    let mut reprobe_tick = ticker(rt.reprobe_every);
    reprobe_tick.reset();
    let last_caps = Arc::new(tokio::sync::Mutex::new(capabilities));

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
            _ = reprobe_tick.tick() => {
                // One re-probe at a time: a slow bus skips ticks instead of
                // piling up probes behind it.
                match last_caps.clone().try_lock_owned() {
                    Ok(mut last) => {
                        let rt = rt.clone();
                        let tx = out_tx.clone();
                        tokio::spawn(async move {
                            let now = rt.probe_capabilities().await;
                            if now != *last {
                                *last = now;
                                let _ = tx.send(AgentMessage::CapabilitiesChanged { capabilities: now });
                            }
                        });
                    }
                    Err(_) => tracing::debug!("capability re-probe still running; tick skipped"),
                }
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
                    Ok(HubMessage::ExecuteSecurityAction { action_id, request, protected_ips }) if rt.security.is_some() => {
                        let sec = rt.security.clone();
                        let tx = out_tx.clone();
                        tokio::spawn(async move {
                            let Some(sec) = sec else { return };
                            let v = sec.execute(&action_id, &request, &protected_ips).await;
                            let result = crabeye_proto::ActionResult {
                                action_id,
                                status: v.status,
                                message: v.message,
                                finished_at_ms: now_unix_ms(),
                                report: v.report,
                            };
                            tracing::info!(action_id = %result.action_id, status = ?result.status, "{}", result.message);
                            if tx.send(AgentMessage::ActionResult(result)).is_err() {
                                tracing::warn!("hub connection closed before the security action result could be sent");
                            }
                        });
                    }
                    // Security actions without a security module (and any
                    // ExecuteAction) go through the runner.
                    Ok(HubMessage::ExecuteAction { action_id, request })
                    | Ok(HubMessage::ExecuteSecurityAction { action_id, request, .. }) => {
                        let runner = rt.runner.clone();
                        let tx = out_tx.clone();
                        tokio::spawn(async move {
                            let result = runner.run(action_id, request).await;
                            tracing::info!(action_id = %result.action_id, status = ?result.status, "{}", result.message);
                            if tx.send(AgentMessage::ActionResult(result)).is_err() {
                                tracing::warn!("hub connection closed before the action result could be sent; the hub times the action out");
                            }
                        });
                    }
                    Ok(HubMessage::Welcome { .. }) => {}
                    Ok(HubMessage::RefreshSmart) => match &rt.storage {
                        Some(st) => st.refresh_smart(),
                        None => tracing::debug!("RefreshSmart: no storage module on this agent"),
                    },
                    Ok(HubMessage::FirewallResolvedAck { change_id }) => {
                        tracing::debug!(%change_id, "firewall resolution acknowledged");
                        if let Some(sec) = rt.security.clone() {
                            tokio::spawn(async move { sec.deadman.ack(&change_id).await });
                        }
                    }
                    Ok(HubMessage::SetStream { topic, enabled }) => {
                        tracing::debug!(?topic, enabled, "stream topic");
                        topics.set(topic, enabled);
                    }
                    Err(e) => break Err(ClientError::Protocol(e.to_string())),
                }
            }
        }
    };
    drop(topics);
    if let Some(sec) = rt.security.clone() {
        // Losing the hub that applied a firewall change rolls it back now.
        tokio::spawn(async move { sec.deadman.detach(session_id).await });
    }
    drop(out_tx);
    writer.abort();
    end
}

/// Reconnect forever with exponential backoff + jitter until `shutdown`.
pub async fn run_forever(cfg: AgentConfig, rt: AgentRuntime, shutdown: impl Future<Output = ()>) {
    tokio::pin!(shutdown);
    if let Some(sec) = &rt.security {
        // Pick up a firewall change left pending by a previous run.
        sec.deadman.recover().await;
    }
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
