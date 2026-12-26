//! In-memory live state: connected agents, refcounted on-demand process
//! streams, latest vitals/snapshots and pending action correlation.
//!
//! Nothing here is persisted: process lists live only while at least one UI
//! client watches the node.

use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, MutexGuard};

use tokio::sync::{broadcast, mpsc, oneshot};

use crabeye_proto::{
    ActionRequest, ActionResult, ContainerStats, DockerSnapshot, HostVitals, HubMessage, LogBatch,
    LogLine, LogSource, ProcessInfo, SocketVisibility, StreamTopic, SystemdUnitsSnapshot,
    UiServerMessage, LOG_INITIAL_TAIL_LINES, MIN_PROTOCOL_PHASE2, PROTOCOL_VERSION,
};
use std::net::IpAddr;

use crabeye_proto::{
    DiskIoSample, FirewallChangeResolution, FirewallStatus, PendingFirewallChange, ProtectedIps,
    SecuritySnapshot, StorageSnapshot,
};

/// Lines kept per active log topic for a UI that subscribes late.
pub const LOG_REPLAY_LINES: usize = LOG_INITIAL_TAIL_LINES;
/// Capacity of the hub -> UI broadcast (log batches are the busiest frames).
/// A frame stays in the ring until every UI socket has read it, so this bounds
/// what a slow socket can pin: at most this many frames (a unit or Docker
/// snapshot can be ~1 MB, so a few hundred MB at worst, not a GB). A socket
/// that falls further behind gets `Lagged` (logged; log batches then show a
/// `seq` gap, snapshots recover on the next one) instead.
pub const UI_BROADCAST_CAPACITY: usize = 256;

/// The last lines of one active log topic.
#[derive(Debug, Default)]
struct Replay {
    lines: VecDeque<LogLine>,
    epoch: u64,
    seq: u64,
    dropped: u64,
}

type TopicKey = (String, StreamTopic);

/// An action waiting for its verdict, and the agent connection it went to.
struct Pending {
    node_id: String,
    conn_id: u64,
    tx: oneshot::Sender<ActionResult>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum BrokerError {
    #[error("node {0} is not connected")]
    NotConnected(String),
}

struct AgentHandle {
    conn_id: u64,
    tx: mpsc::UnboundedSender<HubMessage>,
    protocol_version: u32,
}

#[derive(Default)]
struct Inner {
    next_conn: u64,
    agents: HashMap<String, AgentHandle>,
    subscribers: HashMap<String, usize>,
    vitals: HashMap<String, HostVitals>,
    snapshots: HashMap<String, UiServerMessage>,
    pending: HashMap<String, Pending>,
    topic_subs: HashMap<TopicKey, usize>,
    unit_cache: HashMap<String, SystemdUnitsSnapshot>,
    docker_cache: HashMap<String, DockerSnapshot>,
    log_replay: HashMap<(String, LogSource), Replay>,
    security_cache: HashMap<String, SecuritySnapshot>,
    /// The last countdown per node and when it arrived (late UIs get it with
    /// `remaining_ms` rewritten).
    firewall_pending: HashMap<String, (PendingFirewallChange, std::time::Instant)>,
    /// `None`: [`FIREWALL_PENDING_GRACE`].
    firewall_pending_grace: Option<std::time::Duration>,
    next_ui: u64,
    /// Peer address of every open `/ws/ui` socket (active operators).
    ui_peers: HashMap<u64, IpAddr>,
    /// Phase 4: latest Storage snapshot and disk I/O sample per node (only
    /// while the topic has subscribers).
    storage_cache: HashMap<String, StorageSnapshot>,
    io_cache: HashMap<String, DiskIoSample>,
    smart_refresh: crate::storage::RefreshGuard,
}

impl Inner {
    fn subscribed(&self, node_id: &str, topic: &StreamTopic) -> bool {
        self.topic_subs
            .get(&(node_id.to_string(), topic.clone()))
            .copied()
            .unwrap_or(0)
            > 0
    }

    fn drop_topic_cache(&mut self, node_id: &str, topic: &StreamTopic) {
        match topic {
            StreamTopic::SystemdUnits => {
                self.unit_cache.remove(node_id);
            }
            StreamTopic::Docker => {
                self.docker_cache.remove(node_id);
            }
            StreamTopic::Logs { source } => {
                self.log_replay.remove(&(node_id.to_string(), source.clone()));
            }
            StreamTopic::Security => {
                self.security_cache.remove(node_id);
            }
            StreamTopic::Storage => {
                self.storage_cache.remove(node_id);
                self.io_cache.remove(node_id);
            }
            StreamTopic::ContainerStats { .. } => {}
        }
    }

    /// A topic goes only to agents that speak its protocol (Phase 2 topics
    /// to protocol >= 2, `Security` to protocol >= 3).
    fn send_topic(&self, node_id: &str, topic: &StreamTopic, enabled: bool) {
        if let Some(agent) = self.agents.get(node_id) {
            if agent.protocol_version >= topic.min_protocol() {
                let _ = agent.tx.send(HubMessage::SetStream {
                    topic: topic.clone(),
                    enabled,
                });
            }
        }
    }
}

pub struct Broker {
    inner: Mutex<Inner>,
    ui_tx: broadcast::Sender<UiServerMessage>,
    process_interval_ms: u64,
}

impl Broker {
    pub fn new(process_interval_ms: u64) -> Self {
        let (ui_tx, _) = broadcast::channel(UI_BROADCAST_CAPACITY);
        Self {
            inner: Mutex::new(Inner::default()),
            ui_tx,
            process_interval_ms,
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn stream_msg(&self, enabled: bool) -> HubMessage {
        HubMessage::SetProcessStream {
            enabled,
            interval_ms: self.process_interval_ms,
        }
    }

    /// Register a (re)connected agent speaking this hub's protocol.
    pub fn register_agent(&self, node_id: &str, tx: mpsc::UnboundedSender<HubMessage>) -> u64 {
        self.register_agent_with_protocol(node_id, tx, PROTOCOL_VERSION)
    }

    /// Register a (re)connected agent; a newer connection replaces an older
    /// one. Streams with UI subscribers are re-enabled on the new connection
    /// (Phase 2 topics only for protocol >= 2).
    pub fn register_agent_with_protocol(
        &self,
        node_id: &str,
        tx: mpsc::UnboundedSender<HubMessage>,
        protocol_version: u32,
    ) -> u64 {
        let mut inner = self.lock();
        inner.next_conn += 1;
        let conn_id = inner.next_conn;
        if inner.subscribers.get(node_id).copied().unwrap_or(0) > 0 {
            let _ = tx.send(self.stream_msg(true));
        }
        if protocol_version >= MIN_PROTOCOL_PHASE2 {
            let mut topics: Vec<StreamTopic> = inner
                .topic_subs
                .iter()
                .filter(|((n, t), c)| {
                    n == node_id && **c > 0 && protocol_version >= t.min_protocol()
                })
                .map(|((_, t), _)| t.clone())
                .collect();
            topics.sort_by_key(|t| serde_json::to_string(t).unwrap_or_default());
            for topic in topics {
                let _ = tx.send(HubMessage::SetStream {
                    topic,
                    enabled: true,
                });
            }
        }
        inner.agents.insert(
            node_id.to_string(),
            AgentHandle {
                conn_id,
                tx,
                protocol_version,
            },
        );
        conn_id
    }

    /// The protocol version the node's live connection announced.
    pub fn agent_protocol(&self, node_id: &str) -> Option<u32> {
        self.lock().agents.get(node_id).map(|a| a.protocol_version)
    }

    /// Remove the agent only if `conn_id` is still the live connection.
    pub fn unregister_agent(&self, node_id: &str, conn_id: u64) -> bool {
        let mut inner = self.lock();
        if inner.agents.get(node_id).map(|a| a.conn_id) == Some(conn_id) {
            inner.agents.remove(node_id);
            // Actions sent on this connection can no longer be answered: drop
            // their waiters now (the REST call audits "agent disconnected
            // before replying") instead of letting them run into the timeout.
            inner
                .pending
                .retain(|_, p| !(p.node_id == node_id && p.conn_id == conn_id));
            inner.snapshots.remove(node_id);
            // Topic subscriptions stay (UIs still want them); stale data goes.
            inner.unit_cache.remove(node_id);
            inner.docker_cache.remove(node_id);
            inner.log_replay.retain(|(n, _), _| n != node_id);
            inner.security_cache.remove(node_id);
            inner.storage_cache.remove(node_id);
            inner.io_cache.remove(node_id);
            inner.smart_refresh.forget(node_id);
            // A pending firewall change stays cached: its audit row waits for
            // the resolution the agent re-sends after reconnecting.
            true
        } else {
            false
        }
    }

    pub fn is_connected(&self, node_id: &str) -> bool {
        self.lock().agents.contains_key(node_id)
    }

    /// One more UI watcher; on 0 -> 1 tell the agent to start streaming.
    pub fn subscribe(&self, node_id: &str) {
        let mut inner = self.lock();
        let count = inner.subscribers.entry(node_id.to_string()).or_insert(0);
        *count += 1;
        if *count == 1 {
            if let Some(agent) = inner.agents.get(node_id) {
                let _ = agent.tx.send(self.stream_msg(true));
            }
        }
    }

    /// One fewer UI watcher; on 1 -> 0 stop streaming and drop the cached list.
    pub fn unsubscribe(&self, node_id: &str) {
        let mut inner = self.lock();
        let Some(count) = inner.subscribers.get_mut(node_id) else {
            return;
        };
        if *count == 0 {
            return;
        }
        *count -= 1;
        if *count == 0 {
            inner.subscribers.remove(node_id);
            inner.snapshots.remove(node_id);
            if let Some(agent) = inner.agents.get(node_id) {
                let _ = agent.tx.send(self.stream_msg(false));
            }
        }
    }

    pub fn subscriber_count(&self, node_id: &str) -> usize {
        self.lock().subscribers.get(node_id).copied().unwrap_or(0)
    }

    /// One more UI on `(node_id, topic)`; on 0 -> 1 the agent starts it.
    /// Returns what a late joiner gets right away: the cached snapshot or one
    /// replay `LogBatch` (`replay: true`, the current epoch, latest `seq`,
    /// current `dropped_lines`).
    pub fn subscribe_topic(&self, node_id: &str, topic: &StreamTopic) -> Option<UiServerMessage> {
        let mut inner = self.lock();
        let key = (node_id.to_string(), topic.clone());
        let count = inner.topic_subs.entry(key).or_insert(0);
        *count += 1;
        if *count == 1 {
            inner.send_topic(node_id, topic, true);
            return None;
        }
        match topic {
            StreamTopic::SystemdUnits => inner.unit_cache.get(node_id).map(|s| {
                UiServerMessage::SystemdUnits {
                    node_id: node_id.to_string(),
                    snapshot: s.clone(),
                }
            }),
            StreamTopic::Docker => inner.docker_cache.get(node_id).map(|s| {
                UiServerMessage::DockerSnapshot {
                    node_id: node_id.to_string(),
                    snapshot: s.clone(),
                }
            }),
            StreamTopic::Logs { source } => inner
                .log_replay
                .get(&(node_id.to_string(), source.clone()))
                .filter(|r| !r.lines.is_empty() || r.dropped > 0)
                .map(|r| UiServerMessage::LogBatch {
                    node_id: node_id.to_string(),
                    batch: LogBatch {
                        source: source.clone(),
                        epoch: r.epoch,
                        seq: r.seq,
                        lines: r.lines.iter().cloned().collect(),
                        dropped_lines: r.dropped,
                        replay: true,
                        notice: None,
                    },
                }),
            StreamTopic::Security => inner.security_cache.get(node_id).map(|s| {
                UiServerMessage::SecuritySnapshot {
                    node_id: node_id.to_string(),
                    snapshot: s.clone(),
                }
            }),
            StreamTopic::Storage => inner.storage_cache.get(node_id).map(|s| {
                UiServerMessage::StorageSnapshot {
                    node_id: node_id.to_string(),
                    snapshot: Box::new(s.clone()),
                }
            }),
            StreamTopic::ContainerStats { .. } => None,
        }
    }

    /// One fewer UI on `(node_id, topic)`; on 1 -> 0 the agent stops it and
    /// the caches go.
    pub fn unsubscribe_topic(&self, node_id: &str, topic: &StreamTopic) {
        let mut inner = self.lock();
        let key = (node_id.to_string(), topic.clone());
        let Some(count) = inner.topic_subs.get_mut(&key) else {
            return;
        };
        if *count == 0 {
            return;
        }
        *count -= 1;
        if *count == 0 {
            inner.topic_subs.remove(&key);
            inner.drop_topic_cache(node_id, topic);
            inner.send_topic(node_id, topic, false);
        }
    }

    pub fn topic_count(&self, node_id: &str, topic: &StreamTopic) -> usize {
        self.lock()
            .topic_subs
            .get(&(node_id.to_string(), topic.clone()))
            .copied()
            .unwrap_or(0)
    }

    /// Every `(node, topic)` with at least one subscriber.
    pub fn active_topics(&self) -> Vec<(String, StreamTopic)> {
        self.lock()
            .topic_subs
            .iter()
            .filter(|(_, c)| **c > 0)
            .map(|(k, _)| k.clone())
            .collect()
    }

    pub fn on_units(&self, node_id: &str, snapshot: SystemdUnitsSnapshot) {
        {
            let mut inner = self.lock();
            if !inner.subscribed(node_id, &StreamTopic::SystemdUnits) {
                return;
            }
            inner.unit_cache.insert(node_id.to_string(), snapshot.clone());
        }
        let _ = self.ui_tx.send(UiServerMessage::SystemdUnits {
            node_id: node_id.to_string(),
            snapshot,
        });
    }

    pub fn on_docker(&self, node_id: &str, snapshot: DockerSnapshot) {
        {
            let mut inner = self.lock();
            if !inner.subscribed(node_id, &StreamTopic::Docker) {
                return;
            }
            inner.docker_cache.insert(node_id.to_string(), snapshot.clone());
        }
        let _ = self.ui_tx.send(UiServerMessage::DockerSnapshot {
            node_id: node_id.to_string(),
            snapshot,
        });
    }

    /// How many containers a restart of `project` would restart (its
    /// non-protected members), from the cached Docker snapshot; `None` when
    /// the hub has no snapshot of the node or no such stack.
    pub fn stack_restart_members(&self, node_id: &str, project: &str) -> Option<usize> {
        let inner = self.lock();
        let stack = inner
            .docker_cache
            .get(node_id)?
            .stacks
            .iter()
            .find(|s| s.project.as_str() == project)?;
        usize::try_from(stack.total.saturating_sub(stack.protected_count)).ok()
    }

    pub fn on_log_batch(&self, node_id: &str, batch: LogBatch) {
        {
            let mut inner = self.lock();
            let topic = StreamTopic::Logs {
                source: batch.source.clone(),
            };
            if !inner.subscribed(node_id, &topic) {
                return;
            }
            let replay = inner
                .log_replay
                .entry((node_id.to_string(), batch.source.clone()))
                .or_default();
            if replay.epoch != batch.epoch {
                // The agent began a new stream (its tail repeats old lines):
                // replay only this stream's lines.
                replay.lines.clear();
                replay.epoch = batch.epoch;
            }
            replay.lines.extend(batch.lines.iter().cloned());
            while replay.lines.len() > LOG_REPLAY_LINES {
                replay.lines.pop_front();
            }
            replay.seq = batch.seq;
            replay.dropped = batch.dropped_lines;
        }
        let _ = self.ui_tx.send(UiServerMessage::LogBatch {
            node_id: node_id.to_string(),
            batch,
        });
    }

    pub fn on_stats(&self, node_id: &str, stats: ContainerStats) {
        let topic = StreamTopic::ContainerStats {
            id: stats.id.clone(),
        };
        if !self.lock().subscribed(node_id, &topic) {
            return;
        }
        let _ = self.ui_tx.send(UiServerMessage::ContainerStats {
            node_id: node_id.to_string(),
            stats,
        });
    }

    pub fn on_stream_error(&self, node_id: &str, topic: StreamTopic, message: String) {
        if !self.lock().subscribed(node_id, &topic) {
            return;
        }
        let _ = self.ui_tx.send(UiServerMessage::StreamError {
            node_id: node_id.to_string(),
            topic,
            message,
        });
    }

    pub fn on_vitals(&self, node_id: &str, v: HostVitals) {
        self.lock().vitals.insert(node_id.to_string(), v);
    }

    pub fn latest_vitals(&self, node_id: &str) -> Option<HostVitals> {
        self.lock().vitals.get(node_id).cloned()
    }

    /// Fan a snapshot out to UI clients; cache it only while someone watches.
    pub fn on_snapshot(
        &self,
        node_id: &str,
        ts_unix_ms: i64,
        vis: SocketVisibility,
        processes: Vec<ProcessInfo>,
    ) {
        let msg = UiServerMessage::ProcessSnapshot {
            node_id: node_id.to_string(),
            ts_unix_ms,
            socket_visibility: vis,
            processes,
        };
        {
            let mut inner = self.lock();
            if inner.subscribers.get(node_id).copied().unwrap_or(0) == 0 {
                return;
            }
            inner.snapshots.insert(node_id.to_string(), msg.clone());
        }
        let _ = self.ui_tx.send(msg);
    }

    pub fn latest_snapshot(&self, node_id: &str) -> Option<UiServerMessage> {
        self.lock().snapshots.get(node_id).cloned()
    }

    pub fn ui_events(&self) -> broadcast::Receiver<UiServerMessage> {
        self.ui_tx.subscribe()
    }

    pub fn publish(&self, msg: UiServerMessage) {
        let _ = self.ui_tx.send(msg);
    }

    /// Phase 3 `Security` topic frame: cached while someone watches, fanned out.
    pub fn on_security(&self, node_id: &str, snapshot: SecuritySnapshot) {
        {
            let mut inner = self.lock();
            if !inner.subscribed(node_id, &StreamTopic::Security) {
                return;
            }
            inner.security_cache.insert(node_id.to_string(), snapshot.clone());
        }
        let _ = self.ui_tx.send(UiServerMessage::SecuritySnapshot {
            node_id: node_id.to_string(),
            snapshot,
        });
    }

    /// The firewall as the last cached snapshot shows it (no pending part:
    /// the countdown cache is the hub's truth for that).
    pub fn cached_firewall(&self, node_id: &str) -> Option<FirewallStatus> {
        self.lock().security_cache.get(node_id).map(|s| {
            let mut fw = s.firewall.clone();
            fw.pending = None;
            fw
        })
    }

    /// How long after its own deadline a cached countdown is kept (G2-L3:
    /// a lost resolution no longer blocks the node's next change for ever).
    pub fn set_firewall_pending_grace(&self, grace: std::time::Duration) {
        self.lock().firewall_pending_grace = Some(grace);
    }

    fn drop_expired_countdowns(inner: &mut Inner) {
        let grace = inner.firewall_pending_grace.unwrap_or(FIREWALL_PENDING_GRACE);
        inner.firewall_pending.retain(|_, (p, at)| {
            at.elapsed() <= std::time::Duration::from_millis(p.remaining_ms) + grace
        });
    }

    /// The countdown of a node's pending change (to every UI socket).
    pub fn on_firewall_pending(&self, node_id: &str, pending: PendingFirewallChange) {
        self.lock()
            .firewall_pending
            .insert(node_id.to_string(), (pending.clone(), std::time::Instant::now()));
        let _ = self.ui_tx.send(UiServerMessage::FirewallPending {
            node_id: node_id.to_string(),
            pending,
        });
    }

    /// The node's pending change with `remaining_ms` as of now.
    pub fn firewall_pending(&self, node_id: &str) -> Option<PendingFirewallChange> {
        let mut inner = self.lock();
        Self::drop_expired_countdowns(&mut inner);
        let (p, at) = inner.firewall_pending.get(node_id)?;
        Some(rewrite_remaining(p, *at))
    }

    /// Every cached countdown, rewritten, for a UI socket that just opened.
    pub fn firewall_pending_frames(&self) -> Vec<UiServerMessage> {
        let mut inner = self.lock();
        Self::drop_expired_countdowns(&mut inner);
        let mut out: Vec<UiServerMessage> = inner
            .firewall_pending
            .iter()
            .map(|(node, (p, at))| UiServerMessage::FirewallPending {
                node_id: node.clone(),
                pending: rewrite_remaining(p, *at),
            })
            .collect();
        out.sort_by_key(|m| match m {
            UiServerMessage::FirewallPending { node_id, .. } => node_id.clone(),
            _ => String::new(),
        });
        out
    }

    /// A pending change ended: the countdown closes on every UI.
    pub fn on_firewall_resolved(&self, node_id: &str, resolution: FirewallChangeResolution) {
        {
            let mut inner = self.lock();
            if inner
                .firewall_pending
                .get(node_id)
                .is_some_and(|(p, _)| p.change_id == resolution.change_id)
            {
                inner.firewall_pending.remove(node_id);
            }
        }
        let _ = self.ui_tx.send(UiServerMessage::FirewallResolved {
            node_id: node_id.to_string(),
            resolution,
        });
    }

    /// Phase 4 `Storage` topic snapshot: cached while someone watches, fanned out.
    pub fn on_storage(&self, node_id: &str, snapshot: StorageSnapshot) {
        {
            let mut inner = self.lock();
            if !inner.subscribed(node_id, &StreamTopic::Storage) {
                return;
            }
            inner.storage_cache.insert(node_id.to_string(), snapshot.clone());
        }
        let _ = self.ui_tx.send(UiServerMessage::StorageSnapshot {
            node_id: node_id.to_string(),
            snapshot: Box::new(snapshot),
        });
    }

    /// Phase 4 `Storage` topic disk I/O sample: latest kept, fanned out.
    pub fn on_disk_io(&self, node_id: &str, sample: DiskIoSample) {
        {
            let mut inner = self.lock();
            if !inner.subscribed(node_id, &StreamTopic::Storage) {
                return;
            }
            inner.io_cache.insert(node_id.to_string(), sample.clone());
        }
        let _ = self.ui_tx.send(UiServerMessage::DiskIo {
            node_id: node_id.to_string(),
            sample,
        });
    }

    /// [`Broker::subscribe_topic`] with every cached frame a late joiner
    /// gets (for `Storage`: the snapshot, then the latest I/O sample).
    pub fn subscribe_topic_replay(&self, node_id: &str, topic: &StreamTopic) -> Vec<UiServerMessage> {
        if *topic != StreamTopic::Storage {
            return self.subscribe_topic(node_id, topic).into_iter().collect();
        }
        let first = self.subscribe_topic(node_id, topic);
        let inner = self.lock();
        first
            .into_iter()
            .chain(inner.io_cache.get(node_id).map(|s| UiServerMessage::DiskIo {
                node_id: node_id.to_string(),
                sample: s.clone(),
            }))
            .collect()
    }

    /// Forward a UI's "Check now" as `RefreshSmart` to a protocol >= 4 agent
    /// at most once per `every` per node; `true` when it was sent.
    pub fn refresh_smart(&self, node_id: &str, every: std::time::Duration) -> bool {
        let mut inner = self.lock();
        let Some(agent) = inner.agents.get(node_id) else {
            return false;
        };
        if agent.protocol_version < crabeye_proto::MIN_PROTOCOL_PHASE4 {
            return false;
        }
        let tx = agent.tx.clone();
        if !inner.smart_refresh.allow(node_id, std::time::Instant::now(), every) {
            return false;
        }
        tx.send(HubMessage::RefreshSmart).is_ok()
    }

    /// Send a frame to the node's live connection (acks); `false` if offline.
    pub fn send_to_agent(&self, node_id: &str, msg: HubMessage) -> bool {
        self.lock()
            .agents
            .get(node_id)
            .is_some_and(|a| a.tx.send(msg).is_ok())
    }

    /// A UI socket opened from `ip`; returns its id for [`Broker::unregister_ui_peer`].
    pub fn register_ui_peer(&self, ip: IpAddr) -> u64 {
        let mut inner = self.lock();
        inner.next_ui += 1;
        let id = inner.next_ui;
        inner.ui_peers.insert(id, crabeye_proto::security::canonical_ip(ip));
        id
    }

    pub fn unregister_ui_peer(&self, id: u64) {
        self.lock().ui_peers.remove(&id);
    }

    /// Peer addresses of the open UI sockets (active operators).
    pub fn ui_peer_ips(&self) -> Vec<IpAddr> {
        let mut ips: Vec<IpAddr> = self.lock().ui_peers.values().copied().collect();
        ips.sort();
        ips.dedup();
        ips
    }

    /// Send `ExecuteAction` and return a receiver for the agent's verdict.
    pub fn dispatch(
        &self,
        node_id: &str,
        action_id: &str,
        request: ActionRequest,
    ) -> Result<oneshot::Receiver<ActionResult>, BrokerError> {
        self.dispatch_with(node_id, action_id, request, ProtectedIps::default())
    }

    /// [`Broker::dispatch`] with the hub's and the operators' addresses, sent
    /// with security actions (`ExecuteSecurityAction`).
    pub fn dispatch_with(
        &self,
        node_id: &str,
        action_id: &str,
        request: ActionRequest,
        protected_ips: ProtectedIps,
    ) -> Result<oneshot::Receiver<ActionResult>, BrokerError> {
        let mut inner = self.lock();
        let not_connected = || BrokerError::NotConnected(node_id.to_string());
        let agent = inner.agents.get(node_id).ok_or_else(not_connected)?;
        let conn_id = agent.conn_id;
        let (tx, rx) = oneshot::channel();
        // Security actions travel in their own frame (protocol >= 3) with
        // the hub's and the operators' addresses.
        let frame = if request.is_security() {
            HubMessage::ExecuteSecurityAction {
                action_id: action_id.to_string(),
                request,
                protected_ips: protected_ips.normalized(),
            }
        } else {
            HubMessage::ExecuteAction {
                action_id: action_id.to_string(),
                request,
            }
        };
        agent.tx.send(frame).map_err(|_| not_connected())?;
        inner.pending.insert(
            action_id.to_string(),
            Pending {
                node_id: node_id.to_string(),
                conn_id,
                tx,
            },
        );
        Ok(rx)
    }

    /// Resolve a pending action; `false` if nobody was waiting for it.
    pub fn on_action_result(&self, result: ActionResult) -> bool {
        let waiter = self.lock().pending.remove(&result.action_id);
        match waiter {
            Some(p) => p.tx.send(result).is_ok(),
            None => false,
        }
    }

    pub fn cancel(&self, action_id: &str) {
        self.lock().pending.remove(action_id);
    }
}

/// A cached countdown outlives its deadline by this much (the agent re-sends
/// it every 5 s and its resolution until acked).
pub const FIREWALL_PENDING_GRACE: std::time::Duration = std::time::Duration::from_secs(15);

fn rewrite_remaining(p: &PendingFirewallChange, at: std::time::Instant) -> PendingFirewallChange {
    let mut p = p.clone();
    let elapsed = u64::try_from(at.elapsed().as_millis()).unwrap_or(u64::MAX);
    p.remaining_ms = p.remaining_ms.saturating_sub(elapsed);
    p
}
