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
use crabeye_proto::ProtectedIps;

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
            // The Security snapshot cache arrives with the hub wiring milestone.
            StreamTopic::ContainerStats { .. } | StreamTopic::Security => {}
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
            StreamTopic::ContainerStats { .. } | StreamTopic::Security => None,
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

    /// Send `ExecuteAction` and return a receiver for the agent's verdict.
    pub fn dispatch(
        &self,
        node_id: &str,
        action_id: &str,
        request: ActionRequest,
    ) -> Result<oneshot::Receiver<ActionResult>, BrokerError> {
        let mut inner = self.lock();
        let not_connected = || BrokerError::NotConnected(node_id.to_string());
        let agent = inner.agents.get(node_id).ok_or_else(not_connected)?;
        let conn_id = agent.conn_id;
        let (tx, rx) = oneshot::channel();
        // Security actions travel in their own frame (protocol >= 3). The hub
        // wiring milestone fills in the hub and operator addresses.
        let frame = if request.is_security() {
            HubMessage::ExecuteSecurityAction {
                action_id: action_id.to_string(),
                request,
                protected_ips: ProtectedIps::default(),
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
