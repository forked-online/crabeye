//! In-memory live state: connected agents, refcounted on-demand process
//! streams, latest vitals/snapshots and pending action correlation.
//!
//! Nothing here is persisted: process lists live only while at least one UI
//! client watches the node.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};

use tokio::sync::{broadcast, mpsc, oneshot};

use crabeye_proto::{
    ActionRequest, ActionResult, HostVitals, HubMessage, ProcessInfo, SocketVisibility,
    UiServerMessage,
};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum BrokerError {
    #[error("node {0} is not connected")]
    NotConnected(String),
}

struct AgentHandle {
    conn_id: u64,
    tx: mpsc::UnboundedSender<HubMessage>,
}

#[derive(Default)]
struct Inner {
    next_conn: u64,
    agents: HashMap<String, AgentHandle>,
    subscribers: HashMap<String, usize>,
    vitals: HashMap<String, HostVitals>,
    snapshots: HashMap<String, UiServerMessage>,
    pending: HashMap<String, oneshot::Sender<ActionResult>>,
}

pub struct Broker {
    inner: Mutex<Inner>,
    ui_tx: broadcast::Sender<UiServerMessage>,
    process_interval_ms: u64,
}

impl Broker {
    pub fn new(process_interval_ms: u64) -> Self {
        let (ui_tx, _) = broadcast::channel(256);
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

    /// Register a (re)connected agent. A newer connection replaces an older one.
    pub fn register_agent(&self, node_id: &str, tx: mpsc::UnboundedSender<HubMessage>) -> u64 {
        let mut inner = self.lock();
        inner.next_conn += 1;
        let conn_id = inner.next_conn;
        if inner.subscribers.get(node_id).copied().unwrap_or(0) > 0 {
            let _ = tx.send(self.stream_msg(true));
        }
        inner
            .agents
            .insert(node_id.to_string(), AgentHandle { conn_id, tx });
        conn_id
    }

    /// Remove the agent only if `conn_id` is still the live connection.
    pub fn unregister_agent(&self, node_id: &str, conn_id: u64) -> bool {
        let mut inner = self.lock();
        if inner.agents.get(node_id).map(|a| a.conn_id) == Some(conn_id) {
            inner.agents.remove(node_id);
            inner.snapshots.remove(node_id);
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
        let (tx, rx) = oneshot::channel();
        agent
            .tx
            .send(HubMessage::ExecuteAction {
                action_id: action_id.to_string(),
                request,
            })
            .map_err(|_| not_connected())?;
        inner.pending.insert(action_id.to_string(), tx);
        Ok(rx)
    }

    /// Resolve a pending action; `false` if nobody was waiting for it.
    pub fn on_action_result(&self, result: ActionResult) -> bool {
        let waiter = self.lock().pending.remove(&result.action_id);
        match waiter {
            Some(tx) => tx.send(result).is_ok(),
            None => false,
        }
    }

    pub fn cancel(&self, action_id: &str) {
        self.lock().pending.remove(action_id);
    }
}
