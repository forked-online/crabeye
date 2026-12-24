//! In-memory live state: connected agents, refcounted on-demand process
//! streams, latest vitals/snapshots and pending action correlation.

use tokio::sync::{broadcast, mpsc, oneshot};

use crabeye_proto::{ActionRequest, ActionResult, HostVitals, HubMessage, ProcessInfo, SocketVisibility, UiServerMessage};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum BrokerError {
    #[error("node {0} is not connected")]
    NotConnected(String),
}

pub struct Broker {
    _ui_tx: broadcast::Sender<UiServerMessage>,
}

impl Broker {
    pub fn new(_process_interval_ms: u64) -> Self {
        todo!()
    }
    pub fn register_agent(&self, _node_id: &str, _tx: mpsc::UnboundedSender<HubMessage>) -> u64 {
        todo!()
    }
    pub fn unregister_agent(&self, _node_id: &str, _conn_id: u64) -> bool {
        todo!()
    }
    pub fn is_connected(&self, _node_id: &str) -> bool {
        todo!()
    }
    pub fn subscribe(&self, _node_id: &str) {
        todo!()
    }
    pub fn unsubscribe(&self, _node_id: &str) {
        todo!()
    }
    pub fn subscriber_count(&self, _node_id: &str) -> usize {
        todo!()
    }
    pub fn on_vitals(&self, _node_id: &str, _v: HostVitals) {
        todo!()
    }
    pub fn latest_vitals(&self, _node_id: &str) -> Option<HostVitals> {
        todo!()
    }
    pub fn on_snapshot(&self, _node_id: &str, _ts_unix_ms: i64, _vis: SocketVisibility, _processes: Vec<ProcessInfo>) {
        todo!()
    }
    pub fn latest_snapshot(&self, _node_id: &str) -> Option<UiServerMessage> {
        todo!()
    }
    pub fn ui_events(&self) -> broadcast::Receiver<UiServerMessage> {
        todo!()
    }
    pub fn publish(&self, _msg: UiServerMessage) {
        todo!()
    }
    pub fn dispatch(&self, _node_id: &str, _action_id: &str, _request: ActionRequest) -> Result<oneshot::Receiver<ActionResult>, BrokerError> {
        todo!()
    }
    pub fn on_action_result(&self, _result: ActionResult) -> bool {
        todo!()
    }
    pub fn cancel(&self, _action_id: &str) {
        todo!()
    }
}
