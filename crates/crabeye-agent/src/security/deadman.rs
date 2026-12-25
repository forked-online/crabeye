//! P3-M3 red: the dead-man's switch API, not built yet.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc, Notify};

use crabeye_proto::{AgentMessage, ChangeId, FirewallChange, FirewallChangeResolution, PendingFirewallChange, ProtectedIps};

use super::helper::SecHelper;
use crate::actions::Verdict;

pub struct DeadMan;

impl DeadMan {
    pub fn new(_helper: Arc<dyn SecHelper>, _timeout: Duration, _changed: Arc<Notify>) -> Arc<Self> {
        Arc::new(Self)
    }
    pub async fn current(&self) -> Option<PendingFirewallChange> {
        None
    }
    pub async fn unacked(&self) -> Vec<FirewallChangeResolution> {
        Vec::new()
    }
    pub async fn attach(self: &Arc<Self>, _session: u64, _tx: mpsc::UnboundedSender<AgentMessage>) {}
    pub async fn detach(self: &Arc<Self>, _session: u64) {}
    pub async fn apply(self: &Arc<Self>, _id: &str, _c: FirewallChange, _p: ProtectedIps) -> Verdict {
        Verdict::failed("not implemented")
    }
    pub async fn confirm(self: &Arc<Self>, _id: &ChangeId) -> Verdict {
        Verdict::failed("not implemented")
    }
    pub async fn rollback(self: &Arc<Self>, _id: &ChangeId) -> Verdict {
        Verdict::failed("not implemented")
    }
    pub async fn ack(self: &Arc<Self>, _id: &ChangeId) {}
    pub async fn recover(self: &Arc<Self>) {}
}
