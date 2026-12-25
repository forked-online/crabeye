//! P3-M3 red: the security module's API, not built yet.

pub mod deadman;
pub mod helper;

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Notify;

use crabeye_proto::sec_helper::HelperProbe;
use crabeye_proto::{ActionRequest, Fail2banSnapshot, FirewallStatus, ModuleState, ProcessInfo, ProtectedIps, SecuritySnapshot};

use crate::actions::Verdict;
use deadman::DeadMan;
use helper::{CallError, SecHelper};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeStates {
    pub helper: ModuleState,
    pub helper_detail: Option<String>,
    pub fail2ban: ModuleState,
    pub firewall: ModuleState,
}

impl ProbeStates {
    pub fn from_probe(_r: Result<HelperProbe, CallError>) -> Self {
        Self { helper: ModuleState::Unavailable, helper_detail: None, fail2ban: ModuleState::Unavailable, firewall: ModuleState::Unavailable }
    }
}

pub struct SecurityModule {
    pub deadman: Arc<DeadMan>,
    changed: Arc<Notify>,
}

impl SecurityModule {
    pub fn new(helper: Arc<dyn SecHelper>, timeout: Duration) -> Self {
        let changed = Arc::new(Notify::new());
        Self { deadman: DeadMan::new(helper, timeout, changed.clone()), changed }
    }
    pub fn changed(&self) -> Arc<Notify> {
        self.changed.clone()
    }
    pub fn set_hub_ips(&self, _ips: Vec<IpAddr>) {}
    pub async fn probe(&self) -> ProbeStates {
        ProbeStates::from_probe(Err(CallError::Unavailable(String::new())))
    }
    pub fn sshd_ports(_p: &[ProcessInfo]) -> Vec<u16> {
        Vec::new()
    }
    pub async fn snapshot(&self) -> SecuritySnapshot {
        SecuritySnapshot {
            ts_unix_ms: 0,
            helper: ModuleState::Restricted,
            helper_detail: None,
            fail2ban: Fail2banSnapshot::unavailable(ModuleState::Restricted, "not implemented"),
            firewall: FirewallStatus::unavailable(ModuleState::Restricted, "not implemented"),
            exposure: vec![],
            exposure_truncated: 0,
        }
    }
    pub async fn execute(&self, _id: &str, _r: &ActionRequest, _p: &ProtectedIps) -> Verdict {
        Verdict::failed("not implemented")
    }
}
