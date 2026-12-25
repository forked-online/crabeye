//! systemd units over D-Bus (P2-M2 red: API only, nothing implemented yet).

pub mod bus;
pub mod journal;
pub mod watch;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use futures_util::stream::{self, BoxStream};
use futures_util::StreamExt;

use crabeye_proto::{
    ActionRequest, ModuleState, SystemdScopeStatus, SystemdUnitAction, SystemdUnitsSnapshot,
    UnitRef,
};

use crate::actions::{AsyncActionHandler, BoxFuture, Verdict};
use crate::config::AgentConfig;

pub const LISTED_PATTERNS: &[&str] = &["*.service", "*.socket", "*.timer"];
pub const DEFAULT_JOB_TIMEOUT: Duration = Duration::from_secs(8);
pub const JOB_STILL_RUNNING: &str = "";

#[derive(Debug, Clone)]
pub struct SystemdSettings {
    pub system_bus_path: PathBuf,
    pub user_bus_paths: Vec<PathBuf>,
    pub extra_protected_units: Vec<String>,
    pub agent_uid: u32,
    pub job_timeout: Duration,
    pub connect_timeout: Duration,
}

impl SystemdSettings {
    pub fn from_config(cfg: &AgentConfig) -> Self {
        Self {
            system_bus_path: cfg.system_bus_path.clone(),
            user_bus_paths: cfg.user_bus_paths.clone(),
            extra_protected_units: Vec::new(),
            agent_uid: 0,
            job_timeout: DEFAULT_JOB_TIMEOUT,
            connect_timeout: Duration::from_secs(2),
        }
    }
}

pub struct SystemdModule {
    settings: SystemdSettings,
}

impl SystemdModule {
    pub fn new(settings: SystemdSettings) -> Self {
        Self { settings }
    }

    pub fn settings(&self) -> &SystemdSettings {
        &self.settings
    }

    pub async fn probe(&self) -> Vec<SystemdScopeStatus> {
        Vec::new()
    }

    pub async fn capabilities(&self) -> (ModuleState, ModuleState) {
        (ModuleState::Available, ModuleState::Available)
    }

    pub async fn snapshot(&self) -> SystemdUnitsSnapshot {
        SystemdUnitsSnapshot {
            ts_unix_ms: 0,
            scopes: Vec::new(),
            units: Vec::new(),
            skipped_invalid_names: 0,
            truncated: 0,
        }
    }

    pub async fn change_stream(&self) -> BoxStream<'static, ()> {
        stream::pending().boxed()
    }

    pub async fn execute(&self, _unit: &UnitRef, _action: SystemdUnitAction) -> Verdict {
        Verdict::failed("not implemented")
    }
}

pub struct SystemdActionHandler {
    module: Arc<SystemdModule>,
}

impl SystemdActionHandler {
    pub fn new(module: Arc<SystemdModule>) -> Self {
        Self { module }
    }
}

impl AsyncActionHandler for SystemdActionHandler {
    fn handle<'a>(&'a self, request: &'a ActionRequest) -> Option<BoxFuture<'a, Verdict>> {
        match request {
            ActionRequest::SystemdUnit { unit, action } => {
                Some(Box::pin(self.module.execute(unit, *action)))
            }
            _ => None,
        }
    }
}
