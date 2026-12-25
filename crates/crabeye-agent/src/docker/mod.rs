//! Docker Engine over its Unix socket (P2-M3 red: API only, nothing implemented yet).

pub mod engine;
pub mod model;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use futures_util::stream::{self, BoxStream};
use futures_util::StreamExt;

use crabeye_proto::{
    ActionRequest, ComposeProjectName, ContainerId, DockerContainerAction, DockerSnapshot,
    ModuleState,
};

use crate::actions::{AsyncActionHandler, BoxFuture, Verdict};
use crate::config::AgentConfig;
use engine::Engine;

#[derive(Debug, Clone)]
pub struct DockerSettings {
    pub socket: PathBuf,
    pub extra_protected_containers: Vec<String>,
    pub connect_timeout: Duration,
}

impl DockerSettings {
    pub fn from_config(cfg: &AgentConfig) -> Self {
        Self {
            socket: cfg.docker_socket.clone(),
            extra_protected_containers: Vec::new(),
            connect_timeout: Duration::from_secs(2),
        }
    }
}

pub struct DockerModule {
    settings: DockerSettings,
}

impl DockerModule {
    pub fn new(settings: DockerSettings) -> Self {
        Self { settings }
    }

    pub fn settings(&self) -> &DockerSettings {
        &self.settings
    }

    pub async fn probe(&self) -> (ModuleState, Option<String>) {
        (ModuleState::Unavailable, None)
    }

    pub async fn capability(&self) -> ModuleState {
        ModuleState::Unavailable
    }

    pub async fn engine(&self) -> Option<Engine> {
        None
    }

    pub async fn snapshot(&self) -> DockerSnapshot {
        DockerSnapshot {
            ts_unix_ms: 0,
            state: ModuleState::Available,
            detail: None,
            engine_version: None,
            containers: Vec::new(),
            stacks: Vec::new(),
        }
    }

    pub async fn change_stream(&self) -> BoxStream<'static, ()> {
        stream::pending().boxed()
    }

    pub async fn execute_container(
        &self,
        _id: &ContainerId,
        _shown_name: &str,
        _action: DockerContainerAction,
    ) -> Verdict {
        Verdict::failed("not implemented")
    }

    pub async fn restart_stack(&self, _project: &ComposeProjectName) -> Verdict {
        Verdict::failed("not implemented")
    }
}

pub struct DockerActionHandler {
    module: Arc<DockerModule>,
}

impl DockerActionHandler {
    pub fn new(module: Arc<DockerModule>) -> Self {
        Self { module }
    }
}

impl AsyncActionHandler for DockerActionHandler {
    fn handle<'a>(&'a self, request: &'a ActionRequest) -> Option<BoxFuture<'a, Verdict>> {
        match request {
            ActionRequest::DockerContainer { id, name, action } => {
                Some(Box::pin(self.module.execute_container(id, name, *action)))
            }
            ActionRequest::DockerStackRestart(r) => {
                Some(Box::pin(self.module.restart_stack(&r.project)))
            }
            _ => None,
        }
    }
}
