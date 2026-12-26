//! Docker Engine over its Unix socket (bollard): probe, container rows and
//! Compose stacks, and guarded start/stop/restart plus stack restart.

pub mod engine;
pub mod model;
pub mod reclaim;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use futures_util::stream::{self, BoxStream};
use futures_util::StreamExt;
use tokio::sync::RwLock;

use crabeye_proto::{
    ActionReport, ActionRequest, ComposeProjectName, ContainerId, DockerContainerAction,
    DockerSnapshot, ModuleState, StackMember, StackMemberFailure, StackRestartReport,
    COMPOSE_PROJECT_LABEL,
};

use crate::actions::{now_unix_ms, AsyncActionHandler, BoxFuture, Verdict};
use crate::config::AgentConfig;
use engine::{Change, Engine, EngineError};
use model::{container_protection_any, group_stacks, to_info};

/// Where the Engine is and what to refuse.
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
            extra_protected_containers: cfg.extra_protected_containers.clone(),
            connect_timeout: Duration::from_secs(2),
        }
    }
}

#[derive(Clone)]
struct Probed {
    state: ModuleState,
    detail: Option<String>,
    version: Option<String>,
    engine: Option<Engine>,
}

pub struct DockerModule {
    settings: DockerSettings,
    probed: RwLock<Option<Probed>>,
}

impl DockerModule {
    pub fn new(settings: DockerSettings) -> Self {
        Self {
            settings,
            probed: RwLock::new(None),
        }
    }

    pub fn settings(&self) -> &DockerSettings {
        &self.settings
    }

    /// Reconnect and record the state: `ENOENT`/`ECONNREFUSED`/timeout ->
    /// Unavailable, `EACCES` -> Restricted, `/_ping` OK -> Available.
    pub async fn probe(&self) -> (ModuleState, Option<String>) {
        let p = self.probe_inner().await;
        let out = (p.state, p.detail.clone());
        *self.probed.write().await = Some(p);
        out
    }

    async fn probe_inner(&self) -> Probed {
        let path = &self.settings.socket;
        let fail = |state, detail: String| Probed {
            state,
            detail: Some(detail),
            version: None,
            engine: None,
        };
        match std::fs::symlink_metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return fail(ModuleState::Unavailable, format!("no {}", path.display()))
            }
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                return fail(ModuleState::Restricted, docker_group_hint(path, &e))
            }
            _ => {}
        }
        match tokio::time::timeout(
            self.settings.connect_timeout,
            tokio::net::UnixStream::connect(path),
        )
        .await
        {
            Err(_) => {
                return fail(
                    ModuleState::Unavailable,
                    format!("{}: connect timed out", path.display()),
                )
            }
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                return fail(ModuleState::Restricted, docker_group_hint(path, &e))
            }
            Ok(Err(e)) => return fail(ModuleState::Unavailable, format!("{}: {e}", path.display())),
            Ok(Ok(_probe)) => {}
        }
        let engine = match tokio::time::timeout(self.settings.connect_timeout, Engine::connect(path)).await {
            Err(_) => return fail(ModuleState::Unavailable, "API version negotiation timed out".into()),
            Ok(Err(e)) => return fail(ModuleState::Unavailable, e.to_string()),
            Ok(Ok(e)) => e,
        };
        match tokio::time::timeout(self.settings.connect_timeout, engine.ping()).await {
            Err(_) => fail(ModuleState::Unavailable, "/_ping timed out".into()),
            Ok(Err(e)) => fail(ModuleState::Unavailable, format!("/_ping failed: {e}")),
            Ok(Ok(())) => {
                let version = tokio::time::timeout(self.settings.connect_timeout, engine.version())
                    .await
                    .ok()
                    .and_then(|v| v.ok().flatten());
                Probed {
                    state: ModuleState::Available,
                    detail: None,
                    version,
                    engine: Some(engine),
                }
            }
        }
    }

    async fn current(&self) -> Probed {
        if let Some(p) = self.probed.read().await.clone() {
            return p;
        }
        self.probe().await;
        self.probed
            .read()
            .await
            .clone()
            .unwrap_or_else(|| Probed {
                state: ModuleState::Unavailable,
                detail: None,
                version: None,
                engine: None,
            })
    }

    /// The `docker` capability from the last probe (probing first if needed).
    pub async fn capability(&self) -> ModuleState {
        self.current().await.state
    }

    /// The state and detail of the last probe (probing first if needed).
    pub async fn status(&self) -> (ModuleState, Option<String>) {
        let p = self.current().await;
        (p.state, p.detail)
    }

    /// The engine client when Docker is Available.
    pub async fn engine(&self) -> Option<Engine> {
        self.current().await.engine
    }

    /// Containers (all states) with inspect detail, and their stacks.
    pub async fn snapshot(&self) -> DockerSnapshot {
        let p = self.current().await;
        let mut snap = DockerSnapshot {
            ts_unix_ms: now_unix_ms(),
            state: p.state,
            detail: p.detail.clone(),
            engine_version: p.version.clone(),
            containers: Vec::new(),
            stacks: Vec::new(),
        };
        let Some(engine) = p.engine else {
            return snap;
        };
        let rows = match engine.list(None).await {
            Ok(rows) => rows,
            Err(e) => {
                snap.state = ModuleState::Unavailable;
                snap.detail = Some(format!("listing containers failed: {e}"));
                return snap;
            }
        };
        let extra = &self.settings.extra_protected_containers;
        let infos = stream::iter(rows)
            .map(|row| {
                let engine = engine.clone();
                async move {
                    let inspect = engine.inspect(&row.id).await.ok();
                    to_info(&row, inspect.as_ref(), extra)
                }
            })
            .buffered(8)
            .collect::<Vec<_>>()
            .await;
        let mut containers: Vec<_> = infos.into_iter().flatten().collect();
        containers.sort_by(|a, b| a.name.cmp(&b.name));
        snap.stacks = group_stacks(&containers);
        snap.containers = containers;
        snap
    }

    /// One `()` per container event (empty when Docker is not Available).
    pub async fn change_stream(&self) -> BoxStream<'static, ()> {
        match self.engine().await {
            Some(e) => e.container_events(),
            None => stream::pending().boxed(),
        }
    }

    /// Order: fresh inspect -> the name the UI showed must still be the name ->
    /// protection (every listed name and link alias, label, extra list) for
    /// stop/restart -> call.
    pub async fn execute_container(
        &self,
        id: &ContainerId,
        shown_name: &str,
        action: DockerContainerAction,
    ) -> Verdict {
        let verb = action.as_str();
        let Some(engine) = self.engine().await else {
            let p = self.current().await;
            return Verdict::failed(format!(
                "Docker is {:?} on this node: {}",
                p.state,
                p.detail.unwrap_or_default()
            ));
        };
        let current = match engine.inspect(id.as_str()).await {
            Ok(i) => i,
            Err(EngineError::NotFound(_)) => {
                return Verdict::failed(format!("no such container {}", id.short()))
            }
            Err(e) => return Verdict::failed(format!("inspect {} failed: {e}", id.short())),
        };
        let shown = shown_name.strip_prefix('/').unwrap_or(shown_name);
        if current.name != shown {
            return Verdict::denied(format!(
                "container name changed: the UI showed '{shown}' but {} is now '{}'; refresh and try again",
                id.short(),
                current.name
            ));
        }
        if action.is_disruptive() {
            // Every name, like the snapshot and the stack restart (R4-L3): the
            // inspect name plus every listed name, link aliases included.
            // Names that cannot be read refuse the action (fail closed).
            let mut names = vec![current.name.clone()];
            match engine.names_of(&current.id).await {
                Ok(Some(listed)) => names.extend(listed),
                Ok(None) => {
                    return Verdict::denied(format!(
                        "{verb} refused for {}: Docker did not list the container, so its \
                         names cannot all be checked",
                        current.name
                    ))
                }
                Err(e) => {
                    return Verdict::denied(format!(
                        "{verb} refused for {}: could not list the container's names to check \
                         protection ({e})",
                        current.name
                    ))
                }
            }
            if let Some(reason) = container_protection_any(
                &names,
                &current.labels,
                &self.settings.extra_protected_containers,
            ) {
                return Verdict::denied(format!("{verb} refused for {}: {reason}", current.name));
            }
        }
        let name = &current.name;
        let outcome = match action {
            DockerContainerAction::Start => engine.start(id.as_str()).await,
            DockerContainerAction::Stop => engine.stop(id.as_str()).await,
            DockerContainerAction::Restart => engine.restart(id.as_str()).await.map(|_| Change::Done),
        };
        match outcome {
            Ok(Change::Done) => Verdict::succeeded(format!("{verb} {name}: done")),
            Ok(Change::AlreadyThere) => Verdict::succeeded(match action {
                DockerContainerAction::Start => format!("{name} was already started"),
                _ => format!("{name} was already stopped"),
            }),
            Err(EngineError::NotFound(_)) => {
                Verdict::failed(format!("{verb} {name}: no such container"))
            }
            Err(e) => Verdict::failed(format!("{verb} {name}: {e}")),
        }
    }

    /// Restart every container of `project`, one at a time, skipping protected
    /// ones; each failure is recorded and the rest still run.
    pub async fn restart_stack(&self, project: &ComposeProjectName) -> Verdict {
        let Some(engine) = self.engine().await else {
            let p = self.current().await;
            return Verdict::failed(format!(
                "Docker is {:?} on this node: {}",
                p.state,
                p.detail.unwrap_or_default()
            ));
        };
        let label = format!("{COMPOSE_PROJECT_LABEL}={project}");
        let rows = match engine.list(Some(&label)).await {
            Ok(rows) => rows,
            Err(e) => return Verdict::failed(format!("listing stack '{project}' failed: {e}")),
        };
        let mut members: Vec<_> = rows
            .into_iter()
            .filter(|r| r.labels.get(COMPOSE_PROJECT_LABEL).map(String::as_str) == Some(project.as_str()))
            .filter_map(|r| ContainerId::parse(&r.id).ok().map(|id| (id, r)))
            .collect();
        members.sort_by(|a, b| a.1.name.cmp(&b.1.name));
        let mut report = StackRestartReport {
            project: project.to_string(),
            restarted: Vec::new(),
            skipped_protected: Vec::new(),
            failed: Vec::new(),
        };
        for (id, row) in members {
            let member = StackMember {
                id: id.clone(),
                name: row.name.clone(),
            };
            if container_protection_any(&row.names, &row.labels, &self.settings.extra_protected_containers)
                .is_some()
            {
                report.skipped_protected.push(member);
                continue;
            }
            match engine.restart(id.as_str()).await {
                Ok(()) => report.restarted.push(member),
                Err(e) => report.failed.push(StackMemberFailure {
                    id,
                    name: row.name,
                    error: e.to_string(),
                }),
            }
        }
        Verdict::new(report.status(), report.summary()).with_report(ActionReport::StackRestart(report))
    }
}

fn docker_group_hint(path: &std::path::Path, e: &std::io::Error) -> String {
    format!(
        "{}: {e}; add the agent's user to the docker group to use Docker",
        path.display()
    )
}

/// `DockerContainer` and `DockerStackRestart` actions through the module.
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
            ActionRequest::DockerStackRestart(r) => Some(Box::pin(self.module.restart_stack(&r.project))),
            ActionRequest::DockerPrune { targets } => Some(Box::pin(reclaim::run(&self.module, targets))),
            _ => None,
        }
    }
}
