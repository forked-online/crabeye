//! The ONLY file that imports bollard. `Engine` exposes the allowlist and
//! nothing else: read = ping, version, info, list, inspect, stats, logs,
//! events; write = start, stop, restart. There is no create, exec, remove,
//! kill, rename, update or bind-mount path in this agent.

use std::collections::HashMap;
use std::path::Path;

use bollard::query_parameters::{
    EventsOptions, InspectContainerOptions, ListContainersOptions, LogsOptions,
    RestartContainerOptions, StartContainerOptions, StatsOptions, StopContainerOptions,
};
use bollard::Docker;
use futures_util::stream::BoxStream;
use futures_util::StreamExt;

use super::model::{bare_name, canonical_name, RawContainer, RawInspect, RawPort};
use super::reclaim::RawDiskUsage;

/// Timeout for one Engine request (response headers; streams keep going).
pub const REQUEST_TIMEOUT_SECS: u64 = 30;
/// Seconds Docker waits before SIGKILL on stop/restart.
pub const STOP_GRACE_SECS: i32 = 10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineError {
    /// 404 from the Engine.
    NotFound(String),
    /// Another HTTP status from the Engine.
    Server { status: u16, message: String },
    /// Transport or decoding failure.
    Other(String),
}

impl std::fmt::Display for EngineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EngineError::NotFound(m) => write!(f, "not found: {m}"),
            EngineError::Server { status, message } => write!(f, "engine returned {status}: {message}"),
            EngineError::Other(m) => f.write_str(m),
        }
    }
}

fn err(e: bollard::errors::Error) -> EngineError {
    match e {
        bollard::errors::Error::DockerResponseServerError {
            status_code: 404,
            message,
        } => EngineError::NotFound(message),
        bollard::errors::Error::DockerResponseServerError {
            status_code,
            message,
        } => EngineError::Server {
            status: status_code,
            message,
        },
        other => EngineError::Other(other.to_string()),
    }
}

/// Whether a start/stop changed anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    Done,
    /// 304: already in the requested state.
    AlreadyThere,
}

/// One chunk from the logs endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogChunk {
    pub stderr: bool,
    pub bytes: Vec<u8>,
}

/// The subset of a stats sample that Crabeye shows.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RawStats {
    pub total: u64,
    pub pre_total: u64,
    pub system: u64,
    pub pre_system: u64,
    pub online_cpus: u32,
    pub mem_used: u64,
    pub mem_limit: u64,
    pub net_rx: u64,
    pub net_tx: u64,
    pub blk_read: u64,
    pub blk_write: u64,
    pub pids: u32,
}

fn enum_str<T: serde::Serialize>(v: &T) -> String {
    match serde_json::to_value(v) {
        Ok(serde_json::Value::String(s)) => s,
        _ => String::new(),
    }
}

#[derive(Clone)]
pub struct Engine {
    docker: Docker,
}

impl Engine {
    /// A client for the Unix socket at `path` (no request is made yet).
    pub fn connect(path: &Path) -> Result<Self, EngineError> {
        let path = path
            .to_str()
            .ok_or_else(|| EngineError::Other("docker_socket is not valid UTF-8".into()))?;
        let docker =
            Docker::connect_with_unix(path, REQUEST_TIMEOUT_SECS, bollard::API_DEFAULT_VERSION)
                .map_err(err)?;
        Ok(Self { docker })
    }

    pub async fn ping(&self) -> Result<(), EngineError> {
        self.docker.ping().await.map(|_| ()).map_err(err)
    }

    pub async fn version(&self) -> Result<Option<String>, EngineError> {
        self.docker.version().await.map(|v| v.version).map_err(err)
    }

    /// `(containers, containers running)` from `/info`.
    pub async fn info(&self) -> Result<(i64, i64), EngineError> {
        let i = self.docker.info().await.map_err(err)?;
        Ok((i.containers.unwrap_or(0), i.containers_running.unwrap_or(0)))
    }

    /// Every container (running or not), optionally filtered by one label `k=v`.
    pub async fn list(&self, label: Option<&str>) -> Result<Vec<RawContainer>, EngineError> {
        let filters = label.map(|l| HashMap::from([("label".to_string(), vec![l.to_string()])]));
        let rows = self
            .docker
            .list_containers(Some(ListContainersOptions {
                all: true,
                limit: None,
                size: false,
                filters,
            }))
            .await
            .map_err(err)?;
        Ok(rows
            .into_iter()
            .map(|c| {
                let names: Vec<String> = c.names.unwrap_or_default().iter().map(|n| bare_name(n)).collect();
                RawContainer {
                id: c.id.unwrap_or_default(),
                name: canonical_name(&names),
                names,
                image: c.image.unwrap_or_default(),
                state: c.state.as_ref().map(enum_str).unwrap_or_default(),
                status: c.status.unwrap_or_default(),
                created_secs: c.created.unwrap_or(0),
                labels: c.labels.unwrap_or_default(),
                ports: c
                    .ports
                    .unwrap_or_default()
                    .into_iter()
                    .map(|p| RawPort {
                        private_port: p.private_port,
                        public_port: p.public_port,
                        ip: p.ip,
                        proto: p.typ.as_ref().map(enum_str).unwrap_or_else(|| "tcp".into()),
                    })
                    .collect(),
            }})
            .collect())
    }

    /// Fresh state of one container, by full id.
    pub async fn inspect(&self, id: &str) -> Result<RawInspect, EngineError> {
        let i = self
            .docker
            .inspect_container(id, None::<InspectContainerOptions>)
            .await
            .map_err(err)?;
        let state = i.state.unwrap_or_default();
        Ok(RawInspect {
            id: i.id.unwrap_or_default(),
            name: i.name.map(|n| bare_name(&n)).unwrap_or_default(),
            state: state.status.as_ref().map(enum_str).unwrap_or_default(),
            pid: state
                .pid
                .and_then(|p| u32::try_from(p).ok())
                .filter(|p| *p > 0),
            restart_count: i
                .restart_count
                .and_then(|c| u32::try_from(c).ok())
                .unwrap_or(0),
            health: state
                .health
                .and_then(|h| h.status)
                .map(|s| enum_str(&s))
                .filter(|s| !s.is_empty() && s != "none"),
            labels: i.config.and_then(|c| c.labels).unwrap_or_default(),
        })
    }

    pub async fn start(&self, id: &str) -> Result<Change, EngineError> {
        match self
            .docker
            .start_container(id, None::<StartContainerOptions>)
            .await
            .map_err(err)?
        {
            bollard::container::StartContainerResult::AlreadyStarted => Ok(Change::AlreadyThere),
            _ => Ok(Change::Done),
        }
    }

    pub async fn stop(&self, id: &str) -> Result<Change, EngineError> {
        match self
            .docker
            .stop_container(
                id,
                Some(StopContainerOptions {
                    signal: None,
                    t: Some(STOP_GRACE_SECS),
                }),
            )
            .await
            .map_err(err)?
        {
            bollard::container::StopContainerResult::AlreadyStopped => Ok(Change::AlreadyThere),
            _ => Ok(Change::Done),
        }
    }

    pub async fn restart(&self, id: &str) -> Result<(), EngineError> {
        self.docker
            .restart_container(
                id,
                Some(RestartContainerOptions {
                    signal: None,
                    t: Some(STOP_GRACE_SECS),
                }),
            )
            .await
            .map_err(err)
    }

    /// stdout + stderr with timestamps, `tail` lines of history, then following.
    pub fn logs(&self, id: &str, tail: usize, follow: bool) -> BoxStream<'static, Result<LogChunk, EngineError>> {
        self.docker
            .logs(
                id,
                Some(LogsOptions {
                    follow,
                    stdout: true,
                    stderr: true,
                    since: 0,
                    until: 0,
                    timestamps: true,
                    tail: tail.to_string(),
                }),
            )
            .map(|item| {
                item.map_err(err).map(|out| match out {
                    bollard::container::LogOutput::StdErr { message } => LogChunk {
                        stderr: true,
                        bytes: message.to_vec(),
                    },
                    other => LogChunk {
                        stderr: false,
                        bytes: other.into_bytes().to_vec(),
                    },
                })
            })
            .boxed()
    }

    /// A stats sample about once a second while the stream is open.
    pub fn stats(&self, id: &str) -> BoxStream<'static, Result<RawStats, EngineError>> {
        self.docker
            .stats(
                id,
                Some(StatsOptions {
                    stream: true,
                    one_shot: false,
                }),
            )
            .map(|item| {
                item.map_err(err).map(|s| {
                    let cpu = s.cpu_stats.unwrap_or_default();
                    let pre = s.precpu_stats.unwrap_or_default();
                    let mem = s.memory_stats.unwrap_or_default();
                    let (mut rx, mut tx) = (0u64, 0u64);
                    for n in s.networks.unwrap_or_default().values() {
                        rx = rx.saturating_add(n.rx_bytes.unwrap_or(0));
                        tx = tx.saturating_add(n.tx_bytes.unwrap_or(0));
                    }
                    let (mut rd, mut wr) = (0u64, 0u64);
                    for e in s
                        .blkio_stats
                        .and_then(|b| b.io_service_bytes_recursive)
                        .unwrap_or_default()
                    {
                        match e.op.as_deref().map(str::to_ascii_lowercase).as_deref() {
                            Some("read") => rd = rd.saturating_add(e.value.unwrap_or(0)),
                            Some("write") => wr = wr.saturating_add(e.value.unwrap_or(0)),
                            _ => {}
                        }
                    }
                    RawStats {
                        total: cpu.cpu_usage.as_ref().and_then(|u| u.total_usage).unwrap_or(0),
                        pre_total: pre.cpu_usage.as_ref().and_then(|u| u.total_usage).unwrap_or(0),
                        system: cpu.system_cpu_usage.unwrap_or(0),
                        pre_system: pre.system_cpu_usage.unwrap_or(0),
                        online_cpus: cpu.online_cpus.unwrap_or(1),
                        mem_used: mem.usage.unwrap_or(0),
                        mem_limit: mem.limit.unwrap_or(0),
                        net_rx: rx,
                        net_tx: tx,
                        blk_read: rd,
                        blk_write: wr,
                        pids: s
                            .pids_stats
                            .and_then(|p| p.current)
                            .and_then(|c| u32::try_from(c).ok())
                            .unwrap_or(0),
                    }
                })
            })
            .boxed()
    }

    /// One item per container event; ends on the first error.
    pub fn container_events(&self) -> BoxStream<'static, ()> {
        self.docker
            .events(Some(EventsOptions {
                since: None,
                until: None,
                filters: Some(HashMap::from([(
                    "type".to_string(),
                    vec!["container".to_string()],
                )])),
            }))
            .take_while(|e| std::future::ready(e.is_ok()))
            .map(|_| ())
            .boxed()
    }

    /// Phase 4 read: `GET /system/df?verbose=true`.
    pub async fn disk_usage(&self) -> Result<RawDiskUsage, EngineError> {
        todo!("P4-M3 Engine::disk_usage")
    }

    /// Phase 4: a fresh inspect with `size=true` (state, labels, `SizeRw`).
    pub async fn inspect_sized(&self, id: &str) -> Result<(RawInspect, Option<u64>), EngineError> {
        let _ = id;
        todo!("P4-M3 Engine::inspect_sized")
    }

    /// Phase 4 write: delete one stopped container (the Engine refuses a
    /// running one with 409; anonymous volumes and links stay).
    pub async fn delete_stopped_container(&self, id: &str) -> Result<(), EngineError> {
        let _ = id;
        todo!("P4-M3 Engine::delete_stopped_container")
    }

    /// Phase 4 write: dangling images only; `(images deleted, bytes)`.
    pub async fn reclaim_dangling_images(&self) -> Result<(u64, u64), EngineError> {
        todo!("P4-M3 Engine::reclaim_dangling_images")
    }

    /// Phase 4 write: the build cache (records in use stay); `(records, bytes)`.
    pub async fn reclaim_build_cache(&self) -> Result<(u64, u64), EngineError> {
        todo!("P4-M3 Engine::reclaim_build_cache")
    }
}
