//! The ONLY file that imports bollard. `Engine` exposes the allowlist and
//! nothing else: read = ping, version, info, list, inspect (also sized),
//! stats, logs, events, df; write = start, stop, restart and, for the
//! Phase 4 reclaim, deleting ONE stopped container (v, force and link all
//! false), the dangling-image prune and the build-cache prune. There is no
//! create, exec, kill, rename, update, image delete, volume or network
//! write, or bind-mount path in this agent.

use std::collections::HashMap;
use std::path::Path;

use bollard::query_parameters::{
    DataUsageOptions, EventsOptions, InspectContainerOptions, ListContainersOptions, LogsOptions,
    PruneBuildOptions, PruneImagesOptions, RemoveContainerOptions, RestartContainerOptions,
    StartContainerOptions, StatsOptions, StopContainerOptions,
};
use bollard::Docker;
use futures_util::stream::BoxStream;
use futures_util::StreamExt;

use super::model::{bare_name, canonical_name, RawContainer, RawInspect, RawPort};
use super::reclaim::{RawDfContainer, RawDfImage, RawDfTotals, RawDiskUsage};

fn totals(count: Option<i64>, active: Option<i64>, size: Option<i64>, reclaimable: Option<i64>) -> RawDfTotals {
    RawDfTotals {
        count: count.unwrap_or(0),
        active: active.unwrap_or(0),
        size: size.unwrap_or(0),
        reclaimable: reclaimable.unwrap_or(0),
    }
}

fn items(v: Option<Vec<serde_json::Value>>) -> Vec<serde_json::Value> {
    v.unwrap_or_default()
}

fn str_list(v: &serde_json::Value, key: &str) -> Vec<String> {
    v.get(key)
        .and_then(|t| t.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
        .unwrap_or_default()
}

fn text(v: &serde_json::Value, key: &str) -> String {
    v.get(key).and_then(|x| x.as_str()).unwrap_or_default().to_string()
}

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
    /// A client for the Unix socket at `path`, negotiated down to the Engine's
    /// API version (one unversioned `GET /version`). Without it an Engine older
    /// than bollard's default API answers every request 400 "client version is
    /// too new". The caller bounds the wait.
    pub async fn connect(path: &Path) -> Result<Self, EngineError> {
        let path = path
            .to_str()
            .ok_or_else(|| EngineError::Other("docker_socket is not valid UTF-8".into()))?;
        let docker =
            Docker::connect_with_unix(path, REQUEST_TIMEOUT_SECS, bollard::API_DEFAULT_VERSION)
                .map_err(err)?;
        let docker = docker.negotiate_version().await.map_err(err)?;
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
        self.list_filtered(filters).await
    }

    /// Every name `GET /containers/json` lists for the container with this
    /// full id (its own name and legacy link names like `web/db`), or `None`
    /// when it is not listed. Protection checks use these, like the snapshot.
    pub async fn names_of(&self, id: &str) -> Result<Option<Vec<String>>, EngineError> {
        let filters = Some(HashMap::from([("id".to_string(), vec![id.to_string()])]));
        Ok(self
            .list_filtered(filters)
            .await?
            .into_iter()
            .find(|c| c.id == id)
            .map(|c| c.names))
    }

    async fn list_filtered(
        &self,
        filters: Option<HashMap<String, Vec<String>>>,
    ) -> Result<Vec<RawContainer>, EngineError> {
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
        self.inspect_with(id, false).await.map(|(i, _)| i)
    }

    async fn inspect_with(&self, id: &str, size: bool) -> Result<(RawInspect, Option<u64>), EngineError> {
        let i = self
            .docker
            .inspect_container(id, Some(InspectContainerOptions { size }))
            .await
            .map_err(err)?;
        let size_rw = i.size_rw.and_then(|s| u64::try_from(s).ok());
        let state = i.state.unwrap_or_default();
        Ok((RawInspect {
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
        }, size_rw))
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

    /// Phase 4 read: `GET /system/df?verbose=true` (API 1.52+ usage
    /// objects; the per-item rows are read from `Items`).
    pub async fn disk_usage(&self) -> Result<RawDiskUsage, EngineError> {
        let df = self
            .docker
            .df(Some(DataUsageOptions { _type: None, verbose: true }))
            .await
            .map_err(err)?;
        let mut out = RawDiskUsage::default();
        if let Some(u) = df.image_usage {
            out.images = totals(u.total_count, u.active_count, u.total_size, u.reclaimable);
            out.image_items = items(u.items)
                .iter()
                .map(|v| RawDfImage {
                    id: text(v, "Id"),
                    tags: str_list(v, "RepoTags"),
                    containers: v.get("Containers").and_then(|x| x.as_i64()).unwrap_or(0),
                    size: v.get("Size").and_then(|x| x.as_i64()).unwrap_or(0),
                })
                .collect();
        }
        if let Some(u) = df.container_usage {
            out.containers = totals(u.total_count, u.active_count, u.total_size, u.reclaimable);
            out.container_items = items(u.items)
                .iter()
                .map(|v| RawDfContainer {
                    id: text(v, "Id"),
                    names: str_list(v, "Names").iter().map(|n| bare_name(n)).collect(),
                    image: text(v, "Image"),
                    state: text(v, "State"),
                    size_rw: v.get("SizeRw").and_then(|x| x.as_i64()),
                    labels: v
                        .get("Labels")
                        .and_then(|l| l.as_object())
                        .map(|m| {
                            m.iter()
                                .filter_map(|(k, x)| x.as_str().map(|s| (k.clone(), s.to_string())))
                                .collect()
                        })
                        .unwrap_or_default(),
                })
                .collect();
        }
        if let Some(u) = df.volume_usage {
            out.volumes = totals(u.total_count, u.active_count, u.total_size, u.reclaimable);
        }
        if let Some(u) = df.build_cache_usage {
            out.build_cache = totals(u.total_count, u.active_count, u.total_size, u.reclaimable);
        }
        Ok(out)
    }

    /// Phase 4: a fresh inspect with `size=true` (state, labels, `SizeRw`).
    pub async fn inspect_sized(&self, id: &str) -> Result<(RawInspect, Option<u64>), EngineError> {
        self.inspect_with(id, true).await
    }

    /// Phase 4 write: delete one stopped container. `force: false` makes the
    /// Engine refuse a running one (409); `v: false` keeps its anonymous
    /// volumes; `link: false` touches no link.
    pub async fn delete_stopped_container(&self, id: &str) -> Result<(), EngineError> {
        self.docker
            .remove_container(id, Some(RemoveContainerOptions { v: false, force: false, link: false }))
            .await
            .map_err(err)
    }

    /// Phase 4 write: images with no tag and no container only (the
    /// `dangling` filter, true); `(images deleted, bytes)`.
    pub async fn reclaim_dangling_images(&self) -> Result<(u64, u64), EngineError> {
        let filters = HashMap::from([("dangling".to_string(), vec!["true".to_string()])]);
        let r = self
            .docker
            .prune_images(Some(PruneImagesOptions { filters: Some(filters) }))
            .await
            .map_err(err)?;
        let deleted = r
            .images_deleted
            .unwrap_or_default()
            .iter()
            .filter(|d| d.deleted.is_some())
            .count() as u64;
        Ok((deleted, r.space_reclaimed.and_then(|b| u64::try_from(b).ok()).unwrap_or(0)))
    }

    /// Phase 4 write: the build cache, every record not in use (`all`);
    /// `(records deleted, bytes)`.
    pub async fn reclaim_build_cache(&self) -> Result<(u64, u64), EngineError> {
        let r = self
            .docker
            .prune_build(Some(PruneBuildOptions {
                all: Some(true),
                ..Default::default()
            }))
            .await
            .map_err(err)?;
        Ok((
            r.caches_deleted.unwrap_or_default().len() as u64,
            r.space_reclaimed.and_then(|b| u64::try_from(b).ok()).unwrap_or(0),
        ))
    }
}
