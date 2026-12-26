//! Phase 4 Docker reclaim (plan section 6, decision D7): the `/system/df`
//! breakdown and the audited `DockerPrune`.
//!
//! Run order is always stopped containers, then dangling images, then the
//! build cache; each step is independent and recorded. Stopped containers
//! are removed ONE BY ONE after a fresh sized inspect (still stopped, not
//! protected by any name, link alias, label spelling or the extra list),
//! with `force=false, v=false, link=false` so the Engine itself refuses a
//! container that started meanwhile (409) and anonymous volumes stay.
//! Images: only `dangling=true` (the Engine never deletes an image a
//! container uses). Build cache: `all=true` (records in use are kept by the
//! Engine). Volumes and networks are never touched: there is no call for
//! them in the Engine allowlist. One reclaim runs at a time per agent.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

use tokio::sync::{Mutex, Notify};

use crabeye_proto::{
    ActionReport, ContainerId, ContainerState, DockerDfCategory, DockerDiskUsage,
    DockerPruneCandidate, DockerPruneReport, DockerPruneTarget, ModuleState, PruneTargetError,
    StackMember, StackMemberFailure, MAX_PRUNE_CANDIDATES,
};

use super::engine::{Engine, EngineError};
use super::model::{canonical_name, container_protection_any};
use super::DockerModule;
use crate::actions::{now_unix_ms, Verdict};

fn u(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

fn category(t: &RawDfTotals) -> DockerDfCategory {
    DockerDfCategory {
        count: u(t.count),
        active: u(t.active),
        size_bytes: u(t.size),
        reclaimable_bytes: u(t.reclaimable),
    }
}

/// `exited`, `created` or `dead`: what a reclaim may remove (never paused,
/// restarting, removing or running).
fn is_stopped(state: &str) -> bool {
    matches!(state, "exited" | "created" | "dead")
}

fn state_of(s: &str) -> ContainerState {
    serde_json::from_value(serde_json::Value::String(s.to_string())).unwrap_or(ContainerState::Unknown)
}

fn is_dangling(img: &RawDfImage) -> bool {
    img.tags.is_empty() || img.tags.iter().all(|t| t == "<none>:<none>")
}

/// Longest a df read may take before the snapshot goes on without it.
pub const DF_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// df category totals (Engine API 1.52+ `*Usage` objects).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RawDfTotals {
    pub count: i64,
    pub active: i64,
    pub size: i64,
    pub reclaimable: i64,
}

/// One image item of a verbose df.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RawDfImage {
    pub id: String,
    pub tags: Vec<String>,
    pub containers: i64,
    pub size: i64,
}

/// One container item of a verbose df.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RawDfContainer {
    pub id: String,
    pub names: Vec<String>,
    pub image: String,
    pub state: String,
    pub size_rw: Option<i64>,
    pub labels: HashMap<String, String>,
}

/// `GET /system/df?verbose=true`, reduced.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RawDiskUsage {
    pub images: RawDfTotals,
    pub image_items: Vec<RawDfImage>,
    pub containers: RawDfTotals,
    pub container_items: Vec<RawDfContainer>,
    pub volumes: RawDfTotals,
    pub build_cache: RawDfTotals,
}

static RECLAIM_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
static RECLAIMED: OnceLock<Notify> = OnceLock::new();
static GENERATION: AtomicU64 = AtomicU64::new(0);

/// Notified (all waiters) after every reclaim run.
pub fn reclaimed() -> &'static Notify {
    RECLAIMED.get_or_init(Notify::new)
}

/// Bumped after every reclaim run (a cached df older than it is stale).
pub fn generation() -> u64 {
    GENERATION.load(Ordering::SeqCst)
}

/// A df result as the Storage snapshot shows it.
pub fn map_disk_usage(raw: &RawDiskUsage, extra_protected: &[String], ts_unix_ms: i64) -> DockerDiskUsage {
    let dangling: Vec<&RawDfImage> = raw
        .image_items
        .iter()
        .filter(|i| is_dangling(i) && i.containers == 0)
        .collect();
    let mut candidates: Vec<DockerPruneCandidate> = raw
        .container_items
        .iter()
        .filter(|c| is_stopped(&c.state))
        .filter_map(|c| {
            let id = ContainerId::parse(&c.id).ok()?;
            Some(DockerPruneCandidate {
                id,
                name: canonical_name(&c.names),
                image: c.image.clone(),
                state: state_of(&c.state),
                size_rw_bytes: c.size_rw.and_then(|s| u64::try_from(s).ok()),
                protected_reason: container_protection_any(&c.names, &c.labels, extra_protected),
            })
        })
        .collect();
    candidates.sort_by(|a, b| a.name.cmp(&b.name));
    let candidates_truncated = candidates.len() > MAX_PRUNE_CANDIDATES;
    candidates.truncate(MAX_PRUNE_CANDIDATES);
    DockerDiskUsage {
        ts_unix_ms,
        state: ModuleState::Available,
        detail: None,
        images: category(&raw.images),
        containers: category(&raw.containers),
        volumes: category(&raw.volumes),
        build_cache: category(&raw.build_cache),
        dangling_images: dangling.len() as u64,
        dangling_images_bytes: dangling.iter().map(|i| u(i.size)).sum(),
        stopped_containers: candidates,
        candidates_truncated,
    }
}

fn empty_usage(state: ModuleState, detail: Option<String>) -> DockerDiskUsage {
    DockerDiskUsage {
        ts_unix_ms: now_unix_ms(),
        state,
        detail,
        images: DockerDfCategory::default(),
        containers: DockerDfCategory::default(),
        volumes: DockerDfCategory::default(),
        build_cache: DockerDfCategory::default(),
        dangling_images: 0,
        dangling_images_bytes: 0,
        stopped_containers: Vec::new(),
        candidates_truncated: false,
    }
}

/// The engine, or why there is none ("Docker is Unavailable on this node: ...").
async fn engine_or_reason(docker: &DockerModule) -> Result<Engine, String> {
    match docker.engine().await {
        Some(e) => Ok(e),
        None => {
            let (state, detail) = docker.status().await;
            Err(format!("Docker is {state:?} on this node: {}", detail.unwrap_or_default()))
        }
    }
}

/// The df part of a Storage snapshot (Docker Unavailable/Restricted: that
/// state with the probe's detail).
pub async fn disk_usage(docker: &DockerModule) -> DockerDiskUsage {
    let Some(engine) = docker.engine().await else {
        let (state, detail) = docker.status().await;
        return empty_usage(state, detail);
    };
    match tokio::time::timeout(DF_TIMEOUT, engine.disk_usage()).await {
        Ok(Ok(raw)) => map_disk_usage(&raw, &docker.settings().extra_protected_containers, now_unix_ms()),
        Ok(Err(e)) => empty_usage(ModuleState::Unavailable, Some(format!("docker df failed: {e}"))),
        Err(_) => empty_usage(
            ModuleState::Unavailable,
            Some(format!("docker df did not answer within {} s", DF_TIMEOUT.as_secs())),
        ),
    }
}

/// Stopped containers, one by one after a fresh sized inspect.
async fn stopped_containers(engine: &Engine, extra: &[String], report: &mut DockerPruneReport) {
    let rows = match engine.list(None).await {
        Ok(r) => r,
        Err(e) => {
            report.target_errors.push(PruneTargetError {
                target: DockerPruneTarget::StoppedContainers,
                error: format!("listing containers failed: {e}"),
            });
            return;
        }
    };
    let mut rows: Vec<_> = rows.into_iter().filter(|r| is_stopped(&r.state)).collect();
    rows.sort_by(|a, b| a.name.cmp(&b.name));
    for row in rows {
        let Ok(id) = ContainerId::parse(&row.id) else {
            continue;
        };
        let member = StackMember {
            id: id.clone(),
            name: row.name.clone(),
        };
        let (fresh, size_rw) = match engine.inspect_sized(id.as_str()).await {
            Ok(i) => i,
            Err(EngineError::NotFound(_)) => continue,
            Err(e) => {
                report.failed.push(StackMemberFailure {
                    id,
                    name: row.name,
                    error: format!("inspect failed: {e}"),
                });
                continue;
            }
        };
        if !is_stopped(&fresh.state) {
            report.skipped_not_stopped.push(member);
            continue;
        }
        // Every name the Engine knows (list names, link aliases, the fresh
        // name) against the fresh labels and the listed ones: fail closed.
        let mut names = row.names.clone();
        if !fresh.name.is_empty() && !names.contains(&fresh.name) {
            names.push(fresh.name.clone());
        }
        let protected = container_protection_any(&names, &fresh.labels, extra)
            .or_else(|| container_protection_any(&names, &row.labels, extra));
        if protected.is_some() {
            report.skipped_protected.push(member);
            continue;
        }
        match engine.delete_stopped_container(id.as_str()).await {
            Ok(()) => {
                report.containers_reclaimed_bytes =
                    report.containers_reclaimed_bytes.saturating_add(size_rw.unwrap_or(0));
                report.removed_containers.push(member);
            }
            // It started meanwhile: the Engine refused (force=false).
            Err(EngineError::Server { status: 409, .. }) => report.skipped_not_stopped.push(member),
            // Removed meanwhile.
            Err(EngineError::NotFound(_)) => {}
            Err(e) => report.failed.push(StackMemberFailure {
                id,
                name: row.name,
                error: e.to_string(),
            }),
        }
    }
}

/// Run one `DockerPrune` (targets in any order; run order is fixed).
pub async fn run(docker: &DockerModule, targets: &[DockerPruneTarget]) -> Verdict {
    let engine = match engine_or_reason(docker).await {
        Ok(e) => e,
        Err(why) => return Verdict::failed(why),
    };
    let _one_at_a_time = RECLAIM_LOCK.get_or_init(|| Mutex::new(())).lock().await;
    let order: Vec<DockerPruneTarget> = DockerPruneTarget::ALL
        .into_iter()
        .filter(|t| targets.contains(t))
        .collect();
    let mut report = DockerPruneReport {
        targets: order.clone(),
        ..DockerPruneReport::default()
    };
    let extra = docker.settings().extra_protected_containers.clone();
    for target in order {
        match target {
            DockerPruneTarget::StoppedContainers => stopped_containers(&engine, &extra, &mut report).await,
            DockerPruneTarget::DanglingImages => match engine.reclaim_dangling_images().await {
                Ok((n, bytes)) => {
                    report.images_deleted = n;
                    report.images_reclaimed_bytes = bytes;
                }
                Err(e) => report.target_errors.push(PruneTargetError { target, error: e.to_string() }),
            },
            DockerPruneTarget::BuildCache => match engine.reclaim_build_cache().await {
                Ok((n, bytes)) => {
                    report.build_cache_records_deleted = n;
                    report.build_cache_reclaimed_bytes = bytes;
                }
                Err(e) => report.target_errors.push(PruneTargetError { target, error: e.to_string() }),
            },
        }
    }
    GENERATION.fetch_add(1, Ordering::SeqCst);
    reclaimed().notify_waiters();
    Verdict::new(report.status(), report.summary()).with_report(ActionReport::DockerPrune(report))
}
