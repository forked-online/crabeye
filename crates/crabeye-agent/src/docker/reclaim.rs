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

use crabeye_proto::{DockerDiskUsage, DockerPruneTarget};

use super::DockerModule;
use crate::actions::Verdict;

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
    let _ = (raw, extra_protected, ts_unix_ms);
    todo!("P4-M3 map_disk_usage")
}

/// The df part of a Storage snapshot (Docker Unavailable/Restricted: that
/// state with the probe's detail).
pub async fn disk_usage(docker: &DockerModule) -> DockerDiskUsage {
    let _ = docker;
    todo!("P4-M3 reclaim::disk_usage")
}

/// Run one `DockerPrune` (targets in any order; run order is fixed).
pub async fn run(docker: &DockerModule, targets: &[DockerPruneTarget]) -> Verdict {
    let _ = (docker, targets, RECLAIM_LOCK.get());
    todo!("P4-M3 reclaim::run")
}
