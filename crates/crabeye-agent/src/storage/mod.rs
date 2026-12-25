//! Phase 4 storage: pools from `/proc/self/mountinfo`, `statvfs` and `/sys`,
//! whole-disk I/O from `/proc/diskstats`, and the `Storage` topic (a
//! snapshot every 10 s and a `DiskIo` sample every 2 s, only while the
//! topic is on). Read-only: no mount, no format, no recursive walks.
//!
//! The root is the real `/` unless the config's showcase-only
//! `[storage] test_root` names a simulated tree (decision D11); then
//! `statvfs` answers come from `<test_root>/statvfs.json`.

pub mod diskstats;
pub mod fs;
pub mod mountinfo;
pub mod pools;
pub mod statvfs;
pub mod sysfs;

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use tokio::sync::Notify;

use crabeye_proto::{
    AgentMessage, DiskCounters, ModuleState, StorageSnapshot, DISK_IO_INTERVAL_MS,
    STORAGE_SNAPSHOT_INTERVAL_MS,
};

use fs::StorageFs;
use statvfs::{HostStatvfs, JsonStatvfs, StatvfsProvider};

/// How long one snapshot waits for all its statvfs calls.
pub const STATVFS_BUDGET: Duration = Duration::from_secs(2);
/// Largest mountinfo read (container hosts have thousands of mounts).
pub const MOUNTINFO_MAX_BYTES: usize = 8 * 1024 * 1024;
/// Largest diskstats read.
pub const DISKSTATS_MAX_BYTES: usize = 1024 * 1024;

pub const MOUNTINFO_PATH: &str = "/proc/self/mountinfo";
pub const DISKSTATS_PATH: &str = "/proc/diskstats";

pub struct StorageModule {
    fs: StorageFs,
    statvfs: Arc<dyn StatvfsProvider>,
    /// Budget for all statvfs calls of one snapshot.
    pub statvfs_budget: Duration,
    /// Mount points whose statvfs call has not returned yet.
    inflight: Arc<StdMutex<HashSet<Vec<u8>>>>,
    pub snapshot_every: Duration,
    pub io_every: Duration,
    /// Notified when a snapshot should go out now (SMART read or df done).
    changed: Arc<Notify>,
}

impl StorageModule {
    pub fn new(fs: StorageFs, statvfs: Arc<dyn StatvfsProvider>) -> Self {
        Self {
            fs,
            statvfs,
            statvfs_budget: STATVFS_BUDGET,
            inflight: Arc::new(StdMutex::new(HashSet::new())),
            snapshot_every: Duration::from_millis(STORAGE_SNAPSHOT_INTERVAL_MS),
            io_every: Duration::from_millis(DISK_IO_INTERVAL_MS),
            changed: Arc::new(Notify::new()),
        }
    }

    /// The real `/` with the real statvfs, or a validated simulated root
    /// with `statvfs.json`.
    pub fn for_root(root: Option<PathBuf>) -> Self {
        match root {
            None => Self::new(StorageFs::host(), Arc::new(HostStatvfs)),
            Some(r) => {
                let fs = StorageFs::at(r);
                Self::new(fs.clone(), Arc::new(JsonStatvfs::new(fs)))
            }
        }
    }

    pub fn fs(&self) -> &StorageFs {
        &self.fs
    }

    pub fn changed(&self) -> Arc<Notify> {
        self.changed.clone()
    }

    /// One `Storage` topic snapshot (pools with usage, disks).
    pub async fn snapshot(&self) -> StorageSnapshot {
        let _ = (&self.statvfs, &self.inflight);
        todo!("P4-M2 StorageModule::snapshot")
    }

    /// The `storage` capability: Available when mountinfo and `/sys/block`
    /// read, Restricted when a statvfs got EACCES, Unavailable without mountinfo.
    pub async fn capability(&self) -> ModuleState {
        // P4-M2 red: the real probe arrives with the collector.
        ModuleState::Unavailable
    }

    /// The `smart` capability (P4-M3 reads it from the helper probe).
    pub async fn smart_capability(&self) -> ModuleState {
        ModuleState::Unavailable
    }

    /// Names of the whole disks that get an I/O row.
    pub fn io_disks(&self) -> HashSet<String> {
        todo!("P4-M2 io_disks")
    }

    /// One read of `/proc/diskstats` under the root (empty when unreadable).
    pub fn read_diskstats(&self) -> HashMap<String, DiskCounters> {
        todo!("P4-M2 read_diskstats")
    }
}

/// The `Storage` topic: a snapshot at once and every `snapshot_every`, a
/// `DiskIo` sample every `io_every` (the first has no rows). Runs until
/// the task is aborted (topic off or session closed).
pub async fn run_topic(module: Arc<StorageModule>, send: impl Fn(AgentMessage) + Send + Sync + 'static) {
    let _ = (module, send);
    todo!("P4-M2 run_topic")
}
