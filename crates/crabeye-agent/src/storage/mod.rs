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
pub mod smart;
pub mod statvfs;
pub mod sysfs;

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::MissedTickBehavior;

use crabeye_proto::{
    byte_usage, inode_usage, AgentMessage, DiskCounters, DiskInfo, FsClass, InodeUsage,
    ModuleState, SmartDiskHealth, StorageSnapshot, DISK_IO_INTERVAL_MS, SMART_CACHE_TTL_MS,
    SMART_REFRESH_MIN_INTERVAL_MS, STORAGE_SNAPSHOT_INTERVAL_MS,
};

use crate::security::helper::SecHelper;

use crate::actions::now_unix_ms;
use diskstats::{parse_diskstats, DiskIoTracker};
use fs::StorageFs;
use pools::{build_pools, PoolDraft, PoolSet};
use statvfs::{HostStatvfs, JsonStatvfs, StatvfsError, StatvfsProvider};

/// Usage detail of a pool whose statvfs is still outstanding.
pub const STATVFS_TIMEOUT_DETAIL: &str = "statvfs did not return within 2 s";
/// Snapshot detail when some statvfs calls were refused.
pub const STATVFS_DENIED_DETAIL: &str = "statvfs was refused (permission denied) for some mounts";
/// Snapshot detail when `/sys/block` cannot be read.
pub const NO_SYS_BLOCK_DETAIL: &str = "cannot read /sys/block: disks, device chains and disk I/O are unknown";

/// What one blocking collection pass read.
struct Collected {
    /// `Err` when mountinfo cannot be read (the disks are still listed).
    set: Result<PoolSet, String>,
    disks: Vec<DiskInfo>,
    sys_block: bool,
}

fn collect(fs: &StorageFs) -> Collected {
    let set = fs
        .read_capped(MOUNTINFO_PATH, MOUNTINFO_MAX_BYTES)
        .map_err(|e| format!("cannot read {MOUNTINFO_PATH}: {e}"))
        .map(|text| {
            let (mounts, _skipped) = mountinfo::parse_mountinfo(&text);
            build_pools(fs, &mounts)
        });
    Collected {
        set,
        disks: sysfs::list_disks(fs),
        sys_block: fs.is_dir("/sys/block"),
    }
}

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
    /// The last snapshot had a statvfs EACCES.
    restricted: AtomicBool,
    /// Phase 4 SMART: the helper (none = SMART Unavailable).
    helper: Option<Arc<dyn SecHelper>>,
    /// `(smart, detail)` from the last helper probe.
    smart_probe: StdMutex<Option<(ModuleState, Option<String>)>>,
    /// Latest result per disk name.
    smart_cache: StdMutex<HashMap<String, SmartDiskHealth>>,
    /// A reader task is running (at most one helper run at a time).
    smart_running: Arc<AtomicBool>,
    /// Disks of the last snapshot (what a refresh reads).
    last_disks: StdMutex<Vec<DiskInfo>>,
    /// `RefreshSmart` (only a running topic listens).
    refresh: Arc<Notify>,
    /// Running Storage topics (a refresh with none is dropped).
    topics: Arc<std::sync::atomic::AtomicUsize>,
    /// Cache lifetime and the "Check now" floor (shortened by tests).
    pub smart_ttl_ms: u64,
    pub smart_refresh_min_ms: u64,
    /// Phase 4 Docker df (none = no Docker module: `docker` stays `None`).
    docker: Option<Arc<crate::docker::DockerModule>>,
    /// The last df, when it was read and the reclaim generation it saw.
    df_cache: StdMutex<Option<(std::time::Instant, u64, crabeye_proto::DockerDiskUsage)>>,
    /// df at most this often while the topic is on (Q6).
    pub df_every: Duration,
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
            restricted: AtomicBool::new(false),
            helper: None,
            smart_probe: StdMutex::new(None),
            smart_cache: StdMutex::new(HashMap::new()),
            smart_running: Arc::new(AtomicBool::new(false)),
            last_disks: StdMutex::new(Vec::new()),
            refresh: Arc::new(Notify::new()),
            topics: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            smart_ttl_ms: SMART_CACHE_TTL_MS,
            smart_refresh_min_ms: SMART_REFRESH_MIN_INTERVAL_MS,
            docker: None,
            df_cache: StdMutex::new(None),
            df_every: Duration::from_millis(crabeye_proto::DOCKER_DF_INTERVAL_MS),
        }
    }

    /// Docker df in snapshots through this module.
    pub fn with_docker(mut self, docker: Arc<crate::docker::DockerModule>) -> Self {
        self.docker = Some(docker);
        self
    }

    /// The df for a snapshot: cached for `df_every` unless a reclaim ran since.
    async fn docker_usage(&self) -> Option<crabeye_proto::DockerDiskUsage> {
        let docker = self.docker.as_ref()?;
        let generation = crate::docker::reclaim::generation();
        if let Some((at, g, df)) = self.df_cache.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            if *g == generation && at.elapsed() < self.df_every {
                return Some(df.clone());
            }
        }
        let df = crate::docker::reclaim::disk_usage(docker).await;
        *self.df_cache.lock().unwrap_or_else(|e| e.into_inner()) =
            Some((std::time::Instant::now(), generation, df.clone()));
        Some(df)
    }

    /// SMART through this helper.
    pub fn with_helper(mut self, helper: Arc<dyn SecHelper>) -> Self {
        self.helper = Some(helper);
        self
    }

    /// Record the helper probe's SMART fields (the runtime re-probes every 30 s).
    pub fn set_smart_probe(&self, state: ModuleState, detail: Option<String>) {
        *self.smart_probe.lock().unwrap_or_else(|e| e.into_inner()) = Some((state, detail));
    }

    /// `RefreshSmart` from the hub: a running Storage topic re-reads disks
    /// whose result is at least `smart_refresh_min_ms` old; with the topic
    /// off it does nothing (no SMART reads while nobody looks).
    pub fn refresh_smart(&self) {
        if self.topics.load(Ordering::SeqCst) > 0 {
            self.refresh.notify_one();
        }
    }

    /// `(smart, detail)` as the helper last reported it.
    fn smart_state_now(&self) -> (ModuleState, Option<String>) {
        if self.helper.is_none() {
            return (ModuleState::Unavailable, Some(smart::SMART_NO_HELPER.into()));
        }
        self.smart_probe
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .unwrap_or((ModuleState::Unavailable, Some(smart::SMART_NOT_PROBED.into())))
    }

    /// Each disk's SMART from the device rules, the cache or the helper state
    /// (`None` = not checked yet).
    fn fill_smart(&self, disks: &mut [DiskInfo], now: i64) {
        let (state, detail) = self.smart_state_now();
        let cache = self.smart_cache.lock().unwrap_or_else(|e| e.into_inner());
        for d in disks.iter_mut() {
            d.smart = smart::decide_without_helper(d, ModuleState::Available, None, now)
                .or_else(|| cache.get(&d.name).cloned())
                .or_else(|| smart::decide_without_helper(d, state, detail.as_deref(), now));
        }
    }

    /// A SMART reader task is running.
    pub fn smart_reading(&self) -> bool {
        self.smart_running.load(Ordering::SeqCst)
    }

    /// Start a background read of every disk whose result is at least
    /// `min_age_ms` old (or missing); `false` when nothing needed reading or
    /// a read is already running.
    pub fn schedule_smart(self: &Arc<Self>, min_age_ms: u64) -> bool {
        let Some(helper) = self.helper.clone() else {
            return false;
        };
        if self.smart_state_now().0 != ModuleState::Available {
            return false;
        }
        let now = now_unix_ms();
        let min_age = i64::try_from(min_age_ms).unwrap_or(i64::MAX);
        let names: Vec<String> = {
            let disks = self.last_disks.lock().unwrap_or_else(|e| e.into_inner());
            let cache = self.smart_cache.lock().unwrap_or_else(|e| e.into_inner());
            disks
                .iter()
                .filter(|d| smart::decide_without_helper(d, ModuleState::Available, None, now).is_none())
                .filter(|d| {
                    cache
                        .get(&d.name)
                        .is_none_or(|h| now.saturating_sub(h.checked_at_unix_ms) >= min_age)
                })
                .map(|d| d.name.clone())
                .collect()
        };
        if names.is_empty() {
            return false;
        }
        if self
            .smart_running
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return false;
        }
        let me = self.clone();
        tokio::spawn(async move {
            struct Done(Arc<AtomicBool>);
            impl Drop for Done {
                fn drop(&mut self) {
                    self.0.store(false, Ordering::SeqCst);
                }
            }
            let done = Done(me.smart_running.clone());
            for name in names {
                let Ok(device) = crabeye_proto::SmartDevice::from_kernel_name(&name) else {
                    continue;
                };
                let r = helper.call(crabeye_proto::sec_helper::HelperOp::SmartRead { device }).await;
                let at = now_unix_ms();
                let mut h = match r {
                    Ok(crabeye_proto::sec_helper::HelperResult::Smart(h)) => h,
                    Ok(other) => SmartDiskHealth::without_check(
                        &name,
                        crabeye_proto::SmartState::Unavailable,
                        format!("unexpected helper answer {other:?}"),
                        at,
                    ),
                    Err(e) => smart::call_error_health(&name, &e, at),
                };
                // Cached by the agent's own clock (the helper's may be fixed in tests).
                h.device = name.clone();
                h.checked_at_unix_ms = at;
                me.smart_cache
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(name, h);
            }
            drop(done);
            me.changed.notify_one();
        });
        true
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
        let fs = self.fs.clone();
        let collected = tokio::task::spawn_blocking(move || collect(&fs)).await;
        let mut snap = StorageSnapshot {
            ts_unix_ms: now_unix_ms(),
            state: ModuleState::Unavailable,
            detail: None,
            pools: Vec::new(),
            hidden_mounts: 0,
            pools_truncated: false,
            disks: Vec::new(),
            smart_state: ModuleState::Unavailable,
            smart_detail: Some("SMART is not read by this agent build".into()),
            docker: None,
        };
        let c = match collected {
            Ok(c) => c,
            Err(e) => {
                snap.detail = Some(format!("storage collection failed: {e}"));
                return snap;
            }
        };
        let set = match c.set {
            Ok(set) => set,
            Err(detail) => {
                snap.detail = Some(detail);
                let mut disks = c.disks;
                self.fill_smart(&mut disks, now_unix_ms());
                *self.last_disks.lock().unwrap_or_else(|e| e.into_inner()) = disks.clone();
                (snap.smart_state, snap.smart_detail) = self.smart_state_now();
                snap.disks = disks;
                return snap;
            }
        };
        let mut pools = set.pools;
        let denied = self.fill_usage(&mut pools).await;
        self.restricted.store(denied, Ordering::Relaxed);
        let mut disks = c.disks;
        for d in &mut disks {
            d.pools = pools
                .iter()
                .filter(|p| p.pool.disks.contains(&d.name))
                .map(|p| p.pool.id.clone())
                .collect();
            d.pools.sort();
        }
        let now = now_unix_ms();
        self.fill_smart(&mut disks, now);
        *self.last_disks.lock().unwrap_or_else(|e| e.into_inner()) = disks.clone();
        let (smart_state, smart_detail) = self.smart_state_now();
        snap.smart_state = smart_state;
        snap.smart_detail = smart_detail;
        snap.state = ModuleState::Available;
        if denied {
            snap.state = ModuleState::Restricted;
            snap.detail = Some(STATVFS_DENIED_DETAIL.into());
        } else if !c.sys_block {
            snap.state = ModuleState::Restricted;
            snap.detail = Some(NO_SYS_BLOCK_DETAIL.into());
        }
        snap.docker = self.docker_usage().await;
        snap.pools = pools.into_iter().map(|p| p.pool).collect();
        snap.hidden_mounts = set.hidden_mounts;
        snap.pools_truncated = set.pools_truncated;
        snap.disks = disks;
        snap
    }

    /// statvfs on every Block pool's primary mount point, concurrently, all
    /// within [`Self::statvfs_budget`]; a call still outstanding from an
    /// earlier snapshot is not started again. Returns whether any got EACCES.
    async fn fill_usage(&self, pools: &mut [PoolDraft]) -> bool {
        let mut calls = Vec::new();
        let mut started: HashSet<Vec<u8>> = HashSet::new();
        for (i, p) in pools.iter_mut().enumerate() {
            if p.pool.class != FsClass::Block {
                continue;
            }
            let path = p.statvfs_path.clone();
            {
                let mut inflight = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
                if inflight.contains(&path) {
                    if !started.contains(&path) {
                        p.pool.usage_detail = Some(STATVFS_TIMEOUT_DETAIL.into());
                        continue;
                    }
                } else {
                    inflight.insert(path.clone());
                }
            }
            started.insert(path.clone());
            let provider = self.statvfs.clone();
            let inflight = self.inflight.clone();
            calls.push((
                i,
                tokio::task::spawn_blocking(move || {
                    let r = provider.statvfs(&path);
                    inflight.lock().unwrap_or_else(|e| e.into_inner()).remove(&path);
                    r
                }),
            ));
        }
        let deadline = tokio::time::Instant::now() + self.statvfs_budget;
        let mut denied = false;
        for (i, mut call) in calls {
            let p = &mut pools[i].pool;
            match tokio::time::timeout_at(deadline, &mut call).await {
                Ok(Ok(Ok(v))) => {
                    p.bytes = Some(byte_usage(v.frsize, v.blocks, v.bfree, v.bavail));
                    p.inodes = inode_usage(&p.fstype, v.files, v.ffree);
                    p.usage_detail = None;
                }
                Ok(Ok(Err(StatvfsError::PermissionDenied))) => {
                    denied = true;
                    p.usage_detail = Some("permission denied".into());
                }
                Ok(Ok(Err(StatvfsError::Unknown(why)))) => {
                    p.usage_detail = Some(format!("usage not read: {why}"));
                }
                Ok(Err(e)) => p.usage_detail = Some(format!("usage not read: {e}")),
                // The call stays in flight (it removes itself when it returns).
                Err(_) => p.usage_detail = Some(STATVFS_TIMEOUT_DETAIL.into()),
            }
            if p.bytes.is_none() {
                p.inodes = InodeUsage::Unknown;
            }
        }
        denied
    }

    /// The `storage` capability: Available when mountinfo and `/sys/block`
    /// read, Restricted when a statvfs got EACCES, Unavailable without mountinfo.
    pub async fn capability(&self) -> ModuleState {
        let fs = self.fs.clone();
        let readable = tokio::task::spawn_blocking(move || {
            fs.read_capped(MOUNTINFO_PATH, MOUNTINFO_MAX_BYTES).is_ok() && fs.is_dir("/sys/block")
        })
        .await
        .unwrap_or(false);
        if !readable {
            ModuleState::Unavailable
        } else if self.restricted.load(Ordering::Relaxed) {
            ModuleState::Restricted
        } else {
            ModuleState::Available
        }
    }

    /// The `smart` capability from the helper probe.
    pub async fn smart_capability(&self) -> ModuleState {
        self.smart_state_now().0
    }

    /// Names of the whole disks that get an I/O row.
    pub fn io_disks(&self) -> HashSet<String> {
        sysfs::list_disks(&self.fs)
            .into_iter()
            .map(|d| d.name)
            .filter(|n| crabeye_proto::is_io_disk(n))
            .collect()
    }

    /// One read of `/proc/diskstats` under the root (empty when unreadable).
    pub fn read_diskstats(&self) -> HashMap<String, DiskCounters> {
        match self.fs.read_capped(DISKSTATS_PATH, DISKSTATS_MAX_BYTES) {
            Ok(b) => parse_diskstats(&String::from_utf8_lossy(&b)),
            Err(_) => HashMap::new(),
        }
    }
}

/// The `Storage` topic: a snapshot at once and every `snapshot_every`, a
/// `DiskIo` sample every `io_every` (the first has no rows). Runs until
/// the task is aborted (topic off or session closed).
pub async fn run_topic(module: Arc<StorageModule>, send: impl Fn(AgentMessage) + Send + Sync + 'static) {
    let mut snap_tick = tokio::time::interval(module.snapshot_every.max(Duration::from_millis(50)));
    snap_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut io_tick = tokio::time::interval(module.io_every.max(Duration::from_millis(50)));
    io_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut tracker = DiskIoTracker::new();
    let changed = module.changed();
    let refresh = module.refresh.clone();
    struct Running(Arc<std::sync::atomic::AtomicUsize>);
    impl Drop for Running {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }
    module.topics.fetch_add(1, Ordering::SeqCst);
    let _running = Running(module.topics.clone());
    loop {
        tokio::select! {
            biased;
            _ = snap_tick.tick() => {
                send(AgentMessage::StorageSnapshot(Box::new(module.snapshot().await)));
                module.schedule_smart(module.smart_ttl_ms);
            }
            () = changed.notified() => {
                send(AgentMessage::StorageSnapshot(Box::new(module.snapshot().await)));
                module.schedule_smart(module.smart_ttl_ms);
                snap_tick.reset();
            }
            () = crate::docker::reclaim::reclaimed().notified() => {
                // A reclaim ran: the next snapshot reads a fresh df.
                send(AgentMessage::StorageSnapshot(Box::new(module.snapshot().await)));
            }
            () = refresh.notified() => {
                // "Check now": disks at least the floor old are re-read (a
                // snapshot follows when they are done); otherwise answer now.
                if !module.schedule_smart(module.smart_refresh_min_ms) {
                    send(AgentMessage::StorageSnapshot(Box::new(module.snapshot().await)));
                }
            }
            _ = io_tick.tick() => {
                let m = module.clone();
                let read = tokio::task::spawn_blocking(move || (m.read_diskstats(), m.io_disks())).await;
                let Ok((counters, disks)) = read else { continue };
                let sample = tracker.sample(counters, std::time::Instant::now(), now_unix_ms(), &disks);
                send(AgentMessage::DiskIo(sample));
            }
        }
    }
}
