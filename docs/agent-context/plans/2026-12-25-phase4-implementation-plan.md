# Phase 4 implementation plan: storage pools, disk I/O, SMART, Docker reclaim, fleet sidebar (Epic #11)

Branch `feat/phase4-epic-11` (worktree `/home/claude/crabeye-p4`), stacked on `feat/phase3-epic-10`
(not yet a PR; Phase 2 PR #13 still in review). Keep Phase 4 out of Phase 2/3 files where possible:
new code lives in new modules (proto `storage.rs`, `smart.rs`, `docker_reclaim.rs`, `phase4_wire.rs`;
agent `storage/`; helper `smart.rs`; hub `storage.rs`; UI `StorageTab*`, `lib/storage.ts`), and
Phase 2/3 files only gain enum arms and small hooks.
Inputs: Epic #11 (P4-M1..M4, no child issues yet) and the Phase 4 mission spec (authoritative where
they differ: it adds the Standby state, the device regex + whole-disk rule, the showcase pillars, the
fleet sidebar sparklines/pills and the docs list).

Status: **P4-M1 contract locked** (this commit pair). The matrix in section 13 says who owns what.

---

## 0. Ground rules that shape every milestone

- Read-only host storage. No `mount`, `umount`, `mkfs`, partitioning, file deletion, `du`, recursive
  directory walks, or Btrfs/LVM ioctls. The agent reads `/proc/self/mountinfo`, `/proc/diskstats`,
  `/sys/{block,class/block,dev/block,fs/btrfs}` (single files and single-level `read_dir`, symlinks
  read with `read_link`), and calls `statvfs(3)` per pool.
- Zero shell. The only new child process is `smartctl`, run by `crabeye-sec-helper` as root at the
  fixed path `/usr/sbin/smartctl` with exactly `--json=c -n standby -a <SmartDevice>`, `env_clear()`
  plus `PATH=/usr/sbin:/usr/bin:/sbin:/bin`, `LC_ALL=C`. The agent reaches it only through the
  Phase 3 helper (`sudo -n /usr/local/libexec/crabeye-sec-helper`, no arguments: the shipped
  sudoers rule does not change).
- Docker: the bollard allowlist in `crates/crabeye-agent/src/docker/engine.rs` gains exactly
  `df` (read), `remove_container` with `force=false, v=false, link=false`, `prune_images` with
  `dangling=true`, and `prune_build`. Volumes are NEVER pruned or removed; the source-scan test stays
  strict (section 6.4).
- The hub writes `audit_log` (pending) before a `DockerPrune` is dispatched and finalizes it exactly
  once. Protected containers (`crabeye-*`, `crabeye.protected` in any key case, the agent's
  `extra_protected_containers`) are never removed: the agent decides from a FRESH inspect.
- Tests run unprivileged against fixture trees, fake tools and the fake Engine; the real host
  degrades gracefully (SMART Unavailable/Restricted, Docker Unavailable, storage from the real
  `/proc` and `/sys`).
- Red then green per milestone, Conventional Commits, no AI attribution, no pushes, no `main`.

## 1. Crate versions (all build on Rust 1.100.1)

No new crate anywhere. `/proc` and `/sys` are parsed by hand like Phase 1.

| crate | change | why |
|---|---|---|
| `nix` 0.32 (agent) | add feature `fs` | `nix::sys::statvfs::statvfs` (no `unsafe`) |
| `bollard` =0.22.0 (agent) | none | `df`, `remove_container`, `prune_images`, `prune_build` exist in 0.22.0 (`system.rs:276`, `container.rs:453`, `image.rs:269/948`) |
| `serde_json` (proto) | none | smartctl JSON classification in proto |

## 2. The locked contract (`crates/crabeye-proto`, P4-M1, done)

New modules `storage.rs`, `smart.rs`, `docker_reclaim.rs` (+ `phase4_wire.rs` tests); additions in
`capabilities.rs`, `protocol.rs`, `streams.rs`, `sec_helper.rs`, `lib.rs`. Everything UI-visible is
`#[ts(export)]` (24 new files in `apps/ui/src/types/generated/`). `DiskCounters` and the
`sec_helper` additions are Rust-only.

### 2.1 Storage (`storage.rs`)

- Constants: `STORAGE_SNAPSHOT_INTERVAL_MS` 10 000, `DISK_IO_INTERVAL_MS` 2 000,
  `DISKSTATS_SECTOR_BYTES` 512, `SYSFS_SIZE_SECTOR_BYTES` 512, `MAX_POOLS` 256,
  `MAX_MOUNTS_PER_POOL` 256, `MAX_DISKS` 128, `MAX_CHAIN_DEPTH` 8, `PSEUDO_FS_TYPES`,
  `NETWORK_FS_TYPES`, `IO_EXCLUDED_DISK_PREFIXES` (`loop ram zram sr fd`),
  `IO_STACKED_DISK_PREFIXES` (`dm- md`), `BTRFS_INODES_NA`, `NO_INODE_TABLE_NA`.
- `FsClass { Block, Network, Fuse, Pseudo }`; `classify_fs(fstype, source)` (rules in the doc
  comment; table test `fs_classification_table`).
- `ByteUsage { total_bytes, used_bytes, available_bytes, used_pct }`;
  `byte_usage(f_frsize, f_blocks, f_bfree, f_bavail)`: df's `used/(used+avail)`, saturating, 0 when
  empty.
- `InodeUsage = Known { total, used, free, used_pct } | NotApplicable { reason } | Unknown`
  (tag `kind`); `inode_usage(fstype, f_files, f_ffree)`: Btrfs always N/A, `f_files == 0` N/A.
- `BlockDeviceKind { Disk, Partition, Crypt, Lvm, DeviceMapper, Raid, Loop, Other }`;
  `dm_kind_from_uuid(dm_uuid) -> (kind, label)` (`CRYPT-LUKS2-` → Crypt "LUKS2", `LVM-` → Lvm, ...).
- `BlockDeviceLink { name, kind, major, minor, size_bytes, dm_name, label }`;
  `DeviceChain { links }` (physical first).
- `Subvolume { path, id, mount_points }`, `BindMount { mount_point, root, subvolume }`.
- `StoragePool { id, fstype, source, class, uuid, label, major, minor, mount_point, mount_points,
  subvolumes, bind_mounts, read_only, bytes: Option<ByteUsage>, inodes, usage_detail, chains,
  disks, mounts_truncated }`. `id` = `btrfs:<fsid>` | `uuid:<fs uuid>` | `dev:<maj>:<min>`.
- `DiskTransport { Nvme, Sata, Scsi, Ata, Virtio, Xen, Mmc, Unknown }`,
  `disk_transport_from_name(name)`, `is_io_disk(name)`.
- `DiskInfo { name, major, minor, transport, size_bytes, model, vendor, rotational, removable,
  logical_block_size, virtual_disk, pools, smart: Option<SmartDiskHealth> }`.
- `StorageSnapshot { ts_unix_ms, state, detail, pools, hidden_mounts, pools_truncated, disks,
  smart_state, smart_detail, docker: Option<DockerDiskUsage> }`.
- `DiskCounters { reads_completed, sectors_read, writes_completed, sectors_written, in_flight,
  io_ticks_ms }` (Rust only); `DiskIoRates { name, read_bytes_per_sec, write_bytes_per_sec,
  read_iops, write_iops, util_pct, in_flight }`;
  `disk_io_rates(name, prev, cur, elapsed_ms) -> Option<DiskIoRates>` (None on a zero interval or
  any counter going backwards); `DiskIoSample { ts_unix_ms, interval_ms, disks }`.

### 2.2 SMART (`smart.rs`)

- `SMARTCTL_PATH` `/usr/sbin/smartctl`, `SMART_CACHE_TTL_MS` 600 000,
  `SMART_REFRESH_MIN_INTERVAL_MS` 60 000, `SMART_DEVICE_MAX_LEN` 32, `SMART_TEMP_WARN_C_ATA` 60,
  `SMART_TEMP_WARN_C_NVME` 70, `SMART_NVME_WEAR_WARN_PCT` 90, `SMARTCTL_BIT_*` (exit bits 0–7),
  `NVME_CRITICAL_FAILING_BITS` (0x1D), `NVME_CRITICAL_TEMPERATURE_BIT` (0x02).
- `SmartDevice` (validated newtype, wire: string): `^/dev/(nvme|sd|vd|hd)[a-z0-9]+$`, ≤ 32 bytes;
  `parse`, `from_kernel_name`, `as_str`, `kernel_name`. Deserialization validates.
- `smartctl_args(&SmartDevice) -> ["--json=c", "-n", "standby", "-a", <dev>]`.
- `SmartState { Healthy, Warning, Failing, UnsupportedVirtual, Unavailable, Standby }`,
  `SmartProtocol { Ata, Nvme, Scsi, Unknown }`.
- `SmartAttributes { temperature_c, power_on_hours, power_cycles, reallocated_sectors,
  pending_sectors, offline_uncorrectable, nvme_percentage_used, nvme_available_spare_pct,
  nvme_available_spare_threshold_pct, nvme_media_errors, nvme_critical_warning,
  nvme_unsafe_shutdowns, scsi_grown_defects }` (all `Option`).
- `SmartDiskHealth { device (kernel name), state, protocol, model, serial, firmware,
  capacity_bytes, smart_passed, attributes, reasons, exit_status, checked_at_unix_ms, detail }`;
  `SmartDiskHealth::without_check(device, state, detail, now)`.
- `is_virtual_disk_model(text)`; `smart_health_from_smartctl(&dev, output, exit_status, now)`
  (the full rule order is the doc comment; 18-row table test with realistic smartctl 7.x JSON in
  `smart::fixtures`).

### 2.3 Docker reclaim (`docker_reclaim.rs`)

- `DOCKER_DF_INTERVAL_MS` 60 000, `MAX_PRUNE_CANDIDATES` 200, `DOCKER_PRUNE_WAIT_MS` 120 000.
- `DockerDfCategory { count, active, size_bytes, reclaimable_bytes }`.
- `DockerPruneCandidate { id, name, image, state, size_rw_bytes, protected_reason }`.
- `DockerDiskUsage { ts_unix_ms, state, detail, images, containers, volumes, build_cache,
  dangling_images, dangling_images_bytes, stopped_containers, candidates_truncated }`.
- `DockerPruneTarget { StoppedContainers, DanglingImages, BuildCache }` (wire `snake_case`;
  `ALL` is the run order; no volume target, no "all unused images" target).
- `validate_prune_targets` (non-empty, no duplicates, returns run order).
- `PruneTargetError { target, error }`; `DockerPruneReport { targets, removed_containers,
  skipped_protected, skipped_not_stopped, failed, containers_reclaimed_bytes, images_deleted,
  images_reclaimed_bytes, build_cache_records_deleted, build_cache_reclaimed_bytes, target_errors }`
  with `status()` (any failure → failed, else succeeded), `total_reclaimed_bytes()`, `summary()`;
  `human_bytes`.

### 2.4 Capabilities

`NodeCapabilities.smart: Option<ModuleState>` (absent = Unavailable, so Phase 1–3 rows keep their
shape); `storage` already existed (now filled); Docker df rides `docker`.
`NodeCapabilities::phase4(phase3, storage, smart)`, `smart_state()`.

### 2.5 Protocol (`PROTOCOL_VERSION = 4`, `MIN_PROTOCOL_PHASE4 = 4`)

- `ActionRequest::DockerPrune { targets }` (decode refuses empty, duplicates, unknown targets);
  `action_type()` = `DockerPrune(<targets in run order joined by +>)`; `min_protocol()` 4;
  `is_security()` is now an explicit list of the seven Phase 3 kinds (a prune travels in
  `ExecuteAction`, never `ExecuteSecurityAction`).
- `ActionReport::DockerPrune(DockerPruneReport)`.
- `AgentMessage::StorageSnapshot(Box<StorageSnapshot>)`, `AgentMessage::DiskIo(DiskIoSample)`.
- `HubMessage::RefreshSmart` (only to protocol ≥ 4 agents whose Storage topic is on).
- `UiClientMessage::RefreshSmart { node_id }`.
- `UiServerMessage::StorageSnapshot { node_id, snapshot: Box<StorageSnapshot> }`,
  `UiServerMessage::DiskIo { node_id, sample }`.
- `StreamTopic::Storage` (`{"kind":"Storage"}`), `min_protocol()` 4.

### 2.6 Helper wire types (`sec_helper.rs`, Rust only)

- `HelperOp::SmartRead { device: SmartDevice }` → `HelperResult::Smart(SmartDiskHealth)`.
- `HelperProbe.smart: ModuleState`, `HelperProbe.smart_detail: Option<String>` (both
  `#[serde(default)]`: an older helper reads Unavailable).
- `HelperTestConfig.smartctl: Option<PathBuf>` (unset in test mode = smartctl absent).
- `SEC_HELPER_PROTOCOL` stays 1 (the change is additive; an older helper answers `SmartRead` with
  `invalid` "unknown variant", which the agent maps to SMART Unavailable "helper too old").

## 3. Storage collector (agent `storage/pools.rs`, `storage/sysfs.rs`, P4-M2)

### 3.1 Roots

`StorageFs { root: PathBuf }` (default `/`); every read joins `root`. The `[storage]` config table
(section 7.1) can point it at a simulated tree for the showcase only. Symlinks under `/sys` and
`/dev/mapper` are read with `read_link` and joined lexically; a target that leaves `root` (after
`..` folding) is treated as unreadable, never followed. No `canonicalize` of host paths.

### 3.2 mountinfo parsing (`/proc/self/mountinfo`)

Line: `id parent major:minor root mount_point mount_opts [optional fields...] - fstype source
super_opts`. Split on single spaces; optional fields run until the lone `-`. Lines that do not have
the separator or have fewer than 10 fields are skipped (counted in a debug log), never a panic.
Fields 4 (root), 5 (mount point) and 9 (source) are octal-unescaped: `\040` space, `\011` tab,
`\012` newline, `\134` backslash, any `\ooo` with three octal digits (byte value ≤ 0o377); an
invalid escape is kept literally. Unescaping works on BYTES: the agent keeps the raw bytes (an
`OsString`) for `statvfs` and shows the lossy UTF-8 form. `ro` in the per-mount options marks the
mount read-only. Super options give Btrfs `subvol=` and `subvolid=` (split on `,`; a `subvol` value
cannot contain `,`).

### 3.3 Filter (`classify_fs`)

`Pseudo` mounts are dropped and counted in `hidden_mounts`. Decisions (also in the proto doc):
tmpfs/devtmpfs/ramfs are memory (vitals show RAM); `overlay`/`aufs` are container layers (Docker df
shows them); `squashfs`/`erofs`/`iso9660`/`udf` are read-only images (snaps, live media; always
100%); `autofs` would trigger mounts when `statvfs`'d; `fuse.portal`, `fuse.gvfsd-fuse`,
`fuse.snapfuse`, `fuse.lxcfs`, `fuse.xdg-document-portal` are desktop/container helpers. `Network`
and `Fuse` mounts are listed with `bytes = None`, `inodes = Unknown` and `usage_detail` ("not read:
a network filesystem can block statvfs"), never `statvfs`'d. `fuseblk` is `Block`. An unknown type
is `Block` only when its source is a path.

### 3.4 Dedupe

1. Group by mountinfo `major:minor` (the superblock's device: every subvolume mount and bind mount
   of one filesystem shares it; on Btrfs it is an anonymous `0:N`).
2. Resolve the identity of each group: Btrfs → fsid (3.5); others → the filesystem UUID from
   `/dev/disk/by-uuid/*` symlinks whose target names the source device (single `read_dir`, no
   blkid, no reading devices). Groups with the same fsid/UUID are merged (two superblocks cannot
   share one, but a stale mount namespace view can show the same device twice).
3. `id` = `btrfs:<fsid>` | `uuid:<uuid>` | `dev:<maj>:<min>`.
4. Inside a pool: `mount_point` = the mount point with the fewest components, then lexical;
   `mount_points` sorted with it first; `read_only` when every mount is `ro`.
5. Subvolumes (Btrfs): a mount whose `root` equals its `subvol=` path (or, without `subvol=`, any
   root) is a subvolume mount; mounts of the same subvolume merge into one `Subvolume` with all their
   mount points. A mount whose `root` is deeper than its `subvol=` path (`root` starts with
   `subvol + "/"`) is a `BindMount { subvolume: Some(subvol) }`.
6. Bind mounts (other filesystems): `root != "/"` → `BindMount { subvolume: None }`; a second mount
   of `/` (e.g. the same disk mounted twice) is just another mount point.
7. Caps: `MAX_POOLS` (rest dropped, `pools_truncated`), `MAX_MOUNTS_PER_POOL` (`mounts_truncated`).
   Pools are sorted by `mount_point`.

As built (P4-M2): when a Btrfs mount's `root` neither equals nor lies under its `subvol=` path, the
super option is taken as the subvolume (it is authoritative). Pool mount points list the root and
subvolume mounts only; bind mounts are in `bind_mounts`. A pool whose mounts are all bind mounts
takes its first bind mount as `mount_point`. When mountinfo cannot be read the snapshot is
Unavailable with no pools, but the disk list is still filled.

### 3.5 Device chain (`/sys`)

- Source device name: for a `/dev/...` source, `read_link` (e.g. `/dev/mapper/root` → `../dm-0`) or
  the basename when it is not a link; for any source, `/sys/dev/block/<maj>:<min>` (non-Btrfs, where
  mountinfo's device is the real one) resolves to `.../block/<disk>[/<part>]`.
- Btrfs fsid: the directory `/sys/fs/btrfs/<fsid>` whose `devices/` lists the source device name
  (one `read_dir` per fsid; a multi-device Btrfs lists every member, each becomes a chain). Label:
  `/sys/fs/btrfs/<fsid>/label`.
- Walking down from a device `X` (depth ≤ `MAX_CHAIN_DEPTH`, a visited set cuts loops):
  `/sys/class/block/X/dm/` exists → kind from `dm/uuid` (`dm_kind_from_uuid`), `dm_name` from
  `dm/name`, members from `slaves/*`; `X` starts `md` → `Raid`, members from `slaves/*`;
  `/sys/class/block/X/partition` exists → `Partition`, parent disk = the parent directory of
  `read_link(/sys/class/block/X)`; `/sys/block/X` exists → `Disk` (stop). `major:minor` from
  `X/dev`, size from `X/size` × 512, disk `label` from `device/model`.
- Each chain is emitted physical first. `holders/` is used only to tell a disk's partitions that are
  taken by dm/md (the disk list shows "in use by dm-0").
- `disks` = the distinct whole-disk names at the bottom of the chains.

### 3.6 statvfs

Per pool, once, on its `mount_point` raw bytes, on `spawn_blocking` with a 2 s budget per snapshot:
a `statvfs` that has not returned leaves that pool `bytes = None`, `usage_detail = "statvfs did not
return within 2 s"`, and the pool is not retried while the old call is still outstanding (one
in-flight call per mount point). `EACCES` → that pool `usage_detail = "permission denied"`, snapshot
`state = Restricted`. `byte_usage` and `inode_usage` from proto.

### 3.7 Disks (`/sys/block`)

Every `/sys/block/<name>` with a `device` link, minus `IO_EXCLUDED_DISK_PREFIXES` (dm/md have no
`device` link). `model`/`vendor` from `device/model|vendor` (trimmed), `rotational` from
`queue/rotational`, `removable`, `logical_block_size`, `transport` from the name (`Scsi` upgraded to
`Sata` when `device/vendor` is `ATA`), `virtual_disk` for Virtio/Xen or `is_virtual_disk_model` of
the model/vendor. `pools` from the chains. Capped at `MAX_DISKS`.

## 4. Disk I/O (agent `storage/diskstats.rs`, P4-M2)

- Rows: `/proc/diskstats` entries whose name is a whole disk from 3.7 and `is_io_disk` (whole
  hardware disks only: partitions, dm, md, loop, ram, zram, sr, fd left out, so nothing is counted
  twice; zram is memory).
- Parse by hand: at least 14 whitespace-separated fields (4.18+ kernels have 18 or 20; extra fields
  ignored); non-numeric → line skipped.
- Every `DISK_IO_INTERVAL_MS` while the Storage topic is on: read, compute `disk_io_rates` against
  the previous read with the MONOTONIC elapsed ms (`Instant`), send `DiskIo`. The first sample has no
  rows. Sectors are 512 bytes (not `logical_block_size`; see decision D3).
- A device that appears or disappears between reads has no row that interval. A counter going
  backwards (32-bit wrap, hot-replug) skips that device for one interval. `util_pct` is clamped.

## 5. SMART (helper `smart.rs`, agent `storage/smart.rs`, P4-M3)

### 5.1 Helper op `SmartRead`

1. Decode validates `SmartDevice` (regex, length).
2. Whole-disk check under the helper's root: `/sys/block/<kernel_name>` exists, is a directory (or a
   link into `/sys/devices`), and has no `partition` file. An NVMe controller (`nvme0`) is not in
   `/sys/block` and is refused. Refusal → `invalid` "not a whole disk".
3. smartctl present (`ctx.tools.smartctl`, production `/usr/sbin/smartctl`), else `unavailable`
   "smartctl is not installed (package smartmontools)". Not root and not test mode → `restricted`.
4. Run `Command::new(SMARTCTL_PATH).args(smartctl_args(&dev))`, cleared env, stdout capped at 1 MiB,
   stderr discarded, the tool timeout (15 s) → killed → exit -1. No state lock (read-only), so a
   SMART read never makes a firewall change wait.
5. `smart_health_from_smartctl(&dev, stdout, exit_code, now)` → `Smart(health)`. Raw output never
   leaves the helper. smartctl's exit status is data, not an error.
- Probe: `smart` = Available when privileged (or test `assume_privileged`) and smartctl exists;
  Restricted when not root; Unavailable without smartctl.

### 5.2 Exit-code bitmask and states

Bit 0 command line → Unavailable; bit 1 open failed → Standby when the message says STANDBY/SLEEP
(`-n standby` skips a sleeping drive with exit 2), else Unavailable; bit 2 a command failed → note
only; bit 3 DISK FAILING → Failing; bit 4 prefail at threshold now → Failing; bit 5 threshold in the
past, bit 6 error log, bit 7 self-test log → Warning. Data rules (sectors, NVMe critical warning,
spare, wear, media errors, temperature, `when_failed`) per the proto doc comment. Virtual models →
UnsupportedVirtual even if a hypervisor fakes a log.

### 5.3 Key attributes per protocol

| protocol | shown |
|---|---|
| ATA/SATA | temperature, power-on hours, power cycles, reallocated (5), pending (197), offline uncorrectable (198), any attribute `when_failed` |
| NVMe | temperature, power-on hours, power cycles, percentage used, available spare (+threshold), media errors, critical warning, unsafe shutdowns |
| SCSI/SAS | temperature, power-on hours, grown defect list |

### 5.4 Agent cache and scheduling

- Disks get SMART when listed in 3.7. Decided without the helper (`without_check`): `vd*`/`xvd*` and
  virtual models → UnsupportedVirtual ("virtio disk: no SMART passthrough"); a name `SmartDevice`
  refuses (`mmcblk0`) → Unavailable ("SMART is not read for this kind of device"); helper
  Unavailable/Restricted → Unavailable with the helper's detail.
- Cache per disk name: result + `checked_at`. A disk is re-read when its result is older than
  `SMART_CACHE_TTL_MS`, or `Standby` older than the TTL (a sleeping drive is never polled faster).
  At most one helper run at a time (a `Mutex` around the SMART queue); disks read one after another.
- The cache lives while the agent runs, even when the topic is off (so re-opening the tab does not
  re-run smartctl). The first Storage topic start reads every uncached disk.
- `RefreshSmart`: re-read each disk whose result is ≥ `SMART_REFRESH_MIN_INTERVAL_MS` old, then send
  a snapshot. Younger results are kept (the UI says "checked 20 s ago; next check now possible in
  40 s"). `-n standby` still applies, so "Check now" never wakes a sleeping drive.
- `smart` capability from the helper probe (`HelperProbe.smart`), re-probed with the Phase 3 30 s
  probe; absent field (older helper) → Unavailable "helper too old for SMART".

As built (P4-M3): a disk not checked yet has `smart: None` (the UI says "checking…"); results
are stamped with the agent's own clock when cached; reads start only from a running Storage topic
(Q3: the first snapshot schedules every uncached disk, later snapshots re-read results past the TTL)
and `RefreshSmart` with no running topic is dropped; when nothing is old enough, "Check now" is
answered with a snapshot at once. A kill at the deadline with nothing printed reads "smartctl printed
no JSON (exit status -1)" (the contract's no-JSON rule comes first).

## 6. Docker df and DockerPrune (agent `docker/engine.rs` + `docker/reclaim.rs`, P4-M3)

### 6.1 df (read)

`Engine::disk_usage()` = `docker.df(Some(DataUsageOptions { _type: None, verbose: false }))`
(`GET /system/df`). Mapped to `DockerDiskUsage`:
- images: count, active (`Containers > 0`), size (sum `Size`), reclaimable (sum of `Size` of images
  with `Containers == 0`, like the CLI); `dangling_images`/`_bytes` = images with no tag (`RepoTags`
  empty or `<none>:<none>`) and `Containers == 0`.
- containers: count, active (running), size (sum `SizeRw`), reclaimable (sum `SizeRw` of
  non-running).
- volumes: count, active (`UsageData.RefCount > 0`), size (sum `UsageData.Size` ≥ 0), reclaimable
  (RefCount 0). Shown only.
- build cache: count, active (`InUse`), size, reclaimable (not `InUse` and not `Shared`).
- `stopped_containers`: state `exited|created|dead`, each with `protected_reason` from the Phase 2
  rules (every name, label key in any case, `extra_protected_containers`); ≤ `MAX_PRUNE_CANDIDATES`.
- Cadence: at most every `DOCKER_DF_INTERVAL_MS` while the topic is on (the Engine walks volume
  directories to size them), and right after a prune. Docker Unavailable/Restricted → `docker` is
  `Some` with that state and the Phase 2 detail; no Docker module configured → `None`.

### 6.2 DockerPrune handler

Run order is always `StoppedContainers → DanglingImages → BuildCache` (`validate_prune_targets`),
each independent (a failing step is recorded and the next still runs), all under one `Mutex` (one
prune at a time per agent; a second waits).

1. **StoppedContainers** — `Engine::list(all)`, keep `exited|created|dead`. For each, one at a time:
   fresh `Engine::inspect_sized(id)` (`GET /containers/{id}/json?size=true`, the existing allowlisted
   inspect with `size: true`); state must still be `exited|created|dead` (else
   `skipped_not_stopped`); protection from the fresh inspect (every name + link alias, label any
   case, extra list) → `skipped_protected`; then `Engine::remove_stopped_container(id)` =
   `DELETE /containers/{id}?v=false&force=false&link=false`. 409 (it started meanwhile: `force=false`
   makes the Engine refuse a running container) → `skipped_not_stopped`; 404 → ignored (gone already);
   other errors → `failed`. `containers_reclaimed_bytes` += the inspect's `SizeRw`. `v=false` keeps
   anonymous volumes.
2. **DanglingImages** — `Engine::prune_dangling_images()` =
   `POST /images/prune?filters={"dangling":["true"]}`: the Engine never deletes an image a container
   (running or stopped) uses; `images_deleted` = entries with `Deleted`, bytes = `SpaceReclaimed`.
3. **BuildCache** — `Engine::prune_build_cache()` = `POST /build/prune?all=true`: records in use are
   kept by the Engine; `build_cache_records_deleted` = `CachesDeleted.len()`, bytes =
   `SpaceReclaimed`.
- Verdict: `report.status()`, message `report.summary()`, `ActionReport::DockerPrune(report)`, then a
  fresh df and a Storage snapshot (and a Docker topic snapshot) are sent.
- No unused-network prune: networks hold no disk space (decision D7).

As built (P4-M3): bollard 0.22 decodes `/system/df` in the Engine API 1.52+ shape (`ImageUsage`,
`ContainerUsage`, `VolumeUsage`, `BuildCacheUsage` with `ActiveCount`/`TotalCount`/`TotalSize`/
`Reclaimable`), so the category totals are the Engine's own and the per-image and per-container rows
come from `Items` (`verbose=true`); an older Engine's legacy df shape is not mapped (KNOWN-GAPS).
The Engine methods are named `disk_usage`, `inspect_sized`, `delete_stopped_container`,
`reclaim_dangling_images` and `reclaim_build_cache` so the scan's `prune_` rule holds. Protection
is checked against every listed name and link alias plus the fresh inspect's name, with the fresh
labels and the listed labels (either protects). One reclaim runs at a time per agent process; after
each run a generation counter makes the Storage snapshot re-read df at once (otherwise df is cached
60 s) and running Storage topics are woken.

### 6.3 Why not `/containers/prune`

`POST /containers/prune` filters only by `until` and `label`/`label!`. `label!=crabeye.protected`
would keep labelled containers but NOT `crabeye-*` names, mixed-case label keys or the agent's extra
list, and it removes whatever is stopped at the Engine's moment with no fresh check. One-by-one
removal after a fresh inspect enforces every Phase 2 rule with `force=false` as the Engine-side
safety net. `prune_containers` therefore stays forbidden.

### 6.4 Allowlist and source scan (`crates/crabeye-agent/tests/docker.rs`)

- The forbidden list stays as is for every file. New, strict exceptions for `docker/engine.rs`
  ONLY: `remove_container` exactly once, `prune_images` exactly once, `prune_build` exactly once
  (counted occurrences, including comments; the doc comment names them without the call syntax).
- Forbidden everywhere, engine.rs included, with no exception: `prune_volumes`, `remove_volume`,
  `prune_containers`, `prune_networks`, `prune_system`, `remove_image`, `force: true`, `v: true`,
  `link: true`, `"dangling".*"false"`. The `remove_container` call must use the literal
  `RemoveContainerOptions { v: false, force: false, link: false }` (asserted present once).
- `prune_` occurrences in engine.rs must each be one of `prune_images(` / `prune_build(`.
- Identifiers outside engine.rs must avoid `prune_` (use `reclaim::run`, `DockerPrune`) so the
  global ban still holds.
- The fake Engine (agent tests) and `crabeye-sim` 404 and log any other prune/delete path, and a
  test asserts no `/volumes` call was made.

## 7. Agent wiring (P4-M2/M3)

### 7.1 Config (`config.rs`)

New optional `[storage]` table (`#[serde(deny_unknown_fields)]`):
- `test_root: Option<PathBuf>` — showcase/tests only. Validated: absolute, no `..`, no
  whitespace/control characters, not `/`, an existing directory owned by the agent's uid, and it
  must contain the marker file `CRABEYE-SIMULATED-STORAGE` (so a typo can never point the agent at
  a real tree by accident). The agent logs a warning at start when it is set. Real path by default.
- With `test_root`, `statvfs` is answered from `<test_root>/statvfs.json`
  (`{"<mount point>": {"frsize":..,"blocks":..,"bfree":..,"bavail":..,"files":..,"ffree":..}}`,
  ≤ 64 KiB, unknown mount → usage Unknown) instead of the syscall (a simulated tree has no real
  filesystems behind it).

### 7.2 Storage topic (`streams/mod.rs` arm → `storage::run_topic`)

On `SetStream Storage enabled`: snapshot at once (pools, disks with cached SMART, df), then every
`STORAGE_SNAPSHOT_INTERVAL_MS` on the latest-only snapshot lane; `DiskIo` every
`DISK_IO_INTERVAL_MS` on the same lane family (latest-only: a slow hub link drops old I/O samples,
never queues them); SMART reads and df refreshes run in the background and trigger a snapshot when
they finish. Disabled → everything stops; the SMART cache stays.
`RefreshSmart` → 5.4. Capabilities: `NodeCapabilities::phase4(phase3, storage, smart)`; `storage`
Available when mountinfo and `/sys/block` read, Restricted when some statvfs got EACCES, Unavailable
without mountinfo.

### 7.3 Actions

`ActionRequest::DockerPrune` goes to the Docker handler's runner (`ExecuteAction`). Without a Docker
module: `failed` "Docker is not available on this agent".

## 8. Hub (`crates/crabeye-hub/src/storage.rs` + arms, P4-M4)

- Broker: `storage_cache` (latest `StorageSnapshot` per node) and `io_cache` (latest `DiskIo`),
  replayed to a late subscriber; both dropped with the topic. `send_topic` already gates on
  `min_protocol()` (Storage never reaches a protocol-3 agent).
- `/ws/ui` `RefreshSmart { node_id }`: forwarded as `HubMessage::RefreshSmart` only when the node's
  agent speaks protocol ≥ 4 and the socket holds the node's Storage topic; at most one forward per
  node per 10 s (hub-side flood guard; the agent enforces the 60 s per-disk floor).
- `POST /api/nodes/:id/actions` with `DockerPrune`: pending audit row first (the usual path), protocol
  < 4 → `failed` "agent too old" without dispatch, wait `DOCKER_PRUNE_WAIT_MS` (new
  `action_timeout_prune`, 120 s); the report is stored in `result_report_json` like stack reports.
- `GET /api/nodes/:id/vitals?from=&to=` is unchanged (10 s rollups, ≤ 10 000 rows); the sidebar asks
  for the last 15 minutes.

As built (P4-M4): `Broker::subscribe_topic_replay` gives a late Storage subscriber the cached
snapshot and then the latest `DiskIo` (both dropped with the topic and when the agent disconnects);
the flood guard is `crabeye-hub/src/storage.rs::RefreshGuard` (`HubOptions.refresh_smart_every`, 10 s);
a `RefreshSmart` from a socket that does not hold the node's Storage topic, for an agent below
protocol 4 or within the guard is dropped silently (debug log); `HubOptions.action_timeout_prune`
is 120 s.

## 9. UI (P4-M4)

### 9.1 Storage & SMART tab (`StorageTab.tsx`, holds the `Storage` topic while visible)

- Banners: storage Unavailable/Restricted with the detail; SMART helper state (amber with the sudoers
  hint when Restricted, "install smartmontools" when Unavailable).
- Pool cards: fstype badge, source, `id`, a byte bar (used / total, %, amber ≥ 85, red ≥ 95) and an
  inode bar (or "Inodes: N/A — Btrfs allocates inodes dynamically"), read-only badge, the device
  chain as chips physical first (`nvme0n1 → nvme0n1p2 → dm-0 (LUKS2 root) → btrfs`), subvolumes
  nested with their mount points, bind mounts listed with their root, "usage not read" for
  network/FUSE pools, `hidden_mounts` as "31 pseudo mounts hidden".
- Disk I/O table (live): disk, read MB/s, write MB/s, IOPS (r/w), util % bar, in-flight; a small
  SVG sparkline of util per disk from the last 60 samples kept in the component.
- SMART table: disk, model, transport, state badge (six distinct colours/words), temperature,
  power-on hours, wear / reallocated / pending / media errors, reasons, "checked 3 min ago" and
  "Check now" (sends `RefreshSmart`; disabled with the time left while every disk is younger than
  60 s; tooltip explains the 10-minute cache and that sleeping drives are not woken).
- Docker reclaim card: the four df categories (count, size, reclaimable; volumes marked "shown only,
  never pruned"), what a prune removes (stopped unprotected containers with sizes, dangling images
  count/bytes, build cache) and keeps (protected stopped containers with the reason, running
  containers' images, every volume); "Prune…" opens `ActionConfirmModal` with target checkboxes
  (default all three), reason required, the will / will-not list, and the 125 s client wait. The
  report renders in the modal result and the audit drawer (`DockerPruneReport.tsx`).
- 1500x950 and 390x844 with no page overflow; 44 px touch targets on coarse pointers.

### 9.2 Fleet sidebar (`FleetOverview.tsx`)

Already there: name, Tailscale IP, ONLINE/OFFLINE/UNKNOWN pulse badge, OS · kernel · uptime, CPU/RAM
bars, load, five module pills. Phase 4 completes it:
- Pulse: a dot that animates while online and the hub is live (static when stale/offline;
  `prefers-reduced-motion` respected).
- Sparklines: SVG polylines for CPU % and RAM % of the last 15 minutes from
  `GET /api/nodes/:id/vitals?from=<now-15min>` (10 s rollups → ≤ 90 points), refetched every 30 s per
  visible node and on reconnect; the live `latest_vitals` point is appended between fetches; no
  sparkline (text "no history yet") with fewer than 2 points.
- P1–P4 pills replace the five pills: **P1 Proc** = `processes`; **P2 Svc** = `systemd_system`,
  `systemd_user`, `docker`; **P3 Sec** = `sec_helper`, `fail2ban`, `firewall`; **P4 Disk** =
  `storage`, `smart`. Pill state: `on` (green) when at least one member is Available and none is
  Restricted; `partial` (amber) when any member is Restricted; `off` (grey) when all are Unavailable
  or absent. The title lists every member's state (`Systemd (system): Available · Systemd (user):
  Unavailable · Docker: Available`).

As built (P4-UI): `StorageTab.tsx` holds the topic only while the tab is shown and the browser page is visible (`visibilitychange`), so SMART reads and df pause in a background tab; the filter (`/`) matches mount points, fstypes, sources, subvolumes, chain devices, disk names and models. Check now is computed on the agent's clock (`checkNowState`: snapshot `ts_unix_ms - checked_at` plus the time since it arrived), counts only disks smartctl ran on (`exit_status` set), and shows "Check requested" until the next snapshot (offered again after 15 s without one). Pool cards show one byte meter per pool and an inode meter or the agent's N/A reason; the util sparkline keeps the last 60 samples per disk. The prune dialog (`ActionConfirmModal` target `prune`) builds its lists with `prunePlan` from the df snapshot it was opened with; the client waits 125 s. The fleet sidebar keeps the bars below two history points and swaps them for CPU/RAM sparklines above; `useVitalsHistory` reads every node through `VitalsScheduler` (at most 2 in flight, online nodes every 30 s, offline once, all again on reconnect) and appends the live points seen since the last fetch.

### 9.3 Audit drawer

Status badges for PENDING, SUCCEEDED, DENIED, FAILED, ROLLED_BACK exist (Phase 2/3); M4 adds the
`DockerPrune` target wording (`describeTarget`, done in M1) and the prune report rendering.

## 10. Showcase (`crabeye-sim` storage pillar + `demo.sh --showcase`, P4-M5)

- `<sim>/storage-root` with the marker file: `proc/self/mountinfo` (Btrfs-on-LUKS root on
  `nvme0n1p2 → dm-0` with subvolumes `/@` `/`, `/@home` `/home`, `/@log` `/var/log`, `/@pkg`
  `/var/cache/pacman/pkg`, a bind mount `/srv/my\040data` of `/@home/me/data`; `ext4` on `sda1` at
  `/data`; `ext4` on `vda1` at `/boot` (the virtio boot disk); plus
  tmpfs/proc/sysfs/cgroup2/overlay/squashfs lines that must be hidden),
  `proc/diskstats` (rewritten every second atomically with growing counters so I/O moves),
  `sys/block/{nvme0n1,sda,sdb,vda,loop0}` (+ `device/model|vendor`, `queue/*`, `size`, partitions,
  `nvme0n1p2/holders/dm-0`), `sys/class/block/*` links, `sys/dev/block/<maj:min>` links,
  `sys/class/block/dm-0/{dm/name,dm/uuid,slaves/nvme0n1p2}`, `sys/fs/btrfs/<fsid>/{devices/dm-0,label}`,
  `dev/mapper/root -> ../dm-0`, `dev/disk/by-uuid/*`, `statvfs.json` (Btrfs 41% used, `/data` 87% with
  a high inode use to show the inode bar).
- SMART: a smartctl stand-in (`crabeye-sim-sectool` copied as `smartctl`, accepting only the exact
  argv) printing canned JSON: `nvme0n1` Warning (wear 92%, 3 media errors), `sda` Failing
  (reallocated + pending, FAILED), `sdb` Standby (exit 2), `vda` never asked (UnsupportedVirtual by
  the agent). The helper test config gains `smartctl`; the helper's `sec-root` gains
  `sys/block/<disk>` entries for the whole-disk check. Every call goes to `calls.log`.
- Docker: the simulated Engine gains `GET /system/df`, `GET /containers/{id}/json?size=true`,
  `DELETE /containers/{id}` (refuses running with 409 and anything with `force=true` or `v=true`),
  `POST /images/prune` (only `dangling=true`), `POST /build/prune`; inventory: stopped `old-migration`
  (unprotected, removed), stopped `crabeye-backup` (name-protected, kept), stopped `db-snapshot` with
  `crabeye.protected=true` (kept), 2 dangling images, build cache records; volumes listed, any
  `/volumes/prune` or `DELETE /volumes/*` → 404 + `calls.log`.
- Showcase agent config gains `[storage] test_root = '<sim>/storage-root'`.
- `--showcase --check` gains: capabilities `storage` + `smart` Available; one Btrfs pool with 4
  subvolumes and the bind mount, shown once, chain `nvme0n1 → nvme0n1p2 → dm-0 (LUKS2)`, inodes N/A;
  ext4 pool with inode %; no tmpfs/overlay/squashfs pool; `hidden_mounts > 0`; a `DiskIo` sample with
  non-zero rates and no loop0; SMART states Warning/Failing/Standby/UnsupportedVirtual; a second
  RefreshSmart within 60 s does not call smartctl again (`calls.log` count); df reclaimable > 0;
  prune succeeded, `old-migration` gone, `crabeye-backup` and `db-snapshot` still listed, dangling
  images 0, volumes untouched (no `/volumes` call in `calls.log`); audit row with the report.
- Plain `demo.sh --check` (real host) gains: Storage topic answers with state Available/Restricted
  and at least one Block pool (`/` of this container), SMART Unavailable/Restricted, a `DiskIo`
  sample, no crash.
- **As built (M5):** the SMART line-up follows the build brief, not the list above: `nvme0n1`
  Healthy, `sda` Warning (past temperature excursion, exit 32), `sdb` Failing (exit 24), `sdc`
  Standby (exit 2), `vda` UnsupportedVirtual; `sdb1` (xfs `/archive`) and `sdc1` (ext4 `/cold`) are
  pools too. The existing stopped `restic-backup` is unprotected, so a prune removes it alongside
  `old-migration`. Images are one tagged image per distinct container image plus 2 dangling ones;
  build cache: one unused, one unused shared, one in use (so `all=true` deletes 2). The helper test
  config gained the `smartctl` key (the Phase 3 sim test counting its keys now expects 7).

## 11. Testing strategy (unprivileged, fakes only)

- Proto (M1): unit + table tests (done; see section 13 "P done").
- Agent (M2): fixture trees under `crates/crabeye-agent/tests/fixtures/storage_*` (Omarchy Btrfs on
  LUKS, Ubuntu VPS ext4 on virtio, a multi-device Btrfs, an LVM-on-LUKS chain, odd mount points),
  copied into a temp dir so symlinks are real; `statvfs.json` answers; diskstats pairs; a live smoke
  test on the real `/proc` (expects ≥ 1 Block pool, no panic).
- Helper (M3): the built binary in test mode with a fake smartctl (Rust test binary recording
  argv/env, printing canned JSON and exit codes), asserting the exact argv, the whole-disk refusal
  and the no-lock property.
- Agent Docker (M3): the fake Engine on a temp Unix socket gains df/remove/prune; races (container
  starts between inspect and remove → 409) and protection (mixed-case label, link alias name).
- Hub (M4): fake agent (protocol 4 and 3) for topic gating, cache replay, RefreshSmart forwarding and
  flood guard, prune audit (pending first, report stored, too-old agent).
- UI (M4): Vitest for the tab, the modal's will / will-not list, sparklines, pills; live QA on the
  showcase at 1500x950 and 390x844.
- Demo (M5): section 10 checks.

## 12. Milestones and ownership

1. **P4-M1 contract** (this commit pair, Subagent A). Done.
2. **P4-M2 agent native storage**: sections 3, 4, 7.1, the topic skeleton of 7.2; `M2` rows.
3. **P4-M3 SMART + Docker reclaim**: sections 5, 6, the rest of 7; helper + agent; `M3` rows.
4. **P4-M4 hub + UI**: sections 8, 9; `M4` rows.
5. **P4-M5 showcase + docs**: section 10, ADR `decisions/2026-12-25-phase4-storage-smart-reclaim.md`,
   KNOWN-GAPS, `docs/guides/showcase.md`, `docs/human/Phase4-Storage/tour.html` (showcase node only),
   STATUS; `M5` rows.

M2 and the helper half of M3 can run in parallel (both need only the contract); the hub half of M4
needs only the contract; the UI needs the hub frames; M5 needs all.

## 13. Edge-case test matrix

`L` = layer (P proto, S sec-helper, A agent, H hub, U UI, D demo `--check`). Owner = milestone.
"done" = covered by tests in the M1 green commit.

| # | case | L | expected | owner | status / where |
|---|---|---|---|---|---|
| E1 | mount point with a space/tab/newline/backslash (`\040`, `\011`, `\012`, `\134`) | A,D | decoded for display, raw bytes for statvfs | M2/M5 | A done `storage::mountinfo_escapes_decode_for_display_and_keep_raw_bytes`, `statvfs_gets_the_raw_mount_point_bytes`; D done: the showcase mountinfo carries `/srv/my\040data`; sim `storage::the_agent_reads_one_btrfs_on_luks_pool_and_the_disks` asserts `/srv/my data` |
| E2 | invalid escape (`\09x`, trailing `\`) | A | kept literally, no panic | M2 | A done `storage::invalid_escapes_are_kept_literally` |
| E3 | mountinfo line without ` - ` or with < 10 fields | A | skipped, others parsed | M2 | A done `storage::malformed_mountinfo_lines_are_skipped` |
| E4 | optional fields (`shared:1 master:2 propagate_from:3 unbindable`) | A | parsed past them | M2 | A done `storage::optional_fields_are_skipped_until_the_separator` |
| E5 | pseudo types (proc, sysfs, tmpfs, devtmpfs, cgroup/cgroup2, overlay, squashfs, autofs, fuse.portal, nsfs, ...) | P,A,D | hidden, counted in `hidden_mounts` | M1/M2/M5 | P done `storage::fs_classification_table`; A done `storage::omarchy_btrfs_on_luks_is_one_pool_with_nested_subvolumes` (7 hidden), `the_real_host_gives_a_graceful_snapshot`; D done demo check "pseudo mounts ... hidden and counted (7)" |
| E6 | `fuseblk` (ntfs-3g) | P,A | Block with usage | M1/M2 | P done (same test); A done `storage::fuseblk_is_block_and_network_or_fuse_mounts_are_never_statvfsd` |
| E7 | `fuse.sshfs` / `nfs4` / `cifs` mounts | P,A | listed, never statvfs'd, usage "not read" | M1/M2 | P done (classification); A done (same test: never statvfs'd, "not read: ...") |
| E8 | unknown fstype with source `none` / `/dev/x` | P | Pseudo / Block | M1 | P done |
| E9 | Btrfs on LUKS with 4 subvolume mounts (Omarchy) | A,D,U | ONE pool, 4 subvolumes nested, total counted once | M2/M5/M4 | A done `storage::omarchy_btrfs_on_luks_is_one_pool_with_nested_subvolumes`; D done demo check "one Btrfs pool (shown once) with 4 subvolumes and the bind mount, chain nvme0n1 > nvme0n1p2 > dm-0 (LUKS2)"; U done `StorageTab.test.tsx` "shows a Btrfs-on-LUKS pool once, with its 4 subvolumes nested…" (one card, one byte meter, the subvolume list, the bind mount, the chain) and live on the showcase |
| E10 | Btrfs bind mount of a directory inside `/@home` | A,D | BindMount with `subvolume: /@home`, not a subvolume | M2/M5 | A done (same test, `/srv/my data` of `/@home/me/data`); D done (same demo check and sim test: one bind mount, not a subvolume) |
| E11 | Btrfs without `subvol=` (old kernel / top-level mount) | A | root used as subvolume path | M2 | A done `storage::btrfs_without_subvol_uses_the_root_and_the_same_subvolume_twice_merges` |
| E12 | same subvolume mounted twice | A | one Subvolume, two mount points | M2 | A done (same test) |
| E13 | ext4 bind mount (`root` != `/`) | A | BindMount on the ext4 pool | M2 | A done `storage::ext4_bind_mount_and_double_mount_stay_one_pool` |
| E14 | same ext4 mounted twice at two paths | A | one pool, two mount points | M2 | A done (same test) |
| E15 | multi-device Btrfs (two members) | A | one pool, two chains, two disks | M2 | A done `storage::multi_device_btrfs_has_one_chain_per_member` |
| E16 | LVM on LUKS on a partition | A | chain disk → part → crypt → lvm | M2 | A done `storage::lvm_on_luks_on_a_partition_and_md_raid1` |
| E17 | md RAID1 under ext4 | A | chain with Raid and both members | M2 | A done (same test) |
| E18 | dm uuid kinds (LUKS1/2, plain, BITLK, LVM, mpath, empty) | P | kind + label | M1 | P done `storage::device_mapper_kinds` |
| E19 | `/sys` symlink loop / chain deeper than 8 | A | cut, no hang | M2 | A done `storage::sysfs_loops_and_deep_chains_are_cut` |
| E20 | `/sys` or `/dev/mapper` link pointing outside the root (test root) | A | treated as unreadable | M2 | A done `storage::links_leaving_the_root_are_unreadable` |
| E21 | source not a block device (`zfs` dataset, `/dev/root`) | A | pool listed, chains empty | M2 | A done `storage::non_block_sources_are_listed_without_a_chain` |
| E22 | statvfs EACCES on one mount | A | that pool usage "permission denied", state Restricted, others fine | M2 | A done `storage::eacces_on_one_mount_is_restricted_and_the_others_read` |
| E23 | statvfs that never returns (dead USB) | A | pool usage Unknown after 2 s, one call in flight, snapshot still sent | M2 | A done `storage::a_hung_statvfs_times_out_and_is_never_doubled` |
| E24 | df's used % with root-reserved blocks; empty/overflowing/lying statvfs | P | df formula, saturating, 0..100 | M1 | P done `byte_usage_matches_df`, `byte_usage_is_zero_and_overflow_safe` |
| E25 | Btrfs inodes | P,A,U,D | N/A with the reason text | M1/M2/M4/M5 | P done `inode_usage_rules`; A done (omarchy test); D done demo check ("inodes N/A" on the Btrfs pool, 93 % on ext4 /data); U done (same test: "Inodes: N/A — Btrfs allocates inodes dynamically…"; ext4 /data inode meter 93 % amber in "colours usage bars…") |
| E26 | vfat (`f_files = 0`) / ext4 inode % / `f_ffree > f_files` | P | N/A / Known / saturates | M1 | P done (same test) |
| E27 | > 256 pools / > 256 mounts in a pool (container hosts) | A | truncated flags set | M2 | A done `storage::pools_and_mounts_per_pool_are_capped` |
| E28 | diskstats two-sample rates (MB/s, IOPS, util %) | P,A | exact values | M1/M2 | P done `diskstats_deltas_over_two_seconds`; A done `storage::diskstats_rates_are_exact_and_whole_disks_only` |
| E29 | zero interval / counter backwards / 32-bit wrap / io_ticks > wall / huge deltas | P | None or clamped, never NaN/negative | M1 | P done `diskstats_zero_and_wrap_safety` |
| E30 | loop*, ram*, zram*, sr*, fd*, dm-*, md*, partitions in diskstats | P,A,D | no I/O row | M1/M2/M5 | P done `transports_and_io_disks`; A done (same test, `io_disks_come_from_sys_block_and_sectors_stay_512_bytes`); D done demo check "DiskIo ... whole disks only (no loop0, partitions or dm-0)"; sim `storage::diskstats_move_for_whole_disks_only` |
| E31 | device hot-plugged / removed between samples | A | no row that interval | M2 | A done `storage::hotplugged_or_backwards_devices_skip_one_interval` |
| E32 | diskstats with 14 / 18 / 20 fields; garbage line | A | parsed / skipped | M2 | A done `storage::diskstats_with_14_18_or_20_fields_and_garbage_lines` |
| E33 | sectors are 512 B on a 4Kn disk | P,A | 512 used, `logical_block_size` display only | M1/M2 | P done `sector_size_is_fixed`; A done `storage::io_disks_come_from_sys_block_and_sectors_stay_512_bytes` |
| E34 | SmartDevice hostile values (`;`, spaces, `..`, `/dev/mapper/x`, `xvda`, `-a`, NUL, non-ASCII, too long) | P,S | refused at decode | M1/M3 | P done `smart::device_paths_are_validated`, `sec_helper::smart_read_is_a_typed_request`; S done `sec-helper smart::hostile_device_values_never_decode` |
| E35 | SmartRead of a partition (`/dev/sda1`) or NVMe controller (`/dev/nvme0`) | S,A | refused "not a whole disk", smartctl never run | M3 | S done `sec-helper smart::partitions_and_nvme_controllers_are_refused_before_smartctl_runs`; A: only `/sys/block` disks are listed, so a partition never reaches the helper (`storage::lvm_on_luks_on_a_partition_and_md_raid1` disk list) |
| E36 | exact smartctl argv and cleared env | P,S | `--json=c -n standby -a <dev>` | M1/M3 | P done `the_argv_is_exactly_the_contract`; S done `sec-helper smart::smart_read_runs_the_exact_argv_with_a_cleared_environment` |
| E37 | smartctl missing | S,A,D | Unavailable "install smartmontools" (real host) | M3/M5 | S done `sec-helper smart::a_missing_smartctl_is_unavailable_with_the_package_hint`; A done `agent smart::helper_states_without_a_read`; D partial: this sandbox has no helper installed, so the plain demo shows the no-helper state ("crabeye-sec-helper is not installed"); the smartctl-missing text is proven by the S and A tests only |
| E38 | helper not root / no sudo rights | S,A,D | SMART Restricted, rows Unavailable with the hint | M3/M5 | S done `sec-helper smart::not_root_without_a_test_config_is_restricted`, `the_probe_reports_smart_available_only_when_privileged_with_smartctl`; A done `agent smart::helper_states_without_a_read`; D done plain demo "SMART without a helper Unavailable/Restricted" (no helper here); the no-sudo path by the S and A tests |
| E39 | helper older than Phase 4 (probe lacks `smart`, `SmartRead` invalid) | P,A | SMART Unavailable "helper too old" | M1/M3 | P done `an_older_probe_without_smart_reads_unavailable`; A done `agent smart::an_older_helper_reads_unavailable_too_old` |
| E40 | NVMe healthy / wear 92% + media errors / critical warning + spare | P,D | Healthy / Warning / Failing with reasons | M1/M5 | P done `smartctl_classification_table`; D done showcase check "SMART through the real helper: nvme0n1 Healthy, sda Warning, sdb Failing, sdc Standby (not woken), vda UnsupportedVirtual" |
| E41 | SATA healthy / reallocated + pending + FAILED / threshold in the past + hot | P,D | Healthy / Failing / Warning | M1/M5 | P done (same); D done (same showcase check) |
| E42 | drive asleep (`-n standby`, exit 2, STANDBY message) | P,A,D | Standby, not woken, retried after the TTL | M1/M3/M5 | P done (same); A done `agent smart::results_are_cached_for_the_ttl_standby_included`; S `failing_and_sleeping_drives_are_classified_in_the_helper`; D done (same showcase check: sdc Standby, the stand-in is asked with `-n standby`) |
| E43 | open failed (exit 2 without standby) | P | Unavailable with smartctl's message | M1 | P done (same) |
| E44 | QEMU SATA disk / QEMU NVMe faking a log / vd* / xvd* | P,A,D | UnsupportedVirtual (vd/xvd without running smartctl) | M1/M3/M5 | P done (QEMU rows); A done `agent smart::virtual_and_unsupported_disks_are_decided_without_the_helper`; D done (same showcase check: vda UnsupportedVirtual, never sent to smartctl) |
| E45 | USB bridge without SMART / SMART disabled / no health data | P | Unavailable with the reason | M1 | P done (same) |
| E46 | SAS grown defects | P | Warning | M1 | P done (same) |
| E47 | exit bit 0 (command line), bit 2 only (note), bits 3/4 alone, bits 5/6/7 alone, killed (-9) | P | Unavailable / unchanged / Failing / Warning / Unavailable | M1 | P done `exit_bit_two_only_adds_a_note`, `exit_bits_alone_can_fail_or_warn_a_passing_drive` |
| E48 | non-JSON / non-object output | P | Unavailable "no JSON" | M1 | P done (table) |
| E49 | smartctl hangs | S | killed at 15 s → Unavailable | M3 | S done `sec-helper smart::a_hanging_smartctl_is_killed_at_the_deadline` (deadline as a parameter; production 15 s) |
| E50 | smartctl output > 1 MiB | S | cut → classified as no JSON → Unavailable | M3 | S done `sec-helper smart::output_past_the_cap_is_cut_and_reads_as_no_json` |
| E51 | SMART cache: second snapshot within 10 min runs no smartctl | A,D | cached result, `calls.log` unchanged | M3/M5 | A done `agent smart::results_are_cached_for_the_ttl_standby_included`; D done showcase check "Check now (RefreshSmart) inside the 60 s floor answered from the cache: smartctl ran 4 times in all (calls.log)" |
| E52 | RefreshSmart twice within 60 s | A,H,D | second does not run smartctl; hub forwards at most 1/10 s | M3/M4/M5 | A done `agent smart::check_now_respects_the_60_second_floor`, `the_topic_reads_smart_and_sends_the_results`; H done `hub phase4::refresh_smart_is_forwarded_once_per_interval_and_only_for_topic_holders`, `the_refresh_guard_allows_one_per_node_per_interval`; D done (same showcase check) |
| E53 | SmartRead while a firewall apply holds the state lock | S | not blocked (no lock) | M3 | S done `sec-helper smart::a_smart_read_never_waits_for_the_state_lock` |
| E54 | df maps images/containers/volumes/build cache incl. dangling and shared cache | A,D | categories as section 6.1 | M3/M5 | A done `agent reclaim::df_maps_every_category_and_the_candidates`; D done showcase check "Docker df: reclaimable space, 2 dangling images, 3 volumes ..."; sim `showcase::the_engine_serves_df_and_a_volume_safe_prune` |
| E55 | df when Docker is Unavailable / Restricted / not configured | A | `docker` Some(state) / None | M3 | A done `agent reclaim::df_without_docker_carries_the_state` |
| E56 | prune targets: empty, duplicate, `volumes`, `unused_images`, not a list | P,H | 422 / decode refused, no audit row | M1/M4 | P done `hostile_prune_requests_do_not_decode`, `targets_have_stable_wire_names_and_no_volume_target`; H done `hub phase4::hostile_prune_bodies_are_422_and_never_audited` |
| E57 | prune run order whatever the request order | P,A | containers → dangling images → build cache | M1/M3 | P done `target_lists_are_validated_and_ordered`, `docker_prune_label_floor_and_lane`; A done `agent reclaim::the_run_order_is_fixed_whatever_the_request_order` |
| E58 | stopped `crabeye-*` container | A,D | skipped_protected, still there | M3/M5 | A done `agent reclaim::a_prune_removes_only_unprotected_stopped_containers_and_dangling_images`; D done showcase check "DockerPrune succeeded: old-migration removed, crabeye-backup and db-snapshot kept (reported)"; sim (same Engine test) |
| E59 | stopped container with `crabeye.protected=true` / `Crabeye.Protected=yes` / `=false` | A,D | kept / kept / removed | M3/M5 | A done (same test: `crabeye.protected=true` and `Crabeye.Protected=yes` kept, `=false` removed); D done (same: db-snapshot kept by `crabeye.protected=true`) |
| E60 | stopped container named in `extra_protected_containers` (or by a link alias) | A | kept | M3 | A done (same test: `vault` in the extra list and the link alias `/web/crabeye-cache` kept) |
| E61 | container started between list and remove (fresh inspect running, or 409) | A | skipped_not_stopped, never forced | M3 | A done `agent reclaim::a_container_that_started_meanwhile_is_skipped_never_forced` |
| E62 | paused / restarting container | A | not a candidate | M3 | A done (prune and df tests: paused/restarting are not candidates) |
| E63 | container removed meanwhile (404) | A | ignored | M3 | A done `agent reclaim::a_container_removed_meanwhile_is_ignored` |
| E64 | one removal fails (500) | A | failed entry, other targets still run, status failed | M3 | P done `report_status_rule` (status rule); A done `agent reclaim::one_failure_is_recorded_and_the_other_targets_still_run` |
| E65 | image used by a stopped container / running container | A,D | never deleted (dangling filter, Engine rule) | M3/M5 | A done (prune test: the dangling image a kept stopped container uses, the running container's image and a tagged rollback image all stay); D done sim `showcase::the_engine_serves_df_and_a_volume_safe_prune` (only the 2 dangling images go; tagged images of stopped and running containers stay) |
| E66 | volumes never touched (no `/volumes*` call, `v=false`) | A,D | asserted on the fake Engine and `calls.log` | M3/M5 | A done (prune tests: DELETE with v/force/link false, no `/volumes` or `/networks` request, fake allowlist clean); D done showcase checks "no volume call and no protected removal reached the simulated Engine (calls.log)", "the 3 volumes untouched"; the sim answers 404/400 and logs REFUSED |
| E67 | source scan: forbidden calls, exactly-once exceptions, option literal, no `force: true` | A | test fails on any violation | M3 | A done `agent docker::only_allowlisted_docker_calls_exist_in_the_agent` (plan 6.4 exactly) |
| E68 | two prunes at once | A | serialized by the mutex | M3 | A done `agent reclaim::two_prunes_at_once_run_one_after_the_other` |
| E69 | prune report summary/status/totals (nothing to do, all protected, failures) | P | as documented | M1 | P done `report_summary_names_what_was_removed_and_kept`, `report_totals_saturate`, `report_status_rule` |
| E70 | DockerPrune is not a security action; floor 4 | P,H | ExecuteAction; protocol-3 agent → failed "agent too old", no dispatch | M1/M4 | P done `docker_prune_label_floor_and_lane`; H done `hub phase4::a_prune_for_a_protocol_3_agent_fails_too_old_without_dispatch`, `docker_prune_is_audited_before_dispatch_with_its_own_wait_and_report` (ExecuteAction) |
| E71 | audit pending before dispatch; report persisted; 120 s wait | H | pending row first, `result_report_json` set | M4 | H done `hub phase4::docker_prune_is_audited_before_dispatch_with_its_own_wait_and_report` |
| E72 | Storage topic to a protocol-3 agent | P,H | never sent | M1/M4 | P done `storage_topic_shape_and_floor`; H done `hub phase4::the_storage_topic_and_refresh_never_reach_a_protocol_3_agent` |
| E73 | late UI subscriber | H | cached StorageSnapshot + latest DiskIo replayed | M4 | H done `hub phase4::storage_frames_are_routed_cached_and_replayed_to_a_late_ui` |
| E74 | wire shapes / round trips of every new frame, Phase 3 shapes unchanged | P | as section 2.5 | M1 | P done `phase4_wire::*` |
| E75 | capabilities: old rows without `smart`, phase4 builder | P | `smart` absent = Unavailable, shape kept | M1 | P done `capabilities::*phase4*`, `missing_smart_reads_unavailable_and_old_rows_keep_their_shape` |
| E76 | test_root: relative, `..`, `/`, not owned, missing marker, whitespace | A | config refused with the key named | M2 | A done `storage::test_root_is_validated` |
| E77 | statvfs.json missing / oversized / unknown mount | A | usage Unknown, no crash | M2 | A done `storage::statvfs_json_missing_oversized_or_unknown_mount_is_unknown_usage` |
| E78 | real host (this sandbox: ext4 on /dev/vda in a container, overlay root) | A,D | snapshot sent, graceful states, no panic | M2/M5 | A done `storage::the_real_host_gives_a_graceful_snapshot`; D done plain demo check "Storage topic on local-demo" (ext4 on vda, SMART UnsupportedVirtual without a helper, DiskIo samples) |
| E79 | Storage tab at 1500x950 and 390x844 | U | no page overflow | M4 | U done: live `demo.sh --showcase` on 7272 (headless Chromium): document width = viewport at 1500x950, 1280x800 and 390x844, no clipped control, phone touch targets >= 44 px (storage panel and prune dialog); screenshots outside the repo in `/mnt/project-files/crabeye-qa/pr-p4/` |
| E80 | prune modal shows will / will-not lists, reason required, targets selectable | U | as section 9.1 | M4 | U done `PruneModal.test.tsx` (three checked targets, will / will-NOT lists from `prunePlan`, reason and a target required, run order, 120 s named, report in the outcome) + `lib/storage.test.ts` `prunePlan`; `App.phase4.test.tsx` prune end to end; live: a real prune removed old-migration and restic-backup, kept crabeye-backup and db-snapshot |
| E81 | Check now disabled with the time left; explains cache and standby | U | as 9.1 | M4 | U done `StorageTab.test.tsx` "Check now: disabled with the time left and the cache explained, enabled at 60 s, sends RefreshSmart once" + `checkNowState` tests (agent clock, helper not Available, virtual only, first check); live: enabled after the floor, answered by the next snapshot within 0.3 s |
| E82 | sidebar sparklines (< 2 points, fetch error, live append) and P1–P4 pill states | U | as 9.2 | M4 | U done `FleetOverview.test.tsx` (pulse states, sparklines with history + live points, "no history yet", "history unavailable", D12 pills) + `lib/vitalsHistory.test.ts` (window, live append, scheduler: 2 in flight, 30 s, offline once, retry, reconnect) + `App.phase4.test.tsx` (six nodes, never more than 2 requests at once, refetch after a reconnect) |
| E83 | `describeTarget` for DockerPrune | U | `docker prune: stopped containers, dangling images, build cache (volumes never)` | M1 | U done `format.test.ts` |
| E84 | audit drawer shows PENDING/SUCCEEDED/DENIED/FAILED/ROLLED_BACK and the prune report | U | badges + report | M4 | U done `AuditLogDrawer.test.tsx` "styles all five states distinctly" and "shows a Docker prune with its report"; `DockerPruneReport.tsx` shared by the drawer and the modal outcome |

## 14. Decisions taken here (to record in the Phase 4 ADR, M5)

- **D1 Dedupe key** = mountinfo `major:minor` (the superblock's device), then fsid/UUID merge. It is
  what the kernel uses to say "same filesystem"; it needs no device reads and handles Btrfs
  subvolumes (shared anonymous dev) and bind mounts for free.
- **D2 Pseudo filter list** as `PSEUDO_FS_TYPES` (+ `cgroup*`, unknown types with a non-path
  source). tmpfs is hidden (memory is in vitals); network/FUSE are listed without `statvfs` because a
  dead server blocks `statvfs` uninterruptibly.
- **D3 512-byte sectors** for diskstats (the epic says `logical_block_size`; the kernel documents
  diskstats/`stat` sectors as 512 B regardless, so using the logical size would over-report 4Kn
  disks 8×). `logical_block_size` is shown only.
- **D4 Whole hardware disks only** in the I/O table (no partitions, dm, md, loop, ram, zram, optical):
  no double counting; the chain shows the stacking.
- **D5 Skip, don't guess, on counter decreases**: a wrap on 32-bit kernels and a hot-replug both look
  like a decrease; one skipped interval is honest, a guessed wrap width is not.
- **D6 SMART classification lives in proto and runs inside the helper**: raw smartctl output never
  crosses the root boundary; the agent, tests and simulator share one rule set. Virtual models are
  UnsupportedVirtual even if a hypervisor fakes a log.
- **D7 Prune design**: stopped containers one by one after a fresh inspect with
  `force=false, v=false`; images `dangling=true` only; build cache `all=true`; no network prune
  (no disk space), no "all unused images" (could delete an image kept for a rollback), never volumes
  (no target, no call in the allowlist).
- **D8 "Check now" respects the cache** with a 60 s per-disk floor (agent) and a 10 s per-node
  forward guard (hub); `-n standby` still keeps sleeping drives asleep.
- **D9 SEC_HELPER_PROTOCOL stays 1**: the op and probe fields are additive; an older helper degrades
  to SMART Unavailable rather than failing every Phase 3 op.
- **D10 `is_security()` is an explicit list** (it used to be "min_protocol ≥ 3", which would have
  routed every Phase 4 action through `ExecuteSecurityAction`).
- **D11 Showcase-only storage root** needs a marker file, an owned directory and logs a warning;
  `statvfs` comes from `statvfs.json` there.
- **D12 P1–P4 pills** aggregate capabilities per phase (section 9.2) instead of five per-module pills.

## 15. Open questions (with the recommended answer, so the build proceeds)

- **Q1 Epic lists `UnusedImages` as a prune target; the spec says dangling images.** Recommended:
  ship `DanglingImages` only (contract locked that way); an "all unused images" target can be added
  later as a separate opt-in target with its own confirmation, because it deletes tagged images that
  may be a rollback point.
- **Q2 Build cache `all=true` or the default (dangling cache only)?** Recommended: `all=true`; the
  build cache is a pure cache, in-use records are kept by the Engine, and it matches the df
  "reclaimable" figure the UI shows. If a reviewer prefers the CLI default, it is one flag in
  `engine.rs` and one row in the plan.
- **Q3 Should SMART run when the Storage topic is off?** Recommended: no; the cache is filled on
  first view and kept. Phase 5 alerts can add a background 10-minute SMART sweep.
- **Q4 Show disk serial numbers?** Recommended: yes in the SMART row's details (needed for RMA),
  never in logs; it is the operator's own hardware.
- **Q5 tmpfs `/tmp` filling up is a real outage cause.** Recommended: hidden in Phase 4 (memory is in
  vitals); revisit with Phase 5 alerts as an opt-in "show tmpfs" toggle.
- **Q6 Docker df's volume sizing can be slow on big hosts.** Recommended: 60 s cadence only while the
  tab is open (decided); if a reviewer sees Engine load, request `type=image&type=container&type=build-cache`
  and show volumes as count only.
- **Q7 Should a prune be allowed while a Phase 3 firewall change is pending?** Recommended: yes; they
  are unrelated modules and the prune never touches networking.
