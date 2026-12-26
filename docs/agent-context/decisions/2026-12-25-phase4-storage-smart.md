# Phase 4: storage pools, disk I/O, SMART and Docker reclaim (2026-12-25)

Status: accepted (Epic #11; P4-M1 contract, P4-M2 storage + I/O, P4-M3 SMART and
Docker reclaim, P4-M4 hub, P4-M5 showcase). The UI half of P4-M4 builds on the
frames described here.
Detail and the edge-case matrix (E1–E84): `plans/2026-12-25-phase4-implementation-plan.md`
(sections 2 to 10, 13 to 15).

## Context
Operators need to see what fills a disk and whether a disk is dying, on hosts that
stack Btrfs subvolumes, LUKS, LVM and md RAID, without the agent gaining root and
without a single Docker call that could delete data they meant to keep. SMART needs
root; the Phase 3 helper is the only root code and must stay small.

## Decisions
- **D1 One pool per filesystem.** Dedupe by the mountinfo `major:minor` of the
  superblock, then merge by Btrfs fsid / filesystem UUID. Subvolume mounts (shared
  anonymous dev) and bind mounts nest under their pool; totals are counted once.
  The super option `subvol=` is authoritative when the mountinfo root disagrees.
- **D2 Pseudo filesystems are hidden and counted** (`PSEUDO_FS_TYPES`, `cgroup*`,
  unknown types with a non-path source). tmpfs is hidden (Q5). Network and FUSE
  mounts are listed but never `statvfs`'d (a dead server blocks it uninterruptibly);
  every `statvfs` runs on a blocking thread with a 2 s budget and is never doubled.
- **D3 512-byte sectors** for `/proc/diskstats`, whatever `logical_block_size` says.
- **D4 Whole hardware disks only** in the I/O table (no partitions, dm, md, loop,
  ram, zram, optical); the device chain shows the stacking.
- **D5 Skip, don't guess**, on a counter that goes backwards (wrap or hot-replug):
  that disk skips one interval.
- **D6 SMART classification lives in `crabeye-proto` and runs inside the helper.**
  The helper op `SmartRead` re-checks the whole disk under its root, runs
  `smartctl --json=c -n standby -a /dev/<disk>` at a fixed path with a cleared
  environment, a 15 s deadline and a 1 MiB output cap, and returns only the
  classified result. Raw smartctl output never crosses the root boundary. Virtio
  and Xen disks are UnsupportedVirtual in the agent and never sent to the helper.
- **D7 Prune design.** `DockerPrune` runs its targets in a fixed order:
  stopped containers one by one after a fresh sized inspect, each removed with
  `RemoveContainerOptions { v: false, force: false, link: false }` and skipped if
  it started meanwhile, is protected (Crabeye names, `crabeye.protected=true`,
  the configured list, link aliases) or vanished; images `dangling=true` only
  (Q1); build cache `all=true` (Q2). No network prune, no "all unused images",
  never volumes (no target, no call in the allowlist). One prune at a time per
  agent. The source scan in `crates/crabeye-agent/tests/docker.rs` fails on any
  other prune or remove call.
- **D8 "Check now" respects the cache**: SMART results are cached 10 min, a
  RefreshSmart inside the 60 s per-disk floor is answered from the cache, the hub
  forwards at most one RefreshSmart per node per 10 s and only for a socket that
  holds the Storage topic. `-n standby` keeps sleeping drives asleep.
- **D9 `SEC_HELPER_PROTOCOL` stays 1.** The op and the probe fields are additive;
  an older helper reads SMART Unavailable "helper too old for SMART (update
  crabeye-sec-helper)" instead of failing the Phase 3 ops.
- **D10 `is_security()` is an explicit list**, so Phase 4 actions go through
  `ExecuteAction`, not `ExecuteSecurityAction`.
- **D11 Showcase-only storage root.** `[storage] test_root` must be absolute, an
  existing directory owned by the agent's uid, hold the
  `CRABEYE-SIMULATED-STORAGE` marker and not be `/`; the agent logs a warning
  when it is set, and `statvfs` then comes from `statvfs.json` (≤ 64 KiB) there.
- **D12 P1–P4 capability pills** per phase in the fleet sidebar (UI).

## Open questions answered (plan section 15)
- Q1 `DanglingImages` only. Q2 build cache `all=true`. Q3 no SMART read while no
  Storage topic runs; the cache is filled on first view and kept 10 min. Q4 disk
  serials shown in the SMART details, never logged. Q5 tmpfs hidden. Q6 Docker df
  at most every 60 s and only while the topic runs. Q7 a prune is allowed while a
  firewall change is pending (unrelated modules).

## As built
- Agent: `crates/crabeye-agent/src/storage/` (`fs.rs` root-safe reads and
  symlink resolution, `mountinfo.rs`, `sysfs.rs`, `pools.rs`, `statvfs.rs`,
  `diskstats.rs`, `smart.rs`, `mod.rs` with `StorageModule` and `run_topic`:
  StorageSnapshot every 10 s and on change or after a prune, DiskIo every 2 s,
  latest-only lanes for both). Docker: `docker/engine.rs` (still the only bollard
  importer) and `docker/reclaim.rs`.
- Helper: `crates/crabeye-sec-helper/src/smart.rs`; the probe gains SMART fields;
  `SmartRead` never waits for the state lock. Test config key `smartctl`.
- Hub: Storage/DiskIo caches per node while the topic has subscribers, late
  joiners get the snapshot then the latest I/O sample, RefreshSmart guard
  (`crabeye-hub/src/storage.rs`), DockerPrune audited before dispatch with a
  120 s wait and its report stored on the audit row; protocol-3 agents never get
  the topic, RefreshSmart or a prune.
- Showcase: `crabeye-sim` storage pillar, smartctl stand-in run by the real
  helper, simulated Engine df/remove/prune; `demo.sh --showcase --check` gains 12
  storage checks and plain `--check` one (guide: `docs/guides/showcase.md`).

## Consequences
- A disk that starts failing while nobody looks is only seen when the tab opens
  (Phase 5 alerts can add a background sweep).
- The Docker df mapping needs the Engine API 1.52+ shape (KNOWN-GAPS).
- Nothing in Phase 4 can delete a volume, a tagged image or a running or
  protected container, by construction and by the source scan.
