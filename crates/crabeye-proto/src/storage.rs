//! Phase 4 storage: filesystem pools (one per filesystem, every mount of it
//! nested), byte and inode usage, the block-device chain under a pool,
//! whole disks, and live disk I/O from `/proc/diskstats` deltas.
//!
//! The agent parses `/proc/self/mountinfo`, `/proc/diskstats` and `/sys` by
//! hand (no crates, no shell, no `du`, no recursive scans) and fills these
//! types; the pure rules that decide what is shown live here so the agent,
//! the simulator and the tests share them.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::capabilities::ModuleState;
use crate::docker_reclaim::DockerDiskUsage;
use crate::smart::SmartDiskHealth;

/// The agent re-reads mounts and `statvfs` this often while the Storage topic is on.
pub const STORAGE_SNAPSHOT_INTERVAL_MS: u64 = 10_000;
/// Disk I/O samples (two-sample deltas) while the Storage topic is on.
pub const DISK_IO_INTERVAL_MS: u64 = 2_000;
/// `/proc/diskstats` counts sectors of 512 bytes whatever the device's logical
/// block size (Documentation/admin-guide/iostats.rst, block/stat.rst).
pub const DISKSTATS_SECTOR_BYTES: u64 = 512;
/// `/sys/class/block/<dev>/size` is in 512-byte sectors too.
pub const SYSFS_SIZE_SECTOR_BYTES: u64 = 512;
/// Most pools in one snapshot (the rest set `truncated`).
pub const MAX_POOLS: usize = 256;
/// Most mount points listed per pool (subvolumes and bind mounts included).
pub const MAX_MOUNTS_PER_POOL: usize = 256;
/// Most whole disks in one snapshot.
pub const MAX_DISKS: usize = 128;
/// Longest chain walked from a filesystem down to its disks (loops are cut).
pub const MAX_CHAIN_DEPTH: usize = 8;

/// Filesystem types that never back user data on a block device: kernel
/// interfaces, memory-backed filesystems (RAM is shown in vitals), container
/// layers (Docker's usage is shown by `/system/df`), read-only images (snaps
/// and live media are always 100% full) and automount triggers (`statvfs`
/// on them would mount things).
pub const PSEUDO_FS_TYPES: &[&str] = &[
    "proc",
    "sysfs",
    "devtmpfs",
    "devpts",
    "tmpfs",
    "ramfs",
    "securityfs",
    "pstore",
    "efivarfs",
    "bpf",
    "debugfs",
    "tracefs",
    "configfs",
    "fusectl",
    "mqueue",
    "hugetlbfs",
    "autofs",
    "binfmt_misc",
    "rpc_pipefs",
    "nfsd",
    "nsfs",
    "selinuxfs",
    "smackfs",
    "apparmorfs",
    "overlay",
    "aufs",
    "squashfs",
    "erofs",
    "iso9660",
    "udf",
    "cramfs",
    "zonefs",
    "fuse.portal",
    "fuse.gvfsd-fuse",
    "fuse.snapfuse",
    "fuse.lxcfs",
    "fuse.xdg-document-portal",
    "none",
];

/// Network filesystems: listed, but never `statvfs`'d (a dead server makes
/// `statvfs` block in the kernel, uninterruptibly).
pub const NETWORK_FS_TYPES: &[&str] = &[
    "nfs",
    "nfs4",
    "cifs",
    "smb3",
    "smbfs",
    "ceph",
    "glusterfs",
    "9p",
    "afs",
    "lustre",
    "gfs2",
    "ocfs2",
];

/// Kernel block-device name prefixes left out of disk I/O and the disk list:
/// loop devices, RAM disks, compressed RAM swap, optical and floppy drives.
pub const IO_EXCLUDED_DISK_PREFIXES: &[&str] = &["loop", "ram", "zram", "sr", "fd"];

/// Stacked devices (device-mapper, md RAID) are shown in device chains but not
/// in the disk I/O table: their I/O is already counted on the member disks.
pub const IO_STACKED_DISK_PREFIXES: &[&str] = &["dm-", "md"];

/// How a mount's filesystem is treated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[ts(export)]
pub enum FsClass {
    /// Backed by a block device (or a pool like ZFS): listed with usage.
    Block,
    /// NFS, CIFS, ...: listed, usage not read (see [`NETWORK_FS_TYPES`]).
    Network,
    /// A FUSE filesystem that is not block-backed (`fuse.sshfs`, `fuse.rclone`):
    /// listed, usage not read (the daemon behind it may hang).
    Fuse,
    /// Not shown (see [`PSEUDO_FS_TYPES`], `cgroup*`).
    Pseudo,
}

/// Classify one mountinfo entry by its filesystem type and source.
///
/// Rules, in order: a type in [`PSEUDO_FS_TYPES`] or starting `cgroup` is
/// `Pseudo`; `fuseblk` (ntfs-3g, exfat-fuse) is `Block`; any other `fuse` /
/// `fuse.*` is `Fuse`; a type in [`NETWORK_FS_TYPES`] is `Network`; `zfs` and
/// `bcachefs` are `Block` whatever the source; any other type is `Block`
/// when the source is a path (`/dev/...`), else `Pseudo` (an unknown kernel
/// filesystem with a source like `none` or `systemd-1`).
pub fn classify_fs(fstype: &str, source: &str) -> FsClass {
    if PSEUDO_FS_TYPES.contains(&fstype) || fstype.starts_with("cgroup") {
        return FsClass::Pseudo;
    }
    if fstype == "fuseblk" {
        return FsClass::Block;
    }
    if fstype == "fuse" || fstype.starts_with("fuse.") {
        return FsClass::Fuse;
    }
    if NETWORK_FS_TYPES.contains(&fstype) {
        return FsClass::Network;
    }
    if matches!(fstype, "zfs" | "bcachefs") || source.starts_with('/') {
        return FsClass::Block;
    }
    FsClass::Pseudo
}

/// `part / whole * 100` in 0..=100, 0 when `whole` is 0.
fn pct(part: u64, whole: u64) -> f32 {
    if whole == 0 {
        return 0.0;
    }
    ((part as f64 / whole as f64) * 100.0).clamp(0.0, 100.0) as f32
}

/// Byte usage from `statvfs`, computed like `df`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct ByteUsage {
    /// `f_blocks * f_frsize`.
    pub total_bytes: u64,
    /// `(f_blocks - f_bfree) * f_frsize`.
    pub used_bytes: u64,
    /// `f_bavail * f_frsize`: what an unprivileged writer can still use.
    pub available_bytes: u64,
    /// `used / (used + available) * 100`, `df`'s formula (root-reserved
    /// blocks count as neither), 0 when both are 0. Range 0..=100.
    pub used_pct: f32,
}

/// `statvfs` byte fields to [`ByteUsage`]; saturating (a lying filesystem
/// with `f_bfree > f_blocks` reads as 0 used, never a panic).
pub fn byte_usage(f_frsize: u64, f_blocks: u64, f_bfree: u64, f_bavail: u64) -> ByteUsage {
    let total_bytes = f_blocks.saturating_mul(f_frsize);
    let used_bytes = f_blocks.saturating_sub(f_bfree).saturating_mul(f_frsize);
    let available_bytes = f_bavail.saturating_mul(f_frsize);
    let used_pct = pct(used_bytes, used_bytes.saturating_add(available_bytes));
    ByteUsage {
        total_bytes,
        used_bytes,
        available_bytes,
        used_pct,
    }
}

/// Inode usage, when the filesystem has a fixed inode table.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[serde(tag = "kind")]
#[ts(export)]
pub enum InodeUsage {
    Known {
        total: u64,
        used: u64,
        free: u64,
        /// `used / total * 100`, 0..=100.
        used_pct: f32,
    },
    /// No meaningful inode limit (Btrfs allocates inodes dynamically and
    /// reports `f_files = 0`; vfat/exfat have none). `reason` says so.
    NotApplicable { reason: String },
    /// Usage was not read (network/FUSE filesystem, `statvfs` failed).
    Unknown,
}

/// Why inode usage is N/A on Btrfs (the UI shows this text).
pub const BTRFS_INODES_NA: &str = "Btrfs allocates inodes dynamically: there is no inode limit to run out of";
/// Why inode usage is N/A when `f_files` is 0 on another filesystem.
pub const NO_INODE_TABLE_NA: &str = "this filesystem reports no inode table";

/// `statvfs` inode fields to [`InodeUsage`]: Btrfs is always
/// `NotApplicable(BTRFS_INODES_NA)`; `f_files == 0` is
/// `NotApplicable(NO_INODE_TABLE_NA)`; `f_ffree > f_files` saturates to 0 used.
pub fn inode_usage(fstype: &str, f_files: u64, f_ffree: u64) -> InodeUsage {
    if fstype == "btrfs" {
        return InodeUsage::NotApplicable {
            reason: BTRFS_INODES_NA.into(),
        };
    }
    if f_files == 0 {
        return InodeUsage::NotApplicable {
            reason: NO_INODE_TABLE_NA.into(),
        };
    }
    let free = f_ffree.min(f_files);
    let used = f_files - free;
    InodeUsage::Known {
        total: f_files,
        used,
        free,
        used_pct: pct(used, f_files),
    }
}

/// What one block device in a chain is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[ts(export)]
pub enum BlockDeviceKind {
    /// A whole disk (`/sys/block/<name>/device` exists).
    Disk,
    /// A partition (`/sys/class/block/<name>/partition` exists).
    Partition,
    /// dm-crypt (`dm/uuid` starts `CRYPT-`): LUKS1, LUKS2 or plain.
    Crypt,
    /// LVM logical volume (`dm/uuid` starts `LVM-`).
    Lvm,
    /// Another device-mapper target (multipath, verity, ...).
    DeviceMapper,
    /// md software RAID (`md<N>`).
    Raid,
    Loop,
    Other,
}

/// Classify a device-mapper device by its `dm/uuid`, with a short label:
/// `CRYPT-LUKS2-...` -> (`Crypt`, "LUKS2"), `CRYPT-LUKS1-...` -> "LUKS1",
/// `CRYPT-PLAIN-...` -> "plain dm-crypt", other `CRYPT-<T>-` -> `<T>`,
/// `LVM-...` -> (`Lvm`, "LVM"), `mpath-...` -> (`DeviceMapper`, "multipath"),
/// anything else (empty included) -> (`DeviceMapper`, None).
pub fn dm_kind_from_uuid(dm_uuid: &str) -> (BlockDeviceKind, Option<String>) {
    if let Some(rest) = dm_uuid.strip_prefix("CRYPT-") {
        let kind = rest.split('-').next().unwrap_or("");
        let label = match kind {
            "LUKS1" | "LUKS2" => kind.to_string(),
            "PLAIN" => "plain dm-crypt".to_string(),
            "" => "dm-crypt".to_string(),
            other => other.to_string(),
        };
        return (BlockDeviceKind::Crypt, Some(label));
    }
    if dm_uuid.starts_with("LVM-") {
        return (BlockDeviceKind::Lvm, Some("LVM".into()));
    }
    if dm_uuid.starts_with("mpath-") {
        return (BlockDeviceKind::DeviceMapper, Some("multipath".into()));
    }
    (BlockDeviceKind::DeviceMapper, None)
}

/// One device in a chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct BlockDeviceLink {
    /// Kernel name (`nvme0n1p2`, `dm-0`, `vda1`).
    pub name: String,
    pub kind: BlockDeviceKind,
    pub major: u32,
    pub minor: u32,
    /// `/sys/class/block/<name>/size` * 512.
    pub size_bytes: Option<u64>,
    /// Device-mapper name (`dm/name`, e.g. `root`, `cryptroot`).
    pub dm_name: Option<String>,
    /// Short label (`LUKS2`, `LVM`, the disk model).
    pub label: Option<String>,
}

/// One path from a whole disk up to the device the filesystem sits on,
/// physical first: `nvme0n1` -> `nvme0n1p2` -> `dm-0` (LUKS2). A multi-device
/// Btrfs or an LVM volume over two disks has several chains.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct DeviceChain {
    pub links: Vec<BlockDeviceLink>,
}

/// A Btrfs subvolume mounted somewhere (from mountinfo's `root` field and the
/// `subvol=`/`subvolid=` super options). The subvolume list is what is
/// MOUNTED: Crabeye never lists subvolumes through ioctls.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct Subvolume {
    /// `/@home`, `/@`, `/` (the top level).
    pub path: String,
    pub id: Option<u64>,
    /// Where this subvolume is mounted (decoded, sorted).
    pub mount_points: Vec<String>,
}

/// A bind mount: a directory of the pool mounted again elsewhere (mountinfo
/// `root` deeper than `/`, or deeper than the subvolume on Btrfs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct BindMount {
    pub mount_point: String,
    /// The directory inside the filesystem (mountinfo field 4, decoded).
    pub root: String,
    /// The Btrfs subvolume the directory is in.
    pub subvolume: Option<String>,
}

/// One filesystem, shown once however many times it is mounted.
///
/// Dedup key: mountinfo's `major:minor` (the superblock's device; every
/// subvolume and bind mount of one filesystem shares it); pools whose
/// filesystem UUID or Btrfs fsid match are merged too.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct StoragePool {
    /// Stable id: `btrfs:<fsid>`, `uuid:<fs uuid>`, else `dev:<major>:<minor>`.
    pub id: String,
    pub fstype: String,
    /// Mount source as mountinfo shows it (`/dev/mapper/root`), decoded.
    pub source: String,
    pub class: FsClass,
    pub uuid: Option<String>,
    pub label: Option<String>,
    pub major: u32,
    pub minor: u32,
    /// The mount point closest to `/` (fewest components, then by name).
    pub mount_point: String,
    /// Every mount point of the filesystem, `mount_point` first.
    pub mount_points: Vec<String>,
    /// Btrfs: the mounted subvolumes. Empty on other filesystems.
    pub subvolumes: Vec<Subvolume>,
    pub bind_mounts: Vec<BindMount>,
    /// Every mount of it is read-only.
    pub read_only: bool,
    /// `None` when not read (network/FUSE) or `statvfs` failed: see `usage_detail`.
    pub bytes: Option<ByteUsage>,
    pub inodes: InodeUsage,
    pub usage_detail: Option<String>,
    /// Physical first; empty when the source is not a block device we can see.
    pub chains: Vec<DeviceChain>,
    /// Whole disks under the pool (kernel names), for the SMART and I/O rows.
    pub disks: Vec<String>,
    /// More than [`MAX_MOUNTS_PER_POOL`] mounts: the rest are left out.
    pub mounts_truncated: bool,
}

/// How a whole disk is attached (from the kernel name and sysfs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[ts(export)]
pub enum DiskTransport {
    Nvme,
    /// `sd*` whose `device/vendor` is `ATA`.
    Sata,
    /// Other `sd*` (SAS, USB, iSCSI, virtual SCSI).
    Scsi,
    /// `hd*` (legacy IDE).
    Ata,
    /// `vd*`.
    Virtio,
    /// `xvd*`.
    Xen,
    /// `mmcblk*`.
    Mmc,
    Unknown,
}

/// Transport from the kernel name alone (`nvme0n1` -> Nvme, `sda` -> Scsi,
/// `hda` -> Ata, `vda` -> Virtio, `xvda` -> Xen, `mmcblk0` -> Mmc, else
/// Unknown). The agent upgrades `Scsi` to `Sata` from `device/vendor`.
pub fn disk_transport_from_name(name: &str) -> DiskTransport {
    let rest = |prefix: &str| {
        name.strip_prefix(prefix)
            .filter(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_alphanumeric()))
            .is_some()
    };
    if rest("nvme") {
        DiskTransport::Nvme
    } else if rest("xvd") {
        DiskTransport::Xen
    } else if rest("vd") {
        DiskTransport::Virtio
    } else if rest("sd") {
        DiskTransport::Scsi
    } else if rest("hd") {
        DiskTransport::Ata
    } else if rest("mmcblk") {
        DiskTransport::Mmc
    } else {
        DiskTransport::Unknown
    }
}

/// Disk I/O covers whole hardware disks only: not [`IO_EXCLUDED_DISK_PREFIXES`]
/// nor [`IO_STACKED_DISK_PREFIXES`]. (Partitions are excluded by the agent:
/// they are not in `/sys/block`.)
pub fn is_io_disk(name: &str) -> bool {
    !name.is_empty()
        && !IO_EXCLUDED_DISK_PREFIXES
            .iter()
            .chain(IO_STACKED_DISK_PREFIXES)
            .any(|p| name.starts_with(p))
}

/// One whole disk (`/sys/block/<name>` with a `device` link).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct DiskInfo {
    /// Kernel name (`nvme0n1`, `sda`, `vda`).
    pub name: String,
    pub major: u32,
    pub minor: u32,
    pub transport: DiskTransport,
    pub size_bytes: Option<u64>,
    /// `device/model` (trimmed).
    pub model: Option<String>,
    /// `device/vendor` (trimmed; SCSI/SATA only).
    pub vendor: Option<String>,
    /// `queue/rotational`.
    pub rotational: Option<bool>,
    pub removable: bool,
    /// `queue/logical_block_size` (shown only: diskstats always counts 512 B).
    pub logical_block_size: Option<u32>,
    /// A hypervisor disk (virtio, Xen, or a QEMU/VMware/Hyper-V/VirtualBox model).
    pub virtual_disk: bool,
    /// Pools that sit on this disk (pool ids).
    pub pools: Vec<String>,
    /// The cached SMART result; `None` until the first check finished.
    pub smart: Option<SmartDiskHealth>,
}

/// Topic `Storage`: everything but live I/O, every
/// [`STORAGE_SNAPSHOT_INTERVAL_MS`] and after a Docker prune.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct StorageSnapshot {
    pub ts_unix_ms: i64,
    /// Available: mountinfo, sysfs and statvfs read; Restricted: some mounts
    /// could not be read (EACCES); Unavailable: no mountinfo.
    pub state: ModuleState,
    pub detail: Option<String>,
    pub pools: Vec<StoragePool>,
    /// Mounts left out as `Pseudo` (counted, not listed).
    pub hidden_mounts: u32,
    pub pools_truncated: bool,
    pub disks: Vec<DiskInfo>,
    /// SMART through the helper (mirrors the `smart` capability).
    pub smart_state: ModuleState,
    pub smart_detail: Option<String>,
    /// Docker `/system/df` (refreshed every
    /// [`crate::docker_reclaim::DOCKER_DF_INTERVAL_MS`]); `None` when the node
    /// has no Docker module at all.
    pub docker: Option<DockerDiskUsage>,
}

/// The `/proc/diskstats` counters Crabeye uses, for one device.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskCounters {
    /// Field 4: reads completed.
    pub reads_completed: u64,
    /// Field 6: sectors read (512 B).
    pub sectors_read: u64,
    /// Field 8: writes completed.
    pub writes_completed: u64,
    /// Field 10: sectors written (512 B).
    pub sectors_written: u64,
    /// Field 12: I/Os in progress (a gauge, not a counter).
    pub in_flight: u64,
    /// Field 13: ms spent doing I/O (io_ticks).
    pub io_ticks_ms: u64,
}

/// Rates for one disk over one interval.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct DiskIoRates {
    pub name: String,
    pub read_bytes_per_sec: f64,
    pub write_bytes_per_sec: f64,
    pub read_iops: f64,
    pub write_iops: f64,
    /// io_ticks delta / wall-clock delta * 100, clamped to 0..=100.
    pub util_pct: f32,
    /// I/Os in flight at the second sample.
    pub in_flight: u64,
}

/// Rates between two samples taken `elapsed_ms` apart, or `None` when the
/// interval is 0 or any counter went backwards (a counter wrap on a 32-bit
/// kernel, or the device was removed and re-added): that interval is skipped,
/// never shown as a huge or negative rate.
pub fn disk_io_rates(
    name: &str,
    prev: &DiskCounters,
    cur: &DiskCounters,
    elapsed_ms: u64,
) -> Option<DiskIoRates> {
    if elapsed_ms == 0 {
        return None;
    }
    let d = |a: u64, b: u64| b.checked_sub(a);
    let reads = d(prev.reads_completed, cur.reads_completed)?;
    let sectors_read = d(prev.sectors_read, cur.sectors_read)?;
    let writes = d(prev.writes_completed, cur.writes_completed)?;
    let sectors_written = d(prev.sectors_written, cur.sectors_written)?;
    let ticks = d(prev.io_ticks_ms, cur.io_ticks_ms)?;
    let secs = elapsed_ms as f64 / 1000.0;
    let per_sec = |n: u64| n as f64 / secs;
    let sector = DISKSTATS_SECTOR_BYTES as f64;
    Some(DiskIoRates {
        name: name.to_string(),
        read_bytes_per_sec: sectors_read as f64 * sector / secs,
        write_bytes_per_sec: sectors_written as f64 * sector / secs,
        read_iops: per_sec(reads),
        write_iops: per_sec(writes),
        util_pct: pct(ticks, elapsed_ms),
        in_flight: cur.in_flight,
    })
}

/// Topic `Storage`: live disk I/O, every [`DISK_IO_INTERVAL_MS`]. The first
/// sample after the topic starts has no rows (it only primes the counters).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct DiskIoSample {
    pub ts_unix_ms: i64,
    /// Wall-clock ms between the two diskstats reads.
    pub interval_ms: u64,
    pub disks: Vec<DiskIoRates>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fs_classification_table() {
        let rows: &[(&str, &str, FsClass)] = &[
            ("ext4", "/dev/vda1", FsClass::Block),
            ("xfs", "/dev/sdb1", FsClass::Block),
            ("btrfs", "/dev/mapper/root", FsClass::Block),
            ("vfat", "/dev/nvme0n1p1", FsClass::Block),
            ("zfs", "rpool/ROOT/ubuntu", FsClass::Block),
            ("bcachefs", "/dev/sda:/dev/sdb", FsClass::Block),
            ("fuseblk", "/dev/sdc1", FsClass::Block),
            ("fuse.sshfs", "me@host:/srv", FsClass::Fuse),
            ("fuse.rclone", "gdrive:", FsClass::Fuse),
            ("fuse", "something", FsClass::Fuse),
            ("nfs4", "nas:/export", FsClass::Network),
            ("cifs", "//nas/share", FsClass::Network),
            ("9p", "hostshare", FsClass::Network),
            ("proc", "proc", FsClass::Pseudo),
            ("sysfs", "sysfs", FsClass::Pseudo),
            ("tmpfs", "tmpfs", FsClass::Pseudo),
            ("devtmpfs", "udev", FsClass::Pseudo),
            ("cgroup2", "cgroup2", FsClass::Pseudo),
            ("cgroup", "cgroup", FsClass::Pseudo),
            ("overlay", "overlay", FsClass::Pseudo),
            ("squashfs", "/dev/loop3", FsClass::Pseudo),
            ("autofs", "systemd-1", FsClass::Pseudo),
            ("fuse.portal", "portal", FsClass::Pseudo),
            ("fuse.gvfsd-fuse", "gvfsd-fuse", FsClass::Pseudo),
            ("fusectl", "fusectl", FsClass::Pseudo),
            ("nsfs", "nsfs", FsClass::Pseudo),
            ("unknownfs", "none", FsClass::Pseudo),
            ("unknownfs", "/dev/sdz9", FsClass::Block),
        ];
        for (fstype, source, want) in rows {
            assert_eq!(classify_fs(fstype, source), *want, "{fstype} from {source}");
        }
        for t in PSEUDO_FS_TYPES {
            assert_eq!(classify_fs(t, "/dev/sda1"), FsClass::Pseudo, "{t} is pseudo even on a device");
        }
        for t in NETWORK_FS_TYPES {
            assert_eq!(classify_fs(t, "server:/x"), FsClass::Network, "{t}");
        }
    }

    #[test]
    fn byte_usage_matches_df() {
        // 100 GiB, 30 GiB free of which 25 GiB available (5 GiB root-reserved).
        let g = 1024 * 1024 * 1024 / 4096;
        let u = byte_usage(4096, 100 * g, 30 * g, 25 * g);
        assert_eq!(u.total_bytes, 100 << 30);
        assert_eq!(u.used_bytes, 70 << 30);
        assert_eq!(u.available_bytes, 25 << 30);
        // df: 70 / (70 + 25) = 73.68 %.
        assert!((u.used_pct - 73.684_21).abs() < 0.01, "{}", u.used_pct);
    }

    #[test]
    fn byte_usage_is_zero_and_overflow_safe() {
        let empty = byte_usage(4096, 0, 0, 0);
        assert_eq!(empty.total_bytes, 0);
        assert_eq!(empty.used_pct, 0.0);
        let liar = byte_usage(4096, 10, 20, 20);
        assert_eq!(liar.used_bytes, 0);
        assert!(liar.used_pct >= 0.0 && liar.used_pct <= 100.0);
        let huge = byte_usage(u64::MAX, u64::MAX, 1, 1);
        assert_eq!(huge.total_bytes, u64::MAX, "saturates");
        assert!(huge.used_pct <= 100.0);
        let full = byte_usage(4096, 100, 0, 0);
        assert_eq!(full.used_pct, 100.0);
        let frsize_zero = byte_usage(0, 100, 50, 50);
        assert_eq!(frsize_zero.total_bytes, 0);
        assert_eq!(frsize_zero.used_pct, 0.0);
    }

    #[test]
    fn inode_usage_rules() {
        match inode_usage("ext4", 1000, 250) {
            InodeUsage::Known {
                total,
                used,
                free,
                used_pct,
            } => {
                assert_eq!((total, used, free), (1000, 750, 250));
                assert!((used_pct - 75.0).abs() < 0.001);
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(
            inode_usage("btrfs", 0, 0),
            InodeUsage::NotApplicable {
                reason: BTRFS_INODES_NA.into()
            }
        );
        // Btrfs is N/A even if a kernel reports numbers.
        assert_eq!(
            inode_usage("btrfs", 123, 100),
            InodeUsage::NotApplicable {
                reason: BTRFS_INODES_NA.into()
            }
        );
        assert_eq!(
            inode_usage("vfat", 0, 0),
            InodeUsage::NotApplicable {
                reason: NO_INODE_TABLE_NA.into()
            }
        );
        match inode_usage("xfs", 10, 20) {
            InodeUsage::Known { used, used_pct, .. } => {
                assert_eq!(used, 0);
                assert_eq!(used_pct, 0.0);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn device_mapper_kinds() {
        let rows: &[(&str, BlockDeviceKind, Option<&str>)] = &[
            (
                "CRYPT-LUKS2-3f1c2b9a0d4e4f5a8b6c7d8e9f0a1b2c-root",
                BlockDeviceKind::Crypt,
                Some("LUKS2"),
            ),
            ("CRYPT-LUKS1-aa-cryptroot", BlockDeviceKind::Crypt, Some("LUKS1")),
            ("CRYPT-PLAIN-swap", BlockDeviceKind::Crypt, Some("plain dm-crypt")),
            ("CRYPT-BITLK-x-win", BlockDeviceKind::Crypt, Some("BITLK")),
            ("LVM-abcdefXYZ", BlockDeviceKind::Lvm, Some("LVM")),
            ("mpath-3600508b4000156d70001200000b0000", BlockDeviceKind::DeviceMapper, Some("multipath")),
            ("", BlockDeviceKind::DeviceMapper, None),
            ("something-else", BlockDeviceKind::DeviceMapper, None),
        ];
        for (uuid, kind, label) in rows {
            assert_eq!(
                dm_kind_from_uuid(uuid),
                (*kind, label.map(str::to_string)),
                "{uuid}"
            );
        }
    }

    #[test]
    fn transports_and_io_disks() {
        let rows: &[(&str, DiskTransport, bool)] = &[
            ("nvme0n1", DiskTransport::Nvme, true),
            ("nvme12n3", DiskTransport::Nvme, true),
            ("sda", DiskTransport::Scsi, true),
            ("sdaa", DiskTransport::Scsi, true),
            ("hda", DiskTransport::Ata, true),
            ("vda", DiskTransport::Virtio, true),
            ("xvda", DiskTransport::Xen, true),
            ("mmcblk0", DiskTransport::Mmc, true),
            ("loop0", DiskTransport::Unknown, false),
            ("ram0", DiskTransport::Unknown, false),
            ("zram0", DiskTransport::Unknown, false),
            ("sr0", DiskTransport::Unknown, false),
            ("fd0", DiskTransport::Unknown, false),
            ("dm-0", DiskTransport::Unknown, false),
            ("md0", DiskTransport::Unknown, false),
            ("md127", DiskTransport::Unknown, false),
        ];
        for (name, transport, io) in rows {
            assert_eq!(disk_transport_from_name(name), *transport, "{name}");
            assert_eq!(is_io_disk(name), *io, "{name}");
        }
        assert!(!is_io_disk(""));
    }

    fn counters(r: u64, sr: u64, w: u64, sw: u64, ticks: u64) -> DiskCounters {
        DiskCounters {
            reads_completed: r,
            sectors_read: sr,
            writes_completed: w,
            sectors_written: sw,
            in_flight: 3,
            io_ticks_ms: ticks,
        }
    }

    #[test]
    fn diskstats_deltas_over_two_seconds() {
        let prev = counters(1000, 80_000, 500, 40_000, 10_000);
        // +200 reads, +4096 sectors (2 MiB), +100 writes, +8192 sectors (4 MiB), +500 ms busy.
        let cur = counters(1200, 84_096, 600, 48_192, 10_500);
        let r = disk_io_rates("nvme0n1", &prev, &cur, 2000).expect("rates");
        assert_eq!(r.name, "nvme0n1");
        assert!((r.read_bytes_per_sec - 1_048_576.0).abs() < 0.5, "{}", r.read_bytes_per_sec);
        assert!((r.write_bytes_per_sec - 2_097_152.0).abs() < 0.5);
        assert!((r.read_iops - 100.0).abs() < 1e-9);
        assert!((r.write_iops - 50.0).abs() < 1e-9);
        assert!((r.util_pct - 25.0).abs() < 1e-4);
        assert_eq!(r.in_flight, 3);
    }

    #[test]
    fn diskstats_zero_and_wrap_safety() {
        let a = counters(10, 10, 10, 10, 10);
        assert_eq!(disk_io_rates("sda", &a, &a, 0), None, "zero interval");
        let idle = disk_io_rates("sda", &a, &a, 2000).expect("idle interval is fine");
        assert_eq!(idle.read_bytes_per_sec, 0.0);
        assert_eq!(idle.util_pct, 0.0);
        // Any counter going backwards skips the interval.
        for cur in [
            counters(9, 10, 10, 10, 10),
            counters(10, 9, 10, 10, 10),
            counters(10, 10, 9, 10, 10),
            counters(10, 10, 10, 9, 10),
            counters(10, 10, 10, 10, 9),
        ] {
            assert_eq!(disk_io_rates("sda", &a, &cur, 2000), None, "{cur:?}");
        }
        // A 32-bit wrap looks like a reset: skipped too.
        let before = counters(u32::MAX as u64 - 5, 0, 0, 0, 0);
        let after = counters(3, 0, 0, 0, 0);
        assert_eq!(disk_io_rates("sda", &before, &after, 2000), None);
        // io_ticks can exceed wall time (merged queues, clock skew): clamped.
        let busy = disk_io_rates("sda", &counters(0, 0, 0, 0, 0), &counters(0, 0, 0, 0, 5000), 2000).expect("rates");
        assert_eq!(busy.util_pct, 100.0);
        // Huge deltas never overflow.
        let big = disk_io_rates("sda", &counters(0, 0, 0, 0, 0), &counters(u64::MAX, u64::MAX, 0, 0, 0), 1).expect("rates");
        assert!(big.read_bytes_per_sec.is_finite());
    }

    #[test]
    fn sector_size_is_fixed() {
        assert_eq!(DISKSTATS_SECTOR_BYTES, 512);
        assert_eq!(SYSFS_SIZE_SECTOR_BYTES, 512);
    }
}
