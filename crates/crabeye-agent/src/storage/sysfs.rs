//! `/sys` reads (plan sections 3.5 and 3.7): device chains physical first,
//! the Btrfs fsid of a device, a filesystem UUID from `/dev/disk/by-uuid`,
//! and the whole-disk list. Single files and single-level `read_dir` only.

use crabeye_proto::{DeviceChain, DiskInfo};

use super::fs::StorageFs;

/// The kernel name of a mount's source device: `/dev/mapper/root` -> `dm-0`
/// (through the link), `/dev/nvme0n1p2` -> `nvme0n1p2`; for non-Btrfs
/// filesystems `/sys/dev/block/<maj>:<min>` is tried first.
pub fn source_device(fs: &StorageFs, source: &str, major: u32, minor: u32, btrfs: bool) -> Option<String> {
    let _ = (fs, source, major, minor, btrfs);
    todo!("P4-M2 source_device")
}

/// Every chain under `name` (one per physical member), physical first.
pub fn chains_for(fs: &StorageFs, name: &str) -> Vec<DeviceChain> {
    let _ = (fs, name);
    todo!("P4-M2 chains_for")
}

/// `(fsid, label, member devices)` of the Btrfs filesystem `device` belongs to.
pub fn btrfs_of(fs: &StorageFs, device: &str) -> Option<(String, Option<String>, Vec<String>)> {
    let _ = (fs, device);
    todo!("P4-M2 btrfs_of")
}

/// The filesystem UUID whose `/dev/disk/by-uuid` link names `device`.
pub fn fs_uuid(fs: &StorageFs, device: &str) -> Option<String> {
    let _ = (fs, device);
    todo!("P4-M2 fs_uuid")
}

/// Whole hardware disks (`/sys/block/<name>` with a `device` link, minus the
/// excluded prefixes), sorted, capped at `MAX_DISKS`; `pools` and `smart` empty.
pub fn list_disks(fs: &StorageFs) -> Vec<DiskInfo> {
    let _ = fs;
    todo!("P4-M2 list_disks")
}
