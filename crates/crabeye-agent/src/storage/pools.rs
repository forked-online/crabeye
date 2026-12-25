//! Mounts -> pools (plan sections 3.3 and 3.4, decisions D1/D2): pseudo
//! filesystems are dropped and counted, mounts are grouped by mountinfo
//! `major:minor` (the superblock's device), groups with the same Btrfs fsid
//! or filesystem UUID are merged, and Btrfs subvolume mounts and bind
//! mounts nest inside their pool. Usage is filled in afterwards (statvfs).

use crabeye_proto::StoragePool;

use super::fs::StorageFs;
use super::mountinfo::MountEntry;

/// A pool before statvfs, with the raw bytes of its primary mount point.
#[derive(Debug, Clone, PartialEq)]
pub struct PoolDraft {
    pub pool: StoragePool,
    pub statvfs_path: Vec<u8>,
}

/// What [`build_pools`] found.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PoolSet {
    pub pools: Vec<PoolDraft>,
    pub hidden_mounts: u32,
    pub pools_truncated: bool,
}

pub fn build_pools(fs: &StorageFs, mounts: &[MountEntry]) -> PoolSet {
    let _ = (fs, mounts);
    todo!("P4-M2 build_pools")
}
