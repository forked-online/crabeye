//! Mounts -> pools (plan sections 3.3 and 3.4, decisions D1/D2): pseudo
//! filesystems are dropped and counted, mounts are grouped by mountinfo
//! `major:minor` (the superblock's device), groups with the same Btrfs fsid
//! or filesystem UUID are merged, and Btrfs subvolume mounts and bind
//! mounts nest inside their pool. Usage is filled in afterwards (statvfs).

use std::collections::BTreeMap;

use crabeye_proto::storage::{MAX_MOUNTS_PER_POOL, MAX_POOLS};
use crabeye_proto::{classify_fs, BindMount, FsClass, InodeUsage, StoragePool, Subvolume};

use super::fs::StorageFs;
use super::mountinfo::MountEntry;
use super::sysfs;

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

fn components(mount_point: &str) -> usize {
    mount_point.split('/').filter(|c| !c.is_empty()).count()
}

/// Fewest components, then lexical.
fn primary_order(a: &str, b: &str) -> std::cmp::Ordering {
    components(a).cmp(&components(b)).then_with(|| a.cmp(b))
}

struct Group<'a> {
    id: String,
    class: FsClass,
    uuid: Option<String>,
    label: Option<String>,
    btrfs_members: Option<Vec<String>>,
    device: Option<String>,
    mounts: Vec<&'a MountEntry>,
}

fn identify<'a>(fs: &StorageFs, first: &'a MountEntry, class: FsClass) -> Group<'a> {
    let btrfs = first.fstype == "btrfs";
    let mut g = Group {
        id: format!("dev:{}:{}", first.major, first.minor),
        class,
        uuid: None,
        label: None,
        btrfs_members: None,
        device: None,
        mounts: Vec::new(),
    };
    if class != FsClass::Block {
        return g;
    }
    g.device = sysfs::source_device(fs, &first.source, first.major, first.minor, btrfs);
    if btrfs {
        if let Some((fsid, label, members)) = g.device.as_deref().and_then(|d| sysfs::btrfs_of(fs, d)) {
            g.id = format!("btrfs:{fsid}");
            g.uuid = Some(fsid);
            g.label = label;
            g.btrfs_members = Some(members);
        }
    } else if let Some(uuid) = g.device.as_deref().and_then(|d| sysfs::fs_uuid(fs, d)) {
        g.id = format!("uuid:{uuid}");
        g.uuid = Some(uuid);
    }
    g
}

fn build_one(fs: &StorageFs, g: Group<'_>) -> PoolDraft {
    let first = g.mounts[0];
    let btrfs = first.fstype == "btrfs";
    let mut mounts = g.mounts.clone();
    mounts.sort_by(|a, b| primary_order(&a.mount_point, &b.mount_point));
    let mounts_truncated = mounts.len() > MAX_MOUNTS_PER_POOL;
    mounts.truncate(MAX_MOUNTS_PER_POOL);

    let mut plain: Vec<&MountEntry> = Vec::new();
    let mut binds: Vec<BindMount> = Vec::new();
    let mut subvols: BTreeMap<String, Subvolume> = BTreeMap::new();
    for m in &mounts {
        if btrfs {
            let subvol = m.super_opt("subvol").map(str::to_string);
            let id = m.super_opt("subvolid").and_then(|v| v.parse().ok());
            let path = match &subvol {
                Some(s) if m.root == *s => Some(s.clone()),
                Some(s) if m.root.starts_with(&format!("{}/", s.trim_end_matches('/'))) => None,
                // The super option is authoritative when the root disagrees.
                Some(s) => Some(s.clone()),
                None => Some(m.root.clone()),
            };
            match path {
                Some(path) => {
                    let sv = subvols.entry(path.clone()).or_insert_with(|| Subvolume {
                        path,
                        id,
                        mount_points: Vec::new(),
                    });
                    if sv.id.is_none() {
                        sv.id = id;
                    }
                    sv.mount_points.push(m.mount_point.clone());
                    plain.push(m);
                }
                None => binds.push(BindMount {
                    mount_point: m.mount_point.clone(),
                    root: m.root.clone(),
                    subvolume: subvol,
                }),
            }
        } else if m.root == "/" {
            plain.push(m);
        } else {
            binds.push(BindMount {
                mount_point: m.mount_point.clone(),
                root: m.root.clone(),
                subvolume: None,
            });
        }
    }
    let primary: &MountEntry = plain.first().copied().unwrap_or(mounts[0]);
    let mut mount_points: Vec<String> = plain.iter().map(|m| m.mount_point.clone()).collect();
    mount_points.sort_by(|a, b| {
        (a != &primary.mount_point)
            .cmp(&(b != &primary.mount_point))
            .then_with(|| a.cmp(b))
    });
    mount_points.dedup();
    binds.sort_by(|a, b| a.mount_point.cmp(&b.mount_point));
    let mut subvolumes: Vec<Subvolume> = subvols.into_values().collect();
    for s in &mut subvolumes {
        s.mount_points.sort_by(|a, b| primary_order(a, b));
        s.mount_points.dedup();
    }

    let mut chains = Vec::new();
    match (&g.btrfs_members, &g.device) {
        (Some(members), _) => {
            for m in members {
                chains.extend(sysfs::chains_for(fs, m));
            }
        }
        (None, Some(dev)) => chains = sysfs::chains_for(fs, dev),
        (None, None) => {}
    }
    let mut disks: Vec<String> = chains
        .iter()
        .filter_map(|c| c.links.first())
        .filter(|l| l.kind == crabeye_proto::BlockDeviceKind::Disk)
        .map(|l| l.name.clone())
        .collect();
    disks.sort();
    disks.dedup();

    let usage_detail = match g.class {
        FsClass::Network => Some("not read: a network filesystem can block statvfs".to_string()),
        FsClass::Fuse => Some("not read: a FUSE filesystem can block statvfs".to_string()),
        _ => None,
    };
    PoolDraft {
        statvfs_path: primary.mount_point_raw.clone(),
        pool: StoragePool {
            id: g.id,
            fstype: first.fstype.clone(),
            source: primary.source.clone(),
            class: g.class,
            uuid: g.uuid,
            label: g.label,
            major: first.major,
            minor: first.minor,
            mount_point: primary.mount_point.clone(),
            mount_points,
            subvolumes,
            bind_mounts: binds,
            read_only: mounts.iter().all(|m| m.read_only),
            bytes: None,
            inodes: InodeUsage::Unknown,
            usage_detail,
            chains,
            disks,
            mounts_truncated,
        },
    }
}

pub fn build_pools(fs: &StorageFs, mounts: &[MountEntry]) -> PoolSet {
    let mut hidden = 0u32;
    // 1. Group by the superblock's device number (first-seen order).
    let mut order: Vec<(u32, u32)> = Vec::new();
    let mut by_dev: BTreeMap<(u32, u32), Vec<&MountEntry>> = BTreeMap::new();
    for m in mounts {
        if classify_fs(&m.fstype, &m.source) == FsClass::Pseudo {
            hidden = hidden.saturating_add(1);
            continue;
        }
        let key = (m.major, m.minor);
        let e = by_dev.entry(key).or_default();
        if e.is_empty() {
            order.push(key);
        }
        e.push(m);
    }
    // 2. Identity per group; 3. merge groups with the same identity.
    let mut groups: Vec<Group<'_>> = Vec::new();
    for key in order {
        let ms = by_dev.remove(&key).unwrap_or_default();
        let first = ms[0];
        let class = classify_fs(&first.fstype, &first.source);
        let mut g = identify(fs, first, class);
        g.mounts = ms;
        match groups.iter_mut().find(|o| o.id == g.id && g.uuid.is_some()) {
            Some(o) => o.mounts.extend(g.mounts),
            None => groups.push(g),
        }
    }
    let mut pools: Vec<PoolDraft> = groups.into_iter().map(|g| build_one(fs, g)).collect();
    pools.sort_by(|a, b| a.pool.mount_point.cmp(&b.pool.mount_point));
    let pools_truncated = pools.len() > MAX_POOLS;
    pools.truncate(MAX_POOLS);
    PoolSet {
        pools,
        hidden_mounts: hidden,
        pools_truncated,
    }
}
