//! `/sys` reads (plan sections 3.5 and 3.7): device chains physical first,
//! the Btrfs fsid of a device, a filesystem UUID from `/dev/disk/by-uuid`,
//! and the whole-disk list. Single files and single-level `read_dir` only.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use crabeye_proto::storage::{IO_EXCLUDED_DISK_PREFIXES as IO_EXCLUDED, MAX_CHAIN_DEPTH, MAX_DISKS, SYSFS_SIZE_SECTOR_BYTES};
use crabeye_proto::{
    disk_transport_from_name, dm_kind_from_uuid, is_virtual_disk_model, BlockDeviceKind,
    BlockDeviceLink, DeviceChain, DiskInfo, DiskTransport,
};

use super::fs::StorageFs;

fn class_block(name: &str) -> PathBuf {
    PathBuf::from(format!("/sys/class/block/{name}"))
}

/// A kernel device name we are willing to put in a path (no `/`, no `..`).
fn safe_name(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains('/') && !name.contains('\0')
}

fn basename(p: &Path) -> Option<String> {
    p.file_name().map(|n| n.to_string_lossy().into_owned())
}

fn dev_numbers(fs: &StorageFs, base: &Path) -> (u32, u32) {
    fs.attr(base.join("dev"))
        .and_then(|d| {
            let (a, b) = d.split_once(':')?;
            Some((a.trim().parse().ok()?, b.trim().parse().ok()?))
        })
        .unwrap_or((0, 0))
}

fn size_bytes(fs: &StorageFs, base: &Path) -> Option<u64> {
    fs.attr(base.join("size"))
        .and_then(|s| s.parse::<u64>().ok())
        .map(|s| s.saturating_mul(SYSFS_SIZE_SECTOR_BYTES))
}

/// The kernel name of a mount's source device: `/dev/mapper/root` -> `dm-0`
/// (through the link), `/dev/nvme0n1p2` -> `nvme0n1p2`; for non-Btrfs
/// filesystems `/sys/dev/block/<maj>:<min>` is tried first.
pub fn source_device(fs: &StorageFs, source: &str, major: u32, minor: u32, btrfs: bool) -> Option<String> {
    if !btrfs && (major, minor) != (0, 0) {
        let sys = PathBuf::from(format!("/sys/dev/block/{major}:{minor}"));
        if fs.exists(&sys) {
            if let Some(name) = fs.resolve(&sys).as_deref().and_then(basename) {
                if safe_name(&name) && fs.exists(class_block(&name)) {
                    return Some(name);
                }
            }
        }
    }
    let path = Path::new(source);
    if !source.starts_with("/dev/") {
        return None;
    }
    let name = fs.resolve(path).as_deref().and_then(basename)?;
    safe_name(&name).then_some(name)
}

fn link_for(fs: &StorageFs, name: &str) -> Option<(BlockDeviceLink, Vec<String>)> {
    let base = class_block(name);
    if !fs.exists(&base) {
        return None;
    }
    let (major, minor) = dev_numbers(fs, &base);
    let mut link = BlockDeviceLink {
        name: name.to_string(),
        kind: BlockDeviceKind::Other,
        major,
        minor,
        size_bytes: size_bytes(fs, &base),
        dm_name: None,
        label: None,
    };
    let slaves = || -> Vec<String> {
        fs.names(base.join("slaves"))
            .into_iter()
            .filter(|n| safe_name(n))
            .collect()
    };
    let lower = if fs.is_dir(base.join("dm")) {
        let uuid = fs.attr(base.join("dm/uuid")).unwrap_or_default();
        let (kind, label) = dm_kind_from_uuid(&uuid);
        link.kind = kind;
        link.label = label;
        link.dm_name = fs.attr(base.join("dm/name"));
        slaves()
    } else if name.starts_with("md") {
        link.kind = BlockDeviceKind::Raid;
        link.label = fs.attr(base.join("md/level"));
        slaves()
    } else if fs.exists(base.join("partition")) {
        link.kind = BlockDeviceKind::Partition;
        fs.resolve(&base)
            .and_then(|p| p.parent().and_then(basename))
            .filter(|p| safe_name(p) && p != name)
            .into_iter()
            .collect()
    } else if fs.exists(format!("/sys/block/{name}")) && !name.starts_with("loop") {
        link.kind = BlockDeviceKind::Disk;
        link.label = fs.attr(base.join("device/model"));
        Vec::new()
    } else if name.starts_with("loop") {
        link.kind = BlockDeviceKind::Loop;
        Vec::new()
    } else {
        Vec::new()
    };
    Some((link, lower))
}

fn walk(fs: &StorageFs, name: &str, depth: usize, path: &mut Vec<String>) -> Vec<Vec<BlockDeviceLink>> {
    if depth >= MAX_CHAIN_DEPTH || path.iter().any(|p| p == name) {
        return Vec::new();
    }
    let Some((link, lower)) = link_for(fs, name) else {
        return Vec::new();
    };
    path.push(name.to_string());
    let mut out = Vec::new();
    for l in &lower {
        for mut chain in walk(fs, l, depth + 1, path) {
            chain.push(link.clone());
            out.push(chain);
        }
    }
    path.pop();
    if out.is_empty() {
        out.push(vec![link]);
    }
    out
}

/// Every chain under `name` (one per physical member), physical first.
pub fn chains_for(fs: &StorageFs, name: &str) -> Vec<DeviceChain> {
    if !safe_name(name) {
        return Vec::new();
    }
    walk(fs, name, 0, &mut Vec::new())
        .into_iter()
        .map(|links| DeviceChain { links })
        .collect()
}

/// `(fsid, label, member devices)` of the Btrfs filesystem `device` belongs to.
pub fn btrfs_of(fs: &StorageFs, device: &str) -> Option<(String, Option<String>, Vec<String>)> {
    for fsid in fs.names("/sys/fs/btrfs") {
        if !safe_name(&fsid) || fsid == "features" {
            continue;
        }
        let base = PathBuf::from(format!("/sys/fs/btrfs/{fsid}"));
        let members: Vec<String> = fs
            .names(base.join("devices"))
            .into_iter()
            .filter(|n| safe_name(n))
            .collect();
        if members.iter().any(|m| m == device) {
            let label = fs.attr(base.join("label"));
            return Some((fsid, label, members));
        }
    }
    None
}

/// The filesystem UUID whose `/dev/disk/by-uuid` link names `device`.
pub fn fs_uuid(fs: &StorageFs, device: &str) -> Option<String> {
    fs.names("/dev/disk/by-uuid").into_iter().find(|uuid| {
        safe_name(uuid)
            && fs
                .resolve(Path::new(&format!("/dev/disk/by-uuid/{uuid}")))
                .as_deref()
                .and_then(basename)
                .is_some_and(|n| n == device)
    })
}

/// Whole hardware disks (`/sys/block/<name>` with a `device` link, minus the
/// excluded prefixes), sorted, capped at `MAX_DISKS`; `pools` and `smart` empty.
pub fn list_disks(fs: &StorageFs) -> Vec<DiskInfo> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for name in fs.names("/sys/block") {
        if out.len() >= MAX_DISKS {
            break;
        }
        if !safe_name(&name) || IO_EXCLUDED.iter().any(|p| name.starts_with(p)) || !seen.insert(name.clone()) {
            continue;
        }
        let base = PathBuf::from(format!("/sys/block/{name}"));
        if !fs.exists(base.join("device")) {
            continue;
        }
        let (major, minor) = dev_numbers(fs, &base);
        let model = fs.attr(base.join("device/model"));
        let vendor = fs.attr(base.join("device/vendor"));
        let mut transport = disk_transport_from_name(&name);
        if transport == DiskTransport::Scsi && vendor.as_deref() == Some("ATA") {
            transport = DiskTransport::Sata;
        }
        let virtual_disk = matches!(transport, DiskTransport::Virtio | DiskTransport::Xen)
            || model.as_deref().is_some_and(is_virtual_disk_model)
            || vendor.as_deref().is_some_and(is_virtual_disk_model);
        out.push(DiskInfo {
            name: name.clone(),
            major,
            minor,
            transport,
            size_bytes: size_bytes(fs, &base),
            model,
            vendor,
            rotational: fs.attr(base.join("queue/rotational")).map(|r| r == "1"),
            removable: fs.attr(base.join("removable")).is_some_and(|r| r == "1"),
            logical_block_size: fs
                .attr(base.join("queue/logical_block_size"))
                .and_then(|s| s.parse().ok()),
            virtual_disk,
            pools: Vec::new(),
            smart: None,
        });
    }
    out
}
