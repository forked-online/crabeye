//! P4-M2: the storage collector (mountinfo, pseudo filter, dedupe, device
//! chains, statvfs, disks), disk I/O from diskstats, the `[storage]`
//! test root and the `Storage` topic. Fixture roots only (temp trees with
//! real symlinks); one smoke test reads the real `/proc` and `/sys`.

mod support;

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crabeye_agent::config::{parse_config, StorageConfig};
use crabeye_agent::storage::diskstats::{parse_diskstats, rates_between, DiskIoTracker};
use crabeye_agent::storage::fs::StorageFs;
use crabeye_agent::storage::mountinfo::{parse_mountinfo, unescape};
use crabeye_agent::storage::statvfs::{RawStatvfs, StatvfsError, StatvfsProvider};
use crabeye_agent::storage::{run_topic, StorageModule};
use crabeye_agent::streams::{Lanes, StreamContext, TopicManager};
use crabeye_proto::{
    AgentMessage, BlockDeviceKind, DiskTransport, FsClass, InodeUsage, ModuleState, StoragePool,
    StorageSnapshot, StreamTopic,
};
use crabeye_proto::storage::BTRFS_INODES_NA;
use support::storage_tree::{omarchy, Tree};
use tokio::sync::mpsc;

fn module(t: &Tree) -> StorageModule {
    StorageModule::for_root(Some(t.root.clone()))
}

async fn snap(t: &Tree) -> StorageSnapshot {
    module(t).snapshot().await
}

fn pool<'a>(s: &'a StorageSnapshot, mount_point: &str) -> &'a StoragePool {
    s.pools
        .iter()
        .find(|p| p.mount_point == mount_point)
        .unwrap_or_else(|| panic!("no pool at {mount_point}: {:#?}", s.pools))
}

fn chain_names(p: &StoragePool) -> Vec<Vec<String>> {
    p.chains
        .iter()
        .map(|c| c.links.iter().map(|l| l.name.clone()).collect())
        .collect()
}

type Answer = Box<dyn Fn(&[u8]) -> Result<RawStatvfs, StatvfsError> + Send + Sync>;

/// A statvfs seam that records every call and answers from a closure.
struct Recording {
    calls: Mutex<Vec<Vec<u8>>>,
    answer: Answer,
}

impl Recording {
    fn new(answer: impl Fn(&[u8]) -> Result<RawStatvfs, StatvfsError> + Send + Sync + 'static) -> Arc<Self> {
        Arc::new(Self {
            calls: Mutex::new(Vec::new()),
            answer: Box::new(answer),
        })
    }

    fn calls(&self) -> Vec<Vec<u8>> {
        self.calls.lock().expect("lock").clone()
    }
}

impl StatvfsProvider for Recording {
    fn statvfs(&self, mount_point: &[u8]) -> Result<RawStatvfs, StatvfsError> {
        self.calls.lock().expect("lock").push(mount_point.to_vec());
        (self.answer)(mount_point)
    }
}

fn half_full() -> RawStatvfs {
    RawStatvfs {
        frsize: 4096,
        blocks: 1000,
        bfree: 500,
        bavail: 450,
        files: 100,
        ffree: 40,
    }
}

// ---- mountinfo (E1-E4) ------------------------------------------------------------

#[test]
fn mountinfo_escapes_decode_for_display_and_keep_raw_bytes() {
    assert_eq!(unescape(br"/srv/my\040data"), b"/srv/my data");
    assert_eq!(unescape(br"a\011b\012c\134d"), b"a\tb\nc\\d");
    assert_eq!(unescape(br"/mnt/\377x"), b"/mnt/\xffx");
    let (m, skipped) = parse_mountinfo(
        b"40 25 8:1 /sub\\040dir /mnt/odd\\040name\\377 rw,relatime - ext4 /dev/sd\\040a1 rw\n",
    );
    assert_eq!(skipped, 0);
    assert_eq!(m.len(), 1);
    assert_eq!(m[0].mount_point_raw, b"/mnt/odd name\xff");
    assert_eq!(m[0].mount_point, "/mnt/odd name\u{fffd}");
    assert_eq!(m[0].root, "/sub dir");
    assert_eq!(m[0].source, "/dev/sd a1");
    assert_eq!((m[0].major, m[0].minor), (8, 1));
}

#[tokio::test]
async fn statvfs_gets_the_raw_mount_point_bytes() {
    let t = Tree::new();
    t.mountinfo("40 1 8:1 / /mnt/odd\\040name\\377 rw - ext4 /dev/sda1 rw\n");
    let rec = Recording::new(|_| Ok(half_full()));
    let m = StorageModule::new(StorageFs::at(t.root.clone()), rec.clone());
    let s = m.snapshot().await;
    assert_eq!(rec.calls(), vec![b"/mnt/odd name\xff".to_vec()]);
    let p = &s.pools[0];
    assert_eq!(p.mount_point, "/mnt/odd name\u{fffd}");
    assert!(p.bytes.is_some());
}

#[test]
fn invalid_escapes_are_kept_literally() {
    assert_eq!(unescape(br"a\09xb"), br"a\09xb");
    assert_eq!(unescape(br"trailing\"), br"trailing\");
    assert_eq!(unescape(br"short\04"), br"short\04");
    assert_eq!(unescape(br"big\400"), br"big\400");
    assert_eq!(unescape(br"\\"), br"\\");
}

#[test]
fn malformed_mountinfo_lines_are_skipped() {
    let text = concat!(
        "1 0 8:1 / / rw - ext4 /dev/sda1 rw\n",
        "2 1 8:2 / /a rw ext4 /dev/sda2 rw no separator\n",
        "3 1 8:3 / /b - ext4\n",
        "garbage\n",
        "\n",
        "x 1 8:4 / /c rw - ext4 /dev/sda4 rw\n",
        "5 1 8:5x / /d rw - ext4 /dev/sda5 rw\n",
        "6 1 8:6 / /e rw - ext4 /dev/sda6 rw\n",
    );
    let (m, skipped) = parse_mountinfo(text.as_bytes());
    let points: Vec<&str> = m.iter().map(|e| e.mount_point.as_str()).collect();
    assert_eq!(points, vec!["/", "/e"]);
    assert_eq!(skipped, 5, "the empty line is not counted");
}

#[test]
fn optional_fields_are_skipped_until_the_separator() {
    let (m, _) = parse_mountinfo(
        b"36 35 98:0 /mnt1 /mnt2 ro,noatime master:1 shared:2 propagate_from:3 unbindable - ext3 /dev/root rw,errors=continue\n",
    );
    assert_eq!(m.len(), 1);
    let e = &m[0];
    assert_eq!((e.id, e.parent, e.major, e.minor), (36, 35, 98, 0));
    assert_eq!(e.root, "/mnt1");
    assert_eq!(e.mount_point, "/mnt2");
    assert!(e.read_only);
    assert_eq!(e.fstype, "ext3");
    assert_eq!(e.source, "/dev/root");
    assert_eq!(e.super_opts, "rw,errors=continue");
}

// ---- pools, dedupe, subvolumes (E5, E9-E14, E25) -----------------------------------

#[tokio::test]
async fn omarchy_btrfs_on_luks_is_one_pool_with_nested_subvolumes() {
    let t = omarchy();
    let s = snap(&t).await;
    assert_eq!(s.state, ModuleState::Available, "{:?}", s.detail);
    let btrfs: Vec<&StoragePool> = s.pools.iter().filter(|p| p.fstype == "btrfs").collect();
    assert_eq!(btrfs.len(), 1, "one Btrfs pool: {:#?}", s.pools);
    let p = btrfs[0];
    assert_eq!(p.id, "btrfs:2f6c41a4-8a7e-4f4e-9c2c-2a1a3b6c7d8e");
    assert_eq!(p.uuid.as_deref(), Some("2f6c41a4-8a7e-4f4e-9c2c-2a1a3b6c7d8e"));
    assert_eq!(p.label.as_deref(), Some("omarchy"));
    assert_eq!(p.mount_point, "/");
    assert_eq!(p.class, FsClass::Block);
    assert_eq!(p.source, "/dev/mapper/root");
    let subs: Vec<(&str, Option<u64>, Vec<&str>)> = p
        .subvolumes
        .iter()
        .map(|v| (v.path.as_str(), v.id, v.mount_points.iter().map(String::as_str).collect()))
        .collect();
    assert_eq!(
        subs,
        vec![
            ("/@", Some(256), vec!["/"]),
            ("/@home", Some(257), vec!["/home"]),
            ("/@log", Some(258), vec!["/var/log"]),
            ("/@pkg", Some(259), vec!["/var/cache/pacman/pkg"]),
        ]
    );
    assert_eq!(p.mount_points, vec!["/", "/home", "/var/cache/pacman/pkg", "/var/log"]);
    assert_eq!(p.bind_mounts.len(), 1);
    assert_eq!(p.bind_mounts[0].mount_point, "/srv/my data");
    assert_eq!(p.bind_mounts[0].root, "/@home/me/data");
    assert_eq!(p.bind_mounts[0].subvolume.as_deref(), Some("/@home"));
    // Chain physical first, the LUKS2 mapping last.
    assert_eq!(chain_names(p), vec![vec!["nvme0n1", "nvme0n1p2", "dm-0"]]);
    let links = &p.chains[0].links;
    assert_eq!(links[0].kind, BlockDeviceKind::Disk);
    assert_eq!(links[0].label.as_deref(), Some("Samsung SSD 990 PRO 1TB"));
    assert_eq!(links[1].kind, BlockDeviceKind::Partition);
    assert_eq!((links[1].major, links[1].minor), (259, 2));
    assert_eq!(links[2].kind, BlockDeviceKind::Crypt);
    assert_eq!(links[2].label.as_deref(), Some("LUKS2"));
    assert_eq!(links[2].dm_name.as_deref(), Some("root"));
    assert_eq!(links[2].size_bytes, Some(1_998_277_232 * 512));
    assert_eq!(p.disks, vec!["nvme0n1"]);
    // Usage counted once, inodes N/A with the reason.
    let b = p.bytes.expect("bytes");
    assert_eq!(b.total_bytes, 244_000_000 * 4096);
    assert_eq!(p.inodes, InodeUsage::NotApplicable { reason: BTRFS_INODES_NA.into() });
    // vfat /boot: its own pool, UUID from by-uuid, no inode table.
    let boot = pool(&s, "/boot");
    assert_eq!(boot.id, "uuid:7C1A-2B3D");
    assert_eq!(chain_names(boot), vec![vec!["nvme0n1", "nvme0n1p1"]]);
    assert!(matches!(boot.inodes, InodeUsage::NotApplicable { .. }));
    // Pseudo mounts (proc, sysfs, devtmpfs, tmpfs, cgroup2, overlay, squashfs) are hidden.
    assert_eq!(s.pools.len(), 2, "{:#?}", s.pools);
    assert_eq!(s.hidden_mounts, 7);
    assert!(!s.pools_truncated);
    // Disks: the NVMe only (loop0 is not a disk here).
    let names: Vec<&str> = s.disks.iter().map(|d| d.name.as_str()).collect();
    assert_eq!(names, vec!["nvme0n1"]);
    let d = &s.disks[0];
    assert_eq!(d.transport, DiskTransport::Nvme);
    assert_eq!(d.model.as_deref(), Some("Samsung SSD 990 PRO 1TB"));
    assert_eq!(d.size_bytes, Some(2_000_409_264 * 512));
    assert_eq!(d.rotational, Some(false));
    assert_eq!(d.logical_block_size, Some(512));
    assert!(!d.virtual_disk);
    let mut pools = d.pools.clone();
    pools.sort();
    assert_eq!(pools, vec!["btrfs:2f6c41a4-8a7e-4f4e-9c2c-2a1a3b6c7d8e", "uuid:7C1A-2B3D"]);
}

#[tokio::test]
async fn btrfs_without_subvol_uses_the_root_and_the_same_subvolume_twice_merges() {
    let mut t = Tree::new();
    t.disk("sda", 8, 0, 1000, None, Some("ATA"), true);
    t.btrfs("aaaa-bbbb", "", &["sda"]);
    t.mountinfo(concat!(
        "1 0 0:30 / /mnt/top rw - btrfs /dev/sda rw\n",
        "2 0 0:30 /@data /data rw - btrfs /dev/sda rw,subvolid=300,subvol=/@data\n",
        "3 0 0:30 /@data /srv/data rw - btrfs /dev/sda rw,subvolid=300,subvol=/@data\n",
    ));
    t.usage("/data", 10, 5, 5, 0, 0);
    let s = snap(&t).await;
    assert_eq!(s.pools.len(), 1);
    let p = &s.pools[0];
    assert_eq!(p.label, None, "an empty label is no label");
    assert_eq!(p.mount_point, "/data", "fewest components, then lexical");
    let subs: Vec<(&str, Vec<&str>)> = p
        .subvolumes
        .iter()
        .map(|v| (v.path.as_str(), v.mount_points.iter().map(String::as_str).collect()))
        .collect();
    assert_eq!(subs, vec![("/", vec!["/mnt/top"]), ("/@data", vec!["/data", "/srv/data"])]);
    assert!(p.bind_mounts.is_empty());
}

#[tokio::test]
async fn ext4_bind_mount_and_double_mount_stay_one_pool() {
    let t = Tree::new();
    t.disk("sdb", 8, 16, 1000, None, None, true);
    t.partition("sdb", "sdb1", 8, 17, 900);
    t.by_uuid("1111-2222", "sdb1");
    t.mountinfo(concat!(
        "1 0 8:17 / /data ro,relatime - ext4 /dev/sdb1 rw\n",
        "2 0 8:17 / /mnt/again ro - ext4 /dev/sdb1 rw\n",
        "3 0 8:17 /www /var/www ro - ext4 /dev/sdb1 rw\n",
    ));
    let s = snap(&t).await;
    assert_eq!(s.pools.len(), 1, "{:#?}", s.pools);
    let p = &s.pools[0];
    assert_eq!(p.id, "uuid:1111-2222");
    assert_eq!(p.mount_points, vec!["/data", "/mnt/again"]);
    assert_eq!(p.bind_mounts.len(), 1);
    assert_eq!(p.bind_mounts[0].mount_point, "/var/www");
    assert_eq!(p.bind_mounts[0].root, "/www");
    assert_eq!(p.bind_mounts[0].subvolume, None);
    assert!(p.read_only, "every mount is ro");
    assert!(p.subvolumes.is_empty());
    assert_eq!(chain_names(p), vec![vec!["sdb", "sdb1"]]);
    // No statvfs.json entry for it: usage unknown, never a crash.
    assert!(p.bytes.is_none());
    assert_eq!(p.inodes, InodeUsage::Unknown);
    assert!(p.usage_detail.is_some());
}

#[tokio::test]
async fn multi_device_btrfs_has_one_chain_per_member() {
    let t = Tree::new();
    t.disk("sda", 8, 0, 1000, Some("WDC WD40EFRX"), Some("ATA"), true);
    t.disk("sdb", 8, 16, 1000, Some("WDC WD40EFRX"), Some("ATA"), true);
    t.btrfs("cafe-0001", "tank", &["sda", "sdb"]);
    t.mountinfo("1 0 0:44 / /tank rw - btrfs /dev/sdb rw,subvolid=5,subvol=/\n");
    let s = snap(&t).await;
    let p = &s.pools[0];
    assert_eq!(p.id, "btrfs:cafe-0001");
    assert_eq!(chain_names(p), vec![vec!["sda"], vec!["sdb"]]);
    assert_eq!(p.disks, vec!["sda", "sdb"]);
    let sata: Vec<DiskTransport> = s.disks.iter().map(|d| d.transport).collect();
    assert_eq!(sata, vec![DiskTransport::Sata, DiskTransport::Sata], "Scsi upgraded to Sata by the ATA vendor");
    assert_eq!(s.disks[0].rotational, Some(true));
}

#[tokio::test]
async fn lvm_on_luks_on_a_partition_and_md_raid1() {
    let t = Tree::new();
    t.disk("nvme1n1", 259, 10, 1000, None, None, false);
    t.partition("nvme1n1", "nvme1n1p3", 259, 13, 900);
    t.virtual_dev("dm-1", 254, 1, 800, Some(("cryptlvm", "CRYPT-LUKS1-0123456789abcdef-cryptlvm")), &["nvme1n1p3"]);
    t.virtual_dev("dm-2", 254, 2, 700, Some(("vg-root", "LVM-abcdefABCDEF0123456789")), &["dm-1"]);
    t.disk("sdc", 8, 32, 1000, None, None, true);
    t.disk("sdd", 8, 48, 1000, None, None, true);
    t.partition("sdc", "sdc1", 8, 33, 900);
    t.partition("sdd", "sdd1", 8, 49, 900);
    t.virtual_dev("md0", 9, 0, 900, None, &["sdc1", "sdd1"]);
    t.mountinfo(concat!(
        "1 0 254:2 / / rw - ext4 /dev/mapper/vg-root rw\n",
        "2 0 9:0 / /srv rw - ext4 /dev/md0 rw\n",
    ));
    let s = snap(&t).await;
    let root = pool(&s, "/");
    assert_eq!(chain_names(root), vec![vec!["nvme1n1", "nvme1n1p3", "dm-1", "dm-2"]]);
    let kinds: Vec<BlockDeviceKind> = root.chains[0].links.iter().map(|l| l.kind).collect();
    assert_eq!(
        kinds,
        vec![BlockDeviceKind::Disk, BlockDeviceKind::Partition, BlockDeviceKind::Crypt, BlockDeviceKind::Lvm]
    );
    assert_eq!(root.chains[0].links[2].label.as_deref(), Some("LUKS1"));
    assert_eq!(root.id, "dev:254:2", "no by-uuid link: the device id");
    let srv = pool(&s, "/srv");
    assert_eq!(chain_names(srv), vec![vec!["sdc", "sdc1", "md0"], vec!["sdd", "sdd1", "md0"]]);
    assert_eq!(srv.chains[0].links[2].kind, BlockDeviceKind::Raid);
    assert_eq!(srv.disks, vec!["sdc", "sdd"]);
    // dm-*/md* are not disks.
    let names: Vec<&str> = s.disks.iter().map(|d| d.name.as_str()).collect();
    assert_eq!(names, vec!["nvme1n1", "sdc", "sdd"]);
}

#[tokio::test]
async fn sysfs_loops_and_deep_chains_are_cut() {
    let t = Tree::new();
    // A symlink loop on the device's own sysfs entry.
    t.link("/sys/class/block/dm-7", "../../class/block/dm-8");
    t.link("/sys/class/block/dm-8", "../../class/block/dm-7");
    t.link("/sys/dev/block/254:7", "../../class/block/dm-7");
    // A stack 12 deep: dm-20 -> dm-21 -> ... -> dm-31.
    for i in 20..32u32 {
        let slaves: Vec<String> = if i < 31 { vec![format!("dm-{}", i + 1)] } else { vec![] };
        let refs: Vec<&str> = slaves.iter().map(String::as_str).collect();
        t.virtual_dev(&format!("dm-{i}"), 254, i, 100, Some((&format!("d{i}"), "CRYPT-PLAIN-x")), &refs);
    }
    // Two devices that list each other as members.
    t.virtual_dev("dm-40", 254, 40, 100, Some(("a", "")), &["dm-41"]);
    t.virtual_dev("dm-41", 254, 41, 100, Some(("b", "")), &["dm-40"]);
    t.mountinfo(concat!(
        "1 0 254:7 / /loop rw - ext4 /dev/dm-7 rw\n",
        "2 0 254:20 / /deep rw - ext4 /dev/dm-20 rw\n",
        "3 0 254:40 / /cycle rw - ext4 /dev/dm-40 rw\n",
    ));
    let started = Instant::now();
    let s = snap(&t).await;
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(pool(&s, "/loop").chains.is_empty());
    for p in &s.pools {
        for c in &p.chains {
            assert!(c.links.len() <= crabeye_proto::storage::MAX_CHAIN_DEPTH, "{} chain too long: {:?}", p.mount_point, c);
        }
    }
    assert!(!pool(&s, "/cycle").chains.is_empty());
}

#[tokio::test]
async fn links_leaving_the_root_are_unreadable() {
    let t = Tree::new();
    // /sys/dev/block/8:1 climbs out of the tree; an absolute target stays inside it.
    t.link("/sys/dev/block/8:1", "../../../../../../../../../../../../sys/dev/block/8:1");
    t.link("/sys/class/block/sdz1", "/sys/devices/nowhere/sdz1");
    t.link("/dev/mapper/escape", "../../../../../../../../../../../dev/vda");
    t.mountinfo(concat!(
        "1 0 8:1 / / rw - ext4 /dev/sdz1 rw\n",
        "2 0 254:9 / /x rw - ext4 /dev/mapper/escape rw\n",
    ));
    let s = snap(&t).await;
    assert!(pool(&s, "/").chains.is_empty());
    assert!(pool(&s, "/x").chains.is_empty());
    let fs = StorageFs::at(t.root.clone());
    assert_eq!(fs.resolve(std::path::Path::new("/sys/dev/block/8:1/dev")), None);
    assert_eq!(
        fs.resolve(std::path::Path::new("/sys/class/block/sdz1/dev")),
        Some(std::path::PathBuf::from("/sys/devices/nowhere/sdz1/dev"))
    );
}

#[tokio::test]
async fn non_block_sources_are_listed_without_a_chain() {
    let mut t = Tree::new();
    t.mountinfo(concat!(
        "1 0 0:50 / /tank rw - zfs tank/data rw,xattr\n",
        "2 0 252:1 / / rw - ext4 /dev/root rw\n",
    ));
    t.usage("/tank", 100, 50, 50, 10, 5);
    let s = snap(&t).await;
    let tank = pool(&s, "/tank");
    assert_eq!(tank.class, FsClass::Block);
    assert!(tank.chains.is_empty());
    assert_eq!(tank.id, "dev:0:50");
    assert!(tank.bytes.is_some());
    assert!(pool(&s, "/").chains.is_empty());
}

#[tokio::test]
async fn fuseblk_is_block_and_network_or_fuse_mounts_are_never_statvfsd() {
    let t = Tree::new();
    t.mountinfo(concat!(
        "1 0 8:1 / /win rw - fuseblk /dev/sda1 rw,user_id=0\n",
        "2 0 0:60 / /mnt/nas rw - nfs4 nas:/export rw,vers=4.2\n",
        "3 0 0:61 / /mnt/share rw - cifs //nas/share rw\n",
        "4 0 0:62 / /mnt/ssh rw - fuse.sshfs me@host:/ rw\n",
        "5 0 0:63 / /mnt/rclone rw - fuse.rclone remote:bucket rw\n",
    ));
    let rec = Recording::new(|_| Ok(half_full()));
    let m = StorageModule::new(StorageFs::at(t.root.clone()), rec.clone());
    let s = m.snapshot().await;
    assert_eq!(rec.calls(), vec![b"/win".to_vec()]);
    assert_eq!(pool(&s, "/win").class, FsClass::Block);
    assert!(pool(&s, "/win").bytes.is_some());
    for (mp, class) in [
        ("/mnt/nas", FsClass::Network),
        ("/mnt/share", FsClass::Network),
        ("/mnt/ssh", FsClass::Fuse),
        ("/mnt/rclone", FsClass::Fuse),
    ] {
        let p = pool(&s, mp);
        assert_eq!(p.class, class, "{mp}");
        assert!(p.bytes.is_none(), "{mp}");
        assert_eq!(p.inodes, InodeUsage::Unknown, "{mp}");
        assert!(p.usage_detail.as_deref().is_some_and(|d| d.starts_with("not read")), "{mp}: {:?}", p.usage_detail);
    }
}

// ---- statvfs (E22, E23, E77) ------------------------------------------------------

#[tokio::test]
async fn eacces_on_one_mount_is_restricted_and_the_others_read() {
    let t = Tree::new();
    t.mountinfo(concat!(
        "1 0 8:1 / / rw - ext4 /dev/sda1 rw\n",
        "2 0 8:2 / /secret rw - ext4 /dev/sda2 rw\n",
    ));
    let rec = Recording::new(|p| {
        if p == b"/secret" {
            Err(StatvfsError::PermissionDenied)
        } else {
            Ok(half_full())
        }
    });
    let m = StorageModule::new(StorageFs::at(t.root.clone()), rec);
    let s = m.snapshot().await;
    assert_eq!(s.state, ModuleState::Restricted);
    let secret = pool(&s, "/secret");
    assert!(secret.bytes.is_none());
    assert_eq!(secret.usage_detail.as_deref(), Some("permission denied"));
    let root = pool(&s, "/");
    let b = root.bytes.expect("bytes");
    assert_eq!(b.total_bytes, 1000 * 4096);
    assert!(matches!(root.inodes, InodeUsage::Known { total: 100, used: 60, .. }));
    assert_eq!(m.capability().await, ModuleState::Restricted);
}

#[tokio::test]
async fn a_hung_statvfs_times_out_and_is_never_doubled() {
    let t = Tree::new();
    t.mountinfo(concat!(
        "1 0 8:1 / / rw - ext4 /dev/sda1 rw\n",
        "2 0 8:2 / /media/usb rw - ext4 /dev/sdb1 rw\n",
    ));
    let (release, held) = std::sync::mpsc::channel::<()>();
    let held = Mutex::new(Some(held));
    let rec = Recording::new(move |p| {
        if p == b"/media/usb" {
            // Only the first call hangs (until the test releases it).
            let rx = held.lock().expect("lock").take();
            if let Some(rx) = rx {
                let _ = rx.recv();
            }
        }
        Ok(half_full())
    });
    let mut m = StorageModule::new(StorageFs::at(t.root.clone()), rec.clone());
    m.statvfs_budget = Duration::from_millis(200);
    let started = Instant::now();
    let s = m.snapshot().await;
    assert!(started.elapsed() < Duration::from_secs(2), "the snapshot is not held by the dead mount");
    let usb = pool(&s, "/media/usb");
    assert!(usb.bytes.is_none());
    assert_eq!(usb.usage_detail.as_deref(), Some("statvfs did not return within 2 s"));
    assert!(pool(&s, "/").bytes.is_some());
    // A second snapshot does not start another call on the dead mount.
    let s2 = m.snapshot().await;
    assert_eq!(pool(&s2, "/media/usb").usage_detail.as_deref(), Some("statvfs did not return within 2 s"));
    let usb_calls = rec.calls().iter().filter(|c| c.as_slice() == b"/media/usb").count();
    assert_eq!(usb_calls, 1);
    release.send(()).expect("release");
    // Once it returned, the next snapshot calls again.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let s3 = m.snapshot().await;
    assert!(pool(&s3, "/media/usb").bytes.is_some());
    assert_eq!(rec.calls().iter().filter(|c| c.as_slice() == b"/media/usb").count(), 2);
    assert!(pool(&s3, "/").bytes.is_some());
}

#[tokio::test]
async fn statvfs_json_missing_oversized_or_unknown_mount_is_unknown_usage() {
    let mut t = Tree::new();
    t.mountinfo(concat!(
        "1 0 8:1 / / rw - ext4 /dev/sda1 rw\n",
        "2 0 8:2 / /data rw - ext4 /dev/sda2 rw\n",
    ));
    // Missing file.
    let s = snap(&t).await;
    for p in &s.pools {
        assert!(p.bytes.is_none());
        assert_eq!(p.inodes, InodeUsage::Unknown);
        assert!(p.usage_detail.is_some());
    }
    // Known for one mount only.
    t.usage("/data", 100, 13, 10, 1000, 10);
    let s = snap(&t).await;
    let data = pool(&s, "/data");
    assert!((data.bytes.expect("bytes").used_pct - 89.6).abs() < 0.1);
    assert!(matches!(data.inodes, InodeUsage::Known { used_pct, .. } if used_pct > 98.0));
    assert!(pool(&s, "/").bytes.is_none());
    // Oversized: ignored entirely.
    t.file("/statvfs.json", &" ".repeat(70 * 1024));
    let s = snap(&t).await;
    assert!(s.pools.iter().all(|p| p.bytes.is_none()));
    // Not JSON.
    t.file("/statvfs.json", "{not json");
    let s = snap(&t).await;
    assert!(s.pools.iter().all(|p| p.bytes.is_none()));
}

// ---- caps (E27) ------------------------------------------------------------------

#[tokio::test]
async fn pools_and_mounts_per_pool_are_capped() {
    let t = Tree::new();
    let mut text = String::new();
    for i in 0..300u32 {
        text.push_str(&format!("{} 1 8:{i} / /mnt/p{i:03} rw - ext4 /dev/sdx{i} rw\n", 100 + i));
    }
    for i in 0..300u32 {
        text.push_str(&format!("{} 1 9:1 /d{i} /bind/b{i:03} rw - ext4 /dev/md1 rw\n", 1000 + i));
    }
    t.mountinfo(&text);
    let s = snap(&t).await;
    assert_eq!(s.pools.len(), crabeye_proto::storage::MAX_POOLS);
    assert!(s.pools_truncated);
    // The md1 pool sorts at /bind/b000 (first): its mounts are capped.
    let md = s.pools.iter().find(|p| p.major == 9).expect("md pool kept");
    assert!(md.mounts_truncated);
    assert!(md.bind_mounts.len() + md.mount_points.len() <= crabeye_proto::storage::MAX_MOUNTS_PER_POOL);
}

// ---- disk I/O (E28, E30-E33) -----------------------------------------------------

fn io_disks(names: &[&str]) -> HashSet<String> {
    names.iter().map(|s| s.to_string()).collect()
}

#[test]
fn diskstats_rates_are_exact_and_whole_disks_only() {
    let a = parse_diskstats(concat!(
        " 259 0 nvme0n1 1000 0 80000 0 500 0 40000 0 0 300 0 0 0 0 0 0 0\n",
        " 259 1 nvme0n1p1 10 0 800 0 5 0 400 0 0 3 0 0 0 0 0 0 0\n",
        "   7 0 loop0 5 0 40 0 0 0 0 0 0 1 0 0 0 0 0 0 0\n",
        "   1 0 ram0 5 0 40 0 0 0 0 0 0 1 0 0 0 0 0 0 0\n",
        " 253 0 zram0 5 0 40 0 0 0 0 0 0 1 0 0 0 0 0 0 0\n",
        " 254 0 dm-0 5 0 40 0 0 0 0 0 0 1 0 0 0 0 0 0 0\n",
        "   9 0 md0 5 0 40 0 0 0 0 0 0 1 0 0 0 0 0 0 0\n",
        "  11 0 sr0 5 0 40 0 0 0 0 0 0 1 0 0 0 0 0 0 0\n",
    ));
    let b = parse_diskstats(concat!(
        " 259 0 nvme0n1 1400 0 88192 0 700 0 56384 0 2 1300 0 0 0 0 0 0 0\n",
        " 259 1 nvme0n1p1 20 0 900 0 6 0 500 0 0 4 0 0 0 0 0 0 0\n",
        "   7 0 loop0 50 0 400 0 0 0 0 0 0 10 0 0 0 0 0 0 0\n",
        "   1 0 ram0 50 0 400 0 0 0 0 0 0 10 0 0 0 0 0 0 0\n",
        " 253 0 zram0 50 0 400 0 0 0 0 0 0 10 0 0 0 0 0 0 0\n",
        " 254 0 dm-0 50 0 400 0 0 0 0 0 0 10 0 0 0 0 0 0 0\n",
        "   9 0 md0 50 0 400 0 0 0 0 0 0 10 0 0 0 0 0 0 0\n",
        "  11 0 sr0 50 0 400 0 0 0 0 0 0 10 0 0 0 0 0 0 0\n",
    ));
    // Even if a caller lists stacked or memory devices, they get no row.
    let allowed = io_disks(&["nvme0n1", "nvme0n1p1", "loop0", "ram0", "zram0", "dm-0", "md0", "sr0"]);
    let rates = rates_between(&a, &b, 2000, &allowed);
    let names: Vec<&str> = rates.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names, vec!["nvme0n1", "nvme0n1p1"], "partitions are rows only when listed as disks");
    let r = rates_between(&a, &b, 2000, &io_disks(&["nvme0n1"]));
    assert_eq!(r.len(), 1);
    let r = &r[0];
    assert_eq!(r.read_bytes_per_sec, 8192.0 * 512.0 / 2.0);
    assert_eq!(r.write_bytes_per_sec, 16384.0 * 512.0 / 2.0);
    assert_eq!(r.read_iops, 200.0);
    assert_eq!(r.write_iops, 100.0);
    assert_eq!(r.util_pct, 50.0);
    assert_eq!(r.in_flight, 2);
}

#[test]
fn hotplugged_or_backwards_devices_skip_one_interval() {
    let a = parse_diskstats(" 8 0 sda 100 0 100 0 100 0 100 0 0 100 0\n 8 16 sdb 100 0 100 0 100 0 100 0 0 100 0\n");
    let b = parse_diskstats(" 8 0 sda 50 0 100 0 100 0 100 0 0 100 0\n 8 32 sdc 1 0 1 0 1 0 1 0 0 1 0\n");
    let r = rates_between(&a, &b, 2000, &io_disks(&["sda", "sdb", "sdc"]));
    assert!(r.is_empty(), "sda went backwards, sdb vanished, sdc is new: {r:?}");
    let mut tracker = DiskIoTracker::new();
    let t0 = Instant::now();
    let first = tracker.sample(a.clone(), t0, 1, &io_disks(&["sda"]));
    assert!(first.disks.is_empty(), "the first sample has no rows");
    let second = tracker.sample(a, t0 + Duration::from_millis(2000), 2, &io_disks(&["sda"]));
    assert_eq!(second.interval_ms, 2000);
    assert_eq!(second.disks.len(), 1);
    assert_eq!(second.disks[0].read_iops, 0.0);
    // The same instant again: zero interval, no rows, no NaN.
    let third = tracker.sample(b, t0 + Duration::from_millis(2000), 3, &io_disks(&["sda"]));
    assert!(third.disks.is_empty());
}

#[test]
fn diskstats_with_14_18_or_20_fields_and_garbage_lines() {
    let text = concat!(
        " 8 0 sda 1 2 3 4 5 6 7 8 9 10 11\n",
        " 8 16 sdb 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15\n",
        " 8 32 sdc 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17\n",
        " 8 48 sdd 1 2 3\n",
        " 8 64 sde 1 2 x 4 5 6 7 8 9 10 11\n",
        "garbage\n",
    );
    let m = parse_diskstats(text);
    let mut names: Vec<&String> = m.keys().collect();
    names.sort();
    assert_eq!(names, vec!["sda", "sdb", "sdc"]);
    let c = m["sda"];
    assert_eq!(
        (c.reads_completed, c.sectors_read, c.writes_completed, c.sectors_written, c.in_flight, c.io_ticks_ms),
        (1, 3, 5, 7, 9, 10)
    );
}

#[tokio::test]
async fn io_disks_come_from_sys_block_and_sectors_stay_512_bytes() {
    let t = Tree::new();
    t.disk("sda", 8, 0, 1000, None, None, true);
    t.file("/sys/devices/pci0000:00/sda-ctl/block/sda/queue/logical_block_size", "4096\n");
    t.partition("sda", "sda1", 8, 1, 900);
    t.disk("loop3", 7, 3, 100, None, None, false);
    t.virtual_dev("dm-0", 254, 0, 800, Some(("x", "CRYPT-LUKS2-x")), &["sda1"]);
    t.diskstats(" 8 0 sda 0 0 0 0 0 0 0 0 0 0 0\n 8 1 sda1 0 0 0 0 0 0 0 0 0 0 0\n");
    let m = module(&t);
    assert_eq!(m.io_disks(), io_disks(&["sda"]));
    assert_eq!(m.read_diskstats().len(), 2);
    let s = m.snapshot().await;
    assert_eq!(s.disks[0].logical_block_size, Some(4096));
    // 8 sectors over 1 s is 4096 B/s whatever the logical block size.
    let a = parse_diskstats(" 8 0 sda 0 0 0 0 0 0 0 0 0 0 0\n");
    let b = parse_diskstats(" 8 0 sda 1 0 8 0 0 0 0 0 0 0 0\n");
    assert_eq!(rates_between(&a, &b, 1000, &io_disks(&["sda"]))[0].read_bytes_per_sec, 4096.0);
}

#[tokio::test]
async fn virtio_and_qemu_disks_are_virtual() {
    let t = Tree::new();
    t.disk("vda", 254, 0, 1000, None, Some("0x1af4"), false);
    t.disk("sda", 8, 0, 1000, Some("QEMU HARDDISK"), Some("ATA"), true);
    t.disk("mmcblk0", 179, 0, 1000, None, None, false);
    t.file("/sys/devices/pci0000:00/mmcblk0-ctl/block/mmcblk0/removable", "1\n");
    let s = snap(&t).await;
    let by: std::collections::HashMap<&str, &crabeye_proto::DiskInfo> =
        s.disks.iter().map(|d| (d.name.as_str(), d)).collect();
    assert_eq!(by["vda"].transport, DiskTransport::Virtio);
    assert!(by["vda"].virtual_disk);
    assert!(by["sda"].virtual_disk);
    assert_eq!(by["sda"].vendor.as_deref(), Some("ATA"));
    assert_eq!(by["mmcblk0"].transport, DiskTransport::Mmc);
    assert!(by["mmcblk0"].removable);
    assert!(!by["mmcblk0"].virtual_disk);
}

// ---- config (E76) ----------------------------------------------------------------

#[test]
fn test_root_is_validated() {
    let t = Tree::new();
    let me = nix::unistd::geteuid().as_raw();
    let ok = StorageConfig { test_root: Some(t.root.clone()) };
    assert_eq!(ok.validate(me), Ok(()));
    assert_eq!(StorageConfig::default().validate(me), Ok(()));
    let bad = |p: &str| StorageConfig { test_root: Some(p.into()) }.validate(me).expect_err(p);
    assert!(bad("relative/dir").contains("storage.test_root"));
    assert!(bad("relative/dir").contains("absolute"));
    assert!(bad(&format!("{}/../x", t.root.display())).contains(".."));
    assert!(bad("/").contains("must not be /"));
    assert!(bad(&format!("{}/with space", t.root.display())).contains("whitespace"));
    assert!(bad(&format!("{}/missing", t.root.display())).contains("not an existing directory"));
    if me != 0 {
        assert!(bad("/usr").contains("owned"), "{}", bad("/usr"));
    }
    let unmarked = tempfile::tempdir().expect("tmp");
    let msg = StorageConfig { test_root: Some(unmarked.path().to_path_buf()) }
        .validate(me)
        .expect_err("no marker");
    assert!(msg.contains("CRABEYE-SIMULATED-STORAGE"), "{msg}");
    // Through the TOML parser, with the key named.
    let text = format!(
        "hub_url = 'ws://127.0.0.1:1/ws/agent'\ntoken = 't'\n[storage]\ntest_root = '{}'\n",
        unmarked.path().display()
    );
    let e = parse_config(&text).expect_err("refused").to_string();
    assert!(e.contains("storage.test_root"), "{e}");
    let text = format!(
        "hub_url = 'ws://127.0.0.1:1/ws/agent'\ntoken = 't'\n[storage]\ntest_root = '{}'\n",
        t.root.display()
    );
    assert_eq!(parse_config(&text).expect("ok").storage.test_root, Some(t.root.clone()));
    assert!(parse_config("hub_url = 'ws://h/ws/agent'\ntoken = 't'\n[storage]\nroot = '/x'\n").is_err());
}

// ---- real host (E78) -------------------------------------------------------------

#[tokio::test]
async fn the_real_host_gives_a_graceful_snapshot() {
    let m = StorageModule::for_root(None);
    let s = m.snapshot().await;
    assert_ne!(s.state, ModuleState::Unavailable, "{:?}", s.detail);
    assert!(
        s.pools.iter().any(|p| p.class == FsClass::Block),
        "at least one block pool on the real host: {:#?}",
        s.pools
    );
    assert!(s.hidden_mounts > 0);
    for p in &s.pools {
        assert!(!matches!(p.fstype.as_str(), "proc" | "sysfs" | "tmpfs" | "overlay" | "squashfs"), "{}", p.fstype);
    }
    assert!(s.disks.iter().all(|d| !d.name.starts_with("loop") && !d.name.starts_with("zram")));
    let _ = m.read_diskstats();
    let _ = m.io_disks();
    assert_ne!(m.capability().await, ModuleState::Unavailable);
}

// ---- the Storage topic -----------------------------------------------------------

#[tokio::test]
async fn the_storage_topic_sends_snapshots_and_io_samples_until_stopped() {
    let t = omarchy();
    let mut m = module(&t);
    m.snapshot_every = Duration::from_millis(400);
    m.io_every = Duration::from_millis(100);
    let m = Arc::new(m);
    let (out, mut out_rx) = mpsc::unbounded_channel();
    let (stream, _stream_rx) = mpsc::channel(8);
    let mut ctx = StreamContext::new(None, None);
    ctx.storage = Some(m.clone());
    let mut tm = TopicManager::new(Arc::new(ctx), Lanes { out, stream });
    tm.set(StreamTopic::Storage, true);
    let mut snapshots = 0;
    let mut io_rows = 0;
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut first: Option<AgentMessage> = None;
    while Instant::now() < deadline && (snapshots < 2 || io_rows == 0) {
        let Ok(Some(msg)) = tokio::time::timeout(Duration::from_secs(1), out_rx.recv()).await else {
            continue;
        };
        if first.is_none() {
            first = Some(msg.clone());
        }
        match msg {
            AgentMessage::StorageSnapshot(s) => {
                snapshots += 1;
                assert_eq!(s.pools.iter().filter(|p| p.fstype == "btrfs").count(), 1);
            }
            AgentMessage::DiskIo(sample) => {
                assert!(sample.disks.iter().all(|d| d.name == "nvme0n1"), "{sample:?}");
                io_rows += sample.disks.len();
                // Counters move between reads.
                t.diskstats(&format!(
                    " 259 0 nvme0n1 {} 0 {} 0 500 0 40000 0 0 300 0 0 0 0 0 0 0\n",
                    1000 + io_rows * 100,
                    80000 + io_rows * 800
                ));
            }
            other => panic!("unexpected frame {other:?}"),
        }
    }
    assert!(matches!(first, Some(AgentMessage::StorageSnapshot(_))), "a snapshot goes out first");
    assert!(snapshots >= 2, "snapshots repeat");
    assert!(io_rows > 0, "an I/O sample with rows after the first");
    tm.set(StreamTopic::Storage, false);
    tokio::time::sleep(Duration::from_millis(200)).await;
    while out_rx.try_recv().is_ok() {}
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(out_rx.try_recv().is_err(), "nothing after the topic stopped");
}

#[tokio::test]
async fn run_topic_works_with_any_sink() {
    let t = omarchy();
    let m = Arc::new(module(&t));
    let (tx, mut rx) = mpsc::unbounded_channel();
    let task = tokio::spawn(run_topic(m, move |msg| {
        let _ = tx.send(msg);
    }));
    let msg = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await.expect("frame").expect("open");
    assert!(matches!(msg, AgentMessage::StorageSnapshot(_)));
    task.abort();
}
