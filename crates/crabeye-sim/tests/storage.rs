//! The showcase's storage pillar: the seeded tree read by the REAL agent
//! collector (one Btrfs-on-LUKS pool with nested subvolumes and a bind
//! mount, ext4 with inode use, pseudo mounts hidden, whole disks only),
//! diskstats that move, and the smartctl stand-in run as a real process
//! from `sec-bin` with a cleared environment, accepting only the helper's
//! exact argv.

use std::collections::HashMap;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use crabeye_agent::config::StorageConfig;
use crabeye_agent::storage::diskstats::rates_between;
use crabeye_agent::storage::StorageModule;
use crabeye_proto::{
    smart_health_from_smartctl, BlockDeviceKind, DiskTransport, FsClass, InodeUsage, ModuleState,
    SmartDevice, SmartState,
};
use crabeye_sim::security::{seed as seed_security, SecPaths};
use crabeye_sim::storage::{seed, write_diskstats, StoragePaths, BTRFS_FSID, MARKER, SMART_DISKS};

const SECTOOL: &str = env!("CARGO_BIN_EXE_crabeye-sim-sectool");

fn tree() -> (tempfile::TempDir, StoragePaths) {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tmp");
    let paths = StoragePaths::new(&std::fs::canonicalize(dir.path()).expect("canon"));
    seed(&paths).expect("seed");
    (dir, paths)
}

#[tokio::test]
async fn the_agent_reads_one_btrfs_on_luks_pool_and_the_disks() {
    let (_d, p) = tree();
    assert!(p.root.join(MARKER).is_file());
    let me = nix::unistd::geteuid().as_raw();
    assert_eq!(StorageConfig { test_root: Some(p.root.clone()) }.validate(me), Ok(()), "a valid showcase test_root");
    let s = StorageModule::for_root(Some(p.root.clone())).snapshot().await;
    assert_eq!(s.state, ModuleState::Available, "{:?}", s.detail);
    let btrfs: Vec<_> = s.pools.iter().filter(|x| x.fstype == "btrfs").collect();
    assert_eq!(btrfs.len(), 1, "the Btrfs pool shows once: {:#?}", s.pools);
    let b = btrfs[0];
    assert_eq!(b.id, format!("btrfs:{BTRFS_FSID}"));
    assert_eq!(b.mount_point, "/");
    let subs: Vec<&str> = b.subvolumes.iter().map(|v| v.path.as_str()).collect();
    assert_eq!(subs, vec!["/@", "/@home", "/@log", "/@pkg"]);
    assert_eq!(b.bind_mounts.len(), 1);
    assert_eq!(b.bind_mounts[0].mount_point, "/srv/my data");
    assert_eq!(b.bind_mounts[0].subvolume.as_deref(), Some("/@home"));
    let chain: Vec<(&str, BlockDeviceKind)> = b.chains[0].links.iter().map(|l| (l.name.as_str(), l.kind)).collect();
    assert_eq!(
        chain,
        vec![("nvme0n1", BlockDeviceKind::Disk), ("nvme0n1p2", BlockDeviceKind::Partition), ("dm-0", BlockDeviceKind::Crypt)]
    );
    assert_eq!(b.chains[0].links[2].label.as_deref(), Some("LUKS2"));
    assert!(matches!(b.inodes, InodeUsage::NotApplicable { .. }));
    assert!((b.bytes.expect("bytes").used_pct - 41.0).abs() < 1.0);
    let data = s.pools.iter().find(|x| x.mount_point == "/data").expect("/data");
    assert_eq!(data.fstype, "ext4");
    assert!((data.bytes.expect("bytes").used_pct - 87.0).abs() < 1.0);
    assert!(matches!(data.inodes, InodeUsage::Known { used_pct, .. } if used_pct > 90.0));
    let mounts: Vec<&str> = s.pools.iter().map(|x| x.mount_point.as_str()).collect();
    assert_eq!(mounts, vec!["/", "/archive", "/boot", "/cold", "/data"]);
    assert!(s.pools.iter().all(|x| x.class == FsClass::Block));
    assert_eq!(s.hidden_mounts, 7, "proc, sysfs, devtmpfs, tmpfs, cgroup2, overlay, squashfs");
    let disks: Vec<(&str, DiskTransport, bool)> = s.disks.iter().map(|d| (d.name.as_str(), d.transport, d.virtual_disk)).collect();
    assert_eq!(
        disks,
        vec![
            ("nvme0n1", DiskTransport::Nvme, false),
            ("sda", DiskTransport::Sata, false),
            ("sdb", DiskTransport::Sata, false),
            ("sdc", DiskTransport::Sata, false),
            ("vda", DiskTransport::Virtio, true),
        ]
    );
}

#[tokio::test]
async fn diskstats_move_for_whole_disks_only() {
    let (_d, p) = tree();
    let m = StorageModule::for_root(Some(p.root.clone()));
    write_diskstats(&p, 10_000).expect("t1");
    let a = m.read_diskstats();
    write_diskstats(&p, 12_000).expect("t2");
    let b = m.read_diskstats();
    let disks = m.io_disks();
    let mut names: Vec<&String> = disks.iter().collect();
    names.sort();
    assert_eq!(names, vec!["nvme0n1", "sda", "sdb", "sdc", "vda"]);
    let rates: HashMap<String, f64> = rates_between(&a, &b, 2000, &disks)
        .into_iter()
        .map(|r| (r.name.clone(), r.read_bytes_per_sec))
        .collect();
    assert!(rates["nvme0n1"] > 30_000_000.0, "{rates:?}");
    assert!(rates["sda"] > 0.0);
    assert_eq!(rates["sdc"], 0.0, "the sleeping drive is idle");
    assert!(!rates.contains_key("loop0") && !rates.contains_key("dm-0") && !rates.contains_key("nvme0n1p2"));
}

fn sec() -> (tempfile::TempDir, SecPaths) {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tmp");
    let paths = SecPaths::new(&std::fs::canonicalize(dir.path()).expect("canon"));
    seed_security(&paths, Path::new(SECTOOL)).expect("seed");
    (dir, paths)
}

fn smartctl(paths: &SecPaths, args: &[&str]) -> (i32, String) {
    let out = Command::new(paths.bin.join("smartctl"))
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .output()
        .expect("run smartctl stand-in");
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).into_owned())
}

#[test]
fn the_helper_config_names_the_smartctl_stand_in_and_the_whole_disks() {
    let (_d, p) = sec();
    let cfg: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&p.config).expect("config")).expect("json");
    assert_eq!(cfg["smartctl"], serde_json::json!(std::fs::canonicalize(&p.bin).expect("bin").join("smartctl")));
    for d in SMART_DISKS {
        assert!(p.path(&format!("/sys/block/{d}")).is_dir(), "{d} listed for the helper's whole-disk check");
    }
    assert!(!p.path("/sys/block/sda1").exists());
}

#[test]
fn the_smartctl_stand_in_answers_only_the_helpers_argv() {
    let (_d, p) = sec();
    let want = [
        ("nvme0n1", SmartState::Healthy),
        ("sda", SmartState::Warning),
        ("sdb", SmartState::Failing),
        ("sdc", SmartState::Standby),
    ];
    for (disk, state) in want {
        let dev = format!("/dev/{disk}");
        let (code, out) = smartctl(&p, &["--json=c", "-n", "standby", "-a", &dev]);
        let h = smart_health_from_smartctl(&SmartDevice::parse(&dev).expect("dev"), &out, code, 1);
        assert_eq!(h.state, state, "{disk}: {:?}", h.reasons);
    }
    let calls = std::fs::read_to_string(&p.calls_log).unwrap_or_default();
    assert_eq!(calls.lines().filter(|l| l.contains("smartctl /dev/")).count(), 4, "{calls}");
    for bad in [
        vec!["-a", "/dev/sda"],
        vec!["--json=c", "-a", "/dev/sda"],
        vec!["--json=c", "-n", "standby", "-s", "on", "/dev/sda"],
        vec!["--json=c", "-n", "never", "-a", "/dev/sda"],
        vec!["--json=c", "-n", "standby", "-a", "/dev/sda; reboot"],
    ] {
        let (code, _) = smartctl(&p, &bad);
        assert_eq!(code, 2, "{bad:?}");
    }
    let calls = std::fs::read_to_string(&p.calls_log).unwrap_or_default();
    assert_eq!(calls.lines().filter(|l| l.contains("REFUSED smartctl")).count(), 5, "{calls}");
}

#[test]
fn diskstats_rewrites_are_atomic_and_keep_growing() {
    let (_d, p) = tree();
    let first = std::fs::read_to_string(p.path("/proc/diskstats")).expect("t0");
    write_diskstats(&p, 1_000).expect("t1");
    let second = std::fs::read_to_string(p.path("/proc/diskstats")).expect("t1");
    assert_ne!(first, second);
    assert!(!p.path("/proc/.diskstats.tmp").exists());
    let fields = second.lines().next().expect("line").split_whitespace().count();
    assert_eq!(fields, 20);
    std::thread::sleep(Duration::from_millis(1));
}
