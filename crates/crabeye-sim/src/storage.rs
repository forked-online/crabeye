//! The simulated VPS's storage pillar for `demo.sh --showcase`: a tree
//! (`<sim>/storage-root`, with the `CRABEYE-SIMULATED-STORAGE` marker) that
//! the showcase agent reads through its showcase-only `[storage] test_root`
//! instead of the real `/proc`, `/sys` and `/dev`, plus the `smartctl`
//! stand-in the REAL `crabeye-sec-helper` runs.
//!
//! - `proc/self/mountinfo`: Btrfs on LUKS2 on `nvme0n1p2` with four subvolume
//!   mounts and a bind mount (`/srv/my\040data`), ext4 `/data` (sda1, 87 %
//!   full, inodes nearly used up), xfs `/archive` (sdb1), ext4 `/cold`
//!   (sdc1), ext4 `/boot` on the virtio disk, and pseudo mounts that must be
//!   hidden (proc, sysfs, devtmpfs, tmpfs, cgroup2, overlay, squashfs).
//! - `proc/diskstats`: rewritten atomically about once a second with
//!   counters that grow, so the agent's I/O rates move.
//! - `/sys/block`, `/sys/class/block`, `/sys/dev/block`, `/sys/fs/btrfs`
//!   and `/dev` links laid out like the kernel's.
//! - `statvfs.json`: the usage answers (a simulated tree has no real
//!   filesystems behind it).
//! - SMART: `nvme0n1` Healthy, `sda` Warning, `sdb` Failing, `sdc` asleep
//!   (Standby), `vda` virtio (UnsupportedVirtual, never asked).
//!
//! Demo tooling only: nothing here reads or writes the real system.

use std::io::Write;
use std::path::{Path, PathBuf};

use serde_json::json;

use crabeye_proto::smart::fixtures;

/// The marker file the agent requires in a simulated storage root.
pub const MARKER: &str = "CRABEYE-SIMULATED-STORAGE";
/// The Btrfs filesystem id of the root pool.
pub const BTRFS_FSID: &str = "6b1d8f3e-2c4a-4e57-9a10-5c3f7e2d9b41";
/// Disks smartctl may be asked about (the helper's whole-disk check sees
/// these under `sec-root/sys/block`).
pub const SMART_DISKS: &[&str] = &["nvme0n1", "sda", "sdb", "sdc", "vda"];

/// `(disk, canned smartctl JSON, exit status)` the stand-in answers with.
pub fn smart_answer(disk: &str) -> Option<(&'static str, i32)> {
    match disk {
        "nvme0n1" => Some((fixtures::NVME_HEALTHY, 0)),
        "sda" => Some((fixtures::SATA_PAST_HOT, 32)),
        "sdb" => Some((fixtures::SATA_FAILING, 24)),
        "sdc" => Some((fixtures::STANDBY, 2)),
        _ => None,
    }
}

/// The storage pillar's paths under the simulator's directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoragePaths {
    /// The agent's `[storage] test_root`.
    pub root: PathBuf,
}

impl StoragePaths {
    pub fn new(sim_dir: &Path) -> Self {
        Self {
            root: sim_dir.join("storage-root"),
        }
    }

    pub fn path(&self, sys: &str) -> PathBuf {
        self.root.join(sys.trim_start_matches('/'))
    }
}

struct Tree<'a> {
    p: &'a StoragePaths,
}

impl Tree<'_> {
    fn file(&self, sys: &str, content: &str) -> std::io::Result<()> {
        let p = self.p.path(sys);
        if let Some(d) = p.parent() {
            std::fs::create_dir_all(d)?;
        }
        std::fs::write(p, content)
    }

    fn link(&self, sys: &str, target: &str) -> std::io::Result<()> {
        let p = self.p.path(sys);
        if let Some(d) = p.parent() {
            std::fs::create_dir_all(d)?;
        }
        let _ = std::fs::remove_file(&p);
        std::os::unix::fs::symlink(target, p)
    }

    fn dev_links(&self, name: &str, maj: u32, min: u32, devpath: &str) -> std::io::Result<()> {
        self.link(&format!("/sys/class/block/{name}"), &format!("../../{devpath}"))?;
        self.link(&format!("/sys/dev/block/{maj}:{min}"), &format!("../../{devpath}"))
    }

    #[allow(clippy::too_many_arguments)]
    fn disk(
        &self,
        name: &str,
        bus: &str,
        maj: u32,
        min: u32,
        sectors: u64,
        model: Option<&str>,
        vendor: Option<&str>,
        rotational: bool,
    ) -> std::io::Result<()> {
        let devpath = format!("devices/pci0000:00/{bus}/block/{name}");
        let base = format!("/sys/{devpath}");
        self.file(&format!("{base}/dev"), &format!("{maj}:{min}\n"))?;
        self.file(&format!("{base}/size"), &format!("{sectors}\n"))?;
        self.file(&format!("{base}/removable"), "0\n")?;
        self.file(&format!("{base}/queue/rotational"), if rotational { "1\n" } else { "0\n" })?;
        self.file(&format!("{base}/queue/logical_block_size"), "512\n")?;
        let hw = format!("/sys/devices/pci0000:00/{bus}/hw");
        std::fs::create_dir_all(self.p.path(&hw))?;
        if let Some(m) = model {
            self.file(&format!("{hw}/model"), &format!("{m}\n"))?;
        }
        if let Some(v) = vendor {
            self.file(&format!("{hw}/vendor"), &format!("{v}\n"))?;
        }
        self.link(&format!("{base}/device"), "../../hw")?;
        self.link(&format!("/sys/block/{name}"), &format!("../{devpath}"))?;
        self.dev_links(name, maj, min, &devpath)
    }

    fn partition(&self, disk: &str, bus: &str, name: &str, maj: u32, min: u32, sectors: u64) -> std::io::Result<()> {
        let devpath = format!("devices/pci0000:00/{bus}/block/{disk}/{name}");
        let base = format!("/sys/{devpath}");
        self.file(&format!("{base}/dev"), &format!("{maj}:{min}\n"))?;
        self.file(&format!("{base}/size"), &format!("{sectors}\n"))?;
        self.file(&format!("{base}/partition"), &format!("{}\n", min % 16))?;
        self.dev_links(name, maj, min, &devpath)
    }

    fn by_uuid(&self, uuid: &str, dev: &str) -> std::io::Result<()> {
        self.link(&format!("/dev/disk/by-uuid/{uuid}"), &format!("../../{dev}"))
    }
}

/// The mountinfo of the simulated VPS (pseudo lines included, hidden by the agent).
pub const MOUNTINFO: &str = concat!(
    "22 1 0:21 / /proc rw,nosuid,nodev,noexec,relatime shared:5 - proc proc rw\n",
    "23 1 0:22 / /sys rw,nosuid,nodev,noexec,relatime shared:6 - sysfs sysfs rw\n",
    "24 1 0:5 / /dev rw,nosuid shared:2 - devtmpfs devtmpfs rw,size=4011468k,nr_inodes=1002867,mode=755\n",
    "25 1 0:26 /@ / rw,noatime shared:1 - btrfs /dev/mapper/root rw,compress=zstd:3,ssd,space_cache=v2,subvolid=256,subvol=/@\n",
    "26 25 0:26 /@home /home rw,noatime shared:30 - btrfs /dev/mapper/root rw,compress=zstd:3,ssd,space_cache=v2,subvolid=257,subvol=/@home\n",
    "27 25 0:26 /@log /var/log rw,noatime shared:31 - btrfs /dev/mapper/root rw,compress=zstd:3,ssd,space_cache=v2,subvolid=258,subvol=/@log\n",
    "28 25 0:26 /@pkg /var/cache/pacman/pkg rw,noatime shared:32 - btrfs /dev/mapper/root rw,compress=zstd:3,ssd,space_cache=v2,subvolid=259,subvol=/@pkg\n",
    "29 25 254:1 / /boot rw,relatime shared:33 - ext4 /dev/vda1 rw\n",
    "30 25 8:1 / /data rw,relatime shared:34 - ext4 /dev/sda1 rw\n",
    "31 25 8:17 / /archive rw,relatime shared:35 - xfs /dev/sdb1 rw,attr2,inode64,noquota\n",
    "32 25 8:33 / /cold rw,relatime shared:36 - ext4 /dev/sdc1 rw\n",
    "33 25 0:27 / /tmp rw,nosuid,nodev shared:12 - tmpfs tmpfs rw,size=8022936k\n",
    "34 23 0:28 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime shared:9 - cgroup2 cgroup2 rw,nsdelegate,memory_recursiveprot\n",
    "35 25 0:26 /@home/me/data /srv/my\\040data rw,noatime shared:37 - btrfs /dev/mapper/root rw,compress=zstd:3,ssd,space_cache=v2,subvolid=257,subvol=/@home\n",
    "36 25 0:41 / /var/lib/docker/overlay2/3f9c2a7b1d/merged rw,relatime - overlay overlay rw,lowerdir=/var/lib/docker/overlay2/l/A:/var/lib/docker/overlay2/l/B,upperdir=/var/lib/docker/overlay2/3f9c2a7b1d/diff,workdir=/var/lib/docker/overlay2/3f9c2a7b1d/work\n",
    "37 25 7:0 / /snap/core22/1663 ro,nodev,relatime shared:40 - squashfs /dev/loop0 ro\n",
);

/// Build the whole tree (idempotent: an existing tree is replaced).
pub fn seed(paths: &StoragePaths) -> anyhow::Result<()> {
    use anyhow::Context;
    let _ = std::fs::remove_dir_all(&paths.root);
    for d in ["proc/self", "sys/block", "sys/class/block", "sys/dev/block", "sys/fs/btrfs/features", "dev/mapper", "dev/disk/by-uuid"] {
        std::fs::create_dir_all(paths.root.join(d)).with_context(|| format!("creating {d}"))?;
    }
    let t = Tree { p: paths };
    t.file(&format!("/{MARKER}"), "crabeye-sim: simulated storage tree for the showcase agent\n")?;
    // NVMe: p1 (EFI, unmounted here) and p2 under LUKS2 -> Btrfs.
    t.disk("nvme0n1", "0000:00:04.0/nvme/nvme0", 259, 0, 1_953_525_168, Some("Samsung SSD 980 PRO 1TB"), None, false)?;
    t.partition("nvme0n1", "0000:00:04.0/nvme/nvme0", "nvme0n1p1", 259, 1, 1_048_576)?;
    t.partition("nvme0n1", "0000:00:04.0/nvme/nvme0", "nvme0n1p2", 259, 2, 1_952_474_000)?;
    let dm = "devices/virtual/block/dm-0";
    t.file(&format!("/sys/{dm}/dev"), "253:0\n")?;
    t.file(&format!("/sys/{dm}/size"), "1952441232\n")?;
    t.file(&format!("/sys/{dm}/dm/name"), "root\n")?;
    t.file(&format!("/sys/{dm}/dm/uuid"), "CRYPT-LUKS2-0f6e5c1a9b2d4e3f8a7b6c5d4e3f2a1b-root\n")?;
    t.link(&format!("/sys/{dm}/slaves/nvme0n1p2"), "../../../../../class/block/nvme0n1p2")?;
    t.link("/sys/block/dm-0", &format!("../{dm}"))?;
    t.dev_links("dm-0", 253, 0, dm)?;
    t.link("/dev/mapper/root", "../dm-0")?;
    t.file(&format!("/sys/fs/btrfs/{BTRFS_FSID}/label"), "showcase\n")?;
    t.link(&format!("/sys/fs/btrfs/{BTRFS_FSID}/devices/dm-0"), "../../../../class/block/dm-0")?;
    t.by_uuid(BTRFS_FSID, "dm-0")?;
    // SATA disks.
    t.disk("sda", "0000:00:1f.2/ata1/host0/target0:0:0/0:0:0:0", 8, 0, 15_628_053_168, Some("ST8000DM004-2CX188"), Some("ATA"), true)?;
    t.partition("sda", "0000:00:1f.2/ata1/host0/target0:0:0/0:0:0:0", "sda1", 8, 1, 15_628_000_000)?;
    t.by_uuid("1c9e1b5a-8d0e-4f62-9b0a-3e7d4c2b1a90", "sda1")?;
    t.disk("sdb", "0000:00:1f.2/ata2/host1/target1:0:0/1:0:0:0", 8, 16, 3_907_029_168, Some("WDC WD20EARX-00PASB0"), Some("ATA"), true)?;
    t.partition("sdb", "0000:00:1f.2/ata2/host1/target1:0:0/1:0:0:0", "sdb1", 8, 17, 3_907_000_000)?;
    t.by_uuid("a7f3c2e1-5b4d-4c6e-8f9a-0b1c2d3e4f50", "sdb1")?;
    t.disk("sdc", "0000:00:1f.2/ata3/host2/target2:0:0/2:0:0:0", 8, 32, 7_814_037_168, Some("ST4000VN008-2DR166"), Some("ATA"), true)?;
    t.partition("sdc", "0000:00:1f.2/ata3/host2/target2:0:0/2:0:0:0", "sdc1", 8, 33, 7_814_000_000)?;
    t.by_uuid("5e2d4c6b-7a8f-4e1d-9c0b-1a2f3e4d5c6b", "sdc1")?;
    // The virtio boot disk.
    t.disk("vda", "0000:00:02.0/virtio1", 254, 0, 2_097_152, None, Some("0x1af4"), false)?;
    t.partition("vda", "0000:00:02.0/virtio1", "vda1", 254, 1, 2_095_104)?;
    t.by_uuid("2b7e151c-28ae-4d2b-a6b7-15881a3c4f09", "vda1")?;
    // A loop device (a snap): in /sys/block without a `device` link.
    let lp = "devices/virtual/block/loop0";
    t.file(&format!("/sys/{lp}/dev"), "7:0\n")?;
    t.file(&format!("/sys/{lp}/size"), "151296\n")?;
    t.link("/sys/block/loop0", &format!("../{lp}"))?;
    t.dev_links("loop0", 7, 0, lp)?;
    t.file("/proc/self/mountinfo", MOUNTINFO)?;
    let usage = |blocks: u64, bfree: u64, bavail: u64, files: u64, ffree: u64| {
        json!({ "frsize": 4096, "blocks": blocks, "bfree": bfree, "bavail": bavail, "files": files, "ffree": ffree })
    };
    let table = json!({
        "/": usage(244_000_000, 144_000_000, 143_500_000, 0, 0),
        "/boot": usage(262_144, 180_000, 166_000, 65_536, 65_200),
        "/data": usage(1_953_500_000, 280_000_000, 250_000_000, 488_374_272, 34_000_000),
        "/archive": usage(488_000_000, 190_000_000, 190_000_000, 976_000_000, 970_000_000),
        "/cold": usage(976_000_000, 780_000_000, 731_000_000, 244_000_000, 243_000_000),
    });
    t.file("/statvfs.json", &serde_json::to_string_pretty(&table)?)?;
    write_diskstats(paths, 0)?;
    Ok(())
}

/// `(name, major, minor, reads/s, sectors read/s, writes/s, sectors written/s, io ms/s, in flight)`.
type IoRow = (&'static str, u32, u32, u64, u64, u64, u64, u64, u64);
const IO: &[IoRow] = &[
    ("nvme0n1", 259, 0, 420, 70_000, 180, 24_000, 320, 2),
    ("nvme0n1p1", 259, 1, 0, 0, 0, 0, 0, 0),
    ("nvme0n1p2", 259, 2, 420, 70_000, 180, 24_000, 320, 2),
    ("dm-0", 253, 0, 420, 70_000, 180, 24_000, 330, 2),
    ("sda", 8, 0, 40, 8_000, 10, 2_000, 120, 0),
    ("sda1", 8, 1, 40, 8_000, 10, 2_000, 120, 0),
    ("sdb", 8, 16, 5, 400, 2, 160, 50, 0),
    ("sdb1", 8, 17, 5, 400, 2, 160, 50, 0),
    ("sdc", 8, 32, 0, 0, 0, 0, 0, 0),
    ("sdc1", 8, 33, 0, 0, 0, 0, 0, 0),
    ("vda", 254, 0, 3, 600, 6, 1_200, 20, 0),
    ("vda1", 254, 1, 3, 600, 6, 1_200, 20, 0),
    ("loop0", 7, 0, 50, 400, 0, 0, 10, 0),
];

/// Rewrite `proc/diskstats` for `elapsed_ms` since boot (atomic rename).
pub fn write_diskstats(paths: &StoragePaths, elapsed_ms: u64) -> std::io::Result<()> {
    let mut text = String::new();
    for &(name, maj, min, r, sr, w, sw, io, inflight) in IO {
        let at = |rate: u64| 1_000_000 + rate.saturating_mul(elapsed_ms) / 1000;
        // 20 fields (kernel 5.5+): the last six (discard/flush) stay 0.
        text.push_str(&format!(
            "{maj:4} {min:7} {name} {} 0 {} 0 {} 0 {} 0 {inflight} {} 0 0 0 0 0 0 0\n",
            at(r),
            at(sr),
            at(w),
            at(sw),
            at(io),
        ));
    }
    let dest = paths.path("/proc/diskstats");
    let tmp = paths.path("/proc/.diskstats.tmp");
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(text.as_bytes())?;
    }
    std::fs::rename(tmp, dest)
}

/// The `smartctl` stand-in: only `--json=c -n standby -a /dev/<disk>`;
/// returns `(stdout, exit status)`, `None` for any other argv.
pub fn smartctl(args: &[String]) -> Option<(String, i32)> {
    let [a, b, c, d, dev] = args else {
        return None;
    };
    if (a.as_str(), b.as_str(), c.as_str(), d.as_str()) != ("--json=c", "-n", "standby", "-a") {
        return None;
    }
    let disk = dev.strip_prefix("/dev/")?;
    if !SMART_DISKS.contains(&disk) {
        return None;
    }
    Some(match smart_answer(disk) {
        Some((json, code)) => (json.to_string(), code),
        None => (fixtures::OPEN_FAILED.to_string(), 2),
    })
}
