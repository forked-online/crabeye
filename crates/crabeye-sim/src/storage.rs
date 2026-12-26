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
#![allow(dead_code, unused_imports)] // P4-M5 red skeleton (removed in the green commit)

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
    let _ = (paths, Tree { p: paths }, IO);
    todo!("P4-M5 storage::seed")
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
    let _ = (paths, elapsed_ms);
    todo!("P4-M5 storage::write_diskstats")
}

/// The `smartctl` stand-in: only `--json=c -n standby -a /dev/<disk>`;
/// returns `(stdout, exit status)`, `None` for any other argv.
pub fn smartctl(args: &[String]) -> Option<(String, i32)> {
    let _ = args;
    todo!("P4-M5 storage::smartctl")
}
