//! Simulated storage roots for the Phase 4 collector tests: a temp tree with
//! `proc/self/mountinfo`, `proc/diskstats`, a `/sys` with real symlinks
//! laid out like the kernel's, `/dev/mapper` and `/dev/disk/by-uuid`
//! links, and `statvfs.json`. Never the real `/proc` or `/sys`.
#![allow(dead_code)]

use std::path::{Path, PathBuf};

use serde_json::json;

pub struct Tree {
    _dir: tempfile::TempDir,
    pub root: PathBuf,
    statvfs: serde_json::Map<String, serde_json::Value>,
}

impl Tree {
    pub fn new() -> Self {
        let dir = tempfile::Builder::new()
            .prefix("storage-root-")
            .tempdir()
            .expect("tempdir");
        let root = std::fs::canonicalize(dir.path()).expect("canonical");
        std::fs::write(root.join("CRABEYE-SIMULATED-STORAGE"), "test tree\n").expect("marker");
        for d in ["proc/self", "sys/block", "sys/class/block", "sys/dev/block", "sys/fs/btrfs", "dev/mapper", "dev/disk/by-uuid"] {
            std::fs::create_dir_all(root.join(d)).expect("mkdir");
        }
        Self {
            _dir: dir,
            root,
            statvfs: serde_json::Map::new(),
        }
    }

    pub fn path(&self, sys: &str) -> PathBuf {
        self.root.join(sys.trim_start_matches('/'))
    }

    pub fn file(&self, sys: &str, content: &str) {
        let p = self.path(sys);
        std::fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
        std::fs::write(p, content).expect("write");
    }

    pub fn link(&self, sys: &str, target: &str) {
        let p = self.path(sys);
        std::fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
        let _ = std::fs::remove_file(&p);
        std::os::unix::fs::symlink(target, p).expect("symlink");
    }

    pub fn mountinfo(&self, text: &str) {
        self.file("/proc/self/mountinfo", text);
    }

    pub fn diskstats(&self, text: &str) {
        self.file("/proc/diskstats", text);
    }

    fn dev_links(&self, name: &str, maj: u32, min: u32, devpath: &str) {
        // /sys/class/block/<n> -> ../../<devpath>, /sys/dev/block/M:m -> ../../<devpath>
        self.link(&format!("/sys/class/block/{name}"), &format!("../../{devpath}"));
        self.link(&format!("/sys/dev/block/{maj}:{min}"), &format!("../../{devpath}"));
    }

    /// A whole disk at `/sys/devices/<bus>/block/<name>` with a `device`
    /// link to its hardware directory (model/vendor there).
    #[allow(clippy::too_many_arguments)]
    pub fn disk(&self, name: &str, maj: u32, min: u32, sectors: u64, model: Option<&str>, vendor: Option<&str>, rotational: bool) {
        let devpath = format!("devices/pci0000:00/{name}-ctl/block/{name}");
        let base = format!("/sys/{devpath}");
        self.file(&format!("{base}/dev"), &format!("{maj}:{min}\n"));
        self.file(&format!("{base}/size"), &format!("{sectors}\n"));
        self.file(&format!("{base}/removable"), "0\n");
        self.file(&format!("{base}/queue/rotational"), if rotational { "1\n" } else { "0\n" });
        self.file(&format!("{base}/queue/logical_block_size"), "512\n");
        let hw = format!("/sys/devices/pci0000:00/{name}-ctl/hw");
        std::fs::create_dir_all(self.path(&hw)).expect("hw");
        if let Some(m) = model {
            self.file(&format!("{hw}/model"), &format!("{m}   \n"));
        }
        if let Some(v) = vendor {
            self.file(&format!("{hw}/vendor"), &format!("{v}    \n"));
        }
        self.link(&format!("{base}/device"), "../../hw");
        self.link(&format!("/sys/block/{name}"), &format!("../{devpath}"));
        self.dev_links(name, maj, min, &devpath);
    }

    /// A partition directory inside its disk's directory.
    pub fn partition(&self, disk: &str, name: &str, maj: u32, min: u32, sectors: u64) {
        let devpath = format!("devices/pci0000:00/{disk}-ctl/block/{disk}/{name}");
        let base = format!("/sys/{devpath}");
        self.file(&format!("{base}/dev"), &format!("{maj}:{min}\n"));
        self.file(&format!("{base}/size"), &format!("{sectors}\n"));
        self.file(&format!("{base}/partition"), "1\n");
        self.dev_links(name, maj, min, &devpath);
    }

    /// A virtual block device (`dm-N`, `mdN`, `loopN`) with members in `slaves/`.
    pub fn virtual_dev(&self, name: &str, maj: u32, min: u32, sectors: u64, dm: Option<(&str, &str)>, slaves: &[&str]) {
        let devpath = format!("devices/virtual/block/{name}");
        let base = format!("/sys/{devpath}");
        self.file(&format!("{base}/dev"), &format!("{maj}:{min}\n"));
        self.file(&format!("{base}/size"), &format!("{sectors}\n"));
        if let Some((dm_name, uuid)) = dm {
            self.file(&format!("{base}/dm/name"), &format!("{dm_name}\n"));
            self.file(&format!("{base}/dm/uuid"), &format!("{uuid}\n"));
            self.link(&format!("/dev/mapper/{dm_name}"), &format!("../{name}"));
        }
        std::fs::create_dir_all(self.path(&format!("{base}/slaves"))).expect("slaves");
        for s in slaves {
            self.link(&format!("{base}/slaves/{s}"), &format!("../../../../../class/block/{s}"));
        }
        self.link(&format!("/sys/block/{name}"), &format!("../{devpath}"));
        self.dev_links(name, maj, min, &devpath);
    }

    pub fn btrfs(&self, fsid: &str, label: &str, devices: &[&str]) {
        let base = format!("/sys/fs/btrfs/{fsid}");
        self.file(&format!("{base}/label"), &format!("{label}\n"));
        std::fs::create_dir_all(self.path(&format!("{base}/devices"))).expect("devices");
        for d in devices {
            self.link(&format!("{base}/devices/{d}"), &format!("../../../../class/block/{d}"));
        }
        std::fs::create_dir_all(self.path("/sys/fs/btrfs/features")).expect("features");
    }

    pub fn by_uuid(&self, uuid: &str, dev: &str) {
        self.link(&format!("/dev/disk/by-uuid/{uuid}"), &format!("../../{dev}"));
    }

    /// `statvfs.json` entry (counts in 4096-byte fragments).
    pub fn usage(&mut self, mount_point: &str, blocks: u64, bfree: u64, bavail: u64, files: u64, ffree: u64) {
        self.statvfs.insert(
            mount_point.into(),
            json!({ "frsize": 4096, "blocks": blocks, "bfree": bfree, "bavail": bavail, "files": files, "ffree": ffree }),
        );
        self.file("/statvfs.json", &serde_json::Value::Object(self.statvfs.clone()).to_string());
    }

    pub fn root(&self) -> &Path {
        &self.root
    }
}

/// The Omarchy laptop: Btrfs on LUKS2 on nvme0n1p2 with four subvolume
/// mounts and a bind mount of a directory inside `/@home`, vfat `/boot` on
/// nvme0n1p1, plus the usual pseudo mounts.
pub fn omarchy() -> Tree {
    let mut t = Tree::new();
    t.disk("nvme0n1", 259, 0, 2_000_409_264, Some("Samsung SSD 990 PRO 1TB"), None, false);
    t.partition("nvme0n1", "nvme0n1p1", 259, 1, 2_097_152);
    t.partition("nvme0n1", "nvme0n1p2", 259, 2, 1_998_310_000);
    t.virtual_dev("dm-0", 254, 0, 1_998_277_232, Some(("root", "CRYPT-LUKS2-6a1e0c43b55d4c51a3ed1fd0e1f9d2a7-root")), &["nvme0n1p2"]);
    t.btrfs("2f6c41a4-8a7e-4f4e-9c2c-2a1a3b6c7d8e", "omarchy", &["dm-0"]);
    t.by_uuid("2f6c41a4-8a7e-4f4e-9c2c-2a1a3b6c7d8e", "dm-0");
    t.by_uuid("7C1A-2B3D", "nvme0n1p1");
    t.disk("loop0", 7, 0, 0, None, None, false);
    t.mountinfo(concat!(
        "22 1 0:21 / /proc rw,nosuid,nodev,noexec,relatime shared:5 - proc proc rw\n",
        "23 1 0:22 / /sys rw,nosuid,nodev,noexec,relatime shared:6 - sysfs sysfs rw\n",
        "24 1 0:5 / /dev rw,nosuid shared:2 - devtmpfs devtmpfs rw,size=8000000k\n",
        "25 1 0:26 /@ / rw,relatime shared:1 - btrfs /dev/mapper/root rw,compress=zstd:3,ssd,space_cache=v2,subvolid=256,subvol=/@\n",
        "26 25 0:26 /@home /home rw,relatime shared:30 - btrfs /dev/mapper/root rw,compress=zstd:3,ssd,space_cache=v2,subvolid=257,subvol=/@home\n",
        "27 25 0:26 /@log /var/log rw,relatime shared:31 - btrfs /dev/mapper/root rw,compress=zstd:3,ssd,space_cache=v2,subvolid=258,subvol=/@log\n",
        "28 25 0:26 /@pkg /var/cache/pacman/pkg rw,relatime shared:32 - btrfs /dev/mapper/root rw,compress=zstd:3,ssd,space_cache=v2,subvolid=259,subvol=/@pkg\n",
        "29 25 259:1 / /boot rw,relatime shared:33 - vfat /dev/nvme0n1p1 rw,fmask=0077,dmask=0077\n",
        "30 25 0:27 / /tmp rw,nosuid,nodev shared:12 - tmpfs tmpfs rw,size=16000000k\n",
        "31 23 0:28 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime shared:9 - cgroup2 cgroup2 rw,nsdelegate\n",
        "32 25 0:26 /@home/me/data /srv/my\\040data rw,relatime shared:34 - btrfs /dev/mapper/root rw,compress=zstd:3,ssd,space_cache=v2,subvolid=257,subvol=/@home\n",
        "33 25 0:40 / /var/lib/docker/overlay2/abc/merged rw,relatime - overlay overlay rw,lowerdir=/x,upperdir=/y,workdir=/z\n",
        "34 25 7:0 / /var/lib/snapd/snap/core/1 ro,nodev,relatime shared:40 - squashfs /dev/loop0 ro\n",
    ));
    t.usage("/", 244_000_000, 140_000_000, 139_000_000, 0, 0);
    t.usage("/boot", 261_627, 200_000, 200_000, 0, 0);
    t.diskstats(concat!(
        " 259       0 nvme0n1 1000 0 80000 0 500 0 40000 0 0 300 0 0 0 0 0 0 0\n",
        " 259       1 nvme0n1p1 10 0 800 0 5 0 400 0 0 3 0 0 0 0 0 0 0\n",
        " 259       2 nvme0n1p2 990 0 79200 0 495 0 39600 0 0 297 0 0 0 0 0 0 0\n",
        " 254       0 dm-0 990 0 79200 0 495 0 39600 0 0 297 0 0 0 0 0 0 0\n",
        "   7       0 loop0 5 0 40 0 0 0 0 0 0 1 0 0 0 0 0 0 0\n",
    ));
    t
}
