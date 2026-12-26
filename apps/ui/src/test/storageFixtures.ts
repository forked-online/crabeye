import type { DiskIoSample } from "../types/generated/DiskIoSample";
import type { StorageSnapshot } from "../types/generated/StorageSnapshot";

/** Captured from `demo.sh --showcase` (vps-showcase), times rebased to STORAGE_NOW. */
export const STORAGE_NOW = 1798247179000;

const SHOWCASE: StorageSnapshot = {
 "ts_unix_ms": 1798247179000,
 "state": "Available",
 "detail": null,
 "pools": [
  {
   "id": "btrfs:6b1d8f3e-2c4a-4e57-9a10-5c3f7e2d9b41",
   "fstype": "btrfs",
   "source": "/dev/mapper/root",
   "class": "Block",
   "uuid": "6b1d8f3e-2c4a-4e57-9a10-5c3f7e2d9b41",
   "label": "showcase",
   "major": 0,
   "minor": 26,
   "mount_point": "/",
   "mount_points": [
    "/",
    "/home",
    "/var/cache/pacman/pkg",
    "/var/log"
   ],
   "subvolumes": [
    {
     "path": "/@",
     "id": 256,
     "mount_points": [
      "/"
     ]
    },
    {
     "path": "/@home",
     "id": 257,
     "mount_points": [
      "/home"
     ]
    },
    {
     "path": "/@log",
     "id": 258,
     "mount_points": [
      "/var/log"
     ]
    },
    {
     "path": "/@pkg",
     "id": 259,
     "mount_points": [
      "/var/cache/pacman/pkg"
     ]
    }
   ],
   "bind_mounts": [
    {
     "mount_point": "/srv/my data",
     "root": "/@home/me/data",
     "subvolume": "/@home"
    }
   ],
   "read_only": false,
   "bytes": {
    "total_bytes": 999424000000,
    "used_bytes": 409600000000,
    "available_bytes": 587776000000,
    "used_pct": 41.06776
   },
   "inodes": {
    "kind": "NotApplicable",
    "reason": "Btrfs allocates inodes dynamically: there is no inode limit to run out of"
   },
   "usage_detail": null,
   "chains": [
    {
     "links": [
      {
       "name": "nvme0n1",
       "kind": "Disk",
       "major": 259,
       "minor": 0,
       "size_bytes": 1000204886016,
       "dm_name": null,
       "label": "Samsung SSD 980 PRO 1TB"
      },
      {
       "name": "nvme0n1p2",
       "kind": "Partition",
       "major": 259,
       "minor": 2,
       "size_bytes": 999666688000,
       "dm_name": null,
       "label": null
      },
      {
       "name": "dm-0",
       "kind": "Crypt",
       "major": 253,
       "minor": 0,
       "size_bytes": 999649910784,
       "dm_name": "root",
       "label": "LUKS2"
      }
     ]
    }
   ],
   "disks": [
    "nvme0n1"
   ],
   "mounts_truncated": false
  },
  {
   "id": "uuid:a7f3c2e1-5b4d-4c6e-8f9a-0b1c2d3e4f50",
   "fstype": "xfs",
   "source": "/dev/sdb1",
   "class": "Block",
   "uuid": "a7f3c2e1-5b4d-4c6e-8f9a-0b1c2d3e4f50",
   "label": null,
   "major": 8,
   "minor": 17,
   "mount_point": "/archive",
   "mount_points": [
    "/archive"
   ],
   "subvolumes": [],
   "bind_mounts": [],
   "read_only": false,
   "bytes": {
    "total_bytes": 1998848000000,
    "used_bytes": 1220608000000,
    "available_bytes": 778240000000,
    "used_pct": 61.065575
   },
   "inodes": {
    "kind": "Known",
    "total": 976000000,
    "used": 6000000,
    "free": 970000000,
    "used_pct": 0.6147541
   },
   "usage_detail": null,
   "chains": [
    {
     "links": [
      {
       "name": "sdb",
       "kind": "Disk",
       "major": 8,
       "minor": 16,
       "size_bytes": 2000398934016,
       "dm_name": null,
       "label": "WDC WD20EARX-00PASB0"
      },
      {
       "name": "sdb1",
       "kind": "Partition",
       "major": 8,
       "minor": 17,
       "size_bytes": 2000384000000,
       "dm_name": null,
       "label": null
      }
     ]
    }
   ],
   "disks": [
    "sdb"
   ],
   "mounts_truncated": false
  },
  {
   "id": "uuid:2b7e151c-28ae-4d2b-a6b7-15881a3c4f09",
   "fstype": "ext4",
   "source": "/dev/vda1",
   "class": "Block",
   "uuid": "2b7e151c-28ae-4d2b-a6b7-15881a3c4f09",
   "label": null,
   "major": 254,
   "minor": 1,
   "mount_point": "/boot",
   "mount_points": [
    "/boot"
   ],
   "subvolumes": [],
   "bind_mounts": [],
   "read_only": false,
   "bytes": {
    "total_bytes": 1073741824,
    "used_bytes": 336461824,
    "available_bytes": 679936000,
    "used_pct": 33.10336
   },
   "inodes": {
    "kind": "Known",
    "total": 65536,
    "used": 336,
    "free": 65200,
    "used_pct": 0.5126953
   },
   "usage_detail": null,
   "chains": [
    {
     "links": [
      {
       "name": "vda",
       "kind": "Disk",
       "major": 254,
       "minor": 0,
       "size_bytes": 1073741824,
       "dm_name": null,
       "label": null
      },
      {
       "name": "vda1",
       "kind": "Partition",
       "major": 254,
       "minor": 1,
       "size_bytes": 1072693248,
       "dm_name": null,
       "label": null
      }
     ]
    }
   ],
   "disks": [
    "vda"
   ],
   "mounts_truncated": false
  },
  {
   "id": "uuid:5e2d4c6b-7a8f-4e1d-9c0b-1a2f3e4d5c6b",
   "fstype": "ext4",
   "source": "/dev/sdc1",
   "class": "Block",
   "uuid": "5e2d4c6b-7a8f-4e1d-9c0b-1a2f3e4d5c6b",
   "label": null,
   "major": 8,
   "minor": 33,
   "mount_point": "/cold",
   "mount_points": [
    "/cold"
   ],
   "subvolumes": [],
   "bind_mounts": [],
   "read_only": false,
   "bytes": {
    "total_bytes": 3997696000000,
    "used_bytes": 802816000000,
    "available_bytes": 2994176000000,
    "used_pct": 21.143473
   },
   "inodes": {
    "kind": "Known",
    "total": 244000000,
    "used": 1000000,
    "free": 243000000,
    "used_pct": 0.40983605
   },
   "usage_detail": null,
   "chains": [
    {
     "links": [
      {
       "name": "sdc",
       "kind": "Disk",
       "major": 8,
       "minor": 32,
       "size_bytes": 4000787030016,
       "dm_name": null,
       "label": "ST4000VN008-2DR166"
      },
      {
       "name": "sdc1",
       "kind": "Partition",
       "major": 8,
       "minor": 33,
       "size_bytes": 4000768000000,
       "dm_name": null,
       "label": null
      }
     ]
    }
   ],
   "disks": [
    "sdc"
   ],
   "mounts_truncated": false
  },
  {
   "id": "uuid:1c9e1b5a-8d0e-4f62-9b0a-3e7d4c2b1a90",
   "fstype": "ext4",
   "source": "/dev/sda1",
   "class": "Block",
   "uuid": "1c9e1b5a-8d0e-4f62-9b0a-3e7d4c2b1a90",
   "label": null,
   "major": 8,
   "minor": 1,
   "mount_point": "/data",
   "mount_points": [
    "/data"
   ],
   "subvolumes": [],
   "bind_mounts": [],
   "read_only": false,
   "bytes": {
    "total_bytes": 8001536000000,
    "used_bytes": 6854656000000,
    "available_bytes": 1024000000000,
    "used_pct": 87.00286
   },
   "inodes": {
    "kind": "Known",
    "total": 488374272,
    "used": 454374272,
    "free": 34000000,
    "used_pct": 93.038124
   },
   "usage_detail": null,
   "chains": [
    {
     "links": [
      {
       "name": "sda",
       "kind": "Disk",
       "major": 8,
       "minor": 0,
       "size_bytes": 8001563222016,
       "dm_name": null,
       "label": "ST8000DM004-2CX188"
      },
      {
       "name": "sda1",
       "kind": "Partition",
       "major": 8,
       "minor": 1,
       "size_bytes": 8001536000000,
       "dm_name": null,
       "label": null
      }
     ]
    }
   ],
   "disks": [
    "sda"
   ],
   "mounts_truncated": false
  }
 ],
 "hidden_mounts": 7,
 "pools_truncated": false,
 "disks": [
  {
   "name": "nvme0n1",
   "major": 259,
   "minor": 0,
   "transport": "Nvme",
   "size_bytes": 1000204886016,
   "model": "Samsung SSD 980 PRO 1TB",
   "vendor": null,
   "rotational": false,
   "removable": false,
   "logical_block_size": 512,
   "virtual_disk": false,
   "pools": [
    "btrfs:6b1d8f3e-2c4a-4e57-9a10-5c3f7e2d9b41"
   ],
   "smart": {
    "device": "nvme0n1",
    "state": "Healthy",
    "protocol": "Nvme",
    "model": "Samsung SSD 980 PRO 1TB",
    "serial": "S5GXNX0T123456",
    "firmware": "5B2QGXA7",
    "capacity_bytes": 1000204886016,
    "smart_passed": true,
    "attributes": {
     "temperature_c": 41,
     "power_on_hours": 5321,
     "power_cycles": 812,
     "reallocated_sectors": null,
     "pending_sectors": null,
     "offline_uncorrectable": null,
     "nvme_percentage_used": 3,
     "nvme_available_spare_pct": 100,
     "nvme_available_spare_threshold_pct": 10,
     "nvme_media_errors": 0,
     "nvme_critical_warning": 0,
     "nvme_unsafe_shutdowns": 41,
     "scsi_grown_defects": null
    },
    "reasons": [],
    "exit_status": 0,
    "checked_at_unix_ms": 1798247178956,
    "detail": null
   }
  },
  {
   "name": "sda",
   "major": 8,
   "minor": 0,
   "transport": "Sata",
   "size_bytes": 8001563222016,
   "model": "ST8000DM004-2CX188",
   "vendor": "ATA",
   "rotational": true,
   "removable": false,
   "logical_block_size": 512,
   "virtual_disk": false,
   "pools": [
    "uuid:1c9e1b5a-8d0e-4f62-9b0a-3e7d4c2b1a90"
   ],
   "smart": {
    "device": "sda",
    "state": "Warning",
    "protocol": "Ata",
    "model": "ST8000DM004",
    "serial": null,
    "firmware": null,
    "capacity_bytes": null,
    "smart_passed": true,
    "attributes": {
     "temperature_c": 62,
     "power_on_hours": 100,
     "power_cycles": null,
     "reallocated_sectors": 0,
     "pending_sectors": null,
     "offline_uncorrectable": null,
     "nvme_percentage_used": null,
     "nvme_available_spare_pct": null,
     "nvme_available_spare_threshold_pct": null,
     "nvme_media_errors": null,
     "nvme_critical_warning": null,
     "nvme_unsafe_shutdowns": null,
     "scsi_grown_defects": null
    },
    "reasons": [
     "attribute Airflow_Temperature_Cel (190) was at or below its threshold in the past",
     "an attribute crossed its threshold in the past",
     "temperature 62 °C (warning at 60 °C)"
    ],
    "exit_status": 32,
    "checked_at_unix_ms": 1798247178969,
    "detail": null
   }
  },
  {
   "name": "sdb",
   "major": 8,
   "minor": 16,
   "transport": "Sata",
   "size_bytes": 2000398934016,
   "model": "WDC WD20EARX-00PASB0",
   "vendor": "ATA",
   "rotational": true,
   "removable": false,
   "logical_block_size": 512,
   "virtual_disk": false,
   "pools": [
    "uuid:a7f3c2e1-5b4d-4c6e-8f9a-0b1c2d3e4f50"
   ],
   "smart": {
    "device": "sdb",
    "state": "Failing",
    "protocol": "Ata",
    "model": "WDC WD20EARX-00PASB0",
    "serial": "WD-WMAZA1234567",
    "firmware": "51.0AB51",
    "capacity_bytes": 2000398934016,
    "smart_passed": false,
    "attributes": {
     "temperature_c": 39,
     "power_on_hours": 81234,
     "power_cycles": null,
     "reallocated_sectors": 2896,
     "pending_sectors": 44,
     "offline_uncorrectable": 12,
     "nvme_percentage_used": null,
     "nvme_available_spare_pct": null,
     "nvme_available_spare_threshold_pct": null,
     "nvme_media_errors": null,
     "nvme_critical_warning": null,
     "nvme_unsafe_shutdowns": null,
     "scsi_grown_defects": null
    },
    "reasons": [
     "smartctl reports the disk is FAILING",
     "overall health self-assessment FAILED",
     "a prefail attribute is at or below its threshold now",
     "attribute Reallocated_Sector_Ct (5) is at or below its threshold now",
     "2896 reallocated sectors",
     "44 pending sectors",
     "12 offline uncorrectable sectors"
    ],
    "exit_status": 24,
    "checked_at_unix_ms": 1798247178983,
    "detail": null
   }
  },
  {
   "name": "sdc",
   "major": 8,
   "minor": 32,
   "transport": "Sata",
   "size_bytes": 4000787030016,
   "model": "ST4000VN008-2DR166",
   "vendor": "ATA",
   "rotational": true,
   "removable": false,
   "logical_block_size": 512,
   "virtual_disk": false,
   "pools": [
    "uuid:5e2d4c6b-7a8f-4e1d-9c0b-1a2f3e4d5c6b"
   ],
   "smart": {
    "device": "sdc",
    "state": "Standby",
    "protocol": "Ata",
    "model": null,
    "serial": null,
    "firmware": null,
    "capacity_bytes": null,
    "smart_passed": null,
    "attributes": {
     "temperature_c": null,
     "power_on_hours": null,
     "power_cycles": null,
     "reallocated_sectors": null,
     "pending_sectors": null,
     "offline_uncorrectable": null,
     "nvme_percentage_used": null,
     "nvme_available_spare_pct": null,
     "nvme_available_spare_threshold_pct": null,
     "nvme_media_errors": null,
     "nvme_critical_warning": null,
     "nvme_unsafe_shutdowns": null,
     "scsi_grown_defects": null
    },
    "reasons": [],
    "exit_status": 2,
    "checked_at_unix_ms": 1798247178996,
    "detail": "drive is asleep; not woken (-n standby), checked again later"
   }
  },
  {
   "name": "vda",
   "major": 254,
   "minor": 0,
   "transport": "Virtio",
   "size_bytes": 1073741824,
   "model": null,
   "vendor": "0x1af4",
   "rotational": false,
   "removable": false,
   "logical_block_size": 512,
   "virtual_disk": true,
   "pools": [
    "uuid:2b7e151c-28ae-4d2b-a6b7-15881a3c4f09"
   ],
   "smart": {
    "device": "vda",
    "state": "UnsupportedVirtual",
    "protocol": "Unknown",
    "model": null,
    "serial": null,
    "firmware": null,
    "capacity_bytes": null,
    "smart_passed": null,
    "attributes": {
     "temperature_c": null,
     "power_on_hours": null,
     "power_cycles": null,
     "reallocated_sectors": null,
     "pending_sectors": null,
     "offline_uncorrectable": null,
     "nvme_percentage_used": null,
     "nvme_available_spare_pct": null,
     "nvme_available_spare_threshold_pct": null,
     "nvme_media_errors": null,
     "nvme_critical_warning": null,
     "nvme_unsafe_shutdowns": null,
     "scsi_grown_defects": null
    },
    "reasons": [],
    "exit_status": null,
    "checked_at_unix_ms": 1798247179001,
    "detail": "virtio disk: no SMART passthrough"
   }
  }
 ],
 "smart_state": "Available",
 "smart_detail": null,
 "docker": {
  "ts_unix_ms": 1798247178942,
  "state": "Available",
  "detail": null,
  "images": {
   "count": 13,
   "active": 11,
   "size_bytes": 3967811584,
   "reclaimable_bytes": 644874240
  },
  "containers": {
   "count": 12,
   "active": 8,
   "size_bytes": 824180736,
   "reclaimable_bytes": 723517440
  },
  "volumes": {
   "count": 3,
   "active": 2,
   "size_bytes": 5038407680,
   "reclaimable_bytes": 686817280
  },
  "build_cache": {
   "count": 3,
   "active": 1,
   "size_bytes": 571473920,
   "reclaimable_bytes": 432013312
  },
  "dangling_images": 2,
  "dangling_images_bytes": 644874240,
  "stopped_containers": [
   {
    "id": "d3fffa69cfe566713585e676c2d9c0907331220c0b2758921cfbde61418d0b62",
    "name": "crabeye-backup",
    "image": "ghcr.io/forked-online/crabeye-backup:0.1.0",
    "state": "exited",
    "size_rw_bytes": 63963136,
    "protected_reason": "protected container: 'crabeye-backup' matches crabeye-* (Crabeye's own containers)"
   },
   {
    "id": "943848e20292a2ba018c601d6724a3dc57b6711725db2a15011afce16497d1d1",
    "name": "db-snapshot",
    "image": "postgres:16.4",
    "state": "exited",
    "size_rw_bytes": 454033408,
    "protected_reason": "protected container: label crabeye.protected=true"
   },
   {
    "id": "9228f0b5f65c91c09cbd2b202b2a9fd483f04b658fa5175519d5e6fb5de3044d",
    "name": "old-migration",
    "image": "registry.example.net/app-migrate:2024-11",
    "state": "exited",
    "size_rw_bytes": 192937984,
    "protected_reason": null
   },
   {
    "id": "370a32037e18410a925bd58cf52c3beb427b7de47a8dbeaebe8ab18b82692767",
    "name": "restic-backup",
    "image": "restic/restic:0.17.3",
    "state": "exited",
    "size_rw_bytes": 12582912,
    "protected_reason": null
   }
  ],
  "candidates_truncated": false
 }
};

const SHOWCASE_IO: DiskIoSample = {
 "ts_unix_ms": 1798247183000,
 "interval_ms": 2001,
 "disks": [
  {
   "name": "nvme0n1",
   "read_bytes_per_sec": 42986506.74662669,
   "write_bytes_per_sec": 14738230.884557722,
   "read_iops": 503.7481259370315,
   "write_iops": 215.8920539730135,
   "util_pct": 38.38081,
   "in_flight": 2
  },
  {
   "name": "sda",
   "read_bytes_per_sec": 4912743.628185907,
   "write_bytes_per_sec": 1228185.9070464768,
   "read_iops": 47.976011994003,
   "write_iops": 11.99400299850075,
   "util_pct": 14.392803,
   "in_flight": 0
  },
  {
   "name": "sdb",
   "read_bytes_per_sec": 245637.18140929536,
   "write_bytes_per_sec": 98254.87256371816,
   "read_iops": 5.997001499250375,
   "write_iops": 2.4987506246876565,
   "util_pct": 5.9970016,
   "in_flight": 0
  },
  {
   "name": "sdc",
   "read_bytes_per_sec": 0,
   "write_bytes_per_sec": 0,
   "read_iops": 0,
   "write_iops": 0,
   "util_pct": 0,
   "in_flight": 0
  },
  {
   "name": "vda",
   "read_bytes_per_sec": 368455.77211394307,
   "write_bytes_per_sec": 736911.5442278861,
   "read_iops": 3.99800099950025,
   "write_iops": 7.496251874062969,
   "util_pct": 2.3988006,
   "in_flight": 0
  }
 ]
};

/** A deep copy of the showcase snapshot with `over` applied. */
export function storageSnapshot(over: Partial<StorageSnapshot> = {}): StorageSnapshot {
  return { ...(structuredClone(SHOWCASE) as StorageSnapshot), ...over };
}

export function diskIo(over: Partial<DiskIoSample> = {}): DiskIoSample {
  return { ...(structuredClone(SHOWCASE_IO) as DiskIoSample), ...over };
}

/** The showcase prune's report (old-migration and restic-backup removed, protected ones kept). */
export function pruneReport(over: Partial<import("../types/generated/DockerPruneReport").DockerPruneReport> = {}): import("../types/generated/DockerPruneReport").DockerPruneReport {
  return {
    targets: ["stopped_containers", "dangling_images", "build_cache"],
    removed_containers: [
      { id: "9228f0b5f65c91c09cbd2b202b2a9fd483f04b658fa5175519d5e6fb5de3044d", name: "old-migration" },
      { id: "370a32037e18410a925bd58cf52c3beb427b7de47a8dbeaebe8ab18b82692767", name: "restic-backup" },
    ],
    skipped_protected: [
      { id: "d3fffa69cfe566713585e676c2d9c0907331220c0b2758921cfbde61418d0b62", name: "crabeye-backup" },
      { id: "943848e20292a2ba018c601d6724a3dc57b6711725db2a15011afce16497d1d1", name: "db-snapshot" },
    ],
    skipped_not_stopped: [],
    failed: [],
    containers_reclaimed_bytes: 205_520_896,
    images_deleted: 2,
    images_reclaimed_bytes: 644_874_240,
    build_cache_records_deleted: 2,
    build_cache_reclaimed_bytes: 432_013_312,
    target_errors: [],
    ...over,
  };
}
