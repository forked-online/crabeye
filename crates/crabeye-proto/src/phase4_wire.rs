//! Phase 4 wire-shape and round-trip tests for the protocol additions
//! (kept out of `protocol.rs` so the Phase 2/3 files stay small to rebase).

use crate::capabilities::ModuleState;
use crate::docker::{ContainerId, ContainerState};
use crate::docker_reclaim::{
    DockerDfCategory, DockerDiskUsage, DockerPruneCandidate, DockerPruneReport, DockerPruneTarget,
};
use crate::protocol::{
    decode, encode, ActionReport, ActionRequest, ActionResult, ActionStatus, AgentMessage,
    AuditEntry, HubMessage, StackMember, UiClientMessage, UiServerMessage,
};
use crate::smart::{SmartDiskHealth, SmartState};
use crate::storage::{
    BindMount, BlockDeviceKind, BlockDeviceLink, ByteUsage, DeviceChain, DiskInfo, DiskIoRates,
    DiskIoSample, DiskTransport, FsClass, InodeUsage, StoragePool, StorageSnapshot, Subvolume,
    BTRFS_INODES_NA,
};
use crate::streams::StreamTopic;
use crate::{MIN_PROTOCOL_PHASE3, MIN_PROTOCOL_PHASE4};

fn round_trip<T>(msg: T)
where
    T: serde::Serialize + for<'de> serde::Deserialize<'de> + PartialEq + std::fmt::Debug,
{
    let text = encode(&msg).expect("encode");
    let back: T = decode(&text).expect("decode");
    assert_eq!(back, msg, "round trip changed the frame: {text}");
}

fn cid(n: u8) -> ContainerId {
    ContainerId::parse(&format!("{:x}", n).repeat(64)[..64]).expect("id")
}

fn link(name: &str, kind: BlockDeviceKind, major: u32, minor: u32) -> BlockDeviceLink {
    BlockDeviceLink {
        name: name.into(),
        kind,
        major,
        minor,
        size_bytes: Some(1_000_204_886_016),
        dm_name: None,
        label: None,
    }
}

/// The Omarchy laptop shape: one Btrfs on LUKS2 on nvme0n1p2, four subvolume
/// mounts and a bind mount, shown once.
fn btrfs_pool() -> StoragePool {
    let mut dm = link("dm-0", BlockDeviceKind::Crypt, 253, 0);
    dm.dm_name = Some("root".into());
    dm.label = Some("LUKS2".into());
    StoragePool {
        id: "btrfs:5c4b0a5e-9f7e-4bd1-8e0e-0d6c9a1b2c3d".into(),
        fstype: "btrfs".into(),
        source: "/dev/mapper/root".into(),
        class: FsClass::Block,
        uuid: Some("5c4b0a5e-9f7e-4bd1-8e0e-0d6c9a1b2c3d".into()),
        label: None,
        major: 0,
        minor: 26,
        mount_point: "/".into(),
        mount_points: vec![
            "/".into(),
            "/home".into(),
            "/var/cache/pacman/pkg".into(),
            "/var/log".into(),
            "/srv/my data".into(),
        ],
        subvolumes: vec![
            Subvolume {
                path: "/@".into(),
                id: Some(256),
                mount_points: vec!["/".into()],
            },
            Subvolume {
                path: "/@home".into(),
                id: Some(257),
                mount_points: vec!["/home".into()],
            },
            Subvolume {
                path: "/@pkg".into(),
                id: Some(258),
                mount_points: vec!["/var/cache/pacman/pkg".into()],
            },
            Subvolume {
                path: "/@log".into(),
                id: Some(259),
                mount_points: vec!["/var/log".into()],
            },
        ],
        bind_mounts: vec![BindMount {
            mount_point: "/srv/my data".into(),
            root: "/@home/me/data".into(),
            subvolume: Some("/@home".into()),
        }],
        read_only: false,
        bytes: Some(ByteUsage {
            total_bytes: 999_653_638_144,
            used_bytes: 412_316_860_416,
            available_bytes: 585_000_000_000,
            used_pct: 41.34,
        }),
        inodes: InodeUsage::NotApplicable {
            reason: BTRFS_INODES_NA.into(),
        },
        usage_detail: None,
        chains: vec![DeviceChain {
            links: vec![
                link("nvme0n1", BlockDeviceKind::Disk, 259, 0),
                link("nvme0n1p2", BlockDeviceKind::Partition, 259, 2),
                dm,
            ],
        }],
        disks: vec!["nvme0n1".into()],
        mounts_truncated: false,
    }
}

fn snapshot() -> StorageSnapshot {
    StorageSnapshot {
        ts_unix_ms: 1_766_620_800_000,
        state: ModuleState::Available,
        detail: None,
        pools: vec![btrfs_pool()],
        hidden_mounts: 31,
        pools_truncated: false,
        disks: vec![DiskInfo {
            name: "nvme0n1".into(),
            major: 259,
            minor: 0,
            transport: DiskTransport::Nvme,
            size_bytes: Some(1_000_204_886_016),
            model: Some("Samsung SSD 980 PRO 1TB".into()),
            vendor: None,
            rotational: Some(false),
            removable: false,
            logical_block_size: Some(512),
            virtual_disk: false,
            pools: vec!["btrfs:5c4b0a5e-9f7e-4bd1-8e0e-0d6c9a1b2c3d".into()],
            smart: Some(SmartDiskHealth::without_check(
                "nvme0n1",
                SmartState::Standby,
                "drive is asleep; not woken (-n standby)",
                1_766_620_790_000,
            )),
        }],
        smart_state: ModuleState::Available,
        smart_detail: None,
        docker: Some(DockerDiskUsage {
            ts_unix_ms: 1_766_620_780_000,
            state: ModuleState::Available,
            detail: None,
            images: DockerDfCategory {
                count: 12,
                active: 7,
                size_bytes: 6_000_000_000,
                reclaimable_bytes: 2_100_000_000,
            },
            containers: DockerDfCategory {
                count: 9,
                active: 7,
                size_bytes: 120_000_000,
                reclaimable_bytes: 40_000_000,
            },
            volumes: DockerDfCategory {
                count: 4,
                active: 3,
                size_bytes: 9_000_000_000,
                reclaimable_bytes: 300_000_000,
            },
            build_cache: DockerDfCategory::default(),
            dangling_images: 3,
            dangling_images_bytes: 800_000_000,
            stopped_containers: vec![
                DockerPruneCandidate {
                    id: cid(1),
                    name: "old-migration".into(),
                    image: "app:2024-01".into(),
                    state: ContainerState::Exited,
                    size_rw_bytes: Some(40_000_000),
                    protected_reason: None,
                },
                DockerPruneCandidate {
                    id: cid(2),
                    name: "crabeye-backup".into(),
                    image: "crabeye/backup:1".into(),
                    state: ContainerState::Exited,
                    size_rw_bytes: Some(1_000),
                    protected_reason: Some("protected container: 'crabeye-backup' matches crabeye-*".into()),
                },
            ],
            candidates_truncated: false,
        }),
    }
}

fn io_sample() -> DiskIoSample {
    DiskIoSample {
        ts_unix_ms: 1_766_620_802_000,
        interval_ms: 2000,
        disks: vec![DiskIoRates {
            name: "nvme0n1".into(),
            read_bytes_per_sec: 1_048_576.0,
            write_bytes_per_sec: 2_097_152.0,
            read_iops: 100.0,
            write_iops: 50.0,
            util_pct: 25.0,
            in_flight: 1,
        }],
    }
}

fn prune_all() -> ActionRequest {
    ActionRequest::DockerPrune {
        targets: DockerPruneTarget::ALL.to_vec(),
    }
}

fn prune_report() -> DockerPruneReport {
    DockerPruneReport {
        targets: DockerPruneTarget::ALL.to_vec(),
        removed_containers: vec![StackMember {
            id: cid(1),
            name: "old-migration".into(),
        }],
        skipped_protected: vec![StackMember {
            id: cid(2),
            name: "crabeye-backup".into(),
        }],
        containers_reclaimed_bytes: 40_000_000,
        images_deleted: 3,
        images_reclaimed_bytes: 800_000_000,
        ..Default::default()
    }
}

#[test]
fn docker_prune_wire_shape() {
    let text = encode(&prune_all()).expect("encode");
    assert_eq!(
        text,
        r#"{"kind":"DockerPrune","targets":["stopped_containers","dangling_images","build_cache"]}"#
    );
    round_trip(prune_all());
    round_trip(ActionRequest::DockerPrune {
        targets: vec![DockerPruneTarget::BuildCache],
    });
}

#[test]
fn hostile_prune_requests_do_not_decode() {
    for bad in [
        r#"{"kind":"DockerPrune","targets":[]}"#,
        r#"{"kind":"DockerPrune"}"#,
        r#"{"kind":"DockerPrune","targets":["volumes"]}"#,
        r#"{"kind":"DockerPrune","targets":["stopped_containers","volumes"]}"#,
        r#"{"kind":"DockerPrune","targets":["dangling_images","dangling_images"]}"#,
        r#"{"kind":"DockerPrune","targets":["unused_images"]}"#,
        r#"{"kind":"DockerPrune","targets":"build_cache"}"#,
    ] {
        assert!(decode::<ActionRequest>(bad).is_err(), "{bad} must not decode");
    }
}

#[test]
fn docker_prune_label_floor_and_lane() {
    assert_eq!(
        prune_all().action_type(),
        "DockerPrune(stopped_containers+dangling_images+build_cache)"
    );
    assert_eq!(
        ActionRequest::DockerPrune {
            targets: vec![DockerPruneTarget::BuildCache, DockerPruneTarget::StoppedContainers],
        }
        .action_type(),
        "DockerPrune(stopped_containers+build_cache)",
        "the label uses run order"
    );
    assert_eq!(prune_all().min_protocol(), MIN_PROTOCOL_PHASE4);
    assert!(
        !prune_all().is_security(),
        "a prune is a Docker action: it travels in ExecuteAction, not ExecuteSecurityAction"
    );
}

#[test]
fn phase3_actions_are_still_security_actions() {
    use crate::fail2ban::JailName;
    use crate::firewall::ChangeId;
    let jail = JailName::parse("sshd").expect("jail");
    let id = ChangeId::parse("c-1").expect("id");
    for a in [
        ActionRequest::UnbanIp {
            jail: jail.clone(),
            ip: "203.0.113.7".parse().expect("ip"),
        },
        ActionRequest::BanIp {
            jail,
            ip: "203.0.113.7".parse().expect("ip"),
        },
        ActionRequest::ConfirmFirewallChange { change_id: id.clone() },
        ActionRequest::RollbackFirewallChange { change_id: id },
    ] {
        assert!(a.is_security(), "{a:?}");
        assert_eq!(a.min_protocol(), MIN_PROTOCOL_PHASE3, "{a:?}");
    }
}

#[test]
fn storage_topic_shape_and_floor() {
    assert_eq!(encode(&StreamTopic::Storage).expect("encode"), r#"{"kind":"Storage"}"#);
    assert_eq!(StreamTopic::Storage.min_protocol(), MIN_PROTOCOL_PHASE4);
    assert_eq!(StreamTopic::Security.min_protocol(), MIN_PROTOCOL_PHASE3);
    round_trip(UiClientMessage::Subscribe {
        node_id: "n1".into(),
        topic: StreamTopic::Storage,
    });
}

#[test]
fn storage_frames_round_trip() {
    round_trip(AgentMessage::StorageSnapshot(Box::new(snapshot())));
    round_trip(AgentMessage::DiskIo(io_sample()));
    round_trip(UiServerMessage::StorageSnapshot {
        node_id: "n1".into(),
        snapshot: Box::new(snapshot()),
    });
    round_trip(UiServerMessage::DiskIo {
        node_id: "n1".into(),
        sample: io_sample(),
    });
    let text = encode(&AgentMessage::DiskIo(io_sample())).expect("encode");
    assert!(text.starts_with(r#"{"type":"DiskIo","data":{"ts_unix_ms":"#), "{text}");
    let text = encode(&AgentMessage::StorageSnapshot(Box::new(snapshot()))).expect("encode");
    assert!(text.starts_with(r#"{"type":"StorageSnapshot","data":{"ts_unix_ms":"#), "{text}");
    assert!(text.contains(r#""inodes":{"kind":"NotApplicable","reason":"Btrfs allocates"#), "{text}");
    assert!(text.contains(r#""kind":"Crypt""#), "{text}");
}

#[test]
fn refresh_smart_frames() {
    assert_eq!(encode(&HubMessage::RefreshSmart).expect("encode"), r#"{"type":"RefreshSmart"}"#);
    round_trip(HubMessage::RefreshSmart);
    let ui = UiClientMessage::RefreshSmart { node_id: "n1".into() };
    assert_eq!(
        encode(&ui).expect("encode"),
        r#"{"type":"RefreshSmart","data":{"node_id":"n1"}}"#
    );
    round_trip(ui);
}

#[test]
fn prune_reports_ride_the_verdict_and_the_audit_row() {
    let result = ActionResult {
        action_id: "a1".into(),
        status: ActionStatus::Succeeded,
        message: prune_report().summary(),
        finished_at_ms: 1_766_620_900_000,
        report: Some(ActionReport::DockerPrune(prune_report())),
    };
    let text = encode(&AgentMessage::ActionResult(result.clone())).expect("encode");
    assert!(text.contains(r#""report":{"kind":"DockerPrune","targets":["stopped_containers""#), "{text}");
    round_trip(AgentMessage::ActionResult(result));
    round_trip(AuditEntry {
        id: "a1".into(),
        created_at_ms: 1,
        finished_at_ms: Some(2),
        actor: "ui".into(),
        node_id: "n1".into(),
        action_type: prune_all().action_type(),
        target: prune_all(),
        reason: "free disk space".into(),
        status: ActionStatus::Succeeded,
        result_message: Some("reclaimed".into()),
        report: Some(ActionReport::DockerPrune(prune_report())),
    });
}

#[test]
fn phase3_frames_keep_their_shape() {
    // Adding Phase 4 variants must not change how existing frames encode.
    assert_eq!(encode(&StreamTopic::Security).expect("encode"), r#"{"kind":"Security"}"#);
    let sub = UiClientMessage::Subscribe {
        node_id: "n1".into(),
        topic: StreamTopic::Docker,
    };
    assert_eq!(
        encode(&sub).expect("encode"),
        r#"{"type":"Subscribe","data":{"node_id":"n1","topic":{"kind":"Docker"}}}"#
    );
}
