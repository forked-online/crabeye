//! Shared wire protocol, domain models, Linux capability decoder, and risk classifier.
//!
//! This crate is the single source of truth for the agent, the hub and (via
//! `ts-rs`, exported to `apps/ui/src/types/generated/`) the React UI.

pub mod capabilities;
pub mod docker;
pub mod docker_reclaim;
pub mod exposure;
pub mod fail2ban;
pub mod firewall;
pub mod process;
pub mod protocol;
pub mod sec_helper;
pub mod security;
pub mod smart;
pub mod storage;
pub mod streams;
pub mod systemd;
pub mod vitals;

#[cfg(test)]
mod phase3_wire;
#[cfg(test)]
mod phase4_wire;

pub use capabilities::{ModuleState, NodeCapabilities};
pub use docker::{
    classify_binding, container_protection_reason, is_protected_container, ComposeProjectName,
    ComposeStack, ContainerId, ContainerPort, ContainerState, ContainerStats,
    DockerContainerAction, DockerContainerInfo, DockerSnapshot, DockerStackRestart,
    COMPOSE_PROJECT_LABEL, COMPOSE_PROJECT_MAX_LEN, COMPOSE_SERVICE_LABEL,
    PROTECTED_CONTAINER_LABEL, CONTAINER_NAME_MAX_LEN, validate_container_name,
};
pub use process::{
    classify_exposure, classify_risk_tier, decode_caps, is_protected_name, is_protected_process, CgroupOwner, Exposure,
    ListeningPort, ProcessInfo, Proto, RiskInputs, RiskTier, SeccompMode, SocketVisibility,
    CAP_NAMES, HIGH_PRIVILEGE_CAPS, PROTECTED_DAEMONS,
};
pub use protocol::{
    decode, encode, ActionReport, ActionRequest, ActionResult, ActionStatus, ActionSubmission,
    AgentMessage, AuditEntry, DecodeError, HubMessage, NodeSummary, Signal, StackMember,
    StackMemberFailure, StackRestartReport, UiClientMessage, UiServerMessage, WsTicket,
    WS_TICKET_TTL_MS,
};
pub use streams::{
    truncate_log_text, LogBatch, LogLine, LogSource, LogStream, StreamTopic,
    LOG_BATCH_INTERVAL_MS, LOG_BATCH_MAX_BYTES, LOG_INITIAL_TAIL_LINES, LOG_LINE_MAX_BYTES,
    LOG_RING_MAX_BYTES, LOG_RING_MAX_LINES, CONTAINER_STOPPED_NOTICE, LOG_STREAM_REATTACH_NOTICE,
};
pub use systemd::{
    blocked_unit_actions, is_actionable_unit_type, is_protected_unit, name_action_refusal,
    name_protection_reason, power_state_reason, unit_action_refusal, unit_protection_reason,
    NameError, SystemdScopeStatus, SystemdUnitAction, SystemdUnitInfo, SystemdUnitsSnapshot,
    UnitActiveState, UnitName, UnitRef, UnitScope, ACTIONABLE_UNIT_TYPES, ALL_UNIT_ACTIONS,
    CONTAINER_RUNTIME_UNIT_STEMS,
    MAX_UNITS_PER_SNAPSHOT, POWER_STATE_UNIT_PREFIXES, POWER_STATE_UNIT_STEMS,
    PROTECTED_UNIT_PREFIXES, PROTECTED_UNIT_STEMS, UNIT_NAME_MAX_LEN, UNIT_TYPE_SUFFIXES,
};
pub use exposure::{
    classify_listener, effective_exposure, listeners, ExposureClass, ExposureEntry,
    ExposureListener, ExposureSubject, DOCKER_PROXY_NAME, MAX_EXPOSURE_ENTRIES,
};
pub use fail2ban::{
    whitelist_add_refusal, whitelist_remove_refusal, BanTimeSource, BannedIp, Fail2banJail,
    Fail2banSnapshot, JailName, WhitelistEntry, WhitelistScope, FAIL2BAN_DB_PATH,
    JAIL_NAME_MAX_LEN, MANAGED_WHITELIST_PATH, MAX_BANS_PER_JAIL, MAX_JAILS,
    MAX_WHITELIST_ENTRIES, WHITELIST_MIN_PREFIX_V4, WHITELIST_MIN_PREFIX_V6,
};
pub use firewall::{
    blocking_rule_refusal, firewall_change_refusal, ChangeId, FirewallBackend, FirewallChain,
    FirewallChange, FirewallChangeOutcome, FirewallChangeResolution, FirewallPolicy,
    FirewallRule, FirewallRuleSpec, FirewallStatus, InterfaceName, IpFamily,
    PendingFirewallChange, PortRange, RuleAction, RuleProto, SshPortSource, DEFAULT_SSH_PORT,
    FIREWALL_CONFIRM_TIMEOUT_MS, FIREWALL_PENDING_RESYNC_MS, LOOPBACK_INTERFACE,
    NFT_MANAGED_FAMILY, NFT_MANAGED_TABLE, TAILSCALE_INTERFACE, UFW_MANAGED_COMMENT_PREFIX,
};
pub use security::{
    canonical_ip, cidr_protection_reason, ip_protection_reason, is_private_ip, is_tailnet_ip,
    Cidr, ProtectedIps, SecuritySnapshot, ValueError, MAX_PROTECTED_IPS, PRIVATE_RANGES,
    PROTECTED_RANGES, SECURITY_SNAPSHOT_INTERVAL_MS, TAILNET_RANGES,
};
pub use vitals::{HostInfo, HostVitals, VitalsSample};
pub use docker_reclaim::{
    human_bytes, validate_prune_targets, DockerDfCategory, DockerDiskUsage, DockerPruneCandidate,
    DockerPruneReport, DockerPruneTarget, PruneTargetError, PruneTargetsError,
    DOCKER_DF_INTERVAL_MS, DOCKER_PRUNE_WAIT_MS, MAX_PRUNE_CANDIDATES,
};
pub use smart::{
    is_virtual_disk_model, smart_health_from_smartctl, smartctl_args, SmartAttributes,
    SmartDevice, SmartDeviceError, SmartDiskHealth, SmartProtocol, SmartState,
    SMARTCTL_PATH, SMART_CACHE_TTL_MS, SMART_REFRESH_MIN_INTERVAL_MS,
};
pub use storage::{
    byte_usage, classify_fs, disk_io_rates, disk_transport_from_name, dm_kind_from_uuid,
    inode_usage, is_io_disk, BindMount, BlockDeviceKind, BlockDeviceLink, ByteUsage,
    DeviceChain, DiskCounters, DiskInfo, DiskIoRates, DiskIoSample, DiskTransport, FsClass,
    InodeUsage, StoragePool, StorageSnapshot, Subvolume, DISKSTATS_SECTOR_BYTES,
    DISK_IO_INTERVAL_MS, NETWORK_FS_TYPES, PSEUDO_FS_TYPES, STORAGE_SNAPSHOT_INTERVAL_MS,
};

/// Hard cap on inbound/outbound WebSocket frame size (4 MiB).
pub const MAX_WS_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Protocol version advertised during Agent <-> Hub handshake.
/// 1: Phase 1 (vitals, processes, `SignalProcess`).
/// 2: Phase 2 (`SetStream` topics, unit/container/stack actions).
/// 3: Phase 3 (Fail2ban/firewall actions with `protected_ips`, the `Security`
///    topic, `FirewallPending`/`FirewallResolved`/`FirewallResolvedAck`).
/// 4: Phase 4 (the `Storage` topic with `StorageSnapshot`/`DiskIo`,
///    `RefreshSmart`, the `DockerPrune` action).
pub const PROTOCOL_VERSION: u32 = 4;

/// Lowest agent `protocol_version` the hub may send `SetStream` or a Phase 2
/// `ExecuteAction` to. An older agent cannot decode them and would drop the
/// session, so the hub audits such an action as failed without dispatching it.
pub const MIN_PROTOCOL_PHASE2: u32 = 2;

/// Lowest agent `protocol_version` the hub may send a Phase 3 action, the
/// `Security` topic or `FirewallResolvedAck` to (see [`ActionRequest::min_protocol`]
/// and [`StreamTopic::min_protocol`]).
pub const MIN_PROTOCOL_PHASE3: u32 = 3;

/// Lowest agent `protocol_version` the hub may send the `Storage` topic,
/// `RefreshSmart` or a `DockerPrune` action to.
pub const MIN_PROTOCOL_PHASE4: u32 = 4;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_cap_is_four_mib() {
        assert_eq!(MAX_WS_FRAME_BYTES, 4_194_304);
        assert_eq!(PROTOCOL_VERSION, 4);
    }

    #[test]
    fn this_build_speaks_phase4() {
        assert_eq!(MIN_PROTOCOL_PHASE2, 2);
        assert_eq!(MIN_PROTOCOL_PHASE3, 3);
        assert_eq!(MIN_PROTOCOL_PHASE4, 4);
        assert_eq!(PROTOCOL_VERSION, MIN_PROTOCOL_PHASE4);
    }
}
