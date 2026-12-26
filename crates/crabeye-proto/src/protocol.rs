//! WebSocket wire frames (Agent <-> Hub, UI <-> Hub) and the audited action model.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use std::net::IpAddr;

use crate::capabilities::NodeCapabilities;
use crate::docker::{
    ContainerId, ContainerStats, DockerContainerAction, DockerSnapshot, DockerStackRestart,
};
use crate::docker_reclaim::{DockerPruneReport, DockerPruneTarget};
use crate::fail2ban::{JailName, WhitelistScope};
use crate::firewall::{ChangeId, FirewallChange, FirewallChangeResolution, PendingFirewallChange};
use crate::process::{ProcessInfo, SocketVisibility};
use crate::security::{Cidr, ProtectedIps, SecuritySnapshot};
use crate::storage::{DiskIoSample, StorageSnapshot};
use crate::streams::{LogBatch, StreamTopic};
use crate::systemd::{SystemdUnitAction, SystemdUnitsSnapshot, UnitRef};
use crate::vitals::{HostInfo, HostVitals};

/// Signals the Phase 1 action pipeline may deliver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub enum Signal {
    #[serde(rename = "SIGTERM")]
    SigTerm,
    #[serde(rename = "SIGKILL")]
    SigKill,
}

/// Extensible action request (Phases 3–4 add Fail2ban, firewall, ...).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "kind")]
#[ts(export)]
pub enum ActionRequest {
    SignalProcess {
        pid: u32,
        start_time_ticks: u64,
        signal: Signal,
    },
    /// Start/stop/restart/reload one unit through its scope's systemd Manager.
    SystemdUnit {
        unit: UnitRef,
        action: SystemdUnitAction,
    },
    /// Start/stop/restart one container. `name` is the name the UI showed: the
    /// agent refuses when the container's current name differs.
    DockerContainer {
        id: ContainerId,
        /// Validated at decode: Docker's name charset, at most 255 characters,
        /// an optional leading '/'.
        #[serde(deserialize_with = "crate::docker::de_container_name")]
        name: String,
        action: DockerContainerAction,
    },
    /// Restart a Compose stack's non-protected containers, one at a time.
    DockerStackRestart(DockerStackRestart),
    /// Phase 3: lift one Fail2ban ban (`fail2ban-client set <jail> unbanip <ip>`).
    UnbanIp { jail: JailName, ip: IpAddr },
    /// Phase 3: ban one address in a jail. Refused for loopback, the tailnet,
    /// the hub and the operators (hub, agent and helper all check).
    BanIp { jail: JailName, ip: IpAddr },
    /// Phase 3: add a block to the managed whitelist file and apply it live.
    AddWhitelist { scope: WhitelistScope, cidr: Cidr },
    /// Phase 3: remove a block from the managed whitelist file and live.
    RemoveWhitelist { scope: WhitelistScope, cidr: Cidr },
    /// Phase 3: apply a firewall edit under the 60 s dead-man's switch. The
    /// agent answers `pending` with an `ActionReport::FirewallPending`; the
    /// row is finalized by the later `FirewallResolved` frame.
    FirewallChange { change: FirewallChange },
    /// Phase 3: keep a pending firewall change ("Confirm connectivity").
    ConfirmFirewallChange { change_id: ChangeId },
    /// Phase 3: restore the snapshot of a pending change now ("Rollback now").
    RollbackFirewallChange { change_id: ChangeId },
    /// Phase 4: reclaim Docker disk space. Validated at decode: at least one
    /// target, none twice. The agent runs them in [`DockerPruneTarget::ALL`]
    /// order, never touches volumes and keeps protected containers; the
    /// verdict carries an [`ActionReport::DockerPrune`].
    DockerPrune {
        #[serde(deserialize_with = "crate::docker_reclaim::de_prune_targets")]
        targets: Vec<DockerPruneTarget>,
    },
}

impl ActionRequest {
    /// Stable action type label stored in `audit_log.action_type`.
    pub fn action_type(&self) -> String {
        match self {
            ActionRequest::SignalProcess { signal, .. } => match signal {
                Signal::SigTerm => "SignalProcess(SIGTERM)".to_string(),
                Signal::SigKill => "SignalProcess(SIGKILL)".to_string(),
            },
            ActionRequest::SystemdUnit { action, .. } => {
                format!("SystemdUnit({})", action.as_str())
            }
            ActionRequest::DockerContainer { action, .. } => {
                format!("DockerContainer({})", action.as_str())
            }
            ActionRequest::DockerStackRestart(_) => "DockerStackRestart".to_string(),
            ActionRequest::DockerPrune { targets } => {
                // Decode validated the list; label in run order.
                let ordered = crate::docker_reclaim::validate_prune_targets(targets)
                    .unwrap_or_else(|_| targets.clone());
                let names = ordered.iter().map(|t| t.as_str()).collect::<Vec<_>>().join("+");
                format!("DockerPrune({names})")
            }
            other => phase3_action_type(other),
        }
    }

    /// Lowest agent protocol that can run this request; the hub audits an
    /// action for an older agent as failed without dispatching it.
    pub fn min_protocol(&self) -> u32 {
        match self {
            ActionRequest::SignalProcess { .. } => 1,
            ActionRequest::SystemdUnit { .. }
            | ActionRequest::DockerContainer { .. }
            | ActionRequest::DockerStackRestart(_) => crate::MIN_PROTOCOL_PHASE2,
            ActionRequest::DockerPrune { .. } => crate::MIN_PROTOCOL_PHASE4,
            ActionRequest::UnbanIp { .. }
            | ActionRequest::BanIp { .. }
            | ActionRequest::AddWhitelist { .. }
            | ActionRequest::RemoveWhitelist { .. }
            | ActionRequest::FirewallChange { .. }
            | ActionRequest::ConfirmFirewallChange { .. }
            | ActionRequest::RollbackFirewallChange { .. } => crate::MIN_PROTOCOL_PHASE3,
        }
    }

    /// Fail2ban and firewall actions (they carry `protected_ips` and run
    /// through `crabeye-sec-helper`). An explicit list: later phases' actions
    /// are not security actions just because their protocol floor is higher.
    pub fn is_security(&self) -> bool {
        matches!(
            self,
            ActionRequest::UnbanIp { .. }
                | ActionRequest::BanIp { .. }
                | ActionRequest::AddWhitelist { .. }
                | ActionRequest::RemoveWhitelist { .. }
                | ActionRequest::FirewallChange { .. }
                | ActionRequest::ConfirmFirewallChange { .. }
                | ActionRequest::RollbackFirewallChange { .. }
        )
    }
}

fn phase3_action_type(request: &ActionRequest) -> String {
    match request {
        ActionRequest::UnbanIp { .. } => "Fail2ban(unban)".to_string(),
        ActionRequest::BanIp { .. } => "Fail2ban(ban)".to_string(),
        ActionRequest::AddWhitelist { .. } => "Fail2ban(whitelist-add)".to_string(),
        ActionRequest::RemoveWhitelist { .. } => "Fail2ban(whitelist-remove)".to_string(),
        ActionRequest::FirewallChange { change } => format!("Firewall({})", change.label()),
        ActionRequest::ConfirmFirewallChange { .. } => "Firewall(confirm)".to_string(),
        ActionRequest::RollbackFirewallChange { .. } => "Firewall(rollback)".to_string(),
        _ => "Unknown".to_string(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "lowercase")]
#[ts(export)]
pub enum ActionStatus {
    Pending,
    Succeeded,
    Denied,
    Failed,
    /// Phase 3: a firewall change whose snapshot was restored (no confirmation
    /// in time, "Rollback now", hub lost, agent restart).
    #[serde(rename = "rolled_back")]
    RolledBack,
}

impl ActionStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            ActionStatus::Pending => "pending",
            ActionStatus::Succeeded => "succeeded",
            ActionStatus::Denied => "denied",
            ActionStatus::Failed => "failed",
            ActionStatus::RolledBack => "rolled_back",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "pending" => Some(ActionStatus::Pending),
            "succeeded" => Some(ActionStatus::Succeeded),
            "denied" => Some(ActionStatus::Denied),
            "failed" => Some(ActionStatus::Failed),
            "rolled_back" => Some(ActionStatus::RolledBack),
            _ => None,
        }
    }
}

/// One container named in a stack restart report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct StackMember {
    pub id: ContainerId,
    pub name: String,
}

/// A member whose restart failed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct StackMemberFailure {
    pub id: ContainerId,
    pub name: String,
    pub error: String,
}

/// What a `DockerStackRestart` did to each member.
///
/// Status rule: nothing failed and at least one restarted -> `succeeded`;
/// any failure -> `failed`; every member protected (none eligible) -> `denied`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct StackRestartReport {
    pub project: String,
    pub restarted: Vec<StackMember>,
    pub skipped_protected: Vec<StackMember>,
    pub failed: Vec<StackMemberFailure>,
}

impl StackRestartReport {
    /// The verdict the status rule above gives.
    pub fn status(&self) -> ActionStatus {
        if !self.failed.is_empty() {
            ActionStatus::Failed
        } else if !self.restarted.is_empty() {
            ActionStatus::Succeeded
        } else if !self.skipped_protected.is_empty() {
            ActionStatus::Denied
        } else {
            ActionStatus::Failed
        }
    }

    /// One-line audit text naming every member, e.g.
    /// `restarted 2 of 3 in stack 'demo' (web-1, worker-1); skipped protected: crabeye-agent-1`.
    pub fn summary(&self) -> String {
        let total = self.restarted.len() + self.skipped_protected.len() + self.failed.len();
        if total == 0 {
            return format!("stack '{}' has no containers", self.project);
        }
        let names = |members: &[StackMember]| {
            members
                .iter()
                .map(|m| m.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        };
        let mut text = format!(
            "restarted {} of {total} in stack '{}'",
            self.restarted.len(),
            self.project
        );
        if !self.restarted.is_empty() {
            text.push_str(&format!(" ({})", names(&self.restarted)));
        }
        if !self.skipped_protected.is_empty() {
            text.push_str(&format!(
                "; skipped protected: {}",
                names(&self.skipped_protected)
            ));
        }
        if !self.failed.is_empty() {
            let failed = self
                .failed
                .iter()
                .map(|f| format!("{} ({})", f.name, f.error))
                .collect::<Vec<_>>()
                .join(", ");
            text.push_str(&format!("; failed: {failed}"));
        }
        text
    }
}

/// Structured detail attached to a verdict (audit keeps it too).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "kind")]
#[ts(export)]
pub enum ActionReport {
    StackRestart(StackRestartReport),
    /// Phase 3: the change is applied and waits for confirmation (the agent's
    /// `pending` verdict for a `FirewallChange`, kept on the audit row).
    FirewallPending(PendingFirewallChange),
    /// Phase 3: how a firewall change ended (on the change's row).
    FirewallResolution(FirewallChangeResolution),
    /// Phase 4: what a `DockerPrune` removed, kept and reclaimed.
    DockerPrune(DockerPruneReport),
}

/// Agent's verdict on one `ExecuteAction`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct ActionResult {
    pub action_id: String,
    pub status: ActionStatus,
    pub message: String,
    pub finished_at_ms: i64,
    /// Absent on the wire when `None` (Phase 1 agents never send it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub report: Option<ActionReport>,
}

/// One row of the Hub's `audit_log`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct AuditEntry {
    pub id: String,
    pub created_at_ms: i64,
    pub finished_at_ms: Option<i64>,
    pub actor: String,
    pub node_id: String,
    pub action_type: String,
    pub target: ActionRequest,
    pub reason: String,
    pub status: ActionStatus,
    pub result_message: Option<String>,
    /// The verdict's structured detail (stack restarts), when there is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub report: Option<ActionReport>,
}

/// Agent -> Hub frames.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[serde(tag = "type", content = "data")]
#[ts(export)]
pub enum AgentMessage {
    Hello {
        agent_version: String,
        protocol_version: u32,
        host_info: HostInfo,
        capabilities: NodeCapabilities,
    },
    Heartbeat {
        ts_unix_ms: i64,
    },
    Vitals(HostVitals),
    ProcessSnapshot {
        ts_unix_ms: i64,
        socket_visibility: SocketVisibility,
        processes: Vec<ProcessInfo>,
    },
    ActionResult(ActionResult),
    /// A module came or went after `Hello` (Docker started, a user bus appeared).
    CapabilitiesChanged {
        capabilities: NodeCapabilities,
    },
    /// Topic `SystemdUnits`: full list on start, after change signals (debounced) and on resync.
    SystemdUnits(SystemdUnitsSnapshot),
    /// Topic `Docker`: full state on start, after Docker events (debounced) and on resync.
    DockerSnapshot(DockerSnapshot),
    /// Topic `Logs`.
    LogBatch(LogBatch),
    /// Topic `ContainerStats`.
    ContainerStats(ContainerStats),
    /// A started topic stopped on its own (journalctl exited, EACCES, container gone).
    /// The agent does not retry until the hub re-enables the topic.
    StreamError {
        topic: StreamTopic,
        message: String,
    },
    /// Phase 3, topic `Security` (boxed: it is by far the largest frame).
    SecuritySnapshot(Box<SecuritySnapshot>),
    /// Phase 3: a firewall change is pending; sent when applied, every
    /// [`crate::FIREWALL_PENDING_RESYNC_MS`] while pending and after a reconnect
    /// (not topic-gated: every UI shows the countdown).
    FirewallPending(PendingFirewallChange),
    /// Phase 3: a pending change ended. Re-sent after every reconnect until the
    /// hub answers `FirewallResolvedAck`.
    FirewallResolved(FirewallChangeResolution),
    /// Phase 4, topic `Storage`: pools, disks with cached SMART, Docker df
    /// (boxed: a large frame).
    StorageSnapshot(Box<StorageSnapshot>),
    /// Phase 4, topic `Storage`: live disk I/O rates.
    DiskIo(DiskIoSample),
}

/// Hub -> Agent frames.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "type", content = "data")]
#[ts(export)]
pub enum HubMessage {
    Welcome {
        node_id: String,
        vitals_interval_ms: u64,
    },
    SetProcessStream {
        enabled: bool,
        interval_ms: u64,
    },
    ExecuteAction {
        action_id: String,
        request: ActionRequest,
    },
    /// Phase 3: a Fail2ban or firewall action ([`ActionRequest::is_security`]),
    /// with the hub's and the operators' addresses for the ban/deny guards.
    /// Sent only to agents with `protocol_version >=` [`crate::MIN_PROTOCOL_PHASE3`];
    /// security actions never travel in `ExecuteAction`.
    ExecuteSecurityAction {
        action_id: String,
        request: ActionRequest,
        protected_ips: ProtectedIps,
    },
    /// Start (first UI subscriber) or stop (last one left) one on-demand topic.
    /// Sent only to agents whose `Hello` had `protocol_version >=`
    /// [`crate::MIN_PROTOCOL_PHASE2`], so a Phase 1 agent never receives it.
    SetStream {
        topic: StreamTopic,
        enabled: bool,
    },
    /// Phase 3: the hub stored a `FirewallResolved`; the agent forgets it.
    /// Sent only to agents with `protocol_version >=` [`crate::MIN_PROTOCOL_PHASE3`].
    FirewallResolvedAck { change_id: ChangeId },
    /// Phase 4: "Check now" on the Storage tab. The agent re-runs smartctl for
    /// each disk whose cached result is at least
    /// [`crate::smart::SMART_REFRESH_MIN_INTERVAL_MS`] old, then sends a fresh
    /// `StorageSnapshot`. Sent only to agents with `protocol_version >=`
    /// [`crate::MIN_PROTOCOL_PHASE4`] whose Storage topic is on.
    RefreshSmart,
}

/// Fleet row (REST `GET /api/nodes` and UI live push).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct NodeSummary {
    pub id: String,
    pub name: String,
    pub online: bool,
    pub last_seen_ms: Option<i64>,
    pub host_info: Option<HostInfo>,
    pub capabilities: Option<NodeCapabilities>,
    pub latest_vitals: Option<HostVitals>,
}

/// UI -> Hub frames on `/ws/ui`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "type", content = "data")]
#[ts(export)]
pub enum UiClientMessage {
    /// Phase 1: the node's process stream.
    SubscribeNode { node_id: String },
    UnsubscribeNode { node_id: String },
    /// Phase 2: one refcounted topic on a node.
    Subscribe { node_id: String, topic: StreamTopic },
    Unsubscribe { node_id: String, topic: StreamTopic },
    /// Phase 4: ask a node to re-check SMART now (see `HubMessage::RefreshSmart`).
    RefreshSmart { node_id: String },
}

/// Hub -> UI frames on `/ws/ui`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[serde(tag = "type", content = "data")]
#[ts(export)]
pub enum UiServerMessage {
    Fleet {
        nodes: Vec<NodeSummary>,
    },
    ProcessSnapshot {
        node_id: String,
        ts_unix_ms: i64,
        socket_visibility: SocketVisibility,
        processes: Vec<ProcessInfo>,
    },
    Audit(AuditEntry),
    SystemdUnits {
        node_id: String,
        snapshot: SystemdUnitsSnapshot,
    },
    DockerSnapshot {
        node_id: String,
        snapshot: DockerSnapshot,
    },
    LogBatch {
        node_id: String,
        batch: LogBatch,
    },
    ContainerStats {
        node_id: String,
        stats: ContainerStats,
    },
    StreamError {
        node_id: String,
        topic: StreamTopic,
        message: String,
    },
    /// Sent on a fleet tick when the fleet cannot be read (database fault), so
    /// a UI socket hears from a live hub at least every tick (2 s); the UI
    /// marks the hub "not responding" after 8 s without any frame.
    Heartbeat { ts_unix_ms: i64 },
    /// Phase 3, topic `Security`.
    SecuritySnapshot {
        node_id: String,
        snapshot: SecuritySnapshot,
    },
    /// Phase 3: countdown for a pending firewall change (to every UI socket;
    /// the hub rewrites `remaining_ms` when it replays a cached one).
    FirewallPending {
        node_id: String,
        pending: PendingFirewallChange,
    },
    /// Phase 3: a pending firewall change ended (the countdown bar closes).
    FirewallResolved {
        node_id: String,
        resolution: FirewallChangeResolution,
    },
    /// Phase 4, topic `Storage` (cached per node, replayed to a late subscriber).
    StorageSnapshot {
        node_id: String,
        snapshot: Box<StorageSnapshot>,
    },
    /// Phase 4, topic `Storage`: live disk I/O.
    DiskIo {
        node_id: String,
        sample: DiskIoSample,
    },
}

/// How long a `/ws/ui` ticket stays valid.
pub const WS_TICKET_TTL_MS: u64 = 30_000;

/// Reply of `POST /api/ws-ticket` (UI bearer token required). Open
/// `/ws/ui?ticket=<ticket>` within `expires_in_ms`; it works once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct WsTicket {
    pub ticket: String,
    pub expires_in_ms: u64,
}

/// Body of `POST /api/nodes/:id/actions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct ActionSubmission {
    pub request: ActionRequest,
    pub reason: String,
}

/// Encode any frame as JSON text.
pub fn encode<T: Serialize>(msg: &T) -> Result<String, serde_json::Error> {
    serde_json::to_string(msg)
}

/// Decode a JSON text frame, rejecting anything over [`crate::MAX_WS_FRAME_BYTES`].
pub fn decode<T: for<'de> Deserialize<'de>>(text: &str) -> Result<T, DecodeError> {
    if text.len() > crate::MAX_WS_FRAME_BYTES {
        return Err(DecodeError::TooLarge { len: text.len() });
    }
    serde_json::from_str(text).map_err(DecodeError::Json)
}

#[derive(Debug)]
pub enum DecodeError {
    TooLarge { len: usize },
    Json(serde_json::Error),
}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DecodeError::TooLarge { len } => {
                write!(f, "frame of {len} bytes exceeds the 4 MiB cap")
            }
            DecodeError::Json(e) => write!(f, "invalid frame: {e}"),
        }
    }
}

impl std::error::Error for DecodeError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capabilities::ModuleState;
    use crate::process::{CgroupOwner, Exposure, ListeningPort, Proto, RiskTier, SeccompMode};

    fn host_info() -> HostInfo {
        HostInfo {
            hostname: "agent-hub".into(),
            os_name: "Omarchy Linux".into(),
            kernel: "7.2.5-3-omarchy".into(),
            arch: "x86_64".into(),
            tailscale_ip: Some("100.85.184.35".into()),
            cpu_count: 8,
        }
    }

    fn vitals() -> HostVitals {
        HostVitals {
            ts_unix_ms: 1_766_620_800_000,
            cpu_pct: 12.5,
            load_1m: 0.42,
            load_5m: 0.38,
            load_15m: 0.31,
            mem_used_bytes: 3 * 1024 * 1024 * 1024,
            mem_total_bytes: 16 * 1024 * 1024 * 1024,
            swap_used_bytes: 0,
            swap_total_bytes: 8 * 1024 * 1024 * 1024,
            uptime_secs: 86_400,
        }
    }

    fn process() -> ProcessInfo {
        ProcessInfo {
            pid: 812,
            ppid: 1,
            start_time_ticks: 940,
            name: "sshd".into(),
            cmdline: vec!["sshd:".into(), "/usr/sbin/sshd".into(), "-D".into()],
            state: "S".into(),
            ruid: 0,
            euid: 0,
            rgid: 0,
            egid: 0,
            user: "root".into(),
            group: "root".into(),
            cgroup_owner: CgroupOwner::Systemd("sshd.service".into()),
            cpu_percent: 0.1,
            rss_bytes: 9 * 1024 * 1024,
            threads: 1,
            cap_eff_mask: 0x0000_01ff_ffff_ffff,
            cap_prm_mask: 0x0000_01ff_ffff_ffff,
            cap_eff: vec!["CAP_CHOWN".into()],
            no_new_privs: false,
            seccomp: SeccompMode::Filter,
            socket_visibility: crate::process::SocketVisibility::Full,
            listening_ports: vec![ListeningPort {
                proto: Proto::Tcp,
                bind_addr: "0.0.0.0".into(),
                port: 22,
                exposure: Exposure::Public,
            }],
            risk_tier: RiskTier::PublicRoot,
            protected: true,
        }
    }

    fn round_trip<T>(msg: T)
    where
        T: Serialize + for<'de> Deserialize<'de> + PartialEq + std::fmt::Debug,
    {
        let text = encode(&msg).expect("encode");
        let back: T = decode(&text).expect("decode");
        assert_eq!(back, msg, "round trip changed the frame: {text}");
    }

    #[test]
    fn agent_messages_round_trip() {
        round_trip(AgentMessage::Hello {
            agent_version: "0.1.0".into(),
            protocol_version: crate::PROTOCOL_VERSION,
            host_info: host_info(),
            capabilities: NodeCapabilities::phase1(ModuleState::Restricted),
        });
        round_trip(AgentMessage::Heartbeat { ts_unix_ms: 42 });
        round_trip(AgentMessage::Vitals(vitals()));
        round_trip(AgentMessage::ProcessSnapshot {
            ts_unix_ms: 7,
            socket_visibility: SocketVisibility::Restricted,
            processes: vec![process()],
        });
        round_trip(AgentMessage::ActionResult(ActionResult {
            action_id: "a-1".into(),
            status: ActionStatus::Denied,
            message: "blocked: protected daemon 'sshd'".into(),
            finished_at_ms: 99,
            report: None,
        }));
    }

    #[test]
    fn hub_messages_round_trip() {
        round_trip(HubMessage::Welcome {
            node_id: "n-1".into(),
            vitals_interval_ms: 2000,
        });
        round_trip(HubMessage::SetProcessStream {
            enabled: true,
            interval_ms: 2000,
        });
        round_trip(HubMessage::ExecuteAction {
            action_id: "a-2".into(),
            request: ActionRequest::SignalProcess {
                pid: 4242,
                start_time_ticks: 123_456,
                signal: Signal::SigKill,
            },
        });
    }

    #[test]
    fn ui_messages_round_trip() {
        round_trip(UiClientMessage::SubscribeNode {
            node_id: "n".into(),
        });
        round_trip(UiClientMessage::UnsubscribeNode {
            node_id: "n".into(),
        });
        round_trip(UiServerMessage::Fleet {
            nodes: vec![NodeSummary {
                id: "n".into(),
                name: "local-demo".into(),
                online: true,
                last_seen_ms: Some(1),
                host_info: Some(host_info()),
                capabilities: Some(NodeCapabilities::phase1(ModuleState::Available)),
                latest_vitals: Some(vitals()),
            }],
        });
        round_trip(UiServerMessage::Audit(AuditEntry {
            id: "a".into(),
            created_at_ms: 1,
            finished_at_ms: None,
            actor: "ui-token:demo-ui".into(),
            node_id: "n".into(),
            action_type: "SignalProcess(SIGTERM)".into(),
            target: ActionRequest::SignalProcess {
                pid: 1,
                start_time_ticks: 1,
                signal: Signal::SigTerm,
            },
            reason: "test".into(),
            status: ActionStatus::Pending,
            result_message: None,
            report: None,
        }));
    }

    #[test]
    fn wire_shape_is_stable() {
        let text = encode(&HubMessage::ExecuteAction {
            action_id: "x".into(),
            request: ActionRequest::SignalProcess {
                pid: 5,
                start_time_ticks: 6,
                signal: Signal::SigTerm,
            },
        })
        .expect("encode");
        assert_eq!(
            text,
            r#"{"type":"ExecuteAction","data":{"action_id":"x","request":{"kind":"SignalProcess","pid":5,"start_time_ticks":6,"signal":"SIGTERM"}}}"#
        );
        let status = encode(&ActionStatus::Succeeded).expect("encode");
        assert_eq!(status, r#""succeeded""#);
    }

    #[test]
    fn decode_rejects_oversized_frames() {
        let big = format!("\"{}\"", "a".repeat(crate::MAX_WS_FRAME_BYTES));
        match decode::<String>(&big) {
            Err(DecodeError::TooLarge { len }) => assert!(len > crate::MAX_WS_FRAME_BYTES),
            other => panic!("expected TooLarge, got {other:?}"),
        }
    }

    #[test]
    fn decode_rejects_unknown_frame_types() {
        assert!(matches!(
            decode::<HubMessage>(r#"{"type":"RunShell","data":{"cmd":"rm -rf /"}}"#),
            Err(DecodeError::Json(_))
        ));
    }

    #[test]
    fn action_status_text_round_trip() {
        for s in [
            ActionStatus::Pending,
            ActionStatus::Succeeded,
            ActionStatus::Denied,
            ActionStatus::Failed,
        ] {
            assert_eq!(ActionStatus::parse(s.as_str()), Some(s));
        }
        assert_eq!(ActionStatus::parse("bogus"), None);
    }

    // ---- Phase 2 ----------------------------------------------------------

    use crate::docker::{ComposeProjectName, ContainerState, DockerContainerInfo};
    use crate::streams::{LogLine, LogSource, LogStream};
    use crate::systemd::{SystemdScopeStatus, UnitName, UnitScope};

    const CID: &str = "4f1c2b3a4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8";

    fn cid() -> ContainerId {
        ContainerId::parse(CID).expect("id")
    }

    fn nginx() -> UnitRef {
        UnitRef {
            scope: UnitScope::System,
            name: UnitName::parse("nginx.service").expect("valid"),
        }
    }

    fn member(name: &str) -> StackMember {
        StackMember {
            id: cid(),
            name: name.into(),
        }
    }

    fn report(restarted: &[&str], skipped: &[&str], failed: &[&str]) -> StackRestartReport {
        StackRestartReport {
            project: "demo".into(),
            restarted: restarted.iter().map(|n| member(n)).collect(),
            skipped_protected: skipped.iter().map(|n| member(n)).collect(),
            failed: failed
                .iter()
                .map(|n| StackMemberFailure {
                    id: cid(),
                    name: (*n).into(),
                    error: "409 conflict".into(),
                })
                .collect(),
        }
    }

    #[test]
    fn phase2_action_wire_shapes() {
        let unit = ActionRequest::SystemdUnit {
            unit: UnitRef {
                scope: UnitScope::User { uid: 1000 },
                name: UnitName::parse("orca.service").expect("valid"),
            },
            action: SystemdUnitAction::Restart,
        };
        assert_eq!(
            encode(&unit).expect("encode"),
            r#"{"kind":"SystemdUnit","unit":{"scope":{"kind":"User","uid":1000},"name":"orca.service"},"action":"restart"}"#
        );
        let stack = ActionRequest::DockerStackRestart(DockerStackRestart {
            project: ComposeProjectName::parse("demo").expect("valid"),
        });
        assert_eq!(
            encode(&stack).expect("encode"),
            r#"{"kind":"DockerStackRestart","project":"demo"}"#
        );
        let ctr = ActionRequest::DockerContainer {
            id: cid(),
            name: "demo-web-1".into(),
            action: DockerContainerAction::Stop,
        };
        assert_eq!(
            encode(&ctr).expect("encode"),
            format!(r#"{{"kind":"DockerContainer","id":"{CID}","name":"demo-web-1","action":"stop"}}"#)
        );
        for r in [unit, stack, ctr] {
            round_trip(r);
        }
    }

    #[test]
    fn container_action_names_are_validated_at_decode() {
        // G2B-L3 (round 3): the name the UI showed is bounded and in Docker's
        // name charset (an optional leading '/', as the Engine reports names).
        let req = |name: &str| {
            format!(r#"{{"kind":"DockerContainer","id":"{CID}","name":{},"action":"stop"}}"#, serde_json::to_string(name).expect("json"))
        };
        for good in ["blog-web-1", "/blog-web-1", "a", "web_1.prod", "A9"] {
            let r: Result<ActionRequest, _> = serde_json::from_str(&req(good));
            assert!(r.is_ok(), "{good}: {r:?}");
        }
        let long = "a".repeat(256);
        let max = "b".repeat(255);
        assert!(serde_json::from_str::<ActionRequest>(&req(&max)).is_ok());
        assert!(serde_json::from_str::<ActionRequest>(&req(&format!("/{max}"))).is_ok());
        for bad in ["", "/", "-web", ".web", "_web", "web 1", "web;rm", "we/b", "//web", "wéb", "web\n", long.as_str()] {
            let r: Result<ActionRequest, _> = serde_json::from_str(&req(bad));
            assert!(r.is_err(), "{bad:?} must not decode");
        }
    }

    #[test]
    fn phase2_action_types() {
        assert_eq!(
            ActionRequest::SystemdUnit {
                unit: nginx(),
                action: SystemdUnitAction::Reload
            }
            .action_type(),
            "SystemdUnit(reload)"
        );
        assert_eq!(
            ActionRequest::DockerContainer {
                id: cid(),
                name: "w".into(),
                action: DockerContainerAction::Restart
            }
            .action_type(),
            "DockerContainer(restart)"
        );
        assert_eq!(
            ActionRequest::DockerStackRestart(DockerStackRestart {
                project: ComposeProjectName::parse("demo").expect("valid")
            })
            .action_type(),
            "DockerStackRestart"
        );
    }

    #[test]
    fn requests_with_invalid_targets_do_not_decode() {
        for bad in [
            r#"{"kind":"SystemdUnit","unit":{"scope":{"kind":"System"},"name":"$(reboot).service"},"action":"stop"}"#,
            r#"{"kind":"SystemdUnit","unit":{"scope":{"kind":"System"},"name":"-H.service"},"action":"stop"}"#,
            r#"{"kind":"SystemdUnit","unit":{"scope":{"kind":"System"},"name":"nginx.service"},"action":"mask"}"#,
            r#"{"kind":"SystemdUnit","unit":{"scope":{"kind":"User","uid":-1},"name":"nginx.service"},"action":"stop"}"#,
            r#"{"kind":"DockerContainer","id":"web-1","name":"web-1","action":"stop"}"#,
            r#"{"kind":"DockerContainer","id":"4f1c2b3a4d5e","name":"web-1","action":"stop"}"#,
            r#"{"kind":"DockerStackRestart","project":"a b"}"#,
            r#"{"kind":"DockerRun","image":"alpine"}"#,
            r#"{"kind":"DockerExec","id":"x","cmd":["sh"]}"#,
        ] {
            assert!(decode::<ActionRequest>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn stack_report_status_rule() {
        assert_eq!(report(&["web-1"], &[], &[]).status(), ActionStatus::Succeeded);
        assert_eq!(
            report(&["web-1"], &["crabeye-agent-1"], &[]).status(),
            ActionStatus::Succeeded
        );
        assert_eq!(
            report(&["web-1"], &[], &["db-1"]).status(),
            ActionStatus::Failed
        );
        assert_eq!(report(&[], &[], &["db-1"]).status(), ActionStatus::Failed);
        assert_eq!(
            report(&[], &["crabeye-agent-1"], &[]).status(),
            ActionStatus::Denied
        );
        assert_eq!(report(&[], &[], &[]).status(), ActionStatus::Failed);
    }

    #[test]
    fn stack_report_summary_names_every_member() {
        let s = report(&["web-1", "worker-1"], &["crabeye-agent-1"], &["db-1"]).summary();
        for needle in ["demo", "web-1", "worker-1", "crabeye-agent-1", "db-1", "409 conflict"] {
            assert!(s.contains(needle), "{needle} missing from {s}");
        }
        assert!(s.contains("skipped protected"), "{s}");
        let none = report(&[], &["crabeye-agent-1"], &[]).summary();
        assert!(none.contains("crabeye-agent-1"), "{none}");
    }

    #[test]
    fn action_result_report_is_optional_on_the_wire() {
        // Phase 1 shape (no `report`) still decodes.
        let old = r#"{"action_id":"a","status":"succeeded","message":"ok","finished_at_ms":1}"#;
        let r: ActionResult = decode(old).expect("decode");
        assert_eq!(r.report, None);
        assert_eq!(encode(&r).expect("encode"), old);
        let with = ActionResult {
            report: Some(ActionReport::StackRestart(report(&["web-1"], &[], &[]))),
            ..r
        };
        let text = encode(&with).expect("encode");
        assert!(text.contains(r#""report":{"kind":"StackRestart","project":"demo""#), "{text}");
        round_trip(AgentMessage::ActionResult(with));
    }

    #[test]
    fn phase2_agent_messages_round_trip() {
        round_trip(AgentMessage::CapabilitiesChanged {
            capabilities: NodeCapabilities::phase1(ModuleState::Available),
        });
        round_trip(AgentMessage::SystemdUnits(SystemdUnitsSnapshot {
            ts_unix_ms: 1,
            scopes: vec![SystemdScopeStatus {
                scope: UnitScope::System,
                state: ModuleState::Unavailable,
                detail: Some("no /run/dbus/system_bus_socket".into()),
            }],
            units: vec![],
            skipped_invalid_names: 0,
            truncated: 0,
        }));
        round_trip(AgentMessage::DockerSnapshot(DockerSnapshot {
            ts_unix_ms: 1,
            state: ModuleState::Restricted,
            detail: Some("EACCES on /var/run/docker.sock".into()),
            engine_version: None,
            containers: vec![DockerContainerInfo {
                id: cid(),
                name: "crabeye-agent".into(),
                image: "crabeye/agent".into(),
                state: ContainerState::Running,
                status: "Up".into(),
                health: None,
                created_unix_ms: 0,
                pid: None,
                restart_count: 2,
                compose_project: None,
                compose_service: None,
                ports: vec![],
                protected_reason: Some("name starts with crabeye-".into()),
            }],
            stacks: vec![],
        }));
        round_trip(AgentMessage::LogBatch(LogBatch {
            source: LogSource::Unit { unit: nginx() },
            seq: 0,
            lines: vec![LogLine {
                ts_unix_ms: None,
                stream: LogStream::Journal,
                priority: Some(3),
                text: "failed".into(),
                truncated: false,
            }],
            dropped_lines: 0,
            epoch: 7,
            replay: false,
            notice: None,
        }));
        round_trip(AgentMessage::ContainerStats(ContainerStats {
            id: cid(),
            ts_unix_ms: 1,
            cpu_pct: 3.5,
            mem_used_bytes: 1,
            mem_limit_bytes: 2,
            net_rx_bytes: 3,
            net_tx_bytes: 4,
            blk_read_bytes: 5,
            blk_write_bytes: 6,
            pids: 7,
        }));
        round_trip(AgentMessage::StreamError {
            topic: StreamTopic::Docker,
            message: "docker socket closed".into(),
        });
    }

    #[test]
    fn phase2_hub_and_ui_messages_round_trip() {
        let topic = StreamTopic::Logs {
            source: LogSource::Unit { unit: nginx() },
        };
        round_trip(HubMessage::SetStream {
            topic: topic.clone(),
            enabled: true,
        });
        assert_eq!(
            encode(&HubMessage::SetStream {
                topic: StreamTopic::SystemdUnits,
                enabled: false
            })
            .expect("encode"),
            r#"{"type":"SetStream","data":{"topic":{"kind":"SystemdUnits"},"enabled":false}}"#
        );
        round_trip(UiClientMessage::Subscribe {
            node_id: "n".into(),
            topic: topic.clone(),
        });
        round_trip(UiClientMessage::Unsubscribe {
            node_id: "n".into(),
            topic: topic.clone(),
        });
        round_trip(UiServerMessage::LogBatch {
            node_id: "n".into(),
            batch: LogBatch {
                source: LogSource::Container { id: cid() },
                seq: 3,
                lines: vec![],
                dropped_lines: 42,
                epoch: 9,
                replay: true,
                notice: Some("container stopped; logs resume when it starts".into()),
            },
        });
        round_trip(UiServerMessage::StreamError {
            node_id: "n".into(),
            topic,
            message: "journalctl: permission denied".into(),
        });
        round_trip(UiServerMessage::Heartbeat { ts_unix_ms: 5 });
        assert_eq!(
            encode(&UiServerMessage::Heartbeat { ts_unix_ms: 5 }).expect("encode"),
            r#"{"type":"Heartbeat","data":{"ts_unix_ms":5}}"#
        );
        round_trip(UiServerMessage::SystemdUnits {
            node_id: "n".into(),
            snapshot: SystemdUnitsSnapshot {
                ts_unix_ms: 1,
                scopes: vec![],
                units: vec![],
                skipped_invalid_names: 0,
                truncated: 0,
            },
        });
        round_trip(UiServerMessage::DockerSnapshot {
            node_id: "n".into(),
            snapshot: DockerSnapshot {
                ts_unix_ms: 1,
                state: ModuleState::Unavailable,
                detail: None,
                engine_version: None,
                containers: vec![],
                stacks: vec![],
            },
        });
        round_trip(UiServerMessage::ContainerStats {
            node_id: "n".into(),
            stats: ContainerStats {
                id: cid(),
                ts_unix_ms: 1,
                cpu_pct: 0.0,
                mem_used_bytes: 0,
                mem_limit_bytes: 0,
                net_rx_bytes: 0,
                net_tx_bytes: 0,
                blk_read_bytes: 0,
                blk_write_bytes: 0,
                pids: 0,
            },
        });
    }

    #[test]
    fn phase1_ui_subscribe_shape_is_unchanged() {
        assert_eq!(
            encode(&UiClientMessage::SubscribeNode {
                node_id: "n".into()
            })
            .expect("encode"),
            r#"{"type":"SubscribeNode","data":{"node_id":"n"}}"#
        );
    }

    #[test]
    fn ws_ticket_shape() {
        assert_eq!(WS_TICKET_TTL_MS, 30_000);
        round_trip(WsTicket {
            ticket: "ce_wst_abc".into(),
            expires_in_ms: WS_TICKET_TTL_MS,
        });
    }
}
