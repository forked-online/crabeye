//! WebSocket wire frames (Agent <-> Hub, UI <-> Hub) and the audited action model.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::capabilities::NodeCapabilities;
use crate::process::{ProcessInfo, SocketVisibility};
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

/// Extensible action request (Phases 2–4 add `SystemdUnit`, `DockerContainer`, ...).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "kind")]
#[ts(export)]
pub enum ActionRequest {
    SignalProcess {
        pid: u32,
        start_time_ticks: u64,
        signal: Signal,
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
        }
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
}

impl ActionStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            ActionStatus::Pending => "pending",
            ActionStatus::Succeeded => "succeeded",
            ActionStatus::Denied => "denied",
            ActionStatus::Failed => "failed",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "pending" => Some(ActionStatus::Pending),
            "succeeded" => Some(ActionStatus::Succeeded),
            "denied" => Some(ActionStatus::Denied),
            "failed" => Some(ActionStatus::Failed),
            _ => None,
        }
    }
}

/// Agent's verdict on one `ExecuteAction`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct ActionResult {
    pub action_id: String,
    pub status: ActionStatus,
    pub message: String,
    pub finished_at_ms: i64,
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
    SubscribeNode { node_id: String },
    UnsubscribeNode { node_id: String },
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
}
