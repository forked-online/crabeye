//! Shared wire protocol, domain models, Linux capability decoder, and risk classifier.
//!
//! This crate is the single source of truth for the agent, the hub and (via
//! `ts-rs`, exported to `apps/ui/src/types/generated/`) the React UI.

pub mod capabilities;
pub mod process;
pub mod protocol;
pub mod vitals;

pub use capabilities::{ModuleState, NodeCapabilities};
pub use process::{
    classify_exposure, classify_risk_tier, decode_caps, is_protected_name, CgroupOwner, Exposure,
    ListeningPort, ProcessInfo, Proto, RiskInputs, RiskTier, SeccompMode, SocketVisibility,
    CAP_NAMES, HIGH_PRIVILEGE_CAPS, PROTECTED_DAEMONS,
};
pub use protocol::{
    decode, encode, ActionRequest, ActionResult, ActionStatus, ActionSubmission, AgentMessage,
    AuditEntry, DecodeError, HubMessage, NodeSummary, Signal, UiClientMessage, UiServerMessage,
};
pub use vitals::{HostInfo, HostVitals, VitalsSample};

/// Hard cap on inbound/outbound WebSocket frame size (4 MiB).
pub const MAX_WS_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Protocol version advertised during Agent <-> Hub handshake.
pub const PROTOCOL_VERSION: u32 = 1;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_cap_is_four_mib() {
        assert_eq!(MAX_WS_FRAME_BYTES, 4_194_304);
        assert_eq!(PROTOCOL_VERSION, 1);
    }
}
