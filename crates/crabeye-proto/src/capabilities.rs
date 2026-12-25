//! Per-node module capability advertisement (extension seam for Phases 2–4).

use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Whether a module can run on a node, and how fully.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, TS)]
#[ts(export)]
pub enum ModuleState {
    /// Module runs with full visibility.
    Available,
    /// Module runs, but some data is hidden (for example, unprivileged agent).
    Restricted,
    /// Module is not present on this node (or not built yet). Also the value
    /// for a field an older agent did not send.
    #[default]
    Unavailable,
}

/// Advertised by the agent in `Hello`. The UI degrades cleanly per module.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct NodeCapabilities {
    pub processes: ModuleState,
    /// PID 1's manager on the system bus.
    #[serde(default)]
    pub systemd_system: ModuleState,
    /// Best state across the probed user buses (`$XDG_RUNTIME_DIR/bus`,
    /// configured `user_bus_paths`); per-bus detail is in unit snapshots.
    #[serde(default)]
    pub systemd_user: ModuleState,
    /// `/var/run/docker.sock`.
    #[serde(default)]
    pub docker: ModuleState,
    pub fail2ban: ModuleState,
    pub firewall: ModuleState,
    pub storage: ModuleState,
}

impl NodeCapabilities {
    /// Phase 1 capability set: only the process module ships; Phases 2–4 stay `Unavailable`.
    pub fn phase1(processes: ModuleState) -> Self {
        Self {
            processes,
            systemd_system: ModuleState::Unavailable,
            systemd_user: ModuleState::Unavailable,
            docker: ModuleState::Unavailable,
            fail2ban: ModuleState::Unavailable,
            firewall: ModuleState::Unavailable,
            storage: ModuleState::Unavailable,
        }
    }

    /// Phase 2 capability set: processes, both systemd scopes and Docker.
    pub fn phase2(
        processes: ModuleState,
        systemd_system: ModuleState,
        systemd_user: ModuleState,
        docker: ModuleState,
    ) -> Self {
        Self {
            processes,
            systemd_system,
            systemd_user,
            docker,
            ..Self::phase1(processes)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phase1_only_enables_processes() {
        let caps = NodeCapabilities::phase1(ModuleState::Restricted);
        assert_eq!(caps.processes, ModuleState::Restricted);
        for other in [
            caps.systemd_system,
            caps.systemd_user,
            caps.docker,
            caps.fail2ban,
            caps.firewall,
            caps.storage,
        ] {
            assert_eq!(other, ModuleState::Unavailable);
        }
    }

    #[test]
    fn phase2_states_are_independent() {
        let caps = NodeCapabilities::phase2(
            ModuleState::Available,
            ModuleState::Restricted,
            ModuleState::Unavailable,
            ModuleState::Restricted,
        );
        assert_eq!(caps.processes, ModuleState::Available);
        assert_eq!(caps.systemd_system, ModuleState::Restricted);
        assert_eq!(caps.systemd_user, ModuleState::Unavailable);
        assert_eq!(caps.docker, ModuleState::Restricted);
        assert_eq!(caps.fail2ban, ModuleState::Unavailable);
        assert_eq!(caps.firewall, ModuleState::Unavailable);
        assert_eq!(caps.storage, ModuleState::Unavailable);
    }

    #[test]
    fn phase1_capabilities_json_still_decodes() {
        // Stored in the hub's `nodes.capabilities_json` by Phase 1 agents.
        let old = r#"{"processes":"Restricted","systemd":"Unavailable","docker":"Unavailable","fail2ban":"Unavailable","firewall":"Unavailable","storage":"Unavailable"}"#;
        let caps: NodeCapabilities = serde_json::from_str(old).expect("decode");
        assert_eq!(caps, NodeCapabilities::phase1(ModuleState::Restricted));
    }

    #[test]
    fn wire_names() {
        let text = serde_json::to_string(&NodeCapabilities::phase1(ModuleState::Available))
            .expect("encode");
        assert_eq!(
            text,
            r#"{"processes":"Available","systemd_system":"Unavailable","systemd_user":"Unavailable","docker":"Unavailable","fail2ban":"Unavailable","firewall":"Unavailable","storage":"Unavailable"}"#
        );
    }
}
