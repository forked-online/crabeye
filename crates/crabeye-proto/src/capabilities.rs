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
    /// Phase 3: `crabeye-sec-helper` (Available: runs as root via sudo;
    /// Restricted: no sudo rights or unprivileged; Unavailable: not installed).
    /// `None` (absent on the wire) reads as Unavailable, so Phase 1/2 rows
    /// and frames keep their shape.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub sec_helper: Option<ModuleState>,
    /// Phase 4: SMART through `crabeye-sec-helper` + smartctl (Available: the
    /// helper runs as root and smartctl is installed; Restricted: the helper
    /// cannot run as root; Unavailable: no helper or no smartctl). `None`
    /// (absent on the wire) reads as Unavailable. Pools and disk I/O are
    /// `storage`; the Docker df breakdown rides on `docker`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub smart: Option<ModuleState>,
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
            sec_helper: None,
            smart: None,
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

    /// Phase 3 capability set: Phase 2 plus Fail2ban, the firewall and the helper.
    pub fn phase3(phase2: NodeCapabilities, sec_helper: ModuleState, fail2ban: ModuleState, firewall: ModuleState) -> Self {
        Self {
            fail2ban,
            firewall,
            sec_helper: Some(sec_helper),
            ..phase2
        }
    }

    /// The helper's state (`None` reads as Unavailable).
    pub fn sec_helper_state(&self) -> ModuleState {
        self.sec_helper.unwrap_or_default()
    }

    /// Phase 4 capability set: Phase 3 plus storage (pools, disk I/O) and SMART.
    pub fn phase4(phase3: NodeCapabilities, storage: ModuleState, smart: ModuleState) -> Self {
        Self {
            storage,
            smart: Some(smart),
            ..phase3
        }
    }

    /// SMART's state (`None` reads as Unavailable).
    pub fn smart_state(&self) -> ModuleState {
        self.smart.unwrap_or_default()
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

    #[test]
    fn phase3_adds_security_states() {
        let p2 = NodeCapabilities::phase2(
            ModuleState::Available,
            ModuleState::Available,
            ModuleState::Unavailable,
            ModuleState::Restricted,
        );
        let caps = NodeCapabilities::phase3(
            p2,
            ModuleState::Restricted,
            ModuleState::Restricted,
            ModuleState::Unavailable,
        );
        assert_eq!(caps.docker, ModuleState::Restricted);
        assert_eq!(caps.sec_helper_state(), ModuleState::Restricted);
        assert_eq!(caps.fail2ban, ModuleState::Restricted);
        assert_eq!(caps.firewall, ModuleState::Unavailable);
        assert_eq!(caps.storage, ModuleState::Unavailable);
        let text = serde_json::to_string(&caps).expect("encode");
        assert!(text.ends_with(r#""storage":"Unavailable","sec_helper":"Restricted"}"#), "{text}");
        let back: NodeCapabilities = serde_json::from_str(&text).expect("decode");
        assert_eq!(back, caps);
    }

    #[test]
    fn phase4_adds_storage_and_smart() {
        let p3 = NodeCapabilities::phase3(
            NodeCapabilities::phase2(
                ModuleState::Available,
                ModuleState::Available,
                ModuleState::Unavailable,
                ModuleState::Available,
            ),
            ModuleState::Available,
            ModuleState::Available,
            ModuleState::Available,
        );
        let caps = NodeCapabilities::phase4(p3, ModuleState::Restricted, ModuleState::Available);
        assert_eq!(caps.storage, ModuleState::Restricted);
        assert_eq!(caps.smart_state(), ModuleState::Available);
        assert_eq!(caps.sec_helper_state(), ModuleState::Available);
        assert_eq!(caps.docker, ModuleState::Available);
        let text = serde_json::to_string(&caps).expect("encode");
        assert!(
            text.ends_with(r#""storage":"Restricted","sec_helper":"Available","smart":"Available"}"#),
            "{text}"
        );
        assert_eq!(serde_json::from_str::<NodeCapabilities>(&text).expect("decode"), caps);
    }

    #[test]
    fn missing_smart_reads_unavailable_and_old_rows_keep_their_shape() {
        let p3 = r#"{"processes":"Available","systemd_system":"Available","systemd_user":"Unavailable","docker":"Available","fail2ban":"Restricted","firewall":"Restricted","storage":"Unavailable","sec_helper":"Restricted"}"#;
        let caps: NodeCapabilities = serde_json::from_str(p3).expect("decode");
        assert_eq!(caps.smart, None);
        assert_eq!(caps.smart_state(), ModuleState::Unavailable);
        assert_eq!(serde_json::to_string(&caps).expect("encode"), p3);
    }

    #[test]
    fn missing_sec_helper_reads_unavailable() {
        assert_eq!(NodeCapabilities::phase1(ModuleState::Available).sec_helper_state(), ModuleState::Unavailable);
        let old = r#"{"processes":"Available","systemd_system":"Available","systemd_user":"Unavailable","docker":"Available","fail2ban":"Unavailable","firewall":"Unavailable","storage":"Unavailable"}"#;
        let caps: NodeCapabilities = serde_json::from_str(old).expect("decode");
        assert_eq!(caps.sec_helper, None);
        assert_eq!(serde_json::to_string(&caps).expect("encode"), old);
    }
}
