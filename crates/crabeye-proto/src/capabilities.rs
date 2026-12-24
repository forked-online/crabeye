//! Per-node module capability advertisement (extension seam for Phases 2–4).

use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Whether a module can run on a node, and how fully.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub enum ModuleState {
    /// Module runs with full visibility.
    Available,
    /// Module runs, but some data is hidden (for example, unprivileged agent).
    Restricted,
    /// Module is not present on this node (or not built yet).
    Unavailable,
}

/// Advertised by the agent in `Hello`. The UI degrades cleanly per module.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct NodeCapabilities {
    pub processes: ModuleState,
    pub systemd: ModuleState,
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
            systemd: ModuleState::Unavailable,
            docker: ModuleState::Unavailable,
            fail2ban: ModuleState::Unavailable,
            firewall: ModuleState::Unavailable,
            storage: ModuleState::Unavailable,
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
            caps.systemd,
            caps.docker,
            caps.fail2ban,
            caps.firewall,
            caps.storage,
        ] {
            assert_eq!(other, ModuleState::Unavailable);
        }
    }
}
