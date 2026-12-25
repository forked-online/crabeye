//! The bus-side half of the unit guardrail (round 1 hardening, G2-B1).
//! Red: API only; nothing is resolved or checked yet.

use std::time::Duration;

use zbus::Connection;

use crabeye_proto::{SystemdUnitAction, UnitRef};

use crate::actions::Verdict;

/// Most units one guard walk reads before it refuses (fail closed).
pub const MAX_GUARD_UNITS: usize = 256;
/// The whole guard must finish within this, or the action is refused.
pub const GUARD_TIMEOUT: Duration = Duration::from_millis(1500);

/// Why the guard stopped a job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    Denied(String),
    Failed(String),
}

impl From<Refusal> for Verdict {
    fn from(r: Refusal) -> Self {
        match r {
            Refusal::Denied(m) => Verdict::denied(m),
            Refusal::Failed(m) => Verdict::failed(m),
        }
    }
}

/// Run every bus-side check for `action` on `unit`. `Ok(())` lets the job go.
pub async fn check(
    conn: &Connection,
    unit: &UnitRef,
    action: SystemdUnitAction,
    extra: &[String],
) -> Result<(), Refusal> {
    let _ = (conn, unit, action, extra);
    Ok(())
}
