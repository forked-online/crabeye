//! Pure state machines: what a unit job or a container verb does.

use crate::catalog::UnitKind;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveNow {
    Active,
    Inactive,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verb {
    Start,
    Stop,
    Restart,
    Reload,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobResult {
    Done,
    Failed,
}

impl JobResult {
    /// The `JobRemoved` result string.
    pub fn as_str(self) -> &'static str {
        match self {
            JobResult::Done => "done",
            JobResult::Failed => "failed",
        }
    }
}

/// The D-Bus error a real systemd answers instead of queueing a job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobRefusal {
    /// Reload of a unit that is not active.
    UnitInactive,
    /// A job type the unit type does not support (reload of a timer).
    NotApplicable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JobPlan {
    /// Kill the running helper first.
    pub stop_process: bool,
    /// Spawn a new helper (a new MainPID).
    pub start_process: bool,
    pub result: JobResult,
    /// `(ActiveState, SubState)` after the job.
    pub end: (&'static str, &'static str),
}

pub fn plan_unit_job(
    _kind: UnitKind,
    _start_fails: bool,
    _now: ActiveNow,
    _verb: Verb,
) -> Result<JobPlan, JobRefusal> {
    Err(JobRefusal::NotApplicable)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainerVerb {
    Start,
    Stop,
    Restart,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContainerPlan {
    /// 204, or 304 when already in the requested state.
    pub status: u16,
    pub stop_process: bool,
    pub start_process: bool,
    pub count_restart: bool,
    pub running_after: bool,
}

pub fn plan_container(running: bool, _verb: ContainerVerb) -> ContainerPlan {
    ContainerPlan {
        status: 500,
        stop_process: false,
        start_process: false,
        count_restart: false,
        running_after: running,
    }
}
