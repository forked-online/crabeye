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

/// `(ActiveState, SubState)` of a unit of `kind` right after a start.
fn started(kind: UnitKind, start_fails: bool) -> (JobResult, (&'static str, &'static str)) {
    if start_fails {
        return (JobResult::Failed, ("failed", "failed"));
    }
    match kind {
        UnitKind::Service => (JobResult::Done, ("active", "running")),
        // A oneshot without RemainAfterExit runs and goes back to inactive.
        UnitKind::Oneshot => (JobResult::Done, ("inactive", "dead")),
        UnitKind::Timer => (JobResult::Done, ("active", "waiting")),
        UnitKind::Socket => (JobResult::Done, ("active", "listening")),
        UnitKind::Target | UnitKind::Slice => (JobResult::Done, ("active", "active")),
    }
}

fn steady(kind: UnitKind, now: ActiveNow) -> (&'static str, &'static str) {
    match now {
        ActiveNow::Active => started(kind, false).1,
        ActiveNow::Inactive => ("inactive", "dead"),
        ActiveNow::Failed => ("failed", "failed"),
    }
}

/// What a job does to a unit, as systemd would: start of an active unit is a
/// no-op that completes, stop of an inactive one too, restart stops then
/// starts (a new MainPID for services), reload needs an active service.
pub fn plan_unit_job(
    kind: UnitKind,
    start_fails: bool,
    now: ActiveNow,
    verb: Verb,
) -> Result<JobPlan, JobRefusal> {
    let long_running = kind == UnitKind::Service && !start_fails;
    let active = now == ActiveNow::Active;
    let plan = |stop_process, start_process, result, end| JobPlan {
        stop_process,
        start_process,
        result,
        end,
    };
    Ok(match verb {
        Verb::Start if active => plan(false, false, JobResult::Done, steady(kind, now)),
        Verb::Start => {
            let (result, end) = started(kind, start_fails);
            plan(
                false,
                long_running && result == JobResult::Done,
                result,
                end,
            )
        }
        Verb::Stop if active => plan(
            kind == UnitKind::Service,
            false,
            JobResult::Done,
            ("inactive", "dead"),
        ),
        Verb::Stop => plan(false, false, JobResult::Done, steady(kind, now)),
        Verb::Restart => {
            let (result, end) = started(kind, start_fails);
            plan(
                active && kind == UnitKind::Service,
                long_running && result == JobResult::Done,
                result,
                end,
            )
        }
        Verb::Reload => {
            if !matches!(kind, UnitKind::Service | UnitKind::Oneshot) {
                return Err(JobRefusal::NotApplicable);
            }
            if !active {
                return Err(JobRefusal::UnitInactive);
            }
            plan(false, false, JobResult::Done, steady(kind, now))
        }
    })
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

/// The Engine's answer to start/stop/restart: 304 when already there.
pub fn plan_container(running: bool, verb: ContainerVerb) -> ContainerPlan {
    let plan = |status, stop_process, start_process, count_restart, running_after| ContainerPlan {
        status,
        stop_process,
        start_process,
        count_restart,
        running_after,
    };
    match verb {
        ContainerVerb::Start if running => plan(304, false, false, false, true),
        ContainerVerb::Start => plan(204, false, true, false, true),
        ContainerVerb::Stop if running => plan(204, true, false, false, false),
        ContainerVerb::Stop => plan(304, false, false, false, false),
        ContainerVerb::Restart => plan(204, running, true, running, true),
    }
}
