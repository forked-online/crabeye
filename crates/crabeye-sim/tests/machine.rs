//! Pure state machines for unit jobs and container verbs.

use crabeye_sim::catalog::UnitKind;
use crabeye_sim::machine::{
    plan_container, plan_unit_job, ActiveNow, ContainerVerb, JobRefusal, JobResult, Verb,
};

#[test]
fn service_jobs_change_state_and_processes() {
    let stop =
        plan_unit_job(UnitKind::Service, false, ActiveNow::Active, Verb::Stop).expect("stop");
    assert!(stop.stop_process && !stop.start_process);
    assert_eq!(
        (stop.result, stop.end),
        (JobResult::Done, ("inactive", "dead"))
    );

    let start =
        plan_unit_job(UnitKind::Service, false, ActiveNow::Inactive, Verb::Start).expect("start");
    assert!(!start.stop_process && start.start_process);
    assert_eq!(
        (start.result, start.end),
        (JobResult::Done, ("active", "running"))
    );

    let restart =
        plan_unit_job(UnitKind::Service, false, ActiveNow::Active, Verb::Restart).expect("restart");
    assert!(
        restart.stop_process && restart.start_process,
        "restart gives a new MainPID"
    );
    assert_eq!(restart.end, ("active", "running"));

    // Starting a running service is a no-op job that still completes.
    let again =
        plan_unit_job(UnitKind::Service, false, ActiveNow::Active, Verb::Start).expect("noop");
    assert!(!again.stop_process && !again.start_process);
    assert_eq!(
        (again.result, again.end),
        (JobResult::Done, ("active", "running"))
    );

    let reload =
        plan_unit_job(UnitKind::Service, false, ActiveNow::Active, Verb::Reload).expect("reload");
    assert!(
        !reload.stop_process && !reload.start_process,
        "reload keeps the MainPID"
    );
    assert_eq!(
        plan_unit_job(UnitKind::Service, false, ActiveNow::Inactive, Verb::Reload),
        Err(JobRefusal::UnitInactive)
    );
}

#[test]
fn failing_oneshot_timers_and_sockets() {
    let s = plan_unit_job(UnitKind::Oneshot, true, ActiveNow::Failed, Verb::Start).expect("start");
    assert_eq!((s.result, s.end), (JobResult::Failed, ("failed", "failed")));
    assert!(!s.start_process, "a oneshot leaves no MainPID");
    let ok = plan_unit_job(UnitKind::Oneshot, false, ActiveNow::Inactive, Verb::Start).expect("ok");
    assert_eq!((ok.result, ok.end), (JobResult::Done, ("inactive", "dead")));

    let t =
        plan_unit_job(UnitKind::Timer, false, ActiveNow::Active, Verb::Stop).expect("timer stop");
    assert_eq!(t.end, ("inactive", "dead"));
    let t = plan_unit_job(UnitKind::Timer, false, ActiveNow::Inactive, Verb::Start)
        .expect("timer start");
    assert_eq!(t.end, ("active", "waiting"));
    assert!(!t.start_process);
    assert_eq!(
        plan_unit_job(UnitKind::Timer, false, ActiveNow::Active, Verb::Reload),
        Err(JobRefusal::NotApplicable)
    );
    let s =
        plan_unit_job(UnitKind::Socket, false, ActiveNow::Inactive, Verb::Start).expect("socket");
    assert_eq!(s.end, ("active", "listening"));
}

#[test]
fn container_verbs_follow_the_engine() {
    let p = plan_container(true, ContainerVerb::Stop);
    assert_eq!(
        (p.status, p.stop_process, p.start_process, p.running_after),
        (204, true, false, false)
    );
    let p = plan_container(false, ContainerVerb::Stop);
    assert_eq!(
        (p.status, p.stop_process, p.running_after),
        (304, false, false)
    );
    let p = plan_container(false, ContainerVerb::Start);
    assert_eq!(
        (p.status, p.start_process, p.running_after),
        (204, true, true)
    );
    let p = plan_container(true, ContainerVerb::Start);
    assert_eq!(
        (p.status, p.start_process, p.running_after),
        (304, false, true)
    );
    let p = plan_container(true, ContainerVerb::Restart);
    assert_eq!(
        (
            p.status,
            p.stop_process,
            p.start_process,
            p.count_restart,
            p.running_after
        ),
        (204, true, true, true, true)
    );
    let p = plan_container(false, ContainerVerb::Restart);
    assert_eq!(
        (p.status, p.stop_process, p.start_process, p.running_after),
        (204, false, true, true)
    );
}
