//! P2-M2: systemd over D-Bus against a private dbus-daemon + fake Manager,
//! journal argv/parsing, debounce, polkit rule drift. Unprivileged only.

mod support;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crabeye_agent::actions::{ActionRunner, Verdict};
use crabeye_agent::config::parse_config;
use crabeye_agent::systemd::journal::{journal_args, journal_failure_message, parse_journal_line};
use crabeye_agent::systemd::watch::debounced;
use crabeye_agent::systemd::{
    SystemdActionHandler, SystemdModule, SystemdSettings, JOB_STILL_RUNNING,
};
use crabeye_proto::{
    ActionRequest, ActionStatus, LogStream, ModuleState, SystemdUnitAction, UnitActiveState,
    UnitName, UnitRef, UnitScope, LOG_LINE_MAX_BYTES, PROTECTED_UNIT_PREFIXES,
    PROTECTED_UNIT_STEMS, ACTIONABLE_UNIT_TYPES, CONTAINER_RUNTIME_UNIT_STEMS, POWER_STATE_UNIT_PREFIXES, POWER_STATE_UNIT_STEMS,
    name_action_refusal,
};
use futures_util::StreamExt;
use support::fake_systemd::{unit, FakeSystemd, FakeUnit, JobScript, PrivateBus, SKIP_DBUS_ENV};

fn my_uid() -> u32 {
    nix::unistd::geteuid().as_raw()
}

fn settings(system: PathBuf, users: Vec<PathBuf>) -> SystemdSettings {
    SystemdSettings {
        system_bus_path: system,
        user_bus_paths: users,
        extra_protected_units: Vec::new(),
        agent_uid: my_uid(),
        job_timeout: Duration::from_secs(3),
        connect_timeout: Duration::from_secs(2),
        call_timeout: Duration::from_secs(5),
        action_deadline: Duration::from_secs(9),
    }
}

fn uref(scope: UnitScope, name: &str) -> UnitRef {
    UnitRef {
        scope,
        name: UnitName::parse(name).expect("unit name"),
    }
}

fn sys(name: &str) -> UnitRef {
    uref(UnitScope::System, name)
}

fn demo_units() -> Vec<support::fake_systemd::FakeUnit> {
    vec![
        unit("nginx.service", "active", 4242),
        unit("sshd.service", "active", 812),
        unit("cron.timer", "active", 0),
        unit("dbus.socket", "active", 0),
        unit("backup.service", "inactive", 0),
        unit("weird-state.service", "hibernating", 0),
        unit("home.mount", "active", 0),
        // Outside the allowed charset (escaped names): skipped and counted.
        unit("systemd-fsck@dev-disk-by\\x2duuid-1234.service", "active", 0),
        unit("-.service", "active", 0),
    ]
}

/// A private bus with the fake Manager; `None` only if dbus-daemon is absent.
async fn fake_system() -> Option<(PrivateBus, FakeSystemd)> {
    let bus = PrivateBus::start()?;
    let fake = FakeSystemd::serve(&bus, demo_units()).await;
    Some((bus, fake))
}

fn missing(dir: &Path) -> PathBuf {
    dir.join("absent/bus")
}

// ---- probing (E16, E17, E18, capability states) ----------------------------

#[tokio::test]
async fn missing_system_bus_is_unavailable() {
    let dir = tempfile::tempdir().expect("tmp");
    let m = SystemdModule::new(settings(missing(dir.path()), vec![missing(dir.path())]));
    let statuses = m.probe().await;
    assert_eq!(statuses.len(), 1, "a missing user bus is not reported: {statuses:?}");
    assert_eq!(statuses[0].scope, UnitScope::System);
    assert_eq!(statuses[0].state, ModuleState::Unavailable);
    assert!(
        statuses[0].detail.as_deref().unwrap_or("").starts_with("no "),
        "{statuses:?}"
    );
    assert_eq!(
        m.capabilities().await,
        (ModuleState::Unavailable, ModuleState::Unavailable)
    );
    let snap = m.snapshot().await;
    assert!(snap.units.is_empty());
    assert_eq!(snap.scopes, statuses);
}

#[tokio::test]
async fn eacces_on_the_bus_socket_is_restricted() {
    if my_uid() == 0 {
        eprintln!("SKIP: root ignores socket permissions, EACCES cannot be produced");
        return;
    }
    let Some((bus, _fake)) = fake_system().await else {
        return;
    };
    std::fs::set_permissions(&bus.socket, std::fs::Permissions::from_mode(0o000)).expect("chmod");
    let m = SystemdModule::new(settings(bus.socket.clone(), vec![]));
    let statuses = m.probe().await;
    std::fs::set_permissions(&bus.socket, std::fs::Permissions::from_mode(0o777)).expect("chmod");
    assert_eq!(statuses[0].state, ModuleState::Restricted, "{statuses:?}");
    assert!(
        statuses[0].detail.as_deref().unwrap_or("").contains("ermission denied"),
        "{statuses:?}"
    );
}

#[tokio::test]
async fn bus_without_systemd_is_unavailable() {
    let Some(bus) = PrivateBus::start() else {
        return;
    };
    let m = SystemdModule::new(settings(bus.socket.clone(), vec![]));
    let statuses = m.probe().await;
    assert_eq!(statuses[0].state, ModuleState::Unavailable, "{statuses:?}");
    assert_eq!(
        statuses[0].detail.as_deref(),
        Some("no systemd on the bus (PID 1 is not systemd)")
    );
}

#[tokio::test]
async fn fake_manager_is_available_and_scopes_are_independent() {
    let Some((bus, _fake)) = fake_system().await else {
        return;
    };
    let dir = tempfile::tempdir().expect("tmp");
    let m = SystemdModule::new(settings(bus.socket.clone(), vec![missing(dir.path())]));
    m.probe().await;
    assert_eq!(
        m.capabilities().await,
        (ModuleState::Available, ModuleState::Unavailable)
    );
    // The same fake as a user bus (owned by this uid) and no system bus.
    let m = SystemdModule::new(settings(missing(dir.path()), vec![bus.socket.clone()]));
    let statuses = m.probe().await;
    assert_eq!(
        m.capabilities().await,
        (ModuleState::Unavailable, ModuleState::Available)
    );
    assert!(statuses
        .iter()
        .any(|s| s.scope == UnitScope::User { uid: my_uid() } && s.state == ModuleState::Available));
}

// ---- listing (E11, MainPID, protection advisory) ----------------------------

#[tokio::test]
async fn snapshot_lists_units_with_pids_and_skips_invalid_names() {
    let Some((bus, _fake)) = fake_system().await else {
        return;
    };
    let m = SystemdModule::new(settings(bus.socket.clone(), vec![]));
    let snap = m.snapshot().await;
    let names: Vec<&str> = snap.units.iter().map(|u| u.name.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "backup.service",
            "cron.timer",
            "dbus.socket",
            "nginx.service",
            "sshd.service",
            "weird-state.service"
        ],
        "sorted, only .service/.socket/.timer, invalid names skipped"
    );
    assert_eq!(snap.skipped_invalid_names, 2);
    assert_eq!(snap.truncated, 0);
    let nginx = snap.units.iter().find(|u| u.name.as_str() == "nginx.service").expect("nginx");
    assert_eq!(nginx.scope, UnitScope::System);
    assert_eq!(nginx.main_pid, Some(4242));
    assert_eq!(nginx.active_state, UnitActiveState::Active);
    assert_eq!(nginx.sub_state, "running");
    assert_eq!(nginx.unit_file_state.as_deref(), Some("enabled"));
    assert_eq!(nginx.active_enter_unix_ms, Some(1_766_620_800_000));
    assert!(nginx.protected_reason.is_none());
    let backup = snap.units.iter().find(|u| u.name.as_str() == "backup.service").expect("backup");
    assert_eq!(backup.main_pid, None, "MainPID 0 -> None");
    let sshd = snap.units.iter().find(|u| u.name.as_str() == "sshd.service").expect("sshd");
    assert!(sshd.protected_reason.is_some());
    let weird = snap.units.iter().find(|u| u.name.as_str() == "weird-state.service").expect("w");
    assert_eq!(weird.active_state, UnitActiveState::Unknown, "E64 at the agent");
    assert_eq!(snap.scopes[0].state, ModuleState::Available);
}

#[tokio::test]
async fn change_signals_reach_the_change_stream() {
    let Some((bus, fake)) = fake_system().await else {
        return;
    };
    let m = SystemdModule::new(settings(bus.socket.clone(), vec![]));
    let mut changes = m.change_stream().await;
    fake.add_unit(unit("late.service", "active", 77)).await;
    let got = tokio::time::timeout(Duration::from_secs(5), changes.next()).await;
    assert!(matches!(got, Ok(Some(()))), "UnitNew marks the list dirty");
    let snap = m.snapshot().await;
    assert!(snap.units.iter().any(|u| u.name.as_str() == "late.service"));
}

// ---- actions (E1, E3, E5, E14, E19, E20, E21) --------------------------------

#[tokio::test]
async fn protected_units_are_refused_for_stop_and_restart_without_bus_contact() {
    let Some((bus, fake)) = fake_system().await else {
        return;
    };
    let m = SystemdModule::new(settings(bus.socket.clone(), vec![]));
    for name in [
        "sshd.service",
        "ssh.service",
        "tailscaled.service",
        "crabeye-agent.service",
        "crabeye-hub.service",
        "dbus.service",
        "systemd-journald.service",
        "crabeye-demo-worker.service",
    ] {
        for action in [SystemdUnitAction::Stop, SystemdUnitAction::Restart] {
            let v = m.execute(&sys(name), action).await;
            assert_eq!(v.status, ActionStatus::Denied, "{name} {action:?}: {v:?}");
            assert!(v.message.contains("protected unit"), "{v:?}");
        }
    }
    assert!(fake.calls().is_empty(), "no bus call for a refused unit: {:?}", fake.calls());
    // Start and Reload of a protected unit are allowed (bringing sshd back is the point).
    let v = m.execute(&sys("sshd.service"), SystemdUnitAction::Start).await;
    assert_eq!(v.status, ActionStatus::Succeeded, "{v:?}");
    let v = m.execute(&sys("sshd.service"), SystemdUnitAction::Reload).await;
    assert_eq!(v.status, ActionStatus::Succeeded, "{v:?}");
    assert_eq!(fake.calls(), vec!["StartUnit(sshd.service)", "ReloadUnit(sshd.service)"]);
}

#[tokio::test]
async fn extra_protected_units_come_from_the_config() {
    let cfg = parse_config(
        "hub_url = \"ws://127.0.0.1:1/ws/agent\"\ntoken = \"t\"\nextra_protected_units = [\"orca.service\", \"Postgres\"]\nsystem_bus_path = \"/nonexistent/crabeye-test/bus\"\n",
    )
    .expect("config");
    let m = SystemdModule::new(SystemdSettings::from_config(&cfg));
    for name in ["orca.service", "postgres.service", "postgres.socket"] {
        let v = m.execute(&sys(name), SystemdUnitAction::Restart).await;
        assert_eq!(v.status, ActionStatus::Denied, "{name}: {v:?}");
        assert!(v.message.contains("extra_protected_units"), "{v:?}");
    }
    // Not protected, and the bus is missing: refused for a different reason.
    let v = m.execute(&sys("nginx.service"), SystemdUnitAction::Restart).await;
    assert_ne!(v.status, ActionStatus::Succeeded, "{v:?}");
}

#[tokio::test]
async fn restart_runs_a_job_and_waits_for_job_removed() {
    let Some((bus, fake)) = fake_system().await else {
        return;
    };
    let m = SystemdModule::new(settings(bus.socket.clone(), vec![]));
    let v = m.execute(&sys("nginx.service"), SystemdUnitAction::Restart).await;
    assert_eq!(v.status, ActionStatus::Succeeded, "{v:?}");
    assert!(v.message.contains("done"), "{v:?}");
    let v = m.execute(&sys("nginx.service"), SystemdUnitAction::Stop).await;
    assert_eq!(v.status, ActionStatus::Succeeded, "{v:?}");
    assert_eq!(
        fake.calls(),
        vec!["RestartUnit(nginx.service)", "StopUnit(nginx.service)"]
    );
    fake.set_script(JobScript::Result("failed".into()));
    let v = m.execute(&sys("backup.service"), SystemdUnitAction::Start).await;
    assert_eq!(v.status, ActionStatus::Failed, "{v:?}");
    assert!(v.message.contains("'failed'"), "{v:?}");
}

#[tokio::test]
async fn polkit_access_denied_is_denied_and_no_such_unit_is_failed() {
    let Some((bus, fake)) = fake_system().await else {
        return;
    };
    let m = SystemdModule::new(settings(bus.socket.clone(), vec![]));
    fake.set_script(JobScript::AccessDenied);
    let v = m.execute(&sys("nginx.service"), SystemdUnitAction::Stop).await;
    assert_eq!(v.status, ActionStatus::Denied, "{v:?}");
    assert!(v.message.contains("AccessDenied"), "{v:?}");
    fake.set_script(JobScript::NoSuchUnit);
    let v = m.execute(&sys("ghost.service"), SystemdUnitAction::Start).await;
    assert_eq!(v.status, ActionStatus::Failed, "{v:?}");
    assert!(v.message.contains("NoSuchUnit"), "{v:?}");
}

#[tokio::test]
async fn a_manager_that_hangs_on_the_job_calls_is_bounded() {
    // G2A-L2 (round 3): Subscribe and the job call itself are bounded by
    // call_timeout, not only the JobRemoved wait.
    let Some((bus, fake)) = fake_system().await else {
        return;
    };
    let mut s = settings(bus.socket.clone(), vec![]);
    s.call_timeout = Duration::from_millis(400);
    s.job_timeout = Duration::from_secs(30);
    let m = SystemdModule::new(s);
    let bounded = Duration::from_secs(10);

    fake.set_subscribe_hangs(true);
    let started = std::time::Instant::now();
    let v = tokio::time::timeout(bounded, m.execute(&sys("nginx.service"), SystemdUnitAction::Restart))
        .await
        .expect("a hung Subscribe is bounded");
    assert!(started.elapsed() < Duration::from_secs(3), "{:?}", started.elapsed());
    assert_eq!(v.status, ActionStatus::Failed, "{v:?}");
    assert!(v.message.contains("did not answer"), "{v:?}");
    assert!(fake.calls().is_empty(), "no job after a hung Subscribe: {:?}", fake.calls());
    fake.set_subscribe_hangs(false);

    fake.set_script(JobScript::HangCall);
    let started = std::time::Instant::now();
    let v = tokio::time::timeout(bounded, m.execute(&sys("nginx.service"), SystemdUnitAction::Restart))
        .await
        .expect("a hung job call is bounded");
    assert!(started.elapsed() < Duration::from_secs(3), "{:?}", started.elapsed());
    assert_eq!(v.status, ActionStatus::Failed, "{v:?}");
    // The call may have reached systemd: the outcome is unknown, not "not run".
    assert!(v.message.contains("outcome unknown"), "{v:?}");
    assert_eq!(fake.calls(), vec!["RestartUnit(nginx.service)"]);
}

#[tokio::test]
async fn one_deadline_bounds_the_whole_unit_action_below_the_hubs_wait() {
    // R4-L2: guard + manager proxy + Subscribe + JobRemoved subscription + the
    // job call (each up to call_timeout) + the job wait (job_timeout) could
    // add up to ~29.5 s while the hub waits 10 s. One deadline now covers it all.
    assert!(
        crabeye_agent::systemd::DEFAULT_ACTION_DEADLINE < Duration::from_secs(10),
        "below the hub's unit-action wait"
    );
    let Some((bus, fake)) = fake_system().await else {
        return;
    };
    let mut s = settings(bus.socket.clone(), vec![]);
    s.call_timeout = Duration::from_millis(2000);
    s.job_timeout = Duration::from_secs(5);
    s.action_deadline = Duration::from_millis(1000);
    let m = SystemdModule::new(s);

    // Slow (not hung) calls, then a job that never finishes: every step is
    // inside its own limit, the sum is not. The verdict comes at the deadline.
    fake.set_call_delay(Duration::from_millis(300));
    fake.set_script(JobScript::Never);
    let started = std::time::Instant::now();
    let v = m.execute(&sys("nginx.service"), SystemdUnitAction::Restart).await;
    let took = started.elapsed();
    assert!(took < Duration::from_millis(1600), "bounded by the 1 s deadline: {took:?}");
    assert_eq!(v.status, ActionStatus::Failed, "{v:?}");
    assert!(v.message.contains(JOB_STILL_RUNNING), "the job went out: {v:?}");
    assert_eq!(fake.calls(), vec!["RestartUnit(nginx.service)"]);

    // A Subscribe slower than what is left of the deadline (but inside
    // call_timeout): nothing is started, and the verdict says so.
    fake.set_call_delay(Duration::from_millis(1500));
    let started = std::time::Instant::now();
    let v = m.execute(&sys("nginx.service"), SystemdUnitAction::Stop).await;
    let took = started.elapsed();
    assert!(took < Duration::from_millis(1600), "bounded by the 1 s deadline: {took:?}");
    assert_eq!(v.status, ActionStatus::Failed, "{v:?}");
    assert!(v.message.contains("did not answer") && v.message.contains("nothing was started"), "{v:?}");
    assert_eq!(fake.calls(), vec!["RestartUnit(nginx.service)"], "no StopUnit after a late Subscribe");
}

#[tokio::test]
async fn a_job_that_never_finishes_is_failed_with_outcome_unknown() {
    let Some((bus, fake)) = fake_system().await else {
        return;
    };
    let mut s = settings(bus.socket.clone(), vec![]);
    s.job_timeout = Duration::from_millis(300);
    let m = SystemdModule::new(s);
    fake.set_script(JobScript::Never);
    let v = m.execute(&sys("nginx.service"), SystemdUnitAction::Restart).await;
    assert_eq!(v.status, ActionStatus::Failed, "{v:?}");
    assert!(v.message.contains(JOB_STILL_RUNNING), "{v:?}");
    assert_eq!(
        JOB_STILL_RUNNING,
        "outcome unknown: the job was still running; check the unit's state"
    );
}

#[tokio::test]
async fn a_scope_the_agent_did_not_probe_is_denied() {
    let Some((bus, fake)) = fake_system().await else {
        return;
    };
    let m = SystemdModule::new(settings(bus.socket.clone(), vec![]));
    let v = m
        .execute(&uref(UnitScope::User { uid: 4321 }, "orca.service"), SystemdUnitAction::Start)
        .await;
    assert_eq!(v.status, ActionStatus::Denied, "{v:?}");
    assert!(v.message.contains("not managed by this agent"), "{v:?}");
    assert!(fake.calls().is_empty());
}

#[tokio::test]
async fn another_uids_user_bus_is_read_only() {
    // Q1: list it if the bus lets us, refuse actions (a per-user agent is needed).
    let Some((bus, fake)) = fake_system().await else {
        return;
    };
    let dir = tempfile::tempdir().expect("tmp");
    let mut s = settings(missing(dir.path()), vec![bus.socket.clone()]);
    let owner = my_uid();
    s.agent_uid = owner.wrapping_add(1);
    let m = SystemdModule::new(s);
    let statuses = m.probe().await;
    let user = statuses
        .iter()
        .find(|st| st.scope == UnitScope::User { uid: owner })
        .expect("user scope reported");
    assert_eq!(user.state, ModuleState::Restricted);
    assert!(user.detail.as_deref().unwrap_or("").contains("read-only"), "{user:?}");
    let snap = m.snapshot().await;
    assert!(
        snap.units
            .iter()
            .any(|u| u.scope == UnitScope::User { uid: owner } && u.name.as_str() == "nginx.service"),
        "read-only scope is still listed"
    );
    let v = m
        .execute(&uref(UnitScope::User { uid: owner }, "nginx.service"), SystemdUnitAction::Start)
        .await;
    assert_eq!(v.status, ActionStatus::Denied, "{v:?}");
    assert!(v.message.contains("read-only"), "{v:?}");
    assert!(fake.calls().is_empty());
}

#[tokio::test]
async fn a_user_bus_that_rejects_our_credentials_is_restricted() {
    // The bus accepts only ANONYMOUS; the agent offers EXTERNAL only.
    let Some(bus) = PrivateBus::start_with_auth("ANONYMOUS", true) else {
        return;
    };
    let dir = tempfile::tempdir().expect("tmp");
    let mut s = settings(missing(dir.path()), vec![bus.socket.clone()]);
    s.agent_uid = my_uid().wrapping_add(1);
    let m = SystemdModule::new(s);
    let statuses = m.probe().await;
    let user = statuses
        .iter()
        .find(|st| matches!(st.scope, UnitScope::User { .. }))
        .expect("user scope reported");
    assert_eq!(user.state, ModuleState::Restricted, "{user:?}");
    let detail = user.detail.as_deref().unwrap_or("");
    assert!(
        detail.contains(&format!("uid {} bus rejects agent uid {}", my_uid(), my_uid().wrapping_add(1))),
        "{detail}"
    );
}

#[tokio::test]
async fn the_runner_routes_systemd_requests_to_the_async_handler() {
    let Some((bus, fake)) = fake_system().await else {
        return;
    };
    let m = Arc::new(SystemdModule::new(settings(bus.socket.clone(), vec![])));
    let runner = Arc::new(ActionRunner::new(vec![]).with_async(Arc::new(SystemdActionHandler::new(m))));
    let r = runner
        .clone()
        .run(
            "a1".into(),
            ActionRequest::SystemdUnit {
                unit: sys("nginx.service"),
                action: SystemdUnitAction::Restart,
            },
        )
        .await;
    assert_eq!(r.action_id, "a1");
    assert_eq!(r.status, ActionStatus::Succeeded, "{r:?}");
    let r = runner
        .run(
            "a2".into(),
            ActionRequest::SystemdUnit {
                unit: sys("sshd.service"),
                action: SystemdUnitAction::Restart,
            },
        )
        .await;
    assert_eq!(r.status, ActionStatus::Denied, "{r:?}");
    assert_eq!(fake.calls(), vec!["RestartUnit(nginx.service)"]);
    let v = Verdict::succeeded("x");
    assert!(v.report.is_none());
}

// ---- round 1 hardening (G2-B1): types, power units, aliases, job graph ------

const ALL_VERBS: [SystemdUnitAction; 4] = [
    SystemdUnitAction::Start,
    SystemdUnitAction::Stop,
    SystemdUnitAction::Restart,
    SystemdUnitAction::Reload,
];

/// A private bus with these units; the module on the system scope, or (with
/// `user`) on the user scope of this uid with no system bus at all.
async fn guard_bus(
    units: Vec<FakeUnit>,
    user: bool,
) -> Option<(PrivateBus, FakeSystemd, SystemdModule, UnitScope)> {
    let bus = PrivateBus::start()?;
    let fake = FakeSystemd::serve(&bus, units).await;
    let (s, scope) = if user {
        let dir = bus.dir.path().join("no-system");
        (
            settings(dir.join("bus"), vec![bus.socket.clone()]),
            UnitScope::User { uid: my_uid() },
        )
    } else {
        (settings(bus.socket.clone(), vec![]), UnitScope::System)
    };
    let m = SystemdModule::new(s);
    Some((bus, fake, m, scope))
}

#[tokio::test]
async fn slices_targets_and_power_units_are_refused_for_every_verb_without_bus_contact() {
    for user in [false, true] {
        let Some((_bus, fake, m, scope)) = guard_bus(
            vec![
                unit("system.slice", "active", 0),
                unit("poweroff.target", "inactive", 0),
                unit("systemd-reboot.service", "inactive", 0),
            ],
            user,
        )
        .await
        else {
            return;
        };
        for name in [
            "system.slice",
            "user.slice",
            "app.slice",
            "poweroff.target",
            "reboot.target",
            "halt.target",
            "shutdown.target",
            "exit.target",
            "multi-user.target",
            "rescue.target",
            "home.mount",
            "init.scope",
            "dev-sda1.device",
            "systemd-poweroff.service",
            "systemd-reboot.service",
            "systemd-halt.service",
            "systemd-kexec.service",
            "systemd-suspend.service",
            "systemd-hibernate.service",
            "systemd-hybrid-sleep.service",
            "systemd-suspend-then-hibernate.service",
            "systemd-soft-reboot.service",
            "systemd-exit.service",
            "rescue.service",
            "emergency.service",
        ] {
            for action in ALL_VERBS {
                let v = m.execute(&uref(scope, name), action).await;
                assert_eq!(v.status, ActionStatus::Denied, "{scope} {name} {action:?}: {v:?}");
                assert!(
                    v.message.contains("only .service, .socket and .timer")
                        || v.message.contains("power/run-state"),
                    "{v:?}"
                );
            }
        }
        assert!(fake.calls().is_empty(), "no job reached the bus: {:?}", fake.calls());
        assert!(fake.lookups().is_empty(), "refused by name, no lookup: {:?}", fake.lookups());
    }
}

fn resolved_units() -> Vec<FakeUnit> {
    vec![
        unit("systemd-resolved.service", "active", 501).alias("dbus-org.freedesktop.resolve1.service"),
        unit("systemd-networkd.service", "active", 502).alias("dbus-org.freedesktop.network1.service"),
        unit("NetworkManager.service", "active", 503).alias("dbus-org.freedesktop.NetworkManager.service"),
        unit("systemd-reboot.service", "inactive", 0).alias("reboot-now.service"),
        unit("nginx.service", "active", 4242).alias("www.service"),
    ]
}

#[tokio::test]
async fn an_alias_resolves_to_its_unit_and_its_unit_is_checked() {
    for user in [false, true] {
        let Some((_bus, fake, m, scope)) = guard_bus(resolved_units(), user).await else {
            return;
        };
        for (alias, real) in [
            ("dbus-org.freedesktop.resolve1.service", "systemd-resolved.service"),
            ("dbus-org.freedesktop.network1.service", "systemd-networkd.service"),
            ("dbus-org.freedesktop.NetworkManager.service", "NetworkManager.service"),
        ] {
            for action in [SystemdUnitAction::Stop, SystemdUnitAction::Restart] {
                let v = m.execute(&uref(scope, alias), action).await;
                assert_eq!(v.status, ActionStatus::Denied, "{alias} {action:?}: {v:?}");
                assert!(v.message.contains(&format!("alias of {real}")), "{v:?}");
                assert!(v.message.contains("protected unit"), "{v:?}");
            }
        }
        // An alias of a power unit is refused for every verb, start included.
        for action in ALL_VERBS {
            let v = m.execute(&uref(scope, "reboot-now.service"), action).await;
            assert_eq!(v.status, ActionStatus::Denied, "{action:?}: {v:?}");
            assert!(v.message.contains("systemd-reboot.service"), "{v:?}");
            assert!(v.message.contains("power/run-state"), "{v:?}");
        }
        assert!(fake.calls().is_empty(), "{:?}", fake.calls());
        assert!(fake.lookups().contains(&"LoadUnit(dbus-org.freedesktop.resolve1.service)".to_string()));
        // Starting a protected unit through its alias stays allowed; an
        // ordinary alias works for every verb.
        let v = m.execute(&uref(scope, "dbus-org.freedesktop.resolve1.service"), SystemdUnitAction::Start).await;
        assert_eq!(v.status, ActionStatus::Succeeded, "{v:?}");
        let v = m.execute(&uref(scope, "www.service"), SystemdUnitAction::Restart).await;
        assert_eq!(v.status, ActionStatus::Succeeded, "{v:?}");
        assert_eq!(
            fake.calls(),
            vec![
                "StartUnit(dbus-org.freedesktop.resolve1.service)",
                "RestartUnit(www.service)"
            ]
        );
    }
}

#[tokio::test]
async fn an_identity_the_guard_cannot_check_is_refused() {
    let mut empty_id = unit("blank.service", "active", 0);
    empty_id.id = Some(String::new());
    let mut other_names = unit("odd.service", "active", 0);
    other_names.id = Some("nginx2.service".into());
    other_names.names_override = Some(vec!["nginx2.service".into()]);
    let mut bad_alias = unit("weird.service", "active", 0);
    bad_alias.names_override = Some(vec!["weird.service".into(), "we\\x2dird.service".into()]);
    let mut hidden = unit("ghostly.service", "active", 0);
    hidden.hide_object = true;
    let Some((_bus, fake, m, _)) = guard_bus(
        vec![
            empty_id,
            other_names,
            bad_alias,
            hidden,
            unit("nginx.service", "active", 1),
        ],
        false,
    )
    .await
    else {
        return;
    };
    for (name, why) in [
        ("blank.service", "empty Id"),
        ("odd.service", "do not include the requested name"),
        ("weird.service", "cannot check"),
        ("ghostly.service", "could not resolve"),
    ] {
        for action in ALL_VERBS {
            let v = m.execute(&sys(name), action).await;
            assert_eq!(v.status, ActionStatus::Denied, "{name} {action:?}: {v:?}");
            assert!(v.message.contains(why), "{name}: {v:?}");
        }
    }
    fake.set_lookup_fails(true);
    let v = m.execute(&sys("nginx.service"), SystemdUnitAction::Start).await;
    assert_eq!(v.status, ActionStatus::Denied, "{v:?}");
    assert!(v.message.contains("could not resolve"), "{v:?}");
    assert!(fake.calls().is_empty(), "{:?}", fake.calls());
}

#[tokio::test]
async fn a_start_that_would_stop_a_protected_unit_is_refused() {
    for user in [false, true] {
        let Some((_bus, fake, m, scope)) = guard_bus(
            vec![
                unit("sshd.service", "active", 812),
                unit("tailscaled.service", "active", 813),
                unit("evil.service", "inactive", 0).dep("Conflicts", &["sshd.service"]),
                unit("rival.service", "inactive", 0).dep("ConflictedBy", &["tailscaled.service"]),
                unit("mid.service", "inactive", 0).dep("Conflicts", &["helper.service"]),
                unit("helper.service", "active", 9).dep("RequiredBy", &["sshd.service"]),
                unit("quiet.service", "inactive", 0).dep("Conflicts", &["shutdown.target"]),
                unit("shutdown.target", "inactive", 0),
            ],
            user,
        )
        .await
        else {
            return;
        };
        for (name, conflict) in [
            ("evil.service", "Conflicts=sshd.service"),
            ("rival.service", "ConflictedBy=tailscaled.service"),
            ("mid.service", "Conflicts=helper.service"),
        ] {
            for action in [SystemdUnitAction::Start, SystemdUnitAction::Restart] {
                let v = m.execute(&uref(scope, name), action).await;
                assert_eq!(v.status, ActionStatus::Denied, "{name} {action:?}: {v:?}");
                assert!(v.message.contains(conflict), "{v:?}");
                assert!(v.message.contains("protected unit"), "{v:?}");
            }
        }
        assert!(fake.calls().is_empty(), "{:?}", fake.calls());
        // Stopping a unit that only conflicts is fine; so is the usual
        // Conflicts=shutdown.target.
        let v = m.execute(&uref(scope, "evil.service"), SystemdUnitAction::Stop).await;
        assert_eq!(v.status, ActionStatus::Succeeded, "{v:?}");
        let v = m.execute(&uref(scope, "quiet.service"), SystemdUnitAction::Start).await;
        assert_eq!(v.status, ActionStatus::Succeeded, "{v:?}");
        assert_eq!(fake.calls(), vec!["StopUnit(evil.service)", "StartUnit(quiet.service)"]);
    }
}

#[tokio::test]
async fn a_start_that_would_pull_in_a_power_unit_is_refused() {
    let Some((_bus, fake, m, _)) = guard_bus(
        vec![
            unit("bad.service", "inactive", 0).dep("Requires", &["poweroff.target"]),
            unit("outer.service", "inactive", 0).dep("Wants", &["step.service"]),
            unit("step.service", "inactive", 0).dep("BindsTo", &["reboot.target"]),
            unit("boom.timer", "inactive", 0).dep("Triggers", &["systemd-reboot.service"]),
            unit("fails.service", "inactive", 0).dep("OnFailure", &["reboot.target"]),
            unit("done.service", "inactive", 0).dep("OnSuccess", &["poweroff.target"]),
            unit("act.service", "inactive", 0).action("FailureAction", "reboot"),
            unit("leave.service", "inactive", 0).action("SuccessAction", "exit"),
            unit("burst.service", "inactive", 0).action("StartLimitAction", "reboot-force"),
            unit("upheld.service", "inactive", 0).dep("Upholds", &["halt.target"]),
            unit("ok.service", "inactive", 0)
                .dep("Wants", &["network-online.target"])
                .dep("Requires", &["sysinit.target"])
                .dep("Conflicts", &["shutdown.target"]),
            unit("network-online.target", "active", 0),
            unit("sysinit.target", "active", 0),
            unit("shutdown.target", "inactive", 0),
        ],
        false,
    )
    .await
    else {
        return;
    };
    for (name, why) in [
        ("bad.service", "Requires=poweroff.target"),
        ("outer.service", "BindsTo=reboot.target"),
        ("boom.timer", "Triggers=systemd-reboot.service"),
        ("fails.service", "OnFailure=reboot.target"),
        ("done.service", "OnSuccess=poweroff.target"),
        ("act.service", "FailureAction=reboot"),
        ("leave.service", "SuccessAction=exit"),
        ("burst.service", "StartLimitAction=reboot-force"),
        ("upheld.service", "Upholds=halt.target"),
    ] {
        for action in [SystemdUnitAction::Start, SystemdUnitAction::Restart] {
            let v = m.execute(&sys(name), action).await;
            assert_eq!(v.status, ActionStatus::Denied, "{name} {action:?}: {v:?}");
            assert!(v.message.contains(why), "{name}: {v:?}");
        }
    }
    assert!(fake.calls().is_empty(), "{:?}", fake.calls());
    let v = m.execute(&sys("ok.service"), SystemdUnitAction::Start).await;
    assert_eq!(v.status, ActionStatus::Succeeded, "{v:?}");
    assert_eq!(fake.calls(), vec!["StartUnit(ok.service)"]);
}

#[tokio::test]
async fn a_stop_that_would_cascade_to_a_protected_unit_is_refused() {
    let Some((_bus, fake, m, _)) = guard_bus(
        vec![
            unit("sshd.service", "active", 812),
            unit("crabeye-agent.service", "active", 900),
            unit("tailscaled.service", "active", 813),
            unit("net-helper.service", "active", 10).dep("RequiredBy", &["sshd.service"]),
            unit("bind.socket", "active", 0).dep("BoundBy", &["tailscaled.service"]),
            unit("a.service", "active", 11).dep("RequiredBy", &["b.service"]),
            unit("b.service", "active", 12).dep("RequiredBy", &["crabeye-agent.service"]),
            unit("group.service", "active", 13).dep("ConsistsOf", &["crabeye-agent.service"]),
            unit("prop.service", "active", 14).dep("PropagatesStopTo", &["sshd.service"]),
            unit("gate.service", "active", 15).dep("RequisiteOf", &["sshd.service"]),
            unit("c.service", "active", 16).dep("RequiredBy", &["d.service"]),
            unit("d.service", "inactive", 0).dep("RequiredBy", &["sshd.service"]),
            unit("orca-db.service", "active", 17).dep("RequiredBy", &["orca.service"]),
            unit("orca.service", "active", 18),
            unit("plain.service", "active", 19).dep("RequiredBy", &["web.service"]),
            unit("web.service", "active", 20),
        ],
        false,
    )
    .await
    else {
        return;
    };
    for (name, via) in [
        ("net-helper.service", "RequiredBy=sshd.service"),
        ("bind.socket", "BoundBy=tailscaled.service"),
        ("a.service", "RequiredBy=crabeye-agent.service"),
        ("group.service", "ConsistsOf=crabeye-agent.service"),
        ("prop.service", "PropagatesStopTo=sshd.service"),
        ("gate.service", "RequisiteOf=sshd.service"),
        ("c.service", "RequiredBy=sshd.service"),
    ] {
        for action in [SystemdUnitAction::Stop, SystemdUnitAction::Restart] {
            let v = m.execute(&sys(name), action).await;
            assert_eq!(v.status, ActionStatus::Denied, "{name} {action:?}: {v:?}");
            assert!(v.message.contains(via), "{name}: {v:?}");
            assert!(v.message.contains("protected unit"), "{v:?}");
        }
    }
    assert!(fake.calls().is_empty(), "{:?}", fake.calls());
    // Starting such a unit is fine; stopping a unit only ordinary units need is fine.
    let v = m.execute(&sys("net-helper.service"), SystemdUnitAction::Start).await;
    assert_eq!(v.status, ActionStatus::Succeeded, "{v:?}");
    let v = m.execute(&sys("plain.service"), SystemdUnitAction::Stop).await;
    assert_eq!(v.status, ActionStatus::Succeeded, "{v:?}");
    assert_eq!(fake.calls(), vec!["StartUnit(net-helper.service)", "StopUnit(plain.service)"]);

    // extra_protected_units count in the cascade too.
    let bus2 = PrivateBus::start().expect("bus");
    let _fake2 = FakeSystemd::serve(
        &bus2,
        vec![
            unit("orca-db.service", "active", 17).dep("RequiredBy", &["orca.service"]),
            unit("orca.service", "active", 18),
        ],
    )
    .await;
    let mut s = settings(bus2.socket.clone(), vec![]);
    s.extra_protected_units = vec!["orca.service".into()];
    let m2 = SystemdModule::new(s);
    let v = m2.execute(&sys("orca-db.service"), SystemdUnitAction::Stop).await;
    assert_eq!(v.status, ActionStatus::Denied, "{v:?}");
    assert!(v.message.contains("extra_protected_units"), "{v:?}");
}

#[tokio::test]
async fn the_container_runtime_and_what_takes_it_down_are_never_stopped() {
    // R3-M1: docker.service Requires=docker.socket, so a docker.socket stop
    // cascades to docker.service and every container (protected ones too).
    for user in [false, true] {
        let Some((_bus, fake, m, scope)) = guard_bus(
            vec![
                unit("docker.service", "active", 700).dep("Requires", &["docker.socket"]),
                unit("docker.socket", "active", 0).dep("RequiredBy", &["docker.service"]),
                unit("containerd.service", "active", 701),
                unit("dockerd-tls.service", "active", 702).dep("BoundBy", &["docker.service"]),
                unit("podman.socket", "active", 0),
                unit("web.service", "active", 703),
            ],
            user,
        )
        .await
        else {
            return;
        };
        for (name, why) in [
            ("docker.service", "container runtime"),
            ("docker.socket", "container runtime"),
            ("containerd.service", "container runtime"),
            ("podman.socket", "container runtime"),
            ("dockerd-tls.service", "BoundBy=docker.service"),
        ] {
            for action in [SystemdUnitAction::Stop, SystemdUnitAction::Restart] {
                let v = m.execute(&uref(scope, name), action).await;
                assert_eq!(v.status, ActionStatus::Denied, "{scope:?} {name} {action:?}: {v:?}");
                assert!(v.message.contains("protected unit"), "{v:?}");
                assert!(v.message.contains(why), "{name}: {v:?}");
            }
        }
        assert!(fake.calls().is_empty(), "{user}: {:?}", fake.calls());
        // Start stays allowed (bringing the runtime back is the point), and an
        // ordinary unit beside it still stops.
        let v = m.execute(&uref(scope, "docker.service"), SystemdUnitAction::Start).await;
        assert_eq!(v.status, ActionStatus::Succeeded, "{v:?}");
        let v = m.execute(&uref(scope, "web.service"), SystemdUnitAction::Stop).await;
        assert_eq!(v.status, ActionStatus::Succeeded, "{v:?}");
        assert_eq!(fake.calls(), vec!["StartUnit(docker.service)", "StopUnit(web.service)"]);
    }
}

#[tokio::test]
async fn a_job_graph_too_large_to_check_is_refused() {
    let mut units = Vec::new();
    for i in 0..300 {
        units.push(unit(&format!("chain{i}.service"), "active", 0).dep(
            "RequiredBy",
            &[format!("chain{}.service", i + 1).as_str()],
        ));
    }
    let Some((_bus, fake, m, _)) = guard_bus(units, false).await else {
        return;
    };
    let v = m.execute(&sys("chain0.service"), SystemdUnitAction::Stop).await;
    assert_eq!(v.status, ActionStatus::Denied, "{v:?}");
    assert!(v.message.contains("more than 256 units"), "{v:?}");
    assert!(fake.calls().is_empty());
}

// ---- round 4 (R4-M2): the stop walk judges protected units by their state --

/// `chronyd.service` as Arch, Fedora and RHEL ship it, with the two units it
/// conflicts with in the given states (`None`: not installed, NoSuchUnit).
fn chrony_units(timesyncd: Option<FakeUnit>, ntpd: Option<FakeUnit>) -> Vec<FakeUnit> {
    let mut units = vec![unit("chronyd.service", "active", 640)
        .dep("Conflicts", &["ntpd.service", "systemd-timesyncd.service"])];
    units.extend(timesyncd);
    units.extend(ntpd);
    units
}

#[tokio::test]
async fn a_start_that_conflicts_with_a_stopped_or_missing_protected_unit_runs() {
    // R4-M2: chronyd Conflicts=systemd-timesyncd.service (protected by the
    // systemd- prefix). While timesyncd is down or not installed, the job
    // stops nothing protected, so Start/Restart of chronyd must run.
    for user in [false, true] {
        for (label, timesyncd, ntpd) in [
            ("timesyncd inactive", Some(unit("systemd-timesyncd.service", "inactive", 0)), None),
            ("timesyncd failed", Some(unit("systemd-timesyncd.service", "failed", 0)), None),
            (
                "timesyncd not-found",
                Some(unit("systemd-timesyncd.service", "inactive", 0).load("not-found")),
                Some(unit("ntpd.service", "inactive", 0).load("not-found")),
            ),
            ("both unknown to the bus", None, None),
        ] {
            let Some((_bus, fake, m, scope)) = guard_bus(chrony_units(timesyncd, ntpd), user).await
            else {
                return;
            };
            for action in [SystemdUnitAction::Start, SystemdUnitAction::Restart] {
                let v = m.execute(&uref(scope, "chronyd.service"), action).await;
                assert_eq!(v.status, ActionStatus::Succeeded, "{label} {scope} {action:?}: {v:?}");
            }
            assert_eq!(
                fake.calls(),
                vec!["StartUnit(chronyd.service)", "RestartUnit(chronyd.service)"],
                "{label}"
            );
        }
    }
}

#[tokio::test]
async fn a_start_that_would_stop_a_protected_unit_that_is_up_or_unreadable_is_refused() {
    // The same conflict is refused whenever the protected unit is not down:
    // any state but inactive/failed (an unknown one too), a unit whose file
    // is gone while it still runs (not-found + active), or a state the
    // guardrail cannot read (fail closed).
    for user in [false, true] {
        let mut cases: Vec<(String, FakeUnit)> = [
            "active",
            "activating",
            "deactivating",
            "reloading",
            "refreshing",
            "maintenance",
            "some-future-state",
        ]
        .into_iter()
        .map(|st| (st.to_string(), unit("systemd-timesyncd.service", st, 0)))
        .collect();
        cases.push((
            "not-found but still running".into(),
            unit("systemd-timesyncd.service", "active", 77).load("not-found"),
        ));
        let mut hidden = unit("systemd-timesyncd.service", "active", 0);
        hidden.hide_object = true;
        cases.push(("unreadable".into(), hidden));
        for (label, timesyncd) in cases {
            let Some((_bus, fake, m, scope)) =
                guard_bus(chrony_units(Some(timesyncd), None), user).await
            else {
                return;
            };
            for action in [SystemdUnitAction::Start, SystemdUnitAction::Restart] {
                let v = m.execute(&uref(scope, "chronyd.service"), action).await;
                assert_eq!(v.status, ActionStatus::Denied, "{label} {scope} {action:?}: {v:?}");
                assert!(
                    v.message.contains("Conflicts=systemd-timesyncd.service"),
                    "{label}: {v:?}"
                );
                assert!(v.message.contains("protected unit"), "{label}: {v:?}");
            }
            assert!(fake.calls().is_empty(), "{label}: {:?}", fake.calls());
        }
    }
}

#[tokio::test]
async fn a_cascade_through_down_units_to_an_up_protected_unit_is_still_refused() {
    // Down units are still expanded: systemd propagates a stop job through a
    // stopped unit to what requires it. A down protected unit on the way
    // does not refuse the job, but the up one behind it does.
    for user in [false, true] {
        let Some((_bus, fake, m, scope)) = guard_bus(
            vec![
                unit("sshd.service", "active", 812),
                unit("tailscaled.service", "inactive", 0),
                unit("via-down.service", "inactive", 0)
                    .dep("Conflicts", &["middle.service"]),
                unit("middle.service", "inactive", 0).dep("RequiredBy", &["sshd.service"]),
                unit("via-protected.service", "inactive", 0)
                    .dep("Conflicts", &["systemd-timesyncd.service"]),
                unit("systemd-timesyncd.service", "inactive", 0)
                    .dep("RequiredBy", &["sshd.service"]),
                unit("via-missing.service", "inactive", 0)
                    .dep("Conflicts", &["gone.service"]),
                unit("gone.service", "inactive", 0)
                    .load("not-found")
                    .dep("RequiredBy", &["sshd.service"]),
                unit("only-down.service", "inactive", 0)
                    .dep("Conflicts", &["systemd-timesyncd2.service"]),
                unit("systemd-timesyncd2.service", "inactive", 0)
                    .dep("RequiredBy", &["tailscaled.service"]),
                unit("helper.service", "active", 30).dep("RequiredBy", &["tailscaled.service"]),
            ],
            user,
        )
        .await
        else {
            return;
        };
        for (name, via) in [
            ("via-down.service", "Conflicts=middle.service"),
            ("via-protected.service", "Conflicts=systemd-timesyncd.service"),
            ("via-missing.service", "Conflicts=gone.service"),
        ] {
            for action in [SystemdUnitAction::Start, SystemdUnitAction::Restart] {
                let v = m.execute(&uref(scope, name), action).await;
                assert_eq!(v.status, ActionStatus::Denied, "{name} {action:?}: {v:?}");
                assert!(v.message.contains(via), "{name}: {v:?}");
                assert!(v.message.contains("RequiredBy=sshd.service"), "{name}: {v:?}");
                assert!(v.message.contains("protected unit"), "{name}: {v:?}");
            }
        }
        assert!(fake.calls().is_empty(), "{:?}", fake.calls());
        // Only down protected units on the whole walk: the job runs. A stop
        // whose cascade reaches only a stopped protected unit runs too.
        let v = m.execute(&uref(scope, "only-down.service"), SystemdUnitAction::Start).await;
        assert_eq!(v.status, ActionStatus::Succeeded, "{v:?}");
        let v = m.execute(&uref(scope, "helper.service"), SystemdUnitAction::Stop).await;
        assert_eq!(v.status, ActionStatus::Succeeded, "{v:?}");
        assert_eq!(
            fake.calls(),
            vec!["StartUnit(only-down.service)", "StopUnit(helper.service)"]
        );
    }
}

/// systemd's default dependencies, as on a real host: every service
/// `Conflicts=shutdown.target`, and `shutdown.target` is `RequiredBy=` the
/// (loaded, inactive) power services.
fn default_dependency_units() -> Vec<FakeUnit> {
    vec![
        unit("nginx.service", "active", 4242)
            .dep("Requires", &["system.slice"])
            .dep("Conflicts", &["shutdown.target"]),
        unit("apache2.service", "inactive", 0)
            .dep("Requires", &["system.slice"])
            .dep("Conflicts", &["shutdown.target"]),
        unit("system.slice", "active", 0)
            .dep("RequiredBy", &["nginx.service", "apache2.service"]),
        unit("shutdown.target", "inactive", 0).dep(
            "RequiredBy",
            &[
                "systemd-poweroff.service",
                "systemd-reboot.service",
                "systemd-halt.service",
            ],
        ),
        unit("systemd-poweroff.service", "inactive", 0).dep("Requires", &["shutdown.target"]),
        unit("systemd-reboot.service", "inactive", 0).dep("Requires", &["shutdown.target"]),
        unit("systemd-halt.service", "inactive", 0).dep("Requires", &["shutdown.target"]),
        unit("pulls-poweroff.service", "inactive", 0)
            .dep("Conflicts", &["shutdown.target"])
            .dep("Wants", &["systemd-poweroff.service"]),
        unit("pulls-shutdown.service", "inactive", 0).dep("Requires", &["shutdown.target"]),
    ]
}

#[tokio::test]
async fn a_default_dependency_service_starts_while_the_power_services_are_loaded() {
    // R4-M2: nginx Conflicts=shutdown.target, and shutdown.target is
    // RequiredBy=systemd-poweroff.service (loaded, inactive) on real systemd.
    // Every start of an ordinary service went through that; it must run.
    for user in [false, true] {
        let Some((_bus, fake, m, scope)) = guard_bus(default_dependency_units(), user).await
        else {
            return;
        };
        for (name, action) in [
            ("nginx.service", SystemdUnitAction::Restart),
            ("nginx.service", SystemdUnitAction::Start),
            ("apache2.service", SystemdUnitAction::Start),
            ("apache2.service", SystemdUnitAction::Restart),
            ("nginx.service", SystemdUnitAction::Stop),
        ] {
            let v = m.execute(&uref(scope, name), action).await;
            assert_eq!(v.status, ActionStatus::Succeeded, "{scope} {name} {action:?}: {v:?}");
        }
        // Power pull-ins on start are still refused, by name, wherever they sit.
        for (name, why) in [
            ("pulls-poweroff.service", "Wants=systemd-poweroff.service"),
            ("pulls-shutdown.service", "shutdown.target"),
        ] {
            for action in [SystemdUnitAction::Start, SystemdUnitAction::Restart] {
                let v = m.execute(&uref(scope, name), action).await;
                assert_eq!(v.status, ActionStatus::Denied, "{name} {action:?}: {v:?}");
                assert!(v.message.contains(why), "{name}: {v:?}");
                assert!(v.message.contains("power/run-state"), "{name}: {v:?}");
            }
        }
        assert_eq!(
            fake.calls(),
            vec![
                "RestartUnit(nginx.service)",
                "StartUnit(nginx.service)",
                "StartUnit(apache2.service)",
                "RestartUnit(apache2.service)",
                "StopUnit(nginx.service)",
            ]
        );
    }
}

#[tokio::test]
async fn unit_rows_carry_the_blocked_actions() {
    let Some((_bus, _fake)) = fake_system().await else {
        return;
    };
    let m = SystemdModule::new(settings(_bus.socket.clone(), vec![]));
    let snap = m.snapshot().await;
    let row = |n: &str| {
        snap.units
            .iter()
            .find(|u| u.name.as_str() == n)
            .unwrap_or_else(|| panic!("{n} listed"))
    };
    assert_eq!(
        row("sshd.service").blocked_actions,
        vec![SystemdUnitAction::Stop, SystemdUnitAction::Restart]
    );
    assert!(row("nginx.service").blocked_actions.is_empty());

    let Some((_b, _f, m, _)) = guard_bus(vec![unit("rescue.service", "inactive", 0)], false).await
    else {
        return;
    };
    let snap = m.snapshot().await;
    let rescue = &snap.units[0];
    assert_eq!(rescue.blocked_actions, ALL_VERBS.to_vec());
    assert!(
        rescue.protected_reason.as_deref().unwrap_or("").contains("power/run-state"),
        "{rescue:?}"
    );
}

// ---- round 1: a hung bus is bounded (G2-L3) ----------------------------------

#[tokio::test]
async fn a_hung_manager_bounds_the_probe_and_the_unit_list() {
    let Some((bus, fake)) = fake_system().await else {
        return;
    };
    let mut s = settings(bus.socket.clone(), vec![]);
    s.call_timeout = Duration::from_millis(400);
    let m = SystemdModule::new(s);
    // Listing hangs after a good probe: the snapshot still comes back.
    assert_eq!(m.probe().await[0].state, ModuleState::Available);
    fake.set_hang(true);
    let bounded = Duration::from_secs(10);
    let started = std::time::Instant::now();
    let snap = tokio::time::timeout(bounded, m.snapshot()).await.expect("the snapshot is bounded");
    assert!(started.elapsed() < Duration::from_secs(3), "{:?}", started.elapsed());
    assert_eq!(snap.scopes[0].state, ModuleState::Unavailable, "{:?}", snap.scopes);
    assert!(snap.scopes[0].detail.as_deref().unwrap_or("").contains("timed out"), "{:?}", snap.scopes);
    // A probe against the hung manager is bounded too (Hello is not blocked).
    let started = std::time::Instant::now();
    let st = tokio::time::timeout(bounded, m.probe()).await.expect("the probe is bounded");
    assert!(started.elapsed() < Duration::from_secs(3), "{:?}", started.elapsed());
    assert_eq!(st[0].state, ModuleState::Unavailable);
    assert!(st[0].detail.as_deref().unwrap_or("").contains("did not answer"), "{st:?}");
    // It answers again: the next probe is Available.
    fake.set_hang(false);
    assert_eq!(m.probe().await[0].state, ModuleState::Available);
    assert_eq!(
        SystemdSettings::from_config(&parse_config("hub_url = \"ws://h/ws/agent\"\ntoken = \"t\"\n").expect("cfg"))
            .call_timeout,
        crabeye_agent::systemd::DEFAULT_CALL_TIMEOUT
    );
}

#[test]
fn a_missing_dbus_daemon_fails_the_test_unless_explicitly_skipped() {
    let opted_out = std::env::var(SKIP_DBUS_ENV).is_ok_and(|v| v == "1");
    let r = std::panic::catch_unwind(|| {
        PrivateBus::start_binary("crabeye-no-such-dbus-daemon", "EXTERNAL", false).is_none()
    });
    if opted_out {
        assert!(matches!(r, Ok(true)), "{SKIP_DBUS_ENV}=1 skips");
    } else {
        assert!(r.is_err(), "without {SKIP_DBUS_ENV}=1 a missing dbus-daemon is a failure");
    }
}

// ---- journal (E12, E13) -------------------------------------------------------

#[test]
fn journal_argv_per_scope_is_exact_and_shell_free() {
    let tail = ["-n", "200", "-o", "json", "--no-pager"];
    let system = journal_args(&sys("nginx.service"), 998, false);
    let mut want: Vec<String> = vec!["-u".into(), "nginx.service".into()];
    want.extend(tail.map(String::from));
    assert_eq!(system, want);

    let own = journal_args(&uref(UnitScope::User { uid: 998 }, "orca.service"), 998, true);
    let mut want: Vec<String> = vec!["--user".into(), "-u".into(), "orca.service".into()];
    want.extend(tail.map(String::from));
    want.push("-f".into());
    assert_eq!(own, want);

    let other = journal_args(&uref(UnitScope::User { uid: 1000 }, "orca.service"), 998, false);
    let mut want: Vec<String> = vec![
        "_SYSTEMD_USER_UNIT=orca.service".into(),
        "_UID=1000".into(),
    ];
    want.extend(tail.map(String::from));
    assert_eq!(other, want);
    assert!(!other.iter().any(|a| a == "--user" || a == "--user-unit"));

    // A template instance with ':' and '@' stays one argument.
    let inst = journal_args(&sys("sshd@0-10.0.0.1:22.service"), 0, false);
    assert_eq!(inst[1], "sshd@0-10.0.0.1:22.service");
    assert_eq!(inst.len(), 7);
}

#[test]
fn journal_json_lines_become_log_lines() {
    let l = parse_journal_line(
        r#"{"MESSAGE":"Started nginx","PRIORITY":"6","__REALTIME_TIMESTAMP":"1766620800123456","_PID":"1"}"#,
    );
    assert_eq!(l.text, "Started nginx");
    assert_eq!(l.priority, Some(6));
    assert_eq!(l.ts_unix_ms, Some(1_766_620_800_123));
    assert_eq!(l.stream, LogStream::Journal);
    assert!(!l.truncated);

    let bytes = parse_journal_line(r#"{"MESSAGE":[104,105,255],"PRIORITY":"3"}"#);
    assert_eq!(bytes.text, "hi\u{fffd}");
    assert_eq!(bytes.priority, Some(3));

    let plain = parse_journal_line("-- No entries --");
    assert_eq!(plain.text, "-- No entries --");
    assert_eq!(plain.ts_unix_ms, None);

    let long = format!(r#"{{"MESSAGE":"{}"}}"#, "é".repeat(LOG_LINE_MAX_BYTES));
    let cut = parse_journal_line(&long);
    assert!(cut.truncated);
    assert!(cut.text.len() <= LOG_LINE_MAX_BYTES);

    let bad_priority = parse_journal_line(r#"{"MESSAGE":"x","PRIORITY":"99"}"#);
    assert_eq!(bad_priority.priority, None);
}

#[test]
fn journal_permission_failure_names_the_group() {
    let m = journal_failure_message(
        "No journal files were opened due to insufficient permissions.",
    );
    assert!(m.contains("systemd-journal"), "{m}");
    let m = journal_failure_message("Failed to add match 'x': Invalid argument\nmore");
    assert_eq!(m, "journalctl failed: Failed to add match 'x': Invalid argument");
}

// ---- debounce (E22) -----------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn change_storms_produce_at_most_one_snapshot_per_500ms() {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<()>();
    let changes = tokio_stream_from(rx);
    let emitted = Arc::new(AtomicUsize::new(0));
    let e = emitted.clone();
    let task = tokio::spawn(debounced(
        changes,
        Duration::from_millis(500),
        Duration::from_secs(30),
        move || {
            let e = e.clone();
            async move {
                e.fetch_add(1, Ordering::SeqCst);
            }
        },
    ));
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert_eq!(emitted.load(Ordering::SeqCst), 1, "initial snapshot");
    // 230 signals over 1.15 s (the last one lands after the 1 s snapshot).
    for _ in 0..230 {
        tx.send(()).expect("send");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let during = emitted.load(Ordering::SeqCst);
    assert!(
        (2..=4).contains(&during),
        "1.15 s of storm -> at most one snapshot per 500 ms, got {during} (incl. initial)"
    );
    // The storm ends: one trailing snapshot carries the final state.
    tokio::time::sleep(Duration::from_millis(600)).await;
    let after = emitted.load(Ordering::SeqCst);
    assert_eq!(after, during + 1, "trailing snapshot after the last change");
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(emitted.load(Ordering::SeqCst), after, "quiet: nothing until the resync");
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(emitted.load(Ordering::SeqCst), after + 1, "30 s resync");
    task.abort();
}

fn tokio_stream_from(
    mut rx: tokio::sync::mpsc::UnboundedReceiver<()>,
) -> futures_util::stream::BoxStream<'static, ()> {
    futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx)).boxed()
}

// ---- polkit rule drift --------------------------------------------------------

fn js_array(text: &str, var: &str) -> Vec<String> {
    let start = text
        .find(&format!("var {var} = ["))
        .unwrap_or_else(|| panic!("{var} not in the rule file"));
    let rest = &text[start..];
    let open = rest.find('[').expect("[") + 1;
    let close = rest.find(']').expect("]");
    rest[open..close]
        .split(',')
        .map(|s| s.trim().trim_matches('"').to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

#[test]
fn polkit_rule_lists_match_the_agent_guardrail() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/polkit/50-crabeye-systemd.rules");
    let text = std::fs::read_to_string(&path).expect("deploy/polkit/50-crabeye-systemd.rules");
    let mut stems = js_array(&text, "PROTECTED_STEMS");
    let mut want: Vec<String> = PROTECTED_UNIT_STEMS.iter().map(|s| s.to_string()).collect();
    stems.sort();
    want.sort();
    assert_eq!(stems, want, "stems drifted from crabeye-proto");
    let mut prefixes = js_array(&text, "PROTECTED_PREFIXES");
    let mut want: Vec<String> = PROTECTED_UNIT_PREFIXES.iter().map(|s| s.to_string()).collect();
    prefixes.sort();
    want.sort();
    assert_eq!(prefixes, want, "prefixes drifted from crabeye-proto");
    assert!(text.contains("org.freedesktop.systemd1.manage-units"));
    assert!(text.contains("subject.user == \"crabeye\""));
    for (var, want) in [
        ("ACTIONABLE_TYPES", ACTIONABLE_UNIT_TYPES),
        ("POWER_STEMS", POWER_STATE_UNIT_STEMS),
        ("POWER_PREFIXES", POWER_STATE_UNIT_PREFIXES),
        ("RUNTIME_STEMS", CONTAINER_RUNTIME_UNIT_STEMS),
    ] {
        let mut got = js_array(&text, var);
        let mut want: Vec<String> = want.iter().map(|s| s.to_string()).collect();
        got.sort();
        want.sort();
        assert_eq!(got, want, "{var} drifted from crabeye-proto");
    }
}

#[test]
fn polkit_rule_verdicts_match_the_agent_guardrail() {
    // Runs the rule itself under node with a stub polkit object.
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let rule = root.join("../../deploy/polkit/50-crabeye-systemd.rules");
    let harness = root.join("tests/support/polkit_harness.cjs");
    let cases: Vec<(&str, &str, &str, &str)> = vec![
        // (user, unit, verb, expected)
        ("crabeye", "nginx.service", "restart", "yes"),
        ("crabeye", "nginx.service", "start", "yes"),
        ("crabeye", "backup.timer", "stop", "yes"),
        ("crabeye", "docker.socket", "reload", "yes"),
        // R3-M1: the container runtime is never stopped or restarted.
        ("crabeye", "docker.service", "stop", "no"),
        ("crabeye", "docker.service", "restart", "no"),
        ("crabeye", "docker.socket", "stop", "no"),
        ("crabeye", "containerd.service", "restart", "no"),
        ("crabeye", "snap.docker.dockerd.service", "stop", "no"),
        ("crabeye", "podman.socket", "stop", "no"),
        ("crabeye", "docker.service", "start", "yes"),
        ("crabeye", "docker.service", "reload", "yes"),
        ("crabeye", "dockerize.service", "stop", "yes"),
        ("crabeye", "sshd.service", "start", "yes"),
        ("crabeye", "sshd.service", "stop", "no"),
        ("crabeye", "sshd@1.service", "restart", "no"),
        ("crabeye", "systemd-resolved.service", "stop", "no"),
        ("crabeye", "crabeye-demo-worker.service", "kill", "no"),
        ("crabeye", "system.slice", "stop", "no"),
        ("crabeye", "user.slice", "stop", "no"),
        ("crabeye", "poweroff.target", "start", "no"),
        ("crabeye", "reboot.target", "start", "no"),
        ("crabeye", "multi-user.target", "start", "no"),
        ("crabeye", "home.mount", "stop", "no"),
        ("crabeye", "init.scope", "stop", "no"),
        ("crabeye", "systemd-poweroff.service", "start", "no"),
        ("crabeye", "systemd-reboot.service", "start", "no"),
        ("crabeye", "Systemd-Suspend.service", "start", "no"),
        ("crabeye", "systemd-suspend-then-hibernate.service", "start", "no"),
        ("crabeye", "rescue.service", "start", "no"),
        ("crabeye", "nginx.SERVICE", "start", "no"),
        ("crabeye", "nginx.service", "enable", "not_handled"),
        ("crabeye", "nginx.service", "isolate", "not_handled"),
        ("root", "poweroff.target", "start", "not_handled"),
    ];
    let json = serde_json::to_string(
        &cases
            .iter()
            .map(|(user, unit, verb, _)| serde_json::json!({"user": user, "unit": unit, "verb": verb}))
            .collect::<Vec<_>>(),
    )
    .expect("json");
    let out = match std::process::Command::new("node")
        .arg(&harness)
        .arg(&rule)
        .arg(&json)
        .output()
    {
        Ok(o) => o,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("SKIP: node not found; the polkit rule's behaviour is not evaluated here");
            return;
        }
        Err(e) => panic!("node: {e}"),
    };
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let got: Vec<String> = serde_json::from_slice(&out.stdout).expect("verdicts");
    for ((user, unit, verb, want), got) in cases.iter().zip(&got) {
        assert_eq!(got, want, "{user} {verb} {unit}");
    }
    // Every verdict agrees with the agent's own name rules where polkit says yes.
    for ((_, unit, verb, want), _) in cases.iter().zip(&got) {
        let action = match *verb {
            "start" => SystemdUnitAction::Start,
            "stop" => SystemdUnitAction::Stop,
            "restart" => SystemdUnitAction::Restart,
            "reload" => SystemdUnitAction::Reload,
            _ => continue,
        };
        if *want == "yes" {
            assert!(name_action_refusal(unit, action, &[]).is_none(), "{verb} {unit}");
        } else if *want == "no" {
            assert!(name_action_refusal(unit, action, &[]).is_some(), "{verb} {unit}");
        }
    }
}

#[test]
fn config_accepts_phase2_keys_with_defaults() {
    let c = parse_config("hub_url = \"ws://h/ws/agent\"\ntoken = \"t\"\n").expect("cfg");
    assert_eq!(c.system_bus_path, PathBuf::from("/run/dbus/system_bus_socket"));
    assert_eq!(c.docker_socket, PathBuf::from("/var/run/docker.sock"));
    assert!(c.user_bus_paths.is_empty());
    let c = parse_config(
        "hub_url = \"ws://h/ws/agent\"\ntoken = \"t\"\nuser_bus_paths = [\"/run/user/1000/bus\"]\ndocker_socket = \"/tmp/d.sock\"\nextra_protected_containers = [\"db\"]\n",
    )
    .expect("cfg");
    assert_eq!(c.user_bus_paths, vec![PathBuf::from("/run/user/1000/bus")]);
    assert_eq!(c.docker_socket, PathBuf::from("/tmp/d.sock"));
    assert_eq!(c.extra_protected_containers, vec!["db".to_string()]);
}
