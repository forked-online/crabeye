//! End to end: the real `crabeye-sim` binary serves a simulated VPS and the
//! REAL agent modules (systemd over zbus, Docker over bollard, journalctl
//! streams) drive it. Unprivileged; everything lives in a temp dir.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::StreamExt;

use crabeye_agent::config::AgentConfig;
use crabeye_agent::docker::{DockerModule, DockerSettings};
use crabeye_agent::streams::{
    docker_log_stream, journal_log_stream, Lanes, LogEvent, StreamContext, TopicManager,
};
use crabeye_agent::systemd::{SystemdModule, SystemdSettings};
use crabeye_proto::{
    ActionReport, ActionStatus, AgentMessage, ComposeProjectName, ContainerState,
    DockerContainerAction, LogSource, ModuleState, StreamTopic, SystemdUnitAction,
    SystemdUnitsSnapshot, UnitActiveState, UnitName, UnitRef, UnitScope, CONTAINER_STOPPED_NOTICE,
};
use crabeye_sim::runtime::SimPaths;

struct Sim {
    /// `None` once a test has waited for it (never signal a reaped PID).
    child: Option<Child>,
    paths: SimPaths,
    _dir: tempfile::TempDir,
}

fn term(child: &Child) {
    let _ = nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(child.id() as i32),
        nix::sys::signal::Signal::SIGTERM,
    );
}

impl Drop for Sim {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            term(&c);
            let _ = c.wait();
        }
    }
}

/// Set to `1` to skip (not fail) these tests on a host without `dbus-daemon`.
const SKIP_DBUS_ENV: &str = "CRABEYE_SKIP_DBUS_TESTS";

fn have_dbus_daemon() -> bool {
    match Command::new("dbus-daemon")
        .arg("--version")
        .stdout(Stdio::null())
        .status()
    {
        Ok(s) => s.success(),
        Err(_) if std::env::var(SKIP_DBUS_ENV).is_ok_and(|v| v == "1") => {
            eprintln!("SKIP: dbus-daemon not found and {SKIP_DBUS_ENV}=1; the showcase needs it");
            false
        }
        Err(e) => panic!(
            "dbus-daemon not found ({e}): the showcase tests need it, \
             or set {SKIP_DBUS_ENV}=1 to skip them explicitly"
        ),
    }
}

fn start_sim() -> Option<Sim> {
    if !have_dbus_daemon() {
        return None;
    }
    let dir = tempfile::tempdir().expect("tmp");
    let sim_dir = dir.path().join("sim");
    let paths = SimPaths::new(&sim_dir);
    let child = Command::new(env!("CARGO_BIN_EXE_crabeye-sim"))
        .arg("serve")
        .arg("--dir")
        .arg(&sim_dir)
        .arg("--journalctl-exe")
        .arg(env!("CARGO_BIN_EXE_crabeye-sim-journalctl"))
        .stdin(Stdio::null())
        .spawn()
        .expect("spawn crabeye-sim");
    let mut sim = Sim {
        child: Some(child),
        paths,
        _dir: dir,
    };
    let deadline = Instant::now() + Duration::from_secs(15);
    while !sim.paths.ready_file.exists() {
        if let Some(Ok(Some(st))) = sim.child.as_mut().map(Child::try_wait) {
            panic!("crabeye-sim exited early: {st}");
        }
        assert!(Instant::now() < deadline, "crabeye-sim never became ready");
        std::thread::sleep(Duration::from_millis(50));
    }
    Some(sim)
}

fn agent_config(p: &SimPaths) -> AgentConfig {
    let mut cfg = AgentConfig::new("ws://127.0.0.1:1/ws/agent", "t");
    cfg.system_bus_path = p.system_bus.clone();
    cfg.user_bus_paths = vec![p.user_bus.clone()];
    cfg.docker_socket = p.docker_socket.clone();
    cfg.journalctl_path = p.journalctl.clone();
    cfg
}

fn systemd(p: &SimPaths) -> Arc<SystemdModule> {
    let mut s = SystemdSettings::from_config(&agent_config(p));
    // Only the simulated user bus, whatever the test environment has.
    s.user_bus_paths = vec![p.user_bus.clone()];
    Arc::new(SystemdModule::new(s))
}

fn docker(p: &SimPaths) -> Arc<DockerModule> {
    Arc::new(DockerModule::new(DockerSettings::from_config(
        &agent_config(p),
    )))
}

fn comm(pid: u32) -> Option<String> {
    std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .ok()
        .map(|s| s.trim().to_string())
}

fn alive(pid: u32) -> bool {
    // A reaped or zombie-free exit: /proc/<pid> is gone, or it is a zombie.
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(s) => !s
            .rsplit_once(") ")
            .is_some_and(|(_, rest)| rest.starts_with('Z')),
        Err(_) => false,
    }
}

fn wait_until(what: &str, mut f: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !f() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn find<'a>(
    snap: &'a SystemdUnitsSnapshot,
    scope: UnitScope,
    name: &str,
) -> &'a crabeye_proto::SystemdUnitInfo {
    snap.units
        .iter()
        .find(|u| u.scope == scope && u.name.as_str() == name)
        .unwrap_or_else(|| panic!("{name} not in the snapshot"))
}

fn sys(name: &str) -> UnitRef {
    UnitRef {
        scope: UnitScope::System,
        name: UnitName::parse(name).expect("name"),
    }
}

fn calls(p: &Path) -> String {
    std::fs::read_to_string(p).unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_agent_sees_a_full_vps_with_real_main_pids() {
    let Some(sim) = start_sim() else { return };
    let p = &sim.paths;
    let sd = systemd(p);
    assert_eq!(
        sd.capabilities().await,
        (ModuleState::Available, ModuleState::Available)
    );
    let snap = sd.snapshot().await;
    assert!(snap.units.len() >= 12, "{} units", snap.units.len());
    assert_eq!(snap.skipped_invalid_names, 0);
    let uid = nix::unistd::geteuid().as_raw();
    assert!(
        snap.units
            .iter()
            .any(|u| u.scope == UnitScope::User { uid }),
        "user units listed"
    );

    let nginx = find(&snap, UnitScope::System, "nginx.service");
    assert_eq!(nginx.active_state, UnitActiveState::Active);
    let pid = nginx.main_pid.expect("nginx MainPID");
    assert_eq!(
        comm(pid).as_deref(),
        Some("nginx"),
        "MainPID is a real process named nginx"
    );
    assert!(nginx.protected_reason.is_none());
    assert!(find(&snap, UnitScope::System, "sshd.service")
        .protected_reason
        .is_some());
    let sshd_pid = find(&snap, UnitScope::System, "sshd.service")
        .main_pid
        .expect("sshd pid");
    assert_eq!(comm(sshd_pid).as_deref(), Some("sshd"));
    assert_eq!(
        snap.units
            .iter()
            .filter(|u| u.active_state == UnitActiveState::Failed)
            .count(),
        1,
        "exactly one failed unit"
    );

    // The showcase agent's own PID is crabeye-agent.service's MainPID.
    std::fs::write(&p.agent_pid_file, format!("{}\n", std::process::id())).expect("pid file");
    let snap = sd.snapshot().await;
    assert_eq!(
        find(&snap, UnitScope::System, "crabeye-agent.service").main_pid,
        Some(std::process::id())
    );

    let docker = docker(p);
    assert_eq!(docker.capability().await, ModuleState::Available);
    let d = docker.snapshot().await;
    assert_eq!(d.state, ModuleState::Available);
    assert!(d.engine_version.is_some());
    let blog = d
        .stacks
        .iter()
        .find(|s| s.project.as_str() == "blog")
        .expect("blog stack");
    assert_eq!((blog.total, blog.services.len()), (3, 3));
    let monitoring = d
        .stacks
        .iter()
        .find(|s| s.project.as_str() == "monitoring")
        .expect("monitoring");
    assert!(monitoring.protected_count >= 1);
    let web = d
        .containers
        .iter()
        .find(|c| c.name == "blog-web-1")
        .expect("blog-web-1");
    let web_pid = web.pid.expect("State.Pid");
    assert_eq!(comm(web_pid).as_deref(), Some("nginx"));
    assert_ne!(
        web_pid, pid,
        "the container and the unit run separate processes"
    );
    assert!(d
        .containers
        .iter()
        .any(|c| c.name.starts_with("crabeye-") && c.protected_reason.is_some()));
    assert!(d
        .containers
        .iter()
        .any(|c| c.state == ContainerState::Exited));
    assert!(d
        .containers
        .iter()
        .flat_map(|c| &c.ports)
        .any(|p| p.exposure.is_some()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unit_jobs_change_state_pids_and_respect_the_agent_guardrails() {
    let Some(sim) = start_sim() else { return };
    let p = &sim.paths;
    let sd = systemd(p);
    let before = sd.snapshot().await;
    let old = find(&before, UnitScope::System, "nginx.service")
        .main_pid
        .expect("pid");

    let v = sd
        .execute(&sys("nginx.service"), SystemdUnitAction::Restart)
        .await;
    assert_eq!(v.status, ActionStatus::Succeeded, "{}", v.message);
    let after = sd.snapshot().await;
    let new = find(&after, UnitScope::System, "nginx.service")
        .main_pid
        .expect("new pid");
    assert_ne!(old, new, "restart starts a new MainPID");
    assert_eq!(comm(new).as_deref(), Some("nginx"));
    wait_until("the old nginx process to exit", || !alive(old));

    let v = sd
        .execute(&sys("nginx.service"), SystemdUnitAction::Stop)
        .await;
    assert_eq!(v.status, ActionStatus::Succeeded, "{}", v.message);
    let s = sd.snapshot().await;
    let n = find(&s, UnitScope::System, "nginx.service");
    assert_eq!(
        (n.active_state, n.main_pid),
        (UnitActiveState::Inactive, None)
    );
    wait_until("the stopped nginx process to exit", || !alive(new));
    let v = sd
        .execute(&sys("nginx.service"), SystemdUnitAction::Start)
        .await;
    assert_eq!(v.status, ActionStatus::Succeeded, "{}", v.message);
    let s = sd.snapshot().await;
    assert_eq!(
        find(&s, UnitScope::System, "nginx.service").active_state,
        UnitActiveState::Active
    );

    // The agent refuses protected units before any bus call reaches the sim.
    let v = sd
        .execute(&sys("sshd.service"), SystemdUnitAction::Stop)
        .await;
    assert_eq!(v.status, ActionStatus::Denied, "{}", v.message);
    let v = sd
        .execute(&sys("tailscaled.service"), SystemdUnitAction::Restart)
        .await;
    assert_eq!(v.status, ActionStatus::Denied, "{}", v.message);
    let log = calls(&p.calls_log);
    assert!(log.contains("RestartUnit nginx.service"), "{log}");
    assert!(
        !log.contains("sshd") && !log.contains("tailscaled"),
        "{log}"
    );

    // The failed oneshot fails again; reloading an inactive unit is refused.
    let failed = before
        .units
        .iter()
        .find(|u| u.active_state == UnitActiveState::Failed)
        .expect("failed unit");
    let v = sd
        .execute(&sys(failed.name.as_str()), SystemdUnitAction::Start)
        .await;
    assert_eq!(v.status, ActionStatus::Failed, "{}", v.message);
    assert!(v.message.contains("failed"), "{}", v.message);
    let v = sd
        .execute(&sys("apache2.service"), SystemdUnitAction::Reload)
        .await;
    assert_eq!(v.status, ActionStatus::Failed, "{}", v.message);

    // Unknown units come back as NoSuchUnit (failed), user units work too.
    let v = sd
        .execute(&sys("nope.service"), SystemdUnitAction::Start)
        .await;
    assert_eq!(v.status, ActionStatus::Failed, "{}", v.message);
    let uid = nix::unistd::geteuid().as_raw();
    let user = before
        .units
        .iter()
        .find(|u| u.scope == UnitScope::User { uid } && u.main_pid.is_some())
        .expect("a running user service");
    let v = sd
        .execute(
            &UnitRef {
                scope: UnitScope::User { uid },
                name: user.name.clone(),
            },
            SystemdUnitAction::Restart,
        )
        .await;
    assert_eq!(v.status, ActionStatus::Succeeded, "{}", v.message);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slices_aliases_and_power_targets_never_reach_the_simulated_systemd() {
    let Some(sim) = start_sim() else { return };
    let p = &sim.paths;
    let sd = systemd(p);
    for (name, action, why) in [
        ("system.slice", SystemdUnitAction::Stop, "only .service, .socket and .timer"),
        ("poweroff.target", SystemdUnitAction::Start, "only .service, .socket and .timer"),
        ("systemd-poweroff.service", SystemdUnitAction::Start, "power/run-state"),
        (
            "dbus-org.freedesktop.resolve1.service",
            SystemdUnitAction::Stop,
            "alias of systemd-resolved.service",
        ),
        (
            "dbus-org.freedesktop.resolve1.service",
            SystemdUnitAction::Restart,
            "alias of systemd-resolved.service",
        ),
        ("systemd-resolved.service", SystemdUnitAction::Stop, "protected unit"),
    ] {
        let v = sd.execute(&sys(name), action).await;
        assert_eq!(v.status, ActionStatus::Denied, "{name} {action:?}: {}", v.message);
        assert!(v.message.contains(why), "{name}: {}", v.message);
    }
    let log = calls(&p.calls_log);
    for bad in ["system.slice", "poweroff", "resolve1", "systemd-resolved"] {
        assert!(!log.contains(bad), "{bad} reached the sim: {log}");
    }
    // The alias still resolves for a start (bringing a protected unit up).
    let v = sd
        .execute(&sys("dbus-org.freedesktop.resolve1.service"), SystemdUnitAction::Start)
        .await;
    assert_eq!(v.status, ActionStatus::Succeeded, "{}", v.message);
    // Ordinary units still pass the bus-side guard (Requires=system.slice,
    // Conflicts=shutdown.target, the real default-dependency shape).
    let v = sd
        .execute(&sys("redis-server.service"), SystemdUnitAction::Restart)
        .await;
    assert_eq!(v.status, ActionStatus::Succeeded, "{}", v.message);
    // R4-M2: nginx and redis Conflicts=shutdown.target, which is RequiredBy=
    // the loaded, inactive power services: starting an ordinary service runs.
    for (name, action) in [
        ("apache2.service", SystemdUnitAction::Start),
        ("apache2.service", SystemdUnitAction::Restart),
        ("apache2.service", SystemdUnitAction::Stop),
    ] {
        let v = sd.execute(&sys(name), action).await;
        assert_eq!(v.status, ActionStatus::Succeeded, "{name} {action:?}: {}", v.message);
    }
    let log = calls(&p.calls_log);
    assert!(
        !log.contains("systemd-poweroff") && !log.contains("shutdown.target"),
        "no job on a power unit: {log}"
    );
    let snap = sd.snapshot().await;
    assert!(
        snap.units.iter().all(|u| !u.name.as_str().ends_with(".slice")
            && !u.name.as_str().ends_with(".target")
            && !u.name.as_str().starts_with("systemd-poweroff")
            && !u.name.as_str().starts_with("systemd-reboot")
            && !u.name.as_str().starts_with("systemd-halt")),
        "graph-only units are not listed"
    );
    let resolved = find(&snap, UnitScope::System, "systemd-resolved.service");
    assert_eq!(
        resolved.blocked_actions,
        vec![SystemdUnitAction::Stop, SystemdUnitAction::Restart]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_container_runtime_units_never_reach_the_simulated_systemd() {
    // R3-M1: stopping docker.socket (RequiredBy=docker.service), docker.service
    // or containerd.service would stop every container, protected crabeye-hub
    // and the labelled node-exporter included.
    let Some(sim) = start_sim() else { return };
    let p = &sim.paths;
    let sd = systemd(p);
    for (name, action) in [
        ("docker.socket", SystemdUnitAction::Stop),
        ("docker.socket", SystemdUnitAction::Restart),
        ("docker.service", SystemdUnitAction::Stop),
        ("docker.service", SystemdUnitAction::Restart),
        ("containerd.service", SystemdUnitAction::Stop),
        ("containerd.service", SystemdUnitAction::Restart),
    ] {
        let v = sd.execute(&sys(name), action).await;
        assert_eq!(v.status, ActionStatus::Denied, "{name} {action:?}: {}", v.message);
        assert!(v.message.contains("container runtime"), "{name}: {}", v.message);
    }
    let log = calls(&p.calls_log);
    for bad in ["docker.socket", "docker.service", "containerd"] {
        assert!(!log.contains(bad), "{bad} reached the sim: {log}");
    }
    let snap = sd.snapshot().await;
    for name in ["docker.service", "docker.socket", "containerd.service"] {
        assert_eq!(
            find(&snap, UnitScope::System, name).blocked_actions,
            vec![SystemdUnitAction::Stop, SystemdUnitAction::Restart],
            "{name}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn container_actions_stack_restart_and_external_kills() {
    let Some(sim) = start_sim() else { return };
    let p = &sim.paths;
    let docker = docker(p);
    let d = docker.snapshot().await;
    let by_name = |snap: &crabeye_proto::DockerSnapshot, n: &str| {
        snap.containers
            .iter()
            .find(|c| c.name == n)
            .cloned()
            .unwrap_or_else(|| panic!("{n}"))
    };
    let cache = by_name(&d, "blog-cache-1");
    let cache_pid = cache.pid.expect("pid");
    let v = docker
        .execute_container(&cache.id, &cache.name, DockerContainerAction::Stop)
        .await;
    assert_eq!(v.status, ActionStatus::Succeeded, "{}", v.message);
    let d2 = docker.snapshot().await;
    let c = by_name(&d2, "blog-cache-1");
    assert_eq!((c.state, c.pid), (ContainerState::Exited, None));
    wait_until("the container process to exit", || !alive(cache_pid));
    let v = docker
        .execute_container(&cache.id, &cache.name, DockerContainerAction::Stop)
        .await;
    assert_eq!(v.status, ActionStatus::Succeeded);
    assert!(v.message.contains("already"), "{}", v.message);
    let v = docker
        .execute_container(&cache.id, &cache.name, DockerContainerAction::Start)
        .await;
    assert_eq!(v.status, ActionStatus::Succeeded, "{}", v.message);
    assert_eq!(
        by_name(&docker.snapshot().await, "blog-cache-1").state,
        ContainerState::Running
    );

    let hub = d
        .containers
        .iter()
        .find(|c| c.name.starts_with("crabeye-"))
        .expect("crabeye-*");
    let v = docker
        .execute_container(&hub.id, &hub.name, DockerContainerAction::Restart)
        .await;
    assert_eq!(v.status, ActionStatus::Denied, "{}", v.message);
    assert!(
        !calls(&p.calls_log).contains(&hub.name),
        "no Engine call for a protected container"
    );

    let project = ComposeProjectName::parse("monitoring").expect("project");
    let v = docker.restart_stack(&project).await;
    assert_eq!(v.status, ActionStatus::Succeeded, "{}", v.message);
    let Some(ActionReport::StackRestart(r)) = v.report else {
        panic!("no report")
    };
    assert!(
        !r.skipped_protected.is_empty(),
        "the labelled member is skipped"
    );
    assert!(r.restarted.iter().any(|m| m.name.contains("grafana")));
    assert!(r.failed.is_empty());
    let d3 = docker.snapshot().await;
    let grafana = d3
        .containers
        .iter()
        .find(|c| c.name.contains("grafana"))
        .expect("grafana");
    assert_eq!(grafana.restart_count, 1);

    // A helper killed from outside (e.g. the Processes tab) shows up as an exit.
    let web = by_name(&d3, "blog-web-1");
    let web_pid = web.pid.expect("pid");
    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(web_pid as i32),
        nix::sys::signal::Signal::SIGTERM,
    )
    .expect("kill helper");
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let w = by_name(&docker.snapshot().await, "blog-web-1");
        if w.state == ContainerState::Exited {
            assert_eq!(w.pid, None);
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the external kill was never noticed"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unit_and_container_logs_flow_through_the_agent_streams() {
    let Some(sim) = start_sim() else { return };
    let p = &sim.paths;
    let sd = systemd(p);
    let docker = docker(p);
    let mut ctx = StreamContext::new(Some(sd.clone()), Some(docker.clone()));
    ctx.journalctl = p.journalctl.clone().into_os_string();

    let mut journal = journal_log_stream(&ctx, &sys("nginx.service"));
    let mut lines = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while lines.len() < 200 {
        match tokio::time::timeout_at(deadline, journal.next()).await {
            Ok(Some(LogEvent::Line(l))) => lines.push(l),
            Ok(Some(LogEvent::Error(e))) => panic!("journal error: {e}"),
            Ok(None) | Err(_) => break,
        }
    }
    assert_eq!(lines.len(), 200, "the initial tail is 200 entries");
    assert!(lines
        .iter()
        .all(|l| l.ts_unix_ms.is_some() && !l.text.is_empty()));
    // New lines keep coming while nginx runs (access log chatter) or after a job.
    let v = sd
        .execute(&sys("nginx.service"), SystemdUnitAction::Reload)
        .await;
    assert_eq!(v.status, ActionStatus::Succeeded, "{}", v.message);
    let more = tokio::time::timeout(Duration::from_secs(5), journal.next()).await;
    assert!(
        matches!(more, Ok(Some(LogEvent::Line(_)))),
        "followed lines arrive"
    );

    let d = docker.snapshot().await;
    let web = d
        .containers
        .iter()
        .find(|c| c.name == "blog-web-1")
        .expect("web");
    let mut logs = docker_log_stream(&docker, &web.id).await;
    let first = tokio::time::timeout(Duration::from_secs(5), logs.next()).await;
    match first {
        Ok(Some(LogEvent::Line(l))) => assert!(l.ts_unix_ms.is_some() && !l.text.is_empty()),
        other => panic!("no container log line: {other:?}"),
    }

    // Like Docker, the simulated Engine ends a follow when the container
    // stops; the agent topic sends the stopped notice and re-attaches (a new
    // epoch) when it starts again.
    let (out_tx, mut out_rx) = tokio::sync::mpsc::unbounded_channel();
    let (st_tx, mut st_rx) = tokio::sync::mpsc::channel(8);
    let mut ctx2 = StreamContext::new(None, Some(docker.clone()));
    ctx2.reattach_poll = Duration::from_millis(100);
    let mut tm = TopicManager::new(
        Arc::new(ctx2),
        Lanes {
            out: out_tx,
            stream: st_tx,
        },
    );
    let topic = StreamTopic::Logs {
        source: LogSource::Container { id: web.id.clone() },
    };
    tm.set(topic.clone(), true);
    let first = match tokio::time::timeout(Duration::from_secs(5), st_rx.recv()).await {
        Ok(Some(AgentMessage::LogBatch(b))) => b,
        other => panic!("{other:?}"),
    };
    let v = docker
        .execute_container(&web.id, &web.name, DockerContainerAction::Stop)
        .await;
    assert_eq!(v.status, ActionStatus::Succeeded, "{}", v.message);
    let notice = loop {
        match tokio::time::timeout(Duration::from_secs(5), out_rx.recv()).await {
            Ok(Some(AgentMessage::LogBatch(b))) if b.notice.is_some() => break b,
            Ok(Some(_)) => continue,
            other => panic!("no stopped notice: {other:?}"),
        }
    };
    assert_eq!(notice.notice.as_deref(), Some(CONTAINER_STOPPED_NOTICE));
    assert_eq!(notice.epoch, first.epoch);
    let v = docker
        .execute_container(&web.id, &web.name, DockerContainerAction::Start)
        .await;
    assert_eq!(v.status, ActionStatus::Succeeded, "{}", v.message);
    let again = loop {
        match tokio::time::timeout(Duration::from_secs(5), st_rx.recv()).await {
            Ok(Some(AgentMessage::LogBatch(b))) if b.epoch != first.epoch => break b,
            Ok(Some(_)) => continue,
            other => panic!("no re-attach: {other:?}"),
        }
    };
    assert!(again.epoch > first.epoch);
    assert_eq!(again.seq, 0);
    assert!(!again.lines.is_empty());
    tm.set(topic, false);
}

#[test]
fn stopping_the_sim_tears_down_helpers_buses_and_sockets() {
    let Some(mut sim) = start_sim() else { return };
    let rt = tokio::runtime::Runtime::new().expect("rt");
    let (pids, sockets): (Vec<u32>, Vec<PathBuf>) = rt.block_on(async {
        let snap = systemd(&sim.paths).snapshot().await;
        let d = docker(&sim.paths).snapshot().await;
        let mut pids: Vec<u32> = snap.units.iter().filter_map(|u| u.main_pid).collect();
        pids.extend(d.containers.iter().filter_map(|c| c.pid));
        (
            pids,
            vec![
                sim.paths.system_bus.clone(),
                sim.paths.user_bus.clone(),
                sim.paths.docker_socket.clone(),
            ],
        )
    });
    assert!(pids.len() >= 8, "{pids:?}");
    let mut child = sim.child.take().expect("child");
    term(&child);
    let status = child.wait().expect("wait");
    assert!(status.success(), "clean exit on SIGTERM: {status}");
    wait_until("every helper process to exit", || {
        pids.iter().all(|p| !alive(*p))
    });
    for s in sockets {
        assert!(!s.exists(), "{} removed", s.display());
    }
}

/// Status code of one raw HTTP request to the simulated Engine (no bollard:
/// the agent's allowlist could never send these).
fn raw_status(socket: &Path, method: &str, path: &str) -> u16 {
    use std::io::{Read, Write};
    let mut s = std::os::unix::net::UnixStream::connect(socket).expect("connect");
    write!(s, "{method} {path} HTTP/1.1\r\nHost: docker\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").expect("write");
    let mut buf = String::new();
    let _ = s.read_to_string(&mut buf);
    buf.split_whitespace().nth(1).and_then(|c| c.parse().ok()).unwrap_or(0)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_engine_serves_df_and_a_volume_safe_prune() {
    use crabeye_agent::docker::reclaim::{disk_usage, run};
    use crabeye_proto::DockerPruneTarget;
    let Some(sim) = start_sim() else { return };
    let d = docker(&sim.paths);
    assert_eq!(d.probe().await.0, ModuleState::Available);
    let df = disk_usage(&d).await;
    assert_eq!(df.state, ModuleState::Available, "{:?}", df.detail);
    assert_eq!(df.dangling_images, 2);
    assert!(df.dangling_images_bytes > 0);
    assert!(df.images.reclaimable_bytes > 0);
    assert!(df.build_cache.reclaimable_bytes > 0);
    assert_eq!(df.volumes.count, 3);
    let cand: Vec<(&str, bool)> = df.stopped_containers.iter().map(|c| (c.name.as_str(), c.protected_reason.is_some())).collect();
    for want in [("crabeye-backup", true), ("db-snapshot", true), ("old-migration", false), ("restic-backup", false)] {
        assert!(cand.contains(&want), "{want:?} in {cand:?}");
    }
    let old = df.stopped_containers.iter().find(|c| c.name == "old-migration").expect("old-migration");
    assert!(old.size_rw_bytes.unwrap_or(0) > 0);
    // Calls outside the allowlist are refused and logged.
    assert_eq!(raw_status(&sim.paths.docker_socket, "DELETE", &format!("/v1.47/containers/{}?force=true", old.id)), 400);
    assert_eq!(raw_status(&sim.paths.docker_socket, "DELETE", &format!("/v1.47/containers/{}?v=true", old.id)), 400);
    assert_eq!(raw_status(&sim.paths.docker_socket, "POST", "/v1.47/volumes/prune"), 404);
    assert_eq!(raw_status(&sim.paths.docker_socket, "DELETE", "/v1.47/volumes/blog_pgdata"), 404);
    assert_eq!(raw_status(&sim.paths.docker_socket, "POST", "/v1.47/images/prune?filters=%7B%22dangling%22%3A%5B%22false%22%5D%7D"), 400);
    let v = run(&d, &DockerPruneTarget::ALL).await;
    assert_eq!(v.status, ActionStatus::Succeeded, "{}", v.message);
    let Some(ActionReport::DockerPrune(r)) = &v.report else { panic!("no report") };
    let mut removed: Vec<&str> = r.removed_containers.iter().map(|m| m.name.as_str()).collect();
    removed.sort();
    assert_eq!(removed, vec!["old-migration", "restic-backup"]);
    let mut kept: Vec<&str> = r.skipped_protected.iter().map(|m| m.name.as_str()).collect();
    kept.sort();
    assert_eq!(kept, vec!["crabeye-backup", "db-snapshot"]);
    assert_eq!(r.images_deleted, 2);
    assert!(r.build_cache_records_deleted > 0);
    assert!(r.total_reclaimed_bytes() > 0);
    let after = disk_usage(&d).await;
    assert_eq!(after.dangling_images, 0);
    let names: Vec<&str> = after.stopped_containers.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, vec!["crabeye-backup", "db-snapshot"]);
    assert_eq!(after.volumes, df.volumes, "volumes untouched");
    let log = calls(&sim.paths.calls_log);
    assert!(log.contains("docker remove old-migration"), "{log}");
    assert!(!log.contains("docker remove crabeye-backup") && !log.contains("docker remove db-snapshot"), "{log}");
    assert!(log.contains("docker REFUSED POST /v1.47/volumes/prune"), "{log}");
    assert!(!log.lines().any(|l| l.contains("/volumes") && !l.contains("REFUSED")), "{log}");
}
