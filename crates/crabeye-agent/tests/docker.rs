//! P2-M3: Docker over bollard against a fake Engine on a temp Unix socket.

mod support;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use crabeye_agent::actions::ActionRunner;
use crabeye_agent::docker::model::{
    canonical_name, container_protection_any, cpu_percent, group_stacks, parse_rfc3339_ms,
    protected_label_value, split_timestamp, LineSplitter,
};
use crabeye_agent::docker::{DockerActionHandler, DockerModule, DockerSettings};
use crabeye_proto::{
    ActionReport, ActionRequest, ActionStatus, ComposeProjectName, ContainerId, ContainerState,
    DockerContainerAction, DockerStackRestart, Exposure, ModuleState,
};
use futures_util::StreamExt;
use support::fake_docker::{container, hex_id, in_stack, FakeContainer, FakeDocker};

type PortView<'a> = (u16, Option<u16>, Option<&'a str>, Option<Exposure>);

fn settings(socket: PathBuf) -> DockerSettings {
    DockerSettings {
        socket,
        extra_protected_containers: vec!["vault".into()],
        connect_timeout: Duration::from_secs(2),
    }
}

fn cid(n: u8) -> ContainerId {
    ContainerId::parse(&hex_id(n)).expect("id")
}

fn project(p: &str) -> ComposeProjectName {
    ComposeProjectName::parse(p).expect("project")
}

fn demo() -> Vec<FakeContainer> {
    let mut web = in_stack(container(1, "demo-web-1", "running"), "demo", "web");
    web.ports = vec![
        (80, Some(8080), Some("0.0.0.0".into()), "tcp".into()),
        (80, Some(8080), Some("::".into()), "tcp".into()),
        (9000, Some(9000), Some("127.0.0.1".into()), "tcp".into()),
        (53, Some(5353), Some("100.85.184.35".into()), "udp".into()),
        (8443, None, None, "tcp".into()),
    ];
    web.health = Some("healthy".into());
    let db = in_stack(container(2, "demo-db-1", "running"), "demo", "db");
    let mut guard = in_stack(container(3, "demo-guard-1", "running"), "demo", "guard");
    guard.labels.insert("crabeye.protected".into(), "true".into());
    let hub = container(4, "crabeye-hub", "running");
    let mut bad = container(5, "odd", "exited");
    bad.labels
        .insert("com.docker.compose.project".into(), "-bad project".into());
    let vault = container(6, "vault", "running");
    let mut garbage = container(7, "worker", "running");
    garbage.labels.insert("crabeye.protected".into(), "maybe".into());
    let mut not_hex = container(8, "short-id", "running");
    not_hex.id = "abc123".into();
    vec![web, db, guard, hub, bad, vault, garbage, not_hex]
}

async fn module(fake: &FakeDocker) -> DockerModule {
    let m = DockerModule::new(settings(fake.socket.clone()));
    let (state, detail) = m.probe().await;
    assert_eq!(state, ModuleState::Available, "{detail:?}");
    m
}

// ---- probe (E33) ----------------------------------------------------------------

#[tokio::test]
async fn missing_and_refused_sockets_are_unavailable() {
    let dir = tempfile::tempdir().expect("tmp");
    let m = DockerModule::new(settings(dir.path().join("docker.sock")));
    let (state, detail) = m.probe().await;
    assert_eq!(state, ModuleState::Unavailable);
    assert!(detail.as_deref().unwrap_or("").starts_with("no "), "{detail:?}");
    let snap = m.snapshot().await;
    assert_eq!(snap.state, ModuleState::Unavailable);
    assert!(snap.containers.is_empty());

    // A socket file with nobody listening: ECONNREFUSED.
    let path = dir.path().join("dead.sock");
    drop(std::os::unix::net::UnixListener::bind(&path).expect("bind"));
    let m = DockerModule::new(settings(path));
    let (state, detail) = m.probe().await;
    assert_eq!(state, ModuleState::Unavailable, "{detail:?}");
    assert!(detail.as_deref().unwrap_or("").contains("refused"), "{detail:?}");
}

#[tokio::test]
async fn eacces_on_the_docker_socket_is_restricted() {
    if nix::unistd::geteuid().is_root() {
        eprintln!("SKIP: root ignores socket permissions, EACCES cannot be produced");
        return;
    }
    let fake = FakeDocker::start(demo()).await;
    std::fs::set_permissions(&fake.socket, std::fs::Permissions::from_mode(0o000)).expect("chmod");
    let m = DockerModule::new(settings(fake.socket.clone()));
    let (state, detail) = m.probe().await;
    std::fs::set_permissions(&fake.socket, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    assert_eq!(state, ModuleState::Restricted);
    assert!(detail.as_deref().unwrap_or("").contains("docker group"), "{detail:?}");
}

#[tokio::test]
async fn ping_ok_is_available_with_the_engine_version() {
    let fake = FakeDocker::start(demo()).await;
    let m = module(&fake).await;
    assert_eq!(m.capability().await, ModuleState::Available);
    let snap = m.snapshot().await;
    assert_eq!(snap.engine_version.as_deref(), Some("27.3.1-fake"));
    assert!(fake.unexpected().is_empty(), "{:?}", fake.unexpected());
}

/// A real Engine older than the client's default API (here 1.44 against
/// bollard's 1.57) answers 400 "client version is too new" to every versioned
/// request until the client negotiates down. Found on agent-hub (Docker 29.7.2,
/// API 1.55): the probe said Unavailable although the socket answered.
#[tokio::test]
async fn an_engine_older_than_the_default_api_is_available_after_negotiation() {
    let fake = FakeDocker::start_with_max_api(demo(), Some(44)).await;
    let m = module(&fake).await;
    assert_eq!(m.capability().await, ModuleState::Available);
    let snap = m.snapshot().await;
    assert_eq!(snap.state, ModuleState::Available, "{:?}", snap.detail);
    assert!(!snap.containers.is_empty());
    let seen = fake.seen();
    assert!(
        seen.iter().any(|r| r.contains("/v1.44/")),
        "requests should use the negotiated API version: {seen:?}"
    );
    assert!(fake.unexpected().is_empty(), "{:?}", fake.unexpected());
}

// ---- snapshot: rows, ports, protection, stacks (E23, E24, E32, E35) -----------

#[tokio::test]
async fn snapshot_maps_rows_ports_protection_and_stacks() {
    let fake = FakeDocker::start(demo()).await;
    let m = module(&fake).await;
    let snap = m.snapshot().await;
    let names: Vec<&str> = snap.containers.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(
        names,
        vec!["crabeye-hub", "demo-db-1", "demo-guard-1", "demo-web-1", "odd", "vault", "worker"],
        "sorted by name; a non-hex id is left out"
    );
    let by = |n: &str| snap.containers.iter().find(|c| c.name == n).expect(n);
    let web = by("demo-web-1");
    assert_eq!(web.id, cid(1));
    assert_eq!(web.state, ContainerState::Running);
    assert_eq!(web.pid, Some(3001));
    assert_eq!(web.health.as_deref(), Some("healthy"));
    assert_eq!(web.compose_project, Some(project("demo")));
    assert_eq!(web.compose_service.as_deref(), Some("web"));
    assert_eq!(web.created_unix_ms, 1_766_620_800_000);
    let exp: Vec<PortView<'_>> = web
        .ports
        .iter()
        .map(|p| (p.container_port, p.host_port, p.host_ip.as_deref(), p.exposure))
        .collect();
    assert!(exp.contains(&(80, Some(8080), Some("0.0.0.0"), Some(Exposure::Public))));
    assert!(exp.contains(&(80, Some(8080), Some("::"), Some(Exposure::Public))));
    assert!(exp.contains(&(9000, Some(9000), Some("127.0.0.1"), Some(Exposure::Loopback))));
    assert!(exp.contains(&(53, Some(5353), Some("100.85.184.35"), Some(Exposure::Tailscale))));
    assert!(exp.contains(&(8443, None, None, None)), "unpublished: no exposure");
    assert!(web.protected_reason.is_none());

    assert!(by("crabeye-hub").protected_reason.is_some(), "crabeye-* name");
    assert!(by("demo-guard-1").protected_reason.is_some(), "label");
    assert!(by("worker").protected_reason.is_some(), "garbage label fails closed");
    assert!(by("vault").protected_reason.as_deref().unwrap_or("").contains("extra_protected_containers"));
    let odd = by("odd");
    assert_eq!(odd.compose_project, None, "invalid project label -> no stack");
    assert_eq!(odd.state, ContainerState::Exited);
    assert_eq!(odd.pid, None);

    assert_eq!(snap.stacks.len(), 1);
    let s = &snap.stacks[0];
    assert_eq!(s.project, project("demo"));
    assert_eq!(s.services, vec!["db", "guard", "web"]);
    assert_eq!(s.container_ids, vec![cid(2), cid(3), cid(1)], "sorted by name");
    assert_eq!((s.running, s.total, s.protected_count), (3, 3, 1));
    assert!(fake.unexpected().is_empty(), "{:?}", fake.unexpected());
}

#[tokio::test]
async fn container_events_reach_the_change_stream() {
    let fake = FakeDocker::start(demo()).await;
    let m = module(&fake).await;
    let mut changes = m.change_stream().await;
    // The stream is lazy: the events request opens on the first poll, so keep
    // emitting until one arrives.
    let emitter = fake.clone();
    let pump = tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_millis(50)).await;
            emitter.emit_event("die", &hex_id(1));
        }
    });
    let got = tokio::time::timeout(Duration::from_secs(5), changes.next()).await;
    pump.abort();
    assert!(matches!(got, Ok(Some(()))), "{got:?}");
    assert!(
        fake.seen().iter().any(|s| s.contains("/events") && s.contains("container")),
        "{:?}",
        fake.seen()
    );
}

// ---- container actions (E23, E24, E26, E27) -----------------------------------

#[tokio::test]
async fn protected_containers_refuse_stop_and_restart_before_any_call() {
    let fake = FakeDocker::start(demo()).await;
    let m = module(&fake).await;
    for (n, name) in [(4, "crabeye-hub"), (3, "demo-guard-1"), (7, "worker"), (6, "vault")] {
        for action in [DockerContainerAction::Stop, DockerContainerAction::Restart] {
            let v = m.execute_container(&cid(n), name, action).await;
            assert_eq!(v.status, ActionStatus::Denied, "{name} {action:?}: {v:?}");
            assert!(v.message.contains("protected container"), "{v:?}");
        }
    }
    // The UI may send the name with Docker's leading '/'.
    let v = m.execute_container(&cid(4), "/crabeye-hub", DockerContainerAction::Stop).await;
    assert_eq!(v.status, ActionStatus::Denied, "{v:?}");
    assert!(fake.calls().is_empty(), "{:?}", fake.calls());
    // Start stays allowed (already running -> 304 -> succeeded).
    let v = m.execute_container(&cid(4), "crabeye-hub", DockerContainerAction::Start).await;
    assert_eq!(v.status, ActionStatus::Succeeded, "{v:?}");
    assert!(v.message.contains("already started"), "{v:?}");
}

#[tokio::test]
async fn a_renamed_container_is_refused() {
    let fake = FakeDocker::start(demo()).await;
    let m = module(&fake).await;
    fake.rename(&hex_id(1), "crabeye-sneaky");
    let v = m.execute_container(&cid(1), "demo-web-1", DockerContainerAction::Restart).await;
    assert_eq!(v.status, ActionStatus::Denied, "{v:?}");
    assert!(v.message.contains("container name changed"), "{v:?}");
    assert!(fake.calls().is_empty());
}

#[tokio::test]
async fn start_stop_restart_and_not_modified() {
    let fake = FakeDocker::start(demo()).await;
    let m = module(&fake).await;
    let v = m.execute_container(&cid(1), "demo-web-1", DockerContainerAction::Restart).await;
    assert_eq!(v.status, ActionStatus::Succeeded, "{v:?}");
    let v = m.execute_container(&cid(1), "demo-web-1", DockerContainerAction::Stop).await;
    assert_eq!(v.status, ActionStatus::Succeeded, "{v:?}");
    let v = m.execute_container(&cid(1), "demo-web-1", DockerContainerAction::Stop).await;
    assert_eq!(v.status, ActionStatus::Succeeded, "{v:?}");
    assert!(v.message.contains("already stopped"), "304: {v:?}");
    let v = m.execute_container(&cid(1), "demo-web-1", DockerContainerAction::Start).await;
    assert_eq!(v.status, ActionStatus::Succeeded, "{v:?}");
    assert!(!v.message.contains("already"), "{v:?}");
    assert!(fake.seen().iter().any(|s| s.contains("/stop?") && s.contains("t=10")), "{:?}", fake.seen());
    let v = m.execute_container(&cid(99), "ghost", DockerContainerAction::Start).await;
    assert_eq!(v.status, ActionStatus::Failed, "{v:?}");
    assert!(v.message.contains("no such container"), "{v:?}");
    fake.script("restart", "demo-db-1", 500);
    let v = m.execute_container(&cid(2), "demo-db-1", DockerContainerAction::Restart).await;
    assert_eq!(v.status, ActionStatus::Failed, "{v:?}");
    assert!(fake.unexpected().is_empty(), "{:?}", fake.unexpected());
}

// ---- stack restart (E28-E32) ---------------------------------------------------

fn stack_report(v: &crabeye_agent::actions::Verdict) -> &crabeye_proto::StackRestartReport {
    match v.report.as_ref() {
        Some(ActionReport::StackRestart(r)) => r,
        Some(other) => panic!("stack restart verdict carries a stack report, got {other:?}"),
        None => panic!("stack restart verdict carries a report: {v:?}"),
    }
}

#[tokio::test]
async fn stack_restart_skips_protected_members_and_reports_them() {
    let fake = FakeDocker::start(demo()).await;
    let m = module(&fake).await;
    let v = m.restart_stack(&project("demo")).await;
    assert_eq!(v.status, ActionStatus::Succeeded, "{v:?}");
    let r = stack_report(&v);
    let names = |ms: &[crabeye_proto::StackMember]| ms.iter().map(|x| x.name.clone()).collect::<Vec<_>>();
    assert_eq!(names(&r.restarted), vec!["demo-db-1", "demo-web-1"]);
    assert_eq!(names(&r.skipped_protected), vec!["demo-guard-1"]);
    assert!(r.failed.is_empty());
    assert_eq!(v.message, r.summary());
    assert!(!fake.calls().iter().any(|c| c.contains("guard")), "{:?}", fake.calls());
    assert!(
        fake.seen().iter().any(|s| s.contains("/containers/json") && s.contains("label")),
        "the list is filtered by the project label: {:?}",
        fake.seen()
    );
}

#[tokio::test]
async fn a_stack_of_only_protected_members_is_denied() {
    let mut a = in_stack(container(1, "crabeye-hub", "running"), "core", "hub");
    a.labels.insert("crabeye.protected".into(), "true".into());
    let b = in_stack(container(2, "crabeye-agent", "running"), "core", "agent");
    let fake = FakeDocker::start(vec![a, b]).await;
    let m = module(&fake).await;
    let v = m.restart_stack(&project("core")).await;
    assert_eq!(v.status, ActionStatus::Denied, "{v:?}");
    let r = stack_report(&v);
    assert!(r.restarted.is_empty());
    assert_eq!(r.skipped_protected.len(), 2);
    assert!(fake.calls().is_empty());
}

#[tokio::test]
async fn a_member_failing_mid_way_does_not_stop_the_rest() {
    let mut cs = demo();
    cs.push(in_stack(container(9, "demo-zz-1", "running"), "demo", "zz"));
    let fake = FakeDocker::start(cs).await;
    fake.script("restart", "demo-web-1", 500);
    let m = module(&fake).await;
    let v = m.restart_stack(&project("demo")).await;
    assert_eq!(v.status, ActionStatus::Failed, "{v:?}");
    let r = stack_report(&v);
    assert_eq!(r.failed.len(), 1);
    assert_eq!(r.failed[0].name, "demo-web-1");
    assert!(r.failed[0].error.contains("500"), "{:?}", r.failed);
    let restarted: Vec<_> = r.restarted.iter().map(|x| x.name.as_str()).collect();
    assert_eq!(restarted, vec!["demo-db-1", "demo-zz-1"], "the member after the failure still ran");
}

#[tokio::test]
async fn stack_restart_is_sequential() {
    let fake = FakeDocker::start(demo()).await;
    fake.set_delay(60);
    let m = module(&fake).await;
    let v = m.restart_stack(&project("demo")).await;
    assert_eq!(v.status, ActionStatus::Succeeded, "{v:?}");
    assert_eq!(
        fake.calls(),
        vec![
            "restart:begin:demo-db-1",
            "restart:end:demo-db-1",
            "restart:begin:demo-web-1",
            "restart:end:demo-web-1"
        ],
        "never two restarts in flight"
    );
}

#[tokio::test]
async fn an_unknown_project_fails_with_no_containers() {
    let fake = FakeDocker::start(demo()).await;
    let m = module(&fake).await;
    let v = m.restart_stack(&project("nope")).await;
    assert_eq!(v.status, ActionStatus::Failed, "{v:?}");
    assert!(v.message.contains("no containers"), "{v:?}");
}

#[tokio::test]
async fn the_runner_routes_docker_requests_with_their_report() {
    let fake = FakeDocker::start(demo()).await;
    let m = Arc::new(module(&fake).await);
    let runner = Arc::new(ActionRunner::new(vec![]).with_async(Arc::new(DockerActionHandler::new(m))));
    let r = runner
        .clone()
        .run(
            "s1".into(),
            ActionRequest::DockerStackRestart(DockerStackRestart { project: project("demo") }),
        )
        .await;
    assert_eq!(r.status, ActionStatus::Succeeded, "{r:?}");
    assert!(matches!(r.report, Some(ActionReport::StackRestart(_))));
    let r = runner
        .run(
            "c1".into(),
            ActionRequest::DockerContainer {
                id: cid(4),
                name: "crabeye-hub".into(),
                action: DockerContainerAction::Stop,
            },
        )
        .await;
    assert_eq!(r.status, ActionStatus::Denied, "{r:?}");
    assert!(r.report.is_none());
}

// ---- engine streams and pure helpers -------------------------------------------

#[tokio::test]
async fn engine_stats_and_logs_streams() {
    let mut cs = demo();
    cs[0].logs = vec![(false, "hello".into()), (true, "oops".into()), (false, "bye".into())];
    let fake = FakeDocker::start(cs).await;
    let m = module(&fake).await;
    let engine = m.engine().await.expect("engine");
    let mut stats = engine.stats(&hex_id(1));
    let s = tokio::time::timeout(Duration::from_secs(5), stats.next())
        .await
        .expect("sample in time")
        .expect("one sample")
        .expect("ok");
    assert_eq!((s.total, s.pre_total, s.system, s.pre_system, s.online_cpus), (200, 100, 2000, 1000, 2));
    assert_eq!((s.mem_used, s.mem_limit), (50_000_000, 100_000_000));
    assert_eq!((s.net_rx, s.net_tx), (1001, 2002), "summed over interfaces");
    assert_eq!((s.blk_read, s.blk_write), (4100, 8192), "op names compared case-insensitively");
    assert_eq!(s.pids, 3);
    assert!((cpu_percent(s.total, s.pre_total, s.system, s.pre_system, s.online_cpus) - 20.0).abs() < 1e-3);

    let mut logs = engine.logs(&hex_id(1), 200, false);
    let mut split = LineSplitter::default();
    let mut lines = Vec::new();
    while let Some(chunk) = tokio::time::timeout(Duration::from_secs(5), logs.next()).await.expect("in time") {
        let chunk = chunk.expect("chunk");
        for l in split.push(&chunk.bytes) {
            lines.push((chunk.stderr, l));
        }
    }
    assert_eq!(lines.len(), 3, "{lines:?}");
    assert!(!lines[0].0 && lines[1].0, "stderr frames are flagged");
    let (ts, text) = split_timestamp(&lines[1].1);
    assert_eq!(text, "oops");
    assert_eq!(ts, Some(1_798_192_801_001));
    assert!(
        fake.seen().iter().any(|s| s.contains("/logs?") && s.contains("tail=200") && s.contains("timestamps=true")),
        "{:?}",
        fake.seen()
    );
}

#[test]
fn rfc3339_and_line_splitting() {
    assert_eq!(parse_rfc3339_ms("1970-01-01T00:00:00Z"), Some(0));
    assert_eq!(parse_rfc3339_ms("2026-12-25T10:00:00.123456789Z"), Some(1_798_192_800_123));
    assert_eq!(parse_rfc3339_ms("2026-12-25T12:00:00+02:00"), Some(1_798_192_800_000));
    assert_eq!(parse_rfc3339_ms("2026-12-25 10:00:00Z"), None);
    assert_eq!(parse_rfc3339_ms("nonsense"), None);
    assert_eq!(split_timestamp("plain line"), (None, "plain line"));

    let mut s = LineSplitter::default();
    assert!(s.push(b"par").is_empty());
    assert_eq!(s.push(b"tial\r\nnext\nla"), vec!["partial", "next"]);
    assert_eq!(s.finish().as_deref(), Some("la"));
    assert_eq!(s.finish(), None);
    let big = vec![b'x'; crabeye_proto::LOG_LINE_MAX_BYTES * 3];
    assert_eq!(s.push(&big).len(), 1, "a runaway line is flushed, memory stays bounded");
}

#[test]
fn cpu_percent_guards_against_bad_deltas() {
    assert_eq!(cpu_percent(100, 200, 2000, 1000, 2), 0.0, "counter went backwards");
    assert_eq!(cpu_percent(200, 100, 1000, 1000, 2), 0.0, "no system delta");
    assert!((cpu_percent(150, 100, 1100, 1000, 4) - 200.0).abs() < 1e-3);
    assert!(group_stacks(&[]).is_empty());
}

// ---- allowlist (E34) ----------------------------------------------------------

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).expect("read_dir") {
        let p = e.expect("entry").path();
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

#[test]
fn only_allowlisted_docker_calls_exist_in_the_agent() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    let forbidden = [
        "create_container",
        "create_exec",
        "start_exec",
        "inspect_exec",
        "resize_exec",
        "remove_container",
        "kill_container",
        "rename_container",
        "update_container",
        "pause_container",
        "unpause_container",
        "prune_",
        "commit_container",
        "upload_to_container",
        "download_from_container",
        "export_container",
        "attach_container",
        "create_image",
        "build_image",
        "import_image",
        "remove_image",
        "push_image",
        "tag_image",
        "create_volume",
        "remove_volume",
        "create_network",
        "remove_network",
        "connect_network",
        "disconnect_network",
        "create_service",
        "create_secret",
        "init_swarm",
        "join_swarm",
    ];
    // Phase 4 (plan 6.4): strict, counted exceptions in docker/engine.rs only.
    let engine_exactly_once = ["remove_container", "prune_images", "prune_build"];
    // Forbidden everywhere, engine.rs included, with no exception.
    let always_forbidden = [
        "prune_volumes",
        "remove_volume",
        "prune_containers",
        "prune_networks",
        "prune_system",
        "remove_image",
        "force: true",
        "v: true",
        "link: true",
    ];
    for f in &files {
        let text = std::fs::read_to_string(f).expect("read");
        let rel = f.strip_prefix(&src).expect("rel");
        let is_engine = rel == Path::new("docker/engine.rs");
        for word in forbidden {
            if is_engine && (word == "prune_" || engine_exactly_once.contains(&word)) {
                continue;
            }
            assert!(!text.contains(word), "{} mentions {word}", f.display());
        }
        for word in always_forbidden {
            assert!(!text.contains(word), "{} mentions {word}", f.display());
        }
        for line in text.lines() {
            if let Some(at) = line.find("\"dangling\"") {
                assert!(!line[at..].contains("\"false\""), "{}: dangling=false: {line}", f.display());
            }
        }
        if is_engine {
            for word in engine_exactly_once {
                assert_eq!(text.matches(word).count(), 1, "docker/engine.rs must mention {word} exactly once");
            }
            assert_eq!(
                text.matches("RemoveContainerOptions { v: false, force: false, link: false }").count(),
                1,
                "the one container removal uses v=false, force=false, link=false"
            );
            for (i, _) in text.match_indices("prune_") {
                let rest = &text[i..];
                assert!(
                    rest.starts_with("prune_images(") || rest.starts_with("prune_build("),
                    "docker/engine.rs: prune_ must be prune_images( or prune_build(: {}",
                    &rest[..rest.len().min(40)]
                );
            }
        }
        if !is_engine {
            assert!(
                !text.contains("bollard::") && !text.contains("use bollard"),
                "{} imports bollard; only docker/engine.rs may",
                f.display()
            );
        }
    }
    assert!(files.iter().any(|f| f.ends_with("docker/engine.rs")));
}

// ---- round 1: every name and the label key in any case (G2-L6) ------------------

#[test]
fn the_canonical_name_and_the_label_in_any_case() {
    let n = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    assert_eq!(canonical_name(&n(&["/web/db", "/postgres"])), "postgres");
    assert_eq!(canonical_name(&n(&["/postgres", "/web/db"])), "postgres");
    assert_eq!(canonical_name(&n(&["/a/b"])), "a/b");
    assert_eq!(canonical_name(&[]), "");
    let l = |pairs: &[(&str, &str)]| {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect::<std::collections::HashMap<_, _>>()
    };
    assert_eq!(protected_label_value(&l(&[("Crabeye.Protected", "true")])), Some("true"));
    assert_eq!(protected_label_value(&l(&[("CRABEYE.PROTECTED", "false")])), Some("false"));
    assert_eq!(
        protected_label_value(&l(&[("crabeye.protected", "false"), ("Crabeye.Protected", "yes")])),
        Some("yes"),
        "a protective spelling wins"
    );
    assert_eq!(protected_label_value(&l(&[("crabeye.protectedx", "true")])), None);
    // Any name, and the alias part of a link name, can protect.
    assert!(container_protection_any(&n(&["/web/hub", "/crabeye-hub"]), &l(&[]), &[]).is_some());
    assert!(container_protection_any(&n(&["/web/crabeye-x", "/app"]), &l(&[]), &[]).is_some());
    assert!(container_protection_any(&n(&["/web/db", "/postgres"]), &l(&[]), &[]).is_none());
    assert!(container_protection_any(&n(&["/postgres"]), &l(&[("Crabeye.Protected", "1")]), &[]).is_some());
}

#[tokio::test]
async fn a_single_container_action_checks_every_name_like_the_snapshot_and_the_stack() {
    // R4-L3: execute_container checked protection on the inspect name only,
    // while the snapshot and the stack restart use every listed name and the
    // alias part of link names. A container linked as `/web/crabeye-db`
    // shows as protected but could still be stopped one by one.
    let mut db = container(6, "s-db-1", "running");
    db.aliases = vec!["/s-web-1/crabeye-db".into()];
    let fake = FakeDocker::start(vec![db]).await;
    let m = module(&fake).await;
    let snap = m.snapshot().await;
    assert!(
        snap.containers.iter().any(|c| c.name == "s-db-1" && c.protected_reason.is_some()),
        "the snapshot calls it protected"
    );
    for action in [DockerContainerAction::Stop, DockerContainerAction::Restart] {
        let v = m.execute_container(&cid(6), "s-db-1", action).await;
        assert_eq!(v.status, ActionStatus::Denied, "{action:?}: {v:?}");
        assert!(v.message.contains("crabeye-"), "{v:?}");
    }
    assert!(fake.calls().is_empty(), "no Engine write: {:?}", fake.calls());
    // Start stays allowed for protected containers.
    let v = m.execute_container(&cid(6), "s-db-1", DockerContainerAction::Start).await;
    assert_eq!(v.status, ActionStatus::Succeeded, "{v:?}");
}

#[tokio::test]
async fn link_names_listed_first_and_label_case_do_not_hide_protection() {
    let mut hub = container(1, "crabeye-hub", "running");
    hub.aliases = vec!["/app/hub".into()];
    let mut db = in_stack(container(2, "s-db-1", "running"), "s", "db");
    db.aliases = vec!["/s-web-1/db".into()];
    let mut proxy = in_stack(container(3, "crabeye-proxy", "running"), "s", "proxy");
    proxy.aliases = vec!["/s-web-1/proxy".into()];
    let mut cased = in_stack(container(4, "s-cache-1", "running"), "s", "cache");
    cased.labels.insert("Crabeye.Protected".into(), "TRUE".into());
    let mut off = container(5, "plain", "running");
    off.labels.insert("CRABEYE.PROTECTED".into(), "false".into());
    let fake = FakeDocker::start(vec![hub, db, proxy, cased, off]).await;
    let m = module(&fake).await;
    let snap = m.snapshot().await;
    let row = |name: &str| {
        snap.containers
            .iter()
            .find(|c| c.name == name)
            .unwrap_or_else(|| panic!("{name} listed by its own name: {:?}", snap.containers.iter().map(|c| &c.name).collect::<Vec<_>>()))
    };
    assert!(row("crabeye-hub").protected_reason.is_some());
    assert!(row("s-db-1").protected_reason.is_none());
    assert!(row("crabeye-proxy").protected_reason.is_some());
    assert!(row("s-cache-1").protected_reason.is_some(), "label key in another case");
    assert!(row("plain").protected_reason.is_none());
    // Actions: the label in another case refuses stop with no Engine call.
    let v = m.execute_container(&cid(4), "s-cache-1", DockerContainerAction::Stop).await;
    assert_eq!(v.status, ActionStatus::Denied, "{v:?}");
    // The stack restart skips both protected members, whatever the name order.
    let v = m.restart_stack(&project("s")).await;
    let r = stack_report(&v);
    let names = |ms: &[crabeye_proto::StackMember]| ms.iter().map(|x| x.name.clone()).collect::<Vec<_>>();
    assert_eq!(names(&r.restarted), vec!["s-db-1"]);
    assert_eq!(names(&r.skipped_protected), vec!["crabeye-proxy", "s-cache-1"]);
    assert!(fake.calls().iter().all(|c| !c.contains("crabeye-proxy") && !c.contains("s-cache-1")), "{:?}", fake.calls());
}
