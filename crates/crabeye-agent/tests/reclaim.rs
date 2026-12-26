//! P4-M3: Docker df and the audited `DockerPrune` against the fake Engine
//! on a temp Unix socket: what is removed and what is kept (protection by
//! name, link alias, label in any case, the extra list), races, failures,
//! the fixed run order, one reclaim at a time, and that no volume or
//! network call is ever made.

mod support;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use crabeye_agent::actions::ActionRunner;
use crabeye_agent::docker::reclaim::{disk_usage, run};
use crabeye_agent::docker::{DockerActionHandler, DockerModule, DockerSettings};
use crabeye_agent::storage::StorageModule;
use crabeye_proto::{
    ActionReport, ActionRequest, ActionStatus, ContainerState, DockerPruneReport, DockerPruneTarget,
    ModuleState,
};
use support::fake_docker::{container, FakeCache, FakeContainer, FakeDocker, FakeImage, FakeVolume};
use support::storage_tree::Tree;

use DockerPruneTarget::{BuildCache, DanglingImages, StoppedContainers};

const MB: u64 = 1024 * 1024;

fn settings(socket: PathBuf) -> DockerSettings {
    DockerSettings {
        socket,
        extra_protected_containers: vec!["vault".into()],
        connect_timeout: Duration::from_secs(2),
    }
}

fn stopped(n: u8, name: &str, state: &str, size_mb: u64) -> FakeContainer {
    let mut c = container(n, name, state);
    c.size_rw = Some(size_mb * MB);
    c
}

/// The reclaim world: one running web container, stopped containers that
/// must go and stopped ones that must stay, paused/restarting ones that are
/// not candidates, dangling images (one still used by a kept container),
/// build cache records and volumes.
fn world() -> Vec<FakeContainer> {
    let web = container(1, "web", "running");
    let old = stopped(2, "old-migration", "exited", 50);
    let backup = stopped(3, "crabeye-backup", "exited", 10);
    let mut snap = stopped(4, "db-snapshot", "exited", 20);
    snap.labels.insert("crabeye.protected".into(), "true".into());
    snap.image = "sha256:cccc".into();
    let mut mixed = stopped(5, "mixed-case", "exited", 1);
    mixed.labels.insert("Crabeye.Protected".into(), "yes".into());
    let mut off = stopped(6, "temp-false", "exited", 2);
    off.labels.insert("crabeye.protected".into(), "false".into());
    let vault = stopped(7, "vault", "exited", 3);
    let mut linked = stopped(8, "linked", "exited", 4);
    linked.aliases = vec!["/web/crabeye-cache".into()];
    let paused = stopped(9, "paused-one", "paused", 5);
    let restarting = stopped(10, "restarting-one", "restarting", 6);
    let created = stopped(11, "created-one", "created", 7);
    let dead = stopped(12, "dead-one", "dead", 8);
    vec![web, old, backup, snap, mixed, off, vault, linked, paused, restarting, created, dead]
}

async fn start() -> (FakeDocker, DockerModule) {
    let fake = FakeDocker::start(world()).await;
    fake.set_inventory(
        vec![
            FakeImage { id: "sha256:web".into(), tags: vec!["web:latest".into()], size: 300 * MB },
            FakeImage { id: "sha256:aaaa".into(), tags: vec![], size: 120 * MB },
            FakeImage { id: "sha256:bbbb".into(), tags: vec!["<none>:<none>".into()], size: 80 * MB },
            FakeImage { id: "sha256:cccc".into(), tags: vec![], size: 40 * MB },
            FakeImage { id: "sha256:rollback".into(), tags: vec!["app:v1".into()], size: 200 * MB },
        ],
        vec![
            FakeCache { id: "bc1".into(), size: 1000 * MB, in_use: false, shared: false },
            FakeCache { id: "bc2".into(), size: 500 * MB, in_use: true, shared: false },
            FakeCache { id: "bc3".into(), size: 200 * MB, in_use: false, shared: true },
        ],
        vec![
            FakeVolume { name: "pgdata".into(), size: 900 * MB, ref_count: 1 },
            FakeVolume { name: "orphan".into(), size: 300 * MB, ref_count: 0 },
        ],
    );
    let m = DockerModule::new(settings(fake.socket.clone()));
    assert_eq!(m.probe().await.0, ModuleState::Available);
    (fake, m)
}

fn report(v: &crabeye_agent::actions::Verdict) -> &DockerPruneReport {
    match &v.report {
        Some(ActionReport::DockerPrune(r)) => r,
        other => panic!("expected a prune report, got {other:?}"),
    }
}

fn names(members: &[crabeye_proto::StackMember]) -> Vec<String> {
    let mut n: Vec<String> = members.iter().map(|m| m.name.clone()).collect();
    n.sort();
    n
}

fn no_volume_or_network_calls(fake: &FakeDocker) {
    for s in fake.seen() {
        assert!(!s.contains("/volumes"), "a volume call reached the Engine: {s}");
        assert!(!s.contains("/networks"), "a network call reached the Engine: {s}");
        assert!(!s.contains("/containers/prune"), "a container prune reached the Engine: {s}");
        assert!(!s.contains("/system/prune"), "{s}");
    }
    assert!(fake.unexpected().is_empty(), "{:?}", fake.unexpected());
}

// ---- df (E54, E55) ---------------------------------------------------------------

#[tokio::test]
async fn df_maps_every_category_and_the_candidates() {
    let (fake, m) = start().await;
    let df = disk_usage(&m).await;
    assert_eq!(df.state, ModuleState::Available, "{:?}", df.detail);
    assert_eq!(df.images.count, 5);
    assert_eq!(df.images.active, 2, "web:latest and the dangling image db-snapshot still uses");
    assert_eq!(df.images.size_bytes, 740 * MB);
    assert_eq!(df.images.reclaimable_bytes, 400 * MB);
    assert_eq!(df.dangling_images, 2, "a dangling image a container uses is not counted");
    assert_eq!(df.dangling_images_bytes, 200 * MB);
    assert_eq!(df.containers.count, 12);
    assert_eq!(df.containers.active, 1);
    assert_eq!(df.volumes.count, 2);
    assert_eq!(df.volumes.active, 1);
    assert_eq!(df.volumes.size_bytes, 1200 * MB);
    assert_eq!(df.volumes.reclaimable_bytes, 300 * MB);
    assert_eq!(df.build_cache.count, 3);
    assert_eq!(df.build_cache.active, 1);
    assert_eq!(df.build_cache.size_bytes, 1700 * MB);
    assert_eq!(df.build_cache.reclaimable_bytes, 1000 * MB, "shared records are not counted reclaimable");
    let candidates: Vec<(&str, bool)> = df
        .stopped_containers
        .iter()
        .map(|c| (c.name.as_str(), c.protected_reason.is_some()))
        .collect();
    assert_eq!(
        candidates,
        vec![
            ("created-one", false),
            ("crabeye-backup", true),
            ("db-snapshot", true),
            ("dead-one", false),
            ("linked", true),
            ("mixed-case", true),
            ("old-migration", false),
            ("temp-false", false),
            ("vault", true),
        ],
        "exited/created/dead only, sorted, with protection"
    );
    let old = df.stopped_containers.iter().find(|c| c.name == "old-migration").expect("old");
    assert_eq!(old.size_rw_bytes, Some(50 * MB));
    assert_eq!(old.state, ContainerState::Exited);
    assert!(!df.candidates_truncated);
    assert!(fake.seen().iter().any(|s| s.contains("/system/df") && s.contains("verbose=true")));
    no_volume_or_network_calls(&fake);
}

#[tokio::test]
async fn df_without_docker_carries_the_state() {
    let dir = tempfile::tempdir().expect("tmp");
    let m = DockerModule::new(settings(dir.path().join("missing.sock")));
    let df = disk_usage(&m).await;
    assert_eq!(df.state, ModuleState::Unavailable);
    assert!(df.detail.as_deref().is_some_and(|d| d.contains("missing.sock")), "{:?}", df.detail);
    assert!(df.stopped_containers.is_empty());
    // EACCES on the socket: Restricted with the docker-group hint.
    let sock = dir.path().join("locked.sock");
    let _l = std::os::unix::net::UnixListener::bind(&sock).expect("bind");
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o000)).expect("chmod");
    if !nix::unistd::geteuid().is_root() {
        let m = DockerModule::new(settings(sock));
        let df = disk_usage(&m).await;
        assert_eq!(df.state, ModuleState::Restricted);
        assert!(df.detail.as_deref().is_some_and(|d| d.contains("docker group")));
    }
    // No Docker module at all: the snapshot has no docker part.
    let t = Tree::new();
    t.mountinfo("1 0 8:1 / / rw - ext4 /dev/sda1 rw\n");
    let s = StorageModule::for_root(Some(t.root.clone())).snapshot().await;
    assert_eq!(s.docker, None);
}

// ---- prune (E57-E66) -------------------------------------------------------------

#[tokio::test]
async fn a_prune_removes_only_unprotected_stopped_containers_and_dangling_images() {
    let (fake, m) = start().await;
    let v = run(&m, &[StoppedContainers, DanglingImages, BuildCache]).await;
    let r = report(&v);
    assert_eq!(v.status, ActionStatus::Succeeded, "{}", v.message);
    assert_eq!(r.targets, vec![StoppedContainers, DanglingImages, BuildCache]);
    assert_eq!(names(&r.removed_containers), vec!["created-one", "dead-one", "old-migration", "temp-false"]);
    assert_eq!(
        names(&r.skipped_protected),
        vec!["crabeye-backup", "db-snapshot", "linked", "mixed-case", "vault"]
    );
    assert!(r.skipped_not_stopped.is_empty());
    assert!(r.failed.is_empty());
    assert_eq!(r.containers_reclaimed_bytes, (50 + 2 + 7 + 8) * MB);
    assert_eq!(r.images_deleted, 2);
    assert_eq!(r.images_reclaimed_bytes, 200 * MB);
    assert_eq!(r.build_cache_records_deleted, 2, "all=true: the shared unused record goes too");
    assert_eq!(r.build_cache_reclaimed_bytes, 1200 * MB);
    assert_eq!(v.message, r.summary());
    assert!(v.message.contains("volumes are never pruned"));
    // What survives on the Engine.
    let left = fake.container_names();
    for kept in ["web", "crabeye-backup", "db-snapshot", "mixed-case", "vault", "linked", "paused-one", "restarting-one"] {
        assert!(left.contains(&kept.to_string()), "{kept} must survive: {left:?}");
    }
    for gone in ["old-migration", "temp-false", "created-one", "dead-one"] {
        assert!(!left.contains(&gone.to_string()), "{gone} should be gone");
    }
    let mut images = fake.image_ids();
    images.sort();
    assert_eq!(images, vec!["sha256:cccc", "sha256:rollback", "sha256:web"], "used and tagged images stay");
    assert_eq!(fake.cache_ids(), vec!["bc2"], "the record in use stays");
    // Every removal was force=false, v=false, link=false; no volume or network call.
    let deletes: Vec<String> = fake.seen().into_iter().filter(|s| s.starts_with("DELETE")).collect();
    assert_eq!(deletes.len(), 4, "{deletes:?}");
    for d in &deletes {
        assert!(d.contains("v=false") && d.contains("force=false") && d.contains("link=false"), "{d}");
    }
    // A fresh sized inspect before each removal.
    let sized = fake.seen().iter().filter(|s| s.contains("/json?") && s.contains("size=true")).count();
    assert!(sized >= 9, "one sized inspect per candidate ({sized})");
    assert!(fake.calls().iter().any(|c| c.starts_with("prune-build:") && c.contains("all=true")));
    no_volume_or_network_calls(&fake);
}

#[tokio::test]
async fn the_run_order_is_fixed_whatever_the_request_order() {
    let (fake, m) = start().await;
    let v = run(&m, &[BuildCache, StoppedContainers]).await;
    assert_eq!(report(&v).targets, vec![StoppedContainers, BuildCache]);
    let calls = fake.calls();
    let last_remove = calls.iter().rposition(|c| c.starts_with("remove:end:")).expect("removals");
    let build = calls.iter().position(|c| c.starts_with("prune-build")).expect("build prune");
    assert!(last_remove < build, "{calls:?}");
    assert!(!calls.iter().any(|c| c == "prune-images"), "dangling images were not asked for");
    assert_eq!(report(&v).images_deleted, 0);
}

#[tokio::test]
async fn a_container_that_started_meanwhile_is_skipped_never_forced() {
    let (fake, m) = start().await;
    fake.inspect_says("old-migration", "running");
    fake.script("remove", "temp-false", 409);
    let v = run(&m, &[StoppedContainers]).await;
    let r = report(&v);
    assert_eq!(names(&r.skipped_not_stopped), vec!["old-migration", "temp-false"]);
    assert!(!names(&r.removed_containers).contains(&"old-migration".to_string()));
    assert_eq!(v.status, ActionStatus::Succeeded);
    assert!(fake.container_names().contains(&"old-migration".to_string()));
    assert!(!fake.seen().iter().any(|s| s.contains("force=true")));
}

#[tokio::test]
async fn a_container_removed_meanwhile_is_ignored() {
    let (fake, m) = start().await;
    fake.script("remove", "old-migration", 404);
    let v = run(&m, &[StoppedContainers]).await;
    let r = report(&v);
    assert_eq!(v.status, ActionStatus::Succeeded, "{}", v.message);
    assert!(!names(&r.removed_containers).contains(&"old-migration".to_string()));
    assert!(r.failed.is_empty());
}

#[tokio::test]
async fn one_failure_is_recorded_and_the_other_targets_still_run() {
    let (fake, m) = start().await;
    fake.script("remove", "old-migration", 500);
    fake.state.lock().expect("lock").scripted.insert("prune-images".into(), 500);
    let v = run(&m, &[StoppedContainers, DanglingImages, BuildCache]).await;
    let r = report(&v);
    assert_eq!(v.status, ActionStatus::Failed);
    assert_eq!(r.failed.len(), 1);
    assert_eq!(r.failed[0].name, "old-migration");
    assert!(r.failed[0].error.contains("500"), "{}", r.failed[0].error);
    assert_eq!(names(&r.removed_containers), vec!["created-one", "dead-one", "temp-false"]);
    assert_eq!(r.target_errors.len(), 1);
    assert_eq!(r.target_errors[0].target, DanglingImages);
    assert_eq!(r.build_cache_records_deleted, 2, "the build cache still ran");
}

#[tokio::test]
async fn two_prunes_at_once_run_one_after_the_other() {
    let (fake, m) = start().await;
    fake.set_delay(60);
    let m = Arc::new(m);
    let (a, b) = tokio::join!(run(&m, &[StoppedContainers, DanglingImages]), run(&m, &[StoppedContainers, DanglingImages]));
    let removed = report(&a).removed_containers.len() + report(&b).removed_containers.len();
    assert_eq!(removed, 4, "each container removed once");
    let calls = fake.calls();
    let mut open: Option<String> = None;
    for c in &calls {
        if let Some(n) = c.strip_prefix("remove:begin:") {
            assert!(open.is_none(), "two removals overlapped: {calls:?}");
            open = Some(n.to_string());
        } else if c.starts_with("remove:end:") {
            open = None;
        } else {
            assert!(open.is_none(), "{c} ran during a removal: {calls:?}");
        }
    }
    let images = calls.iter().filter(|c| c.as_str() == "prune-images").count();
    assert_eq!(images, 2);
    let first_images = calls.iter().position(|c| c == "prune-images").expect("images");
    let removes_after = calls[first_images..].iter().filter(|c| c.starts_with("remove:")).count();
    assert_eq!(removes_after, 0, "the second prune's removals did not start before the first finished: {calls:?}");
}

#[tokio::test]
async fn the_runner_routes_a_prune_and_storage_rereads_df_after_it() {
    let (fake, m) = start().await;
    let m = Arc::new(m);
    let runner = Arc::new(ActionRunner::new(vec![]).with_async(Arc::new(DockerActionHandler::new(m.clone()))));
    let t = Tree::new();
    t.mountinfo("1 0 8:1 / / rw - ext4 /dev/sda1 rw\n");
    let storage = StorageModule::for_root(Some(t.root.clone())).with_docker(m.clone());
    let before = storage.snapshot().await.docker.expect("df");
    assert!(before.stopped_containers.iter().any(|c| c.name == "old-migration"));
    let dfs = fake.seen().iter().filter(|s| s.contains("/system/df")).count();
    let _ = storage.snapshot().await;
    assert_eq!(
        fake.seen().iter().filter(|s| s.contains("/system/df")).count(),
        dfs,
        "df is not read again within 60 s"
    );
    let res = runner
        .clone()
        .run(
            "a1".into(),
            ActionRequest::DockerPrune {
                targets: vec![StoppedContainers, DanglingImages, BuildCache],
            },
        )
        .await;
    assert_eq!(res.status, ActionStatus::Succeeded, "{}", res.message);
    assert!(matches!(res.report, Some(ActionReport::DockerPrune(_))));
    let after = storage.snapshot().await.docker.expect("df");
    assert!(!after.stopped_containers.iter().any(|c| c.name == "old-migration"), "a fresh df after the prune");
    assert_eq!(after.dangling_images, 0);
    assert!(after.stopped_containers.iter().any(|c| c.name == "crabeye-backup"));
    assert_eq!(after.volumes.count, 2, "volumes untouched");
    no_volume_or_network_calls(&fake);
}

#[tokio::test]
async fn a_prune_without_docker_fails_and_calls_nothing() {
    let dir = tempfile::tempdir().expect("tmp");
    let m = DockerModule::new(settings(dir.path().join("missing.sock")));
    let v = run(&m, &[StoppedContainers]).await;
    assert_eq!(v.status, ActionStatus::Failed);
    assert!(v.message.contains("Docker is"), "{}", v.message);
}
