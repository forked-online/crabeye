//! P4-M4 hub: the Storage topic (protocol >= 4 gating, routing, cache and
//! late-joiner replay of the snapshot and the latest I/O sample),
//! RefreshSmart forwarding with the per-node flood guard, and DockerPrune
//! audited before dispatch with its own wait and its report persisted.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crabeye_hub::api::rest::AGENT_TOO_OLD;
use crabeye_hub::db::Db;
use crabeye_hub::storage::RefreshGuard;
use crabeye_hub::HubOptions;
use crabeye_proto::{
    decode, encode, ActionReport, ActionRequest, ActionResult, ActionStatus, ActionSubmission,
    AgentMessage, AuditEntry, DiskIoRates, DiskIoSample, DockerPruneReport, DockerPruneTarget,
    HostInfo, HubMessage, ModuleState, NodeCapabilities, StackMember, StorageSnapshot,
    StreamTopic, UiClientMessage, UiServerMessage, WsTicket,
};
use futures_util::{SinkExt, StreamExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

struct Hub {
    addr: SocketAddr,
    db: Arc<Db>,
    agent_token: String,
    node_id: String,
    ui_token: String,
    _stop: oneshot::Sender<()>,
    _dir: tempfile::TempDir,
}

async fn start_hub_with(opts: HubOptions) -> Hub {
    let dir = tempfile::tempdir().expect("tmp");
    let db = Arc::new(Db::open(&dir.path().join("hub.db")).expect("db"));
    let (node, agent_token) = db.create_node("vps").expect("node");
    let (_, ui_token) = db.create_ui_token("ui").expect("ui token");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (stop, stopped) = oneshot::channel::<()>();
    let serve_db = db.clone();
    tokio::spawn(async move {
        crabeye_hub::serve(listener, serve_db, opts, async {
            let _ = stopped.await;
        })
        .await
        .expect("serve");
    });
    Hub {
        addr,
        db,
        agent_token,
        node_id: node.id,
        ui_token,
        _stop: stop,
        _dir: dir,
    }
}

async fn start_hub() -> Hub {
    start_hub_with(HubOptions {
        hub_ips: vec!["203.0.113.250".parse().expect("ip")],
        ..HubOptions::default()
    })
    .await
}

async fn ws_connect(url: &str, bearer: Option<&str>) -> Ws {
    let mut req = url.into_client_request().expect("req");
    if let Some(t) = bearer {
        req.headers_mut().insert(
            "Authorization",
            HeaderValue::from_str(&format!("Bearer {t}")).expect("header"),
        );
    }
    tokio_tungstenite::connect_async(req).await.map(|(ws, _)| ws).expect("ws")
}

async fn send<T: serde::Serialize>(ws: &mut Ws, msg: &T) {
    ws.send(Message::text(encode(msg).expect("encode"))).await.expect("send");
}

async fn recv<T: for<'de> serde::Deserialize<'de>>(ws: &mut Ws, timeout: Duration) -> Option<T> {
    let deadline = Instant::now() + timeout;
    loop {
        let left = deadline.checked_duration_since(Instant::now())?;
        match tokio::time::timeout(left, ws.next()).await {
            Ok(Some(Ok(Message::Text(t)))) => return Some(decode(t.as_str()).expect("decode frame")),
            Ok(Some(Ok(_))) => continue,
            _ => return None,
        }
    }
}

async fn recv_until<T, F>(ws: &mut Ws, timeout: Duration, mut pred: F) -> Option<T>
where
    T: for<'de> serde::Deserialize<'de>,
    F: FnMut(&T) -> bool,
{
    let deadline = Instant::now() + timeout;
    loop {
        let left = deadline.checked_duration_since(Instant::now())?;
        let msg: T = recv(ws, left).await?;
        if pred(&msg) {
            return Some(msg);
        }
    }
}

async fn agent_frames(ws: &mut Ws, window: Duration) -> Vec<HubMessage> {
    let mut out = Vec::new();
    let deadline = Instant::now() + window;
    while let Some(left) = deadline.checked_duration_since(Instant::now()) {
        match recv::<HubMessage>(ws, left).await {
            Some(m) => out.push(m),
            None => break,
        }
    }
    out
}

fn host_info() -> HostInfo {
    HostInfo {
        hostname: "fake".into(),
        os_name: "Test Linux".into(),
        kernel: "6.0.0".into(),
        arch: "x86_64".into(),
        tailscale_ip: None,
        cpu_count: 2,
    }
}

async fn fake_agent_v(hub: &Hub, protocol_version: u32) -> Ws {
    let mut ws = ws_connect(&format!("ws://{}/ws/agent", hub.addr), Some(&hub.agent_token)).await;
    send(
        &mut ws,
        &AgentMessage::Hello {
            agent_version: "test".into(),
            protocol_version,
            host_info: host_info(),
            capabilities: NodeCapabilities::phase1(ModuleState::Restricted),
        },
    )
    .await;
    let welcome: HubMessage = recv(&mut ws, Duration::from_secs(5)).await.expect("welcome");
    assert!(matches!(welcome, HubMessage::Welcome { .. }));
    ws
}

async fn fake_agent(hub: &Hub) -> Ws {
    fake_agent_v(hub, crabeye_proto::PROTOCOL_VERSION).await
}

async fn ui_connect(hub: &Hub) -> Ws {
    let t: WsTicket = reqwest::Client::new()
        .post(format!("http://{}/api/ws-ticket", hub.addr))
        .bearer_auth(&hub.ui_token)
        .send()
        .await
        .expect("POST ticket")
        .json()
        .await
        .expect("json");
    ws_connect(&format!("ws://{}/ws/ui?ticket={}", hub.addr, t.ticket), None).await
}

/// POST an action (in a task: the caller answers as the agent).
fn post(hub: &Hub, request: ActionRequest, xff: Option<&str>) -> tokio::task::JoinHandle<(u16, AuditEntry)> {
    let url = format!("http://{}/api/nodes/{}/actions", hub.addr, hub.node_id);
    let token = hub.ui_token.clone();
    let xff = xff.map(str::to_string);
    tokio::spawn(async move {
        let mut req = reqwest::Client::new().post(url).bearer_auth(token).json(&ActionSubmission {
            request,
            reason: "phase 4 test".into(),
        });
        if let Some(x) = xff {
            req = req.header("X-Forwarded-For", x);
        }
        let res = req.send().await.expect("POST action");
        let code = res.status().as_u16();
        (code, res.json().await.expect("entry json"))
    })
}

async fn audit_rows(hub: &Hub) -> Vec<AuditEntry> {
    let db = hub.db.clone();
    tokio::task::spawn_blocking(move || db.audit_list(100)).await.expect("join").expect("audit")
}

fn reply(action_id: &str, status: ActionStatus, message: &str, report: Option<ActionReport>) -> AgentMessage {
    AgentMessage::ActionResult(ActionResult {
        action_id: action_id.into(),
        status,
        message: message.into(),
        finished_at_ms: 1,
        report,
    })
}


fn storage_snapshot(ts: i64) -> StorageSnapshot {
    StorageSnapshot {
        ts_unix_ms: ts,
        state: ModuleState::Available,
        detail: None,
        pools: Vec::new(),
        hidden_mounts: 3,
        pools_truncated: false,
        disks: Vec::new(),
        smart_state: ModuleState::Unavailable,
        smart_detail: Some("no helper".into()),
        docker: None,
    }
}

fn io_sample(ts: i64) -> DiskIoSample {
    DiskIoSample {
        ts_unix_ms: ts,
        interval_ms: 2000,
        disks: vec![DiskIoRates {
            name: "nvme0n1".into(),
            read_bytes_per_sec: 1.0,
            write_bytes_per_sec: 2.0,
            read_iops: 3.0,
            write_iops: 4.0,
            util_pct: 5.0,
            in_flight: 0,
        }],
    }
}

fn subscribe(node: &str) -> UiClientMessage {
    UiClientMessage::Subscribe {
        node_id: node.into(),
        topic: StreamTopic::Storage,
    }
}

fn storage_frames(frames: &[HubMessage], enabled: bool) -> usize {
    frames
        .iter()
        .filter(|m| matches!(m, HubMessage::SetStream { topic: StreamTopic::Storage, enabled: e } if *e == enabled))
        .count()
}

fn is_storage_snapshot(m: &UiServerMessage) -> bool {
    matches!(m, UiServerMessage::StorageSnapshot { .. })
}

fn is_disk_io(m: &UiServerMessage) -> bool {
    matches!(m, UiServerMessage::DiskIo { .. })
}

#[test]
fn the_refresh_guard_allows_one_per_node_per_interval() {
    let mut g = RefreshGuard::default();
    let t0 = Instant::now();
    let every = Duration::from_secs(10);
    assert!(g.allow("a", t0, every));
    assert!(!g.allow("a", t0 + Duration::from_secs(9), every));
    assert!(g.allow("b", t0 + Duration::from_secs(1), every), "per node");
    assert!(g.allow("a", t0 + Duration::from_secs(10), every));
    g.forget("a");
    assert!(g.allow("a", t0 + Duration::from_secs(11), every));
}

#[tokio::test]
async fn storage_frames_are_routed_cached_and_replayed_to_a_late_ui() {
    let hub = start_hub().await;
    let mut agent = fake_agent(&hub).await;
    let mut ui1 = ui_connect(&hub).await;
    send(&mut ui1, &subscribe(&hub.node_id)).await;
    let frames = agent_frames(&mut agent, Duration::from_millis(400)).await;
    assert_eq!(storage_frames(&frames, true), 1, "{frames:?}");
    send(&mut agent, &AgentMessage::StorageSnapshot(Box::new(storage_snapshot(10)))).await;
    send(&mut agent, &AgentMessage::DiskIo(io_sample(11))).await;
    let got = recv_until::<UiServerMessage, _>(&mut ui1, Duration::from_secs(3), is_storage_snapshot).await;
    assert!(matches!(got, Some(UiServerMessage::StorageSnapshot { ref node_id, ref snapshot }) if *node_id == hub.node_id && snapshot.ts_unix_ms == 10 && snapshot.hidden_mounts == 3), "{got:?}");
    let got = recv_until::<UiServerMessage, _>(&mut ui1, Duration::from_secs(3), is_disk_io).await;
    assert!(matches!(got, Some(UiServerMessage::DiskIo { ref sample, .. }) if sample.ts_unix_ms == 11), "{got:?}");
    // A second UI gets both right away, without a new SetStream.
    let mut ui2 = ui_connect(&hub).await;
    send(&mut ui2, &subscribe(&hub.node_id)).await;
    let a = recv_until::<UiServerMessage, _>(&mut ui2, Duration::from_secs(3), |m| is_storage_snapshot(m) || is_disk_io(m)).await;
    assert!(matches!(a, Some(UiServerMessage::StorageSnapshot { .. })), "snapshot first: {a:?}");
    let b = recv_until::<UiServerMessage, _>(&mut ui2, Duration::from_secs(3), |m| is_storage_snapshot(m) || is_disk_io(m)).await;
    assert!(matches!(b, Some(UiServerMessage::DiskIo { ref sample, .. }) if sample.ts_unix_ms == 11), "then the latest I/O sample: {b:?}");
    assert_eq!(storage_frames(&agent_frames(&mut agent, Duration::from_millis(300)).await, true), 0);
    // A UI that does not hold the topic gets no storage frames.
    let mut other = ui_connect(&hub).await;
    send(&mut agent, &AgentMessage::DiskIo(io_sample(12))).await;
    let leaked = recv_until::<UiServerMessage, _>(&mut other, Duration::from_millis(500), |m| is_storage_snapshot(m) || is_disk_io(m)).await;
    assert!(leaked.is_none(), "{leaked:?}");
    // Both leave: the agent stops the topic and the caches go.
    send(&mut ui1, &UiClientMessage::Unsubscribe { node_id: hub.node_id.clone(), topic: StreamTopic::Storage }).await;
    send(&mut ui2, &UiClientMessage::Unsubscribe { node_id: hub.node_id.clone(), topic: StreamTopic::Storage }).await;
    let frames = agent_frames(&mut agent, Duration::from_millis(400)).await;
    assert_eq!(storage_frames(&frames, false), 1, "{frames:?}");
    let mut ui3 = ui_connect(&hub).await;
    send(&mut ui3, &subscribe(&hub.node_id)).await;
    let stale = recv_until::<UiServerMessage, _>(&mut ui3, Duration::from_millis(500), |m| is_storage_snapshot(m) || is_disk_io(m)).await;
    assert!(stale.is_none(), "no stale replay after the topic stopped: {stale:?}");
}

#[tokio::test]
async fn the_storage_topic_and_refresh_never_reach_a_protocol_3_agent() {
    let hub = start_hub().await;
    let mut agent = fake_agent_v(&hub, 3).await;
    let mut ui = ui_connect(&hub).await;
    send(&mut ui, &subscribe(&hub.node_id)).await;
    send(&mut ui, &UiClientMessage::RefreshSmart { node_id: hub.node_id.clone() }).await;
    let frames = agent_frames(&mut agent, Duration::from_millis(500)).await;
    assert_eq!(storage_frames(&frames, true), 0, "{frames:?}");
    assert!(!frames.iter().any(|m| matches!(m, HubMessage::RefreshSmart)), "{frames:?}");
}

#[tokio::test]
async fn refresh_smart_is_forwarded_once_per_interval_and_only_for_topic_holders() {
    let hub = start_hub_with(HubOptions {
        refresh_smart_every: Duration::from_millis(700),
        ..HubOptions::default()
    })
    .await;
    let mut agent = fake_agent(&hub).await;
    // A socket without the topic: nothing forwarded.
    let mut bystander = ui_connect(&hub).await;
    send(&mut bystander, &UiClientMessage::RefreshSmart { node_id: hub.node_id.clone() }).await;
    let frames = agent_frames(&mut agent, Duration::from_millis(300)).await;
    assert!(!frames.iter().any(|m| matches!(m, HubMessage::RefreshSmart)), "{frames:?}");
    let mut ui = ui_connect(&hub).await;
    send(&mut ui, &subscribe(&hub.node_id)).await;
    for _ in 0..3 {
        send(&mut ui, &UiClientMessage::RefreshSmart { node_id: hub.node_id.clone() }).await;
    }
    let frames = agent_frames(&mut agent, Duration::from_millis(400)).await;
    assert_eq!(frames.iter().filter(|m| matches!(m, HubMessage::RefreshSmart)).count(), 1, "{frames:?}");
    tokio::time::sleep(Duration::from_millis(500)).await;
    send(&mut ui, &UiClientMessage::RefreshSmart { node_id: hub.node_id.clone() }).await;
    let frames = agent_frames(&mut agent, Duration::from_millis(300)).await;
    assert_eq!(frames.iter().filter(|m| matches!(m, HubMessage::RefreshSmart)).count(), 1, "after the interval: {frames:?}");
}

fn prune_report() -> DockerPruneReport {
    let id = crabeye_proto::ContainerId::parse(&"ab".repeat(32)).expect("id");
    DockerPruneReport {
        targets: DockerPruneTarget::ALL.to_vec(),
        removed_containers: vec![StackMember { id: id.clone(), name: "old-migration".into() }],
        skipped_protected: vec![StackMember { id, name: "crabeye-backup".into() }],
        containers_reclaimed_bytes: 50 << 20,
        images_deleted: 2,
        images_reclaimed_bytes: 200 << 20,
        ..DockerPruneReport::default()
    }
}

#[tokio::test]
async fn docker_prune_is_audited_before_dispatch_with_its_own_wait_and_report() {
    let hub = start_hub_with(HubOptions {
        action_timeout: Duration::from_millis(100),
        action_timeout_prune: Duration::from_secs(5),
        ..HubOptions::default()
    })
    .await;
    let mut agent = fake_agent(&hub).await;
    let req = ActionRequest::DockerPrune {
        targets: vec![DockerPruneTarget::BuildCache, DockerPruneTarget::StoppedContainers],
    };
    let call = post(&hub, req.clone(), None);
    let (action_id, got) = match recv_until::<HubMessage, _>(&mut agent, Duration::from_secs(5), |m| {
        matches!(m, HubMessage::ExecuteAction { .. } | HubMessage::ExecuteSecurityAction { .. })
    })
    .await
    {
        Some(HubMessage::ExecuteAction { action_id, request }) => (action_id, request),
        other => panic!("a prune travels in ExecuteAction: {other:?}"),
    };
    assert_eq!(got, req);
    // The pending row is durable before the agent hears anything.
    let rows = audit_rows(&hub).await;
    let row = rows.iter().find(|r| r.id == action_id).expect("pending row");
    assert_eq!(row.status, ActionStatus::Pending);
    assert_eq!(row.action_type, "DockerPrune(stopped_containers+build_cache)");
    // Longer than the generic action wait, well inside the prune wait.
    tokio::time::sleep(Duration::from_millis(400)).await;
    let report = prune_report();
    send(&mut agent, &reply(&action_id, report.status(), &report.summary(), Some(ActionReport::DockerPrune(report.clone())))).await;
    let (code, entry) = call.await.expect("join");
    assert_eq!(code, 200);
    assert_eq!(entry.status, ActionStatus::Succeeded, "{:?}", entry.result_message);
    assert_eq!(entry.report, Some(ActionReport::DockerPrune(report.clone())));
    let rows = audit_rows(&hub).await;
    let row = rows.iter().find(|r| r.id == action_id).expect("row");
    assert_eq!(row.report, Some(ActionReport::DockerPrune(report)), "the report is persisted");
}

#[tokio::test]
async fn a_prune_for_a_protocol_3_agent_fails_too_old_without_dispatch() {
    let hub = start_hub().await;
    let mut agent = fake_agent_v(&hub, 3).await;
    let (code, entry) = post(&hub, ActionRequest::DockerPrune { targets: vec![DockerPruneTarget::DanglingImages] }, None)
        .await
        .expect("join");
    assert_eq!(code, 200);
    assert_eq!(entry.status, ActionStatus::Failed);
    assert_eq!(entry.result_message.as_deref(), Some(AGENT_TOO_OLD));
    let frames = agent_frames(&mut agent, Duration::from_millis(300)).await;
    assert!(!frames.iter().any(|m| matches!(m, HubMessage::ExecuteAction { .. })), "{frames:?}");
}

#[tokio::test]
async fn hostile_prune_bodies_are_422_and_never_audited() {
    let hub = start_hub().await;
    let _agent = fake_agent(&hub).await;
    let url = format!("http://{}/api/nodes/{}/actions", hub.addr, hub.node_id);
    for targets in [
        serde_json::json!([]),
        serde_json::json!(["dangling_images", "dangling_images"]),
        serde_json::json!(["volumes"]),
        serde_json::json!(["unused_images"]),
        serde_json::json!("build_cache"),
    ] {
        let body = serde_json::json!({ "request": { "kind": "DockerPrune", "targets": targets }, "reason": "hostile" });
        let res = reqwest::Client::new().post(&url).bearer_auth(&hub.ui_token).json(&body).send().await.expect("POST");
        assert_eq!(res.status().as_u16(), 422, "{body}");
    }
    assert!(audit_rows(&hub).await.is_empty());
}
