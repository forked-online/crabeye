//! P2-M5: ws-ticket, topic routing, protocol gate, audit order for Phase 2
//! actions, reports, timeouts, non-blocking DB, and a full stack (real agent +
//! fake systemd on a private dbus-daemon + fake Docker Engine).

#[path = "../../crabeye-agent/tests/support/mod.rs"]
mod support;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crabeye_agent::config::AgentConfig;
use crabeye_agent::ws_client::{run_forever, AgentRuntime};
use crabeye_hub::api::rest::AGENT_TOO_OLD;
use crabeye_hub::db::Db;
use crabeye_hub::HubOptions;
use crabeye_proto::{
    decode, encode, ActionReport, ActionRequest, ActionResult, ActionStatus, ActionSubmission,
    AgentMessage, AuditEntry, ComposeProjectName, ContainerId, DockerContainerAction,
    DockerStackRestart, HostInfo, HubMessage, LogBatch, LogLine, LogSource, LogStream,
    ModuleState, NodeCapabilities, NodeSummary, Signal, StackMember, StackRestartReport,
    StreamTopic, SystemdScopeStatus, SystemdUnitAction, SystemdUnitsSnapshot, UiClientMessage,
    UiServerMessage, UnitName, UnitRef, UnitScope, WsTicket,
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
    dir: tempfile::TempDir,
}

impl Hub {
    fn http(&self, path: &str) -> String {
        format!("http://{}{}", self.addr, path)
    }
}

async fn start_hub_with(opts: HubOptions) -> Hub {
    let dir = tempfile::tempdir().expect("tmp");
    let db = Arc::new(Db::open(&dir.path().join("hub.db")).expect("db"));
    let (node, agent_token) = db.create_node("local-demo").expect("node");
    let (_, ui_token) = db.create_ui_token("demo-ui").expect("ui token");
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
        dir,
    }
}

async fn start_hub() -> Hub {
    start_hub_with(HubOptions::default()).await
}

async fn ws_connect(url: &str, bearer: Option<&str>) -> Result<Ws, tokio_tungstenite::tungstenite::Error> {
    let mut req = url.into_client_request()?;
    if let Some(t) = bearer {
        req.headers_mut().insert(
            "Authorization",
            HeaderValue::from_str(&format!("Bearer {t}")).expect("header"),
        );
    }
    tokio_tungstenite::connect_async(req).await.map(|(ws, _)| ws)
}

fn http_status(err: tokio_tungstenite::tungstenite::Error) -> u16 {
    match err {
        tokio_tungstenite::tungstenite::Error::Http(resp) => resp.status().as_u16(),
        other => panic!("expected HTTP error, got {other}"),
    }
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

/// Every non-Fleet UI frame within `window`.
async fn ui_topic_frames(ws: &mut Ws, window: Duration) -> Vec<UiServerMessage> {
    let mut out = Vec::new();
    let deadline = Instant::now() + window;
    while let Some(left) = deadline.checked_duration_since(Instant::now()) {
        match recv::<UiServerMessage>(ws, left).await {
            Some(UiServerMessage::Fleet { .. }) => {}
            Some(m) => out.push(m),
            None => break,
        }
    }
    out
}

/// Every hub -> agent frame within `window` (heartbeats are not needed: the
/// window is far below the 30 s timeout).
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
    let mut ws = ws_connect(&format!("ws://{}/ws/agent", hub.addr), Some(&hub.agent_token))
        .await
        .expect("agent connect");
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

async fn ticket(hub: &Hub) -> WsTicket {
    reqwest::Client::new()
        .post(hub.http("/api/ws-ticket"))
        .bearer_auth(&hub.ui_token)
        .send()
        .await
        .expect("POST ticket")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json")
}

async fn ui_connect(hub: &Hub) -> Ws {
    let t = ticket(hub).await;
    ws_connect(&format!("ws://{}/ws/ui?ticket={}", hub.addr, t.ticket), None)
        .await
        .expect("ui connect")
}

async fn post_status(hub: &Hub, body: String) -> (u16, String) {
    let res = reqwest::Client::new()
        .post(hub.http(&format!("/api/nodes/{}/actions", hub.node_id)))
        .bearer_auth(&hub.ui_token)
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .expect("POST action");
    let code = res.status().as_u16();
    (code, res.text().await.unwrap_or_default())
}

async fn post_action(hub: &Hub, request: ActionRequest, reason: &str) -> AuditEntry {
    reqwest::Client::new()
        .post(hub.http(&format!("/api/nodes/{}/actions", hub.node_id)))
        .bearer_auth(&hub.ui_token)
        .json(&ActionSubmission {
            request,
            reason: reason.into(),
        })
        .send()
        .await
        .expect("POST action")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json")
}

async fn audit(hub: &Hub) -> Vec<AuditEntry> {
    reqwest::Client::new()
        .get(hub.http("/api/audit"))
        .bearer_auth(&hub.ui_token)
        .send()
        .await
        .expect("GET audit")
        .json()
        .await
        .expect("json")
}

async fn nodes(hub: &Hub) -> Vec<NodeSummary> {
    reqwest::Client::new()
        .get(hub.http("/api/nodes"))
        .bearer_auth(&hub.ui_token)
        .send()
        .await
        .expect("GET nodes")
        .json()
        .await
        .expect("json")
}

fn unit(scope: UnitScope, name: &str) -> UnitRef {
    UnitRef {
        scope,
        name: UnitName::parse(name).expect("unit"),
    }
}

fn units_snapshot() -> SystemdUnitsSnapshot {
    SystemdUnitsSnapshot {
        ts_unix_ms: 1,
        scopes: vec![SystemdScopeStatus {
            scope: UnitScope::System,
            state: ModuleState::Unavailable,
            detail: Some("no /run/dbus/system_bus_socket".into()),
        }],
        units: vec![],
        skipped_invalid_names: 0,
        truncated: 0,
    }
}

fn log_source() -> LogSource {
    LogSource::Unit {
        unit: unit(UnitScope::System, "nginx.service"),
    }
}

fn log_batch(seq: u64, n: usize) -> LogBatch {
    LogBatch {
        source: log_source(),
        seq,
        lines: (0..n)
            .map(|i| LogLine {
                ts_unix_ms: None,
                stream: LogStream::Journal,
                priority: None,
                text: format!("b{seq} l{i}"),
                truncated: false,
            })
            .collect(),
        dropped_lines: seq,
        epoch: 1,
        replay: false,
        notice: None,
    }
}

fn cid(n: u8) -> ContainerId {
    ContainerId::parse(&format!("{n:02x}").repeat(32)).expect("id")
}

// ---- ws-ticket (E51-E55) ------------------------------------------------------

#[tokio::test]
async fn a_ticket_opens_the_ui_socket_once_and_the_token_query_is_refused() {
    let hub = start_hub().await;
    let t = ticket(&hub).await;
    assert!(t.ticket.starts_with("ce_wst_"), "{}", t.ticket);
    assert!(!t.ticket.contains(&hub.ui_token));
    assert_eq!(t.expires_in_ms, 30_000);
    let url = format!("ws://{}/ws/ui?ticket={}", hub.addr, t.ticket);
    let mut ws = ws_connect(&url, None).await.expect("first use");
    let first: UiServerMessage = recv(&mut ws, Duration::from_secs(5)).await.expect("fleet");
    assert!(matches!(first, UiServerMessage::Fleet { .. }));
    let err = ws_connect(&url, None).await.expect_err("second use");
    assert_eq!(http_status(err), 401, "single use");
    let err = ws_connect(&format!("ws://{}/ws/ui?token={}", hub.addr, hub.ui_token), None)
        .await
        .expect_err("token in the URL");
    assert_eq!(http_status(err), 401, "?token= is no longer accepted");
    let err = ws_connect(&format!("ws://{}/ws/ui?ticket=ce_wst_nope", hub.addr), None)
        .await
        .expect_err("unknown ticket");
    assert_eq!(http_status(err), 401);
    // Non-browser clients may still send the bearer header.
    ws_connect(&format!("ws://{}/ws/ui", hub.addr), Some(&hub.ui_token))
        .await
        .expect("bearer header");
}

#[tokio::test]
async fn an_expired_ticket_is_refused() {
    let hub = start_hub_with(HubOptions {
        ws_ticket_ttl: Duration::from_millis(200),
        ..HubOptions::default()
    })
    .await;
    let t = ticket(&hub).await;
    assert_eq!(t.expires_in_ms, 200);
    tokio::time::sleep(Duration::from_millis(400)).await;
    let err = ws_connect(&format!("ws://{}/ws/ui?ticket={}", hub.addr, t.ticket), None)
        .await
        .expect_err("expired");
    assert_eq!(http_status(err), 401);
}

#[tokio::test]
async fn issuing_a_ticket_needs_a_valid_ui_bearer() {
    let hub = start_hub().await;
    let c = reqwest::Client::new();
    let st = |r: reqwest::Response| r.status().as_u16();
    assert_eq!(st(c.post(hub.http("/api/ws-ticket")).send().await.expect("req")), 401);
    assert_eq!(
        st(c.post(hub.http("/api/ws-ticket")).bearer_auth(&hub.agent_token).send().await.expect("req")),
        401,
        "an agent token is not a UI token"
    );
    hub.db.revoke_ui_token("demo-ui").expect("revoke");
    assert_eq!(
        st(c.post(hub.http("/api/ws-ticket")).bearer_auth(&hub.ui_token).send().await.expect("req")),
        401,
        "revoked"
    );
}

#[tokio::test]
async fn outstanding_tickets_are_capped_at_1024() {
    let hub = start_hub().await;
    let c = reqwest::Client::new();
    let mut last = None;
    for _ in 0..1024 {
        let t: WsTicket = c
            .post(hub.http("/api/ws-ticket"))
            .bearer_auth(&hub.ui_token)
            .send()
            .await
            .expect("req")
            .error_for_status()
            .expect("200")
            .json()
            .await
            .expect("json");
        last = Some(t);
    }
    let res = c
        .post(hub.http("/api/ws-ticket"))
        .bearer_auth(&hub.ui_token)
        .send()
        .await
        .expect("req");
    assert_eq!(res.status().as_u16(), 429, "1025th outstanding ticket");
    // Using one frees a slot.
    let t = last.expect("ticket");
    ws_connect(&format!("ws://{}/ws/ui?ticket={}", hub.addr, t.ticket), None)
        .await
        .expect("redeem");
    let res = c
        .post(hub.http("/api/ws-ticket"))
        .bearer_auth(&hub.ui_token)
        .send()
        .await
        .expect("req");
    assert_eq!(res.status().as_u16(), 200);
}

// ---- topic routing (E43, E44, E45, E46) ------------------------------------------

#[tokio::test]
async fn topics_are_refcounted_across_ui_sockets_and_released_on_close() {
    let hub = start_hub().await;
    let mut agent = fake_agent(&hub).await;
    let mut a = ui_connect(&hub).await;
    let mut b = ui_connect(&hub).await;
    let mut c = ui_connect(&hub).await;
    let sub = UiClientMessage::Subscribe {
        node_id: hub.node_id.clone(),
        topic: StreamTopic::SystemdUnits,
    };
    send(&mut a, &sub).await;
    send(&mut b, &sub).await;
    send(&mut b, &sub).await;
    let frames = agent_frames(&mut agent, Duration::from_millis(500)).await;
    assert_eq!(
        frames,
        vec![HubMessage::SetStream {
            topic: StreamTopic::SystemdUnits,
            enabled: true
        }],
        "one start for two sockets (and a duplicate subscribe)"
    );
    send(&mut agent, &AgentMessage::SystemdUnits(units_snapshot())).await;
    for ws in [&mut a, &mut b] {
        let got = recv_until::<UiServerMessage, _>(ws, Duration::from_secs(5), |m| {
            matches!(m, UiServerMessage::SystemdUnits { .. })
        })
        .await;
        assert!(matches!(got, Some(UiServerMessage::SystemdUnits { ref node_id, .. }) if *node_id == hub.node_id));
    }
    assert!(
        ui_topic_frames(&mut c, Duration::from_millis(400)).await.is_empty(),
        "a socket without the topic gets none of its frames"
    );
    send(
        &mut a,
        &UiClientMessage::Unsubscribe {
            node_id: hub.node_id.clone(),
            topic: StreamTopic::SystemdUnits,
        },
    )
    .await;
    assert!(agent_frames(&mut agent, Duration::from_millis(300)).await.is_empty(), "2 -> 1 is silent");
    // The last subscriber's socket drops: the topic is released.
    let _ = b.close(None).await;
    drop(b);
    let frames = agent_frames(&mut agent, Duration::from_secs(2)).await;
    assert_eq!(
        frames,
        vec![HubMessage::SetStream {
            topic: StreamTopic::SystemdUnits,
            enabled: false
        }]
    );
}

#[tokio::test]
async fn a_late_joiner_gets_a_log_replay_and_a_reconnecting_agent_gets_its_topics() {
    let hub = start_hub().await;
    let mut agent = fake_agent(&hub).await;
    let topic = StreamTopic::Logs { source: log_source() };
    let mut a = ui_connect(&hub).await;
    send(&mut a, &UiClientMessage::Subscribe { node_id: hub.node_id.clone(), topic: topic.clone() }).await;
    let frames = agent_frames(&mut agent, Duration::from_millis(400)).await;
    assert_eq!(frames, vec![HubMessage::SetStream { topic: topic.clone(), enabled: true }]);
    send(&mut agent, &AgentMessage::LogBatch(log_batch(0, 150))).await;
    send(&mut agent, &AgentMessage::LogBatch(log_batch(1, 150))).await;
    let mut seen = 0;
    while seen < 300 {
        match recv_until::<UiServerMessage, _>(&mut a, Duration::from_secs(5), |m| matches!(m, UiServerMessage::LogBatch { .. })).await {
            Some(UiServerMessage::LogBatch { batch, .. }) => seen += batch.lines.len(),
            other => panic!("{other:?}"),
        }
    }
    let mut late = ui_connect(&hub).await;
    send(&mut late, &UiClientMessage::Subscribe { node_id: hub.node_id.clone(), topic: topic.clone() }).await;
    match recv_until::<UiServerMessage, _>(&mut late, Duration::from_secs(5), |m| matches!(m, UiServerMessage::LogBatch { .. })).await {
        Some(UiServerMessage::LogBatch { batch, .. }) => {
            assert_eq!(batch.lines.len(), 200, "replay of the last 200 lines");
            assert_eq!(batch.seq, 1);
            assert_eq!(batch.dropped_lines, 1);
            assert_eq!(batch.lines[199].text, "b1 l149");
        }
        other => panic!("{other:?}"),
    }
    // The agent reconnects: the subscribed topic is started again.
    let _ = agent.close(None).await;
    drop(agent);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut agent2 = fake_agent(&hub).await;
    let frames = agent_frames(&mut agent2, Duration::from_millis(500)).await;
    assert!(frames.contains(&HubMessage::SetStream { topic, enabled: true }), "{frames:?}");
}

#[tokio::test]
async fn capabilities_changed_updates_the_fleet() {
    let hub = start_hub().await;
    let mut agent = fake_agent(&hub).await;
    let caps = NodeCapabilities::phase2(
        ModuleState::Restricted,
        ModuleState::Available,
        ModuleState::Unavailable,
        ModuleState::Restricted,
    );
    send(&mut agent, &AgentMessage::CapabilitiesChanged { capabilities: caps }).await;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let n = nodes(&hub).await;
        if n[0].capabilities == Some(caps) {
            break;
        }
        assert!(Instant::now() < deadline, "capabilities never updated: {n:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

// ---- actions: protocol gate, audit order, validation, report, timeouts ------------

#[tokio::test]
async fn a_phase1_agent_gets_no_phase2_frames_and_phase2_actions_are_audited_failed() {
    let hub = start_hub().await;
    let mut agent = fake_agent_v(&hub, 1).await;
    let mut ui = ui_connect(&hub).await;
    send(&mut ui, &UiClientMessage::Subscribe { node_id: hub.node_id.clone(), topic: StreamTopic::Docker }).await;
    let e = post_action(
        &hub,
        ActionRequest::SystemdUnit {
            unit: unit(UnitScope::System, "nginx.service"),
            action: SystemdUnitAction::Restart,
        },
        "restart nginx",
    )
    .await;
    assert_eq!(e.status, ActionStatus::Failed);
    assert_eq!(e.result_message.as_deref(), Some(AGENT_TOO_OLD));
    assert!(agent_frames(&mut agent, Duration::from_millis(400)).await.is_empty(), "nothing sent to a protocol 1 agent");
    // The session stays up: a Phase 1 action still goes through.
    let h = {
        let hub_url = hub.http("");
        let token = hub.ui_token.clone();
        let node = hub.node_id.clone();
        tokio::spawn(async move {
            reqwest::Client::new()
                .post(format!("{hub_url}/api/nodes/{node}/actions"))
                .bearer_auth(token)
                .json(&ActionSubmission {
                    request: ActionRequest::SignalProcess { pid: 4242, start_time_ticks: 1, signal: Signal::SigTerm },
                    reason: "phase 1 still works".into(),
                })
                .send()
                .await
                .expect("post")
                .json::<AuditEntry>()
                .await
                .expect("json")
        })
    };
    let Some(HubMessage::ExecuteAction { action_id, .. }) = recv(&mut agent, Duration::from_secs(5)).await else {
        panic!("phase 1 action not dispatched");
    };
    send(&mut agent, &AgentMessage::ActionResult(ActionResult {
        action_id,
        status: ActionStatus::Succeeded,
        message: "ok".into(),
        finished_at_ms: 1,
        report: None,
    }))
    .await;
    assert_eq!(h.await.expect("join").status, ActionStatus::Succeeded);
}

#[tokio::test]
async fn the_audit_row_exists_before_unit_container_and_stack_actions_are_dispatched() {
    let hub = start_hub().await;
    let mut agent = fake_agent(&hub).await;
    let requests = vec![
        ActionRequest::SystemdUnit { unit: unit(UnitScope::System, "sshd.service"), action: SystemdUnitAction::Restart },
        ActionRequest::DockerContainer { id: cid(1), name: "web".into(), action: DockerContainerAction::Stop },
        ActionRequest::DockerStackRestart(DockerStackRestart { project: ComposeProjectName::parse("demo").expect("p") }),
    ];
    for request in requests {
        let hub_url = hub.http("");
        let token = hub.ui_token.clone();
        let node = hub.node_id.clone();
        let req = request.clone();
        let post = tokio::spawn(async move {
            reqwest::Client::new()
                .post(format!("{hub_url}/api/nodes/{node}/actions"))
                .bearer_auth(token)
                .json(&ActionSubmission { request: req, reason: "audit order".into() })
                .send()
                .await
                .expect("post")
                .json::<AuditEntry>()
                .await
                .expect("json")
        });
        let Some(HubMessage::ExecuteAction { action_id, request: got }) = recv(&mut agent, Duration::from_secs(5)).await else {
            panic!("not dispatched");
        };
        assert_eq!(got, request);
        let row = hub.db.audit_get(&action_id).expect("db").expect("pending row written before dispatch");
        assert_eq!(row.status, ActionStatus::Pending);
        assert_eq!(row.target, request);
        send(&mut agent, &AgentMessage::ActionResult(ActionResult {
            action_id,
            status: ActionStatus::Denied,
            message: "protected".into(),
            finished_at_ms: 2,
            report: None,
        }))
        .await;
        let e = post.await.expect("join");
        assert_eq!(e.status, ActionStatus::Denied, "pending -> denied");
    }
}

#[tokio::test]
async fn invalid_targets_are_rejected_with_422_and_never_audited() {
    let hub = start_hub().await;
    for body in [
        r#"{"request":{"kind":"SystemdUnit","unit":{"scope":{"kind":"System"},"name":"nginx.service; rm -rf /"},"action":"stop"},"reason":"x"}"#,
        r#"{"request":{"kind":"SystemdUnit","unit":{"scope":{"kind":"System"},"name":"-n9999.service"},"action":"stop"},"reason":"x"}"#,
        r#"{"request":{"kind":"DockerContainer","id":"../../containers/create","name":"x","action":"stop"},"reason":"x"}"#,
        r#"{"request":{"kind":"DockerContainer","id":"abc","name":"x","action":"exec"},"reason":"x"}"#,
        r#"{"request":{"kind":"DockerStackRestart","project":"-bad"},"reason":"x"}"#,
        // G2B-L3 (round 3): the container name is validated too.
        r#"{"request":{"kind":"DockerContainer","id":"0000000000000000000000000000000000000000000000000000000000000001","name":"web; rm -rf /","action":"stop"},"reason":"x"}"#,
    ] {
        let (code, text) = post_status(&hub, body.to_string()).await;
        assert_eq!(code, 422, "{body}: {text}");
    }
    assert!(audit(&hub).await.is_empty(), "nothing audited for a request that never decoded");
}

#[tokio::test]
async fn a_stack_restart_report_is_persisted_and_stack_restarts_get_a_longer_wait() {
    let hub = start_hub_with(HubOptions {
        action_timeout: Duration::from_millis(300),
        action_timeout_container: Duration::from_millis(300),
        action_timeout_stack: Duration::from_secs(5),
        ..HubOptions::default()
    })
    .await;
    let mut agent = fake_agent(&hub).await;
    // A container action answered after 800 ms times out at its 300 ms wait.
    let slow = |request: ActionRequest| {
        let hub_url = hub.http("");
        let token = hub.ui_token.clone();
        let node = hub.node_id.clone();
        tokio::spawn(async move {
            reqwest::Client::new()
                .post(format!("{hub_url}/api/nodes/{node}/actions"))
                .bearer_auth(token)
                .json(&ActionSubmission { request, reason: "slow".into() })
                .send()
                .await
                .expect("post")
                .json::<AuditEntry>()
                .await
                .expect("json")
        })
    };
    let post = slow(ActionRequest::DockerContainer { id: cid(1), name: "web".into(), action: DockerContainerAction::Restart });
    let Some(HubMessage::ExecuteAction { .. }) = recv(&mut agent, Duration::from_secs(5)).await else { panic!() };
    let e = post.await.expect("join");
    assert_eq!(e.status, ActionStatus::Failed);
    assert!(e.result_message.as_deref().unwrap_or("").contains("timed out"), "{e:?}");

    let report = StackRestartReport {
        project: "demo".into(),
        restarted: vec![StackMember { id: cid(1), name: "demo-web-1".into() }],
        skipped_protected: vec![StackMember { id: cid(3), name: "demo-guard-1".into() }],
        failed: vec![],
    };
    let post = slow(ActionRequest::DockerStackRestart(DockerStackRestart { project: ComposeProjectName::parse("demo").expect("p") }));
    let Some(HubMessage::ExecuteAction { action_id, .. }) = recv(&mut agent, Duration::from_secs(5)).await else { panic!() };
    tokio::time::sleep(Duration::from_millis(800)).await;
    send(&mut agent, &AgentMessage::ActionResult(ActionResult {
        action_id: action_id.clone(),
        status: report.status(),
        message: report.summary(),
        finished_at_ms: 3,
        report: Some(ActionReport::StackRestart(report.clone())),
    }))
    .await;
    let e = post.await.expect("join");
    assert_eq!(e.status, ActionStatus::Succeeded, "{e:?}");
    assert_eq!(e.report, Some(ActionReport::StackRestart(report.clone())));
    let listed = audit(&hub).await;
    let row = listed.iter().find(|r| r.id == action_id).expect("row");
    assert_eq!(row.report, Some(ActionReport::StackRestart(report.clone())));
    let reopened = Db::open(&hub.dir.path().join("hub.db")).expect("reopen");
    assert_eq!(
        reopened.audit_get(&action_id).expect("db").expect("row").report,
        Some(ActionReport::StackRestart(report))
    );
}

#[test]
fn the_stack_wait_scales_with_the_members_it_restarts() {
    use crabeye_hub::api::stack_action_timeout;
    let d = HubOptions::default();
    assert_eq!(stack_action_timeout(&d, None), Duration::from_secs(60), "unknown size");
    assert_eq!(stack_action_timeout(&d, Some(0)), Duration::from_secs(60));
    assert_eq!(stack_action_timeout(&d, Some(2)), Duration::from_secs(60), "never below 60 s");
    assert_eq!(stack_action_timeout(&d, Some(5)), Duration::from_secs(125));
    assert_eq!(stack_action_timeout(&d, Some(12)), Duration::from_secs(300), "capped");
    assert_eq!(stack_action_timeout(&d, Some(usize::MAX)), Duration::from_secs(300));
}

#[tokio::test]
async fn a_large_stack_gets_a_longer_wait_from_the_cached_snapshot() {
    use crabeye_proto::{ComposeStack, DockerSnapshot};
    let hub = start_hub_with(HubOptions {
        action_timeout_stack: Duration::from_millis(300),
        action_timeout_stack_per_member: Duration::from_millis(1000),
        action_timeout_stack_max: Duration::from_secs(10),
        ..HubOptions::default()
    })
    .await;
    let mut agent = fake_agent(&hub).await;
    let mut ui = ui_connect(&hub).await;
    send(&mut ui, &UiClientMessage::Subscribe { node_id: hub.node_id.clone(), topic: StreamTopic::Docker }).await;
    let _ = recv_until::<HubMessage, _>(&mut agent, Duration::from_secs(5), |m| matches!(m, HubMessage::SetStream { .. })).await;
    let stack = |p: &str, total| ComposeStack {
        project: ComposeProjectName::parse(p).expect("p"),
        services: vec![],
        container_ids: vec![],
        running: total,
        total,
        protected_count: 0,
    };
    send(&mut agent, &AgentMessage::DockerSnapshot(DockerSnapshot {
        ts_unix_ms: 1,
        state: ModuleState::Available,
        detail: None,
        engine_version: None,
        containers: vec![],
        stacks: vec![stack("big", 3)],
    }))
    .await;
    let _ = recv_until::<UiServerMessage, _>(&mut ui, Duration::from_secs(5), |m| matches!(m, UiServerMessage::DockerSnapshot { .. })).await;
    let post = |project: &'static str| {
        let hub_url = hub.http("");
        let token = hub.ui_token.clone();
        let node = hub.node_id.clone();
        tokio::spawn(async move {
            reqwest::Client::new()
                .post(format!("{hub_url}/api/nodes/{node}/actions"))
                .bearer_auth(token)
                .json(&ActionSubmission {
                    request: ActionRequest::DockerStackRestart(DockerStackRestart { project: ComposeProjectName::parse(project).expect("p") }),
                    reason: "big".into(),
                })
                .send()
                .await
                .expect("post")
                .json::<AuditEntry>()
                .await
                .expect("json")
        })
    };
    // 3 members x 1 s: an answer after 1.5 s still counts.
    let big = post("big");
    let Some(HubMessage::ExecuteAction { action_id, .. }) = recv_until(&mut agent, Duration::from_secs(5), |m| matches!(m, HubMessage::ExecuteAction { .. })).await else { panic!() };
    tokio::time::sleep(Duration::from_millis(1500)).await;
    send(&mut agent, &AgentMessage::ActionResult(ActionResult {
        action_id,
        status: ActionStatus::Succeeded,
        message: "restarted 3".into(),
        finished_at_ms: 2,
        report: None,
    }))
    .await;
    let e = big.await.expect("join");
    assert_eq!(e.status, ActionStatus::Succeeded, "{e:?}");
    // A stack the hub has no snapshot of keeps the base wait.
    let unknown = post("unknown");
    let _ = recv_until::<HubMessage, _>(&mut agent, Duration::from_secs(5), |m| matches!(m, HubMessage::ExecuteAction { .. })).await;
    let e = unknown.await.expect("join");
    assert_eq!(e.status, ActionStatus::Failed);
    assert!(e.result_message.as_deref().unwrap_or("").contains("timed out"), "{e:?}");
}

#[tokio::test]
async fn an_agent_disconnecting_mid_action_is_audited_at_once() {
    let hub = start_hub_with(HubOptions {
        action_timeout: Duration::from_secs(30),
        ..HubOptions::default()
    })
    .await;
    let mut agent = fake_agent(&hub).await;
    let started = Instant::now();
    let post = {
        let hub_url = hub.http("");
        let token = hub.ui_token.clone();
        let node = hub.node_id.clone();
        tokio::spawn(async move {
            reqwest::Client::new()
                .post(format!("{hub_url}/api/nodes/{node}/actions"))
                .bearer_auth(token)
                .json(&ActionSubmission {
                    request: ActionRequest::SystemdUnit { unit: unit(UnitScope::System, "nginx.service"), action: SystemdUnitAction::Restart },
                    reason: "bye".into(),
                })
                .send()
                .await
                .expect("post")
                .json::<AuditEntry>()
                .await
                .expect("json")
        })
    };
    let _ = recv_until::<HubMessage, _>(&mut agent, Duration::from_secs(5), |m| matches!(m, HubMessage::ExecuteAction { .. })).await;
    drop(agent);
    let e = post.await.expect("join");
    assert_eq!(e.status, ActionStatus::Failed);
    assert!(e.result_message.as_deref().unwrap_or("").contains("agent disconnected before replying"), "{e:?}");
    assert!(started.elapsed() < Duration::from_secs(10), "not the 30 s timeout: {:?}", started.elapsed());
}

/// Send `POST /api/nodes/{node}/actions` on a raw socket and return the socket
/// without reading the answer: the caller drops it to walk away mid-action.
async fn post_and_hold(hub: &Hub, request: ActionRequest) -> TcpStream {
    use tokio::io::AsyncWriteExt;
    let body = serde_json::to_string(&ActionSubmission { request, reason: "walk away".into() }).expect("json");
    let mut sock = TcpStream::connect(hub.addr).await.expect("connect");
    let head = format!(
        "POST /api/nodes/{}/actions HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        hub.node_id,
        hub.addr,
        hub.ui_token,
        body.len()
    );
    sock.write_all(head.as_bytes()).await.expect("head");
    sock.write_all(body.as_bytes()).await.expect("body");
    sock
}

/// The audit row `id` once it is no longer pending, within `wait`.
async fn finalized(hub: &Hub, id: &str, wait: Duration) -> Option<AuditEntry> {
    let until = Instant::now() + wait;
    while Instant::now() < until {
        if let Some(e) = audit(hub).await.into_iter().find(|e| e.id == id) {
            if e.status != ActionStatus::Pending {
                return Some(e);
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    None
}

#[tokio::test]
async fn a_client_that_walks_away_mid_action_still_gets_the_real_verdict_audited() {
    // R3-M2: dropping the HTTP request used to drop the handler between
    // dispatch and finalize, so the row stayed pending forever although the
    // action ran (curl -m 0.15 on a stack restart).
    let hub = start_hub_with(HubOptions {
        action_timeout: Duration::from_secs(5),
        ..HubOptions::default()
    })
    .await;
    let mut agent = fake_agent(&hub).await;
    let mut ui = ui_connect(&hub).await;
    let sock = post_and_hold(
        &hub,
        ActionRequest::SystemdUnit { unit: unit(UnitScope::System, "nginx.service"), action: SystemdUnitAction::Restart },
    )
    .await;
    let Some(HubMessage::ExecuteAction { action_id, .. }) =
        recv_until(&mut agent, Duration::from_secs(5), |m| matches!(m, HubMessage::ExecuteAction { .. })).await
    else {
        panic!("no ExecuteAction")
    };
    drop(sock);
    tokio::time::sleep(Duration::from_millis(300)).await;
    send(&mut agent, &AgentMessage::ActionResult(ActionResult {
        action_id: action_id.clone(),
        status: ActionStatus::Succeeded,
        message: "restarted nginx.service".into(),
        finished_at_ms: 7,
        report: None,
    }))
    .await;
    let e = finalized(&hub, &action_id, Duration::from_secs(3)).await.expect("the row is finalized, not left pending");
    assert_eq!(e.status, ActionStatus::Succeeded, "{e:?}");
    assert_eq!(e.result_message.as_deref(), Some("restarted nginx.service"));
    // Open UI sockets hear the final row too.
    let seen = recv_until::<UiServerMessage, _>(&mut ui, Duration::from_secs(3), |m| {
        matches!(m, UiServerMessage::Audit(a) if a.id == action_id && a.status == ActionStatus::Succeeded)
    })
    .await;
    assert!(seen.is_some(), "final audit row broadcast");
}

#[tokio::test]
async fn a_client_that_walks_away_from_a_silent_agent_gets_the_row_timed_out() {
    let hub = start_hub_with(HubOptions {
        action_timeout: Duration::from_millis(600),
        ..HubOptions::default()
    })
    .await;
    let mut agent = fake_agent(&hub).await;
    let sock = post_and_hold(
        &hub,
        ActionRequest::SystemdUnit { unit: unit(UnitScope::System, "nginx.service"), action: SystemdUnitAction::Stop },
    )
    .await;
    let Some(HubMessage::ExecuteAction { action_id, .. }) =
        recv_until(&mut agent, Duration::from_secs(5), |m| matches!(m, HubMessage::ExecuteAction { .. })).await
    else {
        panic!("no ExecuteAction")
    };
    drop(sock);
    let e = finalized(&hub, &action_id, Duration::from_secs(4)).await.expect("the row is finalized, not left pending");
    assert_eq!(e.status, ActionStatus::Failed, "{e:?}");
    assert!(e.result_message.as_deref().unwrap_or("").contains("timed out"), "{e:?}");
}

/// A hub on a database prepared by `prep` (rows written before it starts),
/// with the serve task's handle so a test can stop it and wait for it.
async fn start_hub_prepared(
    opts: HubOptions,
    prep: impl FnOnce(&Db, &str),
) -> (Hub, tokio::task::JoinHandle<()>) {
    let dir = tempfile::tempdir().expect("tmp");
    let db = Arc::new(Db::open(&dir.path().join("hub.db")).expect("db"));
    let (node, agent_token) = db.create_node("local-demo").expect("node");
    let (_, ui_token) = db.create_ui_token("demo-ui").expect("ui token");
    prep(&db, &node.id);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (stop, stopped) = oneshot::channel::<()>();
    let serve_db = db.clone();
    let served = tokio::spawn(async move {
        crabeye_hub::serve(listener, serve_db, opts, async {
            let _ = stopped.await;
        })
        .await
        .expect("serve");
    });
    (
        Hub { addr, db, agent_token, node_id: node.id, ui_token, _stop: stop, dir },
        served,
    )
}

#[tokio::test]
async fn pending_rows_a_stopped_hub_left_behind_are_failed_at_startup() {
    // R4-L1: a hub stop or crash between the pending row and the finalize left
    // the row pending for ever (no startup sweep).
    let restart = ActionRequest::SystemdUnit { unit: unit(UnitScope::System, "nginx.service"), action: SystemdUnitAction::Restart };
    let mut ids = (String::new(), String::new());
    let (hub, _served) = start_hub_prepared(HubOptions::default(), |db, node| {
        let left = db.audit_create_pending("demo-ui", node, &restart, "left behind").expect("pending");
        let done = db.audit_create_pending("demo-ui", node, &restart, "finished").expect("pending");
        db.audit_finalize(&done.id, ActionStatus::Succeeded, "restarted nginx.service", 5).expect("finalize");
        ids = (left.id, done.id);
    })
    .await;
    let rows = audit(&hub).await;
    let left = rows.iter().find(|e| e.id == ids.0).expect("left row");
    assert_eq!(left.status, ActionStatus::Failed, "{left:?}");
    assert_eq!(left.result_message.as_deref(), Some("hub restarted before the verdict; outcome unknown"));
    assert!(left.finished_at_ms.is_some(), "{left:?}");
    let done = rows.iter().find(|e| e.id == ids.1).expect("done row");
    assert_eq!(done.status, ActionStatus::Succeeded, "finalized rows are left alone: {done:?}");
    assert_eq!(done.result_message.as_deref(), Some("restarted nginx.service"));
}

#[tokio::test]
async fn a_graceful_hub_stop_waits_for_detached_action_tasks() {
    // R4-L1: an action whose client walked away runs in a detached task; a hub
    // shutdown used to return (and the process exit) without waiting for it,
    // so its row could stay pending.
    let (hub, served) = start_hub_prepared(
        HubOptions { action_timeout: Duration::from_secs(20), ..HubOptions::default() },
        |_, _| {},
    )
    .await;
    let mut agent = fake_agent(&hub).await;
    let sock = post_and_hold(
        &hub,
        ActionRequest::SystemdUnit { unit: unit(UnitScope::System, "nginx.service"), action: SystemdUnitAction::Restart },
    )
    .await;
    let Some(HubMessage::ExecuteAction { action_id, .. }) =
        recv_until(&mut agent, Duration::from_secs(5), |m| matches!(m, HubMessage::ExecuteAction { .. })).await
    else {
        panic!("no ExecuteAction")
    };
    drop(sock);
    tokio::time::sleep(Duration::from_millis(200)).await;
    // Hold the SQLite write lock from another connection, so the task's
    // finalize waits on busy_timeout (5 s) after the shutdown fails its wait.
    let raw = rusqlite::Connection::open(hub.dir.path().join("hub.db")).expect("raw");
    raw.execute_batch("BEGIN IMMEDIATE; UPDATE nodes SET name = name;").expect("lock");
    let Hub { db, _stop: stop, dir: _dir, .. } = hub;
    let _ = stop.send(());
    let mut served = served;
    // The task is still finalizing: serve() must not have returned yet.
    let early = tokio::time::timeout(Duration::from_millis(800), &mut served).await;
    assert!(early.is_err(), "serve() returned while an action task was still finalizing its row");
    raw.execute_batch("COMMIT;").expect("unlock");
    tokio::time::timeout(Duration::from_secs(15), served).await.expect("bounded shutdown").expect("join");
    // serve() has returned: the row is already final, not pending.
    let row = db.audit_get(&action_id).expect("read").expect("row");
    assert_ne!(row.status, ActionStatus::Pending, "{row:?}");
    assert_eq!(row.status, ActionStatus::Failed, "{row:?}");
    drop(agent);
}

#[test]
fn unit_actions_end_on_the_agent_before_the_hub_stops_waiting() {
    // R4-L2: the agent's one deadline for a unit action sits below the hub's wait.
    assert!(
        crabeye_agent::systemd::DEFAULT_ACTION_DEADLINE + Duration::from_millis(500)
            <= HubOptions::default().action_timeout
    );
}

#[test]
fn single_container_actions_wait_comfortably_above_dockers_stop_grace() {
    // The agent asks Docker for STOP_GRACE_SECS before SIGKILL on stop/restart;
    // the hub must outwait that grace (plus the inspect and the call itself),
    // or a stop that needs the whole grace is audited "timed out" although it
    // succeeds. Other single actions keep the 10 s wait; stacks keep 60 s.
    let d = HubOptions::default();
    let grace = Duration::from_secs(
        u64::try_from(crabeye_agent::docker::engine::STOP_GRACE_SECS).expect("grace"),
    );
    assert!(d.action_timeout_container >= grace * 2, "{:?} vs grace {grace:?}", d.action_timeout_container);
    assert_eq!(d.action_timeout, Duration::from_secs(10));
    assert!(d.action_timeout_stack > d.action_timeout_container);
}

#[tokio::test]
async fn a_single_container_action_gets_the_container_wait_and_other_actions_do_not() {
    let hub = start_hub_with(HubOptions {
        action_timeout: Duration::from_millis(300),
        action_timeout_container: Duration::from_secs(5),
        action_timeout_stack: Duration::from_secs(5),
        ..HubOptions::default()
    })
    .await;
    let mut agent = fake_agent(&hub).await;
    let post = |request: ActionRequest| {
        let hub_url = hub.http("");
        let token = hub.ui_token.clone();
        let node = hub.node_id.clone();
        tokio::spawn(async move {
            reqwest::Client::new()
                .post(format!("{hub_url}/api/nodes/{node}/actions"))
                .bearer_auth(token)
                .json(&ActionSubmission { request, reason: "grace".into() })
                .send()
                .await
                .expect("post")
                .json::<AuditEntry>()
                .await
                .expect("json")
        })
    };
    // A container stop that takes 800 ms (Docker's grace running out) is
    // still waited for: its real verdict is audited.
    let stop = post(ActionRequest::DockerContainer { id: cid(1), name: "web".into(), action: DockerContainerAction::Stop });
    let Some(HubMessage::ExecuteAction { action_id, .. }) = recv(&mut agent, Duration::from_secs(5)).await else { panic!() };
    tokio::time::sleep(Duration::from_millis(800)).await;
    send(&mut agent, &AgentMessage::ActionResult(ActionResult {
        action_id,
        status: ActionStatus::Succeeded,
        message: "stopped web".into(),
        finished_at_ms: 4,
        report: None,
    }))
    .await;
    let e = stop.await.expect("join");
    assert_eq!(e.status, ActionStatus::Succeeded, "{e:?}");
    assert_eq!(e.result_message.as_deref(), Some("stopped web"));

    // A unit restart keeps the short single-action wait.
    let unit_restart = post(ActionRequest::SystemdUnit {
        unit: unit(UnitScope::System, "nginx.service"),
        action: SystemdUnitAction::Restart,
    });
    let Some(HubMessage::ExecuteAction { .. }) = recv(&mut agent, Duration::from_secs(5)).await else { panic!() };
    let started = Instant::now();
    let e = unit_restart.await.expect("join");
    assert_eq!(e.status, ActionStatus::Failed);
    assert!(e.result_message.as_deref().unwrap_or("").contains("timed out"), "{e:?}");
    assert!(started.elapsed() < Duration::from_secs(3), "unit actions keep the short wait");
}

// ---- carry-over 3: the async runtime never waits on SQLite (E57) ----------------

#[tokio::test(flavor = "current_thread")]
async fn a_busy_database_does_not_stall_the_runtime() {
    let hub = start_hub().await;
    // Warm up (the hub is serving).
    assert_eq!(nodes(&hub).await.len(), 1);
    // Hold the SQLite write lock from another connection: the audit INSERT
    // waits on busy_timeout (5 s).
    let raw = rusqlite::Connection::open(hub.dir.path().join("hub.db")).expect("raw");
    raw.execute_batch("BEGIN IMMEDIATE; UPDATE nodes SET name = name;").expect("lock");
    let hub_url = hub.http("");
    let token = hub.ui_token.clone();
    let node = hub.node_id.clone();
    let post = tokio::spawn(async move {
        reqwest::Client::new()
            .post(format!("{hub_url}/api/nodes/{node}/actions"))
            .bearer_auth(token)
            .json(&ActionSubmission {
                request: ActionRequest::SignalProcess { pid: 4242, start_time_ticks: 1, signal: Signal::SigTerm },
                reason: "while the database is busy".into(),
            })
            .send()
            .await
            .expect("post")
            .status()
            .as_u16()
    });
    // On this single-threaded runtime, timers keep firing on time while the
    // handler waits for the lock (it would freeze if SQLite ran on the runtime).
    let start = Instant::now();
    for _ in 0..10 {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let elapsed = start.elapsed();
    assert!(elapsed < Duration::from_millis(1500), "runtime stalled: {elapsed:?}");
    assert!(!post.is_finished(), "the action is still waiting for the lock");
    raw.execute_batch("COMMIT;").expect("unlock");
    assert_eq!(post.await.expect("join"), 200);
}

// ---- full stack: real agent + fake systemd + fake Docker (E3, E28 H, E43 A+H) ----

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_stack_units_containers_stacks_and_logs() {
    use support::fake_docker::{container, in_stack, FakeDocker};
    use support::fake_systemd::{unit as fake_unit, FakeSystemd, PrivateBus};
    let Some(bus) = PrivateBus::start() else {
        return;
    };
    let fake_sd = FakeSystemd::serve(
        &bus,
        vec![fake_unit("nginx.service", "active", 4242), fake_unit("sshd.service", "active", 812)],
    )
    .await;
    let mut web = in_stack(container(1, "demo-web-1", "running"), "demo", "web");
    web.logs = vec![(false, "hello from web".into()), (true, "warn from web".into())];
    let mut guard = in_stack(container(3, "demo-guard-1", "running"), "demo", "guard");
    guard.labels.insert("crabeye.protected".into(), "true".into());
    let fake_dk = FakeDocker::start(vec![web, guard]).await;

    let hub = start_hub().await;
    let mut cfg = AgentConfig::new(format!("ws://{}/ws/agent", hub.addr), hub.agent_token.clone());
    cfg.system_bus_path = bus.socket.clone();
    cfg.docker_socket = fake_dk.socket.clone();
    let rt = AgentRuntime::for_config(&cfg);
    let (stop_agent, agent_stopped) = oneshot::channel::<()>();
    let agent = tokio::spawn(run_forever(cfg, rt, async {
        let _ = agent_stopped.await;
    }));

    let deadline = Instant::now() + Duration::from_secs(15);
    let node = loop {
        let n = nodes(&hub).await;
        if n[0].online {
            break n[0].clone();
        }
        assert!(Instant::now() < deadline, "agent never came online");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    let caps = node.capabilities.expect("caps");
    assert_eq!(caps.systemd_system, ModuleState::Available);
    assert_eq!(caps.docker, ModuleState::Available);

    let mut ui = ui_connect(&hub).await;
    send(&mut ui, &UiClientMessage::Subscribe { node_id: hub.node_id.clone(), topic: StreamTopic::SystemdUnits }).await;
    match recv_until::<UiServerMessage, _>(&mut ui, Duration::from_secs(10), |m| matches!(m, UiServerMessage::SystemdUnits { .. })).await {
        Some(UiServerMessage::SystemdUnits { snapshot, .. }) => {
            let nginx = snapshot.units.iter().find(|u| u.name.as_str() == "nginx.service").expect("nginx listed");
            assert_eq!(nginx.main_pid, Some(4242));
            assert!(snapshot.units.iter().any(|u| u.name.as_str() == "sshd.service" && u.protected_reason.is_some()));
        }
        other => panic!("{other:?}"),
    }

    let ok = post_action(&hub, ActionRequest::SystemdUnit { unit: unit(UnitScope::System, "nginx.service"), action: SystemdUnitAction::Restart }, "restart nginx").await;
    assert_eq!(ok.status, ActionStatus::Succeeded, "{ok:?}");
    let denied = post_action(&hub, ActionRequest::SystemdUnit { unit: unit(UnitScope::System, "sshd.service"), action: SystemdUnitAction::Stop }, "try sshd").await;
    assert_eq!(denied.status, ActionStatus::Denied, "{denied:?}");
    assert_eq!(fake_sd.calls(), vec!["RestartUnit(nginx.service)"], "sshd never reached the bus");

    send(&mut ui, &UiClientMessage::Subscribe { node_id: hub.node_id.clone(), topic: StreamTopic::Docker }).await;
    match recv_until::<UiServerMessage, _>(&mut ui, Duration::from_secs(10), |m| matches!(m, UiServerMessage::DockerSnapshot { .. })).await {
        Some(UiServerMessage::DockerSnapshot { snapshot, .. }) => {
            assert_eq!(snapshot.state, ModuleState::Available);
            assert_eq!(snapshot.stacks.len(), 1);
            assert_eq!(snapshot.stacks[0].protected_count, 1);
        }
        other => panic!("{other:?}"),
    }
    let stack = post_action(&hub, ActionRequest::DockerStackRestart(DockerStackRestart { project: ComposeProjectName::parse("demo").expect("p") }), "restart demo").await;
    assert_eq!(stack.status, ActionStatus::Succeeded, "{stack:?}");
    match &stack.report {
        Some(ActionReport::StackRestart(r)) => {
            assert_eq!(r.restarted.len(), 1);
            assert_eq!(r.skipped_protected[0].name, "demo-guard-1");
        }
        Some(other) => panic!("not a stack report: {other:?}"),
        None => panic!("no report: {stack:?}"),
    }

    let topic = StreamTopic::Logs { source: LogSource::Container { id: cid(1) } };
    send(&mut ui, &UiClientMessage::Subscribe { node_id: hub.node_id.clone(), topic: topic.clone() }).await;
    let mut texts = Vec::new();
    while texts.len() < 2 {
        match recv_until::<UiServerMessage, _>(&mut ui, Duration::from_secs(10), |m| matches!(m, UiServerMessage::LogBatch { .. })).await {
            Some(UiServerMessage::LogBatch { batch, .. }) => texts.extend(batch.lines.into_iter().map(|l| (l.stream, l.text))),
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(texts, vec![(LogStream::Stdout, "hello from web".into()), (LogStream::Stderr, "warn from web".into())]);
    send(&mut ui, &UiClientMessage::Unsubscribe { node_id: hub.node_id.clone(), topic }).await;

    let log = audit(&hub).await;
    let statuses: Vec<ActionStatus> = log.iter().map(|e| e.status).collect();
    assert_eq!(statuses, vec![ActionStatus::Succeeded, ActionStatus::Denied, ActionStatus::Succeeded]);
    assert!(fake_dk.unexpected().is_empty(), "{:?}", fake_dk.unexpected());
    let _ = stop_agent.send(());
    let _ = tokio::time::timeout(Duration::from_secs(5), agent).await;
}
