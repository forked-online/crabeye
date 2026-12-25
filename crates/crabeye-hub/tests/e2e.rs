//! M4: in-process Hub <-> Agent <-> UI integration over real WebSockets on 127.0.0.1:0.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Child, Command};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crabeye_agent::config::AgentConfig;
use crabeye_agent::procfs::ProcFs;
use crabeye_agent::ws_client::{run_forever, AgentRuntime};
use crabeye_hub::db::Db;
use crabeye_hub::HubOptions;
use crabeye_proto::{
    decode, encode, ActionRequest, ActionResult, ActionStatus, ActionSubmission, AgentMessage,
    AuditEntry, HostInfo, HostVitals, HubMessage, ModuleState, NodeCapabilities, NodeSummary,
    Signal, SocketVisibility, UiClientMessage, UiServerMessage,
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

impl Hub {
    fn http(&self, path: &str) -> String {
        format!("http://{}{}", self.addr, path)
    }
    fn agent_url(&self) -> String {
        format!("ws://{}/ws/agent", self.addr)
    }
}

async fn start_hub_with(opts: HubOptions) -> Hub {
    let dir = tempfile::tempdir().expect("tmp");
    let db = Arc::new(Db::open(&dir.path().join("hub.db")).expect("db"));
    let (node, agent_token) = db.create_node("local-demo").expect("node");
    let (_, ui_token) = db.create_ui_token("demo-ui").expect("ui token");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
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
    start_hub_with(HubOptions::default()).await
}

async fn ws_connect(
    url: &str,
    bearer: Option<&str>,
) -> Result<Ws, tokio_tungstenite::tungstenite::Error> {
    let mut req = url.into_client_request()?;
    if let Some(t) = bearer {
        req.headers_mut().insert(
            "Authorization",
            HeaderValue::from_str(&format!("Bearer {t}")).expect("header"),
        );
    }
    tokio_tungstenite::connect_async(req)
        .await
        .map(|(ws, _)| ws)
}

fn http_status(err: tokio_tungstenite::tungstenite::Error) -> u16 {
    match err {
        tokio_tungstenite::tungstenite::Error::Http(resp) => resp.status().as_u16(),
        other => panic!("expected HTTP error, got {other}"),
    }
}

async fn send<T: serde::Serialize>(ws: &mut Ws, msg: &T) {
    ws.send(Message::text(encode(msg).expect("encode")))
        .await
        .expect("send");
}

/// Next decodable text frame within `timeout`.
async fn recv<T: for<'de> serde::Deserialize<'de>>(ws: &mut Ws, timeout: Duration) -> Option<T> {
    let deadline = Instant::now() + timeout;
    loop {
        let left = deadline.checked_duration_since(Instant::now())?;
        match tokio::time::timeout(left, ws.next()).await {
            Ok(Some(Ok(Message::Text(t)))) => {
                return Some(decode(t.as_str()).expect("decode frame"))
            }
            Ok(Some(Ok(_))) => continue,
            _ => return None,
        }
    }
}

/// Wait for a frame matching `pred`, skipping others.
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

fn vitals() -> HostVitals {
    HostVitals {
        ts_unix_ms: 1,
        cpu_pct: 12.0,
        load_1m: 0.1,
        load_5m: 0.1,
        load_15m: 0.1,
        mem_used_bytes: 100,
        mem_total_bytes: 400,
        swap_used_bytes: 0,
        swap_total_bytes: 0,
        uptime_secs: 5,
    }
}

/// A scripted agent speaking the protocol by hand.
async fn fake_agent(hub: &Hub) -> Ws {
    let mut ws = ws_connect(&hub.agent_url(), Some(&hub.agent_token))
        .await
        .expect("agent connect");
    send(
        &mut ws,
        &AgentMessage::Hello {
            agent_version: "test".into(),
            protocol_version: crabeye_proto::PROTOCOL_VERSION,
            host_info: host_info(),
            capabilities: NodeCapabilities::phase1(ModuleState::Restricted),
        },
    )
    .await;
    let welcome: HubMessage = recv(&mut ws, Duration::from_secs(5))
        .await
        .expect("welcome");
    assert!(
        matches!(welcome, HubMessage::Welcome { ref node_id, vitals_interval_ms: 2000 } if *node_id == hub.node_id)
    );
    ws
}

async fn nodes(hub: &Hub) -> Vec<NodeSummary> {
    reqwest::Client::new()
        .get(hub.http("/api/nodes"))
        .bearer_auth(&hub.ui_token)
        .send()
        .await
        .expect("GET /api/nodes")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json")
}

async fn wait_node<F: Fn(&NodeSummary) -> bool>(hub: &Hub, pred: F) -> NodeSummary {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(n) = nodes(hub).await.into_iter().find(|n| pred(n)) {
            return n;
        }
        assert!(
            Instant::now() < deadline,
            "node never reached expected state"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn post_action(hub: &Hub, node_id: &str, request: ActionRequest, reason: &str) -> AuditEntry {
    reqwest::Client::new()
        .post(hub.http(&format!("/api/nodes/{node_id}/actions")))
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
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json")
}

/// A single-use `/ws/ui` ticket (the UI token itself never goes in a URL).
async fn ws_ticket(hub: &Hub) -> String {
    let t: crabeye_proto::WsTicket = reqwest::Client::new()
        .post(hub.http("/api/ws-ticket"))
        .bearer_auth(&hub.ui_token)
        .send()
        .await
        .expect("POST /api/ws-ticket")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    t.ticket
}

async fn ui_connect(hub: &Hub) -> Ws {
    let ticket = ws_ticket(hub).await;
    ws_connect(&format!("ws://{}/ws/ui?ticket={ticket}", hub.addr), None)
        .await
        .expect("ui connect")
}

// ---- 1. auth ----------------------------------------------------------------

#[tokio::test]
async fn agent_with_invalid_or_revoked_token_gets_401() {
    let hub = start_hub().await;
    let err = ws_connect(&hub.agent_url(), Some("ce_agent_bogus"))
        .await
        .expect_err("rejected");
    assert_eq!(http_status(err), 401);
    let err = ws_connect(&hub.agent_url(), None)
        .await
        .expect_err("rejected");
    assert_eq!(http_status(err), 401);

    hub.db.revoke_node("local-demo").expect("revoke");
    let err = ws_connect(&hub.agent_url(), Some(&hub.agent_token))
        .await
        .expect_err("rejected");
    assert_eq!(http_status(err), 401);
}

#[tokio::test]
async fn rest_and_ui_socket_require_ui_bearer() {
    let hub = start_hub().await;
    let c = reqwest::Client::new();
    assert_eq!(
        c.get(hub.http("/api/nodes"))
            .send()
            .await
            .expect("req")
            .status(),
        401
    );
    assert_eq!(
        c.get(hub.http("/api/audit"))
            .bearer_auth("nope")
            .send()
            .await
            .expect("req")
            .status(),
        401
    );
    // The agent token is not a UI token.
    assert_eq!(
        c.get(hub.http("/api/nodes"))
            .bearer_auth(&hub.agent_token)
            .send()
            .await
            .expect("req")
            .status(),
        401
    );
    assert_eq!(
        c.get(hub.http("/api/nodes"))
            .bearer_auth(&hub.ui_token)
            .send()
            .await
            .expect("req")
            .status(),
        200
    );
    let err = ws_connect(&format!("ws://{}/ws/ui?token=nope", hub.addr), None)
        .await
        .expect_err("rejected");
    assert_eq!(http_status(err), 401);
}

// ---- 2 + 3. hello/vitals, on-demand stream refcount -------------------------

#[tokio::test]
async fn database_fault_during_auth_is_503_not_401() {
    // A broken database must not look like a revoked token: the UI signs out on
    // 401 and the agent reports "token revoked or wrong".
    let hub = start_hub().await;
    let c = reqwest::Client::new();
    // Wait until the hub is serving before breaking its schema under it.
    let ok = c
        .get(hub.http("/api/nodes"))
        .bearer_auth(&hub.ui_token)
        .send()
        .await
        .expect("send")
        .status();
    assert_eq!(ok.as_u16(), 200);
    let raw = rusqlite::Connection::open(hub._dir.path().join("hub.db")).expect("raw db");
    raw.execute_batch("DROP TABLE ui_tokens; DROP TABLE nodes;")
        .expect("break schema");
    let st = c
        .get(hub.http("/api/nodes"))
        .bearer_auth(&hub.ui_token)
        .send()
        .await
        .expect("send")
        .status();
    assert_eq!(st.as_u16(), 503);
    // Non-browser clients authenticate /ws/ui with the bearer header.
    let ui_ws = format!("ws://{}/ws/ui", hub.addr);
    let err = ws_connect(&ui_ws, Some(&hub.ui_token))
        .await
        .expect_err("ui ws refused");
    assert_eq!(http_status(err), 503);
    // Issuing a ticket authenticates the token too: 503, not 401.
    let st = c
        .post(hub.http("/api/ws-ticket"))
        .bearer_auth(&hub.ui_token)
        .send()
        .await
        .expect("send")
        .status();
    assert_eq!(st.as_u16(), 503);
    let err = ws_connect(&hub.agent_url(), Some(&hub.agent_token))
        .await
        .expect_err("agent ws refused");
    assert_eq!(http_status(err), 503);
}

#[tokio::test]
async fn fleet_database_fault_is_an_error_not_an_empty_fleet() {
    // An empty list would tell every UI that all nodes vanished.
    let hub = start_hub().await;
    let c = reqwest::Client::new();
    let ok = c
        .get(hub.http("/api/nodes"))
        .bearer_auth(&hub.ui_token)
        .send()
        .await
        .expect("send");
    assert_eq!(ok.status().as_u16(), 200);
    let raw = rusqlite::Connection::open(hub._dir.path().join("hub.db")).expect("raw db");
    raw.execute_batch("DROP TABLE vitals_samples; DROP TABLE audit_log; DROP TABLE nodes;")
        .expect("break schema");
    let res = c
        .get(hub.http("/api/nodes"))
        .bearer_auth(&hub.ui_token)
        .send()
        .await
        .expect("send");
    assert_eq!(res.status().as_u16(), 500);
    let body = res.text().await.expect("body");
    assert!(
        !body.contains("no such table"),
        "database text must not leak: {body}"
    );
}

#[tokio::test]
async fn fleet_database_fault_never_pushes_an_empty_fleet_to_ui_sockets() {
    let hub = start_hub_with(HubOptions {
        fleet_push_every: Duration::from_millis(100),
        ..HubOptions::default()
    })
    .await;
    let mut agent = fake_agent(&hub).await;
    let mut ui = ui_connect(&hub).await;
    // The healthy fleet arrives first.
    let first: UiServerMessage = recv(&mut ui, Duration::from_secs(5)).await.expect("fleet");
    assert!(matches!(first, UiServerMessage::Fleet { ref nodes } if nodes.len() == 1));
    let raw = rusqlite::Connection::open(hub._dir.path().join("hub.db")).expect("raw db");
    raw.execute_batch("DROP TABLE vitals_samples; DROP TABLE audit_log; DROP TABLE nodes;")
        .expect("break schema");
    // Ticks (every 100 ms) and the agent disconnect both try to push a fleet.
    let _ = agent.close(None).await;
    let deadline = Instant::now() + Duration::from_millis(800);
    while let Some(left) = deadline.checked_duration_since(Instant::now()) {
        match recv::<UiServerMessage>(&mut ui, left).await {
            // A healthy tick may still land just before the schema break; only an
            // empty fleet (the bug) can come out of a broken database.
            Some(UiServerMessage::Fleet { nodes }) => {
                assert!(!nodes.is_empty(), "pushed an empty fleet during a database fault")
            }
            Some(_) => {}
            None => break,
        }
    }
}

#[tokio::test]
async fn a_ui_socket_hears_a_heartbeat_every_tick_while_the_fleet_cannot_be_read() {
    let hub = start_hub_with(HubOptions {
        fleet_push_every: Duration::from_millis(100),
        ..HubOptions::default()
    })
    .await;
    let mut ui = ui_connect(&hub).await;
    let first: UiServerMessage = recv(&mut ui, Duration::from_secs(5)).await.expect("fleet");
    assert!(matches!(first, UiServerMessage::Fleet { .. }));
    let raw = rusqlite::Connection::open(hub._dir.path().join("hub.db")).expect("raw db");
    raw.execute_batch("DROP TABLE vitals_samples; DROP TABLE audit_log; DROP TABLE nodes;")
        .expect("break schema");
    let mut beats = 0;
    let deadline = Instant::now() + Duration::from_millis(1200);
    while let Some(left) = deadline.checked_duration_since(Instant::now()) {
        match recv::<UiServerMessage>(&mut ui, left).await {
            Some(UiServerMessage::Heartbeat { ts_unix_ms }) => {
                assert!(ts_unix_ms > 0);
                beats += 1;
            }
            Some(_) => {}
            None => break,
        }
    }
    assert!(beats >= 5, "{beats} heartbeats in 1.2 s at a 100 ms tick");
}

#[tokio::test]
async fn revoked_nodes_are_left_out_of_the_fleet() {
    let hub = start_hub().await;
    assert_eq!(nodes(&hub).await.len(), 1);
    hub.db.revoke_node("local-demo").expect("revoke");
    assert!(nodes(&hub).await.is_empty());
}

#[tokio::test]
async fn hello_vitals_and_refcounted_process_stream() {
    let hub = start_hub().await;
    let mut agent = fake_agent(&hub).await;
    send(&mut agent, &AgentMessage::Vitals(vitals())).await;
    let n = wait_node(&hub, |n| n.online && n.latest_vitals.is_some()).await;
    assert_eq!(n.name, "local-demo");
    assert_eq!(
        n.host_info.as_ref().map(|h| h.os_name.as_str()),
        Some("Test Linux")
    );
    assert_eq!(
        n.capabilities.map(|c| c.processes),
        Some(ModuleState::Restricted)
    );

    let mut ui = ui_connect(&hub).await;
    let fleet = recv_until::<UiServerMessage, _>(&mut ui, Duration::from_secs(5), |m| {
        matches!(m, UiServerMessage::Fleet { .. })
    })
    .await
    .expect("fleet push");
    assert!(
        matches!(fleet, UiServerMessage::Fleet { ref nodes } if nodes.iter().any(|n| n.online))
    );

    send(
        &mut ui,
        &UiClientMessage::SubscribeNode {
            node_id: hub.node_id.clone(),
        },
    )
    .await;
    let enable: HubMessage = recv(&mut agent, Duration::from_secs(5))
        .await
        .expect("enable");
    assert_eq!(
        enable,
        HubMessage::SetProcessStream {
            enabled: true,
            interval_ms: 2000
        }
    );

    send(
        &mut agent,
        &AgentMessage::ProcessSnapshot {
            ts_unix_ms: 77,
            socket_visibility: SocketVisibility::Restricted,
            processes: vec![],
        },
    )
    .await;
    let snap = recv_until::<UiServerMessage, _>(&mut ui, Duration::from_secs(5), |m| {
        matches!(m, UiServerMessage::ProcessSnapshot { .. })
    })
    .await
    .expect("snapshot reaches UI");
    assert!(
        matches!(snap, UiServerMessage::ProcessSnapshot { ref node_id, ts_unix_ms: 77, socket_visibility: SocketVisibility::Restricted, .. } if *node_id == hub.node_id)
    );

    drop(ui);
    let disable: HubMessage = recv(&mut agent, Duration::from_secs(5))
        .await
        .expect("disable");
    assert_eq!(
        disable,
        HubMessage::SetProcessStream {
            enabled: false,
            interval_ms: 2000
        }
    );

    // Process snapshots are never persisted.
    assert!(
        hub.db
            .query_vitals(&hub.node_id, 0, i64::MAX)
            .expect("q")
            .len()
            <= 1
    );
}

// ---- 4 + 5. audit written before dispatch; denied verdicts persisted --------

#[tokio::test]
async fn audit_pending_is_written_before_dispatch() {
    let hub = Arc::new(start_hub().await);
    let mut agent = fake_agent(&hub).await;
    let req = ActionRequest::SignalProcess {
        pid: 812,
        start_time_ticks: 940,
        signal: Signal::SigTerm,
    };

    let h = hub.clone();
    let r = req.clone();
    let post = tokio::spawn(async move { post_action(&h, &h.node_id, r, "test guardrail").await });

    let exec: HubMessage = recv(&mut agent, Duration::from_secs(5))
        .await
        .expect("execute");
    let HubMessage::ExecuteAction { action_id, request } = exec else {
        panic!("expected ExecuteAction")
    };
    assert_eq!(request, req);
    // At dispatch time the audit row already exists as pending.
    let row = hub
        .db
        .audit_get(&action_id)
        .expect("get")
        .expect("audit row written before dispatch");
    assert_eq!(row.status, ActionStatus::Pending);
    assert_eq!(row.actor, "ui-token:demo-ui");
    assert_eq!(row.reason, "test guardrail");

    send(
        &mut agent,
        &AgentMessage::ActionResult(ActionResult {
            action_id: action_id.clone(),
            status: ActionStatus::Denied,
            message: "blocked: protected remote-access daemon 'sshd' (pid 812)".into(),
            finished_at_ms: 5,
            report: None,
        }),
    )
    .await;
    let entry = post.await.expect("join");
    assert_eq!(entry.id, action_id);
    assert_eq!(entry.status, ActionStatus::Denied);
    assert_eq!(
        hub.db.audit_get(&action_id).expect("get").map(|e| e.status),
        Some(ActionStatus::Denied)
    );
}

#[tokio::test]
async fn action_for_offline_node_is_audited_as_failed() {
    let hub = start_hub().await;
    let entry = post_action(
        &hub,
        &hub.node_id,
        ActionRequest::SignalProcess {
            pid: 4000,
            start_time_ticks: 1,
            signal: Signal::SigTerm,
        },
        "node is offline",
    )
    .await;
    assert_eq!(entry.status, ActionStatus::Failed);
    assert!(entry
        .result_message
        .unwrap_or_default()
        .contains("not connected"));
    assert_eq!(audit(&hub).await.len(), 1);
}

#[tokio::test]
async fn action_validation() {
    let hub = start_hub().await;
    let c = reqwest::Client::new();
    let body = ActionSubmission {
        request: ActionRequest::SignalProcess {
            pid: 4000,
            start_time_ticks: 1,
            signal: Signal::SigTerm,
        },
        reason: "   ".into(),
    };
    let resp = c
        .post(hub.http(&format!("/api/nodes/{}/actions", hub.node_id)))
        .bearer_auth(&hub.ui_token)
        .json(&body)
        .send()
        .await
        .expect("req");
    assert_eq!(resp.status(), 400, "an audit reason is required");
    let resp = c
        .post(hub.http("/api/nodes/missing/actions"))
        .bearer_auth(&hub.ui_token)
        .json(&ActionSubmission {
            reason: "x".into(),
            ..body
        })
        .send()
        .await
        .expect("req");
    assert_eq!(resp.status(), 404);
    assert!(
        audit(&hub).await.is_empty(),
        "rejected submissions never reach the audit log"
    );
}

// ---- 6. frame bounds + heartbeat --------------------------------------------

#[tokio::test]
async fn oversized_agent_frame_is_rejected() {
    let hub = start_hub().await;
    let mut agent = fake_agent(&hub).await;
    wait_node(&hub, |n| n.online).await;
    let huge = "x".repeat(crabeye_proto::MAX_WS_FRAME_BYTES + 1024);
    let _ = agent.send(Message::text(huge)).await;
    // The hub drops the connection: the stream ends or errors instead of yielding frames.
    let closed = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match agent.next().await {
                None | Some(Err(_)) | Some(Ok(Message::Close(_))) => return true,
                Some(Ok(_)) => continue,
            }
        }
    })
    .await
    .unwrap_or(false);
    assert!(
        closed,
        "hub must close an agent that sends an oversized frame"
    );
    wait_node(&hub, |n| !n.online).await;
}

#[tokio::test]
async fn silent_agent_is_marked_offline_after_heartbeat_timeout() {
    let hub = start_hub_with(HubOptions {
        heartbeat_timeout: Duration::from_millis(600),
        ..HubOptions::default()
    })
    .await;
    let _agent = fake_agent(&hub).await;
    wait_node(&hub, |n| n.online).await;
    let started = Instant::now();
    wait_node(&hub, |n| !n.online).await;
    assert!(started.elapsed() < Duration::from_secs(5));
}

// ---- static UI ----------------------------------------------------------------

#[tokio::test]
async fn serves_ui_dist_with_spa_fallback() {
    let dist = tempfile::tempdir().expect("tmp");
    std::fs::write(dist.path().join("index.html"), "<html>crabeye-ui</html>").expect("write");
    std::fs::create_dir(dist.path().join("assets")).expect("mkdir");
    std::fs::write(dist.path().join("assets/app.js"), "console.log(1)").expect("write");
    let hub = start_hub_with(HubOptions {
        ui_dist: Some(PathBuf::from(dist.path())),
        ..HubOptions::default()
    })
    .await;
    let c = reqwest::Client::new();
    let index = c
        .get(hub.http("/"))
        .send()
        .await
        .expect("req")
        .text()
        .await
        .expect("text");
    assert!(index.contains("crabeye-ui"));
    let js = c
        .get(hub.http("/assets/app.js"))
        .send()
        .await
        .expect("req")
        .text()
        .await
        .expect("text");
    assert_eq!(js, "console.log(1)");
    let deep = c
        .get(hub.http("/nodes/whatever"))
        .send()
        .await
        .expect("req")
        .text()
        .await
        .expect("text");
    assert!(
        deep.contains("crabeye-ui"),
        "SPA routes fall back to index.html"
    );
    assert_eq!(
        c.get(hub.http("/api/nodes"))
            .send()
            .await
            .expect("req")
            .status(),
        401
    );
}

// ---- full stack with the real agent, real /proc and a real child -----------

fn spawn_sleep() -> Child {
    Command::new("sleep")
        .arg("60")
        .spawn()
        .expect("spawn sleep")
}

fn start_ticks(pid: u32) -> u64 {
    let fs = ProcFs::host();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(s) = fs.read_stat(pid) {
            if s.comm == "sleep" {
                return s.start_time_ticks;
            }
        }
        assert!(Instant::now() < deadline, "child never exec'd");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_agent_full_flow() {
    let hub = start_hub().await;
    let mut cfg = AgentConfig::new(hub.agent_url(), hub.agent_token.clone());
    // Never the host's system bus or Docker socket in tests: missing temp paths.
    cfg.system_bus_path = hub._dir.path().join("no-system-bus");
    cfg.docker_socket = hub._dir.path().join("no-docker.sock");
    let rt = AgentRuntime::for_config(&cfg);
    let (stop_agent, agent_stopped) = oneshot::channel::<()>();
    let agent = tokio::spawn(run_forever(cfg, rt, async {
        let _ = agent_stopped.await;
    }));

    // Node comes online with real host data.
    let node = wait_node(&hub, |n| n.online && n.latest_vitals.is_some()).await;
    let info = node.host_info.clone().expect("host info");
    assert!(!info.kernel.is_empty());
    assert!(node.latest_vitals.expect("vitals").mem_total_bytes > 0);

    // Live snapshot from the real /proc reaches the UI.
    let mut ui = ui_connect(&hub).await;
    send(
        &mut ui,
        &UiClientMessage::SubscribeNode {
            node_id: hub.node_id.clone(),
        },
    )
    .await;
    let snap = recv_until::<UiServerMessage, _>(&mut ui, Duration::from_secs(10), |m| {
        matches!(m, UiServerMessage::ProcessSnapshot { .. })
    })
    .await
    .expect("live snapshot");
    let UiServerMessage::ProcessSnapshot { processes, .. } = snap else {
        unreachable!()
    };
    let me = std::process::id();
    let own = processes
        .iter()
        .find(|p| p.pid == me)
        .expect("agent (this test process) is listed");
    assert!(own.protected);

    // Real SIGTERM on a disposable child through REST -> Hub -> Agent -> kill(2).
    let mut child = spawn_sleep();
    let pid = child.id();
    let ticks = start_ticks(pid);
    let ok = post_action(
        &hub,
        &hub.node_id,
        ActionRequest::SignalProcess {
            pid,
            start_time_ticks: ticks,
            signal: Signal::SigTerm,
        },
        "stop disposable child",
    )
    .await;
    assert_eq!(ok.status, ActionStatus::Succeeded, "{ok:?}");
    let status = tokio::task::spawn_blocking(move || child.wait())
        .await
        .expect("join")
        .expect("wait");
    use std::os::unix::process::ExitStatusExt;
    assert_eq!(status.signal(), Some(15));

    // Guardrails: pid 1, the agent itself, and a stale start_time_ticks.
    let init = post_action(
        &hub,
        &hub.node_id,
        ActionRequest::SignalProcess {
            pid: 1,
            start_time_ticks: 1,
            signal: Signal::SigKill,
        },
        "try init",
    )
    .await;
    assert_eq!(init.status, ActionStatus::Denied);
    let selfkill = post_action(
        &hub,
        &hub.node_id,
        ActionRequest::SignalProcess {
            pid: me,
            start_time_ticks: own.start_time_ticks,
            signal: Signal::SigTerm,
        },
        "try agent",
    )
    .await;
    assert_eq!(selfkill.status, ActionStatus::Denied);

    let mut other = spawn_sleep();
    let other_ticks = start_ticks(other.id());
    let stale = post_action(
        &hub,
        &hub.node_id,
        ActionRequest::SignalProcess {
            pid: other.id(),
            start_time_ticks: other_ticks + 7,
            signal: Signal::SigKill,
        },
        "stale ticks",
    )
    .await;
    assert_eq!(stale.status, ActionStatus::Denied);
    assert!(
        other.try_wait().expect("try_wait").is_none(),
        "stale-tick target survives"
    );
    other.kill().expect("cleanup");
    other.wait().expect("reap");

    // Everything is in the persisted audit log, newest first.
    let log = audit(&hub).await;
    let statuses: Vec<ActionStatus> = log.iter().map(|e| e.status).collect();
    assert_eq!(
        statuses,
        vec![
            ActionStatus::Denied,
            ActionStatus::Denied,
            ActionStatus::Denied,
            ActionStatus::Succeeded
        ]
    );
    assert!(log.iter().all(|e| e.finished_at_ms.is_some()));

    let _ = stop_agent.send(());
    let _ = tokio::time::timeout(Duration::from_secs(5), agent).await;
}
