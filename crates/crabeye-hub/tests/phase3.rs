//! P3-M3 hub: security actions audited before dispatch with the hub's and
//! the operators' addresses, hub-side guards, the 202 firewall flow
//! (pending -> resolution -> ack), countdown replay, Security topic routing
//! and protocol gating.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crabeye_hub::api::rest::AGENT_TOO_OLD;
use crabeye_hub::db::Db;
use crabeye_hub::HubOptions;
use crabeye_proto::fail2ban::{Fail2banSnapshot, JailName, WhitelistScope};
use crabeye_proto::security::{Cidr, SecuritySnapshot};
use crabeye_proto::{
    decode, encode, ActionReport, ActionRequest, ActionResult, ActionStatus, ActionSubmission,
    AgentMessage, AuditEntry, ChangeId, FirewallBackend, FirewallChange, FirewallChangeOutcome,
    FirewallChangeResolution, FirewallRuleSpec, FirewallStatus, HostInfo, HubMessage, ModuleState,
    NodeCapabilities, PendingFirewallChange, PortRange, RuleAction, RuleProto, StreamTopic,
    UiClientMessage, UiServerMessage, WsTicket,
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
    start_hub_seeded(opts, |_, _| {}).await
}

/// A hub whose database `seed` fills (node id given) before `serve` starts.
async fn start_hub_seeded(opts: HubOptions, seed: impl FnOnce(&Db, &str)) -> Hub {
    let dir = tempfile::tempdir().expect("tmp");
    let db = Arc::new(Db::open(&dir.path().join("hub.db")).expect("db"));
    let (node, agent_token) = db.create_node("vps").expect("node");
    seed(&db, &node.id);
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
            reason: "phase 3 test".into(),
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

/// The next `ExecuteSecurityAction` the fake agent gets.
async fn next_security_action(ws: &mut Ws) -> (String, ActionRequest, crabeye_proto::ProtectedIps) {
    match recv_until::<HubMessage, _>(ws, Duration::from_secs(5), |m| matches!(m, HubMessage::ExecuteSecurityAction { .. })).await {
        Some(HubMessage::ExecuteSecurityAction { action_id, request, protected_ips }) => (action_id, request, protected_ips),
        other => panic!("no ExecuteSecurityAction: {other:?}"),
    }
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

fn allow(port: u16) -> FirewallChange {
    FirewallChange::AddRule {
        rule: FirewallRuleSpec {
            action: RuleAction::Allow,
            proto: RuleProto::Tcp,
            port: Some(PortRange::single(port).expect("port")),
            source: None,
            interface: None,
        },
    }
}

fn deny(port: u16) -> FirewallChange {
    FirewallChange::AddRule {
        rule: FirewallRuleSpec {
            action: RuleAction::Deny,
            proto: RuleProto::Tcp,
            port: Some(PortRange::single(port).expect("port")),
            source: None,
            interface: None,
        },
    }
}

fn pending(id: &str, change: FirewallChange, remaining_ms: u64) -> PendingFirewallChange {
    PendingFirewallChange {
        change_id: ChangeId::parse(id).expect("id"),
        change,
        backend: FirewallBackend::Ufw,
        applied_at_unix_ms: 1_000,
        deadline_unix_ms: 61_000,
        timeout_ms: 60_000,
        remaining_ms,
    }
}

fn sshd() -> JailName {
    JailName::parse("sshd").expect("jail")
}

#[tokio::test]
async fn security_actions_travel_with_the_hub_and_operator_addresses() {
    let hub = start_hub().await;
    let mut agent = fake_agent(&hub).await;
    let _ui = ui_connect(&hub).await;
    let task = post(
        &hub,
        ActionRequest::UnbanIp { jail: sshd(), ip: "203.0.113.7".parse().expect("ip") },
        Some("198.51.100.99"),
    );
    let (id, request, protected) = next_security_action(&mut agent).await;
    assert!(matches!(request, ActionRequest::UnbanIp { .. }));
    let hub_ips: Vec<IpAddr> = vec!["203.0.113.250".parse().expect("ip"), "127.0.0.1".parse().expect("ip")];
    assert_eq!(protected.hub, hub_ips, "--public-ip and the bound address");
    assert_eq!(protected.operators, vec!["127.0.0.1".parse::<IpAddr>().expect("ip")], "the request peer and the open UI socket; X-Forwarded-For ignored");
    // The row was written before the dispatch.
    let rows = audit_rows(&hub).await;
    assert_eq!(rows[0].id, id);
    assert_eq!(rows[0].status, ActionStatus::Pending);
    assert_eq!(rows[0].action_type, "Fail2ban(unban)");
    send(&mut agent, &reply(&id, ActionStatus::Succeeded, "unbanned", None)).await;
    let (code, entry) = task.await.expect("join");
    assert_eq!((code, entry.status), (200, ActionStatus::Succeeded));
}

#[tokio::test]
async fn the_hub_refuses_protected_bans_broad_whitelists_and_ssh_denies_without_dispatch() {
    let hub = start_hub().await;
    let mut agent = fake_agent(&hub).await;
    for (request, needle) in [
        (ActionRequest::BanIp { jail: sshd(), ip: "100.64.0.1".parse().expect("ip") }, "Tailscale"),
        (ActionRequest::BanIp { jail: sshd(), ip: "::ffff:203.0.113.250".parse().expect("ip") }, "hub's address"),
        (ActionRequest::BanIp { jail: sshd(), ip: "127.0.0.1".parse().expect("ip") }, "loopback"),
        (ActionRequest::AddWhitelist { scope: WhitelistScope::Global, cidr: Cidr::parse("0.0.0.0/0").expect("c") }, "too broad"),
        (ActionRequest::RemoveWhitelist { scope: WhitelistScope::Global, cidr: Cidr::parse("100.64.0.0/10").expect("c") }, "lock out"),
        (ActionRequest::FirewallChange { change: deny(22) }, "would deny SSH"),
    ] {
        let (code, entry) = post(&hub, request.clone(), None).await.expect("join");
        assert_eq!(code, 200);
        assert_eq!(entry.status, ActionStatus::Denied, "{request:?}");
        assert!(entry.result_message.as_deref().unwrap_or_default().contains(needle), "{entry:?}");
    }
    assert!(
        agent_frames(&mut agent, Duration::from_millis(300)).await.iter().all(|m| !matches!(m, HubMessage::ExecuteSecurityAction { .. })),
        "nothing was dispatched"
    );
    let rows = audit_rows(&hub).await;
    assert_eq!(rows.len(), 6);
    assert!(rows.iter().all(|r| r.status == ActionStatus::Denied));
}

#[tokio::test]
async fn a_firewall_change_is_202_pending_until_its_resolution_and_acked() {
    let hub = start_hub().await;
    let mut agent = fake_agent(&hub).await;
    let mut ui = ui_connect(&hub).await;

    let task = post(&hub, ActionRequest::FirewallChange { change: allow(8443) }, None);
    let (id, _, _) = next_security_action(&mut agent).await;
    let p = pending(&id, allow(8443), 60_000);
    send(&mut agent, &AgentMessage::FirewallPending(p.clone())).await;
    send(&mut agent, &reply(&id, ActionStatus::Pending, "applied", Some(ActionReport::FirewallPending(p.clone())))).await;
    let (code, entry) = task.await.expect("join");
    assert_eq!(code, 202);
    assert_eq!(entry.status, ActionStatus::Pending);
    assert_eq!(entry.report, Some(ActionReport::FirewallPending(p.clone())));
    let got = recv_until::<UiServerMessage, _>(&mut ui, Duration::from_secs(3), |m| matches!(m, UiServerMessage::FirewallPending { .. })).await;
    assert!(matches!(got, Some(UiServerMessage::FirewallPending { ref node_id, .. }) if *node_id == hub.node_id));

    // A second change while this one is pending: refused by the hub.
    let (_, second) = post(&hub, ActionRequest::FirewallChange { change: allow(9443) }, None).await.expect("join");
    assert_eq!(second.status, ActionStatus::Denied);
    assert!(second.result_message.as_deref().unwrap_or_default().contains("awaiting confirmation"));

    // A UI that opens late gets the countdown with the time already spent taken off.
    tokio::time::sleep(Duration::from_millis(400)).await;
    let mut late = ui_connect(&hub).await;
    match recv_until::<UiServerMessage, _>(&mut late, Duration::from_secs(3), |m| matches!(m, UiServerMessage::FirewallPending { .. })).await {
        Some(UiServerMessage::FirewallPending { pending, .. }) => {
            assert!(pending.remaining_ms <= 59_600, "rewritten: {}", pending.remaining_ms);
            assert!(pending.remaining_ms > 50_000);
        }
        other => panic!("late UI got {other:?}"),
    }

    // The agent drops: the row stays pending (it waits for a resolution, not a verdict).
    drop(agent);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let row = audit_rows(&hub).await.into_iter().find(|r| r.id == id).expect("row");
    assert_eq!(row.status, ActionStatus::Pending, "not failed on disconnect");

    // It comes back and reports the rollback it did when it lost the hub.
    let mut agent = fake_agent(&hub).await;
    let res = FirewallChangeResolution {
        change_id: ChangeId::parse(&id).expect("id"),
        change: allow(8443),
        outcome: FirewallChangeOutcome::RolledBackHubLost,
        message: "rolled back (the agent lost its hub connection); previous rules restored".into(),
        finished_at_ms: 5_000,
    };
    send(&mut agent, &AgentMessage::FirewallResolved(res.clone())).await;
    let ack = recv_until::<HubMessage, _>(&mut agent, Duration::from_secs(3), |m| matches!(m, HubMessage::FirewallResolvedAck { .. })).await;
    assert_eq!(ack, Some(HubMessage::FirewallResolvedAck { change_id: res.change_id.clone() }));
    let row = audit_rows(&hub).await.into_iter().find(|r| r.id == id).expect("row");
    assert_eq!(row.status, ActionStatus::RolledBack);
    assert_eq!(row.finished_at_ms, Some(5_000));
    assert_eq!(row.report, Some(ActionReport::FirewallResolution(res.clone())));
    let closed = recv_until::<UiServerMessage, _>(&mut ui, Duration::from_secs(3), |m| matches!(m, UiServerMessage::FirewallResolved { .. })).await;
    assert!(matches!(closed, Some(UiServerMessage::FirewallResolved { resolution, .. }) if resolution.outcome == FirewallChangeOutcome::RolledBackHubLost));

    // A repeat (the ack got lost): acked again, the row stays as it was.
    let mut again = res.clone();
    again.outcome = FirewallChangeOutcome::Confirmed;
    send(&mut agent, &AgentMessage::FirewallResolved(again)).await;
    let ack = recv_until::<HubMessage, _>(&mut agent, Duration::from_secs(3), |m| matches!(m, HubMessage::FirewallResolvedAck { .. })).await;
    assert!(ack.is_some());
    let row = audit_rows(&hub).await.into_iter().find(|r| r.id == id).expect("row");
    assert_eq!(row.status, ActionStatus::RolledBack, "finalized exactly once");

    // The countdown cache is gone: a new UI gets no pending frame.
    let mut fresh = ui_connect(&hub).await;
    let none = recv_until::<UiServerMessage, _>(&mut fresh, Duration::from_millis(500), |m| matches!(m, UiServerMessage::FirewallPending { .. })).await;
    assert!(none.is_none());

    // Confirm and rollback are ordinary request/verdict actions.
    let task = post(&hub, ActionRequest::ConfirmFirewallChange { change_id: ChangeId::parse(&id).expect("id") }, None);
    let (cid, req, _) = next_security_action(&mut agent).await;
    assert!(matches!(req, ActionRequest::ConfirmFirewallChange { .. }));
    send(&mut agent, &reply(&cid, ActionStatus::Failed, "too late: the change was already rolled back when the hub connection was lost", None)).await;
    let (code, entry) = task.await.expect("join");
    assert_eq!((code, entry.status, entry.action_type.as_str()), (200, ActionStatus::Failed, "Firewall(confirm)"));
}

#[tokio::test]
async fn a_pending_verdict_without_the_countdown_report_is_invalid() {
    let hub = start_hub().await;
    let mut agent = fake_agent(&hub).await;
    let task = post(&hub, ActionRequest::FirewallChange { change: allow(8443) }, None);
    let (id, _, _) = next_security_action(&mut agent).await;
    send(&mut agent, &reply(&id, ActionStatus::Pending, "applied", None)).await;
    let (code, entry) = task.await.expect("join");
    assert_eq!((code, entry.status), (200, ActionStatus::Failed));
    assert!(entry.result_message.as_deref().unwrap_or_default().contains("invalid pending verdict"));

    // A pending verdict for a non-firewall action is invalid too.
    let task = post(&hub, ActionRequest::UnbanIp { jail: sshd(), ip: "203.0.113.7".parse().expect("ip") }, None);
    let (id, _, _) = next_security_action(&mut agent).await;
    send(&mut agent, &reply(&id, ActionStatus::Pending, "?", Some(ActionReport::FirewallPending(pending(&id, allow(1), 1))))).await;
    let (_, entry) = task.await.expect("join");
    assert_eq!(entry.status, ActionStatus::Failed);
}

#[tokio::test]
async fn an_old_agent_gets_no_security_actions_and_no_security_topic() {
    let hub = start_hub().await;
    let mut agent = fake_agent_v(&hub, 2).await;
    let (_, entry) = post(&hub, ActionRequest::UnbanIp { jail: sshd(), ip: "203.0.113.7".parse().expect("ip") }, None).await.expect("join");
    assert_eq!(entry.status, ActionStatus::Failed);
    assert_eq!(entry.result_message.as_deref(), Some(AGENT_TOO_OLD));
    let mut ui = ui_connect(&hub).await;
    send(&mut ui, &UiClientMessage::Subscribe { node_id: hub.node_id.clone(), topic: StreamTopic::Security }).await;
    let frames = agent_frames(&mut agent, Duration::from_millis(500)).await;
    assert!(
        frames.iter().all(|m| !matches!(m, HubMessage::SetStream { .. } | HubMessage::ExecuteSecurityAction { .. })),
        "{frames:?}"
    );
}

fn snapshot(rules_ssh: &[u16]) -> SecuritySnapshot {
    let mut fw = FirewallStatus::unavailable(ModuleState::Available, "");
    fw.detail = None;
    fw.backend = FirewallBackend::Ufw;
    fw.active = true;
    fw.ssh_ports = rules_ssh.to_vec();
    SecuritySnapshot {
        ts_unix_ms: 1,
        helper: ModuleState::Available,
        helper_detail: None,
        fail2ban: Fail2banSnapshot::unavailable(ModuleState::Unavailable, "not installed"),
        firewall: fw,
        exposure: vec![],
        exposure_truncated: 0,
    }
}

#[tokio::test]
async fn the_security_topic_is_routed_cached_and_used_by_the_hub_guard() {
    let hub = start_hub().await;
    let mut agent = fake_agent(&hub).await;
    let mut ui = ui_connect(&hub).await;
    send(&mut ui, &UiClientMessage::Subscribe { node_id: hub.node_id.clone(), topic: StreamTopic::Security }).await;
    let set = recv_until::<HubMessage, _>(&mut agent, Duration::from_secs(3), |m| matches!(m, HubMessage::SetStream { .. })).await;
    assert_eq!(set, Some(HubMessage::SetStream { topic: StreamTopic::Security, enabled: true }));
    send(&mut agent, &AgentMessage::SecuritySnapshot(Box::new(snapshot(&[22, 2222])))).await;
    let got = recv_until::<UiServerMessage, _>(&mut ui, Duration::from_secs(3), |m| matches!(m, UiServerMessage::SecuritySnapshot { .. })).await;
    assert!(matches!(got, Some(UiServerMessage::SecuritySnapshot { ref snapshot, .. }) if snapshot.firewall.ssh_ports == vec![22, 2222]));
    // A second subscriber gets the cached snapshot right away.
    let mut ui2 = ui_connect(&hub).await;
    send(&mut ui2, &UiClientMessage::Subscribe { node_id: hub.node_id.clone(), topic: StreamTopic::Security }).await;
    let cached = recv_until::<UiServerMessage, _>(&mut ui2, Duration::from_secs(3), |m| matches!(m, UiServerMessage::SecuritySnapshot { .. })).await;
    assert!(cached.is_some());
    // The cached SSH ports feed the hub's guard: deny 2222 is refused here.
    let (_, entry) = post(&hub, ActionRequest::FirewallChange { change: deny(2222) }, None).await.expect("join");
    assert_eq!(entry.status, ActionStatus::Denied);
    assert!(entry.result_message.as_deref().unwrap_or_default().contains("2222"));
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

/// The audit row `id` once `done` holds for it, within `wait`.
async fn row_when(hub: &Hub, id: &str, wait: Duration, done: impl Fn(&AuditEntry) -> bool) -> Option<AuditEntry> {
    let until = Instant::now() + wait;
    while Instant::now() < until {
        if let Some(e) = audit_rows(hub).await.into_iter().find(|e| e.id == id) {
            if done(&e) {
                return Some(e);
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    None
}

#[tokio::test]
async fn a_client_that_walks_away_mid_security_action_still_gets_the_verdict_audited() {
    // Phase 2 (R3-M2) moved the pending row, dispatch, wait and finalize into
    // a spawned task; security actions go through the same task.
    let hub = start_hub().await;
    let mut agent = fake_agent(&hub).await;
    let sock = post_and_hold(&hub, ActionRequest::BanIp { jail: sshd(), ip: "203.0.113.9".parse().expect("ip") }).await;
    let (id, request, protected) = next_security_action(&mut agent).await;
    assert!(matches!(request, ActionRequest::BanIp { .. }));
    assert_eq!(protected.operators, vec!["127.0.0.1".parse::<IpAddr>().expect("ip")], "the request peer still reaches the task");
    drop(sock);
    tokio::time::sleep(Duration::from_millis(300)).await;
    send(&mut agent, &reply(&id, ActionStatus::Succeeded, "banned 203.0.113.9 in sshd", None)).await;
    let e = row_when(&hub, &id, Duration::from_secs(3), |e| e.status != ActionStatus::Pending)
        .await
        .expect("the row is finalized, not left pending");
    assert_eq!(e.status, ActionStatus::Succeeded, "{e:?}");
    assert_eq!(e.result_message.as_deref(), Some("banned 203.0.113.9 in sshd"));
}

#[tokio::test]
async fn a_client_that_walks_away_mid_firewall_apply_still_gets_the_countdown_recorded_and_the_row_finalized() {
    // The 202 path: the agent applied the change and its timer runs. The row
    // must carry the countdown, every UI must hear it and the hub's guard must
    // know a change is pending, even when nobody waits for the 202 any more.
    let hub = start_hub().await;
    let mut agent = fake_agent(&hub).await;
    let mut ui = ui_connect(&hub).await;
    let sock = post_and_hold(&hub, ActionRequest::FirewallChange { change: allow(8443) }).await;
    let (id, _, _) = next_security_action(&mut agent).await;
    drop(sock);
    tokio::time::sleep(Duration::from_millis(300)).await;
    // Only the verdict (no separate countdown frame): the bookkeeping must come
    // from the verdict itself, as it does for a client that stays.
    let p = pending(&id, allow(8443), 60_000);
    send(&mut agent, &reply(&id, ActionStatus::Pending, "applied", Some(ActionReport::FirewallPending(p.clone())))).await;

    let row = row_when(&hub, &id, Duration::from_secs(3), |e| e.report.is_some()).await;
    let row = row.expect("the pending row carries the countdown report although the client left");
    assert_eq!(row.status, ActionStatus::Pending);
    assert_eq!(row.report, Some(ActionReport::FirewallPending(p.clone())));
    let got = recv_until::<UiServerMessage, _>(&mut ui, Duration::from_secs(3), |m| matches!(m, UiServerMessage::FirewallPending { .. })).await;
    assert!(matches!(got, Some(UiServerMessage::FirewallPending { ref node_id, .. }) if *node_id == hub.node_id), "UIs hear the countdown");
    let (_, second) = post(&hub, ActionRequest::FirewallChange { change: allow(9443) }, None).await.expect("join");
    assert_eq!(second.status, ActionStatus::Denied, "the hub knows a change is pending");
    assert!(second.result_message.as_deref().unwrap_or_default().contains("awaiting confirmation"));

    // The dead-man's switch ends it: the row is finalized by the resolution.
    let res = FirewallChangeResolution {
        change_id: ChangeId::parse(&id).expect("id"),
        change: allow(8443),
        outcome: FirewallChangeOutcome::RolledBackTimeout,
        message: "not confirmed in time; previous rules restored".into(),
        finished_at_ms: 9_000,
    };
    send(&mut agent, &AgentMessage::FirewallResolved(res.clone())).await;
    let e = row_when(&hub, &id, Duration::from_secs(3), |e| e.status != ActionStatus::Pending)
        .await
        .expect("the row is finalized, not left pending");
    assert_eq!(e.status, ActionStatus::RolledBack, "{e:?}");
    assert_eq!(e.report, Some(ActionReport::FirewallResolution(res)));
}

#[tokio::test]
async fn the_startup_sweep_leaves_live_firewall_changes_to_their_resolution() {
    // Phase 2's startup sweep fails every row a previous hub left pending.
    // A firewall change row is different: it stays pending while the agent's
    // dead-man's switch runs (and the agent re-sends its resolution after a
    // reconnect), so failing it at startup made the later FirewallResolved hit
    // Conflict and be dropped. Only rows older than any possible switch
    // window are failed, with a message of their own.
    let ban = ActionRequest::BanIp { jail: sshd(), ip: "198.51.100.7".parse().expect("ip") };
    let mut ids: Vec<String> = Vec::new();
    let hub = start_hub_seeded(HubOptions::default(), |db, node| {
        let live = db.audit_create_pending("ui-token:ui", node, &ActionRequest::FirewallChange { change: allow(8443) }, "live").expect("pending");
        let p = pending(&live.id, allow(8443), 60_000);
        db.audit_attach_report(&live.id, &ActionReport::FirewallPending(p)).expect("attach");
        let undispatched = db.audit_create_pending("ui-token:ui", node, &ActionRequest::FirewallChange { change: allow(9443) }, "no report").expect("pending");
        let old = db.audit_create_pending("ui-token:ui", node, &ActionRequest::FirewallChange { change: allow(7443) }, "old").expect("pending");
        let confirm = db
            .audit_create_pending("ui-token:ui", node, &ActionRequest::ConfirmFirewallChange { change_id: ChangeId::parse(&live.id).expect("id") }, "confirm")
            .expect("pending");
        let banned = db.audit_create_pending("ui-token:ui", node, &ban, "ban").expect("pending");
        ids = vec![live.id, undispatched.id, old.id, confirm.id, banned.id];
    })
    .await;
    // Age the old change row past every possible confirmation window.
    {
        let raw = rusqlite::Connection::open(hub._dir.path().join("hub.db")).expect("raw");
        let _ = raw.busy_timeout(Duration::from_secs(5));
        raw.execute(
            "UPDATE audit_log SET created_at_ms = created_at_ms - 3600000 WHERE id = ?1",
            [&ids[2]],
        )
        .expect("age");
    }
    // serve() swept at start, before the row was aged: start a second hub on
    // the same database to see the sweep act on the aged row.
    drop(hub._stop);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let db = hub.db.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (stop, stopped) = oneshot::channel::<()>();
    let serve_db = db.clone();
    tokio::spawn(async move {
        crabeye_hub::serve(listener, serve_db, HubOptions::default(), async {
            let _ = stopped.await;
        })
        .await
        .expect("serve");
    });
    let hub = Hub { addr, db, agent_token: hub.agent_token, node_id: hub.node_id, ui_token: hub.ui_token, _stop: stop, _dir: hub._dir };
    tokio::time::sleep(Duration::from_millis(300)).await;

    let rows = audit_rows(&hub).await;
    let row = |id: &str| rows.iter().find(|r| r.id == id).cloned().expect("row");
    assert_eq!(row(&ids[0]).status, ActionStatus::Pending, "a live change waits for its resolution: {:?}", row(&ids[0]));
    assert!(matches!(row(&ids[0]).report, Some(ActionReport::FirewallPending(_))), "the countdown report is kept");
    assert_eq!(row(&ids[1]).status, ActionStatus::Pending, "a recent change may have reached the agent: {:?}", row(&ids[1]));
    let old = row(&ids[2]);
    assert_eq!(old.status, ActionStatus::Failed, "{old:?}");
    assert!(
        old.result_message.as_deref().unwrap_or_default().contains("firewall change"),
        "its own message: {old:?}"
    );
    for id in &ids[3..] {
        let r = row(id);
        assert_eq!(r.status, ActionStatus::Failed, "hub-owned rows are failed as in Phase 2: {r:?}");
        assert_eq!(r.result_message.as_deref(), Some("hub restarted before the verdict; outcome unknown"));
    }

    // The agent reconnects and re-sends the resolution of the live change.
    let mut agent = fake_agent(&hub).await;
    let res = FirewallChangeResolution {
        change_id: ChangeId::parse(&ids[0]).expect("id"),
        change: allow(8443),
        outcome: FirewallChangeOutcome::RolledBackHubLost,
        message: "rolled back (the agent lost its hub connection); previous rules restored".into(),
        finished_at_ms: 7_000,
    };
    send(&mut agent, &AgentMessage::FirewallResolved(res.clone())).await;
    let e = row_when(&hub, &ids[0], Duration::from_secs(3), |e| e.status != ActionStatus::Pending)
        .await
        .expect("finalized by the resolution");
    assert_eq!(e.status, ActionStatus::RolledBack, "{e:?}");
    assert_eq!(e.report, Some(ActionReport::FirewallResolution(res)));

    // The aged row the sweep failed still takes a late resolution (P3-M1).
    let late = FirewallChangeResolution {
        change_id: ChangeId::parse(&ids[2]).expect("id"),
        change: allow(7443),
        outcome: FirewallChangeOutcome::RolledBackAgentRestart,
        message: "rolled back (the agent restarted); previous rules restored".into(),
        finished_at_ms: 8_000,
    };
    send(&mut agent, &AgentMessage::FirewallResolved(late.clone())).await;
    let e = row_when(&hub, &ids[2], Duration::from_secs(3), |e| e.status == ActionStatus::RolledBack)
        .await
        .expect("a late resolution replaces the sweep's failure");
    assert_eq!(e.report, Some(ActionReport::FirewallResolution(late)));
}

#[tokio::test]
async fn a_resolution_replaces_a_hub_timeout_and_a_failed_rollback_but_never_a_real_verdict() {
    // P3-M1: the hub waited 30 s, less than the agent's path (status + apply
    // + lock wait); the row was finalized "timed out" while the change was
    // applied, and the later FirewallResolved hit Conflict and was dropped.
    // G2-L1: a sweeper success after rollback_failed was dropped the same way.
    let hub = start_hub_with(HubOptions {
        action_timeout_firewall: Duration::from_millis(300),
        hub_ips: vec!["203.0.113.250".parse().expect("ip")],
        ..HubOptions::default()
    })
    .await;
    let mut agent = fake_agent(&hub).await;
    let task = post(&hub, ActionRequest::FirewallChange { change: allow(8443) }, None);
    let (id, _, _) = next_security_action(&mut agent).await;
    let (_, entry) = task.await.expect("join");
    assert_eq!(entry.status, ActionStatus::Failed);
    assert!(entry.result_message.as_deref().unwrap_or_default().contains("timed out"), "{entry:?}");
    // The agent applied it after all (countdown), then it was confirmed.
    let res = FirewallChangeResolution {
        change_id: ChangeId::parse(&id).expect("id"),
        change: allow(8443),
        outcome: FirewallChangeOutcome::Confirmed,
        message: "confirmed: the change is kept".into(),
        finished_at_ms: 9_000,
    };
    send(&mut agent, &AgentMessage::FirewallResolved(res.clone())).await;
    let e = row_when(&hub, &id, Duration::from_secs(3), |e| e.status == ActionStatus::Succeeded)
        .await
        .expect("the resolution replaces the hub's timeout");
    assert_eq!(e.report, Some(ActionReport::FirewallResolution(res.clone())));
    assert!(e.result_message.as_deref().unwrap_or_default().contains("timed out"), "the earlier note is kept: {e:?}");

    // rollback_failed, then the sweeper's restore: replaced.
    let task = post(&hub, ActionRequest::FirewallChange { change: allow(9443) }, None);
    let (id2, _, _) = next_security_action(&mut agent).await;
    let failed = FirewallChangeResolution {
        change_id: ChangeId::parse(&id2).expect("id"),
        change: allow(9443),
        outcome: FirewallChangeOutcome::RollbackFailed,
        message: "rollback failed: manual check needed".into(),
        finished_at_ms: 10_000,
    };
    send(&mut agent, &reply(&id2, ActionStatus::Failed, "apply failed", Some(ActionReport::FirewallResolution(failed.clone())))).await;
    let (_, entry) = task.await.expect("join");
    assert_eq!(entry.status, ActionStatus::Failed);
    let swept = FirewallChangeResolution { outcome: FirewallChangeOutcome::RolledBackBySweeper, message: "restored by the sweeper".into(), finished_at_ms: 11_000, ..failed.clone() };
    send(&mut agent, &AgentMessage::FirewallResolved(swept.clone())).await;
    let e = row_when(&hub, &id2, Duration::from_secs(3), |e| e.status == ActionStatus::RolledBack)
        .await
        .expect("the sweeper's restore replaces rollback_failed");
    assert_eq!(e.report, Some(ActionReport::FirewallResolution(swept)));

    // A final verdict stays: a repeat, a denied row, another node's row.
    let again = FirewallChangeResolution { outcome: FirewallChangeOutcome::RolledBackTimeout, ..res };
    send(&mut agent, &AgentMessage::FirewallResolved(again)).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let rows = audit_rows(&hub).await;
    assert_eq!(rows.iter().find(|r| r.id == id).map(|r| r.status), Some(ActionStatus::Succeeded));
    let (_, denied) = post(&hub, ActionRequest::FirewallChange { change: deny(22) }, None).await.expect("join");
    assert_eq!(denied.status, ActionStatus::Denied);
    let bogus = FirewallChangeResolution {
        change_id: ChangeId::parse(&denied.id).expect("id"),
        change: deny(22),
        outcome: FirewallChangeOutcome::Confirmed,
        message: "confirmed".into(),
        finished_at_ms: 12_000,
    };
    send(&mut agent, &AgentMessage::FirewallResolved(bogus)).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let rows = audit_rows(&hub).await;
    assert_eq!(rows.iter().find(|r| r.id == denied.id).map(|r| r.status), Some(ActionStatus::Denied), "a denial is never replaced");
}

#[test]
fn the_hub_waits_longer_for_a_firewall_action_than_the_agent_can_take() {
    // P3-M1: status + apply (each up to the agent's helper wait plus the kill
    // grace) + the pending-list read after a timeout, plus a margin.
    use crabeye_proto::sec_helper::{SEC_HELPER_KILL_GRACE_MS, SEC_HELPER_TIMEOUT_MS};
    let per_call = SEC_HELPER_TIMEOUT_MS + SEC_HELPER_KILL_GRACE_MS;
    let wait = HubOptions::default().action_timeout_firewall;
    assert!(wait >= Duration::from_millis(2 * per_call + 10_000), "{wait:?}");
}

#[tokio::test]
async fn a_fail2ban_action_outlives_the_generic_wait() {
    // P3R2-M5: BanIp/UnbanIp/AddWhitelist/RemoveWhitelist ran with the generic
    // 10 s wait while the helper may take 20 s (+ the agent's margin): audit
    // "timed out" for a change that completes. They wait for the helper's
    // whole path; the generic wait is shortened here to see which one applies.
    let hub = start_hub_with(HubOptions {
        action_timeout: Duration::from_millis(300),
        ..HubOptions::default()
    })
    .await;
    let mut agent = fake_agent(&hub).await;
    let task = post(&hub, ActionRequest::BanIp { jail: sshd(), ip: "203.0.113.9".parse().expect("ip") }, None);
    let (id, _, _) = next_security_action(&mut agent).await;
    tokio::time::sleep(Duration::from_millis(900)).await;
    send(&mut agent, &reply(&id, ActionStatus::Succeeded, "banned 203.0.113.9", None)).await;
    let (_, entry) = task.await.expect("join");
    assert_eq!(entry.status, ActionStatus::Succeeded, "{entry:?}");
}

#[test]
fn the_hub_waits_longer_for_a_fail2ban_action_than_the_helper_can_take() {
    use crabeye_proto::sec_helper::{SEC_HELPER_KILL_GRACE_MS, SEC_HELPER_TIMEOUT_MS};
    let wait = HubOptions::default().action_timeout_fail2ban;
    assert!(wait >= Duration::from_millis(SEC_HELPER_TIMEOUT_MS + SEC_HELPER_KILL_GRACE_MS + 3_000), "{wait:?}");
}

#[tokio::test]
async fn a_resolution_the_database_refused_is_acked_but_never_announced() {
    // B-L1 (P3R2-M1's false broadcast): a resolution for a row that is
    // already final (Conflict) or for no row at all (NotFound) is acked so the
    // agent forgets it, but no UI is told a change ended.
    let hub = start_hub().await;
    let mut agent = fake_agent(&hub).await;
    let mut ui = ui_connect(&hub).await;
    let task = post(&hub, ActionRequest::FirewallChange { change: allow(8443) }, None);
    let (id, _, _) = next_security_action(&mut agent).await;
    let p = pending(&id, allow(8443), 60_000);
    send(&mut agent, &reply(&id, ActionStatus::Pending, "applied", Some(ActionReport::FirewallPending(p)))).await;
    assert_eq!(task.await.expect("join").0, 202);
    let res = FirewallChangeResolution {
        change_id: ChangeId::parse(&id).expect("id"),
        change: allow(8443),
        outcome: FirewallChangeOutcome::Confirmed,
        message: "confirmed: the change is kept".into(),
        finished_at_ms: 5_000,
    };
    send(&mut agent, &AgentMessage::FirewallResolved(res.clone())).await;
    let first = recv_until::<UiServerMessage, _>(&mut ui, Duration::from_secs(3), |m| matches!(m, UiServerMessage::FirewallResolved { .. })).await;
    assert!(first.is_some(), "the accepted resolution is announced");
    assert!(recv_until::<HubMessage, _>(&mut agent, Duration::from_secs(3), |m| matches!(m, HubMessage::FirewallResolvedAck { .. })).await.is_some());

    // A late, contradicting one (a zombie's "rollback failed"): Conflict.
    let zombie = FirewallChangeResolution {
        outcome: FirewallChangeOutcome::RollbackFailed,
        message: "rollback failed: manual check needed (no pending firewall change)".into(),
        finished_at_ms: 9_000,
        ..res.clone()
    };
    send(&mut agent, &AgentMessage::FirewallResolved(zombie)).await;
    let ack = recv_until::<HubMessage, _>(&mut agent, Duration::from_secs(3), |m| matches!(m, HubMessage::FirewallResolvedAck { .. })).await;
    assert!(ack.is_some(), "acked so the agent stops re-sending");
    // One for a change the hub never saw: NotFound.
    let unknown = FirewallChangeResolution {
        change_id: ChangeId::parse("7d0e2a11-5b6c-4d7e-8f90-a1b2c3d4e5f6").expect("id"),
        ..res.clone()
    };
    send(&mut agent, &AgentMessage::FirewallResolved(unknown)).await;
    assert!(recv_until::<HubMessage, _>(&mut agent, Duration::from_secs(3), |m| matches!(m, HubMessage::FirewallResolvedAck { .. })).await.is_some());
    let none = recv_until::<UiServerMessage, _>(&mut ui, Duration::from_millis(700), |m| matches!(m, UiServerMessage::FirewallResolved { .. })).await;
    assert!(none.is_none(), "no UI hears of a resolution the database refused: {none:?}");
    let row = audit_rows(&hub).await.into_iter().find(|r| r.id == id).expect("row");
    assert_eq!(row.status, ActionStatus::Succeeded);
}

#[test]
fn a_resolution_is_acked_only_when_the_database_settled_it() {
    // B-L2: busy / I/O errors leave the row pending; without an ack the agent
    // keeps the resolution and sends it again.
    use crabeye_hub::api::agent_ws::{resolution_disposition, ResolutionDisposition};
    use crabeye_hub::db::DbError;
    let busy: Result<AuditEntry, DbError> = Err(DbError::Sqlite(rusqlite::Error::SqliteFailure(
        rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
        Some("database is locked".into()),
    )));
    assert_eq!(resolution_disposition(&busy, true), ResolutionDisposition { ack: false, announce: true });
    let task: Result<AuditEntry, DbError> = Err(DbError::Task("cancelled".into()));
    assert!(!resolution_disposition(&task, false).ack);
    let conflict: Result<AuditEntry, DbError> = Err(DbError::Conflict("final".into()));
    assert_eq!(resolution_disposition(&conflict, false), ResolutionDisposition { ack: true, announce: false });
    // A countdown still cached for it must close on the UIs.
    assert_eq!(resolution_disposition(&conflict, true), ResolutionDisposition { ack: true, announce: true });
    let missing: Result<AuditEntry, DbError> = Err(DbError::NotFound("x".into()));
    assert_eq!(resolution_disposition(&missing, false), ResolutionDisposition { ack: true, announce: false });
}

#[tokio::test]
async fn a_countdown_for_a_row_already_final_is_neither_cached_nor_announced() {
    // B-L3: the resolution overtook the apply's Pending verdict (a fast
    // rollback); recording the countdown afterwards must not bring it back.
    let hub = start_hub().await;
    let mut agent = fake_agent(&hub).await;
    let mut ui = ui_connect(&hub).await;
    let task = post(&hub, ActionRequest::FirewallChange { change: allow(8443) }, None);
    let (id, _, _) = next_security_action(&mut agent).await;
    let res = FirewallChangeResolution {
        change_id: ChangeId::parse(&id).expect("id"),
        change: allow(8443),
        outcome: FirewallChangeOutcome::RolledBackByOperator,
        message: "rolled back".into(),
        finished_at_ms: 5_000,
    };
    send(&mut agent, &AgentMessage::FirewallResolved(res)).await;
    assert!(row_when(&hub, &id, Duration::from_secs(3), |e| e.status == ActionStatus::RolledBack).await.is_some());
    let p = pending(&id, allow(8443), 60_000);
    send(&mut agent, &reply(&id, ActionStatus::Pending, "applied", Some(ActionReport::FirewallPending(p)))).await;
    let (_, entry) = task.await.expect("join");
    assert_eq!(entry.status, ActionStatus::RolledBack, "{entry:?}");
    let frame = recv_until::<UiServerMessage, _>(&mut ui, Duration::from_millis(700), |m| matches!(m, UiServerMessage::FirewallPending { .. })).await;
    assert!(frame.is_none(), "no countdown for a final row: {frame:?}");
    let mut late = ui_connect(&hub).await;
    let frame = recv_until::<UiServerMessage, _>(&mut late, Duration::from_millis(500), |m| matches!(m, UiServerMessage::FirewallPending { .. })).await;
    assert!(frame.is_none(), "nothing cached: {frame:?}");
    // The next change is dispatched, not refused as "awaiting confirmation".
    let _next = post(&hub, ActionRequest::FirewallChange { change: allow(9443) }, None);
    let (_, req, _) = next_security_action(&mut agent).await;
    assert!(matches!(req, ActionRequest::FirewallChange { .. }));
}
