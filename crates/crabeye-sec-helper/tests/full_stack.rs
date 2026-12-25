//! Real hub + real agent session + real helper (direct mode, fake ufw): a
//! firewall change answers 202, a confirm keeps it, a change left pending
//! rolls back when the hub goes away, and the reconnecting agent reports it.

mod support;

use std::sync::Arc;
use std::time::Duration;

use crabeye_agent::config::AgentConfig;
use crabeye_agent::security::helper::HelperRunner;
use crabeye_agent::security::SecurityModule;
use crabeye_agent::ws_client::{run_forever, AgentRuntime};
use crabeye_hub::db::Db;
use crabeye_hub::HubOptions;
use crabeye_proto::{
    ActionRequest, ActionStatus, ActionSubmission, AuditEntry, ChangeId, FirewallChange, FirewallRuleSpec,
    PortRange, RuleAction, RuleProto,
};
use serde_json::json;
use support::*;

const USER_RULES: &str = "*filter\n### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in\nCOMMIT\n";

fn allow(port: u16) -> FirewallChange {
    FirewallChange::AddRule {
        rule: FirewallRuleSpec {
            action: RuleAction::Allow,
            proto: RuleProto::Tcp,
            port: Some(PortRange::single(port).expect("p")),
            source: None,
            interface: None,
        },
    }
}

async fn start_hub(db: Arc<Db>, listener: tokio::net::TcpListener) -> tokio::sync::oneshot::Sender<()> {
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = crabeye_hub::serve(listener, db, HubOptions::default(), async {
            let _ = stopped.await;
        })
        .await;
    });
    stop
}

async fn post(addr: std::net::SocketAddr, node: String, token: String, request: ActionRequest) -> (u16, AuditEntry) {
    let res = reqwest::Client::new()
        .post(format!("http://{addr}/api/nodes/{node}/actions"))
        .bearer_auth(token)
        .json(&ActionSubmission { request, reason: "full stack".into() })
        .send()
        .await
        .expect("post");
    (res.status().as_u16(), res.json().await.expect("json"))
}

async fn row(db: &Arc<Db>, id: &str) -> AuditEntry {
    let db = db.clone();
    let id = id.to_string();
    tokio::task::spawn_blocking(move || db.audit_get(&id)).await.expect("join").expect("db").expect("row")
}

async fn wait_status(db: &Arc<Db>, id: &str, want: ActionStatus) -> AuditEntry {
    for _ in 0..100 {
        let r = row(db, id).await;
        if r.status == want {
            return r;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("row {id} never became {want:?}: {:?}", row(db, id).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn firewall_changes_through_hub_agent_and_helper() {
    let mut sb = Sandbox::new();
    sb.assume_privileged = true;
    sb.fake("sshd", vec![rule(&["-T"], "port 22\n")]);
    let user = sb.path("/etc/ufw/user.rules");
    std::fs::write(&user, USER_RULES).expect("rules");
    let base = ["allow 22/tcp", "allow in on tailscale0"];
    // Any crabeye: comment is accepted; "show added" lists the latest added rule.
    sb.fake(
        "ufw",
        vec![
            rule(&["status", "verbose"], &ufw_status("deny")),
            in_state(rule(&["show", "added"], &show_added(&base)), "initial"),
            json!({"args":["allow","proto","tcp","from","any","to","any","port","8443","comment","*"],"stdout":"Rule added\n","next":"a8443","write":[{"path":user,"content":"with 8443\n"}]}),
            json!({"args":["allow","proto","tcp","from","any","to","any","port","9443","comment","*"],"stdout":"Rule added\n","next":"a9443","write":[{"path":user,"content":"with 9443\n"}]}),
            then(rule(&["reload"], "Firewall reloaded\n"), "initial"),
        ],
    );
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tmp");
    let db = Arc::new(Db::open(&dir.path().join("hub.db")).expect("db"));
    let (node, agent_token) = db.create_node("vps").expect("node");
    let (_, ui_token) = db.create_ui_token("ui").expect("ui");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let stop = start_hub(db.clone(), listener).await;

    let cfg = sb.write_config(&sb.config_value());
    let mut rt = AgentRuntime::with_modules(None, None);
    rt.security = Some(Arc::new(SecurityModule::new(
        Arc::new(HelperRunner::direct(HELPER.into(), Some(cfg))),
        std::time::Duration::from_secs(60),
    )));
    let agent_cfg = AgentConfig::new(format!("ws://{addr}/ws/agent"), agent_token);
    let (agent_stop, agent_stopped) = tokio::sync::oneshot::channel::<()>();
    let agent = tokio::spawn(run_forever(agent_cfg, rt, async {
        let _ = agent_stopped.await;
    }));
    for _ in 0..100 {
        if db.get_node(&node.id).ok().flatten().is_some_and(|n| n.online) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // 1. Apply -> 202 pending; the fake ufw now lists the rule with its id.
    let script = |state: &str, port: u16, id: &str| {
        in_state(
            rule(&["show", "added"], &show_added(&[base[0], base[1], &format!("allow proto tcp from any to any port {port} comment 'crabeye:{id}'")])),
            state,
        )
    };
    let (code, entry) = {
        // The change id is the audit id, known only after the POST: the
        // ufw script learns it from the pending row before verifying.
        let db2 = db.clone();
        let sb_bin = sb.bin.clone();
        let watcher = tokio::spawn(async move {
            for _ in 0..200 {
                let rows = tokio::task::spawn_blocking({ let db2 = db2.clone(); move || db2.audit_list(10) }).await.expect("j").expect("db");
                if let Some(r) = rows.iter().find(|r| r.action_type == "Firewall(add-rule)") {
                    return r.id.clone();
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            panic!("no pending row");
        });
        let post_task = tokio::spawn(post(addr, node.id.clone(), ui_token.clone(), ActionRequest::FirewallChange { change: allow(8443) }));
        let id = watcher.await.expect("id");
        let mut s: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(sb_bin.join("ufw.script.json")).expect("s")).expect("j");
        s["rules"].as_array_mut().expect("rules").push(script("a8443", 8443, &id));
        std::fs::write(sb_bin.join("ufw.script.json"), s.to_string()).expect("w");
        post_task.await.expect("join")
    };
    assert_eq!(code, 202, "{entry:?}");
    assert_eq!(entry.status, ActionStatus::Pending);

    // 2. Confirm -> the change row succeeds; the rule stays.
    let (code, c) = post(addr, node.id.clone(), ui_token.clone(), ActionRequest::ConfirmFirewallChange { change_id: ChangeId::parse(&entry.id).expect("id") }).await;
    assert_eq!((code, c.status), (200, ActionStatus::Succeeded), "{c:?}");
    let done = wait_status(&db, &entry.id, ActionStatus::Succeeded).await;
    assert!(done.report.is_some());
    assert_eq!(std::fs::read_to_string(&user).expect("rules"), "with 8443\n");

    // 3. Another change; then the hub goes away: the agent rolls it back now.
    std::fs::write(&user, USER_RULES).expect("rules");
    sb.set_state("ufw", "initial");
    let db2 = db.clone();
    let sb_bin = sb.bin.clone();
    let first = entry.id.clone();
    let watcher = tokio::spawn(async move {
        for _ in 0..200 {
            let rows = tokio::task::spawn_blocking({ let db2 = db2.clone(); move || db2.audit_list(10) }).await.expect("j").expect("db");
            if let Some(r) = rows.iter().find(|r| r.action_type == "Firewall(add-rule)" && r.id != first) {
                return r.id.clone();
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("no second pending row");
    });
    let post_task = tokio::spawn(post(addr, node.id.clone(), ui_token.clone(), ActionRequest::FirewallChange { change: allow(9443) }));
    let id2 = watcher.await.expect("id");
    let mut s: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(sb_bin.join("ufw.script.json")).expect("s")).expect("j");
    s["rules"].as_array_mut().expect("rules").push(script("a9443", 9443, &id2));
    std::fs::write(sb_bin.join("ufw.script.json"), s.to_string()).expect("w");
    let (code, e2) = post_task.await.expect("join");
    assert_eq!(code, 202, "{e2:?}");
    assert_eq!(std::fs::read_to_string(&user).expect("rules"), "with 9443\n");

    drop(stop);
    for _ in 0..100 {
        if std::fs::read_to_string(&user).expect("rules") == USER_RULES {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(std::fs::read_to_string(&user).expect("rules"), USER_RULES, "rolled back when the hub went away");
    assert_eq!(row(&db, &id2).await.status, ActionStatus::Pending, "nobody told the stopped hub yet");

    // 4. A hub on the same database and port comes back: the agent reports it.
    let listener = loop {
        match tokio::net::TcpListener::bind(addr).await {
            Ok(l) => break l,
            Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
        }
    };
    let stop2 = start_hub(db.clone(), listener).await;
    let back = wait_status(&db, &id2, ActionStatus::RolledBack).await;
    assert!(back.result_message.as_deref().unwrap_or_default().contains("hub"), "{back:?}");
    drop(stop2);
    let _ = agent_stop.send(());
    let _ = agent.await;
}
