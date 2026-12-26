//! M4: SQLite store — migrations/WAL, token hashing + revocation, vitals
//! retention and the audit lifecycle.

use crabeye_hub::db::{generate_token, hash_token, Db};
use crabeye_proto::{
    ActionRequest, ActionStatus, HostInfo, HostVitals, ModuleState, NodeCapabilities, Signal,
};

fn file_db() -> (tempfile::TempDir, Db) {
    let dir = tempfile::tempdir().expect("tmp");
    let db = Db::open(&dir.path().join("hub.db")).expect("open");
    (dir, db)
}

fn vitals(ts: i64) -> HostVitals {
    HostVitals {
        ts_unix_ms: ts,
        cpu_pct: 10.0,
        load_1m: 0.5,
        load_5m: 0.4,
        load_15m: 0.3,
        mem_used_bytes: 1_000,
        mem_total_bytes: 4_000,
        swap_used_bytes: 0,
        swap_total_bytes: 0,
        uptime_secs: 60,
    }
}

#[test]
fn migrations_and_wal_mode() {
    let (dir, db) = file_db();
    assert_eq!(db.journal_mode().expect("mode"), "wal");
    let v = db.schema_version().expect("version");
    assert!(v >= 1);
    drop(db);
    // Re-opening an existing database keeps the schema and does not re-run migrations.
    let db = Db::open(&dir.path().join("hub.db")).expect("reopen");
    assert_eq!(db.schema_version().expect("version"), v);
}

#[test]
fn tokens_are_random_and_hashed() {
    let a = generate_token("ce_agent");
    let b = generate_token("ce_agent");
    assert_ne!(a, b);
    assert!(a.starts_with("ce_agent_"));
    assert_eq!(a.len(), "ce_agent_".len() + 64);
    assert_eq!(hash_token("abc"), hash_token("abc"));
    assert_ne!(hash_token("abc"), hash_token("abd"));
}

#[test]
fn agent_token_never_stored_in_plaintext() {
    let dir = tempfile::tempdir().expect("tmp");
    let path = dir.path().join("hub.db");
    let token = {
        let db = Db::open(&path).expect("open");
        let (_, token) = db.create_node("local-demo").expect("node");
        token
    };
    // Scan the raw database (and WAL) bytes for the plaintext token.
    for f in std::fs::read_dir(dir.path()).expect("ls") {
        let bytes = std::fs::read(f.expect("entry").path()).expect("read");
        assert!(
            !bytes.windows(token.len()).any(|w| w == token.as_bytes()),
            "plaintext token found on disk"
        );
    }
}

#[test]
fn agent_token_auth_and_revocation() {
    let (_d, db) = file_db();
    let (node, token) = db.create_node("local-demo").expect("node");
    assert_eq!(node.name, "local-demo");
    assert!(!node.online);
    let authed = db.authenticate_agent(&token).expect("auth").expect("valid");
    assert_eq!(authed.id, node.id);
    assert!(db
        .authenticate_agent("ce_agent_wrong")
        .expect("auth")
        .is_none());
    assert!(db.authenticate_agent("").expect("auth").is_none());

    assert!(db.create_node("local-demo").is_err(), "names are unique");

    db.revoke_node("local-demo").expect("revoke");
    assert!(
        db.authenticate_agent(&token).expect("auth").is_none(),
        "revoked token rejected"
    );
    assert!(db.list_nodes().expect("list")[0].revoked);
    assert!(db.revoke_node("nope").is_err());
}

#[test]
fn ui_token_auth_and_revocation() {
    let (_d, db) = file_db();
    let (row, token) = db.create_ui_token("demo-ui").expect("ui token");
    assert_eq!(row.label, "demo-ui");
    assert_eq!(
        db.authenticate_ui(&token).expect("auth").as_deref(),
        Some("demo-ui")
    );
    assert!(db.authenticate_ui("ce_ui_wrong").expect("auth").is_none());
    db.revoke_ui_token("demo-ui").expect("revoke");
    assert!(db.authenticate_ui(&token).expect("auth").is_none());
    assert!(db.list_ui_tokens().expect("list")[0].revoked);
}

#[test]
fn node_hello_and_online_state() {
    let (_d, db) = file_db();
    let (node, _) = db.create_node("n1").expect("node");
    let info = HostInfo {
        hostname: "h".into(),
        os_name: "Omarchy Linux".into(),
        kernel: "7.2.5".into(),
        arch: "x86_64".into(),
        tailscale_ip: Some("100.85.184.35".into()),
        cpu_count: 4,
    };
    let caps = NodeCapabilities::phase1(ModuleState::Restricted);
    db.record_hello(&node.id, &info, &caps, 1_000)
        .expect("hello");
    db.set_online(&node.id, true, 1_000).expect("online");
    let got = db.get_node(&node.id).expect("get").expect("exists");
    assert!(got.online);
    assert_eq!(got.host_info, Some(info));
    assert_eq!(got.capabilities, Some(caps));
    assert_eq!(got.last_seen_ms, Some(1_000));
    db.mark_all_offline().expect("offline");
    assert!(!db.get_node(&node.id).expect("get").expect("exists").online);
    assert!(db.get_node("missing").expect("get").is_none());
}

#[test]
fn vitals_insert_query_and_prune() {
    let (_d, db) = file_db();
    let (node, _) = db.create_node("n1").expect("node");
    for ts in [1_000, 11_000, 21_000, 31_000] {
        db.insert_vitals(&node.id, &vitals(ts)).expect("insert");
    }
    let mid = db.query_vitals(&node.id, 10_000, 25_000).expect("query");
    assert_eq!(
        mid.iter().map(|s| s.ts_ms).collect::<Vec<_>>(),
        vec![11_000, 21_000]
    );
    assert_eq!(mid[0].mem_total_bytes, 4_000);
    // Same timestamp twice is idempotent (primary key), not an error.
    db.insert_vitals(&node.id, &vitals(31_000))
        .expect("dup insert");
    assert_eq!(db.prune_vitals(21_000).expect("prune"), 2);
    let rest = db.query_vitals(&node.id, 0, i64::MAX).expect("query");
    assert_eq!(
        rest.iter().map(|s| s.ts_ms).collect::<Vec<_>>(),
        vec![21_000, 31_000]
    );
}

#[test]
fn audit_lifecycle_pending_then_final() {
    let (_d, db) = file_db();
    let (node, _) = db.create_node("n1").expect("node");
    let req = ActionRequest::SignalProcess {
        pid: 4242,
        start_time_ticks: 99,
        signal: Signal::SigTerm,
    };
    let pending = db
        .audit_create_pending("ui-token:demo-ui", &node.id, &req, "stop worker")
        .expect("pending");
    assert_eq!(pending.status, ActionStatus::Pending);
    assert_eq!(pending.action_type, "SignalProcess(SIGTERM)");
    assert_eq!(pending.target, req);
    assert!(pending.finished_at_ms.is_none());

    let done = db
        .audit_finalize(
            &pending.id,
            ActionStatus::Succeeded,
            "SIGTERM delivered",
            pending.created_at_ms + 5,
        )
        .expect("finalize");
    assert_eq!(done.status, ActionStatus::Succeeded);
    assert_eq!(done.result_message.as_deref(), Some("SIGTERM delivered"));
    assert_eq!(db.audit_get(&pending.id).expect("get"), Some(done.clone()));

    // A finalized entry cannot be finalized again (append-only semantics).
    assert!(db
        .audit_finalize(&pending.id, ActionStatus::Failed, "x", 0)
        .is_err());

    let second = db
        .audit_create_pending("ui-token:demo-ui", &node.id, &req, "again")
        .expect("pending");
    db.audit_finalize(
        &second.id,
        ActionStatus::Denied,
        "blocked",
        second.created_at_ms,
    )
    .expect("deny");
    let list = db.audit_list(10).expect("list");
    assert_eq!(list.len(), 2);
    assert_eq!(list[0].id, second.id, "newest first");
    assert_eq!(list[0].status, ActionStatus::Denied);
    assert_eq!(db.audit_list(1).expect("list").len(), 1);
}
