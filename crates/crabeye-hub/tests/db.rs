//! M4: SQLite store — migrations/WAL, token hashing + revocation, vitals
//! retention and the audit lifecycle.

use crabeye_hub::db::{generate_token, hash_token, migrate, Db};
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

// ---- Phase 2: migration 2 (verdict reports) ---------------------------------

#[test]
fn migration_2_adds_reports_and_keeps_phase1_rows() {
    use crabeye_proto::{
        ActionReport, ActionRequest, ActionStatus, ComposeProjectName, ContainerId,
        DockerStackRestart, StackMember, StackRestartReport,
    };
    let dir = tempfile::tempdir().expect("tmp");
    let path = dir.path().join("hub.db");
    // A Phase 1 database: schema 1 and one finished SignalProcess row.
    {
        let raw = rusqlite::Connection::open(&path).expect("raw");
        raw.execute_batch(
            "CREATE TABLE nodes (id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL, token_hash BLOB NOT NULL, revoked_at INTEGER, os_name TEXT, kernel TEXT, arch TEXT, tailscale_ip TEXT, host_info_json TEXT, capabilities_json TEXT, last_seen_ms INTEGER, online INTEGER NOT NULL DEFAULT 0);
             CREATE TABLE ui_tokens (id TEXT PRIMARY KEY, label TEXT NOT NULL, token_hash BLOB NOT NULL, created_at_ms INTEGER NOT NULL, revoked_at_ms INTEGER);
             CREATE TABLE vitals_samples (node_id TEXT NOT NULL, ts_ms INTEGER NOT NULL, cpu_pct REAL NOT NULL, load_1m REAL NOT NULL, mem_used_bytes INTEGER NOT NULL, mem_total_bytes INTEGER NOT NULL, swap_used_bytes INTEGER NOT NULL, uptime_secs INTEGER NOT NULL, PRIMARY KEY (node_id, ts_ms));
             CREATE TABLE audit_log (id TEXT PRIMARY KEY, created_at_ms INTEGER NOT NULL, finished_at_ms INTEGER, actor TEXT NOT NULL, node_id TEXT NOT NULL, action_type TEXT NOT NULL, target_json TEXT NOT NULL, reason TEXT NOT NULL, status TEXT NOT NULL, result_message TEXT);
             CREATE INDEX audit_log_created ON audit_log (created_at_ms);
             INSERT INTO audit_log VALUES ('old', 1, 2, 'ui-token:demo', 'n1', 'SignalProcess(SIGTERM)', '{\"kind\":\"SignalProcess\",\"pid\":5,\"start_time_ticks\":7,\"signal\":\"SIGTERM\"}', 'r', 'succeeded', 'ok');
             PRAGMA user_version = 1;",
        )
        .expect("phase 1 schema");
    }
    let db = Db::open(&path).expect("open migrates");
    assert_eq!(db.schema_version().expect("v"), 2);
    let old = db.audit_get("old").expect("db").expect("row");
    assert_eq!(old.status, ActionStatus::Succeeded);
    assert_eq!(old.report, None, "Phase 1 rows have no report");

    let id = ContainerId::parse(&"ab".repeat(32)).expect("id");
    let req = ActionRequest::DockerStackRestart(DockerStackRestart {
        project: ComposeProjectName::parse("demo").expect("p"),
    });
    let pending = db.audit_create_pending("ui-token:demo", "n1", &req, "restart demo").expect("pending");
    assert_eq!(pending.report, None);
    let report = ActionReport::StackRestart(StackRestartReport {
        project: "demo".into(),
        restarted: vec![StackMember { id: id.clone(), name: "demo-web-1".into() }],
        skipped_protected: vec![],
        failed: vec![],
    });
    let done = db
        .audit_finalize_with_report(&pending.id, ActionStatus::Succeeded, "restarted 1 of 1", 9, Some(&report))
        .expect("finalize");
    assert_eq!(done.report.as_ref(), Some(&report));
    assert_eq!(db.audit_list(10).expect("list")[0].report.as_ref(), Some(&report));
    assert!(
        db.audit_finalize_with_report(&pending.id, ActionStatus::Failed, "again", 10, None).is_err(),
        "still finalized exactly once"
    );
}

#[test]
fn a_migration_and_its_version_bump_are_one_transaction() {
    let mut conn = rusqlite::Connection::open_in_memory().expect("db");
    let version = |c: &rusqlite::Connection| -> i64 {
        c.query_row("PRAGMA user_version", [], |r| r.get(0)).expect("version")
    };
    let has = |c: &rusqlite::Connection, t: &str| -> bool {
        c.query_row(
            "SELECT count(*) FROM sqlite_master WHERE name = ?1",
            [t],
            |r| r.get::<_, i64>(0),
        )
        .expect("count")
            > 0
    };
    let broken = ["CREATE TABLE a(x);", "CREATE TABLE b(y); INSERT INTO no_such_table VALUES (1);"];
    assert!(migrate(&mut conn, &broken).is_err());
    // Migration 1 is applied and counted; migration 2 left nothing behind.
    assert_eq!(version(&conn), 1);
    assert!(has(&conn, "a"));
    assert!(!has(&conn, "b"), "a failed migration is rolled back on this connection");
    assert!(conn.is_autocommit(), "no transaction left open");
    // Fixed, it applies once and is counted; re-running is a no-op.
    let fixed = ["CREATE TABLE a(x);", "CREATE TABLE b(y);"];
    migrate(&mut conn, &fixed).expect("migrate");
    assert_eq!(version(&conn), 2);
    migrate(&mut conn, &fixed).expect("again");
    assert_eq!(version(&conn), 2);
}
