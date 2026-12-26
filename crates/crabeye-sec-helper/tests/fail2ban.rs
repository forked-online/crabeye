//! Fail2ban: argv calls, the read-only database for ban times (three
//! schemas), guards and degraded states.

mod support;

use std::os::unix::fs::PermissionsExt;

use rusqlite::Connection;
use serde_json::{json, Value};
use support::*;

const NOW_S: i64 = 1_766_000_000;

fn sandbox_with(jails: &[(&str, &[&str])], version: &str) -> Sandbox {
    let mut sb = Sandbox::new();
    sb.now_ms = Some(NOW_S * 1000);
    sb.fake("fail2ban_client", f2b_rules(jails, version));
    sb
}

fn db_path(sb: &Sandbox) -> std::path::PathBuf {
    sb.path("/var/lib/fail2ban/fail2ban.sqlite3")
}

fn status(sb: &Sandbox) -> Value {
    let resp = sb.call(json!({"op":"Fail2banStatus"}));
    ok_result(&resp).clone()
}

fn jail<'a>(snap: &'a Value, name: &str) -> &'a Value {
    snap["jails"]
        .as_array()
        .expect("jails")
        .iter()
        .find(|j| j["name"] == name)
        .unwrap_or_else(|| panic!("jail {name} in {snap}"))
}

fn banned<'a>(j: &'a Value, ip: &str) -> &'a Value {
    j["banned"]
        .as_array()
        .expect("banned")
        .iter()
        .find(|b| b["ip"] == ip)
        .unwrap_or_else(|| panic!("{ip} in {j}"))
}

#[test]
fn bips_schema_gives_times_ttl_permanent_and_overdue() {
    let sb = sandbox_with(&[("sshd", &["203.0.113.7", "198.51.100.9", "192.0.2.5"])], "v1.0.2");
    let c = Connection::open(db_path(&sb)).expect("db");
    c.execute_batch(&format!(
        "CREATE TABLE bips(ip TEXT NOT NULL, jail TEXT NOT NULL, timeofban INTEGER NOT NULL, bantime INTEGER NOT NULL, bancount INTEGER NOT NULL DEFAULT 1, data JSON, PRIMARY KEY(ip, jail));
         INSERT INTO bips VALUES ('203.0.113.7','sshd',{a},600,3,'{{}}');
         INSERT INTO bips VALUES ('198.51.100.9','sshd',{b},-1,7,'{{}}');
         INSERT INTO bips VALUES ('192.0.2.5','sshd',{c},600,1,'{{}}');
         INSERT INTO bips VALUES ('203.0.113.7','other',{a},9999,1,'{{}}');",
        a = NOW_S - 100,
        b = NOW_S - 5000,
        c = NOW_S - 10_000
    ))
    .expect("seed");
    drop(c);
    // Settings (bantime, findtime, maxretry, ignoreip) are read on request (P3-M4).
    let resp = sb.call(json!({"op":"Fail2banStatus","settings_for":["sshd"]}));
    let snap = ok_result(&resp).clone();
    assert_eq!(snap["state"], "Available");
    assert_eq!(snap["version"], "Fail2Ban v1.0.2");
    assert_eq!(snap["ban_times"], "Bips");
    let j = jail(&snap, "sshd");
    assert_eq!(j["currently_failed"], 3);
    assert_eq!(j["total_banned"], 15);
    assert_eq!(j["bantime_secs"], 600);
    assert_eq!(j["maxretry"], 5);
    assert_eq!(j["ignore_ips"], json!(["127.0.0.1/8", "::1"]));
    let b = banned(j, "203.0.113.7");
    assert_eq!(b["banned_at_unix_ms"], (NOW_S - 100) * 1000);
    assert_eq!(b["ban_secs"], 600);
    assert_eq!(b["remaining_secs"], 500);
    assert_eq!(b["ban_count"], 3);
    assert_eq!(b["permanent"], false);
    let p = banned(j, "198.51.100.9");
    assert_eq!(p["permanent"], true);
    assert_eq!(p["remaining_secs"], Value::Null);
    assert_eq!(p["expires_at_unix_ms"], Value::Null);
    let o = banned(j, "192.0.2.5");
    assert_eq!(o["remaining_secs"], 0, "overdue ban reads 0");
}

#[test]
fn bans_schemas_of_older_fail2ban() {
    // 0.10: bans with bantime; the latest row per address wins.
    let sb = sandbox_with(&[("sshd", &["203.0.113.7"])], "v0.10.6");
    let c = Connection::open(db_path(&sb)).expect("db");
    c.execute_batch(&format!(
        "CREATE TABLE bans(jail TEXT NOT NULL, ip TEXT, timeofban INTEGER NOT NULL, bantime INTEGER NOT NULL, bancount INTEGER NOT NULL DEFAULT 1, data JSON);
         INSERT INTO bans VALUES ('sshd','203.0.113.7',{old},60,1,'{{}}');
         INSERT INTO bans VALUES ('sshd','203.0.113.7',{new},1200,2,'{{}}');",
        old = NOW_S - 9000,
        new = NOW_S - 200
    ))
    .expect("seed");
    drop(c);
    let snap = status(&sb);
    assert_eq!(snap["ban_times"], "Bans");
    let b = banned(jail(&snap, "sshd"), "203.0.113.7");
    assert_eq!(b["ban_secs"], 1200);
    assert_eq!(b["remaining_secs"], 1000);
    assert_eq!(b["ban_count"], 2);

    // 0.9: no bantime column; the jail's bantime (600) applies.
    let sb = sandbox_with(&[("sshd", &["203.0.113.7"])], "v0.9.6");
    let c = Connection::open(db_path(&sb)).expect("db");
    c.execute_batch(&format!(
        "CREATE TABLE bans(jail TEXT NOT NULL, ip TEXT, timeofban INTEGER NOT NULL, data JSON);
         INSERT INTO bans VALUES ('sshd','203.0.113.7',{t},'{{}}');",
        t = NOW_S - 100
    ))
    .expect("seed");
    drop(c);
    let snap = status(&sb);
    assert_eq!(snap["ban_times"], "BansWithJailBantime");
    let b = banned(jail(&snap, "sshd"), "203.0.113.7");
    assert_eq!(b["ban_secs"], 600);
    assert_eq!(b["remaining_secs"], 500);
}

#[test]
fn unreadable_or_unknown_databases_still_list_jails() {
    // Missing.
    let sb = sandbox_with(&[("sshd", &["203.0.113.7"])], "v1.0.2");
    let snap = status(&sb);
    assert_eq!(snap["ban_times"], "Unavailable");
    let b = banned(jail(&snap, "sshd"), "203.0.113.7");
    assert_eq!(b["banned_at_unix_ms"], Value::Null);
    assert!(snap["detail"].as_str().unwrap_or_default().contains("not readable"));

    // Unknown schema.
    let sb = sandbox_with(&[("sshd", &["203.0.113.7"])], "v1.0.2");
    Connection::open(db_path(&sb))
        .expect("db")
        .execute_batch("CREATE TABLE something(x INTEGER);")
        .expect("seed");
    let snap = status(&sb);
    assert_eq!(snap["ban_times"], "Unavailable");
    assert_eq!(jail(&snap, "sshd")["banned"].as_array().map(Vec::len), Some(1));

    // Unreadable (mode 000).
    let sb = sandbox_with(&[("sshd", &["203.0.113.7"])], "v1.0.2");
    Connection::open(db_path(&sb))
        .expect("db")
        .execute_batch("CREATE TABLE bips(ip TEXT, jail TEXT, timeofban INTEGER, bantime INTEGER, bancount INTEGER, data JSON);")
        .expect("seed");
    std::fs::set_permissions(db_path(&sb), std::fs::Permissions::from_mode(0o000)).expect("chmod");
    let snap = status(&sb);
    assert_eq!(snap["ban_times"], "Unavailable");
    assert_eq!(jail(&snap, "sshd")["banned"].as_array().map(Vec::len), Some(1));

    // WAL database whose -shm is missing (only db + -wal copied).
    let sb = sandbox_with(&[("sshd", &["203.0.113.7"])], "v1.0.2");
    let scratch = sb.base.join("wal-src.sqlite3");
    let c = Connection::open(&scratch).expect("db");
    c.pragma_update(None, "journal_mode", "WAL").expect("wal");
    c.execute_batch(&format!(
        "CREATE TABLE bips(ip TEXT, jail TEXT, timeofban INTEGER, bantime INTEGER, bancount INTEGER, data JSON);
         INSERT INTO bips VALUES ('203.0.113.7','sshd',{},600,1,'{{}}');",
        NOW_S - 1
    ))
    .expect("seed");
    std::fs::copy(&scratch, db_path(&sb)).expect("copy db");
    std::fs::copy(scratch.with_extension("sqlite3-wal"), db_path(&sb).with_extension("sqlite3-wal")).expect("copy wal");
    drop(c);
    let snap = status(&sb);
    assert_eq!(snap["state"], "Available");
    assert_eq!(jail(&snap, "sshd")["banned"].as_array().map(Vec::len), Some(1));
    assert!(
        matches!(snap["ban_times"].as_str(), Some("Unavailable" | "Bips")),
        "WAL without -shm either reads (shared memory allowed) or degrades: {snap}"
    );
}

#[test]
fn bans_are_capped_and_non_ip_tokens_skipped() {
    let ips: Vec<String> = (0..1001).map(|i| format!("10.{}.{}.{}", i / 65536, (i / 256) % 256, i % 256)).collect();
    let mut list: Vec<&str> = ips.iter().map(String::as_str).collect();
    list.push("not-an-ip");
    list.push("127.0.0.1");
    let sb = sandbox_with(&[("sshd", &list)], "v1.0.2");
    let snap = status(&sb);
    let j = jail(&snap, "sshd");
    assert_eq!(j["banned"].as_array().map(Vec::len), Some(1000));
    assert_eq!(j["banned_truncated"], 2);
    assert!(snap["detail"].as_str().unwrap_or_default().contains("1 banned entries were not IP addresses"));

    let names: Vec<String> = (0..65).map(|i| format!("jail{i:02}")).collect();
    let jails: Vec<(&str, &[&str])> = names.iter().map(|n| (n.as_str(), &[][..])).collect();
    let sb = sandbox_with(&jails, "v1.0.2");
    let snap = status(&sb);
    assert_eq!(snap["jails"].as_array().map(Vec::len), Some(64));
    assert_eq!(snap["jails_truncated"], 1);
}

#[test]
fn a_banned_protected_address_is_flagged() {
    let sb = sandbox_with(&[("sshd", &["127.0.0.1", "100.100.1.2"])], "v1.0.2");
    let snap = status(&sb);
    let j = jail(&snap, "sshd");
    assert!(banned(j, "127.0.0.1")["protected_reason"].as_str().unwrap_or_default().contains("loopback"));
    assert!(banned(j, "100.100.1.2")["protected_reason"].as_str().unwrap_or_default().contains("Tailscale"));
    // Unbanning a protected address is allowed.
    let resp = sb.call(json!({"op":"Fail2banUnban","jail":"sshd","ip":"127.0.0.1"}));
    ok_result(&resp);
    assert_eq!(sb.calls_with("fail2ban_client", &["set"]), vec![vec!["set", "sshd", "unbanip", "127.0.0.1"]]);
}

#[test]
fn protected_addresses_are_never_banned_and_nothing_runs() {
    let sb = sandbox_with(&[("sshd", &[])], "v1.0.2");
    for ip in [
        "127.0.0.1", "127.9.9.9", "::1", "::ffff:127.0.0.1", "100.64.0.1", "100.127.255.254",
        "::ffff:100.100.100.100", "fd7a:115c:a1e0::1", "100.85.184.35", "::ffff:100.85.184.35",
        "198.51.100.20", "0.0.0.0", "224.0.0.1",
    ] {
        let resp = sb.call(json!({
            "op":"Fail2banBan","jail":"sshd","ip":ip,
            "protected":{"hub":["100.85.184.35"],"operators":["198.51.100.20"]}
        }));
        assert_eq!(error_kind(&resp), "denied", "{ip}: {resp}");
    }
    assert!(sb.calls("fail2ban_client").is_empty(), "no fail2ban-client call for a refused ban");
}

#[test]
fn ban_and_unban_use_canonical_addresses_and_known_jails() {
    let sb = sandbox_with(&[("sshd", &[]), ("nginx-http-auth", &[])], "v1.0.2");
    let resp = sb.call(json!({"op":"Fail2banBan","jail":"sshd","ip":"::ffff:203.0.113.7"}));
    assert_eq!(ok_result(&resp)["kind"], "Done");
    let resp = sb.call(json!({"op":"Fail2banUnban","jail":"nginx-http-auth","ip":"2001:db8::7"}));
    ok_result(&resp);
    assert_eq!(
        sb.calls_with("fail2ban_client", &["set"]),
        vec![
            vec!["set", "sshd", "banip", "203.0.113.7"],
            vec!["set", "nginx-http-auth", "unbanip", "2001:db8::7"]
        ]
    );
    // A valid name that is not a current jail: failed, no set call.
    sb.clear_calls("fail2ban_client");
    let resp = sb.call(json!({"op":"Fail2banBan","jail":"recidive","ip":"203.0.113.8"}));
    assert_eq!(error_kind(&resp), "failed");
    assert!(error_message(&resp).contains("unknown jail"));
    assert!(sb.calls_with("fail2ban_client", &["set"]).is_empty());
}

#[test]
fn missing_down_and_forbidden_fail2ban_degrade() {
    let sb = Sandbox::new();
    let snap = status(&sb);
    assert_eq!(snap["state"], "Unavailable");
    assert!(snap["detail"].as_str().unwrap_or_default().contains("not installed"));

    let mut sb = Sandbox::new();
    sb.fake(
        "fail2ban_client",
        vec![
            rule_exit(&["ping"], "", "ERROR  Failed to access socket path: /var/run/fail2ban/fail2ban.sock. Is fail2ban running?\n", 255),
            // A snapshot no longer pings (P3-M4): `status` fails the same way.
            rule_exit(&["status"], "", "ERROR  Failed to access socket path: /var/run/fail2ban/fail2ban.sock. Is fail2ban running?\n", 255),
        ],
    );
    let snap = status(&sb);
    assert_eq!(snap["state"], "Unavailable");
    assert!(snap["detail"].as_str().unwrap_or_default().contains("not running"));

    sb.script(
        "fail2ban_client",
        vec![
            rule_exit(&["ping"], "", "ERROR  Permission denied to socket: /var/run/fail2ban/fail2ban.sock, (you must be root)\n", 255),
            rule_exit(&["status"], "", "ERROR  Permission denied to socket: /var/run/fail2ban/fail2ban.sock, (you must be root)\n", 255),
        ],
    );
    let snap = status(&sb);
    assert_eq!(snap["state"], "Restricted");
    let resp = sb.call(json!({"op":"Fail2banBan","jail":"sshd","ip":"203.0.113.9"}));
    assert_eq!(error_kind(&resp), "restricted");
}

fn many_jails(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("jail{i}")).collect()
}

#[test]
fn a_snapshot_costs_one_call_per_jail_and_settings_only_on_request() {
    // P3-M4: 3 + 5 per jail sequential fail2ban-client runs (python start-up
    // each): 8 to 10 jails passed the 20 s timeout and the whole view went
    // Restricted. Now: status + --version, one `status <jail>` per jail, and
    // the four settings only for the jails the agent asks about.
    let names = many_jails(8);
    let jails: Vec<(&str, &[&str])> = names.iter().map(|n| (n.as_str(), &[][..])).collect();
    let sb = sandbox_with(&jails, "v1.0.2");
    let resp = sb.call(json!({"op":"Fail2banStatus","settings_for":["jail3"]}));
    let snap = ok_result(&resp);
    assert_eq!(snap["jails"].as_array().map(Vec::len), Some(8), "{snap}");
    let calls = sb.calls("fail2ban_client");
    assert!(calls.len() <= 2 + 8 + 4, "{} calls: {:?}", calls.len(), calls.iter().map(|c| c.args.clone()).collect::<Vec<_>>());
    let gets: Vec<Vec<String>> = calls.iter().map(|c| c.args.clone()).filter(|a| a.first().map(String::as_str) == Some("get")).collect();
    assert!(gets.iter().all(|a| a[1] == "jail3"), "settings only for jail3: {gets:?}");
    assert_eq!(jail(snap, "jail3")["maxretry"], 5);
    assert_eq!(jail(snap, "jail0")["maxretry"], Value::Null, "not asked for");
    // An older agent (no field) gets no settings and the same few calls.
    sb.clear_calls("fail2ban_client");
    let resp = sb.call(json!({"op":"Fail2banStatus"}));
    ok_result(&resp);
    assert_eq!(sb.calls_with("fail2ban_client", &["get"]).len(), 0);
}

#[test]
fn the_helper_answers_within_its_own_deadline_and_kills_a_hung_tool() {
    // P3-M4: the helper bounds its own run (a deadline over every tool call),
    // answers what it has with a note, and never leaves a tool running.
    let names = many_jails(2);
    let mut sb = Sandbox::new();
    sb.now_ms = Some(NOW_S * 1000);
    sb.deadline_ms = Some(1_500);
    let mut rules = vec![
        rule(&["ping"], PONG),
        rule(&["--version"], "Fail2Ban v1.0.2\n"),
        rule(&["status"], &jail_list(&names.iter().map(String::as_str).collect::<Vec<_>>())),
    ];
    for n in &names {
        let mut r = rule(&["status", n], &jail_status(n, &[]));
        r["sleep_ms"] = json!(30_000);
        rules.push(r);
    }
    let tool = sb.fake("fail2ban_client", rules);
    let started = std::time::Instant::now();
    let resp = sb.call(json!({"op":"Fail2banStatus"}));
    let took = started.elapsed();
    let snap = ok_result(&resp);
    assert!(took < std::time::Duration::from_millis(4_000), "answered after {took:?}");
    assert!(snap["detail"].as_str().unwrap_or_default().contains("time"), "{snap}");
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert!(running_with(&tool).is_empty(), "a hung tool is killed: {:?}", running_with(&tool));
}

/// Pids of live processes whose command line starts with `exe`.
fn running_with(exe: &std::path::Path) -> Vec<u32> {
    let want = exe.to_string_lossy().into_owned();
    std::fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().to_string_lossy().parse::<u32>().ok())
        .filter(|pid| {
            let cmd = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
            let first = cmd.split(|b| *b == 0).next().unwrap_or_default();
            let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
            let zombie = stat.rsplit(") ").next().is_some_and(|r| r.starts_with('Z'));
            first == want.as_bytes() && !zombie
        })
        .collect()
}
