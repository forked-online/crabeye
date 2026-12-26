//! The showcase's security pillar: the seeded tree, the helper test config,
//! and the stand-ins run as real processes from `sec-bin` with a cleared
//! environment (as the helper runs them): Fail2ban state with its SQLite
//! database in step, UFW rules and defaults, nft's Docker chains, sshd -T,
//! and refusal of any argv the helper never sends.

use std::path::Path;
use std::process::Command;

use crabeye_sim::security::{seed, SecPaths, EARLIER_MANAGED_RULE};

const SECTOOL: &str = env!("CARGO_BIN_EXE_crabeye-sim-sectool");

fn sim() -> (tempfile::TempDir, SecPaths) {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tmp");
    let paths = SecPaths::new(&std::fs::canonicalize(dir.path()).expect("canon"));
    seed(&paths, Path::new(SECTOOL)).expect("seed");
    (dir, paths)
}

fn run(paths: &SecPaths, tool: &str, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(paths.bin.join(tool))
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .output()
        .expect("run stand-in");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn calls(paths: &SecPaths) -> String {
    std::fs::read_to_string(&paths.calls_log).unwrap_or_default()
}

fn db_ips(paths: &SecPaths, jail: &str) -> Vec<(String, i64)> {
    let c = rusqlite::Connection::open(paths.f2b_db()).expect("db");
    let mut s = c.prepare("SELECT ip, bantime FROM bips WHERE jail = ?1 ORDER BY ip").expect("prep");
    s.query_map([jail], |r| Ok((r.get(0)?, r.get(1)?)))
        .expect("query")
        .map(|r| r.expect("row"))
        .collect()
}

#[test]
fn seeding_writes_a_valid_helper_test_config_and_the_tree() {
    let (_d, p) = sim();
    let cfg: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&p.config).expect("cfg")).expect("json");
    assert_eq!(cfg["root"], serde_json::json!(std::fs::canonicalize(&p.root).expect("root")));
    assert_eq!(cfg["assume_privileged"], true);
    for key in ["fail2ban_client", "ufw", "nft", "sshd", "smartctl"] {
        let tool = cfg[key].as_str().expect(key);
        assert!(Path::new(tool).is_file(), "{tool}");
    }
    let cfg_keys: Vec<&String> = cfg.as_object().expect("obj").keys().collect();
    // Phase 4 added `smartctl` to HelperTestConfig.
    assert_eq!(cfg_keys.len(), 7, "only HelperTestConfig keys: {cfg_keys:?}");
    assert!(p.path("/etc/fail2ban/jail.d").is_dir());
    assert!(!p.path("/etc/fail2ban/jail.d/99-crabeye-whitelist.local").exists());
    assert!(std::fs::read_to_string(p.ufw_rules()).expect("rules").contains(EARLIER_MANAGED_RULE));
    assert_eq!(db_ips(&p, "recidive"), vec![("198.51.100.66".to_string(), -1)]);
    assert_eq!(db_ips(&p, "sshd").len(), 4);
}

#[test]
fn fail2ban_client_keeps_state_and_database_in_step() {
    let (_d, p) = sim();
    assert_eq!(run(&p, "fail2ban-client", &["ping"]).1, "Server replied: pong\n");
    assert!(run(&p, "fail2ban-client", &["--version"]).1.starts_with("Fail2Ban v1.0.2"));
    assert!(run(&p, "fail2ban-client", &["status"]).1.contains("Jail list:\tsshd, nginx-http-auth, recidive"));
    let st = run(&p, "fail2ban-client", &["status", "sshd"]).1;
    assert!(st.contains("Currently banned:\t4") && st.contains("203.0.113.7"), "{st}");
    assert_eq!(run(&p, "fail2ban-client", &["get", "recidive", "bantime"]).1, "604800\n");
    assert!(run(&p, "fail2ban-client", &["get", "sshd", "ignoreip"]).1.contains("`- ::1"));

    assert_eq!(run(&p, "fail2ban-client", &["set", "sshd", "unbanip", "203.0.113.7"]).1, "1\n");
    assert!(!db_ips(&p, "sshd").iter().any(|(ip, _)| ip == "203.0.113.7"), "database updated");
    assert!(!run(&p, "fail2ban-client", &["status", "sshd"]).1.contains("203.0.113.7"));
    run(&p, "fail2ban-client", &["set", "sshd", "banip", "203.0.113.200"]);
    assert!(db_ips(&p, "sshd").iter().any(|(ip, t)| ip == "203.0.113.200" && *t == 600));
    run(&p, "fail2ban-client", &["set", "sshd", "addignoreip", "198.51.100.0/24"]);
    assert!(run(&p, "fail2ban-client", &["get", "sshd", "ignoreip"]).1.contains("198.51.100.0/24"));
    let log = calls(&p);
    assert!(log.contains("fail2ban-client set sshd unbanip 203.0.113.7"));
    assert!(log.contains("fail2ban-client set sshd addignoreip 198.51.100.0/24"));

    let (code, _, err) = run(&p, "fail2ban-client", &["set", "nope", "banip", "203.0.113.1"]);
    assert_eq!(code, 255);
    assert!(err.contains("does not exist"));
    for bad in [&["reload"][..], &["set", "sshd", "banip", "1.2.3.4;id"], &["-c", "/etc/x", "status"]] {
        assert_eq!(run(&p, "fail2ban-client", bad).0, 2, "{bad:?}");
    }
    assert!(calls(&p).contains("REFUSED fail2ban-client reload"));
}

#[test]
fn ufw_follows_the_helpers_argv_and_keeps_its_files() {
    let (_d, p) = sim();
    let status = run(&p, "ufw", &["status", "verbose"]).1;
    assert!(status.contains("Status: active") && status.contains("Default: deny (incoming)"), "{status}");
    let added = run(&p, "ufw", &["show", "added"]).1;
    assert!(added.contains("ufw allow 22/tcp\nufw allow 2222/tcp\nufw allow in on tailscale0\nufw allow 80,443/tcp\n"), "{added}");

    let rule = ["allow", "proto", "tcp", "from", "any", "to", "any", "port", "8443", "comment", "crabeye:chg-1"];
    let (code, out, _) = run(&p, "ufw", &rule);
    assert_eq!((code, out.as_str()), (0, "Rule added\nRule added (v6)\n"));
    assert!(run(&p, "ufw", &["show", "added"]).1.ends_with("ufw allow proto tcp from any to any port 8443 comment 'crabeye:chg-1'\n"));
    let mut deny = vec!["prepend"];
    deny.extend(["deny", "proto", "tcp", "from", "203.0.113.0/24", "to", "any", "port", "8080", "comment", "crabeye:chg-2"]);
    run(&p, "ufw", &deny);
    assert!(run(&p, "ufw", &["show", "added"]).1.starts_with(
        "Added user rules (see 'ufw status' for running firewall):\nufw deny proto tcp from 203.0.113.0/24 to any port 8080 comment 'crabeye:chg-2'\n"
    ));
    let mut del = vec!["--force", "delete"];
    del.extend(rule);
    assert_eq!(run(&p, "ufw", &del).1, "Rule deleted\n");
    assert_eq!(run(&p, "ufw", &del).0, 1, "a second delete finds nothing");
    let earlier: Vec<String> = ["--force", "delete", "allow", "proto", "tcp", "from", "10.0.0.0/8", "to", "any", "port", "5432", "comment", "crabeye:earlier-session"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let earlier_ref: Vec<&str> = earlier.iter().map(String::as_str).collect();
    assert_eq!(run(&p, "ufw", &earlier_ref).1, "Rule deleted\n", "the seeded managed rule matches the helper's delete argv");

    let before = std::fs::read(p.ufw_defaults()).expect("defaults");
    run(&p, "ufw", &["default", "allow", "incoming"]);
    assert!(run(&p, "ufw", &["status", "verbose"]).1.contains("Default: allow (incoming)"));
    assert_ne!(std::fs::read(p.ufw_defaults()).expect("defaults"), before);
    assert_eq!(run(&p, "ufw", &["reload"]).0, 0);

    for bad in [&["enable"][..], &["disable"], &["allow", "22;reboot"], &["reset"], &["--force", "delete", "1"]] {
        assert_eq!(run(&p, "ufw", bad).0, 2, "{bad:?}");
    }
    let log = calls(&p);
    assert!(log.contains("ufw prepend deny proto tcp from 203.0.113.0/24"));
    assert!(log.contains("REFUSED ufw disable"));
}

#[test]
fn nft_shows_dockers_chains_and_sshd_reports_two_ports() {
    let (_d, p) = sim();
    let (code, out, _) = run(&p, "nft", &["-j", "list", "ruleset"]);
    assert_eq!(code, 0);
    assert!(out.contains("\"DOCKER-USER\""));
    let (code, _, err) = run(&p, "nft", &["list", "table", "inet", "crabeye_managed"]);
    assert_eq!(code, 1);
    assert!(err.contains("No such file or directory"));
    assert_eq!(run(&p, "nft", &["flush", "ruleset"]).0, 2);
    assert_eq!(run(&p, "nft", &["-f", "/etc/nftables.conf"]).0, 2, "only files under the simulated root");
    assert!(run(&p, "sshd", &["-T"]).1.starts_with("port 22\nport 2222\n"));
    assert_eq!(run(&p, "sshd", &["-D"]).0, 2);
}
