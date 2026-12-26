//! Firewall: backend detection, UFW / nftables parsing, the exact argv of
//! every change, snapshot -> apply -> verify -> restore, confirm, rollback,
//! the pending list and the sweeper.

mod support;

use serde_json::{json, Value};
use support::*;

const NOW: i64 = 1_766_000_000_000;
const BASE: &[&str] = &[
    "allow 22/tcp",
    "allow 2222/tcp",
    "allow in on tailscale0",
    "allow 80,443/tcp",
    "allow from 10.0.0.0/8 to any port 5432 proto tcp comment 'crabeye:earlier'",
];
const USER_RULES: &str = "*filter\n### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in\nCOMMIT\n";
const USER6_RULES: &str = "*filter\n### tuple ### allow tcp 22 ::/0 any ::/0 in\nCOMMIT\n";

fn sshd(sb: &mut Sandbox) {
    sb.fake("sshd", vec![rule(&["-T"], "port 22\nport 2222\naddressfamily any\n")]);
}

/// UFW active, default deny, BASE rules; `extra` rules first (they win).
fn ufw_sandbox(extra: Vec<Value>) -> Sandbox {
    let mut sb = Sandbox::new();
    sb.now_ms = Some(NOW);
    sshd(&mut sb);
    std::fs::write(sb.path("/etc/ufw/user.rules"), USER_RULES).expect("user.rules");
    std::fs::write(sb.path("/etc/ufw/user6.rules"), USER6_RULES).expect("user6.rules");
    let mut rules = extra;
    rules.push(rule(&["status", "verbose"], &ufw_status("deny")));
    rules.push(in_state(rule(&["show", "added"], &show_added(BASE)), "initial"));
    rules.push(then(rule(&["reload"], "Firewall reloaded\n"), "initial"));
    sb.fake("ufw", rules);
    sb
}

fn apply(sb: &Sandbox, id: &str, change: Value) -> Value {
    sb.call(json!({
        "op":"FirewallApply","change_id":id,"change":change,
        "protected":{"hub":["100.85.184.35"],"operators":["198.51.100.20"]},
        "timeout_ms":60000
    }))
}

fn add(rule: Value) -> Value {
    json!({"op":"AddRule","rule":rule})
}

fn spec(action: &str, proto: &str, port: Option<(u16, u16)>, source: Option<&str>, iface: Option<&str>) -> Value {
    json!({
        "action":action,"proto":proto,
        "port":port.map(|(s,e)| json!({"start":s,"end":e})),
        "source":source,"interface":iface
    })
}

fn mutating_ufw_calls(sb: &Sandbox) -> Vec<Vec<String>> {
    sb.calls("ufw")
        .into_iter()
        .map(|c| c.args)
        .filter(|a| !matches!(a.first().map(String::as_str), Some("status" | "show")))
        .collect()
}

fn with_line(line: &str) -> String {
    let mut lines: Vec<&str> = BASE.to_vec();
    lines.push(line);
    show_added(&lines)
}

fn files(sb: &Sandbox) -> (String, String) {
    (
        std::fs::read_to_string(sb.path("/etc/ufw/user.rules")).expect("user.rules"),
        std::fs::read_to_string(sb.path("/etc/ufw/user6.rules")).expect("user6.rules"),
    )
}

#[test]
fn ufw_status_parses_rules_ids_managed_and_protected() {
    let mut sb = Sandbox::new();
    sshd(&mut sb);
    sb.fake(
        "ufw",
        vec![
            rule(&["status", "verbose"], &ufw_status("deny")),
            rule(
                &["show", "added"],
                &show_added(&[
                    "allow OpenSSH",
                    "allow 80,443/tcp",
                    "allow 22/tcp",
                    "allow in on tailscale0",
                    "allow from 10.0.0.0/8 to any port 5432 proto tcp comment 'crabeye:abc'",
                    "deny 6000:6007/tcp",
                    "allow from 2001:db8::/32 to any port 443 proto tcp",
                    "allow 22/tcp",
                    "allow out 53",
                    "limit proto tcp from any to any port 2222",
                ]),
            ),
        ],
    );
    let resp = sb.call(json!({"op":"FirewallStatus"}));
    let st = ok_result(&resp);
    assert_eq!(st["state"], "Available");
    assert_eq!(st["backend"], "Ufw");
    assert_eq!(st["active"], true);
    assert_eq!(st["default_incoming"], "deny");
    assert_eq!(st["ssh_ports"], json!([22, 2222]));
    assert_eq!(st["ssh_port_source"], "SshdT");
    assert_eq!(st["chains"], json!([{"id":"ufw","policy":"deny","managed":false}]));
    let rules = st["rules"].as_array().expect("rules");
    assert_eq!(rules.len(), 9, "the (v6) twin of allow 22/tcp folds: {rules:?}");
    let ids: Vec<&str> = rules.iter().map(|r| r["id"].as_str().expect("id")).collect();
    assert_eq!(ids, ["ufw:1", "ufw:2", "ufw:3", "ufw:4", "ufw:5", "ufw:6", "ufw:7", "ufw:8", "ufw:9"]);
    assert_eq!(rules[0]["spec"], Value::Null, "app profile");
    assert_eq!(rules[0]["raw"], "allow OpenSSH");
    assert_eq!(rules[1]["spec"], Value::Null, "multiport");
    assert_eq!(rules[2]["spec"], spec("allow", "tcp", Some((22, 22)), None, None));
    assert!(rules[2]["protected_reason"].as_str().unwrap_or_default().contains("SSH"));
    assert_eq!(rules[3]["spec"], spec("allow", "any", None, None, Some("tailscale0")));
    assert!(rules[3]["protected_reason"].as_str().unwrap_or_default().contains("tailnet"));
    assert_eq!(rules[4]["spec"], spec("allow", "tcp", Some((5432, 5432)), Some("10.0.0.0/8"), None));
    assert_eq!(rules[4]["managed"], true);
    assert_eq!(rules[4]["family"], "V4");
    assert_eq!(rules[5]["spec"], spec("deny", "tcp", Some((6000, 6007)), None, None));
    assert_eq!(rules[5]["managed"], false);
    assert_eq!(rules[6]["family"], "V6");
    assert_eq!(rules[7]["spec"], Value::Null, "outgoing rules are not modelled");
    assert_eq!(rules[8]["spec"], spec("limit", "tcp", Some((2222, 2222)), None, None));
    assert_eq!(st["unparsed_rules"], 3);
    assert_eq!(st["pending"], Value::Null);
}

#[test]
fn backend_detection_and_degraded_states() {
    // UFW inactive, nft present -> nftables (no input chains: no firewall).
    let mut sb = Sandbox::new();
    sb.fake("ufw", vec![rule(&["status", "verbose"], "Status: inactive\n")]);
    sb.fake("nft", vec![rule(&["-j", "list", "ruleset"], r#"{"nftables":[{"metainfo":{"version":"1.0.9"}}]}"#)]);
    let resp = sb.call(json!({"op":"FirewallStatus"}));
    let st = ok_result(&resp);
    assert_eq!(st["backend"], "Nftables");
    assert_eq!(st["active"], false);
    assert!(st["warnings"].as_array().expect("w").iter().any(|w| w == "no firewall filters incoming traffic"));
    assert_eq!(st["ssh_port_source"], "Default");
    assert_eq!(st["ssh_ports"], json!([22]));

    // Neither tool.
    let sb = Sandbox::new();
    let resp = sb.call(json!({"op":"FirewallStatus"}));
    let st = ok_result(&resp);
    assert_eq!(st["backend"], "None");
    assert_eq!(st["state"], "Unavailable");
    assert!(st["warnings"].as_array().expect("w").iter().any(|w| w == "no firewall filters incoming traffic"));
    let resp = apply(&sb, "chg-none", add(spec("allow", "tcp", Some((443, 443)), None, None)));
    assert_eq!(error_kind(&resp), "unavailable");

    // UFW refuses (not root), no nft -> Restricted.
    let mut sb = Sandbox::new();
    sb.fake("ufw", vec![rule_exit(&["status", "verbose"], "", "ERROR: You need to be root to run this script\n", 1)]);
    let resp = sb.call(json!({"op":"FirewallStatus"}));
    assert_eq!(ok_result(&resp)["state"], "Restricted");
    let resp = apply(&sb, "chg-r", add(spec("allow", "tcp", Some((443, 443)), None, None)));
    assert_eq!(error_kind(&resp), "restricted");

    // sshd -T unavailable: the config files decide.
    let sb = Sandbox::new();
    std::fs::write(sb.path("/etc/ssh/sshd_config"), "Include /etc/ssh/sshd_config.d/*.conf\nPort 22\n# Port 99\nMatch User x\n  Port 7777\n").expect("cfg");
    std::fs::create_dir_all(sb.path("/etc/ssh/sshd_config.d")).expect("dir");
    std::fs::write(sb.path("/etc/ssh/sshd_config.d/10-port.conf"), "ListenAddress [::]:2200\nListenAddress 0.0.0.0:2201\n").expect("dropin");
    let resp = sb.call(json!({"op":"FirewallStatus"}));
    let st = ok_result(&resp);
    assert_eq!(st["ssh_port_source"], "Config");
    assert_eq!(st["ssh_ports"], json!([22, 2200, 2201]));
}

#[test]
fn add_allow_then_confirm_keeps_the_change() {
    let sb = ufw_sandbox(vec![
        then(
            json!({
                "args":["allow","proto","tcp","from","any","to","any","port","8443","comment","crabeye:chg-allow"],
                "stdout":"Rule added\nRule added (v6)\n",
                "write":[{"path": "PLACEHOLDER", "content": "changed\n"}]
            }),
            "added",
        ),
        in_state(rule(&["show", "added"], &with_line("allow proto tcp from any to any port 8443 comment 'crabeye:chg-allow'")), "added"),
    ]);
    // The add rewrites user.rules like UFW does.
    let mut script: Value = serde_json::from_str(&std::fs::read_to_string(sb.bin.join("ufw.script.json")).expect("s")).expect("j");
    script["rules"][0]["write"][0]["path"] = json!(sb.path("/etc/ufw/user.rules"));
    std::fs::write(sb.bin.join("ufw.script.json"), script.to_string()).expect("w");

    let resp = apply(&sb, "chg-allow", add(spec("allow", "tcp", Some((8443, 8443)), None, None)));
    let r = ok_result(&resp);
    assert_eq!(r["kind"], "Applied", "{resp}");
    assert_eq!(r["change_id"], "chg-allow");
    assert_eq!(r["backend"], "Ufw");
    assert_eq!(r["applied_at_unix_ms"], NOW);
    assert_eq!(r["deadline_unix_ms"], NOW + 60_000);
    assert_eq!(r["timeout_ms"], 60_000);
    assert_eq!(r["remaining_ms"], 60_000);
    assert_eq!(
        mutating_ufw_calls(&sb),
        vec![vec!["allow", "proto", "tcp", "from", "any", "to", "any", "port", "8443", "comment", "crabeye:chg-allow"]]
    );
    let pending = sb.state_dir().join("pending/chg-allow");
    assert!(pending.join("record.json").is_file());
    assert_eq!(std::fs::read_to_string(pending.join("ufw-user.rules")).expect("snap"), USER_RULES);

    // The status shows the pending change; a second change is refused.
    let resp = sb.call(json!({"op":"FirewallStatus"}));
    assert_eq!(ok_result(&resp)["pending"]["change_id"], "chg-allow");
    let resp = apply(&sb, "chg-second", add(spec("allow", "tcp", Some((9000, 9000)), None, None)));
    assert_eq!(error_kind(&resp), "denied");
    assert!(error_message(&resp).contains("awaiting confirmation"));

    let resp = sb.call(json!({"op":"FirewallConfirm","change_id":"chg-allow"}));
    let r = ok_result(&resp);
    assert_eq!(r["kind"], "Resolved");
    assert_eq!(r["outcome"], "confirmed");
    assert!(!pending.exists(), "snapshot and record are gone after a confirm");
    assert_eq!(files(&sb).0, "changed\n", "the change is kept");

    let resp = sb.call(json!({"op":"FirewallPendingList"}));
    let r = ok_result(&resp);
    assert_eq!(r["pending"], json!([]));
    assert_eq!(r["resolved"][0]["change_id"], "chg-allow");
    let resp = sb.call(json!({"op":"FirewallAck","change_id":"chg-allow"}));
    ok_result(&resp);
    let resp = sb.call(json!({"op":"FirewallAck","change_id":"chg-allow"}));
    ok_result(&resp);
    let resp = sb.call(json!({"op":"FirewallPendingList"}));
    assert_eq!(ok_result(&resp)["resolved"], json!([]));
}

#[test]
fn deny_is_prepended_and_rollback_restores_files_byte_for_byte() {
    let mut sb = ufw_sandbox(vec![]);
    let user_rules = sb.path("/etc/ufw/user.rules");
    let mut rules = vec![
        then(
            json!({
                "args":["prepend","deny","proto","tcp","from","203.0.113.0/24","to","any","port","8080","comment","crabeye:chg-deny"],
                "stdout":"Rule inserted\n",
                "write":[{"path": user_rules, "content": "denied!\n"}]
            }),
            "added",
        ),
        in_state(rule(&["show", "added"], &with_line("deny proto tcp from 203.0.113.0/24 to any port 8080 comment 'crabeye:chg-deny'")), "added"),
    ];
    rules.push(rule(&["status", "verbose"], &ufw_status("deny")));
    rules.push(in_state(rule(&["show", "added"], &show_added(BASE)), "initial"));
    rules.push(then(rule(&["reload"], "Firewall reloaded\n"), "initial"));
    sb.fake("ufw", rules);
    let resp = apply(&sb, "chg-deny", add(spec("deny", "tcp", Some((8080, 8080)), Some("203.0.113.0/24"), None)));
    assert_eq!(ok_result(&resp)["kind"], "Applied", "{resp}");
    assert_eq!(files(&sb).0, "denied!\n");

    sb.now_ms = Some(NOW + 5_000);
    let resp = sb.call(json!({"op":"FirewallRollback","change_id":"chg-deny","cause":"operator"}));
    let r = ok_result(&resp);
    assert_eq!(r["outcome"], "rolled_back_by_operator");
    assert!(r["message"].as_str().unwrap_or_default().contains("previous rules restored"));
    assert_eq!(files(&sb), (USER_RULES.to_string(), USER6_RULES.to_string()), "byte-identical");
    assert_eq!(mutating_ufw_calls(&sb).last().cloned(), Some(vec!["reload".to_string()]));
    assert!(!sb.state_dir().join("pending/chg-deny").exists());
    // Confirm after the rollback: not_found, says it was resolved.
    let resp = sb.call(json!({"op":"FirewallConfirm","change_id":"chg-deny"}));
    assert_eq!(error_kind(&resp), "not_found");
    assert!(error_message(&resp).contains("already resolved"));
}

#[test]
fn delete_and_default_use_the_strict_argv() {
    let sb = ufw_sandbox(vec![
        then(
            rule(&["--force", "delete", "allow", "proto", "tcp", "from", "10.0.0.0/8", "to", "any", "port", "5432", "comment", "crabeye:earlier"], "Rule deleted\n"),
            "deleted",
        ),
        in_state(rule(&["show", "added"], &show_added(&BASE[..4])), "deleted"),
    ]);
    let resp = apply(
        &sb,
        "chg-del",
        json!({"op":"DeleteRule","rule_id":"ufw:5","rule":spec("allow","tcp",Some((5432,5432)),Some("10.0.0.0/8"),None)}),
    );
    assert_eq!(ok_result(&resp)["kind"], "Applied", "{resp}");
    assert_eq!(
        mutating_ufw_calls(&sb),
        vec![vec!["--force", "delete", "allow", "proto", "tcp", "from", "10.0.0.0/8", "to", "any", "port", "5432", "comment", "crabeye:earlier"]]
    );

    let mut sb = Sandbox::new();
    sb.now_ms = Some(NOW);
    sshd(&mut sb);
    sb.fake(
        "ufw",
        vec![
            then(rule(&["default", "deny", "incoming"], "Default incoming policy changed to 'deny'\n"), "deny"),
            in_state(rule(&["status", "verbose"], &ufw_status("deny")), "deny"),
            rule(&["status", "verbose"], &ufw_status("allow")),
            rule(&["show", "added"], &show_added(BASE)),
        ],
    );
    let resp = apply(&sb, "chg-default", json!({"op":"SetDefaultIncoming","policy":"deny"}));
    assert_eq!(ok_result(&resp)["kind"], "Applied", "{resp}");
    assert_eq!(mutating_ufw_calls(&sb), vec![vec!["default", "deny", "incoming"]]);
}

#[test]
fn lockout_changes_are_refused_before_any_change() {
    let sb = ufw_sandbox(vec![]);
    for (change, needle) in [
        (add(spec("deny", "tcp", Some((22, 22)), None, None)), "would deny SSH"),
        (add(spec("deny", "tcp", Some((2222, 2222)), Some("203.0.113.0/24"), None)), "would deny SSH"),
        (add(spec("reject", "tcp", Some((2000, 3000)), None, None)), "would deny SSH"),
        (add(spec("deny", "any", None, None, None)), "would deny SSH"),
        (add(spec("deny", "any", None, None, Some("tailscale0"))), "tailscale0"),
        (add(spec("deny", "any", None, None, Some("lo"))), "never deny traffic on lo"),
        (add(spec("deny", "udp", Some((53, 53)), Some("100.64.0.0/10"), None)), "protected source"),
        (add(spec("deny", "tcp", Some((8080, 8080)), Some("198.51.100.0/24"), None)), "operator"),
        (json!({"op":"DeleteRule","rule_id":"ufw:1","rule":spec("allow","tcp",Some((22,22)),None,None)}), "foreign rule"),
        (json!({"op":"DeleteRule","rule_id":"ufw:9","rule":spec("allow","tcp",Some((22,22)),None,None)}), "no longer exists"),
        (json!({"op":"DeleteRule","rule_id":"ufw:5","rule":spec("allow","tcp",Some((5433,5433)),Some("10.0.0.0/8"),None)}), "changed since"),
    ] {
        let resp = apply(&sb, "chg-x", change.clone());
        assert_eq!(error_kind(&resp), "denied", "{change}: {resp}");
        assert!(error_message(&resp).contains(needle), "{change}: {resp}");
    }
    assert!(mutating_ufw_calls(&sb).is_empty(), "{:?}", mutating_ufw_calls(&sb));
    let pending: Vec<_> = std::fs::read_dir(sb.state_dir().join("pending")).expect("dir").collect();
    assert!(pending.is_empty());
}

#[test]
fn a_failed_apply_is_restored_and_reported() {
    // The tool fails.
    let sb = ufw_sandbox(vec![rule_exit(&["allow", "proto", "tcp", "from", "any", "to", "any", "port", "8443", "comment", "crabeye:chg-fail"], "", "ERROR: Bad port\n", 1)]);
    let resp = apply(&sb, "chg-fail", add(spec("allow", "tcp", Some((8443, 8443)), None, None)));
    let r = ok_result(&resp);
    assert_eq!(r["kind"], "Resolved");
    assert_eq!(r["outcome"], "apply_failed");
    let msg = r["message"].as_str().unwrap_or_default();
    assert!(msg.contains("ERROR: Bad port") && msg.ends_with("previous rules restored"), "{msg}");
    assert!(!sb.state_dir().join("pending/chg-fail").exists());
    assert_eq!(files(&sb), (USER_RULES.to_string(), USER6_RULES.to_string()));

    // The tool says yes but the rule is not there afterwards.
    let sb = ufw_sandbox(vec![rule(&["allow", "proto", "tcp", "from", "any", "to", "any", "port", "8443", "comment", "crabeye:chg-ghost"], "Rule added\n")]);
    let resp = apply(&sb, "chg-ghost", add(spec("allow", "tcp", Some((8443, 8443)), None, None)));
    let r = ok_result(&resp);
    assert_eq!(r["outcome"], "apply_failed");
    assert!(r["message"].as_str().unwrap_or_default().contains("not visible"));
}

#[test]
fn a_failed_restore_keeps_the_record_for_the_sweeper() {
    let mut sb = ufw_sandbox(vec![
        rule_exit(&["allow", "proto", "tcp", "from", "any", "to", "any", "port", "8443", "comment", "crabeye:chg-stuck"], "", "ERROR: boom\n", 1),
        rule_exit(&["reload"], "", "ERROR: problem running iptables\n", 1),
    ]);
    let resp = apply(&sb, "chg-stuck", add(spec("allow", "tcp", Some((8443, 8443)), None, None)));
    let r = ok_result(&resp);
    assert_eq!(r["outcome"], "rollback_failed");
    assert!(r["message"].as_str().unwrap_or_default().contains("manual check needed"));
    // The snapshot and the record were written before the change and stay.
    let dir = sb.state_dir().join("pending/chg-stuck");
    assert!(dir.join("record.json").is_file());
    assert_eq!(std::fs::read_to_string(dir.join("ufw-user6.rules")).expect("snap"), USER6_RULES);
    let resp = sb.call(json!({"op":"FirewallRollback","change_id":"chg-stuck","cause":"timeout"}));
    assert_eq!(error_kind(&resp), "failed");
    assert!(error_message(&resp).starts_with("rollback failed"));

    // Later reloads work again; the sweeper restores it once the deadline passed.
    let mut rules = vec![rule(&["status", "verbose"], &ufw_status("deny"))];
    rules.push(rule(&["show", "added"], &show_added(BASE)));
    rules.push(rule(&["reload"], "Firewall reloaded\n"));
    sb.script("ufw", rules);
    sb.now_ms = Some(NOW + 60_000 + 1_000);
    let (code, resp) = sb.run_raw(b"", &["--sweep"]);
    assert_eq!(code, 0, "{resp}");
    assert!(dir.exists(), "still inside the 5 s grace: untouched");
    sb.now_ms = Some(NOW + 60_000 + 6_000);
    let (code, resp) = sb.run_raw(b"", &["--sweep"]);
    assert_eq!(code, 0, "{resp}");
    let r = ok_result(&resp);
    assert_eq!(r["pending"], json!([]));
    assert_eq!(r["resolved"][0]["outcome"], "rolled_back_by_sweeper");
    assert!(!dir.exists());
}

#[test]
fn confirm_after_the_deadline_expires_and_unknown_ids_are_not_found() {
    let sb_rules = vec![
        then(rule(&["allow", "proto", "udp", "from", "any", "to", "any", "port", "51820", "comment", "crabeye:chg-late"], "Rule added\n"), "added"),
        in_state(rule(&["show", "added"], &with_line("allow proto udp from any to any port 51820 comment 'crabeye:chg-late'")), "added"),
    ];
    let mut sb = ufw_sandbox(sb_rules);
    let resp = apply(&sb, "chg-late", add(spec("allow", "udp", Some((51820, 51820)), None, None)));
    assert_eq!(ok_result(&resp)["kind"], "Applied", "{resp}");

    // The pending list recomputes the time left from the (fixed) clock.
    sb.now_ms = Some(NOW + 45_000);
    let resp = sb.call(json!({"op":"FirewallPendingList"}));
    assert_eq!(ok_result(&resp)["pending"][0]["remaining_ms"], 15_000);
    // Within the 2 s grace a confirm still works... but not after it.
    sb.now_ms = Some(NOW + 62_500);
    let resp = sb.call(json!({"op":"FirewallConfirm","change_id":"chg-late"}));
    assert_eq!(error_kind(&resp), "expired");
    let resp = sb.call(json!({"op":"FirewallPendingList"}));
    assert_eq!(ok_result(&resp)["pending"][0]["remaining_ms"], 0);

    let resp = sb.call(json!({"op":"FirewallConfirm","change_id":"chg-never"}));
    assert_eq!(error_kind(&resp), "not_found");
    let resp = sb.call(json!({"op":"FirewallRollback","change_id":"chg-never","cause":"timeout"}));
    assert_eq!(error_kind(&resp), "not_found");
}

const NFT_FOREIGN: &str = r#"{"table":{"family":"inet","name":"filter","handle":1}},
{"chain":{"family":"inet","table":"filter","name":"input","handle":1,"type":"filter","hook":"input","prio":0,"policy":"accept"}},
{"rule":{"family":"inet","table":"filter","chain":"input","handle":4,"expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":8080}},{"drop":null}]}},
{"rule":{"family":"inet","table":"filter","chain":"input","handle":5,"expr":[{"match":{"op":"in","left":{"ct":{"key":"state"}},"right":["established","related"]}},{"accept":null}]}},
{"table":{"family":"ip","name":"filter","handle":2}},
{"chain":{"family":"ip","table":"filter","name":"DOCKER-USER","handle":3}}"#;

const NFT_MANAGED: &str = r#"{"table":{"family":"inet","name":"crabeye_managed","handle":9}},
{"chain":{"family":"inet","table":"crabeye_managed","name":"input","handle":1,"type":"filter","hook":"input","prio":-1,"policy":"accept"}},
{"rule":{"family":"inet","table":"crabeye_managed","chain":"input","handle":2,"comment":"crabeye-preamble","expr":[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"lo"}},{"accept":null}]}},
{"rule":{"family":"inet","table":"crabeye_managed","chain":"input","handle":8,"comment":"crabeye:chg-nft","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":8443}},{"accept":null}]}}"#;

fn ruleset(parts: &[&str]) -> String {
    let mut s = String::from(r#"{"nftables":[{"metainfo":{"version":"1.0.9","json_schema_version":1}}"#);
    for p in parts {
        s.push(',');
        s.push_str(p);
    }
    s.push_str("]}");
    s
}

#[test]
fn nftables_backend_writes_only_its_own_table() {
    let mut sb = Sandbox::new();
    sb.now_ms = Some(NOW);
    sshd(&mut sb);
    let absent = "Error: No such file or directory\nlist table inet crabeye_managed\n";
    sb.fake(
        "nft",
        vec![
            in_state(rule(&["-j", "list", "ruleset"], &ruleset(&[NFT_FOREIGN])), "initial"),
            in_state(rule(&["-j", "list", "ruleset"], &ruleset(&[NFT_FOREIGN, NFT_MANAGED])), "applied"),
            in_state(rule_exit(&["list", "table", "inet", "crabeye_managed"], "", absent, 1), "initial"),
            in_state(rule(&["list", "table", "inet", "crabeye_managed"], "table inet crabeye_managed {}\n"), "applied"),
            rule(&["-c", "-f", "*"], ""),
            in_state(then(rule(&["-f", "*"], ""), "applied"), "initial"),
            in_state(then(rule(&["-f", "*"], ""), "initial"), "applied"),
        ],
    );
    let resp = sb.call(json!({"op":"FirewallStatus"}));
    let st = ok_result(&resp);
    assert_eq!(st["backend"], "Nftables");
    assert_eq!(st["active"], true);
    assert_eq!(st["default_incoming"], "allow");
    assert_eq!(st["docker_chains"], true);
    assert_eq!(st["nft_tables"], json!(["inet filter", "ip filter"]));
    assert_eq!(st["chains"], json!([{"id":"nft:inet:filter:input","policy":"allow","managed":false}]));
    assert_eq!(st["rules"][0]["id"], "nft:inet:filter:input:4");
    assert_eq!(st["rules"][0]["spec"], spec("deny", "tcp", Some((8080, 8080)), None, None));
    assert_eq!(st["rules"][1]["spec"], Value::Null);
    assert_eq!(st["unparsed_rules"], 1);

    // Foreign rules are never deleted.
    let resp = apply(&sb, "chg-f", json!({"op":"DeleteRule","rule_id":"nft:inet:filter:input:4","rule":spec("deny","tcp",Some((8080,8080)),None,None)}));
    assert_eq!(error_kind(&resp), "denied");

    let resp = apply(&sb, "chg-nft", add(spec("allow", "tcp", Some((8443, 8443)), None, None)));
    assert_eq!(ok_result(&resp)["kind"], "Applied", "{resp}");
    let calls = sb.calls("nft");
    let check = calls.iter().position(|c| c.args.first().map(String::as_str) == Some("-c")).expect("nft -c");
    let apply_call = calls.iter().position(|c| c.args.first().map(String::as_str) == Some("-f")).expect("nft -f");
    assert!(check < apply_call, "nft -c runs before nft -f");
    let path = sb.state_dir().join("pending/chg-nft/apply.nft");
    assert_eq!(calls[apply_call].args, vec!["-f".to_string(), path.display().to_string()]);
    let text = calls[apply_call].files[&path.display().to_string()].as_str().expect("file").to_string();
    assert!(text.starts_with("table inet crabeye_managed\ndelete table inet crabeye_managed\ntable inet crabeye_managed {\n"), "{text}");
    for line in [
        "type filter hook input priority filter - 1; policy accept;",
        "iifname \"lo\" accept comment \"crabeye-preamble\"",
        "ct state established,related accept comment \"crabeye-preamble\"",
        "iifname \"tailscale0\" accept comment \"crabeye-preamble\"",
        "ip saddr 100.64.0.0/10 accept comment \"crabeye-preamble\"",
        "ip6 saddr fd7a:115c:a1e0::/48 accept comment \"crabeye-preamble\"",
        "tcp dport { 22, 2222 } accept comment \"crabeye-preamble\"",
        "tcp dport 8443 accept comment \"crabeye:chg-nft\"",
    ] {
        assert!(text.contains(line), "{line} in {text}");
    }
    assert!(!text.contains("inet filter") && !text.contains("ip filter"), "other tables untouched");
    assert!(sb.state_dir().join("pending/chg-nft/nft-absent").exists(), "the table did not exist before");

    let resp = sb.call(json!({"op":"FirewallStatus"}));
    let st = ok_result(&resp);
    let managed: Vec<&Value> = st["rules"].as_array().expect("r").iter().filter(|r| r["chain"] == "nft:inet:crabeye_managed:input").collect();
    assert_eq!(managed.len(), 2);
    assert!(managed[0]["protected_reason"].as_str().unwrap_or_default().contains("preamble"));
    assert_eq!(managed[0]["managed"], false);
    assert_eq!(managed[1]["id"], "nft:inet:crabeye_managed:input:8");
    assert_eq!(managed[1]["managed"], true);

    // Rollback: the table did not exist, so the restore only deletes it.
    let resp = sb.call(json!({"op":"FirewallRollback","change_id":"chg-nft","cause":"hub_lost"}));
    assert_eq!(ok_result(&resp)["outcome"], "rolled_back_hub_lost", "{resp}");
    let calls = sb.calls("nft");
    let restore = calls.iter().rev().find(|c| c.args.first().map(String::as_str) == Some("-f")).expect("restore");
    let text = restore.files.values().next().and_then(Value::as_str).expect("restore file");
    assert_eq!(text, "table inet crabeye_managed\ndelete table inet crabeye_managed\n");
    for c in sb.calls("nft") {
        assert!(!c.args.iter().any(|a| a == "filter" || a == "flush" || a == "delete"), "{:?}", c.args);
    }
}

#[test]
fn a_default_policy_change_rolls_back_with_ufws_defaults_file() {
    let mut sb = Sandbox::new();
    sb.now_ms = Some(NOW);
    sshd(&mut sb);
    std::fs::create_dir_all(sb.path("/etc/default")).expect("dir");
    let defaults = sb.path("/etc/default/ufw");
    let original = "IPV6=yes\nDEFAULT_INPUT_POLICY=\"ACCEPT\"\nDEFAULT_OUTPUT_POLICY=\"ACCEPT\"\n";
    std::fs::write(&defaults, original).expect("defaults");
    std::fs::write(sb.path("/etc/ufw/user.rules"), USER_RULES).expect("user.rules");
    sb.fake(
        "ufw",
        vec![
            then(
                json!({"args":["default","deny","incoming"],"stdout":"Default incoming policy changed to 'deny'\n",
                       "write":[{"path": defaults, "content": "IPV6=yes\nDEFAULT_INPUT_POLICY=\"DROP\"\nDEFAULT_OUTPUT_POLICY=\"ACCEPT\"\n"}]}),
                "deny",
            ),
            in_state(rule(&["status", "verbose"], &ufw_status("deny")), "deny"),
            rule(&["status", "verbose"], &ufw_status("allow")),
            rule(&["show", "added"], &show_added(BASE)),
            then(rule(&["reload"], "Firewall reloaded\n"), "initial"),
        ],
    );
    let resp = apply(&sb, "chg-pol", json!({"op":"SetDefaultIncoming","policy":"deny"}));
    assert_eq!(ok_result(&resp)["kind"], "Applied", "{resp}");
    let resp = sb.call(json!({"op":"FirewallRollback","change_id":"chg-pol","cause":"timeout"}));
    assert_eq!(ok_result(&resp)["outcome"], "rolled_back_timeout", "{resp}");
    assert_eq!(std::fs::read_to_string(&defaults).expect("defaults"), original, "the default policy is restored too");
    let resp = sb.call(json!({"op":"FirewallStatus"}));
    assert_eq!(ok_result(&resp)["default_incoming"], "allow");
}

#[test]
fn a_failing_ufw_status_never_falls_back_to_nftables() {
    // P3R2-M3: only "ufw not installed" or "Status: inactive" may use nft; a
    // lock error or a refusal on a UFW host must not create inet crabeye_managed.
    let nft_ok = rule(&["-j", "list", "ruleset"], &ruleset(&[NFT_FOREIGN]));
    let lock = "ERROR: initcaps\n[Errno 2] iptables: Resource temporarily unavailable (xtables lock)\n";
    for (stderr, state) in [(lock, "Unavailable"), ("ERROR: You need to be root to run this script\n", "Restricted")] {
        let mut sb = Sandbox::new();
        sb.fake("ufw", vec![rule_exit(&["status", "verbose"], "", stderr, 1)]);
        sb.fake("nft", vec![nft_ok.clone(), rule(&["-c", "-f", "*"], ""), rule(&["-f", "*"], "")]);
        let resp = sb.call(json!({"op":"FirewallStatus"}));
        let st = ok_result(&resp);
        assert_eq!(st["state"], state, "{st}");
        assert_ne!(st["backend"], "Nftables", "{st}");
        assert!(st["detail"].as_str().unwrap_or_default().contains(stderr.lines().next().unwrap_or("?")), "{st}");
        let resp = apply(&sb, "chg-lock", add(spec("allow", "tcp", Some((443, 443)), None, None)));
        assert_eq!(error_kind(&resp), state.to_lowercase(), "{resp}");
        assert!(
            !sb.calls("nft").iter().any(|c| matches!(c.args.first().map(String::as_str), Some("-f" | "-c"))),
            "no nft change on a UFW host"
        );
    }
}

/// Two managed rules (handles 8, 9); real nft renumbers every handle when the
/// table is replaced, so after the apply the survivor has handle 8.
fn nft_two_rules(rule_a: &str, rule_b: &str) -> String {
    format!(
        r#"{{"table":{{"family":"inet","name":"crabeye_managed","handle":9}}}},
{{"chain":{{"family":"inet","table":"crabeye_managed","name":"input","handle":1,"type":"filter","hook":"input","prio":-1,"policy":"accept"}}}},
{{"rule":{{"family":"inet","table":"crabeye_managed","chain":"input","handle":2,"comment":"crabeye-preamble","expr":[{{"match":{{"op":"==","left":{{"meta":{{"key":"iifname"}}}},"right":"lo"}}}},{{"accept":null}}]}}}},
{rule_a},
{rule_b}"#
    )
}

fn nft_managed_rule(handle: u64, comment: &str, port: u16) -> String {
    format!(
        r#"{{"rule":{{"family":"inet","table":"crabeye_managed","chain":"input","handle":{handle},"comment":"{comment}","expr":[{{"match":{{"op":"==","left":{{"payload":{{"protocol":"tcp","field":"dport"}}}},"right":{port}}}}},{{"accept":null}}]}}}}"#
    )
}

#[test]
fn deleting_a_managed_nft_rule_is_verified_by_its_comment_not_its_handle() {
    // P3R2-M2: render_table recreates the table, so the handles renumber; the
    // survivor of the delete takes the deleted rule's old handle.
    let mut sb = Sandbox::new();
    sb.now_ms = Some(NOW);
    sb.fake("sshd", vec![rule(&["-T"], "port 22\n")]);
    let before = ruleset(&[&nft_two_rules(
        &nft_managed_rule(8, "crabeye:chg-a", 8443),
        &nft_managed_rule(9, "crabeye:chg-b", 9443),
    )]);
    let after = ruleset(&[&nft_two_rules(&nft_managed_rule(8, "crabeye:chg-b", 9443), "{\"metainfo\":{\"version\":\"1.0.9\"}}")]);
    sb.fake(
        "nft",
        vec![
            in_state(rule(&["-j", "list", "ruleset"], &before), "initial"),
            in_state(rule(&["-j", "list", "ruleset"], &after), "applied"),
            rule(&["list", "table", "inet", "crabeye_managed"], "table inet crabeye_managed {}\n"),
            rule(&["-c", "-f", "*"], ""),
            in_state(then(rule(&["-f", "*"], ""), "applied"), "initial"),
        ],
    );
    let resp = apply(
        &sb,
        "chg-del",
        json!({"op":"DeleteRule","rule_id":"nft:inet:crabeye_managed:input:8","rule":spec("allow","tcp",Some((8443,8443)),None,None)}),
    );
    assert_eq!(ok_result(&resp)["kind"], "Applied", "{resp}");
    let text = applied_table(&sb, "chg-del");
    assert!(text.contains("crabeye:chg-b") && !text.contains("crabeye:chg-a"), "{text}");
}

/// An nft sandbox with no managed table yet; `sshd_t` is `sshd -T`'s output.
fn nft_sandbox(sshd_t: &str) -> Sandbox {
    let mut sb = Sandbox::new();
    sb.now_ms = Some(NOW);
    sb.fake("sshd", vec![rule(&["-T"], sshd_t)]);
    let absent = "Error: No such file or directory\nlist table inet crabeye_managed\n";
    sb.fake(
        "nft",
        vec![
            in_state(rule(&["-j", "list", "ruleset"], &ruleset(&[NFT_FOREIGN])), "initial"),
            in_state(rule(&["-j", "list", "ruleset"], &ruleset(&[NFT_FOREIGN, NFT_MANAGED])), "applied"),
            in_state(rule_exit(&["list", "table", "inet", "crabeye_managed"], "", absent, 1), "initial"),
            in_state(rule(&["list", "table", "inet", "crabeye_managed"], "table inet crabeye_managed {}\n"), "applied"),
            rule(&["-c", "-f", "*"], ""),
            in_state(then(rule(&["-f", "*"], ""), "applied"), "initial"),
            in_state(then(rule(&["-f", "*"], ""), "initial"), "applied"),
        ],
    );
    sb
}

/// The text of the managed table the last `nft -f apply.nft` loaded.
fn applied_table(sb: &Sandbox, id: &str) -> String {
    let path = sb.state_dir().join(format!("pending/{id}/apply.nft")).display().to_string();
    sb.calls("nft")
        .into_iter()
        .rev()
        .find(|c| c.args == vec!["-f".to_string(), path.clone()])
        .and_then(|c| c.files.get(&path).and_then(Value::as_str).map(str::to_string))
        .expect("nft -f apply.nft")
}

#[test]
fn the_managed_table_keeps_neighbour_discovery_icmp_errors_and_dhcp_replies() {
    // P3-B4: a default-deny managed chain dropped IPv6 neighbour discovery
    // (the host stops answering NS within minutes: a delayed lockout the 60 s
    // switch cannot catch), ICMP errors and DHCP/DHCPv6 replies (the lease
    // renewal fails later). The preamble must accept them before any user rule.
    let sb = nft_sandbox("port 22\n");
    // (The fixture's managed table lists the comment crabeye:chg-nft.)
    let resp = apply(&sb, "chg-nft", add(spec("deny", "udp", Some((5000, 5000)), None, None)));
    assert_eq!(ok_result(&resp)["kind"], "Applied", "{resp}");
    let text = applied_table(&sb, "chg-nft");
    let preamble = [
        "icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255 accept comment \"crabeye-preamble\"",
        "icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept comment \"crabeye-preamble\"",
        "ip6 saddr fe80::/10 icmpv6 type { mld-listener-query, mld-listener-report, mld-listener-done, mld2-listener-report } accept comment \"crabeye-preamble\"",
        "icmp type { destination-unreachable, time-exceeded, parameter-problem } accept comment \"crabeye-preamble\"",
        "meta nfproto ipv4 udp sport 67 udp dport 68 accept comment \"crabeye-preamble\"",
        "ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept comment \"crabeye-preamble\"",
    ];
    let user = text.find("comment \"crabeye:chg-nft\"").expect("the user rule");
    for line in preamble {
        let at = text.find(line).unwrap_or_else(|| panic!("missing preamble line {line} in\n{text}"));
        assert!(at < user, "{line} must come before the user's rules");
    }
}

#[test]
fn ufw_changes_never_touch_before_rules() {
    // P3-B4, UFW side: UFW's before.rules / before6.rules accept ICMP, ND and
    // DHCP before the user rules. Crabeye must never write them: a default
    // deny, a rule and their rollbacks leave them byte-identical and no tool
    // call names them.
    let before = "*filter\n-A ufw-before-input -p icmp --icmp-type destination-unreachable -j ACCEPT\n-A ufw-before-input -p udp --sport 67 --dport 68 -j ACCEPT\nCOMMIT\n";
    let before6 = "*filter\n-A ufw6-before-input -p icmpv6 --icmpv6-type neighbor-solicitation -m hl --hl-eq 255 -j ACCEPT\nCOMMIT\n";
    let sb = ufw_sandbox(vec![
        json!({"args":["prepend","deny","proto","udp","from","any","to","any","port","5000","comment","crabeye:chg-b6"],"stdout":"Rule inserted\n","next":"added"}),
        in_state(rule(&["show", "added"], &with_line("deny proto udp from any to any port 5000 comment 'crabeye:chg-b6'")), "added"),
    ]);
    std::fs::write(sb.path("/etc/ufw/before.rules"), before).expect("before");
    std::fs::write(sb.path("/etc/ufw/before6.rules"), before6).expect("before6");
    let resp = apply(&sb, "chg-b6", add(spec("deny", "udp", Some((5000, 5000)), None, None)));
    assert_eq!(ok_result(&resp)["kind"], "Applied", "{resp}");
    let resp = sb.call(json!({"op":"FirewallRollback","change_id":"chg-b6","cause":"operator"}));
    assert_eq!(ok_result(&resp)["outcome"], "rolled_back_by_operator", "{resp}");
    assert_eq!(std::fs::read_to_string(sb.path("/etc/ufw/before.rules")).expect("before"), before);
    assert_eq!(std::fs::read_to_string(sb.path("/etc/ufw/before6.rules")).expect("before6"), before6);
    for c in sb.calls("ufw") {
        assert!(!c.args.iter().any(|a| a.contains("before")), "{:?}", c.args);
    }
    let snap = sb.state_dir().join("pending");
    assert!(!snap.join("chg-b6").exists(), "resolved: the pending directory is gone");
}

#[test]
fn ssh_ports_include_listenaddress_ports_and_ssh_socket() {
    // P3-M2: `sshd -T` prints `port 22` even when every ListenAddress names
    // its own port (`ListenAddress 0.0.0.0:2222`), so the helper protected
    // only 22 and let "deny 2222/tcp" through. Socket-activated sshd
    // (ssh.socket, ListenStream=) is protected too.
    let mut sb = Sandbox::new();
    sb.now_ms = Some(NOW);
    sb.fake("sshd", vec![rule(&["-T"], "port 22\naddressfamily any\nlistenaddress 0.0.0.0:2222\nlistenaddress [::]:2223\nlistenaddress 10.0.0.1\n")]);
    std::fs::create_dir_all(sb.path("/etc/systemd/system/ssh.socket.d")).expect("dir");
    std::fs::write(sb.path("/etc/systemd/system/ssh.socket.d/override.conf"), "[Socket]\nListenStream=\nListenStream=0.0.0.0:2200\nListenStream=[::]:2201\nListenStream=/run/ssh.sock\n").expect("socket");
    std::fs::create_dir_all(sb.path("/run/systemd/generator/ssh.socket.d")).expect("dir");
    std::fs::write(sb.path("/run/systemd/generator/ssh.socket.d/addresses.conf"), "[Socket]\nListenStream=2244\n").expect("generator");
    sb.fake("ufw", vec![rule(&["status", "verbose"], &ufw_status("allow")), rule(&["show", "added"], &show_added(&["allow 80/tcp"]))]);
    let resp = sb.call(json!({"op":"FirewallStatus"}));
    let st = ok_result(&resp);
    assert_eq!(st["ssh_port_source"], "SshdT");
    assert_eq!(st["ssh_ports"], json!([22, 2222, 2223, 2200, 2201, 2244]), "{st}");
    for port in [2222, 2223, 2200, 2244] {
        let resp = apply(&sb, &format!("chg-ssh{port}"), add(spec("deny", "tcp", Some((port, port)), None, None)));
        assert_eq!(error_kind(&resp), "denied", "deny {port}/tcp: {resp}");
    }
}

#[test]
fn the_agent_may_add_ssh_ports_but_never_remove_any() {
    // P3-M2: the agent sees sshd's listening sockets in /proc; it passes them
    // as extra SSH ports, which the helper adds to its own (guard and nft
    // preamble). Extra ports can only add protection.
    let sb = nft_sandbox("port 22\n");
    let call = |id: &str, change: Value, extra: Value| {
        sb.call(json!({
            "op":"FirewallApply","change_id":id,"change":change,
            "protected":{"hub":[],"operators":[]},
            "timeout_ms":60000,"extra_ssh_ports":extra
        }))
    };
    let resp = call("chg-x1", add(spec("deny", "tcp", Some((2299, 2299)), None, None)), json!([2299]));
    assert_eq!(error_kind(&resp), "denied", "{resp}");
    assert!(error_message(&resp).contains("2299"), "{resp}");
    let resp = call("chg-x2", add(spec("deny", "tcp", Some((22, 22)), None, None)), json!([]));
    assert_eq!(error_kind(&resp), "denied", "an empty list removes nothing: {resp}");
    let resp = call("chg-nft", add(spec("allow", "tcp", Some((8443, 8443)), None, None)), json!([2299]));
    assert_eq!(ok_result(&resp)["kind"], "Applied", "{resp}");
    let text = applied_table(&sb, "chg-nft");
    assert!(text.contains("tcp dport { 22, 2299 } accept comment \"crabeye-preamble\""), "{text}");
    let resp = call("chg-x4", add(spec("allow", "tcp", Some((8444, 8444)), None, None)), json!([0]));
    assert_eq!(error_kind(&resp), "invalid", "port 0 is refused: {resp}");
    let many: Vec<u16> = (3000..3040).collect();
    let resp = call("chg-x5", add(spec("allow", "tcp", Some((8445, 8445)), None, None)), json!(many));
    assert_eq!(error_kind(&resp), "invalid", "at most 16 extra ports: {resp}");
}

// ---- crash points, damaged state, the agent's sandbox (P3-M3, P3-B2) -------

/// UFW sandbox whose `allow 8443/tcp` rewrites user.rules (as ufw would).
fn ufw_8443() -> Sandbox {
    let mut sb = Sandbox::new();
    sb.now_ms = Some(NOW);
    sshd(&mut sb);
    let user = sb.path("/etc/ufw/user.rules");
    std::fs::write(&user, USER_RULES).expect("user.rules");
    std::fs::write(sb.path("/etc/ufw/user6.rules"), USER6_RULES).expect("user6.rules");
    sb.fake(
        "ufw",
        vec![
            json!({"args":["allow","proto","tcp","from","any","to","any","port","8443","comment","crabeye:chg-crash"],
                   "stdout":"Rule added\n","next":"a8443","write":[{"path": user, "content": "with 8443\n"}]}),
            rule(&["status", "verbose"], &ufw_status("deny")),
            in_state(rule(&["show", "added"], &with_line("allow 8443/tcp comment 'crabeye:chg-crash'")), "a8443"),
            rule(&["show", "added"], &show_added(BASE)),
            then(rule(&["reload"], "Firewall reloaded\n"), "initial"),
        ],
    );
    sb
}

fn pending_entries(sb: &Sandbox) -> Vec<String> {
    std::fs::read_dir(sb.state_dir().join("pending"))
        .map(|rd| rd.filter_map(Result::ok).map(|e| e.file_name().to_string_lossy().into_owned()).collect())
        .unwrap_or_default()
}

fn sweep_later(sb: &mut Sandbox) -> Value {
    sb.now_ms = Some(NOW + 600_000);
    let (code, resp) = sb.run_raw(b"", &["--sweep"]);
    assert_eq!(code, 0, "{resp}");
    resp
}

#[test]
fn every_crash_point_of_an_apply_ends_restored_by_the_next_run() {
    // P3-M3: the record was rewritten in place after the apply (File::create
    // truncates first), so a crash there left an empty record.json: the
    // applied change was invisible to the agent and the sweeper and stayed
    // for ever. Whatever step a crash (or a power loss) interrupts, the next
    // run must end with the previous rules and no pending directory.
    let applied_before = ["apply:record", "apply:changed", "apply:verified", "record2:write"];
    for step in ["apply:dir", "apply:snapshot", "record1:write", "apply:record", "apply:changed", "apply:verified", "record2:write"] {
        let mut sb = ufw_8443();
        sb.crash_at = Some(step.to_string());
        let (code, out) = sb.call_crashing(json!({
            "op":"FirewallApply","change_id":"chg-crash","change":add(spec("allow","tcp",Some((8443,8443)),None,None)),
            "protected":{"hub":[],"operators":[]},"timeout_ms":60000
        }));
        assert_eq!(code, 86, "{step}: the run crashed there ({out})");
        sb.crash_at = None;
        let resp = sweep_later(&mut sb);
        let r = ok_result(&resp);
        assert_eq!(r["pending"], json!([]), "{step}: {resp}");
        assert_eq!(files(&sb).0, USER_RULES, "{step}: the previous rules are back");
        assert!(pending_entries(&sb).is_empty(), "{step}: no pending directory is left: {:?}", pending_entries(&sb));
        if applied_before.contains(&step) {
            assert_eq!(r["resolved"][0]["change_id"], "chg-crash", "{step}: {resp}");
            assert_eq!(r["resolved"][0]["outcome"], "rolled_back_by_sweeper", "{step}: {resp}");
        }
    }
}

#[test]
fn every_crash_point_of_a_rollback_ends_restored_by_the_next_run() {
    for step in ["restore:files", "restore:reloaded", "rollback:resolved"] {
        let mut sb = ufw_8443();
        let resp = apply(&sb, "chg-crash", add(spec("allow", "tcp", Some((8443, 8443)), None, None)));
        assert_eq!(ok_result(&resp)["kind"], "Applied", "{resp}");
        sb.crash_at = Some(step.to_string());
        let (code, out) = sb.call_crashing(json!({"op":"FirewallRollback","change_id":"chg-crash","cause":"operator"}));
        assert_eq!(code, 86, "{step}: {out}");
        sb.crash_at = None;
        let resp = sweep_later(&mut sb);
        let r = ok_result(&resp);
        assert_eq!(r["pending"], json!([]), "{step}: {resp}");
        assert_eq!(files(&sb).0, USER_RULES, "{step}");
        assert!(pending_entries(&sb).is_empty(), "{step}: {:?}", pending_entries(&sb));
        assert_eq!(r["resolved"][0]["change_id"], "chg-crash", "{step}: {resp}");
    }
}

#[test]
fn an_unreadable_pending_record_is_pending_and_rolled_back_from_its_snapshot() {
    // P3-M3: an unreadable record was skipped (applied change invisible, never
    // rolled back). Fail closed: it is a pending change whose time is up, it
    // blocks new changes, and a rollback restores its snapshot.
    let sb = ufw_8443();
    let resp = apply(&sb, "chg-crash", add(spec("allow", "tcp", Some((8443, 8443)), None, None)));
    assert_eq!(ok_result(&resp)["kind"], "Applied", "{resp}");
    assert_eq!(files(&sb).0, "with 8443\n");
    std::fs::write(sb.state_dir().join("pending/chg-crash/record.json"), "{\"change_id\": \"chg-cr").expect("damage");
    let resp = sb.call(json!({"op":"FirewallPendingList"}));
    let r = ok_result(&resp);
    assert_eq!(r["pending"][0]["change_id"], "chg-crash", "{resp}");
    assert_eq!(r["pending"][0]["remaining_ms"], 0, "{resp}");
    assert_eq!(r["pending"][0]["backend"], "Ufw", "{resp}");
    let resp = sb.call(json!({"op":"FirewallStatus"}));
    assert_eq!(ok_result(&resp)["pending"]["change_id"], "chg-crash", "{resp}");
    let resp = apply(&sb, "chg-next", add(spec("allow", "tcp", Some((9443, 9443)), None, None)));
    assert_eq!(error_kind(&resp), "denied", "{resp}");
    assert!(error_message(&resp).contains("chg-crash"), "{resp}");
    let resp = sb.call(json!({"op":"FirewallConfirm","change_id":"chg-crash"}));
    assert_eq!(error_kind(&resp), "expired", "a damaged change is never kept: {resp}");
    let resp = sb.call(json!({"op":"FirewallRollback","change_id":"chg-crash","cause":"agent_restart"}));
    let r = ok_result(&resp);
    assert_eq!(r["outcome"], "rolled_back_agent_restart", "{resp}");
    assert!(r["message"].as_str().unwrap_or_default().contains("unreadable"), "{resp}");
    assert_eq!(files(&sb).0, USER_RULES);
    assert!(pending_entries(&sb).is_empty());
}

#[test]
fn a_lost_snapshot_file_is_never_taken_for_a_file_that_did_not_exist() {
    // A snapshot file that is missing used to mean "the file did not exist":
    // the restore deleted /etc/ufw/user6.rules. Only an explicit marker says
    // that; a lost file makes the rollback fail and keeps everything.
    let sb = ufw_8443();
    let resp = apply(&sb, "chg-crash", add(spec("allow", "tcp", Some((8443, 8443)), None, None)));
    assert_eq!(ok_result(&resp)["kind"], "Applied", "{resp}");
    std::fs::remove_file(sb.state_dir().join("pending/chg-crash/ufw-user6.rules")).expect("lose it");
    let resp = sb.call(json!({"op":"FirewallRollback","change_id":"chg-crash","cause":"operator"}));
    assert_eq!(error_kind(&resp), "failed", "{resp}");
    assert!(error_message(&resp).contains("snapshot"), "{resp}");
    assert_eq!(files(&sb).1, USER6_RULES, "user6.rules is never deleted");
    assert!(sb.state_dir().join("pending/chg-crash/record.json").is_file(), "the record stays for a manual check");
}

#[test]
fn restore_works_when_the_parent_directory_is_not_writable() {
    // P3-B2: in the agent's sandbox (ProtectSystem=strict) /etc/default is
    // read-only and only /etc/default/ufw is bind-mounted writable; the
    // restore made a temp file in /etc/default (EROFS), so every UFW rollback
    // failed and the change stayed. Simulated with a read-only directory.
    use std::os::unix::fs::PermissionsExt;
    let mut sb = Sandbox::new();
    sb.now_ms = Some(NOW);
    sshd(&mut sb);
    std::fs::create_dir_all(sb.path("/etc/default")).expect("dir");
    let defaults = sb.path("/etc/default/ufw");
    let original = "IPV6=yes\nDEFAULT_INPUT_POLICY=\"ACCEPT\"\nDEFAULT_OUTPUT_POLICY=\"ACCEPT\"\n";
    std::fs::write(&defaults, original).expect("defaults");
    std::fs::write(sb.path("/etc/ufw/user.rules"), USER_RULES).expect("user.rules");
    sb.fake(
        "ufw",
        vec![
            then(
                json!({"args":["default","deny","incoming"],"stdout":"Default incoming policy changed to 'deny'\n",
                       "write":[{"path": defaults, "content": "IPV6=yes\nDEFAULT_INPUT_POLICY=\"DROP\"\nDEFAULT_OUTPUT_POLICY=\"ACCEPT\"\n"}]}),
                "deny",
            ),
            in_state(rule(&["status", "verbose"], &ufw_status("deny")), "deny"),
            rule(&["status", "verbose"], &ufw_status("allow")),
            rule(&["show", "added"], &show_added(BASE)),
            then(rule(&["reload"], "Firewall reloaded\n"), "initial"),
        ],
    );
    let dir = sb.path("/etc/default");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).expect("ro dir");
    let resp = apply(&sb, "chg-ro", json!({"op":"SetDefaultIncoming","policy":"deny"}));
    let applied = ok_result(&resp)["kind"].clone();
    let resp2 = sb.call(json!({"op":"FirewallRollback","change_id":"chg-ro","cause":"timeout"}));
    let restored = std::fs::read_to_string(&defaults).expect("defaults");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).expect("rw again");
    assert_eq!(applied, "Applied", "{resp}");
    assert_eq!(ok_result(&resp2)["outcome"], "rolled_back_timeout", "{resp2}");
    assert_eq!(restored, original, "the default policy is restored in place");
}

#[test]
fn a_rollback_writes_only_the_files_that_changed() {
    // Unchanged files are left alone: a rule rollback needs no write access to
    // /etc/default/ufw at all (it is not even writable here).
    use std::os::unix::fs::PermissionsExt;
    let sb = ufw_8443();
    std::fs::create_dir_all(sb.path("/etc/default")).expect("dir");
    let defaults = sb.path("/etc/default/ufw");
    std::fs::write(&defaults, "DEFAULT_INPUT_POLICY=\"DROP\"\n").expect("defaults");
    std::fs::set_permissions(&defaults, std::fs::Permissions::from_mode(0o444)).expect("ro file");
    let dir = sb.path("/etc/default");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).expect("ro dir");
    let resp = apply(&sb, "chg-crash", add(spec("allow", "tcp", Some((8443, 8443)), None, None)));
    let resp2 = sb.call(json!({"op":"FirewallRollback","change_id":"chg-crash","cause":"operator"}));
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).expect("rw again");
    assert_eq!(ok_result(&resp)["kind"], "Applied", "{resp}");
    assert_eq!(ok_result(&resp2)["outcome"], "rolled_back_by_operator", "{resp2}");
    assert_eq!(files(&sb).0, USER_RULES);
}

#[test]
fn a_restore_that_does_not_bring_the_default_policy_back_fails() {
    // The restore checked UFW's rules but not the default policy it had
    // rewritten: a reload that kept "deny" passed as restored.
    let mut sb = Sandbox::new();
    sb.now_ms = Some(NOW);
    sshd(&mut sb);
    std::fs::create_dir_all(sb.path("/etc/default")).expect("dir");
    let defaults = sb.path("/etc/default/ufw");
    std::fs::write(&defaults, "DEFAULT_INPUT_POLICY=\"ACCEPT\"\n").expect("defaults");
    std::fs::write(sb.path("/etc/ufw/user.rules"), USER_RULES).expect("user.rules");
    sb.fake(
        "ufw",
        vec![
            then(
                json!({"args":["default","deny","incoming"],"stdout":"ok\n",
                       "write":[{"path": defaults, "content": "DEFAULT_INPUT_POLICY=\"DROP\"\n"}]}),
                "deny",
            ),
            // A broken reload: the live policy stays deny.
            rule(&["status", "verbose"], &ufw_status("deny")),
            rule(&["show", "added"], &show_added(BASE)),
            rule(&["reload"], "Firewall reloaded\n"),
        ],
    );
    let resp = sb.call(json!({
        "op":"FirewallApply","change_id":"chg-pol2","change":{"op":"SetDefaultIncoming","policy":"deny"},
        "protected":{"hub":[],"operators":[]},"timeout_ms":60000
    }));
    // The status says deny before and after; the verify of the apply passes.
    assert_eq!(ok_result(&resp)["kind"], "Applied", "{resp}");
    let resp = sb.call(json!({"op":"FirewallRollback","change_id":"chg-pol2","cause":"operator"}));
    assert_eq!(error_kind(&resp), "failed", "{resp}");
    assert!(error_message(&resp).contains("policy"), "{resp}");
}

#[test]
fn a_state_directory_others_can_write_is_refused() {
    // The helper restores snapshots from /var/lib/crabeye-sec as root: a
    // state directory another user can write (for instance one created by
    // StateDirectory= for the crabeye user) could hold forged snapshots.
    use std::os::unix::fs::PermissionsExt;
    let sb = ufw_8443();
    let state = sb.state_dir();
    std::fs::create_dir_all(&state).expect("state");
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o777)).expect("world-writable");
    let resp = apply(&sb, "chg-crash", add(spec("allow", "tcp", Some((8443, 8443)), None, None)));
    assert_eq!(error_kind(&resp), "failed", "{resp}");
    assert!(error_message(&resp).contains("state directory"), "{resp}");
    assert!(!error_message(&resp).contains("  "), "A-L5: no run of spaces in the message: {resp}");
    assert!(mutating_ufw_calls(&sb).is_empty(), "nothing changed");
    let (code, resp) = sb.run_raw(b"", &["--sweep"]);
    assert_eq!(code, 1, "{resp}");
    assert!(error_message(&resp).contains("state directory"), "{resp}");
}

#[test]
fn an_apply_never_starts_changing_without_time_left_to_restore() {
    // P3-B1 / P3-M4: an apply that would change the firewall after its own
    // deadline minus the restore reserve stops before the change, so a
    // failed change can always still be restored inside the run.
    let mut sb = ufw_8443();
    sb.deadline_ms = Some(3_000);
    let mut slow = rule(&["status", "verbose"], &ufw_status("deny"));
    slow["sleep_ms"] = json!(2_200);
    let user = sb.path("/etc/ufw/user.rules");
    sb.fake(
        "ufw",
        vec![
            json!({"args":["allow","proto","tcp","from","any","to","any","port","8443","comment","crabeye:chg-crash"],
                   "stdout":"Rule added\n","next":"a8443","write":[{"path": user, "content": "with 8443\n"}]}),
            slow,
            rule(&["show", "added"], &show_added(BASE)),
            then(rule(&["reload"], "Firewall reloaded\n"), "initial"),
        ],
    );
    let started = std::time::Instant::now();
    let resp = apply(&sb, "chg-crash", add(spec("allow", "tcp", Some((8443, 8443)), None, None)));
    assert!(started.elapsed() < std::time::Duration::from_millis(5_000));
    assert_eq!(error_kind(&resp), "failed", "{resp}");
    assert!(error_message(&resp).contains("time"), "{resp}");
    assert!(mutating_ufw_calls(&sb).is_empty(), "nothing changed: {:?}", mutating_ufw_calls(&sb));
    assert!(pending_entries(&sb).is_empty(), "{:?}", pending_entries(&sb));
    assert_eq!(files(&sb).0, USER_RULES);
}
