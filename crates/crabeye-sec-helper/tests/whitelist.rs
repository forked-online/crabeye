//! The managed whitelist file and its live apply.

mod support;

use serde_json::json;
use support::*;

const FILE: &str = "/etc/fail2ban/jail.d/99-crabeye-whitelist.local";

fn sandbox(version: &str) -> Sandbox {
    let mut sb = Sandbox::new();
    sb.fake("fail2ban_client", f2b_rules(&[("sshd", &[]), ("nginx-http-auth", &[])], version));
    sb
}

#[test]
fn add_writes_the_managed_file_and_applies_live() {
    let sb = sandbox("v1.0.2");
    assert!(!sb.path(FILE).exists());
    let resp = sb.call(json!({"op":"WhitelistAdd","scope":{"kind":"Global"},"cidr":"198.51.100.0/24"}));
    assert_eq!(ok_result(&resp)["kind"], "Done");
    let resp = sb.call(json!({"op":"WhitelistAdd","scope":{"kind":"Global"},"cidr":"203.0.113.7"}));
    ok_result(&resp);
    let resp = sb.call(json!({"op":"WhitelistAdd","scope":{"kind":"Jail","jail":"sshd"},"cidr":"192.0.2.0/24"}));
    ok_result(&resp);
    // Adding the same entry again is idempotent.
    let resp = sb.call(json!({"op":"WhitelistAdd","scope":{"kind":"Global"},"cidr":"198.51.100.0/24"}));
    ok_result(&resp);
    let text = std::fs::read_to_string(sb.path(FILE)).expect("file");
    assert_eq!(
        text,
        "# Managed by Crabeye (crabeye-sec-helper). Do not edit by hand: Crabeye rewrites this file.\n\
         # crabeye-whitelist-version: 1\n\
         \n[DEFAULT]\nignoreip = %(known/ignoreip)s 198.51.100.0/24 203.0.113.7/32\n\
         \n[sshd]\nignoreip = %(known/ignoreip)s 192.0.2.0/24\n"
    );
    let live = sb.calls_with("fail2ban_client", &["set"]);
    assert_eq!(
        live,
        vec![
            vec!["set", "sshd", "addignoreip", "198.51.100.0/24"],
            vec!["set", "nginx-http-auth", "addignoreip", "198.51.100.0/24"],
            vec!["set", "sshd", "addignoreip", "203.0.113.7/32"],
            vec!["set", "nginx-http-auth", "addignoreip", "203.0.113.7/32"],
            vec!["set", "sshd", "addignoreip", "192.0.2.0/24"],
            vec!["set", "sshd", "addignoreip", "198.51.100.0/24"],
            vec!["set", "nginx-http-auth", "addignoreip", "198.51.100.0/24"],
        ]
    );
    // The snapshot lists the managed entries.
    let snap = sb.call(json!({"op":"Fail2banStatus"}));
    assert_eq!(ok_result(&snap)["whitelist"].as_array().map(Vec::len), Some(3));

    // Remove.
    sb.clear_calls("fail2ban_client");
    let resp = sb.call(json!({"op":"WhitelistRemove","scope":{"kind":"Jail","jail":"sshd"},"cidr":"192.0.2.0/24"}));
    ok_result(&resp);
    assert_eq!(sb.calls_with("fail2ban_client", &["set"]), vec![vec!["set", "sshd", "delignoreip", "192.0.2.0/24"]]);
    assert!(!std::fs::read_to_string(sb.path(FILE)).expect("file").contains("[sshd]"));
    let resp = sb.call(json!({"op":"WhitelistRemove","scope":{"kind":"Jail","jail":"sshd"},"cidr":"192.0.2.0/24"}));
    assert_eq!(error_kind(&resp), "not_found");
    // Nothing but the managed file lives in jail.d.
    let names: Vec<String> = std::fs::read_dir(sb.path("/etc/fail2ban/jail.d"))
        .expect("dir")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, ["99-crabeye-whitelist.local"]);
}

#[test]
fn broad_or_protecting_entries_are_refused_without_calls() {
    let sb = sandbox("v1.0.2");
    for cidr in ["0.0.0.0/0", "::/0", "10.0.0.0/7", "2001:db8::/31"] {
        let resp = sb.call(json!({"op":"WhitelistAdd","scope":{"kind":"Global"},"cidr":cidr}));
        assert_eq!(error_kind(&resp), "denied", "{cidr}");
        assert!(error_message(&resp).contains("too broad"));
    }
    for (cidr, protected) in [
        ("100.64.0.0/10", json!({})),
        ("127.0.0.0/8", json!({})),
        ("fd7a:115c:a1e0::/48", json!({})),
        ("100.85.184.0/24", json!({"hub":["100.85.184.35"]})),
        ("198.51.100.0/24", json!({"operators":["198.51.100.20"]})),
    ] {
        let resp = sb.call(json!({"op":"WhitelistRemove","scope":{"kind":"Global"},"cidr":cidr,"protected":protected}));
        assert_eq!(error_kind(&resp), "denied", "{cidr}");
        assert!(error_message(&resp).contains("lock out"), "{resp}");
    }
    assert!(sb.calls("fail2ban_client").is_empty());
    // An unknown jail scope: failed, nothing written, no set call.
    let resp = sb.call(json!({"op":"WhitelistAdd","scope":{"kind":"Jail","jail":"recidive"},"cidr":"192.0.2.0/24"}));
    assert_eq!(error_kind(&resp), "failed");
    assert!(!sb.path(FILE).exists());
    assert!(sb.calls_with("fail2ban_client", &["set"]).is_empty());
}

#[test]
fn foreign_files_and_symlinks_are_left_alone() {
    let sb = sandbox("v1.0.2");
    std::fs::write(sb.path(FILE), "[DEFAULT]\nignoreip = 10.0.0.0/8\n").expect("write");
    let resp = sb.call(json!({"op":"WhitelistAdd","scope":{"kind":"Global"},"cidr":"192.0.2.0/24"}));
    assert_eq!(error_kind(&resp), "failed");
    assert!(error_message(&resp).contains("not Crabeye's"));
    assert_eq!(std::fs::read_to_string(sb.path(FILE)).expect("file"), "[DEFAULT]\nignoreip = 10.0.0.0/8\n");
    assert!(sb.calls_with("fail2ban_client", &["set"]).is_empty());

    std::fs::remove_file(sb.path(FILE)).expect("rm");
    let target = sb.base.join("elsewhere.local");
    std::fs::write(&target, "keep").expect("write");
    std::os::unix::fs::symlink(&target, sb.path(FILE)).expect("symlink");
    let resp = sb.call(json!({"op":"WhitelistAdd","scope":{"kind":"Global"},"cidr":"192.0.2.0/24"}));
    assert_eq!(error_kind(&resp), "failed");
    assert!(error_message(&resp).contains("symlink"));
    assert_eq!(std::fs::read_to_string(&target).expect("target"), "keep");
}

#[test]
fn a_failed_live_apply_keeps_the_saved_file() {
    let mut sb = Sandbox::new();
    let mut rules = vec![rule_exit(&["set", "nginx-http-auth", "addignoreip", "*"], "", "ERROR: jail is reloading\n", 255)];
    rules.extend(f2b_rules(&[("sshd", &[]), ("nginx-http-auth", &[])], "v1.0.2"));
    sb.fake("fail2ban_client", rules);
    let resp = sb.call(json!({"op":"WhitelistAdd","scope":{"kind":"Global"},"cidr":"192.0.2.0/24"}));
    assert_eq!(error_kind(&resp), "failed");
    assert!(error_message(&resp).starts_with("saved; live apply failed for jail nginx-http-auth"), "{resp}");
    assert!(std::fs::read_to_string(sb.path(FILE)).expect("file").contains("192.0.2.0/24"));
}

#[test]
fn fail2ban_0_9_cannot_extend_ignoreip() {
    let sb = sandbox("v0.9.6");
    let resp = sb.call(json!({"op":"WhitelistAdd","scope":{"kind":"Global"},"cidr":"192.0.2.0/24"}));
    assert_eq!(error_kind(&resp), "unavailable");
    assert!(error_message(&resp).contains("cannot extend ignoreip"));
    assert!(!sb.path(FILE).exists());
}
