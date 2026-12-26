//! The helper's boundary: request decoding, the test-config rules, the
//! unprivileged fallback and the environment every tool sees.

mod support;

use std::os::unix::fs::PermissionsExt;

use serde_json::json;
use support::*;

#[test]
fn unprivileged_without_test_config_is_restricted_but_still_probes() {
    let (code, resp) = run_helper(None, br#"{"v":1,"call":{"op":"Probe"}}"#, &[]);
    assert_eq!(code, 0, "{resp}");
    let r = ok_result(&resp);
    assert_eq!(r["kind"], "Probe");
    assert_eq!(r["privileged"], false);
    assert_eq!(r["test_mode"], false);
    assert_eq!(r["fail2ban"], "Restricted");
    assert_eq!(r["firewall"], "Restricted");
    assert!(r["fail2ban_detail"].as_str().unwrap_or_default().contains("not running as root"));

    for op in [json!({"op":"Fail2banStatus"}), json!({"op":"FirewallStatus"}), json!({"op":"FirewallPendingList"})] {
        let req = json!({"v":1,"call":op}).to_string();
        let (code, resp) = run_helper(None, req.as_bytes(), &[]);
        assert_eq!(code, 1);
        assert_eq!(error_kind(&resp), "restricted", "{op}");
    }
}

#[test]
fn hostile_requests_are_invalid() {
    let sb = Sandbox::new();
    let huge = format!(r#"{{"v":1,"call":{{"op":"Probe"}},"pad":"{}"}}"#, "a".repeat(70 * 1024));
    for bad in [
        huge.as_str(),
        r#"{"v":2,"call":{"op":"Probe"}}"#,
        r#"{"v":1,"call":{"op":"Probe"},"x":1}"#,
        r#"{"v":1,"call":{"op":"Shell","cmd":"id"}}"#,
        r#"{"v":1,"call":{"op":"Fail2banBan","jail":"sshd;id","ip":"1.2.3.4"}}"#,
        r#"{"v":1,"call":{"op":"FirewallConfirm","change_id":"../x"}}"#,
        "",
    ] {
        let (code, resp) = sb.run_raw(bad.as_bytes(), &[]);
        assert_eq!(code, 1, "{bad:.80}");
        assert_eq!(error_kind(&resp), "invalid", "{bad:.80}");
    }
    let (code, resp) = sb.run_raw(b"\xff\xfe", &[]);
    assert_eq!((code, error_kind(&resp)), (1, "invalid".to_string()));
    let (code, resp) = sb.run_raw(br#"{"v":1,"call":{"op":"Probe"}}"#, &["--run", "id"]);
    assert_eq!((code, error_kind(&resp)), (1, "invalid".to_string()));
}

fn invalid_config(sb: &Sandbox, cfg: serde_json::Value, needle: &str) {
    let path = sb.write_config(&cfg);
    let (code, resp) = run_helper(Some(&path), br#"{"v":1,"call":{"op":"Probe"}}"#, &[]);
    assert_eq!(code, 1, "{cfg}");
    assert_eq!(error_kind(&resp), "invalid", "{cfg}");
    assert!(error_message(&resp).contains(needle), "{cfg}: {resp}");
}

#[test]
fn test_config_paths_are_validated() {
    let mut sb = Sandbox::new();
    let tool = sb.fake("ufw", vec![]);
    invalid_config(&sb, json!({"root": "/"}), "must not be /");
    invalid_config(&sb, json!({"root": "relative/root"}), "absolute");
    invalid_config(&sb, json!({"root": format!("{}/../root", sb.root.display())}), "'..'");
    let link = sb.base.join("link");
    std::os::unix::fs::symlink(&sb.root, &link).expect("symlink");
    invalid_config(&sb, json!({"root": link}), "not canonical");
    invalid_config(&sb, json!({"root": "/usr"}), "owned by uid 0");
    invalid_config(&sb, json!({"root": sb.root, "ufw": "/usr/bin/true"}), "owned by uid 0");
    let plain = sb.base.join("not-exec");
    std::fs::write(&plain, "x").expect("write");
    std::fs::set_permissions(&plain, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    invalid_config(&sb, json!({"root": sb.root, "nft": plain}), "not executable");
    invalid_config(&sb, json!({"root": sb.root, "shell": "/bin/sh"}), "unknown field");
    invalid_config(&sb, json!({"root": sb.root, "ufw": sb.base.join("missing")}), "No such file");
    // A valid one is accepted.
    let ok = sb.write_config(&json!({"root": sb.root, "ufw": tool}));
    let (code, resp) = run_helper(Some(&ok), br#"{"v":1,"call":{"op":"Probe"}}"#, &[]);
    assert_eq!(code, 0, "{resp}");
    assert_eq!(resp["result"]["test_mode"], true);
    // A relative config path is refused.
    let (code, resp) = run_helper(
        Some(std::path::Path::new("helper-test.json")),
        br#"{"v":1,"call":{"op":"Probe"}}"#,
        &[],
    );
    assert_eq!((code, error_kind(&resp)), (1, "invalid".to_string()));
}

#[test]
fn tools_run_with_a_cleared_environment_and_fixed_path() {
    let mut sb = Sandbox::new();
    sb.fake("fail2ban_client", f2b_rules(&[("sshd", &[])], "v1.0.2"));
    let resp = sb.call(json!({"op":"Fail2banStatus"}));
    ok_result(&resp);
    let calls = sb.calls("fail2ban_client");
    assert!(!calls.is_empty());
    for c in calls {
        let mut keys: Vec<&String> = c.env.keys().collect();
        keys.sort();
        assert_eq!(keys, ["LC_ALL", "PATH"], "{:?}", c.args);
        assert_eq!(c.env["PATH"], "/usr/sbin:/usr/bin:/sbin:/bin");
        assert_eq!(c.env["LC_ALL"], "C");
    }
}

#[test]
fn probe_reports_modules_and_assume_privileged() {
    let mut sb = Sandbox::new();
    sb.assume_privileged = true;
    sb.fake("fail2ban_client", f2b_rules(&[("sshd", &[])], "v1.0.2"));
    sb.fake(
        "ufw",
        vec![rule(&["status", "verbose"], &ufw_status("deny")), rule(&["show", "added"], &show_added(&["allow 22/tcp"]))],
    );
    let resp = sb.call(json!({"op":"Probe"}));
    let r = ok_result(&resp);
    assert_eq!(r["privileged"], true);
    assert_eq!(r["test_mode"], true);
    assert_eq!(r["fail2ban"], "Available");
    assert_eq!(r["firewall"], "Available");
    assert_eq!(r["backend"], "Ufw");
}
