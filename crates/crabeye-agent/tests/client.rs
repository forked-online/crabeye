//! M4 (agent side): config loading and reconnect backoff.

use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

use crabeye_agent::config::{load_config, parse_config, permission_warning};
use crabeye_agent::ws_client::backoff_delay;

#[test]
fn parses_minimal_config() {
    let c = parse_config("hub_url = \"ws://127.0.0.1:7474/ws/agent\"\ntoken = \"ce_agent_abc\"\n")
        .expect("config");
    assert_eq!(c.hub_url, "ws://127.0.0.1:7474/ws/agent");
    assert_eq!(c.token, "ce_agent_abc");
}

#[test]
fn rejects_bad_configs() {
    assert!(parse_config("token = \"x\"\n").is_err(), "hub_url required");
    assert!(
        parse_config("hub_url = \"ws://h/ws/agent\"\ntoken = \"\"\n").is_err(),
        "empty token"
    );
    assert!(
        parse_config("hub_url = \"http://h\"\ntoken = \"t\"\n").is_err(),
        "must be ws:// or wss://"
    );
    assert!(
        parse_config("hub_url = \"ws://h\"\ntoken = \"t\"\nshell = \"sh -c\"\n").is_err(),
        "unknown keys rejected"
    );
}

#[test]
fn permission_warning_only_for_loose_modes() {
    assert_eq!(permission_warning(0o600), None);
    assert_eq!(permission_warning(0o400), None);
    let w = permission_warning(0o644).expect("warn");
    assert!(w.contains("0644") && w.contains("0600"), "{w}");
    assert!(permission_warning(0o640).is_some());
}

#[test]
fn load_config_reports_loose_permissions() {
    let dir = tempfile::tempdir().expect("tmp");
    let path = dir.path().join("agent.toml");
    std::fs::write(
        &path,
        "hub_url = \"ws://127.0.0.1:1/ws/agent\"\ntoken = \"t\"\n",
    )
    .expect("write");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    let (_, warn) = load_config(&path).expect("load");
    assert!(warn.is_some());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let (cfg, warn) = load_config(&path).expect("load");
    assert!(warn.is_none());
    assert_eq!(cfg.token, "t");
    assert!(load_config(&dir.path().join("missing.toml")).is_err());
}

#[test]
fn backoff_grows_and_caps_with_jitter() {
    assert_eq!(backoff_delay(0, 0.5), Duration::from_secs(1));
    assert_eq!(backoff_delay(1, 0.5), Duration::from_secs(2));
    assert_eq!(backoff_delay(3, 0.5), Duration::from_secs(8));
    assert_eq!(backoff_delay(10, 0.5), Duration::from_secs(30));
    assert_eq!(
        backoff_delay(u32::MAX, 0.5),
        Duration::from_secs(30),
        "no overflow"
    );
    assert_eq!(backoff_delay(0, 0.0), Duration::from_millis(800));
    let hi = backoff_delay(10, 0.999_999);
    assert!(
        hi > Duration::from_secs(35) && hi <= Duration::from_secs(36),
        "{hi:?}"
    );
}
