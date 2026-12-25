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

// ---- Showcase: configurable journalctl and a host identity override ---------

use std::path::PathBuf;

use crabeye_agent::config::HostInfoOverride;
use crabeye_agent::ws_client::AgentRuntime;

const BASE: &str = "hub_url = \"ws://127.0.0.1:7474/ws/agent\"\ntoken = \"t\"\n";

#[test]
fn journalctl_path_defaults_to_journalctl_on_path() {
    let c = parse_config(BASE).expect("config");
    assert_eq!(c.journalctl_path, PathBuf::from("journalctl"));
    assert_eq!(c.host_info_override, None);
}

#[test]
fn journalctl_path_accepts_absolute_paths_and_bare_names() {
    for ok in [
        "/usr/bin/journalctl",
        "/tmp/crabeye-demo.abc/sim/bin/journalctl",
        "journalctl",
        "journalctl-sim",
    ] {
        let c = parse_config(&format!("{BASE}journalctl_path = \"{ok}\"\n"))
            .unwrap_or_else(|e| panic!("{ok} should be accepted: {e}"));
        assert_eq!(c.journalctl_path, PathBuf::from(ok));
    }
}

#[test]
fn journalctl_path_rejects_relative_option_like_and_odd_values() {
    for bad in [
        "",
        "./journalctl",
        "bin/journalctl",
        "../journalctl",
        "-journalctl",
        "--help",
        "journal ctl",
        "journalctl;id",
        ".journalctl",
        "/usr/bin/journal\\nctl",
        "/usr/bin/journalctl\\u0000x",
    ] {
        let text = format!("{BASE}journalctl_path = \"{bad}\"\n");
        assert!(
            parse_config(&text).is_err(),
            "journalctl_path {bad:?} must be refused"
        );
    }
}

fn override_cfg(table: &str) -> String {
    format!("{BASE}[host_info_override]\n{table}")
}

#[test]
fn host_info_override_parses_and_validates() {
    let c = parse_config(&override_cfg(
        "hostname = \"vps-showcase\"\nos_name = \"Debian GNU/Linux 12 (bookworm)\"\nkernel = \"6.1.0-28-cloud-amd64\"\ntailscale_ip = \"100.88.12.34\"\n",
    ))
    .expect("config");
    assert_eq!(
        c.host_info_override,
        Some(HostInfoOverride {
            hostname: Some("vps-showcase".into()),
            os_name: Some("Debian GNU/Linux 12 (bookworm)".into()),
            kernel: Some("6.1.0-28-cloud-amd64".into()),
            tailscale_ip: Some("100.88.12.34".into()),
        })
    );
    // Partial overrides are fine; IPv6 Tailscale addresses too.
    let c = parse_config(&override_cfg("tailscale_ip = \"fd7a:115c:a1e0::1234\"\n")).expect("v6");
    assert_eq!(
        c.host_info_override.and_then(|o| o.tailscale_ip).as_deref(),
        Some("fd7a:115c:a1e0::1234")
    );
    for bad in [
        "tailscale_ip = \"192.168.1.20\"\n",
        "tailscale_ip = \"8.8.8.8\"\n",
        "tailscale_ip = \"not-an-ip\"\n",
        "hostname = \"\"\n",
        "hostname = \"bad host\"\n",
        "hostname = \"a;b\"\n",
        "os_name = \"line\\nbreak\"\n",
        "kernel = \"\"\n",
        "unknown = \"x\"\n",
    ] {
        assert!(
            parse_config(&override_cfg(bad)).is_err(),
            "{bad:?} must be refused"
        );
    }
    let long = "x".repeat(129);
    assert!(parse_config(&override_cfg(&format!("os_name = \"{long}\"\n"))).is_err());
}

#[test]
fn runtime_uses_the_configured_journalctl_and_host_override() {
    let mut cfg = parse_config(&override_cfg(
        "os_name = \"Debian GNU/Linux 12 (bookworm)\"\ntailscale_ip = \"100.88.12.34\"\n",
    ))
    .expect("config");
    cfg.journalctl_path = PathBuf::from("/opt/sim/bin/journalctl");
    let rt = AgentRuntime::for_config(&cfg);
    assert_eq!(rt.streams.journalctl, std::ffi::OsString::from("/opt/sim/bin/journalctl"));
    let real = rt.fs.host_info();
    let shown = rt.host_info();
    assert_eq!(shown.os_name, "Debian GNU/Linux 12 (bookworm)");
    assert_eq!(shown.tailscale_ip.as_deref(), Some("100.88.12.34"));
    // Fields without an override keep the probed values.
    assert_eq!(shown.kernel, real.kernel);
    assert_eq!(shown.hostname, real.hostname);
    assert_eq!(shown.cpu_count, real.cpu_count);
    // No override: identical to the probe.
    let plain = AgentRuntime::for_config(&parse_config(BASE).expect("config"));
    assert_eq!(plain.host_info().os_name, real.os_name);
    assert_eq!(plain.streams.journalctl, std::ffi::OsString::from("journalctl"));
}
