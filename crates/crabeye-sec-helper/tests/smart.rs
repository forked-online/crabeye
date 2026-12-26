//! P4-M3: the helper's `SmartRead` (exact smartctl argv, cleared env,
//! whole-disk check, missing tool, not root, deadline, output cap, no state
//! lock) and the `smart` probe fields. A scripted fake smartctl only.

mod support;

use std::time::{Duration, Instant};

use crabeye_proto::smart::fixtures;
use crabeye_proto::SmartDevice;
use crabeye_sec_helper::smart::{run_smartctl, NOT_A_WHOLE_DISK};
use serde_json::{json, Value};
use support::{ok_result, rule_exit, run_helper, Sandbox};

fn argv(dev: &str) -> Vec<&str> {
    vec!["--json=c", "-n", "standby", "-a", dev]
}

/// A privileged-looking sandbox with whole disks sda, sdb, nvme0n1 and an
/// odd `/sys/block/sdc` that has a `partition` file.
fn sandbox() -> Sandbox {
    let mut sb = Sandbox::new();
    sb.assume_privileged = true;
    for d in ["sys/block/sda", "sys/block/sdb", "sys/block/nvme0n1", "sys/block/sdc"] {
        std::fs::create_dir_all(sb.root.join(d)).expect("mkdir");
    }
    std::fs::write(sb.root.join("sys/block/sdc/partition"), "1\n").expect("partition");
    sb
}

fn with_smartctl(sb: &mut Sandbox) {
    sb.fake(
        "smartctl",
        vec![
            rule_exit(&argv("/dev/nvme0n1"), fixtures::NVME_WARNING, "", 64),
            rule_exit(&argv("/dev/sda"), fixtures::SATA_FAILING, "", 24),
            rule_exit(&argv("/dev/sdb"), fixtures::STANDBY, "", 2),
        ],
    );
}

fn smart_read(sb: &Sandbox, dev: &str) -> Value {
    sb.call(json!({ "op": "SmartRead", "device": dev }))
}

#[test]
fn smart_read_runs_the_exact_argv_with_a_cleared_environment() {
    let mut sb = sandbox();
    with_smartctl(&mut sb);
    let resp = smart_read(&sb, "/dev/nvme0n1");
    let r = ok_result(&resp);
    assert_eq!(r["kind"], "Smart");
    assert_eq!(r["device"], "nvme0n1");
    assert_eq!(r["state"], "Warning");
    assert_eq!(r["protocol"], "Nvme");
    assert_eq!(r["serial"], "22123A456789");
    assert_eq!(r["exit_status"], 64);
    assert_eq!(r["attributes"]["nvme_percentage_used"], 92);
    assert_eq!(r["attributes"]["nvme_media_errors"], 3);
    let calls = sb.calls("smartctl");
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].args, argv("/dev/nvme0n1"));
    let mut keys: Vec<&String> = calls[0].env.keys().collect();
    keys.sort();
    assert_eq!(keys, vec!["LC_ALL", "PATH"], "only PATH and LC_ALL reach smartctl");
    assert_eq!(calls[0].env["PATH"], "/usr/sbin:/usr/bin:/sbin:/bin");
    assert_eq!(calls[0].env["LC_ALL"], "C");
    // Raw output never leaves the helper.
    assert!(!resp.to_string().contains("json_format_version"));
    assert!(resp.to_string().len() < 4096);
}

#[test]
fn failing_and_sleeping_drives_are_classified_in_the_helper() {
    let mut sb = sandbox();
    with_smartctl(&mut sb);
    let r = smart_read(&sb, "/dev/sda");
    let h = ok_result(&r);
    assert_eq!(h["state"], "Failing");
    assert_eq!(h["smart_passed"], false);
    assert_eq!(h["attributes"]["reallocated_sectors"], 2896);
    assert_eq!(h["attributes"]["pending_sectors"], 44);
    let r = smart_read(&sb, "/dev/sdb");
    let h = ok_result(&r);
    assert_eq!(h["state"], "Standby");
    assert_eq!(h["exit_status"], 2);
    assert!(h["detail"].as_str().is_some_and(|d| d.contains("not woken")));
}

#[test]
fn partitions_and_nvme_controllers_are_refused_before_smartctl_runs() {
    let mut sb = sandbox();
    with_smartctl(&mut sb);
    for dev in ["/dev/sda1", "/dev/nvme0", "/dev/sdc", "/dev/sdz"] {
        let resp = smart_read(&sb, dev);
        assert_eq!(resp["status"], "error", "{dev}: {resp}");
        assert_eq!(resp["error"]["kind"], "invalid", "{dev}: {resp}");
        assert!(resp["error"]["message"].as_str().is_some_and(|m| m.contains(NOT_A_WHOLE_DISK)), "{dev}: {resp}");
    }
    assert!(sb.calls("smartctl").is_empty(), "smartctl never ran");
}

#[test]
fn hostile_device_values_never_decode() {
    let mut sb = sandbox();
    with_smartctl(&mut sb);
    for dev in ["/dev/sda; reboot", "/dev/mapper/root", "-a", "/dev/../dev/sda", "/dev/xvda", "/dev/sda\u{0}", "/dev/sdá"] {
        let resp = smart_read(&sb, dev);
        assert_eq!(resp["error"]["kind"], "invalid", "{dev:?}: {resp}");
    }
    let resp = sb.call(json!({ "op": "SmartRead", "device": "/dev/sda", "args": ["-s", "on"] }));
    assert_eq!(resp["error"]["kind"], "invalid");
    assert!(sb.calls("smartctl").is_empty());
}

#[test]
fn a_missing_smartctl_is_unavailable_with_the_package_hint() {
    let sb = sandbox();
    let resp = smart_read(&sb, "/dev/sda");
    assert_eq!(resp["error"]["kind"], "unavailable", "{resp}");
    assert!(resp["error"]["message"].as_str().is_some_and(|m| m.contains("smartmontools")));
    let p = sb.call(json!({ "op": "Probe" }));
    let p = ok_result(&p);
    assert_eq!(p["smart"], "Unavailable");
    assert!(p["smart_detail"].as_str().is_some_and(|m| m.contains("smartmontools")));
}

#[test]
fn the_probe_reports_smart_available_only_when_privileged_with_smartctl() {
    let mut sb = sandbox();
    with_smartctl(&mut sb);
    let p = sb.call(json!({ "op": "Probe" }));
    let p = ok_result(&p);
    assert_eq!(p["smart"], "Available", "{p}");
    assert!(p["smart_detail"].is_null());
    sb.assume_privileged = false;
    let p = sb.call(json!({ "op": "Probe" }));
    let p = ok_result(&p);
    assert_eq!(p["smart"], "Restricted", "{p}");
    assert!(p["smart_detail"].as_str().is_some_and(|m| m.contains("root")));
}

#[test]
fn not_root_without_a_test_config_is_restricted() {
    if nix::unistd::geteuid().is_root() {
        return;
    }
    let req = json!({ "v": 1, "call": { "op": "SmartRead", "device": "/dev/sda" } });
    let (code, resp) = run_helper(None, req.to_string().as_bytes(), &[]);
    assert_eq!(code, 1);
    assert_eq!(resp["error"]["kind"], "restricted", "{resp}");
    let req = json!({ "v": 1, "call": { "op": "Probe" } });
    let (_, resp) = run_helper(None, req.to_string().as_bytes(), &[]);
    assert_eq!(resp["result"]["smart"], "Restricted");
}

#[test]
fn a_hanging_smartctl_is_killed_at_the_deadline() {
    let mut sb = sandbox();
    let path = sb.fake(
        "smartctl",
        vec![json!({ "args": argv("/dev/sda"), "stdout": fixtures::SATA_HEALTHY, "sleep_ms": 5000 })],
    );
    let dev = SmartDevice::parse("/dev/sda").expect("dev");
    let started = Instant::now();
    let (code, out) = run_smartctl(&path, &dev, Duration::from_millis(300), 1024 * 1024).expect("ran");
    assert!(started.elapsed() < Duration::from_secs(3), "{:?}", started.elapsed());
    assert_eq!(code, -1);
    let h = crabeye_proto::smart_health_from_smartctl(&dev, &out, code, 1);
    assert_eq!(h.state, crabeye_proto::SmartState::Unavailable);
    // Nothing was printed before the kill: the contract words it as no JSON at exit -1.
    assert!(h.detail.as_deref().is_some_and(|d| d.contains("killed") || d.contains("exit status -1")), "{:?}", h.detail);
}

#[test]
fn output_past_the_cap_is_cut_and_reads_as_no_json() {
    let mut sb = sandbox();
    let huge = format!("{{\"pad\":\"{}\"}}", "x".repeat(2 * 1024 * 1024));
    let path = sb.fake("smartctl", vec![rule_exit(&argv("/dev/sda"), &huge, "", 0)]);
    let dev = SmartDevice::parse("/dev/sda").expect("dev");
    let (code, out) = run_smartctl(&path, &dev, Duration::from_secs(10), 1024 * 1024).expect("ran");
    assert_eq!(code, 0);
    assert!(out.len() <= 1024 * 1024);
    let resp = smart_read(&sb, "/dev/sda");
    let h = ok_result(&resp);
    assert_eq!(h["state"], "Unavailable");
    assert!(h["detail"].as_str().is_some_and(|d| d.contains("no JSON")), "{h}");
}

#[test]
fn a_smart_read_never_waits_for_the_state_lock() {
    let mut sb = sandbox();
    with_smartctl(&mut sb);
    let dir = sb.state_dir();
    std::fs::create_dir_all(&dir).expect("state dir");
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("lock"))
        .expect("lock file");
    lock.lock().expect("hold the state lock like a firewall apply");
    let started = Instant::now();
    let resp = smart_read(&sb, "/dev/nvme0n1");
    assert!(started.elapsed() < Duration::from_secs(3), "{:?}", started.elapsed());
    assert_eq!(ok_result(&resp)["state"], "Warning");
    drop(lock);
}
