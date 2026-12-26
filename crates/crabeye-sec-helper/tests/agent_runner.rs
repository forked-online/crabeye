//! The agent's helper runner against the REAL helper binary (direct mode)
//! and a fake sudo, plus the dead-man's switch end to end: the agent's timer
//! rolls a real helper change back and the files come back byte for byte.

mod support;

use std::sync::Arc;
use std::time::Duration;

use crabeye_agent::security::helper::{CallError, HelperRunner, SecHelper, NOT_INSTALLED, NO_SUDO_RIGHTS};
use crabeye_agent::security::{ProbeStates, SecurityModule};
use crabeye_proto::sec_helper::{HelperOp, HelperResult};
use crabeye_proto::{ActionRequest, ActionStatus, FirewallChange, FirewallChangeOutcome, FirewallRuleSpec, ModuleState, PortRange, ProtectedIps, RuleAction, RuleProto};
use serde_json::json;
use support::*;

fn direct(sb: &Sandbox) -> HelperRunner {
    let cfg = sb.write_config(&sb.config_value());
    HelperRunner::direct(HELPER.into(), Some(cfg))
}

fn fake_sudo(sb: &mut Sandbox, rules: Vec<serde_json::Value>) -> HelperRunner {
    let sudo = sb.fake("sudo", rules);
    let mut r = HelperRunner::sudo("/usr/local/libexec/crabeye-sec-helper".into());
    r.program = sudo;
    r.requires = None;
    r
}

#[tokio::test]
async fn direct_mode_runs_the_real_helper() {
    let mut sb = Sandbox::new();
    sb.assume_privileged = true;
    sb.fake("fail2ban_client", f2b_rules(&[("sshd", &[])], "v1.0.2"));
    let p = direct(&sb).run(HelperOp::Probe).await.expect("probe");
    match p {
        HelperResult::Probe(p) => {
            assert!(p.privileged && p.test_mode);
            assert_eq!(p.fail2ban, ModuleState::Available);
        }
        other => panic!("{other:?}"),
    }
    // Unprivileged without a test config: Probe works and says Restricted;
    // everything else is Restricted.
    let r = HelperRunner::direct(HELPER.into(), None);
    let probe = r.run(HelperOp::Probe).await.map(|p| match p {
        HelperResult::Probe(p) => p,
        other => panic!("{other:?}"),
    });
    let states = ProbeStates::from_probe(probe);
    assert_eq!(states.helper, ModuleState::Restricted);
    assert!(matches!(r.run(HelperOp::Fail2banStatus { settings_for: vec![] }).await, Err(CallError::Restricted(m)) if m.contains("not running as root")));
}

#[tokio::test]
async fn sudo_refusals_map_to_restricted_and_unavailable() {
    let mut sb = Sandbox::new();
    let r = fake_sudo(&mut sb, vec![rule_exit(&["-n", "/usr/local/libexec/crabeye-sec-helper"], "", "sudo: a password is required\n", 1)]);
    assert_eq!(r.run(HelperOp::Probe).await, Err(CallError::Restricted(NO_SUDO_RIGHTS.into())));
    let calls = sb.calls("sudo");
    assert_eq!(calls[0].args, ["-n", "/usr/local/libexec/crabeye-sec-helper"], "exactly sudo -n <helper>, nothing after");
    let mut keys: Vec<&String> = calls[0].env.keys().collect();
    keys.sort();
    assert_eq!(keys, ["LC_ALL", "PATH"], "cleared environment");

    sb.script("sudo", vec![rule_exit(&["*", "*"], "", "sudo: /usr/local/libexec/crabeye-sec-helper: command not found\n", 1)]);
    assert_eq!(r.run(HelperOp::Probe).await, Err(CallError::Unavailable(NOT_INSTALLED.into())));

    sb.script("sudo", vec![rule(&["*", "*"], "this is not json")]);
    assert_eq!(r.run(HelperOp::Probe).await, Err(CallError::Restricted("helper did not answer".into())));

    sb.script("sudo", vec![json!({"args":["*","*"],"sleep_ms":3000,"stdout":"{}"})]);
    let mut slow = r.clone();
    slow.timeout = Duration::from_millis(300);
    assert!(matches!(slow.run(HelperOp::Probe).await, Err(CallError::Restricted(m)) if m.contains("did not answer within")));

    sb.script("sudo", vec![rule_exit(&["*", "*"], r#"{"status":"error","v":1,"error":{"kind":"restricted","message":"crabeye-sec-helper is not running as root"}}"#, "", 1)]);
    assert_eq!(r.run(HelperOp::Probe).await, Err(CallError::Restricted("crabeye-sec-helper is not running as root".into())));

    // A missing helper: sudo is never run.
    sb.clear_calls("sudo");
    let mut missing = r.clone();
    missing.requires = Some("/nonexistent/crabeye-sec-helper".into());
    assert_eq!(missing.run(HelperOp::Probe).await, Err(CallError::Unavailable(NOT_INSTALLED.into())));
    assert!(sb.calls("sudo").is_empty());
}

const USER_RULES: &str = "*filter\n### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in\nCOMMIT\n";

#[tokio::test]
async fn the_agents_timer_rolls_a_real_helper_change_back() {
    let mut sb = Sandbox::new();
    sb.assume_privileged = true;
    sb.fake("sshd", vec![rule(&["-T"], "port 22\n")]);
    let user = sb.path("/etc/ufw/user.rules");
    std::fs::write(&user, USER_RULES).expect("rules");
    let base = ["allow 22/tcp", "allow in on tailscale0"];
    sb.fake(
        "ufw",
        vec![
            rule(&["status", "verbose"], &ufw_status("deny")),
            in_state(rule(&["show", "added"], &show_added(&base)), "initial"),
            in_state(rule(&["show", "added"], &show_added(&[base[0], base[1], "allow proto tcp from any to any port 9443 comment 'crabeye:chg-e2e'"])), "added"),
            then(json!({"args":["allow","proto","tcp","from","any","to","any","port","9443","comment","crabeye:chg-e2e"],"stdout":"Rule added\n","write":[{"path":user,"content":"changed\n"}]}), "added"),
            then(rule(&["reload"], "Firewall reloaded\n"), "initial"),
        ],
    );
    let runner = direct(&sb);
    let sec = SecurityModule::new(Arc::new(runner.clone()), Duration::from_millis(1_500));
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    sec.deadman.attach(1, tx).await;
    let change = FirewallChange::AddRule {
        rule: FirewallRuleSpec {
            action: RuleAction::Allow,
            proto: RuleProto::Tcp,
            port: Some(PortRange::single(9443).expect("p")),
            source: None,
            interface: None,
        },
    };
    let v = sec.execute("chg-e2e", &ActionRequest::FirewallChange { change }, &ProtectedIps::default()).await;
    assert_eq!(v.status, ActionStatus::Pending, "{v:?}");
    assert_eq!(std::fs::read_to_string(&user).expect("rules"), "changed\n");

    // Deny SSH through the whole stack: refused before the helper changes anything.
    let deny = FirewallChange::AddRule {
        rule: FirewallRuleSpec { action: RuleAction::Deny, proto: RuleProto::Tcp, port: Some(PortRange::single(22).expect("p")), source: None, interface: None },
    };
    let v = sec.execute("chg-ssh", &ActionRequest::FirewallChange { change: deny }, &ProtectedIps::default()).await;
    assert_eq!(v.status, ActionStatus::Denied);

    tokio::time::sleep(Duration::from_millis(2_500)).await;
    let mut resolved = None;
    while let Ok(m) = rx.try_recv() {
        if let crabeye_proto::AgentMessage::FirewallResolved(r) = m {
            resolved = Some(r);
        }
    }
    let r = resolved.expect("a resolution");
    assert_eq!(r.outcome, FirewallChangeOutcome::RolledBackTimeout);
    assert_eq!(std::fs::read_to_string(&user).expect("rules"), USER_RULES, "byte-identical");
    // The helper keeps the resolution until the hub acks it.
    match runner.call(HelperOp::FirewallPendingList).await.expect("list") {
        HelperResult::PendingList { pending, resolved } => {
            assert!(pending.is_empty());
            assert_eq!(resolved.len(), 1);
        }
        other => panic!("{other:?}"),
    }
    sec.deadman.ack(&r.change_id).await;
    match runner.call(HelperOp::FirewallPendingList).await.expect("list") {
        HelperResult::PendingList { resolved, .. } => assert!(resolved.is_empty()),
        other => panic!("{other:?}"),
    }
}

/// Live processes whose command line contains `needle` or whose environment
/// names it.
fn leftovers(needle: &str) -> Vec<u32> {
    std::fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().to_string_lossy().parse::<u32>().ok())
        .filter(|pid| *pid != std::process::id())
        .filter(|pid| {
            let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
            if stat.rsplit(") ").next().is_some_and(|r| r.starts_with('Z')) {
                return false;
            }
            let has = |f: &str| {
                let b = std::fs::read(format!("/proc/{pid}/{f}")).unwrap_or_default();
                String::from_utf8_lossy(&b).contains(needle)
            };
            has("cmdline") || has("environ")
        })
        .collect()
}

#[tokio::test]
async fn a_helper_past_the_agents_timeout_is_terminated_with_its_tool_and_reaped() {
    // P3-M4: on a timeout the agent only dropped (SIGKILLed) sudo; the root
    // helper (and its tool) went on as orphans. Now the agent sends SIGTERM
    // (sudo relays it), the helper kills its tool and exits, and the agent
    // reaps it; SIGKILL only after a grace. The timeout message reads in ms.
    let mut sb = Sandbox::new();
    sb.assume_privileged = true;
    sb.deadline_ms = Some(120_000);
    let mut slow = rule(&["status"], &jail_list(&["sshd"]));
    slow["sleep_ms"] = json!(60_000);
    sb.fake("fail2ban_client", vec![rule(&["ping"], PONG), rule(&["--version"], "Fail2Ban v1.0.2\n"), slow]);
    let mut r = direct(&sb);
    r.timeout = Duration::from_millis(600);
    let started = std::time::Instant::now();
    let got = r.run(HelperOp::Fail2banStatus { settings_for: vec![] }).await;
    let took = started.elapsed();
    assert!(matches!(&got, Err(CallError::Restricted(m)) if m.contains("within 600 ms")), "{got:?}");
    assert!(took < Duration::from_millis(4_000), "{took:?}");
    let needle = sb.base.to_string_lossy().into_owned();
    let mut left = leftovers(&needle);
    for _ in 0..30 {
        if left.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        left = leftovers(&needle);
    }
    assert!(left.is_empty(), "no helper or tool left running: {left:?}");
}
