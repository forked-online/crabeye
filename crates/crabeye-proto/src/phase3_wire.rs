//! Phase 3 wire-shape and round-trip tests for the protocol additions
//! (kept out of `protocol.rs` so the Phase 2 file stays small to rebase).

use crate::capabilities::{ModuleState, NodeCapabilities};
use crate::exposure::{ExposureClass, ExposureEntry, ExposureSubject};
use crate::fail2ban::{
    BanTimeSource, BannedIp, Fail2banJail, Fail2banSnapshot, JailName, WhitelistEntry,
    WhitelistScope,
};
use crate::firewall::{
    ChangeId, FirewallBackend, FirewallChange, FirewallChangeOutcome, FirewallChangeResolution,
    FirewallPolicy, FirewallRuleSpec, FirewallStatus, PendingFirewallChange, PortRange, RuleAction,
    RuleProto, FIREWALL_CONFIRM_TIMEOUT_MS,
};
use crate::process::Proto;
use crate::protocol::{
    decode, encode, ActionReport, ActionRequest, ActionResult, ActionStatus, AgentMessage,
    AuditEntry, HubMessage, UiServerMessage,
};
use crate::security::{Cidr, ProtectedIps, SecuritySnapshot};
use crate::streams::StreamTopic;
use crate::{MIN_PROTOCOL_PHASE2, MIN_PROTOCOL_PHASE3};

fn round_trip<T>(msg: T)
where
    T: serde::Serialize + for<'de> serde::Deserialize<'de> + PartialEq + std::fmt::Debug,
{
    let text = encode(&msg).expect("encode");
    let back: T = decode(&text).expect("decode");
    assert_eq!(back, msg, "round trip changed the frame: {text}");
}

fn jail() -> JailName {
    JailName::parse("sshd").expect("jail")
}

fn change_id() -> ChangeId {
    ChangeId::parse("0b1c3f9e-2a44-4c2e-9d6a-1f2e3d4c5b6a").expect("id")
}

fn add_443() -> FirewallChange {
    FirewallChange::AddRule {
        rule: FirewallRuleSpec {
            action: RuleAction::Allow,
            proto: RuleProto::Tcp,
            port: Some(PortRange::single(443).expect("port")),
            source: None,
            interface: None,
        },
    }
}

fn pending() -> PendingFirewallChange {
    PendingFirewallChange {
        change_id: change_id(),
        change: add_443(),
        backend: FirewallBackend::Ufw,
        applied_at_unix_ms: 1_766_620_800_000,
        deadline_unix_ms: 1_766_620_860_000,
        timeout_ms: FIREWALL_CONFIRM_TIMEOUT_MS,
        remaining_ms: 59_500,
    }
}

fn resolution(outcome: FirewallChangeOutcome) -> FirewallChangeResolution {
    FirewallChangeResolution {
        change_id: change_id(),
        change: add_443(),
        outcome,
        message: "no confirmation within 60 s; previous rules restored".into(),
        finished_at_ms: 1_766_620_860_100,
    }
}

fn security_actions() -> Vec<ActionRequest> {
    vec![
        ActionRequest::UnbanIp {
            jail: jail(),
            ip: "203.0.113.7".parse().expect("ip"),
        },
        ActionRequest::BanIp {
            jail: jail(),
            ip: "2001:db8::7".parse().expect("ip"),
        },
        ActionRequest::AddWhitelist {
            scope: WhitelistScope::Global,
            cidr: Cidr::parse("198.51.100.0/24").expect("cidr"),
        },
        ActionRequest::RemoveWhitelist {
            scope: WhitelistScope::Jail { jail: jail() },
            cidr: Cidr::parse("198.51.100.0/24").expect("cidr"),
        },
        ActionRequest::FirewallChange { change: add_443() },
        ActionRequest::FirewallChange {
            change: FirewallChange::SetDefaultIncoming {
                policy: FirewallPolicy::Deny,
            },
        },
        ActionRequest::ConfirmFirewallChange {
            change_id: change_id(),
        },
        ActionRequest::RollbackFirewallChange {
            change_id: change_id(),
        },
    ]
}

#[test]
fn security_action_wire_shapes() {
    let unban = &security_actions()[0];
    assert_eq!(
        encode(unban).expect("encode"),
        r#"{"kind":"UnbanIp","jail":"sshd","ip":"203.0.113.7"}"#
    );
    assert_eq!(
        encode(&security_actions()[2]).expect("encode"),
        r#"{"kind":"AddWhitelist","scope":{"kind":"Global"},"cidr":"198.51.100.0/24"}"#
    );
    assert_eq!(
        encode(&security_actions()[6]).expect("encode"),
        r#"{"kind":"ConfirmFirewallChange","change_id":"0b1c3f9e-2a44-4c2e-9d6a-1f2e3d4c5b6a"}"#
    );
    assert_eq!(
        encode(&security_actions()[4]).expect("encode"),
        r#"{"kind":"FirewallChange","change":{"op":"AddRule","rule":{"action":"allow","proto":"tcp","port":{"start":443,"end":443},"source":null,"interface":null}}}"#
    );
    for a in security_actions() {
        round_trip(a);
    }
}

#[test]
fn security_action_types_and_protocol_floor() {
    let labels: Vec<String> = security_actions().iter().map(|a| a.action_type()).collect();
    assert_eq!(
        labels,
        vec![
            "Fail2ban(unban)",
            "Fail2ban(ban)",
            "Fail2ban(whitelist-add)",
            "Fail2ban(whitelist-remove)",
            "Firewall(add-rule)",
            "Firewall(default-incoming)",
            "Firewall(confirm)",
            "Firewall(rollback)",
        ]
    );
    for a in security_actions() {
        assert_eq!(a.min_protocol(), MIN_PROTOCOL_PHASE3, "{a:?}");
        assert!(a.is_security());
    }
    let sig = ActionRequest::SignalProcess {
        pid: 5,
        start_time_ticks: 6,
        signal: crate::protocol::Signal::SigTerm,
    };
    assert_eq!(sig.min_protocol(), 1);
    assert!(!sig.is_security());
    let stack = ActionRequest::DockerStackRestart(crate::docker::DockerStackRestart {
        project: crate::docker::ComposeProjectName::parse("demo").expect("p"),
    });
    assert_eq!(stack.min_protocol(), MIN_PROTOCOL_PHASE2);
    assert_eq!(StreamTopic::Security.min_protocol(), MIN_PROTOCOL_PHASE3);
    assert_eq!(StreamTopic::Docker.min_protocol(), MIN_PROTOCOL_PHASE2);
    assert_eq!(
        encode(&StreamTopic::Security).expect("encode"),
        r#"{"kind":"Security"}"#
    );
}

#[test]
fn hostile_security_requests_do_not_decode() {
    for bad in [
        r#"{"kind":"BanIp","jail":"sshd; reboot","ip":"203.0.113.7"}"#,
        r#"{"kind":"BanIp","jail":"-c","ip":"203.0.113.7"}"#,
        r#"{"kind":"BanIp","jail":"sshd","ip":"203.0.113.7/32"}"#,
        r#"{"kind":"BanIp","jail":"sshd","ip":"evil.example"}"#,
        r#"{"kind":"UnbanIp","jail":"sshd","ip":"fe80::1%eth0"}"#,
        r#"{"kind":"AddWhitelist","scope":{"kind":"Global"},"cidr":"10.0.0.1/8"}"#,
        r#"{"kind":"AddWhitelist","scope":{"kind":"Jail","jail":"[DEFAULT]"},"cidr":"10.0.0.0/8"}"#,
        r#"{"kind":"AddWhitelist","scope":{"kind":"Everything"},"cidr":"10.0.0.0/8"}"#,
        r#"{"kind":"FirewallChange","change":{"op":"AddRule","rule":{"action":"allow","proto":"any","port":{"start":1,"end":65535}}}}"#,
        r#"{"kind":"FirewallChange","change":{"op":"Flush"}}"#,
        r#"{"kind":"FirewallChange","change":{"op":"AddRule","rule":{"action":"allow","proto":"tcp","interface":"eth0 -j ACCEPT"}}}"#,
        r#"{"kind":"ConfirmFirewallChange","change_id":"x/../../y"}"#,
        r#"{"kind":"RollbackFirewallChange","change_id":""}"#,
        r#"{"kind":"FirewallRaw","rules":"flush ruleset"}"#,
    ] {
        assert!(decode::<ActionRequest>(bad).is_err(), "{bad}");
    }
}

#[test]
fn rolled_back_status_is_snake_case() {
    assert_eq!(
        encode(&ActionStatus::RolledBack).expect("encode"),
        r#""rolled_back""#
    );
    assert_eq!(ActionStatus::RolledBack.as_str(), "rolled_back");
    assert_eq!(
        ActionStatus::parse("rolled_back"),
        Some(ActionStatus::RolledBack)
    );
    for s in [
        ActionStatus::Pending,
        ActionStatus::Succeeded,
        ActionStatus::Denied,
        ActionStatus::Failed,
        ActionStatus::RolledBack,
    ] {
        assert_eq!(ActionStatus::parse(s.as_str()), Some(s));
    }
}

#[test]
fn pending_verdict_and_resolution_reports() {
    let accepted = ActionResult {
        action_id: change_id().to_string(),
        status: ActionStatus::Pending,
        message: "applied; confirm connectivity within 60 s".into(),
        finished_at_ms: 1,
        report: Some(ActionReport::FirewallPending(pending())),
    };
    let text = encode(&accepted).expect("encode");
    assert!(
        text.contains(r#""report":{"kind":"FirewallPending","change_id":"#),
        "{text}"
    );
    round_trip(AgentMessage::ActionResult(accepted));
    let entry = AuditEntry {
        id: change_id().to_string(),
        created_at_ms: 1,
        finished_at_ms: Some(2),
        actor: "ui-token:demo-ui".into(),
        node_id: "n".into(),
        action_type: "Firewall(add-rule)".into(),
        target: ActionRequest::FirewallChange { change: add_443() },
        reason: "open https".into(),
        status: ActionStatus::RolledBack,
        result_message: Some("no confirmation within 60 s".into()),
        report: Some(ActionReport::FirewallResolution(resolution(
            FirewallChangeOutcome::RolledBackTimeout,
        ))),
    };
    let text = encode(&entry).expect("encode");
    assert!(text.contains(r#""status":"rolled_back""#), "{text}");
    assert!(
        text.contains(r#""outcome":"rolled_back_timeout""#),
        "{text}"
    );
    round_trip(UiServerMessage::Audit(entry));
}

#[test]
fn security_actions_travel_with_protected_ips() {
    let ban = HubMessage::ExecuteSecurityAction {
        action_id: "y".into(),
        request: security_actions()[1].clone(),
        protected_ips: ProtectedIps {
            hub: vec!["100.85.184.35".parse().expect("ip")],
            operators: vec!["198.51.100.20".parse().expect("ip")],
        },
    };
    let text = encode(&ban).expect("encode");
    assert_eq!(
        text,
        r#"{"type":"ExecuteSecurityAction","data":{"action_id":"y","request":{"kind":"BanIp","jail":"sshd","ip":"2001:db8::7"},"protected_ips":{"hub":["100.85.184.35"],"operators":["198.51.100.20"]}}}"#
    );
    round_trip(ban);
    round_trip(HubMessage::FirewallResolvedAck {
        change_id: change_id(),
    });
    // A Phase 2 agent cannot decode these frames, which is why the hub gates them.
    assert!(decode::<HubMessage>(r#"{"type":"ExecuteSecurityAction","data":{"action_id":"y","request":{"kind":"BanIp","jail":"sshd","ip":"203.0.113.7"}}}"#).is_err(), "protected_ips is required");
}

fn snapshot() -> SecuritySnapshot {
    SecuritySnapshot {
        ts_unix_ms: 1,
        helper: ModuleState::Available,
        helper_detail: None,
        fail2ban: Fail2banSnapshot {
            state: ModuleState::Available,
            detail: None,
            version: Some("1.0.2".into()),
            ban_times: BanTimeSource::Bips,
            jails: vec![Fail2banJail {
                name: jail(),
                currently_failed: 3,
                total_failed: 40,
                currently_banned: 1,
                total_banned: 9,
                bantime_secs: Some(600),
                findtime_secs: Some(600),
                maxretry: Some(5),
                banned: vec![BannedIp {
                    ip: "203.0.113.7".parse().expect("ip"),
                    banned_at_unix_ms: Some(1_766_620_800_000),
                    ban_secs: Some(600),
                    expires_at_unix_ms: Some(1_766_620_800_000 + 600_000),
                    remaining_secs: Some(412),
                    permanent: false,
                    ban_count: Some(2),
                    protected_reason: None,
                }],
                banned_truncated: 0,
                ignore_ips: vec!["127.0.0.1/8".into(), "::1".into()],
            }],
            jails_truncated: 0,
            whitelist: vec![WhitelistEntry {
                scope: WhitelistScope::Global,
                cidr: Cidr::parse("198.51.100.0/24").expect("cidr"),
            }],
        },
        firewall: FirewallStatus {
            pending: Some(pending()),
            ..FirewallStatus::unavailable(ModuleState::Available, "ok")
        },
        exposure: vec![ExposureEntry {
            subject: ExposureSubject::Process {
                pid: 812,
                start_time_ticks: 9,
                name: "sshd".into(),
            },
            proto: Proto::Tcp,
            bind_addr: "0.0.0.0".into(),
            port: 22,
            class: ExposureClass::InternetReachable,
            reason: "22/tcp: allowed from anywhere by 'allow 22/tcp'".into(),
            certain: true,
            rule_ids: vec!["ufw:1".into()],
        }],
        exposure_truncated: 0,
    }
}

#[test]
fn phase3_frames_round_trip() {
    round_trip(AgentMessage::SecuritySnapshot(Box::new(snapshot())));
    round_trip(AgentMessage::FirewallPending(pending()));
    round_trip(AgentMessage::FirewallResolved(resolution(
        FirewallChangeOutcome::Confirmed,
    )));
    round_trip(UiServerMessage::SecuritySnapshot {
        node_id: "n".into(),
        snapshot: snapshot(),
    });
    round_trip(UiServerMessage::FirewallPending {
        node_id: "n".into(),
        pending: pending(),
    });
    round_trip(UiServerMessage::FirewallResolved {
        node_id: "n".into(),
        resolution: resolution(FirewallChangeOutcome::RolledBackHubLost),
    });
    round_trip(AgentMessage::CapabilitiesChanged {
        capabilities: NodeCapabilities::phase3(
            NodeCapabilities::phase1(ModuleState::Available),
            ModuleState::Restricted,
            ModuleState::Restricted,
            ModuleState::Restricted,
        ),
    });
    let text = encode(&AgentMessage::FirewallPending(pending())).expect("encode");
    assert!(
        text.starts_with(r#"{"type":"FirewallPending","data":{"change_id":"#),
        "{text}"
    );
}

#[test]
fn phase2_agents_frames_still_decode() {
    // A Phase 2 agent's Hello has no sec_helper capability.
    let hello = r#"{"type":"Hello","data":{"agent_version":"0.1.0","protocol_version":2,"host_info":{"hostname":"h","os_name":"o","kernel":"k","arch":"x86_64","tailscale_ip":null,"cpu_count":1},"capabilities":{"processes":"Available","systemd_system":"Available","systemd_user":"Unavailable","docker":"Available","fail2ban":"Unavailable","firewall":"Unavailable","storage":"Unavailable"}}}"#;
    match decode::<AgentMessage>(hello).expect("decode") {
        AgentMessage::Hello { capabilities, .. } => {
            assert_eq!(capabilities.sec_helper_state(), ModuleState::Unavailable)
        }
        other => panic!("not a hello: {other:?}"),
    }
}
