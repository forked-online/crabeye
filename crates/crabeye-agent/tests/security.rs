//! P3-M3 agent: the dead-man's switch (mock timer), agent-side guards,
//! snapshots without a helper, config validation. The helper is a fake
//! behind the `SecHelper` seam; the real helper binary is driven by
//! `crates/crabeye-sec-helper/tests/agent_runner.rs`.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::mpsc;

use crabeye_agent::actions::BoxFuture;
use crabeye_agent::config::{parse_config, SecHelperMode};
use crabeye_agent::security::deadman::DeadMan;
use crabeye_agent::security::helper::{CallError, HelperRunner, SecHelper, NOT_INSTALLED};
use crabeye_agent::security::{ProbeStates, SecurityModule};
use crabeye_proto::fail2ban::{BanTimeSource, BannedIp, Fail2banJail, Fail2banSnapshot, JailName, WhitelistScope};
use crabeye_proto::sec_helper::{HelperError, HelperErrorKind, HelperOp, HelperProbe, HelperResult, RollbackCause};
use crabeye_proto::security::Cidr;
use crabeye_proto::{
    ActionReport, ActionRequest, ActionStatus, AgentMessage, CgroupOwner, ChangeId, Exposure,
    FirewallBackend, FirewallChange, FirewallChangeOutcome, FirewallChangeResolution,
    FirewallRuleSpec, FirewallStatus, ListeningPort, ModuleState, PendingFirewallChange,
    PortRange, ProcessInfo, ProtectedIps, Proto, RiskTier, RuleAction, RuleProto, SeccompMode,
    SocketVisibility,
};

type Answer = Box<dyn Fn(&HelperOp, usize) -> Option<Result<HelperResult, CallError>> + Send + Sync>;

/// A scripted helper: `answer` may override any op (by op and call number);
/// everything else gets a healthy default.
struct Fake {
    calls: Mutex<Vec<HelperOp>>,
    answer: Answer,
    confirm_delay: Duration,
    /// The records the default answers keep (P3R2-M1: the pending list and
    /// the status agree with what the default apply / confirm / rollback /
    /// ack did, as the real helper's do).
    records: Mutex<Records>,
}

#[derive(Default)]
struct Records {
    pending: Vec<PendingFirewallChange>,
    resolved: Vec<FirewallChangeResolution>,
}

fn outcome(cause: RollbackCause) -> FirewallChangeOutcome {
    match cause {
        RollbackCause::Timeout => FirewallChangeOutcome::RolledBackTimeout,
        RollbackCause::Operator => FirewallChangeOutcome::RolledBackByOperator,
        RollbackCause::HubLost => FirewallChangeOutcome::RolledBackHubLost,
        RollbackCause::AgentRestart => FirewallChangeOutcome::RolledBackAgentRestart,
    }
}

fn resolution(id: &ChangeId, o: FirewallChangeOutcome) -> FirewallChangeResolution {
    FirewallChangeResolution {
        change_id: id.clone(),
        change: allow(8443),
        outcome: o,
        message: format!("{o:?}"),
        finished_at_ms: 1,
    }
}

fn pending(id: &str, remaining_ms: u64, timeout_ms: u64) -> PendingFirewallChange {
    PendingFirewallChange {
        change_id: ChangeId::parse(id).expect("id"),
        change: allow(8443),
        backend: FirewallBackend::Ufw,
        applied_at_unix_ms: 1,
        deadline_unix_ms: 1 + i64::try_from(remaining_ms).expect("ms"),
        timeout_ms,
        remaining_ms,
    }
}

fn fw_status(ssh: &[u16]) -> FirewallStatus {
    let mut s = FirewallStatus::unavailable(ModuleState::Available, "");
    s.detail = None;
    s.backend = FirewallBackend::Ufw;
    s.active = true;
    s.ssh_ports = ssh.to_vec();
    s
}

fn default_answer(op: &HelperOp) -> Result<HelperResult, CallError> {
    Ok(match op {
        HelperOp::Probe => HelperResult::Probe(HelperProbe {
            helper_version: "t".into(),
            privileged: true,
            test_mode: true,
            fail2ban: ModuleState::Available,
            fail2ban_detail: None,
            firewall: ModuleState::Available,
            firewall_detail: None,
            backend: FirewallBackend::Ufw,
            smart: ModuleState::Unavailable,
            smart_detail: None,
        }),
        HelperOp::FirewallApply { change_id, timeout_ms, .. } => {
            HelperResult::Applied(pending(change_id.as_str(), *timeout_ms, *timeout_ms))
        }
        HelperOp::FirewallConfirm { change_id } => {
            HelperResult::Resolved(resolution(change_id, FirewallChangeOutcome::Confirmed))
        }
        HelperOp::FirewallRollback { change_id, cause } => HelperResult::Resolved(resolution(change_id, outcome(*cause))),
        HelperOp::FirewallPendingList => HelperResult::PendingList { pending: vec![], resolved: vec![] },
        HelperOp::FirewallStatus => HelperResult::Firewall(fw_status(&[22])),
        HelperOp::Fail2banStatus { .. } => HelperResult::Fail2ban(Fail2banSnapshot::unavailable(ModuleState::Available, "")),
        _ => HelperResult::Done { message: "done".into() },
    })
}

impl Fake {
    fn new() -> Arc<Self> {
        Self::with(Box::new(|_, _| None))
    }

    fn with(answer: Answer) -> Arc<Self> {
        Arc::new(Self {
            calls: Mutex::new(Vec::new()),
            answer,
            confirm_delay: Duration::ZERO,
            records: Mutex::new(Records::default()),
        })
    }

    /// The default answer, kept in the records like the real helper.
    fn default_with_records(&self, op: &HelperOp) -> Result<HelperResult, CallError> {
        let mut rec = self.records.lock().expect("lock");
        let ans = default_answer(op);
        match (op, &ans) {
            (HelperOp::FirewallApply { .. }, Ok(HelperResult::Applied(p))) => rec.pending.push(p.clone()),
            (HelperOp::FirewallConfirm { .. } | HelperOp::FirewallRollback { .. }, Ok(HelperResult::Resolved(r))) => {
                rec.pending.retain(|p| p.change_id != r.change_id);
                rec.resolved.retain(|x| x.change_id != r.change_id);
                rec.resolved.push(r.clone());
            }
            (HelperOp::FirewallAck { change_id }, _) => rec.resolved.retain(|r| &r.change_id != change_id),
            (HelperOp::FirewallPendingList, _) => {
                return Ok(HelperResult::PendingList { pending: rec.pending.clone(), resolved: rec.resolved.clone() })
            }
            (HelperOp::FirewallStatus, _) => {
                let mut s = fw_status(&[22]);
                s.pending = rec.pending.first().cloned();
                return Ok(HelperResult::Firewall(s));
            }
            _ => {}
        }
        ans
    }

    fn calls(&self) -> Vec<HelperOp> {
        self.calls.lock().expect("lock").clone()
    }

    fn count(&self, f: impl Fn(&HelperOp) -> bool) -> usize {
        self.calls().iter().filter(|o| f(o)).count()
    }
}

impl SecHelper for Fake {
    fn call<'a>(&'a self, op: HelperOp) -> BoxFuture<'a, Result<HelperResult, CallError>> {
        Box::pin(async move {
            let n = {
                let mut c = self.calls.lock().expect("lock");
                c.push(op.clone());
                c.len()
            };
            if matches!(op, HelperOp::FirewallConfirm { .. }) && !self.confirm_delay.is_zero() {
                tokio::time::sleep(self.confirm_delay).await;
            }
            (self.answer)(&op, n).unwrap_or_else(|| self.default_with_records(&op))
        })
    }
}

fn allow(port: u16) -> FirewallChange {
    FirewallChange::AddRule {
        rule: FirewallRuleSpec {
            action: RuleAction::Allow,
            proto: RuleProto::Tcp,
            port: Some(PortRange::single(port).expect("p")),
            source: None,
            interface: None,
        },
    }
}

fn deny(port: u16) -> FirewallChange {
    FirewallChange::AddRule {
        rule: FirewallRuleSpec {
            action: RuleAction::Deny,
            proto: RuleProto::Tcp,
            port: Some(PortRange::single(port).expect("p")),
            source: None,
            interface: None,
        },
    }
}

const ID: &str = "0b1c3f9e-2a44-4c2e-9d6a-1f2e3d4c5b6a";

fn id() -> ChangeId {
    ChangeId::parse(ID).expect("id")
}

fn deadman(fake: Arc<Fake>) -> Arc<DeadMan> {
    DeadMan::new(fake, Duration::from_secs(60), Arc::new(tokio::sync::Notify::new()))
}

fn drain(rx: &mut mpsc::UnboundedReceiver<AgentMessage>) -> Vec<AgentMessage> {
    let mut out = Vec::new();
    while let Ok(m) = rx.try_recv() {
        out.push(m);
    }
    out
}

fn resolutions(msgs: &[AgentMessage]) -> Vec<FirewallChangeResolution> {
    msgs.iter()
        .filter_map(|m| match m {
            AgentMessage::FirewallResolved(r) => Some(r.clone()),
            _ => None,
        })
        .collect()
}

fn pendings(msgs: &[AgentMessage]) -> Vec<PendingFirewallChange> {
    msgs.iter()
        .filter_map(|m| match m {
            AgentMessage::FirewallPending(p) => Some(p.clone()),
            _ => None,
        })
        .collect()
}

fn rollbacks(fake: &Fake) -> Vec<RollbackCause> {
    fake.calls()
        .into_iter()
        .filter_map(|o| match o {
            HelperOp::FirewallRollback { cause, .. } => Some(cause),
            _ => None,
        })
        .collect()
}

async fn settle() {
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
}

#[tokio::test(start_paused = true)]
async fn an_unconfirmed_change_rolls_back_at_the_deadline_with_countdown_resyncs() {
    let fake = Fake::new();
    let dm = deadman(fake.clone());
    let (tx, mut rx) = mpsc::unbounded_channel();
    dm.attach(1, tx).await;
    let v = dm.apply(ID, allow(8443), ProtectedIps::default()).await;
    assert_eq!(v.status, ActionStatus::Pending, "{v:?}");
    assert!(matches!(v.report, Some(ActionReport::FirewallPending(ref p)) if p.remaining_ms == 60_000));
    assert!(v.message.contains("60 s"));
    assert!(matches!(
        fake.calls()[0],
        HelperOp::FirewallApply { timeout_ms: 60_000, .. }
    ));
    let first = drain(&mut rx);
    assert_eq!(pendings(&first).len(), 1);

    tokio::time::sleep(Duration::from_millis(59_000)).await;
    settle().await;
    let mid = drain(&mut rx);
    let re = pendings(&mid);
    assert!(re.len() >= 10, "a resync every 5 s: {}", re.len());
    assert!(re.windows(2).all(|w| w[0].remaining_ms > w[1].remaining_ms), "draining");
    assert!(resolutions(&mid).is_empty());
    assert_eq!(dm.current().await.map(|p| p.remaining_ms), Some(1_000));

    tokio::time::sleep(Duration::from_millis(1_500)).await;
    settle().await;
    let end = drain(&mut rx);
    let r = resolutions(&end);
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].outcome, FirewallChangeOutcome::RolledBackTimeout);
    assert_eq!(rollbacks(&fake), vec![RollbackCause::Timeout]);
    assert!(dm.current().await.is_none());
    // No more countdown frames once resolved.
    tokio::time::sleep(Duration::from_secs(20)).await;
    settle().await;
    assert!(pendings(&drain(&mut rx)).is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_confirmed_change_stays_and_a_second_change_waits() {
    let fake = Fake::new();
    let dm = deadman(fake.clone());
    let (tx, mut rx) = mpsc::unbounded_channel();
    dm.attach(1, tx).await;
    assert_eq!(dm.apply(ID, allow(8443), ProtectedIps::default()).await.status, ActionStatus::Pending);
    // A second change while one is pending: denied without asking the helper.
    let v = dm.apply("other-change", allow(9443), ProtectedIps::default()).await;
    assert_eq!(v.status, ActionStatus::Denied);
    assert!(v.message.contains("awaiting confirmation"));
    assert_eq!(fake.count(|o| matches!(o, HelperOp::FirewallApply { .. })), 1);

    tokio::time::sleep(Duration::from_secs(10)).await;
    let v = dm.confirm(&id()).await;
    assert_eq!(v.status, ActionStatus::Succeeded, "{v:?}");
    let r = resolutions(&drain(&mut rx));
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].outcome, FirewallChangeOutcome::Confirmed);
    tokio::time::sleep(Duration::from_secs(120)).await;
    settle().await;
    assert!(rollbacks(&fake).is_empty(), "the timer is gone after a confirm");
    let again = dm.confirm(&id()).await;
    assert_eq!(again.status, ActionStatus::Succeeded);
    assert!(again.message.contains("already confirmed"));
}

#[tokio::test(start_paused = true)]
async fn rollback_now_restores_and_a_later_confirm_is_too_late() {
    let fake = Fake::new();
    let dm = deadman(fake.clone());
    let (tx, mut rx) = mpsc::unbounded_channel();
    dm.attach(1, tx).await;
    dm.apply(ID, allow(8443), ProtectedIps::default()).await;
    let v = dm.rollback(&id()).await;
    assert_eq!(v.status, ActionStatus::Succeeded, "{v:?}");
    assert_eq!(rollbacks(&fake), vec![RollbackCause::Operator]);
    assert_eq!(resolutions(&drain(&mut rx))[0].outcome, FirewallChangeOutcome::RolledBackByOperator);
    let late = dm.confirm(&id()).await;
    assert_eq!(late.status, ActionStatus::Failed);
    assert!(late.message.starts_with("too late: the change was already rolled back"), "{}", late.message);
    let unknown = dm.confirm(&ChangeId::parse("never-applied").expect("id")).await;
    assert_eq!(unknown.status, ActionStatus::Failed);
    assert!(unknown.message.contains("no pending firewall change"));
    assert_eq!(dm.rollback(&id()).await.status, ActionStatus::Failed);
}

#[tokio::test(start_paused = true)]
async fn a_confirm_after_the_helpers_deadline_rolls_back_and_says_too_late() {
    let fake = Fake::with(Box::new(|op, _| match op {
        HelperOp::FirewallConfirm { change_id } => Some(Err(CallError::Helper(HelperError {
            kind: HelperErrorKind::Expired,
            message: format!("too late: the confirmation deadline of change {change_id} has passed"),
        }))),
        _ => None,
    }));
    let dm = deadman(fake.clone());
    let (tx, mut rx) = mpsc::unbounded_channel();
    dm.attach(1, tx).await;
    dm.apply(ID, allow(8443), ProtectedIps::default()).await;
    let v = dm.confirm(&id()).await;
    assert_eq!(v.status, ActionStatus::Failed);
    assert!(v.message.starts_with("too late"));
    assert_eq!(rollbacks(&fake), vec![RollbackCause::Timeout]);
    assert_eq!(resolutions(&drain(&mut rx)).len(), 1);
}

#[tokio::test(start_paused = true)]
async fn losing_the_hub_rolls_back_at_once_and_the_resolution_waits_for_an_ack() {
    let fake = Fake::new();
    let dm = deadman(fake.clone());
    let (tx, mut rx) = mpsc::unbounded_channel();
    dm.attach(7, tx).await;
    dm.apply(ID, allow(8443), ProtectedIps::default()).await;
    drain(&mut rx);
    // Another session ending changes nothing.
    dm.detach(6).await;
    assert!(rollbacks(&fake).is_empty());
    dm.detach(7).await;
    assert_eq!(rollbacks(&fake), vec![RollbackCause::HubLost], "no waiting for the deadline");
    assert!(resolutions(&drain(&mut rx)).is_empty(), "the session is gone; nothing sent on it");

    // Every reconnect re-sends it until the hub acks.
    for session in [8, 9] {
        let (tx, mut rx) = mpsc::unbounded_channel();
        dm.attach(session, tx).await;
        let r = resolutions(&drain(&mut rx));
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].outcome, FirewallChangeOutcome::RolledBackHubLost);
    }
    dm.ack(&id()).await;
    assert_eq!(fake.count(|o| matches!(o, HelperOp::FirewallAck { .. })), 1);
    let (tx, mut rx) = mpsc::unbounded_channel();
    dm.attach(10, tx).await;
    assert!(resolutions(&drain(&mut rx)).is_empty());
}

#[tokio::test(start_paused = true)]
async fn an_agent_restart_rolls_back_expired_changes_and_resumes_capped_ones() {
    // Expired while the agent was down (or the helper died mid-apply).
    let fake = Fake::with(Box::new(|op, _| match op {
        HelperOp::FirewallPendingList => Some(Ok(HelperResult::PendingList {
            pending: vec![pending("expired-one", 0, 60_000)],
            resolved: vec![resolution(&ChangeId::parse("older").expect("id"), FirewallChangeOutcome::Confirmed)],
        })),
        _ => None,
    }));
    let dm = deadman(fake.clone());
    dm.recover().await;
    assert_eq!(rollbacks(&fake), vec![RollbackCause::AgentRestart]);
    let (tx, mut rx) = mpsc::unbounded_channel();
    dm.attach(1, tx).await;
    let r = resolutions(&drain(&mut rx));
    let ids: Vec<&str> = r.iter().map(|r| r.change_id.as_str()).collect();
    assert!(ids.contains(&"older") && ids.contains(&"expired-one"), "{ids:?}");

    // Time left, more than the configured window: capped; no session within 10 s -> rolled back.
    let fake = Fake::with(Box::new(|op, _| match op {
        HelperOp::FirewallPendingList => Some(Ok(HelperResult::PendingList {
            pending: vec![pending("resumed", 500_000, 600_000)],
            resolved: vec![],
        })),
        _ => None,
    }));
    let dm = deadman(fake.clone());
    dm.recover().await;
    assert_eq!(dm.current().await.map(|p| p.remaining_ms), Some(60_000), "capped by the agent's timeout");
    tokio::time::sleep(Duration::from_secs(11)).await;
    settle().await;
    assert_eq!(rollbacks(&fake), vec![RollbackCause::HubLost]);

    // With a session inside the grace it resumes and runs to its deadline.
    let fake = Fake::with(Box::new(|op, _| match op {
        HelperOp::FirewallPendingList => Some(Ok(HelperResult::PendingList {
            pending: vec![pending("resumed", 30_000, 60_000)],
            resolved: vec![],
        })),
        _ => None,
    }));
    let dm = deadman(fake.clone());
    dm.recover().await;
    let (tx, mut rx) = mpsc::unbounded_channel();
    dm.attach(1, tx).await;
    assert_eq!(pendings(&drain(&mut rx)).len(), 1, "the countdown goes out on attach");
    tokio::time::sleep(Duration::from_secs(29)).await;
    settle().await;
    assert!(rollbacks(&fake).is_empty());
    tokio::time::sleep(Duration::from_secs(2)).await;
    settle().await;
    assert_eq!(rollbacks(&fake), vec![RollbackCause::Timeout]);
}

#[tokio::test(start_paused = true)]
async fn confirm_and_deadline_racing_resolve_exactly_once() {
    let fake = Arc::new(Fake {
        calls: Mutex::new(Vec::new()),
        answer: Box::new(|_, _| None),
        confirm_delay: Duration::from_millis(300),
        records: Mutex::new(Records::default()),
    });
    let dm = deadman(fake.clone());
    let (tx, mut rx) = mpsc::unbounded_channel();
    dm.attach(1, tx).await;
    dm.apply(ID, allow(8443), ProtectedIps::default()).await;
    tokio::time::sleep(Duration::from_millis(59_900)).await;
    let dm2 = dm.clone();
    let confirm = tokio::spawn(async move { dm2.confirm(&id()).await });
    tokio::time::sleep(Duration::from_secs(5)).await;
    settle().await;
    let v = confirm.await.expect("join");
    let r = resolutions(&drain(&mut rx));
    assert_eq!(r.len(), 1, "exactly one resolution: {r:?}");
    assert_eq!(r[0].outcome, FirewallChangeOutcome::Confirmed, "the confirm took the lock first");
    assert_eq!(v.status, ActionStatus::Succeeded);
    assert!(rollbacks(&fake).is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_failing_rollback_is_retried_three_times_then_reported() {
    let fake = Fake::with(Box::new(|op, _| match op {
        HelperOp::FirewallRollback { .. } => Some(Err(CallError::Helper(HelperError {
            kind: HelperErrorKind::Failed,
            message: "rollback failed: ufw reload failed".into(),
        }))),
        _ => None,
    }));
    let dm = deadman(fake.clone());
    let (tx, mut rx) = mpsc::unbounded_channel();
    dm.attach(1, tx).await;
    dm.apply(ID, allow(8443), ProtectedIps::default()).await;
    let start = tokio::time::Instant::now();
    let v = dm.rollback(&id()).await;
    assert_eq!(v.status, ActionStatus::Failed);
    assert!(v.message.contains("manual check needed"));
    assert_eq!(rollbacks(&fake).len(), 4);
    assert!(start.elapsed() >= Duration::from_secs(7), "1 + 2 + 4 s between tries");
    let r = resolutions(&drain(&mut rx));
    assert_eq!(r[0].outcome, FirewallChangeOutcome::RollbackFailed);
    assert_eq!(r[0].outcome.status(), ActionStatus::Failed);
}

#[tokio::test(start_paused = true)]
async fn a_failed_apply_is_a_failed_verdict_with_its_resolution() {
    let fake = Fake::with(Box::new(|op, _| match op {
        HelperOp::FirewallApply { change_id, .. } => Some(Ok(HelperResult::Resolved(FirewallChangeResolution {
            change_id: change_id.clone(),
            change: allow(8443),
            outcome: FirewallChangeOutcome::ApplyFailed,
            message: "apply failed: ERROR: bad; previous rules restored".into(),
            finished_at_ms: 1,
        }))),
        _ => None,
    }));
    let dm = deadman(fake.clone());
    let v = dm.apply(ID, allow(8443), ProtectedIps::default()).await;
    assert_eq!(v.status, ActionStatus::Failed);
    assert!(v.message.contains("previous rules restored"));
    assert!(matches!(v.report, Some(ActionReport::FirewallResolution(ref r)) if r.outcome == FirewallChangeOutcome::ApplyFailed));
    assert!(dm.current().await.is_none());
    // Helper errors: denied stays denied, the rest fail.
    let fake = Fake::with(Box::new(|op, _| match op {
        HelperOp::FirewallApply { .. } => Some(Err(CallError::Restricted("helper did not answer".into()))),
        _ => None,
    }));
    let v = deadman(fake).apply(ID, allow(8443), ProtectedIps::default()).await;
    assert_eq!((v.status, v.message.as_str()), (ActionStatus::Failed, "helper did not answer"));
    // No answer at all (P3-B1): the helper's records decide; none here.
    let fake = Fake::with(Box::new(|op, _| match op {
        HelperOp::FirewallApply { .. } => Some(Err(CallError::NoAnswer("helper did not answer".into()))),
        _ => None,
    }));
    let v = deadman(fake).apply(ID, allow(8443), ProtectedIps::default()).await;
    assert_eq!(v.status, ActionStatus::Failed);
    assert!(v.message.starts_with("helper did not answer") && v.message.contains("nothing was applied"), "{v:?}");
}

fn hub_protected() -> ProtectedIps {
    ProtectedIps {
        hub: vec![],
        operators: vec!["198.51.100.20".parse().expect("ip")],
    }
}

#[tokio::test]
async fn agent_guards_refuse_before_the_helper_is_asked() {
    let fake = Fake::new();
    let sec = SecurityModule::new(fake.clone(), Duration::from_secs(60));
    sec.set_hub_ips(vec!["100.85.184.35".parse().expect("ip")]);
    let jail = JailName::parse("sshd").expect("jail");
    for ip in ["100.85.184.35", "::ffff:100.85.184.35", "198.51.100.20", "127.0.0.1", "100.64.0.1", "fd7a:115c:a1e0::9"] {
        let v = sec.execute(ID, &ActionRequest::BanIp { jail: jail.clone(), ip: ip.parse().expect("ip") }, &hub_protected()).await;
        assert_eq!(v.status, ActionStatus::Denied, "{ip}");
    }
    let v = sec
        .execute(ID, &ActionRequest::AddWhitelist { scope: WhitelistScope::Global, cidr: Cidr::parse("10.0.0.0/7").expect("c") }, &hub_protected())
        .await;
    assert_eq!(v.status, ActionStatus::Denied);
    let v = sec
        .execute(ID, &ActionRequest::RemoveWhitelist { scope: WhitelistScope::Global, cidr: Cidr::parse("198.51.100.0/24").expect("c") }, &hub_protected())
        .await;
    assert_eq!(v.status, ActionStatus::Denied);
    assert!(fake.calls().is_empty(), "no helper call for a refused action: {:?}", fake.calls());

    // The firewall guard reads a fresh status first; deny on SSH never reaches FirewallApply.
    for change in [deny(22), FirewallChange::AddRule { rule: FirewallRuleSpec { action: RuleAction::Deny, proto: RuleProto::Any, port: None, source: None, interface: Some(crabeye_proto::InterfaceName::parse("tailscale0").expect("i")) } }] {
        let v = sec.execute(ID, &ActionRequest::FirewallChange { change }, &hub_protected()).await;
        assert_eq!(v.status, ActionStatus::Denied, "{v:?}");
    }
    assert_eq!(fake.count(|o| matches!(o, HelperOp::FirewallApply { .. })), 0);

    // An allowed ban goes to the helper with the hub address the agent sees merged in.
    let v = sec.execute(ID, &ActionRequest::BanIp { jail, ip: "203.0.113.7".parse().expect("ip") }, &hub_protected()).await;
    assert_eq!(v.status, ActionStatus::Succeeded);
    match fake.calls().last() {
        Some(HelperOp::Fail2banBan { protected, .. }) => {
            assert_eq!(protected.hub, vec!["100.85.184.35".parse::<std::net::IpAddr>().expect("ip")]);
            assert_eq!(protected.operators, vec!["198.51.100.20".parse::<std::net::IpAddr>().expect("ip")]);
        }
        other => panic!("{other:?}"),
    }
    // A helper `denied` stays denied.
    let fake = Fake::with(Box::new(|op, _| match op {
        HelperOp::Fail2banUnban { .. } => Some(Err(CallError::Helper(HelperError { kind: HelperErrorKind::Denied, message: "no".into() }))),
        _ => None,
    }));
    let sec = SecurityModule::new(fake, Duration::from_secs(60));
    let v = sec.execute(ID, &ActionRequest::UnbanIp { jail: JailName::parse("sshd").expect("j"), ip: "203.0.113.7".parse().expect("ip") }, &ProtectedIps::default()).await;
    assert_eq!(v.status, ActionStatus::Denied);
}

fn process(name: &str, ports: &[(Proto, &str, u16)]) -> ProcessInfo {
    ProcessInfo {
        pid: 400,
        ppid: 1,
        start_time_ticks: 7,
        name: name.into(),
        cmdline: vec![],
        state: "S".into(),
        ruid: 0,
        euid: 0,
        rgid: 0,
        egid: 0,
        user: "root".into(),
        group: "root".into(),
        cgroup_owner: CgroupOwner::Other("/".into()),
        cpu_percent: 0.0,
        rss_bytes: 0,
        threads: 1,
        cap_eff_mask: 0,
        cap_prm_mask: 0,
        cap_eff: vec![],
        no_new_privs: false,
        seccomp: SeccompMode::Disabled,
        socket_visibility: SocketVisibility::Full,
        listening_ports: ports
            .iter()
            .map(|(proto, b, p)| ListeningPort { proto: *proto, bind_addr: (*b).into(), port: *p, exposure: Exposure::Public })
            .collect(),
        risk_tier: RiskTier::Root,
        protected: true,
    }
}

#[test]
fn sshd_listening_ports_count_as_ssh_ports() {
    let procs = vec![
        process("sshd", &[(Proto::Tcp, "0.0.0.0", 2200), (Proto::Tcp, "::", 2200), (Proto::Udp, "0.0.0.0", 9)]),
        process("nginx", &[(Proto::Tcp, "0.0.0.0", 80)]),
    ];
    assert_eq!(SecurityModule::sshd_ports(&procs), vec![2200]);
}

#[tokio::test]
async fn without_a_helper_the_snapshot_says_unavailable_and_nothing_is_spawned() {
    let runner = HelperRunner::sudo("/nonexistent/crabeye-sec-helper".into());
    assert_eq!(runner.run(HelperOp::Probe).await, Err(CallError::Unavailable(NOT_INSTALLED.into())));
    let sec = SecurityModule::new(Arc::new(runner), Duration::from_secs(60));
    let p = sec.probe().await;
    assert_eq!(
        (p.helper, p.fail2ban, p.firewall),
        (ModuleState::Unavailable, ModuleState::Unavailable, ModuleState::Unavailable)
    );
    let snap = sec.snapshot().await;
    assert_eq!(snap.helper, ModuleState::Unavailable);
    assert_eq!(snap.helper_detail.as_deref(), Some(NOT_INSTALLED));
    assert_eq!(snap.fail2ban.state, ModuleState::Unavailable);
    assert_eq!(snap.firewall.state, ModuleState::Unavailable);
    assert_eq!(snap.firewall.ssh_ports, vec![22]);
}

#[tokio::test]
async fn the_snapshot_flags_a_banned_hub_and_shows_the_pending_change() {
    let fake = Fake::with(Box::new(|op, _| match op {
        HelperOp::Fail2banStatus { .. } => Some(Ok(HelperResult::Fail2ban(Fail2banSnapshot {
            state: ModuleState::Available,
            detail: None,
            version: Some("Fail2Ban v1.0.2".into()),
            ban_times: BanTimeSource::Bips,
            jails: vec![Fail2banJail {
                name: JailName::parse("sshd").expect("j"),
                currently_failed: 0,
                total_failed: 0,
                currently_banned: 1,
                total_banned: 1,
                bantime_secs: Some(600),
                findtime_secs: None,
                maxretry: None,
                banned: vec![BannedIp {
                    ip: "203.0.113.250".parse().expect("ip"),
                    banned_at_unix_ms: None,
                    ban_secs: None,
                    expires_at_unix_ms: None,
                    remaining_secs: None,
                    permanent: false,
                    ban_count: None,
                    protected_reason: None,
                }],
                banned_truncated: 0,
                ignore_ips: vec![],
            }],
            jails_truncated: 0,
            whitelist: vec![],
        }))),
        _ => None,
    }));
    let sec = SecurityModule::new(fake, Duration::from_secs(60));
    sec.set_hub_ips(vec!["203.0.113.250".parse().expect("ip")]);
    let (tx, _rx) = mpsc::unbounded_channel();
    sec.deadman.attach(1, tx).await;
    sec.deadman.apply(ID, allow(8443), ProtectedIps::default()).await;
    let snap = sec.snapshot().await;
    assert_eq!(snap.helper, ModuleState::Available);
    assert!(snap.fail2ban.jails[0].banned[0].protected_reason.as_deref().unwrap_or_default().contains("hub"));
    assert_eq!(snap.firewall.pending.as_ref().map(|p| p.change_id.as_str()), Some(ID));
}

#[test]
fn probe_states_map_privilege_and_failures() {
    let mut p = match default_answer(&HelperOp::Probe) {
        Ok(HelperResult::Probe(p)) => p,
        _ => unreachable!(),
    };
    assert_eq!(ProbeStates::from_probe(Ok(p.clone())).helper, ModuleState::Available);
    p.privileged = false;
    p.fail2ban = ModuleState::Restricted;
    p.fail2ban_detail = Some("crabeye-sec-helper is not running as root".into());
    let s = ProbeStates::from_probe(Ok(p));
    assert_eq!((s.helper, s.fail2ban), (ModuleState::Restricted, ModuleState::Restricted));
    let s = ProbeStates::from_probe(Err(CallError::Restricted("no sudo rights".into())));
    assert_eq!((s.helper, s.firewall), (ModuleState::Restricted, ModuleState::Restricted));
    let s = ProbeStates::from_probe(Err(CallError::Unavailable(NOT_INSTALLED.into())));
    assert_eq!((s.helper, s.firewall), (ModuleState::Unavailable, ModuleState::Unavailable));
}

#[test]
fn sec_helper_config_is_validated() {
    let base = "hub_url = \"ws://100.85.184.35:7474/ws/agent\"\ntoken = \"t\"\n";
    let cfg = parse_config(base).expect("default");
    assert_eq!(cfg.sec_helper.mode, SecHelperMode::Sudo);
    assert_eq!(cfg.sec_helper.path, std::path::PathBuf::from("/usr/local/libexec/crabeye-sec-helper"));
    assert_eq!(cfg.sec_helper.firewall_confirm_timeout_ms, 60_000);
    let ok = format!("{base}[sec_helper]\nmode = \"direct\"\npath = \"/opt/x/crabeye-sec-helper\"\ntest_config = \"/tmp/sim/helper.json\"\nfirewall_confirm_timeout_ms = 10000\n");
    let cfg = parse_config(&ok).expect("direct");
    assert_eq!(cfg.sec_helper.mode, SecHelperMode::Direct);
    for (bad, needle) in [
        ("[sec_helper]\npath = \"/tmp/evil\"\n", "sudo mode"),
        ("[sec_helper]\ntest_config = \"/tmp/x.json\"\n", "only allowed"),
        ("[sec_helper]\nmode = \"direct\"\npath = \"relative/helper\"\n", "absolute"),
        ("[sec_helper]\nmode = \"direct\"\npath = \"/opt/a b\"\n", "whitespace"),
        ("[sec_helper]\nmode = \"direct\"\npath = \"/opt/../bin/sh\"\n", ".."),
        ("[sec_helper]\nfirewall_confirm_timeout_ms = 5000\n", "10000"),
        ("[sec_helper]\nfirewall_confirm_timeout_ms = 300001\n", "300000"),
        ("[sec_helper]\nmode = \"shell\"\n", "unknown variant"),
        ("[sec_helper]\nsudo = \"/bin/sudo\"\n", "unknown field"),
    ] {
        let err = parse_config(&format!("{base}{bad}")).expect_err(bad).to_string();
        assert!(err.contains(needle), "{bad}: {err}");
    }
}

#[tokio::test(start_paused = true)]
async fn the_agents_own_ssh_ports_travel_with_the_apply() {
    // P3-M2: the helper sees only sshd -T / config / ssh.socket; the agent's
    // /proc view (sshd's listening sockets) goes with every apply.
    let fake = Fake::new();
    let dm = deadman(fake.clone());
    let v = dm.apply_with_ssh(ID, allow(8443), ProtectedIps::default(), vec![2299, 22]).await;
    assert_eq!(v.status, ActionStatus::Pending, "{v:?}");
    let sent = fake
        .calls()
        .into_iter()
        .find_map(|o| match o {
            HelperOp::FirewallApply { extra_ssh_ports, .. } => Some(extra_ssh_ports),
            _ => None,
        })
        .expect("an apply");
    assert_eq!(sent, vec![2299, 22]);
}

fn jail_named(name: &str, with_settings: bool) -> Fail2banJail {
    Fail2banJail {
        name: JailName::parse(name).expect("jail"),
        currently_failed: 0,
        total_failed: 0,
        currently_banned: 0,
        total_banned: 0,
        bantime_secs: with_settings.then_some(600),
        findtime_secs: with_settings.then_some(300),
        maxretry: with_settings.then_some(5),
        banned: vec![],
        banned_truncated: 0,
        ignore_ips: if with_settings { vec!["127.0.0.1/8".into()] } else { vec![] },
    }
}

#[tokio::test(start_paused = true)]
async fn jail_settings_are_cached_a_few_jails_per_snapshot_and_refreshed_after_whitelist_changes() {
    // P3-M4: the helper reads bantime/findtime/maxretry/ignoreip only for the
    // jails the agent names (at most 3 per snapshot); the agent keeps them,
    // refreshes each after 5 minutes and after a whitelist change, and fills
    // every snapshot from its cache.
    const NAMES: [&str; 5] = ["a", "b", "c", "d", "e"];
    let fake = Fake::with(Box::new(|op, _| match op {
        HelperOp::Fail2banStatus { settings_for } => Some(Ok(HelperResult::Fail2ban(Fail2banSnapshot {
            state: ModuleState::Available,
            detail: None,
            version: Some("Fail2Ban v1.0.2".into()),
            ban_times: BanTimeSource::Bips,
            jails: NAMES.iter().map(|n| jail_named(n, settings_for.iter().any(|j| j.as_str() == *n))).collect(),
            jails_truncated: 0,
            whitelist: vec![],
        }))),
        _ => None,
    }));
    let sec = SecurityModule::new(fake.clone(), Duration::from_secs(60));
    let asked = |fake: &Fake| -> Vec<Vec<String>> {
        fake.calls()
            .into_iter()
            .filter_map(|o| match o {
                HelperOp::Fail2banStatus { settings_for } => Some(settings_for.iter().map(|j| j.as_str().to_string()).collect()),
                _ => None,
            })
            .collect()
    };
    let s1 = sec.snapshot().await;
    assert!(s1.fail2ban.jails.iter().all(|j| j.maxretry.is_none()), "names unknown before the first snapshot");
    let s2 = sec.snapshot().await;
    let s3 = sec.snapshot().await;
    let s4 = sec.snapshot().await;
    assert_eq!(asked(&fake), vec![vec![], vec!["a".to_string(), "b".into(), "c".into()], vec!["d".to_string(), "e".into()], vec![]]);
    assert_eq!(s2.fail2ban.jails.iter().filter(|j| j.maxretry == Some(5)).count(), 3);
    for s in [&s3, &s4] {
        assert!(s.fail2ban.jails.iter().all(|j| j.maxretry == Some(5) && j.bantime_secs == Some(600) && j.ignore_ips.len() == 1), "{:?}", s.fail2ban.jails);
    }
    // A whitelist change refreshes ignoreip (Global: every jail, 3 at a time).
    let v = sec
        .execute(ID, &ActionRequest::AddWhitelist { scope: WhitelistScope::Global, cidr: Cidr::parse("198.51.100.0/24").expect("cidr") }, &ProtectedIps::default())
        .await;
    assert_eq!(v.status, ActionStatus::Succeeded, "{v:?}");
    sec.snapshot().await;
    assert_eq!(asked(&fake).last().map(Vec::len), Some(3));
    // After 5 minutes every jail is refreshed again.
    sec.snapshot().await;
    tokio::time::advance(Duration::from_secs(301)).await;
    sec.snapshot().await;
    assert_eq!(asked(&fake).last().map(Vec::len), Some(3), "{:?}", asked(&fake));
}

// ---- P3-B1: applies without a definitive answer, reconciliation ----------

fn timed_out() -> CallError {
    CallError::NoAnswer("helper did not answer within 25 s".into())
}

#[tokio::test(start_paused = true)]
async fn an_apply_that_outlives_the_helper_timeout_is_adopted_from_the_helpers_record() {
    // P3-B1: the apply's Err arm recorded FAILED and started no timer while
    // the (sudo) helper finished the apply with a pending record: the change
    // stayed, every later change was refused and "Rollback now" said "no
    // pending firewall change". On any non-definitive answer the agent asks
    // the helper's pending list and adopts the record (its timer, its
    // countdown) or reports what the helper resolved.
    let fake = Fake::with(Box::new(|op, _| match op {
        HelperOp::FirewallApply { .. } => Some(Err(timed_out())),
        HelperOp::FirewallPendingList => Some(Ok(HelperResult::PendingList { pending: vec![pending(ID, 50_000, 60_000)], resolved: vec![] })),
        _ => None,
    }));
    let dm = deadman(fake.clone());
    let (tx, mut rx) = mpsc::unbounded_channel();
    dm.attach(1, tx).await;
    let v = dm.apply(ID, allow(8443), ProtectedIps::default()).await;
    assert_eq!(v.status, ActionStatus::Pending, "{v:?}");
    assert!(matches!(v.report, Some(ActionReport::FirewallPending(ref p)) if p.remaining_ms == 50_000), "{v:?}");
    assert_eq!(dm.current().await.map(|p| p.change_id), Some(id()));
    assert_eq!(pendings(&drain(&mut rx)).len(), 1, "the countdown goes to the hub");
    // "Rollback now" works on it.
    let v = dm.rollback(&id()).await;
    assert_eq!(v.status, ActionStatus::Succeeded, "{v:?}");
    assert_eq!(rollbacks(&fake), vec![RollbackCause::Operator]);
}

#[tokio::test(start_paused = true)]
async fn an_adopted_change_still_rolls_back_at_its_deadline() {
    let fake = Fake::with(Box::new(|op, _| match op {
        HelperOp::FirewallApply { .. } => Some(Err(timed_out())),
        HelperOp::FirewallPendingList => Some(Ok(HelperResult::PendingList { pending: vec![pending(ID, 30_000, 60_000)], resolved: vec![] })),
        _ => None,
    }));
    let dm = deadman(fake.clone());
    let (tx, _rx) = mpsc::unbounded_channel();
    dm.attach(1, tx).await;
    assert_eq!(dm.apply(ID, allow(8443), ProtectedIps::default()).await.status, ActionStatus::Pending);
    tokio::time::sleep(Duration::from_millis(31_000)).await;
    settle().await;
    assert_eq!(rollbacks(&fake), vec![RollbackCause::Timeout]);
    assert!(dm.current().await.is_none());
}

#[tokio::test(start_paused = true)]
async fn an_apply_the_helper_never_recorded_is_a_plain_failure_and_one_it_resolved_reports_that() {
    let fake = Fake::with(Box::new(|op, _| match op {
        HelperOp::FirewallApply { .. } => Some(Err(timed_out())),
        HelperOp::FirewallPendingList => Some(Ok(HelperResult::PendingList { pending: vec![], resolved: vec![] })),
        _ => None,
    }));
    let dm = deadman(fake.clone());
    let v = dm.apply(ID, allow(8443), ProtectedIps::default()).await;
    assert_eq!(v.status, ActionStatus::Failed, "{v:?}");
    assert!(v.message.contains("nothing was applied"), "{v:?}");
    assert!(dm.current().await.is_none());
    // The next change is not blocked.
    let fake2 = Fake::with(Box::new(|op, _| match op {
        HelperOp::FirewallApply { .. } => Some(Err(timed_out())),
        HelperOp::FirewallPendingList => Some(Ok(HelperResult::PendingList {
            pending: vec![],
            resolved: vec![resolution(&id(), FirewallChangeOutcome::ApplyFailed)],
        })),
        _ => None,
    }));
    let v = deadman(fake2).apply(ID, allow(8443), ProtectedIps::default()).await;
    assert_eq!(v.status, ActionStatus::Failed, "{v:?}");
    assert!(matches!(v.report, Some(ActionReport::FirewallResolution(ref r)) if r.outcome == FirewallChangeOutcome::ApplyFailed), "{v:?}");
}

#[tokio::test(start_paused = true)]
async fn an_outcome_that_cannot_be_read_blocks_changes_until_a_snapshot_reconciles_it() {
    // The pending list could not be read either: the agent says the outcome
    // is unknown, refuses new changes, and the next snapshot (the helper's
    // status names the pending record) adopts it.
    let fake = Fake::with(Box::new(|op, n| match op {
        HelperOp::FirewallApply { .. } => Some(Err(timed_out())),
        HelperOp::FirewallPendingList if n <= 2 => Some(Err(timed_out())),
        // The helper's list agrees with its status (P3R2-M1: the agent
        // adopts only what a fresh read of the list shows).
        HelperOp::FirewallPendingList => {
            Some(Ok(HelperResult::PendingList { pending: vec![pending(ID, 40_000, 60_000)], resolved: vec![] }))
        }
        HelperOp::FirewallStatus => {
            let mut s = fw_status(&[22]);
            s.pending = Some(pending(ID, 40_000, 60_000));
            Some(Ok(HelperResult::Firewall(s)))
        }
        _ => None,
    }));
    let sec = SecurityModule::new(fake.clone(), Duration::from_secs(60));
    let (tx, mut rx) = mpsc::unbounded_channel();
    sec.deadman.attach(1, tx).await;
    let v = sec.deadman.apply(ID, allow(8443), ProtectedIps::default()).await;
    assert_eq!(v.status, ActionStatus::Failed, "{v:?}");
    assert!(v.message.contains("outcome unknown"), "{v:?}");
    let v = sec.deadman.apply("other-change", allow(9443), ProtectedIps::default()).await;
    assert_eq!(v.status, ActionStatus::Denied, "{v:?}");
    assert!(v.message.contains(ID), "{v:?}");
    let snap = sec.snapshot().await;
    assert_eq!(snap.firewall.pending.as_ref().map(|p| p.change_id.clone()), Some(id()));
    assert_eq!(sec.deadman.current().await.map(|p| p.change_id), Some(id()), "adopted");
    assert!(!pendings(&drain(&mut rx)).is_empty());
    let v = sec.deadman.confirm(&id()).await;
    assert_eq!(v.status, ActionStatus::Succeeded, "{v:?}");
}

#[tokio::test(start_paused = true)]
async fn a_pending_record_the_agent_does_not_know_is_adopted_and_rolls_back() {
    // An orphaned helper (an earlier agent's) finished an apply later: its
    // record shows in the helper's status. The agent adopts it; with its
    // time up it is rolled back at once.
    let fake = Fake::with(Box::new(|op, _| match op {
        HelperOp::FirewallStatus => {
            let mut s = fw_status(&[22]);
            s.pending = Some(pending(ID, 0, 60_000));
            Some(Ok(HelperResult::Firewall(s)))
        }
        HelperOp::FirewallPendingList => {
            Some(Ok(HelperResult::PendingList { pending: vec![pending(ID, 0, 60_000)], resolved: vec![] }))
        }
        _ => None,
    }));
    let sec = SecurityModule::new(fake.clone(), Duration::from_secs(60));
    let (tx, mut rx) = mpsc::unbounded_channel();
    sec.deadman.attach(1, tx).await;
    sec.snapshot().await;
    settle().await;
    assert_eq!(rollbacks(&fake), vec![RollbackCause::Timeout]);
    let r = resolutions(&drain(&mut rx));
    assert_eq!(r.len(), 1, "{r:?}");
}

#[tokio::test(start_paused = true)]
async fn a_resolution_the_helper_made_on_its_own_reaches_the_hub() {
    // G2-L1: after rollback_failed the sweeper restores the change later; the
    // agent learnt that only after a restart. A snapshot that shows the
    // record gone asks for the resolution and sends it.
    let fake = Fake::with(Box::new(|op, n| match op {
        HelperOp::FirewallRollback { .. } => Some(Err(CallError::Helper(HelperError { kind: HelperErrorKind::Failed, message: "rollback failed: ufw reload failed".into() }))),
        HelperOp::FirewallStatus if n < 1000 => {
            let s = fw_status(&[22]);
            Some(Ok(HelperResult::Firewall(s)))
        }
        HelperOp::FirewallPendingList => Some(Ok(HelperResult::PendingList {
            pending: vec![],
            resolved: vec![resolution(&id(), FirewallChangeOutcome::RolledBackBySweeper)],
        })),
        _ => None,
    }));
    let sec = SecurityModule::new(fake.clone(), Duration::from_secs(60));
    let (tx, mut rx) = mpsc::unbounded_channel();
    sec.deadman.attach(1, tx).await;
    assert_eq!(sec.deadman.apply(ID, allow(8443), ProtectedIps::default()).await.status, ActionStatus::Pending);
    let v = sec.deadman.rollback(&id()).await;
    assert_eq!(v.status, ActionStatus::Failed, "{v:?}");
    let r = resolutions(&drain(&mut rx));
    assert_eq!(r.last().map(|r| r.outcome), Some(FirewallChangeOutcome::RollbackFailed));
    sec.snapshot().await;
    let r = resolutions(&drain(&mut rx));
    assert_eq!(r.last().map(|r| r.outcome), Some(FirewallChangeOutcome::RolledBackBySweeper), "{r:?}");
    assert_eq!(sec.deadman.unacked().await.iter().map(|r| r.outcome).collect::<Vec<_>>(), vec![FirewallChangeOutcome::RolledBackBySweeper]);
}
