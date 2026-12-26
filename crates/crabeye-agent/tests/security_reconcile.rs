//! P3R2-M1: the switch against a stale `FirewallStatus`. A snapshot reads
//! the helper's status before it takes the switch, so anything (confirm,
//! rollback, the deadline, hub loss, an ack, an agent restart) may happen
//! in between; the status is only a hint and the agent adopts nothing that
//! a fresh read of the helper's pending list, taken under the switch, does
//! not show, and never an id it already resolved.
//!
//! The helper here is a model of the real helper's records: `pending/` and
//! `resolved/`, changed by apply / confirm / rollback / ack exactly as the
//! helper changes them.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::mpsc;

use crabeye_agent::actions::BoxFuture;
use crabeye_agent::security::deadman::DeadMan;
use crabeye_agent::security::helper::{CallError, SecHelper};
use crabeye_agent::security::SecurityModule;
use crabeye_proto::fail2ban::Fail2banSnapshot;
use crabeye_proto::sec_helper::{HelperError, HelperErrorKind, HelperOp, HelperProbe, HelperResult, RollbackCause};
use crabeye_proto::{
    ActionReport, ActionStatus, AgentMessage, ChangeId, FirewallBackend, FirewallChange,
    FirewallChangeOutcome, FirewallChangeResolution, FirewallRuleSpec, FirewallStatus, ModuleState,
    PendingFirewallChange, PortRange, ProtectedIps, RuleAction, RuleProto,
};

const ID: &str = "0b1c3f9e-2a44-4c2e-9d6a-1f2e3d4c5b6a";
const ID2: &str = "7d0e2a11-5b6c-4d7e-8f90-a1b2c3d4e5f6";

fn id() -> ChangeId {
    ChangeId::parse(ID).expect("id")
}

fn id2() -> ChangeId {
    ChangeId::parse(ID2).expect("id")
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

fn outcome(cause: RollbackCause) -> FirewallChangeOutcome {
    match cause {
        RollbackCause::Timeout => FirewallChangeOutcome::RolledBackTimeout,
        RollbackCause::Operator => FirewallChangeOutcome::RolledBackByOperator,
        RollbackCause::HubLost => FirewallChangeOutcome::RolledBackHubLost,
        RollbackCause::AgentRestart => FirewallChangeOutcome::RolledBackAgentRestart,
    }
}

fn record(id: &ChangeId, remaining_ms: u64) -> PendingFirewallChange {
    PendingFirewallChange {
        change_id: id.clone(),
        change: allow(8443),
        backend: FirewallBackend::Ufw,
        applied_at_unix_ms: 1,
        deadline_unix_ms: 1 + i64::try_from(remaining_ms).expect("ms"),
        timeout_ms: 60_000,
        remaining_ms,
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

fn not_found(msg: &str) -> CallError {
    CallError::Helper(HelperError { kind: HelperErrorKind::NotFound, message: msg.into() })
}

#[derive(Default)]
struct Records {
    pending: Vec<PendingFirewallChange>,
    resolved: Vec<FirewallChangeResolution>,
}

/// How the model misbehaves for one test.
#[derive(Default, Clone, Copy)]
struct Quirks {
    /// The apply fails and so does its restore: the helper answers
    /// `rollback_failed` and keeps the pending record (A-L2 / B-L4).
    apply_restore_fails: bool,
    /// Confirm takes effect in the helper, but the agent hears no answer.
    confirm_no_answer: bool,
}

struct Model {
    rec: Mutex<Records>,
    calls: Mutex<Vec<HelperOp>>,
    quirks: Mutex<Quirks>,
}

impl Model {
    fn new() -> Arc<Self> {
        Arc::new(Self { rec: Mutex::new(Records::default()), calls: Mutex::new(Vec::new()), quirks: Mutex::new(Quirks::default()) })
    }

    fn quirks(&self, q: Quirks) {
        *self.quirks.lock().expect("lock") = q;
    }

    /// The status a snapshot would read now (and keep while things move on).
    fn status(&self) -> FirewallStatus {
        let rec = self.rec.lock().expect("lock");
        let mut s = FirewallStatus::unavailable(ModuleState::Available, "");
        s.detail = None;
        s.backend = FirewallBackend::Ufw;
        s.active = true;
        s.ssh_ports = vec![22];
        s.pending = rec.pending.first().cloned();
        s
    }

    fn rollbacks(&self) -> Vec<RollbackCause> {
        self.calls
            .lock()
            .expect("lock")
            .iter()
            .filter_map(|o| match o {
                HelperOp::FirewallRollback { cause, .. } => Some(*cause),
                _ => None,
            })
            .collect()
    }

    fn pending_ids(&self) -> Vec<ChangeId> {
        self.rec.lock().expect("lock").pending.iter().map(|p| p.change_id.clone()).collect()
    }

    /// The helper's state directory loses every trace of `id`.
    fn forget(&self, id: &ChangeId) {
        let mut rec = self.rec.lock().expect("lock");
        rec.pending.retain(|p| &p.change_id != id);
        rec.resolved.retain(|r| &r.change_id != id);
    }

    /// Put a record there as another run (an earlier agent's helper) left it.
    fn seed_pending(&self, p: PendingFirewallChange) {
        self.rec.lock().expect("lock").pending.push(p);
    }

    fn seed_resolved(&self, r: FirewallChangeResolution) {
        self.rec.lock().expect("lock").resolved.push(r);
    }

    fn resolve(&self, id: &ChangeId, o: FirewallChangeOutcome) -> Result<HelperResult, CallError> {
        let mut rec = self.rec.lock().expect("lock");
        let Some(p) = rec.pending.iter().position(|p| &p.change_id == id) else {
            return Err(match rec.resolved.iter().any(|r| &r.change_id == id) {
                true => not_found(&format!("change {id} was already resolved")),
                false => not_found(&format!("no pending firewall change {id}")),
            });
        };
        rec.pending.remove(p);
        let r = resolution(id, o);
        rec.resolved.push(r.clone());
        Ok(HelperResult::Resolved(r))
    }

    fn answer(&self, op: &HelperOp) -> Result<HelperResult, CallError> {
        let q = *self.quirks.lock().expect("lock");
        match op {
            HelperOp::Probe => Ok(HelperResult::Probe(HelperProbe {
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
            })),
            HelperOp::Fail2banStatus { .. } => {
                Ok(HelperResult::Fail2ban(Fail2banSnapshot::unavailable(ModuleState::Available, "")))
            }
            HelperOp::FirewallStatus => Ok(HelperResult::Firewall(self.status())),
            HelperOp::FirewallApply { change_id, timeout_ms, .. } => {
                let mut rec = self.rec.lock().expect("lock");
                let p = record(change_id, *timeout_ms);
                rec.pending.push(p.clone());
                if q.apply_restore_fails {
                    return Ok(HelperResult::Resolved(resolution(change_id, FirewallChangeOutcome::RollbackFailed)));
                }
                Ok(HelperResult::Applied(p))
            }
            HelperOp::FirewallConfirm { change_id } => {
                let r = self.resolve(change_id, FirewallChangeOutcome::Confirmed);
                if q.confirm_no_answer {
                    return Err(CallError::NoAnswer("helper did not answer within 25 s".into()));
                }
                r
            }
            HelperOp::FirewallRollback { change_id, cause } => self.resolve(change_id, outcome(*cause)),
            HelperOp::FirewallPendingList => {
                let rec = self.rec.lock().expect("lock");
                Ok(HelperResult::PendingList { pending: rec.pending.clone(), resolved: rec.resolved.clone() })
            }
            HelperOp::FirewallAck { change_id } => {
                self.rec.lock().expect("lock").resolved.retain(|r| &r.change_id != change_id);
                Ok(HelperResult::Done { message: "acked".into() })
            }
            _ => Ok(HelperResult::Done { message: "done".into() }),
        }
    }
}

impl SecHelper for Model {
    fn call<'a>(&'a self, op: HelperOp) -> BoxFuture<'a, Result<HelperResult, CallError>> {
        Box::pin(async move {
            self.calls.lock().expect("lock").push(op.clone());
            self.answer(&op)
        })
    }
}

fn deadman(m: Arc<Model>) -> Arc<DeadMan> {
    DeadMan::new(m, Duration::from_secs(60), Arc::new(tokio::sync::Notify::new()))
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

async fn settle() {
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
}

/// After the stale reconcile: no zombie countdown, a new change goes
/// through, and nothing at the old deadline claims a failed rollback.
async fn assert_no_zombie(dm: &Arc<DeadMan>, m: &Model, rx: &mut mpsc::UnboundedReceiver<AgentMessage>, rollbacks_before: usize) {
    settle().await;
    assert!(dm.current().await.is_none(), "a resolved change must not be adopted again");
    let after = drain(rx);
    assert!(pendings(&after).is_empty(), "no countdown for a resolved change: {after:?}");
    assert!(resolutions(&after).is_empty(), "nothing new to report: {after:?}");
    tokio::time::sleep(Duration::from_secs(65)).await;
    settle().await;
    let late = drain(rx);
    assert!(
        !resolutions(&late).iter().any(|r| r.outcome == FirewallChangeOutcome::RollbackFailed),
        "no false 'rollback failed' at the old deadline: {late:?}"
    );
    assert_eq!(m.rollbacks().len(), rollbacks_before, "no rollback of a resolved change");
    let v = dm.apply(ID2, allow(9443), ProtectedIps::default()).await;
    assert_eq!(v.status, ActionStatus::Pending, "the next change is not refused: {v:?}");
}

#[tokio::test(start_paused = true)]
async fn a_stale_status_after_confirm_and_ack_never_readopts_the_change() {
    // The reviewers' repro: apply, take status, confirm, ack, reconcile(&stale).
    let m = Model::new();
    let dm = deadman(m.clone());
    let (tx, mut rx) = mpsc::unbounded_channel();
    dm.attach(1, tx).await;
    assert_eq!(dm.apply(ID, allow(8443), ProtectedIps::default()).await.status, ActionStatus::Pending);
    let stale = m.status();
    assert_eq!(dm.confirm(&id()).await.status, ActionStatus::Succeeded);
    dm.ack(&id()).await;
    drain(&mut rx);
    dm.reconcile(&stale).await;
    assert_no_zombie(&dm, &m, &mut rx, 0).await;
}

#[tokio::test(start_paused = true)]
async fn a_stale_status_after_confirm_without_the_ack_never_readopts_the_change() {
    let m = Model::new();
    let dm = deadman(m.clone());
    let (tx, mut rx) = mpsc::unbounded_channel();
    dm.attach(1, tx).await;
    dm.apply(ID, allow(8443), ProtectedIps::default()).await;
    let stale = m.status();
    assert_eq!(dm.confirm(&id()).await.status, ActionStatus::Succeeded);
    drain(&mut rx);
    dm.reconcile(&stale).await;
    assert_no_zombie(&dm, &m, &mut rx, 0).await;
}

#[tokio::test(start_paused = true)]
async fn a_stale_status_after_rollback_now_and_ack_never_readopts_the_change() {
    let m = Model::new();
    let dm = deadman(m.clone());
    let (tx, mut rx) = mpsc::unbounded_channel();
    dm.attach(1, tx).await;
    dm.apply(ID, allow(8443), ProtectedIps::default()).await;
    let stale = m.status();
    assert_eq!(dm.rollback(&id()).await.status, ActionStatus::Succeeded);
    dm.ack(&id()).await;
    drain(&mut rx);
    dm.reconcile(&stale).await;
    assert_no_zombie(&dm, &m, &mut rx, 1).await;
}

#[tokio::test(start_paused = true)]
async fn a_stale_status_after_the_deadline_rollback_never_readopts_the_change() {
    let m = Model::new();
    let dm = deadman(m.clone());
    let (tx, mut rx) = mpsc::unbounded_channel();
    dm.attach(1, tx).await;
    dm.apply(ID, allow(8443), ProtectedIps::default()).await;
    let stale = m.status();
    tokio::time::sleep(Duration::from_secs(61)).await;
    settle().await;
    assert_eq!(m.rollbacks(), vec![RollbackCause::Timeout]);
    dm.ack(&id()).await;
    drain(&mut rx);
    dm.reconcile(&stale).await;
    assert_no_zombie(&dm, &m, &mut rx, 1).await;
}

#[tokio::test(start_paused = true)]
async fn a_stale_status_after_the_hub_was_lost_never_readopts_the_change() {
    let m = Model::new();
    let dm = deadman(m.clone());
    let (tx, _rx1) = mpsc::unbounded_channel();
    dm.attach(1, tx).await;
    dm.apply(ID, allow(8443), ProtectedIps::default()).await;
    let stale = m.status();
    dm.detach(1).await;
    assert_eq!(m.rollbacks(), vec![RollbackCause::HubLost]);
    let (tx, mut rx) = mpsc::unbounded_channel();
    dm.attach(2, tx).await;
    dm.ack(&id()).await;
    drain(&mut rx);
    dm.reconcile(&stale).await;
    assert_no_zombie(&dm, &m, &mut rx, 1).await;
}

#[tokio::test(start_paused = true)]
async fn a_stale_status_from_before_the_apply_leaves_the_change_running() {
    let m = Model::new();
    let dm = deadman(m.clone());
    let (tx, mut rx) = mpsc::unbounded_channel();
    dm.attach(1, tx).await;
    let stale = m.status();
    dm.apply(ID, allow(8443), ProtectedIps::default()).await;
    drain(&mut rx);
    dm.reconcile(&stale).await;
    settle().await;
    assert_eq!(dm.current().await.map(|p| p.change_id), Some(id()), "still pending");
    assert!(resolutions(&drain(&mut rx)).is_empty());
    assert_eq!(dm.confirm(&id()).await.status, ActionStatus::Succeeded);
}

#[tokio::test(start_paused = true)]
async fn a_stale_status_naming_an_earlier_change_leaves_the_current_one_alone() {
    let m = Model::new();
    let dm = deadman(m.clone());
    let (tx, mut rx) = mpsc::unbounded_channel();
    dm.attach(1, tx).await;
    dm.apply(ID, allow(8443), ProtectedIps::default()).await;
    let stale = m.status();
    dm.confirm(&id()).await;
    dm.ack(&id()).await;
    assert_eq!(dm.apply(ID2, allow(9443), ProtectedIps::default()).await.status, ActionStatus::Pending);
    drain(&mut rx);
    dm.reconcile(&stale).await;
    settle().await;
    assert_eq!(dm.current().await.map(|p| p.change_id), Some(id2()));
    assert!(resolutions(&drain(&mut rx)).is_empty());
    assert!(m.rollbacks().is_empty());
}

#[tokio::test(start_paused = true)]
async fn an_apply_whose_restore_failed_is_never_offered_for_confirmation() {
    // A-L2 / B-L4: the apply failed and so did its restore; the helper keeps
    // the record for the sweeper. The agent remembers the resolution, so the
    // record in the helper's status is never adopted (no Confirm for a
    // change that never applied).
    let m = Model::new();
    m.quirks(Quirks { apply_restore_fails: true, ..Quirks::default() });
    let dm = deadman(m.clone());
    let (tx, mut rx) = mpsc::unbounded_channel();
    dm.attach(1, tx).await;
    let v = dm.apply(ID, allow(8443), ProtectedIps::default()).await;
    assert_eq!(v.status, ActionStatus::Failed, "{v:?}");
    assert!(matches!(v.report, Some(ActionReport::FirewallResolution(ref r)) if r.outcome == FirewallChangeOutcome::RollbackFailed));
    drain(&mut rx);
    dm.reconcile(&m.status()).await;
    settle().await;
    assert!(dm.current().await.is_none(), "not adopted");
    assert!(pendings(&drain(&mut rx)).is_empty(), "no countdown");
    let v = dm.confirm(&id()).await;
    assert_ne!(v.status, ActionStatus::Succeeded, "never confirmed: {v:?}");
}

#[tokio::test(start_paused = true)]
async fn an_active_change_the_helper_has_no_trace_of_ends_at_once() {
    // Neither a pending record nor a resolution: the helper cannot roll it
    // back or tell what happened. The switch ends it now (outcome unknown,
    // check by hand) instead of keeping a countdown that would end in "no
    // pending firewall change" at the deadline.
    let m = Model::new();
    let dm = deadman(m.clone());
    let (tx, mut rx) = mpsc::unbounded_channel();
    dm.attach(1, tx).await;
    dm.apply(ID, allow(8443), ProtectedIps::default()).await;
    m.forget(&id());
    drain(&mut rx);
    dm.reconcile(&m.status()).await;
    settle().await;
    assert!(dm.current().await.is_none());
    let r = resolutions(&drain(&mut rx));
    assert_eq!(r.len(), 1, "{r:?}");
    assert_eq!(r[0].outcome, FirewallChangeOutcome::RollbackFailed);
    assert!(r[0].message.contains("no record"), "{r:?}");
    assert!(!r[0].message.contains("no pending firewall change"), "{r:?}");
    assert!(m.rollbacks().is_empty(), "nothing to roll back");
    let v = dm.apply(ID2, allow(9443), ProtectedIps::default()).await;
    assert_eq!(v.status, ActionStatus::Pending, "{v:?}");
}

#[tokio::test(start_paused = true)]
async fn a_confirm_without_an_answer_that_took_effect_is_confirmed() {
    let m = Model::new();
    let dm = deadman(m.clone());
    let (tx, mut rx) = mpsc::unbounded_channel();
    dm.attach(1, tx).await;
    dm.apply(ID, allow(8443), ProtectedIps::default()).await;
    m.quirks(Quirks { confirm_no_answer: true, ..Quirks::default() });
    let v = dm.confirm(&id()).await;
    assert_eq!(v.status, ActionStatus::Succeeded, "the helper's records say confirmed: {v:?}");
    assert!(dm.current().await.is_none());
    let r = resolutions(&drain(&mut rx));
    assert_eq!(r.iter().map(|r| r.outcome).collect::<Vec<_>>(), vec![FirewallChangeOutcome::Confirmed]);
    tokio::time::sleep(Duration::from_secs(65)).await;
    settle().await;
    assert!(m.rollbacks().is_empty());
}

#[tokio::test(start_paused = true)]
async fn after_a_restart_a_record_the_helper_already_resolved_is_not_adopted() {
    // recover() queued the helper's resolution (not yet acked); a snapshot
    // status read before that still named the record.
    let m = Model::new();
    m.seed_pending(record(&id(), 40_000));
    let stale = m.status();
    m.forget(&id());
    m.seed_resolved(resolution(&id(), FirewallChangeOutcome::RolledBackBySweeper));
    let dm = deadman(m.clone());
    dm.recover().await;
    let (tx, mut rx) = mpsc::unbounded_channel();
    dm.attach(1, tx).await;
    drain(&mut rx);
    dm.reconcile(&stale).await;
    settle().await;
    assert!(dm.current().await.is_none(), "already resolved by the sweeper");
    assert!(pendings(&drain(&mut rx)).is_empty());
}

#[tokio::test(start_paused = true)]
async fn an_unknown_record_is_adopted_from_a_fresh_read_with_its_fresh_time() {
    // The status said 40 s left; by the time the switch is free the
    // helper's list says 30 s: the fresh record decides.
    let m = Model::new();
    m.seed_pending(record(&id(), 40_000));
    let stale = m.status();
    m.forget(&id());
    m.seed_pending(record(&id(), 30_000));
    let dm = deadman(m.clone());
    let (tx, mut rx) = mpsc::unbounded_channel();
    dm.attach(1, tx).await;
    dm.reconcile(&stale).await;
    settle().await;
    assert_eq!(dm.current().await.map(|p| p.remaining_ms), Some(30_000));
    assert_eq!(pendings(&drain(&mut rx)).len(), 1);
    tokio::time::sleep(Duration::from_millis(30_500)).await;
    settle().await;
    assert_eq!(m.rollbacks(), vec![RollbackCause::Timeout]);
}

#[tokio::test(start_paused = true)]
async fn a_record_the_sweeper_resolved_after_the_status_read_is_not_adopted_and_is_reported() {
    let m = Model::new();
    m.seed_pending(record(&id(), 0));
    let stale = m.status();
    m.forget(&id());
    m.seed_resolved(resolution(&id(), FirewallChangeOutcome::RolledBackBySweeper));
    let dm = deadman(m.clone());
    let (tx, mut rx) = mpsc::unbounded_channel();
    dm.attach(1, tx).await;
    dm.reconcile(&stale).await;
    settle().await;
    assert!(dm.current().await.is_none());
    assert!(m.rollbacks().is_empty(), "nothing left to roll back");
    let msgs = drain(&mut rx);
    assert!(pendings(&msgs).is_empty());
    assert_eq!(
        resolutions(&msgs).iter().map(|r| r.outcome).collect::<Vec<_>>(),
        vec![FirewallChangeOutcome::RolledBackBySweeper],
        "the helper's own resolution reaches the hub"
    );
}

#[tokio::test(start_paused = true)]
async fn recover_after_a_reconcile_adopted_the_record_does_not_roll_it_back() {
    // An agent restart: a snapshot may reconcile (and adopt) before
    // recover() runs; recover then finds the record already managed.
    let m = Model::new();
    m.seed_pending(record(&id(), 40_000));
    let dm = deadman(m.clone());
    let (tx, mut rx) = mpsc::unbounded_channel();
    dm.attach(1, tx).await;
    dm.reconcile(&m.status()).await;
    assert_eq!(dm.current().await.map(|p| p.change_id), Some(id()));
    dm.recover().await;
    settle().await;
    assert!(m.rollbacks().is_empty(), "{:?}", m.rollbacks());
    assert_eq!(dm.current().await.map(|p| p.change_id), Some(id()));
    drain(&mut rx);
    assert_eq!(dm.confirm(&id()).await.status, ActionStatus::Succeeded);
    assert!(m.pending_ids().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_snapshot_racing_a_confirm_never_brings_the_change_back() {
    // The same race through the module: the snapshot's status read happens
    // first, the confirm and the hub's ack run before its reconcile.
    let m = Model::new();
    let sec = SecurityModule::new(m.clone(), Duration::from_secs(60));
    let (tx, mut rx) = mpsc::unbounded_channel();
    sec.deadman.attach(1, tx).await;
    sec.deadman.apply(ID, allow(8443), ProtectedIps::default()).await;
    let stale = m.status();
    sec.deadman.confirm(&id()).await;
    sec.deadman.ack(&id()).await;
    sec.deadman.reconcile(&stale).await;
    let snap = sec.snapshot().await;
    assert!(snap.firewall.pending.is_none(), "{:?}", snap.firewall.pending);
    drain(&mut rx);
    assert_no_zombie(&sec.deadman, &m, &mut rx, 0).await;
}
