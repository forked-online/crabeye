//! The dead-man's switch: a firewall change stays only if it is confirmed
//! before its deadline. The timer lives here, in the agent runtime (not in a
//! hub session), so it fires whether or not a hub or UI is alive; losing the
//! hub session that applied a change rolls it back at once.
//!
//! Every transition (apply, confirm, rollback, deadline, hub lost, recovery)
//! runs under one async mutex: whichever comes first wins, the others see
//! "already resolved". Resolutions are kept until the hub acknowledges them
//! (`FirewallResolvedAck`) and re-sent on every (re)connect.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use tokio::sync::{mpsc, Mutex, Notify};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crabeye_proto::sec_helper::{HelperError, HelperErrorKind, HelperOp, HelperResult, RollbackCause};
use crabeye_proto::{
    ActionReport, ActionStatus, AgentMessage, ChangeId, FirewallChange, FirewallChangeOutcome,
    FirewallChangeResolution, FirewallStatus, ModuleState, PendingFirewallChange, ProtectedIps,
    FIREWALL_PENDING_RESYNC_MS,
};

use super::helper::{CallError, SecHelper};
use crate::actions::{now_unix_ms, Verdict};

/// Waits between rollback attempts (3 retries after the first try).
pub const ROLLBACK_RETRY_DELAYS: [Duration; 3] =
    [Duration::from_secs(1), Duration::from_secs(2), Duration::from_secs(4)];
/// A change resumed after an agent restart rolls back if no hub session
/// comes up within this long.
pub const RESUME_SESSION_GRACE: Duration = Duration::from_secs(10);
/// Resolutions remembered for "too late" answers.
const RECENT_KEEP: usize = 32;
/// The read of the helper's records after an apply without an answer.
pub const RECONCILE_TIMEOUT: Duration = Duration::from_millis(crabeye_proto::sec_helper::SEC_HELPER_RECONCILE_TIMEOUT_MS);
/// How long a reconcile waits for the switch before leaving it to the next snapshot.
const RECONCILE_LOCK_WAIT: Duration = Duration::from_millis(200);
/// No new rollback attempt starts this long after the first one (each
/// attempt may take the helper's whole wait).
pub const ROLLBACK_BUDGET: Duration = Duration::from_secs(40);

struct Active {
    pending: PendingFirewallChange,
    deadline: Instant,
    /// The hub session that applied (or adopted) the change.
    session: Option<u64>,
    tasks: Vec<JoinHandle<()>>,
}

impl Active {
    fn fresh(&self) -> PendingFirewallChange {
        let mut p = self.pending.clone();
        p.remaining_ms = u64::try_from(self.deadline.saturating_duration_since(Instant::now()).as_millis())
            .unwrap_or(u64::MAX);
        p
    }
}

#[derive(Default)]
struct State {
    active: Option<Active>,
    unacked: Vec<FirewallChangeResolution>,
    recent: VecDeque<FirewallChangeResolution>,
    /// An apply whose outcome the helper could not tell (P3-B1): new
    /// changes are refused until a reconcile settles it.
    uncertain: Option<ChangeId>,
    /// `rollback_failed` changes whose pending record the helper may still
    /// hold: a reconcile watches for the sweeper's (or a later) resolution
    /// (G2-L1) until the helper's list no longer shows the record.
    sweeper_watch: Vec<ChangeId>,
}

impl State {
    /// The resolution this agent already holds for `id` (P3R2-M1: such an
    /// id is never adopted again, whatever a status read says).
    fn resolved_here(&self, id: &ChangeId) -> Option<&FirewallChangeResolution> {
        self.recent
            .iter()
            .rev()
            .find(|r| &r.change_id == id)
            .or_else(|| self.unacked.iter().find(|r| &r.change_id == id))
    }
}

type Outbox = Option<(u64, mpsc::UnboundedSender<AgentMessage>)>;

pub struct DeadMan {
    helper: Arc<dyn SecHelper>,
    timeout: Duration,
    state: Mutex<State>,
    out: StdMutex<Outbox>,
    changed: Arc<Notify>,
    resync_every: Duration,
}

fn outcome_text(o: FirewallChangeOutcome) -> &'static str {
    match o {
        FirewallChangeOutcome::Confirmed => "confirmed",
        FirewallChangeOutcome::RolledBackTimeout => "rolled back at the deadline",
        FirewallChangeOutcome::RolledBackByOperator => "rolled back by an operator",
        FirewallChangeOutcome::RolledBackHubLost => "rolled back when the hub connection was lost",
        FirewallChangeOutcome::RolledBackAgentRestart => "rolled back after an agent restart",
        FirewallChangeOutcome::RolledBackBySweeper => "rolled back by the sweeper",
        FirewallChangeOutcome::ApplyFailed => "never applied",
        FirewallChangeOutcome::RollbackFailed => "left in place after a failed rollback",
    }
}

impl DeadMan {
    pub fn new(helper: Arc<dyn SecHelper>, timeout: Duration, changed: Arc<Notify>) -> Arc<Self> {
        Arc::new(Self {
            helper,
            timeout,
            state: Mutex::new(State::default()),
            out: StdMutex::new(None),
            changed,
            resync_every: Duration::from_millis(FIREWALL_PENDING_RESYNC_MS),
        })
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    fn send(&self, msg: AgentMessage) {
        if let Some((_, tx)) = &*self.out.lock().unwrap_or_else(|e| e.into_inner()) {
            let _ = tx.send(msg);
        }
    }

    fn session(&self) -> Option<u64> {
        self.out.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|(s, _)| *s)
    }

    /// The pending change with a fresh `remaining_ms`, if any.
    pub async fn current(&self) -> Option<PendingFirewallChange> {
        self.state.lock().await.active.as_ref().map(Active::fresh)
    }

    /// Resolutions not yet acknowledged by the hub.
    pub async fn unacked(&self) -> Vec<FirewallChangeResolution> {
        self.state.lock().await.unacked.clone()
    }

    /// A hub session is up: send the countdown and every unacknowledged
    /// resolution; a change waiting for a session (after a restart) adopts it.
    pub async fn attach(self: &Arc<Self>, session: u64, tx: mpsc::UnboundedSender<AgentMessage>) {
        *self.out.lock().unwrap_or_else(|e| e.into_inner()) = Some((session, tx));
        let mut st = self.state.lock().await;
        if let Some(a) = st.active.as_mut() {
            if a.session.is_none() {
                a.session = Some(session);
            }
            let p = a.fresh();
            self.send(AgentMessage::FirewallPending(p));
        }
        for r in st.unacked.clone() {
            self.send(AgentMessage::FirewallResolved(r));
        }
    }

    /// The hub session ended: a change it applied rolls back now.
    pub async fn detach(self: &Arc<Self>, session: u64) {
        {
            let mut out = self.out.lock().unwrap_or_else(|e| e.into_inner());
            if out.as_ref().is_some_and(|(s, _)| *s == session) {
                *out = None;
            }
        }
        let mut st = self.state.lock().await;
        let bound = st.active.as_ref().filter(|a| a.session == Some(session)).map(|a| a.pending.change_id.clone());
        if let Some(id) = bound {
            tracing::warn!(change_id = %id, "hub connection lost while a firewall change was pending; rolling back");
            self.resolve_locked(&mut st, &id, RollbackCause::HubLost).await;
        }
    }

    fn start_tasks(self: &Arc<Self>, id: &ChangeId, deadline: Instant, adopt: bool) -> Vec<JoinHandle<()>> {
        let mut tasks = Vec::new();
        let me = self.clone();
        let cid = id.clone();
        tasks.push(tokio::spawn(async move {
            tokio::time::sleep_until(deadline).await;
            me.on_deadline(cid).await;
        }));
        let me = self.clone();
        let cid = id.clone();
        let every = self.resync_every;
        tasks.push(tokio::spawn(async move {
            loop {
                tokio::time::sleep(every).await;
                let st = me.state.lock().await;
                match st.active.as_ref() {
                    Some(a) if a.pending.change_id == cid => me.send(AgentMessage::FirewallPending(a.fresh())),
                    _ => break,
                }
            }
        }));
        if adopt {
            let me = self.clone();
            let cid = id.clone();
            tasks.push(tokio::spawn(async move {
                tokio::time::sleep(RESUME_SESSION_GRACE).await;
                let mut st = me.state.lock().await;
                let orphan = st.active.as_ref().is_some_and(|a| a.pending.change_id == cid && a.session.is_none());
                if orphan {
                    tracing::warn!(change_id = %cid, "no hub session after the restart; rolling back the pending firewall change");
                    me.resolve_locked(&mut st, &cid, RollbackCause::HubLost).await;
                }
            }));
        }
        tasks
    }

    async fn on_deadline(self: &Arc<Self>, id: ChangeId) {
        let mut st = self.state.lock().await;
        if st.active.as_ref().is_some_and(|a| a.pending.change_id == id) {
            tracing::warn!(change_id = %id, "firewall change not confirmed in time; rolling back");
            self.resolve_locked(&mut st, &id, RollbackCause::Timeout).await;
        }
    }

    /// End the active change with `res`: stop its timers, remember the
    /// resolution until acked, tell the hub.
    fn finish_locked(&self, st: &mut State, res: FirewallChangeResolution) {
        if st.active.as_ref().is_some_and(|a| a.pending.change_id == res.change_id) {
            if let Some(a) = st.active.take() {
                for t in a.tasks {
                    t.abort();
                }
            }
        }
        self.remember(st, res);
        self.changed.notify_one();
    }

    /// Roll back the active change (retrying), whatever the outcome.
    async fn resolve_locked(&self, st: &mut State, id: &ChangeId, cause: RollbackCause) -> FirewallChangeResolution {
        let change = st
            .active
            .as_ref()
            .filter(|a| &a.pending.change_id == id)
            .map(|a| a.pending.change.clone())
            .or_else(|| st.resolved_here(id).map(|r| r.change.clone()));
        let mut last = String::new();
        let started = Instant::now();
        for attempt in 0..=ROLLBACK_RETRY_DELAYS.len() {
            if attempt > 0 {
                let delay = ROLLBACK_RETRY_DELAYS[attempt - 1];
                if started.elapsed() + delay > ROLLBACK_BUDGET {
                    break;
                }
                tokio::time::sleep(delay).await;
            }
            match self.helper.call(HelperOp::FirewallRollback { change_id: id.clone(), cause }).await {
                Ok(HelperResult::Resolved(r)) => {
                    self.finish_locked(st, r.clone());
                    return r;
                }
                Ok(other) => last = format!("unexpected helper answer {other:?}"),
                Err(CallError::Helper(e)) if e.kind == HelperErrorKind::NotFound => {
                    // Already restored elsewhere (sweeper): use its resolution.
                    if let Ok(HelperResult::PendingList { resolved, .. }) = self.helper.call(HelperOp::FirewallPendingList).await {
                        if let Some(r) = resolved.into_iter().find(|r| &r.change_id == id) {
                            self.finish_locked(st, r.clone());
                            return r;
                        }
                    }
                    last = e.message;
                    break;
                }
                Err(e) => last = e.message(),
            }
            tracing::warn!(change_id = %id, attempt, "firewall rollback failed: {last}");
        }
        let res = FirewallChangeResolution {
            change_id: id.clone(),
            change: change.unwrap_or(FirewallChange::SetDefaultIncoming {
                policy: crabeye_proto::FirewallPolicy::Allow,
            }),
            outcome: FirewallChangeOutcome::RollbackFailed,
            message: format!("rollback failed: manual check needed ({last})"),
            finished_at_ms: now_unix_ms(),
        };
        self.finish_locked(st, res.clone());
        res
    }

    /// `FirewallChange` with the SSH ports this agent sees (`/proc`), which
    /// the helper adds to its own (P3-M2).
    pub async fn apply_with_ssh(
        self: &Arc<Self>,
        action_id: &str,
        change: FirewallChange,
        protected: ProtectedIps,
        extra_ssh_ports: Vec<u16>,
    ) -> Verdict {
        self.apply_inner(action_id, change, protected, extra_ssh_ports).await
    }

    /// `FirewallChange`: apply through the helper and start the timer.
    pub async fn apply(self: &Arc<Self>, action_id: &str, change: FirewallChange, protected: ProtectedIps) -> Verdict {
        self.apply_inner(action_id, change, protected, Vec::new()).await
    }

    async fn apply_inner(
        self: &Arc<Self>,
        action_id: &str,
        change: FirewallChange,
        protected: ProtectedIps,
        mut extra_ssh_ports: Vec<u16>,
    ) -> Verdict {
        extra_ssh_ports.retain(|p| *p != 0);
        extra_ssh_ports.dedup();
        extra_ssh_ports.truncate(crabeye_proto::sec_helper::MAX_EXTRA_SSH_PORTS);
        let Ok(change_id) = ChangeId::parse(action_id) else {
            return Verdict::failed(format!("action id {action_id} cannot be a change id"));
        };
        let mut st = self.state.lock().await;
        if let Some(a) = &st.active {
            return Verdict::denied(format!(
                "another firewall change ({}) is awaiting confirmation",
                a.pending.change_id
            ));
        }
        if let Some(u) = &st.uncertain {
            return Verdict::denied(format!(
                "the outcome of firewall change {u} is not known yet (the helper did not answer); \
                 the agent keeps checking and rolls it back if it was applied"
            ));
        }
        let timeout_ms = u64::try_from(self.timeout.as_millis()).unwrap_or(u64::MAX);
        let answer = self
            .helper
            .call(HelperOp::FirewallApply {
                change_id: change_id.clone(),
                change,
                protected,
                timeout_ms,
                extra_ssh_ports,
            })
            .await;
        let verdict = match answer {
            Ok(HelperResult::Applied(p)) => self.activate(&mut st, p, false),
            // P3-B1: the helper ran but gave no answer (timeout, killed, no
            // JSON): it may have applied the change. Its records decide.
            Err(CallError::NoAnswer(why)) => self.settle_unknown_apply(&mut st, &change_id, &why).await,
            Ok(HelperResult::Resolved(r)) => {
                // The verdict carries it to the hub; kept here so a status
                // that still names the record (a failed restore leaves it for
                // the sweeper) never offers Confirm for it (A-L2 / B-L4).
                Self::note(&mut st, r.clone());
                Verdict::failed(r.message.clone()).with_report(ActionReport::FirewallResolution(r))
            }
            Ok(other) => Verdict::failed(format!("unexpected helper answer {other:?}")),
            Err(CallError::Helper(e)) if e.kind == HelperErrorKind::Denied => Verdict::denied(e.message),
            Err(e) => Verdict::failed(e.message()),
        };
        self.changed.notify_one();
        verdict
    }

    /// Make `p` the active change (timer, countdown resync, countdown sent)
    /// and answer `pending` with its report. `adopt`: no hub session bound
    /// yet (after a restart).
    fn activate(self: &Arc<Self>, st: &mut State, p: PendingFirewallChange, adopt: bool) -> Verdict {
        let timeout_ms = u64::try_from(self.timeout.as_millis()).unwrap_or(u64::MAX);
        let left = Duration::from_millis(p.remaining_ms.min(timeout_ms));
        let deadline = Instant::now() + left;
        let id = p.change_id.clone();
        let session = self.session();
        let tasks = self.start_tasks(&id, deadline, adopt && session.is_none());
        let active = Active {
            pending: p,
            deadline,
            session,
            tasks,
        };
        let fresh = active.fresh();
        st.active = Some(active);
        if st.uncertain.as_ref() == Some(&id) {
            st.uncertain = None;
        }
        self.send(AgentMessage::FirewallPending(fresh.clone()));
        Verdict {
            status: ActionStatus::Pending,
            message: format!(
                "applied; confirm connectivity within {} or it rolls back",
                super::helper::human(left)
            ),
            report: Some(ActionReport::FirewallPending(fresh)),
        }
    }

    async fn pending_list(&self) -> Result<(Vec<PendingFirewallChange>, Vec<FirewallChangeResolution>), String> {
        match tokio::time::timeout(RECONCILE_TIMEOUT, self.helper.call(HelperOp::FirewallPendingList)).await {
            Ok(Ok(HelperResult::PendingList { pending, resolved })) => Ok((pending, resolved)),
            Ok(Ok(other)) => Err(format!("unexpected helper answer {other:?}")),
            Ok(Err(e)) => Err(e.message()),
            Err(_) => Err("the helper's records could not be read in time".into()),
        }
    }

    /// An apply without an answer: adopt the helper's record of it, report
    /// its resolution, or (no trace) a plain failure; when even the records
    /// cannot be read, the outcome is unknown until a reconcile.
    async fn settle_unknown_apply(self: &Arc<Self>, st: &mut State, id: &ChangeId, why: &str) -> Verdict {
        match self.pending_list().await {
            Ok((pending, resolved)) => {
                if let Some(p) = pending.into_iter().find(|p| &p.change_id == id) {
                    tracing::warn!(change_id = %id, "the helper did not answer the apply but recorded it as pending; adopting it");
                    self.activate(st, p, false)
                } else if let Some(r) = resolved.into_iter().find(|r| &r.change_id == id) {
                    Self::note(st, r.clone());
                    Verdict::failed(format!("{why}; {}", r.message)).with_report(ActionReport::FirewallResolution(r))
                } else {
                    Verdict::failed(format!("{why}; the helper has no record of change {id}: nothing was applied"))
                }
            }
            Err(e) => {
                tracing::warn!(change_id = %id, "apply without an answer and the helper's records are unreadable: {e}");
                st.uncertain = Some(id.clone());
                Verdict::failed(format!(
                    "{why}; outcome unknown (the helper's records could not be read: {e}); \
                     the agent keeps checking and rolls the change back if it was applied"
                ))
            }
        }
    }

    /// Line the switch up with the helper's own view (every snapshot, with
    /// the helper's firewall status; P3-B1, G2-L1, P3R2-M1).
    ///
    /// `status` was read before the switch was free, so anything may have
    /// happened since (confirm, rollback, the deadline, hub loss, an ack, a
    /// recover): it is only a hint that a fresh look is needed. The fresh
    /// look is the helper's pending list, read under the switch, and only
    /// what it shows is acted on:
    /// - the active change: still pending, it runs on; resolved by the
    ///   helper, that resolution ends it; neither (no record, no resolution:
    ///   nothing to roll back, nothing to tell), it ends now as
    ///   `rollback_failed` with "outcome unknown, check by hand";
    /// - an unknown apply is settled (adopted, its resolution, or nothing applied);
    /// - a pending record this agent does not manage is adopted (an expired
    ///   one rolls back now), unless this agent already resolved that id;
    /// - a resolution the helper made on its own (the sweeper) is sent.
    ///
    /// Skipped while a transition holds the switch.
    pub async fn reconcile(self: &Arc<Self>, status: &FirewallStatus) {
        if status.state != ModuleState::Available {
            return;
        }
        // A transition (apply, rollback retries) may hold the switch for long:
        // wait briefly, else the next snapshot tries again.
        let Ok(mut st) = tokio::time::timeout(RECONCILE_LOCK_WAIT, self.state.lock()).await else { return };
        let hint = status.pending.as_ref().map(|p| p.change_id.clone());
        let active = st.active.as_ref().map(|a| a.pending.change_id.clone());
        let watched = st.sweeper_watch.iter().any(|w| Some(w) != hint.as_ref());
        if st.uncertain.is_none() && hint == active && !watched {
            return;
        }
        let Ok((pending, resolved)) = self.pending_list().await else { return };
        let mut changed = false;
        let helper_resolution = |id: &ChangeId| resolved.iter().find(|r| &r.change_id == id).cloned();

        // The active change.
        if let Some(a) = active {
            if !pending.iter().any(|p| p.change_id == a) {
                let res = helper_resolution(&a).unwrap_or_else(|| {
                    tracing::warn!(change_id = %a, "the helper has no record and no resolution of the pending firewall change");
                    FirewallChangeResolution {
                        change_id: a.clone(),
                        change: st
                            .active
                            .as_ref()
                            .map(|x| x.pending.change.clone())
                            .unwrap_or(FirewallChange::SetDefaultIncoming { policy: crabeye_proto::FirewallPolicy::Allow }),
                        outcome: FirewallChangeOutcome::RollbackFailed,
                        message: format!(
                            "outcome unknown: the helper has no record of change {a} (no pending record, no \
                             resolution), so it cannot be rolled back or confirmed; check the firewall by hand"
                        ),
                        finished_at_ms: now_unix_ms(),
                    }
                });
                self.finish_locked(&mut st, res);
                changed = true;
            }
        }

        // An apply whose outcome was not known.
        if let Some(u) = st.uncertain.clone() {
            if let Some(p) = pending.iter().find(|p| p.change_id == u).cloned() {
                if st.active.is_none() {
                    let _ = self.activate(&mut st, p, false);
                    changed = true;
                }
            } else {
                st.uncertain = None;
                let res = helper_resolution(&u).unwrap_or_else(|| FirewallChangeResolution {
                    change_id: u.clone(),
                    change: FirewallChange::SetDefaultIncoming { policy: crabeye_proto::FirewallPolicy::Allow },
                    outcome: FirewallChangeOutcome::ApplyFailed,
                    message: "the helper has no record of this change: nothing was applied".into(),
                    finished_at_ms: now_unix_ms(),
                });
                self.remember(&mut st, res);
                changed = true;
            }
        }

        // Pending records this agent does not manage (oldest first).
        for p in &pending {
            if st.active.as_ref().is_some_and(|a| a.pending.change_id == p.change_id)
                || st.uncertain.as_ref() == Some(&p.change_id)
            {
                continue;
            }
            match st.resolved_here(&p.change_id).map(|r| r.outcome) {
                // Left for the sweeper (a failed restore keeps the record).
                Some(FirewallChangeOutcome::RollbackFailed) => continue,
                Some(_) => {
                    // Resolved here, yet the helper holds a record (an apply
                    // judged "nothing applied" that recorded itself later):
                    // never offered for confirmation; restored.
                    tracing::warn!(change_id = %p.change_id, "the helper holds a record of a change already resolved here; rolling it back");
                    self.resolve_locked(&mut st, &p.change_id, RollbackCause::Timeout).await;
                    changed = true;
                }
                None if st.active.is_none() => {
                    tracing::warn!(change_id = %p.change_id, "the helper holds a pending firewall change this agent did not manage; adopting it");
                    let _ = self.activate(&mut st, p.clone(), false);
                    if p.remaining_ms == 0 {
                        self.resolve_locked(&mut st, &p.change_id, RollbackCause::Timeout).await;
                    }
                    changed = true;
                }
                // A second record while one runs: adopted once that one ends.
                None => {}
            }
        }

        // Resolutions the helper made on its own.
        for r in &resolved {
            match st.resolved_here(&r.change_id).map(|x| x.outcome) {
                None => {
                    self.remember(&mut st, r.clone());
                    changed = true;
                }
                Some(FirewallChangeOutcome::RollbackFailed) if r.outcome != FirewallChangeOutcome::RollbackFailed => {
                    self.remember(&mut st, r.clone());
                    changed = true;
                }
                Some(_) => {}
            }
        }
        st.sweeper_watch.retain(|w| pending.iter().any(|p| &p.change_id == w));
        if changed {
            self.changed.notify_one();
        }
    }

    /// Keep a resolution as known here (the "too late" answers, no
    /// re-adoption, the sweeper watch) without queuing it for the hub.
    fn note(st: &mut State, res: FirewallChangeResolution) {
        st.sweeper_watch.retain(|w| w != &res.change_id);
        if res.outcome == FirewallChangeOutcome::RollbackFailed {
            st.sweeper_watch.push(res.change_id.clone());
        }
        st.recent.retain(|r| r.change_id != res.change_id);
        st.recent.push_back(res);
        while st.recent.len() > RECENT_KEEP {
            st.recent.pop_front();
        }
    }

    /// Keep a resolution until acked and tell the hub (no active change).
    fn remember(&self, st: &mut State, res: FirewallChangeResolution) {
        st.unacked.retain(|r| r.change_id != res.change_id);
        st.unacked.push(res.clone());
        Self::note(st, res.clone());
        self.send(AgentMessage::FirewallResolved(res));
    }

    fn too_late(st: &State, id: &ChangeId) -> Option<Verdict> {
        let r = st.resolved_here(id)?;
        Some(match r.outcome {
            FirewallChangeOutcome::Confirmed => Verdict::succeeded(format!("change {id} was already confirmed")),
            o => Verdict::failed(format!("too late: the change was already {}", outcome_text(o))),
        })
    }

    /// `ConfirmFirewallChange`.
    pub async fn confirm(self: &Arc<Self>, id: &ChangeId) -> Verdict {
        let mut st = self.state.lock().await;
        if !st.active.as_ref().is_some_and(|a| &a.pending.change_id == id) {
            return Self::too_late(&st, id)
                .unwrap_or_else(|| Verdict::failed(format!("no pending firewall change {id}")));
        }
        match self.helper.call(HelperOp::FirewallConfirm { change_id: id.clone() }).await {
            Ok(HelperResult::Resolved(r)) => {
                self.finish_locked(&mut st, r.clone());
                Verdict::succeeded(format!("change {id} confirmed; it stays"))
            }
            Ok(other) => Verdict::failed(format!("unexpected helper answer {other:?}")),
            Err(CallError::Helper(e)) if e.kind == HelperErrorKind::Expired => {
                let r = self.resolve_locked(&mut st, id, RollbackCause::Timeout).await;
                Verdict::failed(format!("too late: the change was already {}", outcome_text(r.outcome)))
            }
            // No answer (it may have taken effect) or no such pending change:
            // the helper's records say what happened.
            Err(e @ (CallError::NoAnswer(_) | CallError::Helper(HelperError { kind: HelperErrorKind::NotFound, .. }))) => {
                match self.pending_list().await {
                    Ok((_, resolved)) => match resolved.into_iter().find(|r| &r.change_id == id) {
                        Some(r) => {
                            let outcome = r.outcome;
                            self.finish_locked(&mut st, r);
                            match outcome {
                                FirewallChangeOutcome::Confirmed => Verdict::succeeded(format!("change {id} confirmed; it stays")),
                                o => Verdict::failed(format!("too late: the change was already {}", outcome_text(o))),
                            }
                        }
                        None => Verdict::failed(e.message()),
                    },
                    Err(_) => Verdict::failed(e.message()),
                }
            }
            Err(e) => Verdict::failed(e.message()),
        }
    }

    /// `RollbackFirewallChange` ("Rollback now").
    pub async fn rollback(self: &Arc<Self>, id: &ChangeId) -> Verdict {
        let mut st = self.state.lock().await;
        if !st.active.as_ref().is_some_and(|a| &a.pending.change_id == id) {
            return match Self::too_late(&st, id) {
                Some(_) => Verdict::failed(format!("change {id} is no longer pending")),
                None => Verdict::failed(format!("no pending firewall change {id}")),
            };
        }
        let r = self.resolve_locked(&mut st, id, RollbackCause::Operator).await;
        if r.outcome == FirewallChangeOutcome::RollbackFailed {
            Verdict::failed(r.message)
        } else {
            Verdict::succeeded(format!("change {id} rolled back; previous rules restored"))
        }
    }

    /// The hub stored a resolution: forget it here and in the helper.
    pub async fn ack(self: &Arc<Self>, id: &ChangeId) {
        self.state.lock().await.unacked.retain(|r| &r.change_id != id);
        if let Err(e) = self.helper.call(HelperOp::FirewallAck { change_id: id.clone() }).await {
            tracing::debug!(change_id = %id, "helper ack failed: {}", e.message());
        }
    }

    /// Agent start: pick up what the helper persisted. An expired pending
    /// change rolls back now (`agent_restart`); one with time left resumes
    /// (capped by the configured timeout) and rolls back if no hub session
    /// comes within [`RESUME_SESSION_GRACE`]. Unacked resolutions are queued.
    pub async fn recover(self: &Arc<Self>) {
        // Under the switch: a reconcile that ran first may already manage a
        // record (P3R2-M1).
        let mut st = self.state.lock().await;
        let (pending, resolved) = match self.helper.call(HelperOp::FirewallPendingList).await {
            Ok(HelperResult::PendingList { pending, resolved }) => (pending, resolved),
            Ok(_) => return,
            Err(e) => {
                tracing::debug!("no firewall state to recover: {}", e.message());
                return;
            }
        };
        for r in resolved {
            if st.resolved_here(&r.change_id).is_none() {
                st.unacked.push(r.clone());
                Self::note(&mut st, r);
            }
        }
        for p in pending {
            if st.active.as_ref().is_some_and(|a| a.pending.change_id == p.change_id)
                || st.resolved_here(&p.change_id).is_some()
            {
                continue;
            }
            if st.active.is_some() {
                self.resolve_locked(&mut st, &p.change_id, RollbackCause::AgentRestart).await;
                continue;
            }
            if p.remaining_ms == 0 {
                tracing::warn!(change_id = %p.change_id, "pending firewall change expired while the agent was down; rolling back");
                st.active = Some(Active {
                    pending: p.clone(),
                    deadline: Instant::now(),
                    session: None,
                    tasks: Vec::new(),
                });
                self.resolve_locked(&mut st, &p.change_id, RollbackCause::AgentRestart).await;
            } else {
                let left = Duration::from_millis(p.remaining_ms).min(self.timeout);
                let deadline = Instant::now() + left;
                tracing::warn!(change_id = %p.change_id, "resuming a pending firewall change ({} s left)", left.as_secs());
                let tasks = self.start_tasks(&p.change_id, deadline, true);
                st.active = Some(Active {
                    pending: p,
                    deadline,
                    session: self.session(),
                    tasks,
                });
            }
        }
        self.changed.notify_one();
    }
}
