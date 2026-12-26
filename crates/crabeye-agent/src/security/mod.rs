//! Phase 3 security: Fail2ban, the firewall with its dead-man's switch and
//! Effective Exposure, all through `crabeye-sec-helper` (the only privileged
//! code). The agent works without the helper: capability states and
//! snapshots then say Restricted / Unavailable, and exposure still runs
//! with an unknown firewall.
//!
//! Guards run here first (before any helper call), with the hub's and the
//! operators' addresses from `ExecuteSecurityAction` plus the hub address
//! this agent's own connection sees; the helper runs them again as root.

pub mod deadman;
pub mod helper;

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use tokio::sync::Notify;

use crabeye_proto::fail2ban::{whitelist_add_refusal, whitelist_remove_refusal, JailName, WhitelistScope};
use crabeye_proto::sec_helper::{HelperErrorKind, HelperOp, HelperProbe, HelperResult};
use crabeye_proto::security::ip_protection_reason;
use crabeye_proto::{
    effective_exposure, firewall_change_refusal, ActionRequest, ActionStatus, DockerSnapshot, Fail2banSnapshot,
    FirewallStatus, ModuleState, ProcessInfo, ProtectedIps, Proto, SecuritySnapshot,
    SECURITY_SNAPSHOT_INTERVAL_MS,
};

use crate::actions::{now_unix_ms, Verdict};
use crate::config::AgentConfig;
use crate::docker::DockerModule;
use crate::procfs::{ProcFs, ProcessCollector, SelfIdentity};
use deadman::DeadMan;
use helper::{CallError, HelperRunner, SecHelper};

/// Jail settings (bantime, findtime, maxretry, ignoreip) are re-read after this long.
pub const JAIL_SETTINGS_TTL: Duration = Duration::from_secs(300);
/// At most this many jails' settings per snapshot (each costs four
/// `fail2ban-client` runs in the helper, P3-M4).
pub const JAIL_SETTINGS_PER_SNAPSHOT: usize = 3;

#[derive(Debug, Clone)]
struct JailSettings {
    at: tokio::time::Instant,
    bantime_secs: Option<i64>,
    findtime_secs: Option<i64>,
    maxretry: Option<u32>,
    ignore_ips: Vec<String>,
}

/// What the agent remembers of the jails between snapshots.
#[derive(Debug, Default)]
struct JailCache {
    /// Jail names of the last snapshot, in its order.
    known: Vec<JailName>,
    settings: HashMap<JailName, JailSettings>,
}

impl JailCache {
    /// Jails whose settings are missing or stale, missing first, then oldest.
    fn wanted(&self, now: tokio::time::Instant) -> Vec<JailName> {
        let mut out: Vec<(Option<tokio::time::Instant>, usize, JailName)> = self
            .known
            .iter()
            .enumerate()
            .filter_map(|(i, j)| match self.settings.get(j) {
                None => Some((None, i, j.clone())),
                Some(s) if now.saturating_duration_since(s.at) >= JAIL_SETTINGS_TTL => Some((Some(s.at), i, j.clone())),
                Some(_) => None,
            })
            .collect();
        out.sort_by_key(|(at, i, _)| (at.is_some(), *at, *i));
        out.into_iter().take(JAIL_SETTINGS_PER_SNAPSHOT).map(|(_, _, j)| j).collect()
    }

    /// Store what was asked for, fill the rest from the cache.
    fn merge(&mut self, snap: &mut Fail2banSnapshot, asked: &[JailName], now: tokio::time::Instant) {
        for j in &mut snap.jails {
            if asked.contains(&j.name) {
                self.settings.insert(
                    j.name.clone(),
                    JailSettings {
                        at: now,
                        bantime_secs: j.bantime_secs,
                        findtime_secs: j.findtime_secs,
                        maxretry: j.maxretry,
                        ignore_ips: j.ignore_ips.clone(),
                    },
                );
            } else if let Some(c) = self.settings.get(&j.name) {
                j.bantime_secs = j.bantime_secs.or(c.bantime_secs);
                j.findtime_secs = c.findtime_secs;
                j.maxretry = c.maxretry;
                j.ignore_ips = c.ignore_ips.clone();
            }
        }
        if snap.state == ModuleState::Available {
            self.known = snap.jails.iter().map(|j| j.name.clone()).collect();
            self.settings.retain(|k, _| self.known.contains(k));
        }
    }

    /// A whitelist change: these jails' ignoreip is stale.
    fn invalidate(&mut self, scope: &WhitelistScope) {
        match scope {
            WhitelistScope::Global => self.settings.clear(),
            WhitelistScope::Jail { jail } => {
                self.settings.remove(jail);
            }
        }
    }
}

/// Process name whose listening TCP ports count as SSH ports.
const SSHD_NAME: &str = "sshd";
/// Longest the Docker part of a snapshot may take.
const DOCKER_SNAPSHOT_TIMEOUT: Duration = Duration::from_secs(5);

/// Helper, Fail2ban and firewall states from the last probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeStates {
    pub helper: ModuleState,
    pub helper_detail: Option<String>,
    pub fail2ban: ModuleState,
    pub firewall: ModuleState,
    /// Phase 4: SMART through the helper (an older helper reads Unavailable).
    pub smart: ModuleState,
    pub smart_detail: Option<String>,
}

impl ProbeStates {
    pub fn from_probe(r: Result<HelperProbe, CallError>) -> Self {
        match r {
            Ok(p) => Self {
                helper: if p.privileged { ModuleState::Available } else { ModuleState::Restricted },
                helper_detail: (!p.privileged)
                    .then(|| p.fail2ban_detail.clone().unwrap_or_else(|| "crabeye-sec-helper is not running as root".into())),
                fail2ban: p.fail2ban,
                firewall: p.firewall,
                // An older helper has no smart fields (Unavailable, no detail).
                smart_detail: match (&p.smart, &p.smart_detail) {
                    (ModuleState::Unavailable, None) => {
                        Some(crate::storage::smart::SMART_HELPER_TOO_OLD.to_string())
                    }
                    (_, d) => d.clone(),
                },
                smart: p.smart,
            },
            Err(CallError::Unavailable(m)) => Self {
                helper: ModuleState::Unavailable,
                helper_detail: Some(m.clone()),
                fail2ban: ModuleState::Unavailable,
                firewall: ModuleState::Unavailable,
                smart: ModuleState::Unavailable,
                smart_detail: Some(m.clone()),
            },
            Err(e) => Self {
                helper: ModuleState::Restricted,
                helper_detail: Some(e.message()),
                fail2ban: ModuleState::Restricted,
                firewall: ModuleState::Restricted,
                smart: ModuleState::Restricted,
                smart_detail: Some(e.message()),
            },
        }
    }
}

pub struct SecurityModule {
    helper: Arc<dyn SecHelper>,
    pub deadman: Arc<DeadMan>,
    changed: Arc<Notify>,
    hub_ips: StdMutex<Vec<IpAddr>>,
    last_probe: StdMutex<Option<ProbeStates>>,
    jails: StdMutex<JailCache>,
    collector: Option<Arc<StdMutex<ProcessCollector>>>,
    docker: Option<Arc<DockerModule>>,
    pub snapshot_every: Duration,
}

fn state_of(e: &CallError) -> ModuleState {
    match e {
        CallError::Unavailable(_) => ModuleState::Unavailable,
        CallError::Restricted(_) | CallError::NoAnswer(_) => ModuleState::Restricted,
        CallError::Helper(h) if h.kind == HelperErrorKind::Restricted => ModuleState::Restricted,
        CallError::Helper(_) => ModuleState::Unavailable,
    }
}

impl SecurityModule {
    /// The module with any helper (tests pass fakes); no processes or Docker.
    pub fn new(helper: Arc<dyn SecHelper>, confirm_timeout: Duration) -> Self {
        let changed = Arc::new(Notify::new());
        Self {
            deadman: DeadMan::new(helper.clone(), confirm_timeout, changed.clone()),
            helper,
            changed,
            hub_ips: StdMutex::new(Vec::new()),
            last_probe: StdMutex::new(None),
            jails: StdMutex::new(JailCache::default()),
            collector: None,
            docker: None,
            snapshot_every: Duration::from_millis(SECURITY_SNAPSHOT_INTERVAL_MS),
        }
    }

    /// The real helper from the config, the host's `/proc` and Docker.
    pub fn for_config(cfg: &AgentConfig, fs: ProcFs, me: SelfIdentity, docker: Option<Arc<DockerModule>>) -> Self {
        let runner = HelperRunner::from_config(&cfg.sec_helper);
        let mut m = Self::new(
            Arc::new(runner),
            Duration::from_millis(cfg.sec_helper.firewall_confirm_timeout_ms),
        );
        m.collector = Some(Arc::new(StdMutex::new(ProcessCollector::new(fs, me))));
        m.docker = docker;
        m
    }

    pub fn helper(&self) -> Arc<dyn SecHelper> {
        self.helper.clone()
    }

    /// Notified after actions and transitions (the Security topic re-sends).
    pub fn changed(&self) -> Arc<Notify> {
        self.changed.clone()
    }

    /// The hub address this agent's connection sees (set per session).
    pub fn set_hub_ips(&self, ips: Vec<IpAddr>) {
        *self.hub_ips.lock().unwrap_or_else(|e| e.into_inner()) = ips;
    }

    pub fn hub_ips(&self) -> Vec<IpAddr> {
        self.hub_ips.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Probe the helper now (capabilities: helper, Fail2ban, firewall).
    pub async fn probe(&self) -> ProbeStates {
        let r = match self.helper.call(HelperOp::Probe).await {
            Ok(HelperResult::Probe(p)) => Ok(p),
            Ok(_) => Err(CallError::Restricted("helper answered Probe with something else".into())),
            Err(e) => Err(e),
        };
        let states = ProbeStates::from_probe(r);
        *self.last_probe.lock().unwrap_or_else(|e| e.into_inner()) = Some(states.clone());
        states
    }

    async fn probe_states(&self) -> ProbeStates {
        let cached = self.last_probe.lock().unwrap_or_else(|e| e.into_inner()).clone();
        match cached {
            Some(s) => s,
            None => self.probe().await,
        }
    }

    async fn processes(&self) -> Vec<ProcessInfo> {
        let Some(c) = self.collector.clone() else {
            return Vec::new();
        };
        tokio::task::spawn_blocking(move || c.lock().unwrap_or_else(|e| e.into_inner()).snapshot().processes)
            .await
            .unwrap_or_default()
    }

    async fn docker_snapshot(&self) -> Option<DockerSnapshot> {
        let d = self.docker.clone()?;
        let snap = tokio::time::timeout(DOCKER_SNAPSHOT_TIMEOUT, d.snapshot()).await.ok()?;
        (snap.state == ModuleState::Available).then_some(snap)
    }

    /// Ports an `sshd` process listens on (TCP), added to the firewall's SSH
    /// ports before any guard runs.
    pub fn sshd_ports(processes: &[ProcessInfo]) -> Vec<u16> {
        let mut out: Vec<u16> = Vec::new();
        for p in processes.iter().filter(|p| p.name == SSHD_NAME) {
            for l in p.listening_ports.iter().filter(|l| l.proto == Proto::Tcp) {
                if !out.contains(&l.port) {
                    out.push(l.port);
                }
            }
        }
        out
    }

    fn union_ssh(fw: &mut FirewallStatus, extra: &[u16]) {
        for p in extra {
            if !fw.ssh_ports.contains(p) {
                fw.ssh_ports.push(*p);
            }
        }
    }

    async fn firewall_status(&self) -> Result<FirewallStatus, CallError> {
        match self.helper.call(HelperOp::FirewallStatus).await? {
            HelperResult::Firewall(s) => Ok(s),
            other => Err(CallError::Restricted(format!("unexpected helper answer {other:?}"))),
        }
    }

    /// One `Security` topic frame.
    pub async fn snapshot(&self) -> SecuritySnapshot {
        let probe = self.probe_states().await;
        let now = tokio::time::Instant::now();
        let asked = self.jails.lock().unwrap_or_else(|e| e.into_inner()).wanted(now);
        let mut fail2ban = match self.helper.call(HelperOp::Fail2banStatus { settings_for: asked.clone() }).await {
            Ok(HelperResult::Fail2ban(mut s)) => {
                self.jails.lock().unwrap_or_else(|e| e.into_inner()).merge(&mut s, &asked, now);
                s
            }
            Ok(other) => Fail2banSnapshot::unavailable(ModuleState::Restricted, format!("unexpected helper answer {other:?}")),
            Err(e) => Fail2banSnapshot::unavailable(state_of(&e), e.message()),
        };
        let mut firewall = match self.firewall_status().await {
            Ok(s) => s,
            Err(e) => FirewallStatus::unavailable(state_of(&e), e.message()),
        };
        // The helper's own view settles what the switch does not know
        // (P3-B1: an adopted or unknown apply; G2-L1: the sweeper's word).
        self.deadman.reconcile(&firewall).await;
        let processes = self.processes().await;
        Self::union_ssh(&mut firewall, &Self::sshd_ports(&processes));
        if let Some(p) = self.deadman.current().await {
            firewall.pending = Some(p);
        }
        let hub = ProtectedIps {
            hub: self.hub_ips(),
            operators: Vec::new(),
        };
        for jail in &mut fail2ban.jails {
            for b in &mut jail.banned {
                if b.protected_reason.is_none() {
                    b.protected_reason = ip_protection_reason(b.ip, &hub);
                }
            }
        }
        let docker = self.docker_snapshot().await;
        let (exposure, exposure_truncated) = effective_exposure(&processes, docker.as_ref(), Some(&firewall));
        SecuritySnapshot {
            ts_unix_ms: now_unix_ms(),
            helper: probe.helper,
            helper_detail: probe.helper_detail,
            fail2ban,
            firewall,
            exposure,
            exposure_truncated,
        }
    }

    fn done(r: Result<HelperResult, CallError>) -> Verdict {
        match r {
            Ok(HelperResult::Done { message }) => Verdict::succeeded(message),
            Ok(other) => Verdict::failed(format!("unexpected helper answer {other:?}")),
            Err(CallError::Helper(e)) if e.kind == HelperErrorKind::Denied => Verdict::denied(e.message),
            Err(e) => Verdict::failed(e.message()),
        }
    }

    /// Run one security action: guards first, then the helper.
    pub async fn execute(&self, action_id: &str, request: &ActionRequest, protected: &ProtectedIps) -> Verdict {
        let protected = protected.merged(&ProtectedIps {
            hub: self.hub_ips(),
            operators: Vec::new(),
        });
        let verdict = match request {
            ActionRequest::BanIp { jail, ip } => match ip_protection_reason(*ip, &protected) {
                Some(why) => Verdict::denied(why),
                None => Self::done(
                    self.helper
                        .call(HelperOp::Fail2banBan {
                            jail: jail.clone(),
                            ip: *ip,
                            protected: protected.clone(),
                        })
                        .await,
                ),
            },
            ActionRequest::UnbanIp { jail, ip } => Self::done(
                self.helper
                    .call(HelperOp::Fail2banUnban { jail: jail.clone(), ip: *ip })
                    .await,
            ),
            ActionRequest::AddWhitelist { scope, cidr } => match whitelist_add_refusal(cidr) {
                Some(why) => Verdict::denied(why),
                None => Self::done(
                    self.helper
                        .call(HelperOp::WhitelistAdd { scope: scope.clone(), cidr: *cidr })
                        .await,
                ),
            },
            ActionRequest::RemoveWhitelist { scope, cidr } => match whitelist_remove_refusal(cidr, &protected) {
                Some(why) => Verdict::denied(why),
                None => Self::done(
                    self.helper
                        .call(HelperOp::WhitelistRemove {
                            scope: scope.clone(),
                            cidr: *cidr,
                            protected: protected.clone(),
                        })
                        .await,
                ),
            },
            ActionRequest::FirewallChange { change } => {
                match self.firewall_status().await {
                    Err(e) => Verdict::failed(e.message()),
                    Ok(mut status) => {
                        let procs = self.processes().await;
                        let seen = Self::sshd_ports(&procs);
                        Self::union_ssh(&mut status, &seen);
                        if let Some(p) = self.deadman.current().await {
                            status.pending = Some(p);
                        }
                        match firewall_change_refusal(change, &status, &protected) {
                            Some(why) => Verdict::denied(why),
                            // The helper adds the ports this agent sees (P3-M2).
                            None => {
                                self.deadman
                                    .apply_with_ssh(action_id, change.clone(), protected.clone(), seen)
                                    .await
                            }
                        }
                    }
                }
            }
            ActionRequest::ConfirmFirewallChange { change_id } => self.deadman.confirm(change_id).await,
            ActionRequest::RollbackFirewallChange { change_id } => self.deadman.rollback(change_id).await,
            _ => Verdict::failed("not a security action"),
        };
        if verdict.status == ActionStatus::Succeeded {
            if let ActionRequest::AddWhitelist { scope, .. } | ActionRequest::RemoveWhitelist { scope, .. } = request {
                self.jails.lock().unwrap_or_else(|e| e.into_inner()).invalidate(scope);
            }
        }
        self.changed.notify_one();
        verdict
    }
}
