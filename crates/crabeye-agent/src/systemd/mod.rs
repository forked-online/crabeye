//! systemd units over D-Bus (zbus): bus probing per scope, unit lists, change
//! signals and guarded start/stop/restart/reload. No `systemctl`, no shell.

pub mod bus;
pub mod guard;
pub mod journal;
pub mod watch;

use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use futures_util::stream::{self, BoxStream};
use futures_util::StreamExt;
use tokio::sync::RwLock;
use zbus::Connection;

use crabeye_proto::{
    blocked_unit_actions, power_state_reason, unit_action_refusal, unit_protection_reason, ActionRequest, ModuleState, SystemdScopeStatus,
    SystemdUnitAction, SystemdUnitInfo, SystemdUnitsSnapshot, UnitActiveState, UnitName, UnitRef,
    UnitScope, MAX_UNITS_PER_SNAPSHOT,
};

use crate::actions::{now_unix_ms, AsyncActionHandler, BoxFuture, Verdict};
use crate::config::AgentConfig;
use bus::{ConnectFailure, ManagerProxy, ServiceProxy, UnitProxy};

/// Unit types listed in snapshots.
pub const LISTED_PATTERNS: &[&str] = &["*.service", "*.socket", "*.timer"];
/// How long an action waits for its job's `JobRemoved` (the hub waits 10 s).
pub const DEFAULT_JOB_TIMEOUT: Duration = Duration::from_secs(8);
/// The audit message for a job that did not finish in time (open question Q2).
pub const JOB_STILL_RUNNING: &str =
    "outcome unknown: the job was still running; check the unit's state";

const SYSTEMD_NAME: &str = "org.freedesktop.systemd1";

/// Where to look for buses and what to refuse.
#[derive(Debug, Clone)]
pub struct SystemdSettings {
    pub system_bus_path: PathBuf,
    /// User bus sockets; the owner uid of each socket file names its scope.
    pub user_bus_paths: Vec<PathBuf>,
    pub extra_protected_units: Vec<String>,
    /// The uid this agent runs as (a user bus of another uid is read-only).
    pub agent_uid: u32,
    pub job_timeout: Duration,
    pub connect_timeout: Duration,
    /// Longest a probe or list call may wait for the bus (a hung systemd or
    /// bus must not block `Hello`, a snapshot or the next re-probe forever).
    pub call_timeout: Duration,
    /// One deadline for a whole unit action (guard, every call and the job
    /// wait), below the hub's 10 s wait so the verdict always reaches it
    /// (round 4, R4-L2).
    pub action_deadline: Duration,
}

/// Default for [`SystemdSettings::call_timeout`].
pub const DEFAULT_CALL_TIMEOUT: Duration = Duration::from_secs(5);
/// Default for [`SystemdSettings::action_deadline`]: below the hub's 10 s.
pub const DEFAULT_ACTION_DEADLINE: Duration = Duration::from_secs(9);

impl SystemdSettings {
    /// From the agent config plus `$XDG_RUNTIME_DIR/bus` when that is set.
    pub fn from_config(cfg: &AgentConfig) -> Self {
        let mut user_bus_paths = cfg.user_bus_paths.clone();
        if let Some(xdg) = std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
            let p = PathBuf::from(xdg).join("bus");
            if !user_bus_paths.contains(&p) {
                user_bus_paths.push(p);
            }
        }
        Self {
            system_bus_path: cfg.system_bus_path.clone(),
            user_bus_paths,
            extra_protected_units: cfg.extra_protected_units.clone(),
            agent_uid: nix::unistd::geteuid().as_raw(),
            job_timeout: DEFAULT_JOB_TIMEOUT,
            connect_timeout: Duration::from_secs(2),
            call_timeout: DEFAULT_CALL_TIMEOUT,
            action_deadline: DEFAULT_ACTION_DEADLINE,
        }
    }
}

struct Bus {
    scope: UnitScope,
    status: SystemdScopeStatus,
    conn: Option<Connection>,
    /// Why actions on this scope are refused (another uid's user bus, Q1).
    read_only: Option<String>,
}

#[derive(Default)]
struct Probed {
    done: bool,
    buses: Vec<Bus>,
}

/// One agent's view of systemd: the system manager and any user managers.
pub struct SystemdModule {
    settings: SystemdSettings,
    probed: RwLock<Probed>,
}

fn status(scope: UnitScope, state: ModuleState, detail: Option<String>) -> SystemdScopeStatus {
    SystemdScopeStatus {
        scope,
        state,
        detail,
    }
}

fn rank(state: ModuleState) -> u8 {
    match state {
        ModuleState::Available => 2,
        ModuleState::Restricted => 1,
        ModuleState::Unavailable => 0,
    }
}

impl SystemdModule {
    pub fn new(settings: SystemdSettings) -> Self {
        Self {
            settings,
            probed: RwLock::new(Probed::default()),
        }
    }

    pub fn settings(&self) -> &SystemdSettings {
        &self.settings
    }

    /// Connect to every bus again and record its state. Returns the statuses.
    pub async fn probe(&self) -> Vec<SystemdScopeStatus> {
        let mut buses = vec![self.probe_system().await];
        let mut seen_uids = Vec::new();
        let mut seen_paths: Vec<&PathBuf> = Vec::new();
        for path in &self.settings.user_bus_paths {
            if seen_paths.contains(&path) {
                continue;
            }
            seen_paths.push(path);
            let Ok(meta) = std::fs::metadata(path) else {
                // Missing (or unreadable directory): this bus is not reported.
                continue;
            };
            let uid = meta.uid();
            if seen_uids.contains(&uid) {
                continue;
            }
            seen_uids.push(uid);
            if let Some(bus) = self.probe_user(path, uid).await {
                buses.push(bus);
            }
        }
        let statuses = buses.iter().map(|b| b.status.clone()).collect();
        *self.probed.write().await = Probed { done: true, buses };
        statuses
    }

    async fn ensure_probed(&self) {
        if !self.probed.read().await.done {
            self.probe().await;
        }
    }

    async fn probe_system(&self) -> Bus {
        let scope = UnitScope::System;
        let path = &self.settings.system_bus_path;
        let (status, conn) = match bus::connect(path, self.settings.connect_timeout).await {
            Err(ConnectFailure::Missing) => (
                status(
                    scope,
                    ModuleState::Unavailable,
                    Some(format!("no {}", path.display())),
                ),
                None,
            ),
            Err(ConnectFailure::Denied(d)) => (status(scope, ModuleState::Restricted, Some(d)), None),
            Err(ConnectFailure::Unusable(d)) => {
                (status(scope, ModuleState::Unavailable, Some(d)), None)
            }
            Ok(conn) => {
                let (state, detail) = self.check_manager_bounded(&conn).await;
                let keep = (state == ModuleState::Available).then_some(conn);
                (status(scope, state, detail), keep)
            }
        };
        Bus {
            scope,
            status,
            conn,
            read_only: None,
        }
    }

    async fn probe_user(&self, path: &std::path::Path, uid: u32) -> Option<Bus> {
        let scope = UnitScope::User { uid };
        let me = self.settings.agent_uid;
        let other = uid != me;
        let (status, conn, read_only) = match bus::connect(path, self.settings.connect_timeout).await
        {
            Err(ConnectFailure::Missing) => return None,
            Err(ConnectFailure::Denied(d)) => {
                let detail = if other {
                    format!("uid {uid} bus rejects agent uid {me} ({d})")
                } else {
                    d
                };
                (status(scope, ModuleState::Restricted, Some(detail)), None, None)
            }
            Err(ConnectFailure::Unusable(d)) => {
                (status(scope, ModuleState::Unavailable, Some(d)), None, None)
            }
            Ok(conn) => {
                let (state, detail) = self.check_manager_bounded(&conn).await;
                match state {
                    ModuleState::Available if other => {
                        let why = format!(
                            "read-only: this is uid {uid}'s user bus and the agent runs as uid {me}; \
                             acting on these units needs an agent running as uid {uid}"
                        );
                        (
                            status(scope, ModuleState::Restricted, Some(why.clone())),
                            Some(conn),
                            Some(why),
                        )
                    }
                    ModuleState::Available => (status(scope, state, detail), Some(conn), None),
                    _ => (status(scope, state, detail), None, None),
                }
            }
        };
        Some(Bus {
            scope,
            status,
            conn,
            read_only,
        })
    }

    async fn check_manager_bounded(&self, conn: &Connection) -> (ModuleState, Option<String>) {
        let limit = self.settings.call_timeout;
        match tokio::time::timeout(limit, check_manager(conn)).await {
            Ok(r) => r,
            Err(_) => (
                ModuleState::Unavailable,
                Some(format!(
                    "systemd did not answer within {} ms (hung bus or manager)",
                    limit.as_millis()
                )),
            ),
        }
    }

    /// `(systemd_system, systemd_user)` from the last probe (probing first if needed).
    pub async fn capabilities(&self) -> (ModuleState, ModuleState) {
        self.ensure_probed().await;
        let probed = self.probed.read().await;
        let mut system = ModuleState::Unavailable;
        let mut user = ModuleState::Unavailable;
        for b in &probed.buses {
            match b.scope {
                UnitScope::System => system = b.status.state,
                UnitScope::User { .. } => {
                    if rank(b.status.state) > rank(user) {
                        user = b.status.state;
                    }
                }
            }
        }
        (system, user)
    }

    /// Every unit of every usable scope, with the scope statuses.
    pub async fn snapshot(&self) -> SystemdUnitsSnapshot {
        self.ensure_probed().await;
        let targets: Vec<(UnitScope, Connection)> = {
            let probed = self.probed.read().await;
            probed
                .buses
                .iter()
                .filter_map(|b| b.conn.clone().map(|c| (b.scope, c)))
                .collect()
        };
        let mut scopes: Vec<SystemdScopeStatus> = self
            .probed
            .read()
            .await
            .buses
            .iter()
            .map(|b| b.status.clone())
            .collect();
        let mut units = Vec::new();
        let mut skipped = 0u32;
        let limit = self.settings.call_timeout;
        for (scope, conn) in targets {
            let listed = match tokio::time::timeout(
                limit,
                list_scope(&conn, scope, &self.settings.extra_protected_units),
            )
            .await
            {
                Ok(r) => r,
                Err(_) => {
                    if let Some(s) = scopes.iter_mut().find(|s| s.scope == scope) {
                        s.state = ModuleState::Unavailable;
                        s.detail = Some(format!(
                            "listing units timed out after {} ms (hung bus or manager)",
                            limit.as_millis()
                        ));
                    }
                    continue;
                }
            };
            match listed {
                Ok((mut rows, bad)) => {
                    skipped = skipped.saturating_add(bad);
                    units.append(&mut rows);
                }
                Err(e) => {
                    if let Some(s) = scopes.iter_mut().find(|s| s.scope == scope) {
                        s.state = if bus::is_access_denied(&e) {
                            ModuleState::Restricted
                        } else {
                            ModuleState::Unavailable
                        };
                        s.detail = Some(format!("listing units failed: {}", bus::describe(&e)));
                    }
                }
            }
        }
        let truncated = units.len().saturating_sub(MAX_UNITS_PER_SNAPSHOT);
        units.truncate(MAX_UNITS_PER_SNAPSHOT);
        SystemdUnitsSnapshot {
            ts_unix_ms: now_unix_ms(),
            scopes,
            units,
            skipped_invalid_names: skipped,
            truncated: u32::try_from(truncated).unwrap_or(u32::MAX),
        }
    }

    /// One `()` per D-Bus change signal (UnitNew, UnitRemoved, JobRemoved,
    /// PropertiesChanged on unit objects) from every usable scope.
    pub async fn change_stream(&self) -> BoxStream<'static, ()> {
        self.ensure_probed().await;
        let conns: Vec<Connection> = self
            .probed
            .read()
            .await
            .buses
            .iter()
            .filter_map(|b| b.conn.clone())
            .collect();
        let mut streams: Vec<BoxStream<'static, ()>> = Vec::new();
        let limit = self.settings.call_timeout;
        for conn in conns {
            match tokio::time::timeout(limit, change_streams(&conn)).await {
                Ok(mut s) => streams.append(&mut s),
                Err(_) => tracing::warn!("systemd change signals: the bus did not answer in time"),
            }
        }
        if streams.is_empty() {
            return stream::pending().boxed();
        }
        stream::select_all(streams).boxed()
    }

    /// Guardrails first: the name rules (protected units, power/run-state units
    /// and non-actionable types never reach the bus), then the scope, then the
    /// bus-side guard ([`guard::check`]: aliases and what the job would start or
    /// stop), then the job.
    pub async fn execute(&self, unit: &UnitRef, action: SystemdUnitAction) -> Verdict {
        // R4-L2: one deadline for the whole action (probe, guard, every call
        // and the job wait), below the hub's wait.
        let deadline = tokio::time::Instant::now() + self.settings.action_deadline;
        if let Some(reason) =
            unit_action_refusal(&unit.name, action, &self.settings.extra_protected_units)
        {
            return Verdict::denied(reason);
        }
        self.ensure_probed().await;
        let (conn, read_only, state) = {
            let probed = self.probed.read().await;
            let Some(b) = probed.buses.iter().find(|b| b.scope == unit.scope) else {
                return Verdict::denied(format!(
                    "scope {} not managed by this agent",
                    unit.scope
                ));
            };
            (b.conn.clone(), b.read_only.clone(), b.status.clone())
        };
        if let Some(why) = read_only {
            return Verdict::denied(format!(
                "{} refused for {}: {why}",
                action.as_str(),
                unit.name
            ));
        }
        let Some(conn) = conn else {
            return Verdict::failed(format!(
                "systemd ({}) is {:?}: {}",
                unit.scope,
                state.state,
                state.detail.unwrap_or_default()
            ));
        };
        let guard_limit = guard::GUARD_TIMEOUT.min(deadline.saturating_duration_since(tokio::time::Instant::now()));
        if let Err(refusal) =
            guard::check(&conn, unit, action, &self.settings.extra_protected_units, guard_limit).await
        {
            return refusal.into();
        }
        run_job(
            &conn,
            unit,
            action,
            JobLimits {
                call_timeout: self.settings.call_timeout,
                job_timeout: self.settings.job_timeout,
                deadline,
                deadline_ms: self.settings.action_deadline.as_millis(),
            },
        )
        .await
    }
}

/// Change-signal streams of one bus (Subscribe, UnitNew, UnitRemoved,
/// JobRemoved, PropertiesChanged on unit objects).
async fn change_streams(conn: &Connection) -> Vec<BoxStream<'static, ()>> {
    let mut streams: Vec<BoxStream<'static, ()>> = Vec::new();
    let Ok(mgr) = ManagerProxy::new(conn).await else {
        return streams;
    };
    if let Err(e) = mgr.subscribe().await {
        tracing::debug!("systemd Subscribe failed: {}", bus::describe(&e));
    }
    if let Ok(s) = mgr.receive_unit_new().await {
        streams.push(s.map(|_| ()).boxed());
    }
    if let Ok(s) = mgr.receive_unit_removed().await {
        streams.push(s.map(|_| ()).boxed());
    }
    if let Ok(s) = mgr.receive_job_removed().await {
        streams.push(s.map(|_| ()).boxed());
    }
    let rule = zbus::MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .interface("org.freedesktop.DBus.Properties")
        .member("PropertiesChanged")
        .path_namespace("/org/freedesktop/systemd1/unit")
        .build();
    if let Ok(rule) = rule {
        if let Ok(s) = zbus::MessageStream::for_match_rule(rule, conn, None).await {
            streams.push(s.map(|_| ()).boxed());
        }
    }
    streams
}

async fn check_manager(conn: &Connection) -> (ModuleState, Option<String>) {
    let owned = match zbus::fdo::DBusProxy::new(conn).await {
        Ok(p) => match zbus::names::BusName::try_from(SYSTEMD_NAME) {
            Ok(name) => p.name_has_owner(name).await,
            Err(e) => Err(zbus::fdo::Error::Failed(e.to_string())),
        },
        Err(e) => Err(zbus::fdo::Error::Failed(e.to_string())),
    };
    match owned {
        Ok(false) => {
            return (
                ModuleState::Unavailable,
                Some("no systemd on the bus (PID 1 is not systemd)".into()),
            )
        }
        Ok(true) => {}
        Err(e) => return (ModuleState::Unavailable, Some(e.to_string())),
    }
    let mgr = match ManagerProxy::builder(conn)
        .cache_properties(zbus::proxy::CacheProperties::No)
        .build()
        .await
    {
        Ok(m) => m,
        Err(e) => return (ModuleState::Unavailable, Some(bus::describe(&e))),
    };
    match mgr.version().await {
        Ok(_) => (ModuleState::Available, None),
        Err(e) if bus::is_access_denied(&e) => {
            (ModuleState::Restricted, Some(bus::describe(&e)))
        }
        Err(e) => (ModuleState::Unavailable, Some(bus::describe(&e))),
    }
}

async fn list_scope(
    conn: &Connection,
    scope: UnitScope,
    extra: &[String],
) -> zbus::Result<(Vec<SystemdUnitInfo>, u32)> {
    let mgr = ManagerProxy::new(conn).await?;
    let rows = match mgr.list_units_by_patterns(&[], LISTED_PATTERNS).await {
        Ok(rows) => rows,
        Err(e) if bus::is_unknown_method(&e) => mgr
            .list_units()
            .await?
            .into_iter()
            .filter(|r| LISTED_PATTERNS.iter().any(|p| r.0.ends_with(&p[1..])))
            .collect(),
        Err(e) => return Err(e),
    };
    let mut skipped = 0u32;
    let mut valid = Vec::new();
    for row in rows {
        match UnitName::parse(&row.0) {
            Ok(name) => valid.push((name, row)),
            Err(_) => skipped = skipped.saturating_add(1),
        }
    }
    valid.sort_by(|a, b| a.0.cmp(&b.0));
    valid.truncate(MAX_UNITS_PER_SNAPSHOT + 1);
    let infos = stream::iter(valid)
        .map(|(name, row)| {
            let conn = conn.clone();
            async move { unit_info(&conn, scope, name, row, extra).await }
        })
        .buffered(16)
        .collect::<Vec<_>>()
        .await;
    Ok((infos, skipped))
}

async fn unit_info(
    conn: &Connection,
    scope: UnitScope,
    name: UnitName,
    row: bus::UnitRow,
    extra: &[String],
) -> SystemdUnitInfo {
    let (_, description, load_state, active, sub_state, _, path, ..) = row;
    let active_state: UnitActiveState =
        serde_json::from_value(serde_json::Value::String(active)).unwrap_or(UnitActiveState::Unknown);
    let mut unit_file_state = None;
    let mut active_enter_unix_ms = None;
    let mut main_pid = None;
    if let Ok(p) = UnitProxy::builder(conn)
        .path(path.clone())
        .cache_properties(zbus::proxy::CacheProperties::No)
        .build()
        .await
    {
        unit_file_state = p.unit_file_state().await.ok().filter(|s| !s.is_empty());
        active_enter_unix_ms = p
            .active_enter_timestamp()
            .await
            .ok()
            .filter(|us| *us > 0)
            .and_then(|us| i64::try_from(us / 1000).ok());
    }
    if name.as_str().ends_with(".service") {
        if let Ok(p) = ServiceProxy::builder(conn)
            .path(path)
            .cache_properties(zbus::proxy::CacheProperties::No)
            .build()
            .await
        {
            main_pid = p.main_pid().await.ok().filter(|pid| *pid > 0);
        }
    }
    // A power/run-state unit refuses every verb; say that first.
    let protected_reason =
        power_state_reason(name.as_str()).or_else(|| unit_protection_reason(&name, extra));
    let blocked_actions = blocked_unit_actions(&name, extra);
    SystemdUnitInfo {
        scope,
        name,
        description,
        load_state,
        active_state,
        sub_state,
        unit_file_state,
        main_pid,
        active_enter_unix_ms,
        protected_reason,
        blocked_actions,
    }
}

/// One job: Subscribe, JobRemoved stream, the job call (each bounded by
/// `call_timeout`), then the JobRemoved wait (bounded by `timeout`).
/// How long each step of [`run_job`] may take: every bus call at most
/// `call_timeout`, the job wait at most `job_timeout`, and all of it before
/// `deadline` (R4-L2: the action's one deadline, below the hub's wait).
#[derive(Debug, Clone, Copy)]
struct JobLimits {
    call_timeout: Duration,
    job_timeout: Duration,
    deadline: tokio::time::Instant,
    /// The whole deadline, for the verdict text.
    deadline_ms: u128,
}

impl JobLimits {
    /// When a step that may take `step` must be over, and whether the action
    /// deadline (not the step's own limit) is what ends it.
    fn until(&self, step: Duration) -> (tokio::time::Instant, bool) {
        let own = tokio::time::Instant::now() + step;
        if self.deadline < own {
            (self.deadline, true)
        } else {
            (own, false)
        }
    }

    fn describe(&self, by_deadline: bool) -> String {
        if by_deadline {
            format!("within the action's {} ms deadline", self.deadline_ms)
        } else {
            format!("within {} ms", self.call_timeout.as_millis())
        }
    }
}

async fn run_job(
    conn: &Connection,
    unit: &UnitRef,
    action: SystemdUnitAction,
    limits: JobLimits,
) -> Verdict {
    let verb = action.as_str();
    let name = unit.name.as_str();
    let hung = |what: &str, by_deadline: bool| {
        Verdict::failed(format!(
            "{verb} {name}: systemd did not answer {what} {} (hung or slow bus or manager); \
             nothing was started",
            limits.describe(by_deadline)
        ))
    };
    let (at, late) = limits.until(limits.call_timeout);
    let mgr = match tokio::time::timeout_at(at, ManagerProxy::new(conn)).await {
        Ok(Ok(m)) => m,
        Ok(Err(e)) => return Verdict::failed(format!("{verb} {name}: {}", bus::describe(&e))),
        Err(_) => return hung("the manager proxy", late),
    };
    // Subscribe before the call so the job's JobRemoved cannot slip past.
    let (at, late) = limits.until(limits.call_timeout);
    if tokio::time::timeout_at(at, mgr.subscribe()).await.is_err() {
        return hung("Subscribe", late);
    }
    let (at, late) = limits.until(limits.call_timeout);
    let mut removed = match tokio::time::timeout_at(at, mgr.receive_job_removed()).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Verdict::failed(format!("{verb} {name}: {}", bus::describe(&e))),
        Err(_) => return hung("the JobRemoved subscription", late),
    };
    let call = async {
        match action {
            SystemdUnitAction::Start => mgr.start_unit(name, "replace").await,
            SystemdUnitAction::Stop => mgr.stop_unit(name, "replace").await,
            SystemdUnitAction::Restart => mgr.restart_unit(name, "replace").await,
            SystemdUnitAction::Reload => mgr.reload_unit(name, "replace").await,
        }
    };
    let (at, late) = limits.until(limits.call_timeout);
    let job = match tokio::time::timeout_at(at, call).await {
        Ok(Ok(job)) => job,
        Ok(Err(e)) if bus::is_access_denied(&e) => {
            return Verdict::denied(format!(
                "{verb} {unit} refused by polkit or the bus policy: {}",
                bus::describe(&e)
            ))
        }
        Ok(Err(e)) => return Verdict::failed(format!("{verb} {unit}: {}", bus::describe(&e))),
        // The call went out: systemd may have queued the job.
        Err(_) => {
            return Verdict::failed(format!(
                "{verb} {unit}: systemd did not answer the job call {}; \
                 outcome unknown: the job may have been queued; check the unit's state",
                limits.describe(late)
            ))
        }
    };
    let wait = async {
        while let Some(sig) = removed.next().await {
            let Ok(args) = sig.args() else { continue };
            if args.job == job {
                return Some(args.result);
            }
        }
        None
    };
    let (at, _) = limits.until(limits.job_timeout);
    match tokio::time::timeout_at(at, wait).await {
        Ok(Some(result)) if result == "done" => Verdict::succeeded(format!("{verb} {unit}: done")),
        Ok(Some(result)) => Verdict::failed(format!("{verb} {unit}: job result '{result}'")),
        Ok(None) => Verdict::failed(format!(
            "{verb} {unit}: lost the bus before the job finished; {JOB_STILL_RUNNING}"
        )),
        Err(_) => Verdict::failed(format!("{verb} {unit}: {JOB_STILL_RUNNING}")),
    }
}

/// `SystemdUnit` actions through the module.
pub struct SystemdActionHandler {
    module: Arc<SystemdModule>,
}

impl SystemdActionHandler {
    pub fn new(module: Arc<SystemdModule>) -> Self {
        Self { module }
    }
}

impl AsyncActionHandler for SystemdActionHandler {
    fn handle<'a>(&'a self, request: &'a ActionRequest) -> Option<BoxFuture<'a, Verdict>> {
        match request {
            ActionRequest::SystemdUnit { unit, action } => {
                Some(Box::pin(self.module.execute(unit, *action)))
            }
            _ => None,
        }
    }
}
