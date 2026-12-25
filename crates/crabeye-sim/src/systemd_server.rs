//! A small `org.freedesktop.systemd1` on a private bus: the Manager methods,
//! unit objects and signals the agent uses, backed by [`Core`] state.
//! Jobs really change state: services stop and start idle helper processes
//! (new MainPIDs), and `JobRemoved` reports the result.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use zbus::Variant as Value;
use zbus::{Connection, OwnedObjectPath};

use crate::catalog::{unit_graph, SimScope, UnitGraph, UnitKind, UNIT_ALIASES};
use crate::machine::{plan_unit_job, ActiveNow, JobRefusal, JobResult, Verb};
use crate::runtime::Core;
use crate::timefmt::now_us;

pub const MANAGER_PATH: &str = "/org/freedesktop/systemd1";
pub const MANAGER_IFACE: &str = "org.freedesktop.systemd1.Manager";
const UNIT_IFACE: &str = "org.freedesktop.systemd1.Unit";
/// How long each phase of a job takes (stop, start).
const PHASE: Duration = Duration::from_millis(200);

/// systemd's object path escaping (`_xx` for every non-alphanumeric byte).
pub fn unit_path(name: &str) -> String {
    let mut out = String::from("/org/freedesktop/systemd1/unit/");
    for b in name.bytes() {
        if b.is_ascii_alphanumeric() {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("_{b:02x}"));
        }
    }
    out
}

/// The unit an alias names (or `name` itself).
fn canonical(scope: SimScope, name: &str) -> &str {
    UNIT_ALIASES
        .iter()
        .find(|(s, _, alias)| *s == scope && *alias == name)
        .map_or(name, |(_, unit, _)| unit)
}

fn obj(path: &str) -> OwnedObjectPath {
    OwnedObjectPath::try_from(path.to_string())
        .unwrap_or_else(|_| OwnedObjectPath::try_from("/").expect("root path"))
}

type Row = (
    String,
    String,
    String,
    String,
    String,
    String,
    OwnedObjectPath,
    u32,
    String,
    OwnedObjectPath,
);

#[derive(zbus::DBusError, Debug)]
#[zbus(prefix = "org.freedesktop.systemd1")]
enum SdError {
    #[zbus(error)]
    ZBus(zbus::Error),
    NoSuchUnit(String),
    UnitInactive(String),
    JobTypeNotApplicable(String),
}

struct Manager {
    core: Arc<Core>,
    scope: SimScope,
}

impl Manager {
    fn rows(&self, patterns: &[String]) -> Vec<Row> {
        let st = self.core.state();
        st.units
            .iter()
            .filter(|u| u.spec.scope == self.scope && crate::catalog::is_listed(&u.spec))
            .filter(|u| {
                patterns.is_empty()
                    || patterns.iter().any(|p| match p.strip_prefix('*') {
                        Some(suffix) => u.spec.name.ends_with(suffix),
                        None => u.spec.name == p,
                    })
            })
            .map(|u| {
                (
                    u.spec.name.to_string(),
                    u.spec.description.to_string(),
                    "loaded".to_string(),
                    u.active.to_string(),
                    u.sub.to_string(),
                    String::new(),
                    obj(&unit_path(u.spec.name)),
                    0,
                    String::new(),
                    obj("/"),
                )
            })
            .collect()
    }

    fn job(&self, verb: Verb, method: &str, requested: &str) -> Result<OwnedObjectPath, SdError> {
        // systemd runs a job on an alias's unit.
        let name = canonical(self.scope, requested);
        let (kind, start_fails, now, desc) = {
            let st = self.core.state();
            let Some(u) = st
                .units
                .iter()
                .find(|u| u.spec.scope == self.scope && u.spec.name == name)
            else {
                return Err(SdError::NoSuchUnit(format!("Unit {name} not loaded.")));
            };
            let now = match u.active {
                "active" => ActiveNow::Active,
                "failed" => ActiveNow::Failed,
                _ => ActiveNow::Inactive,
            };
            (u.spec.kind, u.spec.start_fails, now, u.spec.description)
        };
        let scope_word = match self.scope {
            SimScope::System => "system",
            SimScope::User => "user",
        };
        self.core
            .record_call(&format!("systemd {scope_word} {method} {requested}"));
        let plan = plan_unit_job(kind, start_fails, now, verb).map_err(|r| match r {
            JobRefusal::UnitInactive => SdError::UnitInactive(format!(
                "Unit {name} cannot be reloaded because it is inactive."
            )),
            JobRefusal::NotApplicable => SdError::JobTypeNotApplicable(format!(
                "Job type {} is not applicable for unit {name}.",
                method.trim_end_matches("Unit").to_lowercase()
            )),
        })?;
        let id = self.core.next_job_id();
        let job = obj(&format!("/org/freedesktop/systemd1/job/{id}"));
        let core = self.core.clone();
        let scope = self.scope;
        let unit = name.to_string();
        let job_path = job.clone();
        tokio::spawn(async move {
            let result = run_job(&core, scope, &unit, desc, kind, now, verb, plan).await;
            if let Some(conn) = core.conn(scope) {
                let _ = conn
                    .emit_signal(
                        None::<zbus::names::BusName<'_>>,
                        MANAGER_PATH,
                        MANAGER_IFACE,
                        "JobRemoved",
                        &(id, job_path, unit, result.as_str()),
                    )
                    .await;
            }
        });
        Ok(job)
    }
}

/// Run a planned job: stop phase, start phase, journal lines, signals.
#[allow(clippy::too_many_arguments)]
async fn run_job(
    core: &Arc<Core>,
    scope: SimScope,
    name: &str,
    description: &str,
    kind: UnitKind,
    now: ActiveNow,
    verb: Verb,
    plan: crate::machine::JobPlan,
) -> JobResult {
    let desc = format!("{name} - {description}");
    let set = |active: &'static str, sub: &'static str| {
        let mut st = core.state();
        if let Some(u) = st
            .units
            .iter_mut()
            .find(|u| u.spec.scope == scope && u.spec.name == name)
        {
            if active == "active" && u.active != "active" {
                u.active_enter_us = now_us();
            }
            if active != "active" && u.active == "active" {
                u.inactive_enter_us = now_us();
            }
            u.active = active;
            u.sub = sub;
        }
    };
    let was_active = now == ActiveNow::Active;
    match verb {
        Verb::Reload => {
            core.manager_log(scope, name, 6, &format!("Reloading {desc}..."));
            set("reloading", "reload");
            emit_unit_changed(core, scope, name).await;
            tokio::time::sleep(PHASE).await;
            app_log(core, scope, name, 5, "signal process started (reload)");
            core.manager_log(scope, name, 6, &format!("Reloaded {desc}."));
            set(plan.end.0, plan.end.1);
            emit_unit_changed(core, scope, name).await;
            return plan.result;
        }
        Verb::Start if was_active => return plan.result,
        Verb::Stop if !was_active => return plan.result,
        _ => {}
    }
    if matches!(verb, Verb::Stop | Verb::Restart) && was_active {
        core.manager_log(scope, name, 6, &format!("Stopping {desc}..."));
        set("deactivating", "stop-sigterm");
        emit_unit_changed(core, scope, name).await;
        tokio::time::sleep(PHASE).await;
        if plan.stop_process {
            let helper = {
                let mut st = core.state();
                st.units
                    .iter_mut()
                    .find(|u| u.spec.scope == scope && u.spec.name == name)
                    .and_then(|u| u.helper.take())
            };
            if let Some(h) = helper {
                let _ = tokio::task::spawn_blocking(move || h.stop()).await;
            }
        }
        core.manager_log(
            scope,
            name,
            6,
            &format!("{name}: Deactivated successfully."),
        );
        core.manager_log(scope, name, 6, &format!("Stopped {desc}."));
        set("inactive", "dead");
        emit_unit_changed(core, scope, name).await;
        if verb == Verb::Stop {
            return plan.result;
        }
    }
    // Start phase (start, or the second half of restart).
    core.manager_log(scope, name, 6, &format!("Starting {desc}..."));
    set("activating", "start");
    emit_unit_changed(core, scope, name).await;
    tokio::time::sleep(PHASE).await;
    if plan.start_process {
        let spec = {
            let st = core.state();
            st.units
                .iter()
                .find(|u| u.spec.scope == scope && u.spec.name == name)
                .and_then(|u| u.spec.process)
        };
        if let Some(p) = spec {
            match core.spawner.spawn(p).await {
                Ok(h) => {
                    let mut st = core.state();
                    if let Some(u) = st
                        .units
                        .iter_mut()
                        .find(|u| u.spec.scope == scope && u.spec.name == name)
                    {
                        u.helper = Some(h);
                    }
                }
                Err(e) => {
                    core.manager_log(scope, name, 3, &format!("{name}: Failed to execute: {e}"));
                    set("failed", "failed");
                    emit_unit_changed(core, scope, name).await;
                    return JobResult::Failed;
                }
            }
        }
    }
    match plan.result {
        JobResult::Done => {
            if kind == UnitKind::Oneshot {
                core.manager_log(
                    scope,
                    name,
                    6,
                    &format!("{name}: Deactivated successfully."),
                );
                core.manager_log(scope, name, 6, &format!("Finished {desc}."));
            } else {
                core.manager_log(scope, name, 6, &format!("Started {desc}."));
            }
        }
        JobResult::Failed => {
            let chatter = {
                let st = core.state();
                st.units
                    .iter()
                    .find(|u| u.spec.scope == scope && u.spec.name == name)
                    .map(|u| (u.spec.chatter, u.spec.log_identifier))
            };
            if let Some((lines, ident)) = chatter {
                for t in lines {
                    core.journal(scope, name, ident, 4242, t.priority, t.text, now_us());
                }
            }
            core.manager_log(
                scope,
                name,
                5,
                &format!("{name}: Main process exited, code=exited, status=1/FAILURE"),
            );
            core.manager_log(
                scope,
                name,
                4,
                &format!("{name}: Failed with result 'exit-code'."),
            );
            core.manager_log(scope, name, 3, &format!("Failed to start {desc}."));
        }
    }
    set(plan.end.0, plan.end.1);
    emit_unit_changed(core, scope, name).await;
    plan.result
}

fn app_log(core: &Core, scope: SimScope, name: &str, priority: u8, text: &str) {
    let found = {
        let st = core.state();
        st.units
            .iter()
            .find(|u| u.spec.scope == scope && u.spec.name == name)
            .map(|u| (u.spec.log_identifier, core.main_pid(u)))
    };
    if let Some((ident, pid)) = found {
        core.journal(scope, name, ident, pid, priority, text, now_us());
    }
}

/// `PropertiesChanged` on the unit object (ActiveState, SubState, MainPID).
pub(crate) async fn emit_unit_changed(core: &Core, scope: SimScope, name: &str) {
    let Some(conn) = core.conn(scope) else { return };
    let (active, sub) = {
        let st = core.state();
        match st
            .units
            .iter()
            .find(|u| u.spec.scope == scope && u.spec.name == name)
        {
            Some(u) => (u.active, u.sub),
            None => return,
        }
    };
    let mut changed: HashMap<&str, Value<'_>> = HashMap::new();
    changed.insert("ActiveState", Value::from(active));
    changed.insert("SubState", Value::from(sub));
    let path = unit_path(name);
    let _ = conn
        .emit_signal(
            None::<zbus::names::BusName<'_>>,
            path.as_str(),
            "org.freedesktop.DBus.Properties",
            "PropertiesChanged",
            &(UNIT_IFACE, changed, Vec::<&str>::new()),
        )
        .await;
}

#[zbus::interface(name = "org.freedesktop.systemd1.Manager")]
impl Manager {
    fn list_units(&self) -> Vec<Row> {
        self.rows(&[])
    }

    fn list_units_by_patterns(&self, _states: Vec<String>, patterns: Vec<String>) -> Vec<Row> {
        self.rows(&patterns)
    }

    fn get_unit(&self, name: String) -> Result<OwnedObjectPath, SdError> {
        let st = self.core.state();
        if st
            .units
            .iter()
            .any(|u| u.spec.scope == self.scope && u.spec.name == name)
        {
            Ok(obj(&unit_path(&name)))
        } else {
            Err(SdError::NoSuchUnit(format!("Unit {name} not loaded.")))
        }
    }

    /// Like systemd's: resolves an alias to its unit's path. (Real systemd
    /// answers a `not-found` unit for an unknown name; the sim answers
    /// NoSuchUnit, which the agent treats the same way.)
    fn load_unit(&self, name: String) -> Result<OwnedObjectPath, SdError> {
        let canonical = canonical(self.scope, &name);
        let st = self.core.state();
        if st
            .units
            .iter()
            .any(|u| u.spec.scope == self.scope && u.spec.name == canonical)
        {
            Ok(obj(&unit_path(canonical)))
        } else {
            Err(SdError::NoSuchUnit(format!("Unit {name} not loaded.")))
        }
    }

    fn subscribe(&self) {}

    fn unsubscribe(&self) {}

    fn start_unit(&self, name: String, _mode: String) -> Result<OwnedObjectPath, SdError> {
        self.job(Verb::Start, "StartUnit", &name)
    }

    fn stop_unit(&self, name: String, _mode: String) -> Result<OwnedObjectPath, SdError> {
        self.job(Verb::Stop, "StopUnit", &name)
    }

    fn restart_unit(&self, name: String, _mode: String) -> Result<OwnedObjectPath, SdError> {
        self.job(Verb::Restart, "RestartUnit", &name)
    }

    fn reload_unit(&self, name: String, _mode: String) -> Result<OwnedObjectPath, SdError> {
        self.job(Verb::Reload, "ReloadUnit", &name)
    }

    #[zbus(property)]
    fn version(&self) -> String {
        "252.31-1~deb12u1 (crabeye showcase simulator)".into()
    }

    #[zbus(property)]
    fn architecture(&self) -> String {
        "x86-64".into()
    }

    #[zbus(property)]
    fn virtualization(&self) -> String {
        "kvm".into()
    }

    #[zbus(property)]
    fn system_state(&self) -> String {
        let st = self.core.state();
        if st
            .units
            .iter()
            .any(|u| u.spec.scope == self.scope && u.active == "failed")
        {
            "degraded".into()
        } else {
            "running".into()
        }
    }
}

struct UnitObj {
    core: Arc<Core>,
    scope: SimScope,
    name: &'static str,
}

impl UnitObj {
    fn graph(&self) -> UnitGraph {
        let st = self.core.state();
        let specs: Vec<crate::catalog::UnitSpec> = st.units.iter().map(|u| u.spec.clone()).collect();
        unit_graph(&specs, self.scope, self.name)
    }

    fn with<T: Default>(&self, f: impl FnOnce(&crate::runtime::UnitRt) -> T) -> T {
        let st = self.core.state();
        st.units
            .iter()
            .find(|u| u.spec.scope == self.scope && u.spec.name == self.name)
            .map(f)
            .unwrap_or_default()
    }
}

#[zbus::interface(name = "org.freedesktop.systemd1.Unit")]
impl UnitObj {
    #[zbus(property)]
    fn id(&self) -> String {
        self.name.to_string()
    }

    #[zbus(property)]
    fn names(&self) -> Vec<String> {
        self.graph().names
    }

    #[zbus(property)]
    fn requires(&self) -> Vec<String> {
        self.graph().requires
    }

    #[zbus(property)]
    fn conflicts(&self) -> Vec<String> {
        self.graph().conflicts
    }

    #[zbus(property)]
    fn required_by(&self) -> Vec<String> {
        self.graph().required_by
    }

    #[zbus(property)]
    fn wants(&self) -> Vec<String> {
        self.graph().wants
    }

    #[zbus(property)]
    fn wanted_by(&self) -> Vec<String> {
        self.graph().wanted_by
    }

    #[zbus(property)]
    fn conflicted_by(&self) -> Vec<String> {
        Vec::new()
    }

    #[zbus(property)]
    fn bound_by(&self) -> Vec<String> {
        Vec::new()
    }

    #[zbus(property)]
    fn consists_of(&self) -> Vec<String> {
        Vec::new()
    }

    #[zbus(property)]
    fn on_failure(&self) -> Vec<String> {
        Vec::new()
    }

    #[zbus(property)]
    fn failure_action(&self) -> String {
        "none".into()
    }

    #[zbus(property)]
    fn success_action(&self) -> String {
        "none".into()
    }

    #[zbus(property)]
    fn description(&self) -> String {
        self.with(|u| u.spec.description.to_string())
    }

    #[zbus(property)]
    fn load_state(&self) -> String {
        "loaded".into()
    }

    #[zbus(property)]
    fn active_state(&self) -> String {
        self.with(|u| u.active.to_string())
    }

    #[zbus(property)]
    fn sub_state(&self) -> String {
        self.with(|u| u.sub.to_string())
    }

    #[zbus(property)]
    fn unit_file_state(&self) -> String {
        self.with(|u| u.spec.unit_file_state.to_string())
    }

    #[zbus(property)]
    fn active_enter_timestamp(&self) -> u64 {
        self.with(|u| u.active_enter_us)
    }

    #[zbus(property)]
    fn inactive_enter_timestamp(&self) -> u64 {
        self.with(|u| u.inactive_enter_us)
    }
}

struct ServiceObj {
    unit: UnitObj,
}

#[zbus::interface(name = "org.freedesktop.systemd1.Service")]
impl ServiceObj {
    #[zbus(property, name = "MainPID")]
    fn main_pid(&self) -> u32 {
        let st = self.unit.core.state();
        st.units
            .iter()
            .find(|u| u.spec.scope == self.unit.scope && u.spec.name == self.unit.name)
            .map_or(0, |u| self.unit.core.main_pid(u))
    }

    #[zbus(property, name = "Type")]
    fn service_type(&self) -> String {
        self.unit.with(|u| {
            if u.spec.kind == UnitKind::Oneshot {
                "oneshot".to_string()
            } else {
                "notify".to_string()
            }
        })
    }
}

/// Own `org.freedesktop.systemd1` on the bus at `socket` and serve `scope`'s units.
pub(crate) async fn serve(
    core: &Arc<Core>,
    scope: SimScope,
    socket: &Path,
) -> anyhow::Result<Connection> {
    let address = format!("unix:path={}", socket.display());
    let conn = zbus::connection::Builder::address(address.as_str())
        .name("org.freedesktop.systemd1")
        .serve_at(
            MANAGER_PATH,
            Manager {
                core: core.clone(),
                scope,
            },
        )
        .build()
        .await
        .map_err(|e| {
            anyhow::anyhow!("serving the simulated systemd on {}: {e}", socket.display())
        })?;
    let names: Vec<(&'static str, bool)> = {
        let st = core.state();
        st.units
            .iter()
            .filter(|u| u.spec.scope == scope)
            .map(|u| (u.spec.name, u.spec.name.ends_with(".service")))
            .collect()
    };
    let server = conn.object_server();
    for (name, is_service) in names {
        let path = unit_path(name);
        let unit = || UnitObj {
            core: core.clone(),
            scope,
            name,
        };
        server
            .at(path.as_str(), unit())
            .await
            .map_err(|e| anyhow::anyhow!("serving {name}: {e}"))?;
        if is_service {
            server
                .at(path.as_str(), ServiceObj { unit: unit() })
                .await
                .map_err(|e| anyhow::anyhow!("serving {name}: {e}"))?;
        }
    }
    Ok(conn)
}
