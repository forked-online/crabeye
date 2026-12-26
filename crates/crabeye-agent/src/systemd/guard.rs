//! The bus-side half of the unit guardrail (round 1 hardening, G2-B1).
//!
//! `crabeye-proto::name_action_refusal` refuses by the requested name alone
//! (type allowlist, power/run-state units, protected stop/restart). That is
//! not enough: systemd resolves aliases (`dbus-org.freedesktop.resolve1.service`
//! is `systemd-resolved.service`), and one job changes more than its own unit
//! (a start stops every `Conflicts=` unit and starts every `Requires=`/`Wants=`
//! unit; a stop takes down every unit that `Requires=`/`BindsTo=`/`PartOf=` it).
//!
//! So before any job the agent:
//! 1. resolves the unit with `LoadUnit` and reads its `Id` and every `Names`
//!    entry; each must be a valid unit name, include the requested name, and
//!    pass the same name rules (fail closed: an unreadable or odd identity is
//!    refused);
//! 2. for Start/Restart, walks what the job would start (`Requires`,
//!    `Requisite`, `Wants`, `BindsTo`, `Upholds`, `Triggers` of units that are
//!    not already active) and refuses a power/run-state unit anywhere in it, a
//!    non-`none` `FailureAction`/`SuccessAction`/`StartLimitAction`/
//!    `JobTimeoutAction`, or an `OnFailure`/`OnSuccess` power unit;
//! 3. walks what the job would stop (the unit itself for Stop/Restart, every
//!    `Conflicts`/`ConflictedBy` unit of what would start) through reverse
//!    dependencies (`RequiredBy`, `RequisiteOf`, `BoundBy`, `ConsistsOf`,
//!    `PropagatesStopTo`) and refuses if any protected unit in it is up
//!    (any `ActiveState` but `inactive`/`failed`) or cannot be read.
//!
//! Active units are not expanded on the start side (their pull-ins and
//! conflicts are already in effect; a power unit named directly as a pull-in
//! is still refused). The stop side is expanded whatever each unit's state,
//! because systemd propagates a stop job through an already-stopped unit.
//! A protected unit that is already down, or that the bus does not know, is
//! not stopped by the job, so it does not refuse it (round 4: chronyd
//! `Conflicts=systemd-timesyncd.service` while timesyncd is inactive, and
//! every service's `Conflicts=shutdown.target`, which is `RequiredBy=` the
//! loaded, inactive `systemd-poweroff.service`); what requires it is still
//! walked.
//! Emergency actions are checked only on units whose state the job changes.
//! The walk is capped
//! at [`MAX_GUARD_UNITS`] units and [`GUARD_TIMEOUT`]; past either it refuses.
//! What a service's own `ExecStart=` does (a script that runs `reboot`) is out
//! of reach of any job-graph check; see KNOWN-GAPS.

use std::collections::{HashMap, HashSet, VecDeque};
use std::time::Duration;

use zbus::OwnedVariant as OwnedValue;
use zbus::{Connection, OwnedObjectPath};

use crabeye_proto::{
    name_action_refusal, name_protection_reason, power_state_reason, SystemdUnitAction, UnitName,
    UnitRef,
};

use super::bus::{self, ManagerProxy};
use crate::actions::Verdict;

/// Most units one guard walk reads before it refuses (fail closed).
pub const MAX_GUARD_UNITS: usize = 256;
/// The whole guard (resolution and walks) must finish within this, or the
/// action is refused. The hub waits 10 s; the job itself gets 8 s.
pub const GUARD_TIMEOUT: Duration = Duration::from_millis(1500);

const UNIT_IFACE: &str = "org.freedesktop.systemd1.Unit";

/// Pull-ins that a start job of a unit also starts.
const START_PULLS: &[&str] = &["Requires", "Requisite", "Wants", "BindsTo", "Upholds", "Triggers"];
/// Units a start job stops.
const START_STOPS: &[&str] = &["Conflicts", "ConflictedBy"];
/// Units that a stop of this unit also stops.
const STOP_PROPAGATES: &[&str] = &[
    "RequiredBy",
    "RequisiteOf",
    "BoundBy",
    "ConsistsOf",
    "PropagatesStopTo",
];
/// Units started when this unit fails or finishes.
const TRIGGERED_ON: &[&str] = &["OnFailure", "OnSuccess"];
/// Emergency actions a unit's state change can fire (`reboot`, `poweroff`, `exit`, ...).
const EMERGENCY_ACTIONS: &[&str] = &[
    "FailureAction",
    "SuccessAction",
    "StartLimitAction",
    "JobTimeoutAction",
];

/// What the guard needs from one unit object (`GetAll` on its Unit interface).
#[derive(Debug, Clone)]
struct Facts {
    id: String,
    names: Vec<String>,
    load_state: String,
    active_state: String,
    lists: HashMap<String, Vec<String>>,
    strings: HashMap<String, String>,
}

impl Facts {
    fn list(&self, key: &str) -> &[String] {
        self.lists.get(key).map_or(&[], Vec::as_slice)
    }

    /// True when a start job of this unit is a no-op (already up).
    fn is_up(&self) -> bool {
        matches!(
            self.active_state.as_str(),
            "active" | "reloading" | "activating" | "refreshing"
        )
    }

    /// True when a stop job of this unit is a no-op (already down). Every
    /// other `ActiveState` (`deactivating`, `maintenance`, one a later
    /// systemd adds) counts as up, whatever the `LoadState`: a unit whose file
    /// was removed while it runs is `not-found` and still `active`.
    fn is_down(&self) -> bool {
        matches!(self.active_state.as_str(), "inactive" | "failed")
    }

    fn all_names(&self) -> impl Iterator<Item = &String> {
        std::iter::once(&self.id).chain(self.names.iter())
    }
}

fn take_string(map: &mut HashMap<String, OwnedValue>, key: &str) -> Option<String> {
    map.remove(key).and_then(|v| String::try_from(v).ok())
}

fn take_list(map: &mut HashMap<String, OwnedValue>, key: &str) -> Option<Vec<String>> {
    map.remove(key).and_then(|v| Vec::<String>::try_from(v).ok())
}

async fn read_facts(conn: &Connection, path: OwnedObjectPath) -> Result<Facts, String> {
    let props = zbus::fdo::PropertiesProxy::builder(conn)
        .destination("org.freedesktop.systemd1")
        .path(path.clone())
        .cache_properties(zbus::proxy::CacheProperties::No)
        .build()
        .await
        .map_err(|e| e.to_string())?;
    let iface = zbus::names::InterfaceName::try_from(UNIT_IFACE).map_err(|e| e.to_string())?;
    let mut map = props.get_all(iface).await.map_err(|e| e.to_string())?;
    let id = take_string(&mut map, "Id").ok_or("the unit has no readable Id")?;
    let names = take_list(&mut map, "Names").ok_or("the unit has no readable Names")?;
    let load_state = take_string(&mut map, "LoadState").ok_or("the unit has no LoadState")?;
    let active_state = take_string(&mut map, "ActiveState").ok_or("the unit has no ActiveState")?;
    let mut lists = HashMap::new();
    for key in START_PULLS
        .iter()
        .chain(START_STOPS)
        .chain(STOP_PROPAGATES)
        .chain(TRIGGERED_ON)
    {
        // Missing on older systemd (OnSuccess, Upholds, PropagatesStopTo): empty.
        // Present but not a string list: the bus is odd, fail closed.
        match map.remove(*key) {
            None => {}
            Some(v) => {
                let list = Vec::<String>::try_from(v)
                    .map_err(|_| format!("the unit's {key} is not a list of names"))?;
                lists.insert((*key).to_string(), list);
            }
        }
    }
    let mut strings = HashMap::new();
    for key in EMERGENCY_ACTIONS {
        if let Some(v) = map.remove(*key) {
            let s = String::try_from(v).map_err(|_| format!("the unit's {key} is not a string"))?;
            strings.insert((*key).to_string(), s);
        }
    }
    Ok(Facts {
        id,
        names,
        load_state,
        active_state,
        lists,
        strings,
    })
}

enum Lookup {
    Found(Facts),
    /// systemd answered NoSuchUnit (only some systemds, for `LoadUnit`).
    NoSuchUnit(String),
}

async fn lookup(mgr: &ManagerProxy<'_>, conn: &Connection, name: &str) -> Result<Lookup, String> {
    let path = match mgr.load_unit(name).await {
        Ok(p) => p,
        Err(e) if bus::is_no_such_unit(&e) => return Ok(Lookup::NoSuchUnit(bus::describe(&e))),
        Err(e) => return Err(bus::describe(&e)),
    };
    read_facts(conn, path).await.map(Lookup::Found)
}

/// Why the guard stopped a job: `Denied` (the guardrail) or `Failed` (the
/// unit does not exist).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    Denied(String),
    Failed(String),
}

fn refusal_text(r: &Refusal) -> &str {
    match r {
        Refusal::Denied(m) | Refusal::Failed(m) => m,
    }
}

impl From<Refusal> for Verdict {
    fn from(r: Refusal) -> Self {
        match r {
            Refusal::Denied(m) => Verdict::denied(m),
            Refusal::Failed(m) => Verdict::failed(m),
        }
    }
}

/// Run every bus-side check for `action` on `unit`. `Ok(())` lets the job go.
/// `limit` is [`GUARD_TIMEOUT`] or what is left of the action's deadline,
/// whichever is shorter.
pub async fn check(
    conn: &Connection,
    unit: &UnitRef,
    action: SystemdUnitAction,
    extra: &[String],
    limit: Duration,
) -> Result<(), Refusal> {
    match tokio::time::timeout(limit, check_inner(conn, unit, action, extra)).await {
        Ok(r) => r,
        Err(_) => Err(Refusal::Denied(format!(
            "{} refused for {}: the guardrail could not resolve the unit and what the job \
             would change within {} ms",
            action.as_str(),
            unit.name,
            limit.as_millis()
        ))),
    }
}

struct Walk<'a> {
    conn: &'a Connection,
    mgr: ManagerProxy<'a>,
    verb: &'static str,
    requested: &'a UnitName,
    extra: &'a [String],
    read: usize,
    cache: HashMap<String, Option<Facts>>,
}

impl Walk<'_> {
    fn deny(&self, why: impl std::fmt::Display) -> Refusal {
        Refusal::Denied(format!("{} refused for {}: {why}", self.verb, self.requested))
    }

    /// Facts of `name`, or `None` when systemd does not know it.
    async fn facts(&mut self, name: &str) -> Result<Option<Facts>, Refusal> {
        if let Some(f) = self.cache.get(name) {
            return Ok(f.clone());
        }
        self.read += 1;
        if self.read > MAX_GUARD_UNITS {
            return Err(self.deny(format!(
                "the job touches more than {MAX_GUARD_UNITS} units; the guardrail refuses \
                 what it cannot check in full"
            )));
        }
        let found = match lookup(&self.mgr, self.conn, name).await {
            Ok(Lookup::Found(f)) => Some(f),
            Ok(Lookup::NoSuchUnit(_)) => None,
            Err(e) => {
                return Err(self.deny(format!(
                    "could not read {name} on the bus ({e}); refusing what cannot be checked"
                )))
            }
        };
        self.cache.insert(name.to_string(), found.clone());
        Ok(found)
    }

    /// Emergency actions and on-change triggers of a unit whose state the job changes.
    fn check_triggers(&self, f: &Facts) -> Result<(), Refusal> {
        for key in EMERGENCY_ACTIONS {
            if let Some(v) = f.strings.get(*key) {
                if !v.is_empty() && v != "none" {
                    return Err(self.deny(format!(
                        "{} has {key}={v}, which can reboot, power off or stop the manager",
                        f.id
                    )));
                }
            }
        }
        for key in TRIGGERED_ON {
            for dep in f.list(key) {
                if let Some(r) = power_state_reason(dep) {
                    return Err(self.deny(format!("{} has {key}={dep}: {r}", f.id)));
                }
            }
        }
        Ok(())
    }

    /// Every unit a start of `root` would start; returns what it would stop.
    async fn start_side(&mut self, root: &Facts) -> Result<Vec<(String, String)>, Refusal> {
        let mut stops: Vec<(String, String)> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        let mut queue: VecDeque<Facts> = VecDeque::new();
        seen.insert(root.id.clone());
        queue.push_back(root.clone());
        let mut first = true;
        while let Some(f) = queue.pop_front() {
            let changes = first || !f.is_up();
            first = false;
            if !changes {
                continue;
            }
            for n in f.all_names() {
                if let Some(r) = power_state_reason(n) {
                    return Err(self.deny(format!("it would start {n}: {r}")));
                }
            }
            self.check_triggers(&f)?;
            for key in START_STOPS {
                for c in f.list(key) {
                    stops.push((c.clone(), format!("{} has {key}={c}", f.id)));
                }
            }
            for key in START_PULLS {
                for dep in f.list(key).to_vec() {
                    if let Some(r) = power_state_reason(&dep) {
                        return Err(self.deny(format!("{} has {key}={dep}: {r}", f.id)));
                    }
                    if !seen.insert(dep.clone()) {
                        continue;
                    }
                    if let Some(df) = self.facts(&dep).await? {
                        if df.load_state == "not-found" {
                            // The job would fail on it; nothing of it starts.
                            continue;
                        }
                        if seen.insert(df.id.clone()) || df.id == dep {
                            queue.push_back(df);
                        }
                    }
                }
            }
        }
        Ok(stops)
    }

    /// Refuse if stopping any of `seeds` would stop a protected unit.
    async fn stop_side(&mut self, seeds: Vec<(String, String)>) -> Result<(), Refusal> {
        let mut seen: HashSet<String> = HashSet::new();
        let mut queue: VecDeque<(String, String)> = VecDeque::new();
        for s in seeds {
            if seen.insert(s.0.clone()) {
                queue.push_back(s);
            }
        }
        while let Some((name, why)) = queue.pop_front() {
            // Read the unit before judging it (R4-M2): a stop job of a unit
            // that is already down (or that systemd does not know) stops
            // nothing, so a protected unit in that state does not refuse the
            // job. A protected unit in any other state, an unknown one
            // included, or whose state cannot be read, does (fail closed).
            let found = match self.facts(&name).await {
                Ok(found) => found,
                Err(e) => {
                    return Err(match name_protection_reason(&name, self.extra) {
                        Some(r) => self.deny(format!(
                            "{why}, so it may stop {name}, whose state could not be read \
                             ({}): {r}",
                            refusal_text(&e)
                        )),
                        None => e,
                    })
                }
            };
            let Some(f) = found else {
                // NoSuchUnit: nothing to stop and nothing to propagate.
                continue;
            };
            if !f.is_down() {
                // The requested name too, should the bus leave it out of Names.
                for n in std::iter::once(&name).chain(f.all_names()) {
                    if let Some(r) = name_protection_reason(n, self.extra) {
                        return Err(self.deny(format!(
                            "{why}, so it would stop {n} (ActiveState={}): {r}",
                            f.active_state
                        )));
                    }
                }
                self.check_triggers(&f)?;
            }
            // Expanded whatever its state: systemd propagates a stop job through
            // an already-stopped unit to what requires it.
            for key in STOP_PROPAGATES {
                for dep in f.list(key) {
                    if seen.insert(dep.clone()) {
                        queue.push_back((dep.clone(), format!("{why} and {} has {key}={dep}", f.id)));
                    }
                }
            }
        }
        Ok(())
    }
}

async fn check_inner(
    conn: &Connection,
    unit: &UnitRef,
    action: SystemdUnitAction,
    extra: &[String],
) -> Result<(), Refusal> {
    let verb = action.as_str();
    let name = unit.name.as_str();
    let mgr = ManagerProxy::new(conn).await.map_err(|e| {
        Refusal::Denied(format!(
            "{verb} refused for {name}: could not reach the systemd manager to resolve the unit ({})",
            bus::describe(&e)
        ))
    })?;
    let mut walk = Walk {
        conn,
        mgr,
        verb,
        requested: &unit.name,
        extra,
        read: 0,
        cache: HashMap::new(),
    };
    // 1. Identity: LoadUnit, then Id and every alias.
    let root = match lookup(&walk.mgr, conn, name).await {
        Ok(Lookup::Found(f)) => f,
        Ok(Lookup::NoSuchUnit(e)) => return Err(Refusal::Failed(format!("{verb} {unit}: {e}"))),
        Err(e) => {
            return Err(walk.deny(format!(
                "could not resolve the unit on the bus ({e}); refusing what cannot be checked"
            )))
        }
    };
    walk.read = 1;
    walk.cache.insert(name.to_string(), Some(root.clone()));
    walk.cache.insert(root.id.clone(), Some(root.clone()));
    if root.load_state == "not-found" {
        return Err(Refusal::Failed(format!(
            "{verb} {unit}: org.freedesktop.systemd1.NoSuchUnit: Unit {name} not found (LoadState not-found)"
        )));
    }
    if root.id.is_empty() {
        return Err(walk.deny("the bus returned an empty Id for the unit"));
    }
    if !root.all_names().any(|n| n == name) {
        return Err(walk.deny(format!(
            "the bus resolved it to {:?} with names {:?}, which do not include the requested name",
            root.id, root.names
        )));
    }
    for n in root.all_names() {
        if UnitName::parse(n).is_err() {
            return Err(walk.deny(format!(
                "it resolves to the name {n:?}, which the guardrail cannot check"
            )));
        }
        if let Some(r) = name_action_refusal(n, action, extra) {
            let why = r
                .split_once(": ")
                .map_or(r.as_str(), |(_, reason)| reason)
                .to_string();
            if n == name {
                return Err(Refusal::Denied(r));
            }
            return Err(walk.deny(format!("it is an alias of {n}: {why}")));
        }
    }
    // 2./3. What the job would start and stop.
    let mut stop_seeds: Vec<(String, String)> = Vec::new();
    if matches!(action, SystemdUnitAction::Start | SystemdUnitAction::Restart) {
        stop_seeds.extend(walk.start_side(&root).await?);
    }
    if matches!(action, SystemdUnitAction::Stop | SystemdUnitAction::Restart) {
        walk.check_triggers(&root)?;
        for key in STOP_PROPAGATES {
            for dep in root.list(key) {
                stop_seeds.push((dep.clone(), format!("{} has {key}={dep}", root.id)));
            }
        }
    }
    walk.stop_side(stop_seeds).await
}
