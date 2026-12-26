//! A private `dbus-daemon` on a temp socket with a fake `org.freedesktop.systemd1`
//! Manager served by zbus. Never touches the system or session bus.

#![allow(dead_code)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use zbus::object_server::SignalEmitter;
use zbus::{Connection, OwnedObjectPath};

pub const MANAGER_PATH: &str = "/org/freedesktop/systemd1";
pub const MANAGER_IFACE: &str = "org.freedesktop.systemd1.Manager";

/// A `dbus-daemon` child listening on `$TMP/bus`; killed on drop.
pub struct PrivateBus {
    pub dir: tempfile::TempDir,
    pub socket: PathBuf,
    child: Child,
}

impl Drop for PrivateBus {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl PrivateBus {
    /// A private bus. Panics when the `dbus-daemon` binary is absent, unless
    /// [`SKIP_DBUS_ENV`]`=1` opts out (then `None`, with a note on stderr), so
    /// the D-Bus tests can never pass vacuously on a host without the binary.
    pub fn start() -> Option<Self> {
        Self::start_with_auth("EXTERNAL", false)
    }

    /// `auth` is the only mechanism the bus accepts (e.g. `ANONYMOUS`).
    pub fn start_with_auth(auth: &str, allow_anonymous: bool) -> Option<Self> {
        Self::start_binary("dbus-daemon", auth, allow_anonymous)
    }

    /// Like [`PrivateBus::start_with_auth`] with another daemon binary (tests the
    /// missing-binary policy).
    pub fn start_binary(bin: &str, auth: &str, allow_anonymous: bool) -> Option<Self> {
        let dir = tempfile::tempdir().expect("tempdir");
        let socket = dir.path().join("bus");
        let conf = dir.path().join("bus.conf");
        let anon = if allow_anonymous { "<allow_anonymous/>" } else { "" };
        std::fs::write(
            &conf,
            format!(
                r#"<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>unix:path={}</listen>
  <auth>{auth}</auth>
  {anon}
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>
</busconfig>
"#,
                socket.display()
            ),
        )
        .expect("write bus.conf");
        let child = match Command::new(bin)
            .arg("--config-file")
            .arg(&conf)
            .args(["--nofork", "--nopidfile", "--nosyslog"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(c) => c,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                missing_dbus_daemon(bin);
                return None;
            }
            Err(e) => panic!("spawn dbus-daemon: {e}"),
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        // The socket file exists as soon as the daemon binds it, before it
        // listens: wait until a connect is accepted, or parallel test runs
        // under load see "Connection refused".
        while std::os::unix::net::UnixStream::connect(&socket).is_err() {
            assert!(Instant::now() < deadline, "dbus-daemon never accepted a connection on its socket");
            std::thread::sleep(Duration::from_millis(10));
        }
        Some(Self { dir, socket, child })
    }

    pub fn address(&self) -> String {
        format!("unix:path={}", self.socket.display())
    }
}

/// Set to `1` to skip (not fail) the D-Bus tests on a host without `dbus-daemon`.
pub const SKIP_DBUS_ENV: &str = "CRABEYE_SKIP_DBUS_TESTS";

/// The policy for a missing `dbus-daemon`: fail the test, unless the explicit
/// opt-out [`SKIP_DBUS_ENV`]`=1` is set.
pub fn missing_dbus_daemon(bin: &str) {
    if std::env::var(SKIP_DBUS_ENV).is_ok_and(|v| v == "1") {
        eprintln!("SKIP: {bin} not found and {SKIP_DBUS_ENV}=1; this test needs it");
        return;
    }
    panic!(
        "{bin} not found: the D-Bus tests need it (install dbus-daemon), \
         or set {SKIP_DBUS_ENV}=1 to skip them explicitly"
    );
}

#[derive(Debug, Clone)]
pub struct FakeUnit {
    pub name: String,
    pub description: String,
    pub active: String,
    pub sub: String,
    pub main_pid: u32,
    pub file_state: String,
    pub active_enter_us: u64,
    /// Extra entries of `Names` (aliases); `Names` always holds `name` too.
    pub aliases: Vec<String>,
    /// `Id` override (default: `name`). `Some("")` models an odd bus.
    pub id: Option<String>,
    /// `Names` override (default: `name` + `aliases`), to model odd buses.
    pub names_override: Option<Vec<String>>,
    /// Dependency lists by property name (`Requires`, `Conflicts`, `RequiredBy`, ...).
    pub deps: HashMap<String, Vec<String>>,
    /// Emergency actions by property name (`FailureAction`, `SuccessAction`, ...).
    pub actions: HashMap<String, String>,
    /// Register the unit with LoadUnit but serve no object at its path.
    pub hide_object: bool,
    /// `LoadState` (default `loaded`); `not-found` models what real systemd
    /// answers `LoadUnit` with for a name no unit file provides.
    pub load_state: String,
}

pub fn unit(name: &str, active: &str, main_pid: u32) -> FakeUnit {
    FakeUnit {
        name: name.into(),
        description: format!("Fake {name}"),
        active: active.into(),
        sub: if active == "active" { "running" } else { "dead" }.into(),
        main_pid,
        file_state: "enabled".into(),
        active_enter_us: 1_766_620_800_000_000,
        aliases: Vec::new(),
        id: None,
        names_override: None,
        deps: HashMap::new(),
        actions: HashMap::new(),
        hide_object: false,
        load_state: "loaded".into(),
    }
}

impl FakeUnit {
    /// Add `names` to the dependency property `key` (`Conflicts`, `RequiredBy`, ...).
    pub fn dep(mut self, key: &str, names: &[&str]) -> Self {
        self.deps
            .entry(key.to_string())
            .or_default()
            .extend(names.iter().map(|n| n.to_string()));
        self
    }

    pub fn alias(mut self, name: &str) -> Self {
        self.aliases.push(name.to_string());
        self
    }

    /// Set `LoadState` (`not-found`, `masked`, ...).
    pub fn load(mut self, state: &str) -> Self {
        self.load_state = state.to_string();
        self
    }

    pub fn action(mut self, key: &str, value: &str) -> Self {
        self.actions.insert(key.to_string(), value.to_string());
        self
    }

    fn all_names(&self) -> Vec<String> {
        self.names_override.clone().unwrap_or_else(|| {
            std::iter::once(self.name.clone())
                .chain(self.aliases.iter().cloned())
                .collect()
        })
    }
}

/// What the next job does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobScript {
    /// `JobRemoved` with this result (`done`, `failed`, `timeout`, ...).
    Result(String),
    /// A job path but never a `JobRemoved`.
    Never,
    /// The call fails with `org.freedesktop.DBus.Error.AccessDenied` (polkit said no).
    AccessDenied,
    /// The call fails with `org.freedesktop.systemd1.NoSuchUnit`.
    NoSuchUnit,
    /// The job method is recorded but never answers (a manager that hangs mid-call).
    HangCall,
}

pub struct FakeState {
    pub units: Vec<FakeUnit>,
    /// `Method(unit)` for every unit method call, in order.
    pub calls: Vec<String>,
    pub script: JobScript,
    pub jobs: u32,
    /// `LoadUnit(name)` for every lookup, in order (not in `calls`).
    pub lookups: Vec<String>,
    /// Every `LoadUnit` fails with `org.freedesktop.DBus.Error.Failed`.
    pub lookup_fails: bool,
    /// `Version` and the unit lists never answer (a hung manager).
    pub hang: bool,
    /// `Subscribe` never answers.
    pub subscribe_hangs: bool,
    /// `Subscribe` and every job call answer only after this long (slow, not hung).
    pub call_delay: Duration,
}

#[derive(Clone)]
pub struct FakeSystemd {
    pub conn: Connection,
    pub state: Arc<Mutex<FakeState>>,
}

pub fn escape_unit_path(name: &str) -> String {
    let mut out = String::from("/org/freedesktop/systemd1/unit/");
    for b in name.bytes() {
        if b.is_ascii_alphanumeric() {
            out.push(b as char);
        } else {
            out.push_str(&format!("_{b:02x}"));
        }
    }
    out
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

fn row(u: &FakeUnit) -> Row {
    (
        u.name.clone(),
        u.description.clone(),
        "loaded".into(),
        u.active.clone(),
        u.sub.clone(),
        String::new(),
        OwnedObjectPath::try_from(escape_unit_path(&u.name)).expect("path"),
        0,
        String::new(),
        OwnedObjectPath::try_from("/").expect("path"),
    )
}

#[derive(zbus::DBusError, Debug)]
#[zbus(prefix = "org.freedesktop.systemd1")]
enum SdError {
    #[zbus(error)]
    ZBus(zbus::Error),
    NoSuchUnit(String),
}

struct FakeManager {
    state: Arc<Mutex<FakeState>>,
}

impl FakeManager {
    /// A job call under [`JobScript::HangCall`] never answers.
    async fn maybe_hang_call(&self) {
        if self.state.lock().expect("lock").script == JobScript::HangCall {
            std::future::pending::<()>().await;
        }
        self.slow().await;
    }

    /// Answer late by `call_delay` (zero by default).
    async fn slow(&self) {
        let d = self.state.lock().expect("lock").call_delay;
        if !d.is_zero() {
            tokio::time::sleep(d).await;
        }
    }

    /// Wait forever while `hang` is set (the bus itself keeps working).
    async fn maybe_hang(&self) {
        while self.state.lock().expect("lock").hang {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    fn job(&self, method: &str, name: &str, conn: &Connection) -> Result<OwnedObjectPath, SdError> {
        let (script, id) = {
            let mut st = self.state.lock().expect("lock");
            st.calls.push(format!("{method}({name})"));
            st.jobs += 1;
            (st.script.clone(), st.jobs)
        };
        let path = format!("/org/freedesktop/systemd1/job/{id}");
        match script {
            JobScript::AccessDenied => Err(SdError::ZBus(zbus::Error::FDO(Box::new(
                zbus::fdo::Error::AccessDenied("Interactive authentication required.".into()),
            )))),
            JobScript::NoSuchUnit => Err(SdError::NoSuchUnit(format!("Unit {name} not found."))),
            JobScript::Never | JobScript::HangCall => Ok(OwnedObjectPath::try_from(path).expect("path")),
            JobScript::Result(result) => {
                let conn = conn.clone();
                let job = OwnedObjectPath::try_from(path.clone()).expect("path");
                let unit = name.to_string();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(30)).await;
                    let _ = conn
                        .emit_signal(
                            None::<zbus::names::BusName<'_>>,
                            MANAGER_PATH,
                            MANAGER_IFACE,
                            "JobRemoved",
                            &(id, job, unit, result),
                        )
                        .await;
                });
                Ok(OwnedObjectPath::try_from(path).expect("path"))
            }
        }
    }
}

#[zbus::interface(name = "org.freedesktop.systemd1.Manager")]
impl FakeManager {
    async fn list_units(&self) -> Vec<Row> {
        self.maybe_hang().await;
        self.state.lock().expect("lock").units.iter().map(row).collect()
    }

    async fn list_units_by_patterns(&self, _states: Vec<String>, patterns: Vec<String>) -> Vec<Row> {
        self.maybe_hang().await;
        let st = self.state.lock().expect("lock");
        st.units
            .iter()
            .filter(|u| {
                patterns.is_empty()
                    || patterns
                        .iter()
                        .any(|p| p.strip_prefix('*').is_some_and(|suffix| u.name.ends_with(suffix)))
            })
            .map(row)
            .collect()
    }

    fn load_unit(&self, name: String) -> Result<OwnedObjectPath, SdError> {
        let mut st = self.state.lock().expect("lock");
        st.lookups.push(format!("LoadUnit({name})"));
        if st.lookup_fails {
            return Err(SdError::ZBus(zbus::Error::FDO(Box::new(
                zbus::fdo::Error::Failed("the fake bus failed the lookup".into()),
            ))));
        }
        let found = st
            .units
            .iter()
            .find(|u| u.name == name || u.aliases.contains(&name))
            .map(|u| u.name.clone());
        match found {
            Some(canonical) => {
                Ok(OwnedObjectPath::try_from(escape_unit_path(&canonical)).expect("path"))
            }
            None => Err(SdError::NoSuchUnit(format!("Unit {name} not loaded."))),
        }
    }

    async fn subscribe(&self) {
        while self.state.lock().expect("lock").subscribe_hangs {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        self.slow().await;
    }

    async fn start_unit(
        &self,
        name: String,
        _mode: String,
        #[zbus(connection)] conn: &Connection,
    ) -> Result<OwnedObjectPath, SdError> {
        let r = self.job("StartUnit", &name, conn);
        self.maybe_hang_call().await;
        r
    }

    async fn stop_unit(
        &self,
        name: String,
        _mode: String,
        #[zbus(connection)] conn: &Connection,
    ) -> Result<OwnedObjectPath, SdError> {
        let r = self.job("StopUnit", &name, conn);
        self.maybe_hang_call().await;
        r
    }

    async fn restart_unit(
        &self,
        name: String,
        _mode: String,
        #[zbus(connection)] conn: &Connection,
    ) -> Result<OwnedObjectPath, SdError> {
        let r = self.job("RestartUnit", &name, conn);
        self.maybe_hang_call().await;
        r
    }

    async fn reload_unit(
        &self,
        name: String,
        _mode: String,
        #[zbus(connection)] conn: &Connection,
    ) -> Result<OwnedObjectPath, SdError> {
        let r = self.job("ReloadUnit", &name, conn);
        self.maybe_hang_call().await;
        r
    }

    #[zbus(signal)]
    async fn unit_new(
        emitter: &SignalEmitter<'_>,
        id: String,
        unit: OwnedObjectPath,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn unit_removed(
        emitter: &SignalEmitter<'_>,
        id: String,
        unit: OwnedObjectPath,
    ) -> zbus::Result<()>;

    #[zbus(property)]
    async fn version(&self) -> String {
        self.maybe_hang().await;
        "256-fake".into()
    }
}

struct FakeUnitIface {
    file_state: String,
    active_enter_us: u64,
    id: String,
    names: Vec<String>,
    active: String,
    load_state: String,
    deps: HashMap<String, Vec<String>>,
    actions: HashMap<String, String>,
}

impl FakeUnitIface {
    fn list(&self, key: &str) -> Vec<String> {
        self.deps.get(key).cloned().unwrap_or_default()
    }

    fn act(&self, key: &str) -> String {
        self.actions.get(key).cloned().unwrap_or_else(|| "none".into())
    }
}

#[zbus::interface(name = "org.freedesktop.systemd1.Unit")]
impl FakeUnitIface {
    #[zbus(property)]
    fn unit_file_state(&self) -> String {
        self.file_state.clone()
    }

    #[zbus(property)]
    fn active_enter_timestamp(&self) -> u64 {
        self.active_enter_us
    }

    #[zbus(property)]
    fn id(&self) -> String {
        self.id.clone()
    }

    #[zbus(property)]
    fn names(&self) -> Vec<String> {
        self.names.clone()
    }

    #[zbus(property)]
    fn load_state(&self) -> String {
        self.load_state.clone()
    }

    #[zbus(property)]
    fn active_state(&self) -> String {
        self.active.clone()
    }

    #[zbus(property)]
    fn requires(&self) -> Vec<String> {
        self.list("Requires")
    }

    #[zbus(property)]
    fn requisite(&self) -> Vec<String> {
        self.list("Requisite")
    }

    #[zbus(property)]
    fn wants(&self) -> Vec<String> {
        self.list("Wants")
    }

    #[zbus(property)]
    fn binds_to(&self) -> Vec<String> {
        self.list("BindsTo")
    }

    #[zbus(property)]
    fn upholds(&self) -> Vec<String> {
        self.list("Upholds")
    }

    #[zbus(property)]
    fn triggers(&self) -> Vec<String> {
        self.list("Triggers")
    }

    #[zbus(property)]
    fn conflicts(&self) -> Vec<String> {
        self.list("Conflicts")
    }

    #[zbus(property)]
    fn conflicted_by(&self) -> Vec<String> {
        self.list("ConflictedBy")
    }

    #[zbus(property)]
    fn required_by(&self) -> Vec<String> {
        self.list("RequiredBy")
    }

    #[zbus(property)]
    fn requisite_of(&self) -> Vec<String> {
        self.list("RequisiteOf")
    }

    #[zbus(property)]
    fn bound_by(&self) -> Vec<String> {
        self.list("BoundBy")
    }

    #[zbus(property)]
    fn consists_of(&self) -> Vec<String> {
        self.list("ConsistsOf")
    }

    #[zbus(property)]
    fn propagates_stop_to(&self) -> Vec<String> {
        self.list("PropagatesStopTo")
    }

    #[zbus(property)]
    fn on_failure(&self) -> Vec<String> {
        self.list("OnFailure")
    }

    #[zbus(property)]
    fn on_success(&self) -> Vec<String> {
        self.list("OnSuccess")
    }

    #[zbus(property)]
    fn failure_action(&self) -> String {
        self.act("FailureAction")
    }

    #[zbus(property)]
    fn success_action(&self) -> String {
        self.act("SuccessAction")
    }

    #[zbus(property)]
    fn start_limit_action(&self) -> String {
        self.act("StartLimitAction")
    }

    #[zbus(property)]
    fn job_timeout_action(&self) -> String {
        self.act("JobTimeoutAction")
    }
}

struct FakeServiceIface {
    main_pid: u32,
}

#[zbus::interface(name = "org.freedesktop.systemd1.Service")]
impl FakeServiceIface {
    #[zbus(property, name = "MainPID")]
    fn main_pid(&self) -> u32 {
        self.main_pid
    }
}

impl FakeSystemd {
    /// Own `org.freedesktop.systemd1` on `bus` and serve `units`.
    pub async fn serve(bus: &PrivateBus, units: Vec<FakeUnit>) -> Self {
        let state = Arc::new(Mutex::new(FakeState {
            units: Vec::new(),
            calls: Vec::new(),
            script: JobScript::Result("done".into()),
            jobs: 0,
            lookups: Vec::new(),
            lookup_fails: false,
            hang: false,
            subscribe_hangs: false,
            call_delay: Duration::ZERO,
        }));
        let conn = zbus::connection::Builder::address(bus.address().as_str())
            .name("org.freedesktop.systemd1")
            .serve_at(
                MANAGER_PATH,
                FakeManager {
                    state: state.clone(),
                },
            )
            .build()
            .await
            .expect("fake systemd connection");
        let fake = Self { conn, state };
        for u in units {
            fake.add_unit_quiet(u).await;
        }
        fake
    }

    async fn add_unit_quiet(&self, u: FakeUnit) {
        if u.hide_object {
            self.state.lock().expect("lock").units.push(u);
            return;
        }
        let path = escape_unit_path(&u.name);
        let server = self.conn.object_server();
        server
            .at(
                path.as_str(),
                FakeUnitIface {
                    file_state: u.file_state.clone(),
                    active_enter_us: u.active_enter_us,
                    id: u.id.clone().unwrap_or_else(|| u.name.clone()),
                    names: u.all_names(),
                    active: u.active.clone(),
                    load_state: u.load_state.clone(),
                    deps: u.deps.clone(),
                    actions: u.actions.clone(),
                },
            )
            .await
            .expect("serve unit");
        if u.name.ends_with(".service") {
            server
                .at(path.as_str(), FakeServiceIface { main_pid: u.main_pid })
                .await
                .expect("serve service");
        }
        self.state.lock().expect("lock").units.push(u);
    }

    /// Add a unit and emit `UnitNew`.
    pub async fn add_unit(&self, u: FakeUnit) {
        let name = u.name.clone();
        self.add_unit_quiet(u).await;
        let path = escape_unit_path(&name);
        self.conn
            .emit_signal(
                None::<zbus::names::BusName<'_>>,
                MANAGER_PATH,
                MANAGER_IFACE,
                "UnitNew",
                &(name, OwnedObjectPath::try_from(path).expect("path")),
            )
            .await
            .expect("emit UnitNew");
    }

    pub fn set_script(&self, script: JobScript) {
        self.state.lock().expect("lock").script = script;
    }

    pub fn calls(&self) -> Vec<String> {
        self.state.lock().expect("lock").calls.clone()
    }

    pub fn lookups(&self) -> Vec<String> {
        self.state.lock().expect("lock").lookups.clone()
    }

    pub fn set_hang(&self, hang: bool) {
        self.state.lock().expect("lock").hang = hang;
    }

    pub fn set_subscribe_hangs(&self, hangs: bool) {
        self.state.lock().expect("lock").subscribe_hangs = hangs;
    }

    /// Make `Subscribe` and the job calls answer `d` late.
    pub fn set_call_delay(&self, d: Duration) {
        self.state.lock().expect("lock").call_delay = d;
    }

    pub fn set_lookup_fails(&self, fails: bool) {
        self.state.lock().expect("lock").lookup_fails = fails;
    }
}

/// A plain client connection to `bus` (for a bus with no fake systemd).
pub async fn plain_connection(bus: &PrivateBus) -> Connection {
    zbus::connection::Builder::address(bus.address().as_str())
        .build()
        .await
        .expect("connect")
}

pub fn missing_path(dir: &Path) -> PathBuf {
    dir.join("no-such-bus")
}
