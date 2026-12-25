//! A private `dbus-daemon` on a temp socket with a fake `org.freedesktop.systemd1`
//! Manager served by zbus. Never touches the system or session bus.

#![allow(dead_code)]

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
    /// `None` (with a note on stderr) only when the `dbus-daemon` binary is absent.
    pub fn start() -> Option<Self> {
        Self::start_with_auth("EXTERNAL", false)
    }

    /// `auth` is the only mechanism the bus accepts (e.g. `ANONYMOUS`).
    pub fn start_with_auth(auth: &str, allow_anonymous: bool) -> Option<Self> {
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
        let child = match Command::new("dbus-daemon")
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
                eprintln!("SKIP: dbus-daemon binary not found; this test needs it");
                return None;
            }
            Err(e) => panic!("spawn dbus-daemon: {e}"),
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        while !socket.exists() {
            assert!(Instant::now() < deadline, "dbus-daemon never created its socket");
            std::thread::sleep(Duration::from_millis(10));
        }
        Some(Self { dir, socket, child })
    }

    pub fn address(&self) -> String {
        format!("unix:path={}", self.socket.display())
    }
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
}

pub struct FakeState {
    pub units: Vec<FakeUnit>,
    /// `Method(unit)` for every unit method call, in order.
    pub calls: Vec<String>,
    pub script: JobScript,
    pub jobs: u32,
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
            JobScript::Never => Ok(OwnedObjectPath::try_from(path).expect("path")),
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
    fn list_units(&self) -> Vec<Row> {
        self.state.lock().expect("lock").units.iter().map(row).collect()
    }

    fn list_units_by_patterns(&self, _states: Vec<String>, patterns: Vec<String>) -> Vec<Row> {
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

    fn subscribe(&self) {}

    fn start_unit(
        &self,
        name: String,
        _mode: String,
        #[zbus(connection)] conn: &Connection,
    ) -> Result<OwnedObjectPath, SdError> {
        self.job("StartUnit", &name, conn)
    }

    fn stop_unit(
        &self,
        name: String,
        _mode: String,
        #[zbus(connection)] conn: &Connection,
    ) -> Result<OwnedObjectPath, SdError> {
        self.job("StopUnit", &name, conn)
    }

    fn restart_unit(
        &self,
        name: String,
        _mode: String,
        #[zbus(connection)] conn: &Connection,
    ) -> Result<OwnedObjectPath, SdError> {
        self.job("RestartUnit", &name, conn)
    }

    fn reload_unit(
        &self,
        name: String,
        _mode: String,
        #[zbus(connection)] conn: &Connection,
    ) -> Result<OwnedObjectPath, SdError> {
        self.job("ReloadUnit", &name, conn)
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
    fn version(&self) -> String {
        "256-fake".into()
    }
}

struct FakeUnitIface {
    file_state: String,
    active_enter_us: u64,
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
        let path = escape_unit_path(&u.name);
        let server = self.conn.object_server();
        server
            .at(
                path.as_str(),
                FakeUnitIface {
                    file_state: u.file_state.clone(),
                    active_enter_us: u.active_enter_us,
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
