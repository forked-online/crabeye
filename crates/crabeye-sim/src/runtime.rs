//! Boot and tear down the whole simulated VPS in one directory.

use std::collections::VecDeque;
use std::future::Future;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{bail, Context};
use tokio::sync::broadcast;
use zbus::Connection;

use crate::catalog::{
    container_id, containers, render, units, ContainerSpec, Initial, SimScope, UnitSpec,
};
use crate::helpers::{Helper, Spawner};
use crate::journal::{entry_json, scope_dir, JournalEntry, JournalScope};
use crate::timefmt::{now_ns, now_us};

/// Every path the simulator creates under its directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimPaths {
    pub dir: PathBuf,
    /// The simulated system bus socket (`system_bus_path` for the agent).
    pub system_bus: PathBuf,
    /// The simulated user bus socket (`user_bus_paths` for the agent).
    pub user_bus: PathBuf,
    /// The simulated Docker Engine socket (`docker_socket`).
    pub docker_socket: PathBuf,
    /// The journalctl stand-in (`journalctl_path`), a symlink.
    pub journalctl: PathBuf,
    pub journal_dir: PathBuf,
    /// Symlinks named after each daemon, all pointing at the helper binary.
    pub helper_dir: PathBuf,
    /// One line per state-changing call that reached the simulator.
    pub calls_log: PathBuf,
    /// Written by the demo: the showcase agent's PID (crabeye-agent.service MainPID).
    pub agent_pid_file: PathBuf,
    /// Created once everything is served.
    pub ready_file: PathBuf,
}

impl SimPaths {
    pub fn new(dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
            system_bus: dir.join("system_bus_socket"),
            user_bus: dir.join("user").join("bus"),
            docker_socket: dir.join("docker.sock"),
            journalctl: dir.join("bin").join("journalctl"),
            journal_dir: dir.join("journal"),
            helper_dir: dir.join("helpers"),
            calls_log: dir.join("calls.log"),
            agent_pid_file: dir.join("agent.pid"),
            ready_file: dir.join("ready"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct SimOptions {
    pub dir: PathBuf,
    /// The binary helpers run (`crabeye-sim` itself, idling).
    pub helper_exe: PathBuf,
    /// The journalctl stand-in binary.
    pub journalctl_exe: PathBuf,
    /// Phase 3: the security tool stand-in (`crabeye-sim-sectool`); `None`
    /// leaves the security pillar out.
    pub sectool_exe: Option<PathBuf>,
}

/// Ports the simulator listens on with a wildcard bind so Effective Exposure
/// has a firewall-blocked socket (no UFW rule) and an internet-reachable one
/// (UFW allows 2222/tcp). Nothing is ever accepted on them.
pub const EXPOSURE_PORTS: [u16; 2] = [9187, 2222];

fn exposure_listeners() -> Vec<std::net::TcpListener> {
    let mut out = Vec::new();
    for port in EXPOSURE_PORTS {
        match std::net::TcpListener::bind(("0.0.0.0", port)) {
            Ok(l) => out.push(l),
            Err(e) => eprintln!("crabeye-sim: cannot listen on 0.0.0.0:{port} ({e}); that exposure row is left out"),
        }
    }
    out
}

/// Container log lines kept per container (history for `tail`).
const CONTAINER_LOG_KEEP: usize = 2000;
/// History written per chatty unit/container at boot (fills the 200-line tail).
const SEED_LINES: u64 = 230;

/// One unit at run time.
pub(crate) struct UnitRt {
    pub spec: UnitSpec,
    pub active: &'static str,
    pub sub: &'static str,
    pub helper: Option<Helper>,
    pub active_enter_us: u64,
    pub inactive_enter_us: u64,
    chatter_n: u64,
    next_chatter_us: u64,
}

/// One container log line.
#[derive(Debug, Clone)]
pub(crate) struct LogRec {
    pub ts_ns: u64,
    pub stderr: bool,
    pub text: String,
}

/// One container at run time.
pub(crate) struct ContainerRt {
    pub spec: ContainerSpec,
    pub id: String,
    pub running: bool,
    pub exit_code: i64,
    pub helper: Option<Helper>,
    pub started_at_ns: u64,
    pub finished_at_ns: u64,
    pub restart_count: u32,
    pub logs: VecDeque<LogRec>,
    chatter_n: u64,
    next_chatter_us: u64,
}

impl ContainerRt {
    pub fn pid(&self) -> u32 {
        if self.running {
            self.helper.as_ref().map_or(0, Helper::pid)
        } else {
            0
        }
    }
}

/// Phase 4: one image in the Engine's store (`/system/df`, image prune).
#[derive(Debug, Clone)]
pub(crate) struct ImageRt {
    pub id: String,
    /// Empty for a dangling image.
    pub tags: Vec<String>,
    pub size: u64,
}

/// Phase 4: one build cache record (`/system/df`, build prune).
#[derive(Debug, Clone)]
pub(crate) struct CacheRt {
    pub id: String,
    pub size: u64,
    pub in_use: bool,
    pub shared: bool,
}

/// Phase 4: one named volume. Shown only: nothing ever removes one.
#[derive(Debug, Clone)]
pub(crate) struct VolumeRt {
    pub name: &'static str,
    pub size: u64,
    pub ref_count: u64,
}

pub(crate) struct State {
    pub units: Vec<UnitRt>,
    pub containers: Vec<ContainerRt>,
    pub images: Vec<ImageRt>,
    pub build_cache: Vec<CacheRt>,
    pub volumes: Vec<VolumeRt>,
}

const MB: u64 = 1024 * 1024;

/// The image store: one tagged image per distinct container image, sized
/// from its name so runs are repeatable, plus two dangling layers left by
/// rebuilds.
fn image_inventory(containers: &[ContainerRt]) -> Vec<ImageRt> {
    let mut out: Vec<ImageRt> = Vec::new();
    for c in containers {
        if out.iter().any(|i| i.tags.iter().any(|t| t == c.spec.image)) {
            continue;
        }
        let spread = c.spec.image.bytes().map(u64::from).sum::<u64>() % 480;
        out.push(ImageRt {
            id: format!("sha256:{}", container_id(c.spec.image)),
            tags: vec![c.spec.image.to_string()],
            size: (40 + spread) * MB,
        });
    }
    for (seed, mb) in [("dangling-blog-build-1", 318), ("dangling-blog-build-2", 297)] {
        out.push(ImageRt {
            id: format!("sha256:{}", container_id(seed)),
            tags: Vec::new(),
            size: mb * MB,
        });
    }
    out
}

fn build_cache_inventory() -> Vec<CacheRt> {
    [
        ("blog-npm-ci", 412, false, false),
        ("blog-base-layer", 96, false, true),
        ("blog-current-build", 37, true, false),
    ]
    .into_iter()
    .map(|(seed, mb, in_use, shared)| CacheRt {
        id: container_id(seed)[..25].to_string(),
        size: mb * MB,
        in_use,
        shared,
    })
    .collect()
}

fn volume_inventory() -> Vec<VolumeRt> {
    vec![
        VolumeRt { name: "blog_pgdata", size: 1_840 * MB, ref_count: 1 },
        VolumeRt { name: "monitoring_prometheus", size: 2_310 * MB, ref_count: 1 },
        VolumeRt { name: "old_uploads", size: 655 * MB, ref_count: 0 },
    ]
}

/// Shared by the D-Bus objects, the Engine API and the background tasks.
pub(crate) struct Core {
    pub paths: SimPaths,
    pub uid: u32,
    pub spawner: Spawner,
    state: Mutex<State>,
    pub docker_events: broadcast::Sender<String>,
    pub docker_logs: broadcast::Sender<(String, LogRec)>,
    pub system_conn: OnceLock<Connection>,
    pub user_conn: OnceLock<Connection>,
    next_job: AtomicU32,
    calls: Mutex<()>,
}

impl Core {
    pub fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn next_job_id(&self) -> u32 {
        self.next_job.fetch_add(1, Ordering::Relaxed)
    }

    pub fn conn(&self, scope: SimScope) -> Option<Connection> {
        match scope {
            SimScope::System => self.system_conn.get().cloned(),
            SimScope::User => self.user_conn.get().cloned(),
        }
    }

    pub fn journal_scope(&self, scope: SimScope) -> JournalScope {
        match scope {
            SimScope::System => JournalScope::System,
            SimScope::User => JournalScope::User(self.uid),
        }
    }

    /// The showcase agent's PID from `agent.pid` (crabeye-agent.service MainPID).
    pub fn agent_pid(&self) -> u32 {
        std::fs::read_to_string(&self.paths.agent_pid_file)
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0)
    }

    /// MainPID of a unit as systemd reports it.
    pub fn main_pid(&self, u: &UnitRt) -> u32 {
        if u.active != "active" {
            return 0;
        }
        if u.spec.main_pid_from_agent {
            return self.agent_pid();
        }
        u.helper.as_ref().map_or(0, Helper::pid)
    }

    /// Append one line to `calls.log` (every state-changing call that reached us).
    pub fn record_call(&self, line: &str) {
        let _g = self.calls.lock().unwrap_or_else(|e| e.into_inner());
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.paths.calls_log)
        {
            let _ = writeln!(f, "{} {line}", now_us());
        }
    }

    /// Append one journal entry for a unit.
    #[allow(clippy::too_many_arguments)]
    pub fn journal(
        &self,
        scope: SimScope,
        unit: &str,
        ident: &str,
        pid: u32,
        priority: u8,
        message: &str,
        ts_us: u64,
    ) {
        let js = self.journal_scope(scope);
        let dir = self.paths.journal_dir.join(scope_dir(js));
        let line = entry_json(&JournalEntry {
            ts_us,
            priority,
            unit,
            identifier: ident,
            pid,
            message,
            user_uid: match js {
                JournalScope::User(uid) => Some(uid),
                JournalScope::System => None,
            },
        });
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join(format!("{unit}.jsonl")))
        {
            let _ = writeln!(f, "{line}");
        }
    }

    /// A systemd (PID 1 / user manager) message about a unit, now.
    pub fn manager_log(&self, scope: SimScope, unit: &str, priority: u8, message: &str) {
        self.journal(scope, unit, "systemd", 1, priority, message, now_us());
    }

    /// Push a container log line (history + live followers). Call with the lock held.
    pub fn push_container_log(&self, c: &mut ContainerRt, stderr: bool, text: String, ts_ns: u64) {
        let rec = LogRec {
            ts_ns,
            stderr,
            text,
        };
        if c.logs.len() >= CONTAINER_LOG_KEEP {
            c.logs.pop_front();
        }
        c.logs.push_back(rec.clone());
        let _ = self.docker_logs.send((c.id.clone(), rec));
    }

    /// Tell `/events` followers that a container changed.
    pub fn docker_event(&self, id: &str, name: &str, action: &str) {
        let ev = serde_json::json!({
            "Type": "container",
            "Action": action,
            "Actor": { "ID": id, "Attributes": { "name": name } },
            "scope": "local",
            "time": now_us() / 1_000_000,
            "timeNano": now_ns(),
        });
        let _ = self.docker_events.send(ev.to_string());
    }
}

/// A private `dbus-daemon` on a socket path; killed (and the socket removed) on drop.
struct Bus {
    child: Child,
    socket: PathBuf,
}

impl Drop for Bus {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.socket);
    }
}

fn start_bus(socket: &Path, conf: &Path) -> anyhow::Result<Bus> {
    std::fs::write(
        conf,
        format!(
            r#"<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>unix:path={}</listen>
  <auth>EXTERNAL</auth>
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
    .with_context(|| format!("writing {}", conf.display()))?;
    let child = Command::new("dbus-daemon")
        .arg("--config-file")
        .arg(conf)
        .args(["--nofork", "--nopidfile", "--nosyslog"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("starting dbus-daemon (is the dbus-daemon binary installed?)")?;
    let mut bus = Bus {
        child,
        socket: socket.to_path_buf(),
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    while !socket.exists() {
        if let Ok(Some(st)) = bus.child.try_wait() {
            bail!("dbus-daemon exited early ({st})");
        }
        if Instant::now() > deadline {
            bail!("dbus-daemon never created {}", socket.display());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    Ok(bus)
}

fn jitter(n: u64, every_ms: u64) -> u64 {
    // 70%..130% of the interval, deterministic per line.
    let pct = 70 + (n.wrapping_mul(37) % 61);
    every_ms * 1000 * pct / 100
}

fn initial_state(spec: &UnitSpec) -> (&'static str, &'static str) {
    if matches!(
        spec.kind,
        crate::catalog::UnitKind::Target | crate::catalog::UnitKind::Slice
    ) && spec.initial == Initial::Running
    {
        return ("active", "active");
    }
    match spec.initial {
        Initial::Running => ("active", "running"),
        Initial::Inactive => ("inactive", "dead"),
        Initial::Failed => ("failed", "failed"),
        Initial::Waiting => ("active", "waiting"),
        Initial::Listening => ("active", "listening"),
    }
}

/// Build the run-time state, spawn helpers and write history.
async fn boot(core: &Arc<Core>) -> anyhow::Result<()> {
    let now = now_us();
    let mut unit_rts = Vec::new();
    for spec in units() {
        let (active, sub) = initial_state(&spec);
        let span_us = if spec.chatter_every_ms > 0 {
            SEED_LINES * spec.chatter_every_ms * 1000
        } else {
            2 * 3600 * 1_000_000
        };
        let started = now.saturating_sub(span_us + 5_000_000);
        let helper = match (&spec.process, active, spec.kind) {
            (Some(p), "active", crate::catalog::UnitKind::Service) => Some(
                core.spawner
                    .spawn(*p)
                    .await
                    .with_context(|| format!("spawning the {} helper", p.comm))?,
            ),
            _ => None,
        };
        unit_rts.push(UnitRt {
            active_enter_us: if active == "active" { started } else { 0 },
            inactive_enter_us: if active == "active" { 0 } else { started },
            active,
            sub,
            helper,
            chatter_n: SEED_LINES,
            next_chatter_us: now + 1_000_000,
            spec,
        });
    }
    for u in &unit_rts {
        seed_unit(core, u, now);
    }
    let mut ctr_rts = Vec::new();
    for spec in containers() {
        let span_ns = if spec.chatter_every_ms > 0 {
            SEED_LINES * spec.chatter_every_ms * 1_000_000
        } else {
            9 * 3600 * 1_000_000_000
        };
        let start_ns = (now * 1000).saturating_sub(span_ns + 3_000_000_000);
        let helper = if spec.initial_running {
            Some(
                core.spawner
                    .spawn(spec.process)
                    .await
                    .with_context(|| format!("spawning the {} helper", spec.process.comm))?,
            )
        } else {
            None
        };
        let mut c = ContainerRt {
            id: container_id(spec.name),
            running: spec.initial_running,
            exit_code: spec.exit_code,
            helper,
            started_at_ns: start_ns,
            finished_at_ns: if spec.initial_running {
                0
            } else {
                start_ns + 95_000_000_000
            },
            restart_count: 0,
            logs: VecDeque::new(),
            chatter_n: SEED_LINES,
            next_chatter_us: now + 1_000_000,
            spec,
        };
        seed_container(&mut c, start_ns);
        ctr_rts.push(c);
    }
    let mut st = core.state();
    st.images = image_inventory(&ctr_rts);
    st.build_cache = build_cache_inventory();
    st.volumes = volume_inventory();
    st.units = unit_rts;
    st.containers = ctr_rts;
    Ok(())
}

fn seed_unit(core: &Core, u: &UnitRt, now: u64) {
    let s = &u.spec;
    let desc = format!("{} - {}", s.name, s.description);
    let pid = core.main_pid(u).max(1);
    match s.initial {
        Initial::Running | Initial::Waiting | Initial::Listening => {
            let t0 = u.active_enter_us;
            core.journal(
                s.scope,
                s.name,
                "systemd",
                1,
                6,
                &format!("Starting {desc}..."),
                t0.saturating_sub(800_000),
            );
            core.journal(
                s.scope,
                s.name,
                "systemd",
                1,
                6,
                &format!("Started {desc}."),
                t0,
            );
            if s.chatter_every_ms > 0 && !s.chatter.is_empty() {
                for i in 0..SEED_LINES {
                    let tmpl = s.chatter[usize::try_from(i % s.chatter.len() as u64).unwrap_or(0)];
                    let ts = now.saturating_sub((SEED_LINES - i) * s.chatter_every_ms * 1000);
                    core.journal(
                        s.scope,
                        s.name,
                        s.log_identifier,
                        pid,
                        tmpl.priority,
                        &render(tmpl.text, i),
                        ts.max(t0 + 1),
                    );
                }
            }
        }
        Initial::Failed => {
            for run in 0..3u64 {
                let t0 = now.saturating_sub((3 - run) * 12 * 3600 * 1_000_000);
                core.journal(
                    s.scope,
                    s.name,
                    "systemd",
                    1,
                    6,
                    &format!("Starting {desc}..."),
                    t0,
                );
                for (i, tmpl) in s.chatter.iter().enumerate() {
                    core.journal(
                        s.scope,
                        s.name,
                        s.log_identifier,
                        4000 + u32::try_from(run).unwrap_or(0),
                        tmpl.priority,
                        &render(tmpl.text, run),
                        t0 + 1000 + i as u64 * 400_000,
                    );
                }
                let t1 = t0 + 4_000_000;
                core.journal(
                    s.scope,
                    s.name,
                    "systemd",
                    1,
                    5,
                    &format!(
                        "{}: Main process exited, code=exited, status=1/FAILURE",
                        s.name
                    ),
                    t1,
                );
                core.journal(
                    s.scope,
                    s.name,
                    "systemd",
                    1,
                    4,
                    &format!("{}: Failed with result 'exit-code'.", s.name),
                    t1 + 1,
                );
                core.journal(
                    s.scope,
                    s.name,
                    "systemd",
                    1,
                    3,
                    &format!("Failed to start {desc}."),
                    t1 + 2,
                );
            }
        }
        Initial::Inactive => {
            if s.chatter_every_ms == 0 && s.kind == crate::catalog::UnitKind::Oneshot {
                let t0 = now.saturating_sub(7 * 3600 * 1_000_000);
                core.journal(
                    s.scope,
                    s.name,
                    "systemd",
                    1,
                    6,
                    &format!("Starting {desc}..."),
                    t0,
                );
                core.journal(
                    s.scope,
                    s.name,
                    "systemd",
                    1,
                    6,
                    &format!("{}: Deactivated successfully.", s.name),
                    t0 + 60_000_000,
                );
                core.journal(
                    s.scope,
                    s.name,
                    "systemd",
                    1,
                    6,
                    &format!("Finished {desc}."),
                    t0 + 60_000_001,
                );
            }
        }
    }
}

fn seed_container(c: &mut ContainerRt, start_ns: u64) {
    let s = &c.spec;
    if s.chatter.is_empty() {
        return;
    }
    let every_ns = if s.chatter_every_ms > 0 {
        s.chatter_every_ms * 1_000_000
    } else {
        400_000_000
    };
    let lines = if s.chatter_every_ms > 0 {
        SEED_LINES
    } else {
        6
    };
    for i in 0..lines {
        let tmpl = s.chatter[usize::try_from(i % s.chatter.len() as u64).unwrap_or(0)];
        c.logs.push_back(LogRec {
            ts_ns: start_ns + 1_000_000_000 + i * every_ns,
            stderr: tmpl.priority <= 3,
            text: render(tmpl.text, i),
        });
    }
}

/// Periodic log lines from everything that runs.
fn chatter_tick(core: &Core) {
    let now = now_us();
    let mut unit_lines = Vec::new();
    let mut st = core.state();
    for u in st.units.iter_mut() {
        let s = &u.spec;
        if u.active != "active"
            || s.chatter_every_ms == 0
            || s.chatter.is_empty()
            || now < u.next_chatter_us
        {
            continue;
        }
        let tmpl = s.chatter[usize::try_from(u.chatter_n % s.chatter.len() as u64).unwrap_or(0)];
        let pid = if s.main_pid_from_agent {
            core.agent_pid()
        } else {
            u.helper.as_ref().map_or(1, Helper::pid)
        };
        unit_lines.push((
            s.scope,
            s.name,
            s.log_identifier,
            pid,
            tmpl.priority,
            render(tmpl.text, u.chatter_n),
        ));
        u.chatter_n += 1;
        u.next_chatter_us = now + jitter(u.chatter_n, s.chatter_every_ms);
    }
    for i in 0..st.containers.len() {
        let c = &mut st.containers[i];
        let s = &c.spec;
        if !c.running || s.chatter_every_ms == 0 || s.chatter.is_empty() || now < c.next_chatter_us
        {
            continue;
        }
        let tmpl = s.chatter[usize::try_from(c.chatter_n % s.chatter.len() as u64).unwrap_or(0)];
        let text = render(tmpl.text, c.chatter_n);
        c.chatter_n += 1;
        c.next_chatter_us = now + jitter(c.chatter_n, s.chatter_every_ms);
        core.push_container_log(c, tmpl.priority <= 3, text, now * 1000);
    }
    drop(st);
    for (scope, unit, ident, pid, prio, text) in unit_lines {
        core.journal(scope, unit, ident, pid, prio, &text, now);
    }
}

/// Notice helpers killed from outside (e.g. SIGTERM from the Processes tab):
/// the unit goes `failed`, the container `exited`.
async fn supervise_tick(core: &Arc<Core>) {
    let mut unit_changes = Vec::new();
    let mut ctr_changes = Vec::new();
    {
        let mut st = core.state();
        for u in st.units.iter_mut() {
            let Some(code) = u.helper.as_mut().and_then(Helper::exited) else {
                continue;
            };
            let pid = u.helper.take().map_or(0, |h| h.pid());
            u.active = "failed";
            u.sub = "failed";
            u.inactive_enter_us = now_us();
            unit_changes.push((u.spec.scope, u.spec.name, u.spec.description, pid, code));
        }
        for c in st.containers.iter_mut() {
            let Some(code) = c.helper.as_mut().and_then(Helper::exited) else {
                continue;
            };
            c.helper = None;
            c.running = false;
            c.exit_code = i64::from(code);
            c.finished_at_ns = now_ns();
            ctr_changes.push((c.id.clone(), c.spec.name));
        }
    }
    for (scope, name, desc, pid, code) in unit_changes {
        let how = if code > 128 {
            format!("code=killed, status={}", code - 128)
        } else {
            format!("code=exited, status={code}")
        };
        core.manager_log(
            scope,
            name,
            5,
            &format!("{name}: Main process exited, {how}"),
        );
        core.manager_log(
            scope,
            name,
            4,
            &format!("{name}: Failed with result 'signal'."),
        );
        core.manager_log(
            scope,
            name,
            6,
            &format!("{name}: {desc}: main process {pid} is gone"),
        );
        crate::systemd_server::emit_unit_changed(core, scope, name).await;
    }
    for (id, name) in ctr_changes {
        core.docker_event(&id, name, "die");
    }
}

/// Serve until `shutdown`, then stop every helper and bus and remove sockets.
pub async fn run(opts: SimOptions, shutdown: impl Future<Output = ()>) -> anyhow::Result<()> {
    let paths = SimPaths::new(&opts.dir);
    let uid = nix::unistd::geteuid().as_raw();
    for d in [
        &paths.dir,
        paths.user_bus.parent().unwrap_or(&paths.dir),
        paths.journalctl.parent().unwrap_or(&paths.dir),
        &paths.helper_dir,
        &paths.journal_dir.join("system"),
        &paths.journal_dir.join(format!("user-{uid}")),
    ] {
        std::fs::create_dir_all(d).with_context(|| format!("creating {}", d.display()))?;
    }
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&paths.dir, std::fs::Permissions::from_mode(0o700))?;
    }
    for stale in [
        &paths.ready_file,
        &paths.system_bus,
        &paths.user_bus,
        &paths.docker_socket,
        &paths.journalctl,
    ] {
        let _ = std::fs::remove_file(stale);
    }
    std::os::unix::fs::symlink(&opts.journalctl_exe, &paths.journalctl)
        .with_context(|| format!("linking {}", paths.journalctl.display()))?;
    let storage = crate::storage::StoragePaths::new(&paths.dir);
    crate::storage::seed(&storage).context("seeding the storage pillar")?;
    let _exposure = match &opts.sectool_exe {
        Some(exe) => {
            crate::security::seed(&crate::security::SecPaths::new(&paths.dir), exe)
                .context("seeding the security pillar")?;
            exposure_listeners()
        }
        None => Vec::new(),
    };

    let system_bus = start_bus(&paths.system_bus, &paths.dir.join("system-bus.conf"))?;
    let user_bus = start_bus(&paths.user_bus, &paths.dir.join("user-bus.conf"))?;

    let core = Arc::new(Core {
        spawner: Spawner::start(paths.helper_dir.clone(), opts.helper_exe.clone()),
        paths: paths.clone(),
        uid,
        state: Mutex::new(State {
            units: Vec::new(),
            containers: Vec::new(),
            images: Vec::new(),
            build_cache: Vec::new(),
            volumes: Vec::new(),
        }),
        docker_events: broadcast::channel(256).0,
        docker_logs: broadcast::channel(1024).0,
        system_conn: OnceLock::new(),
        user_conn: OnceLock::new(),
        next_job: AtomicU32::new(1),
        calls: Mutex::new(()),
    });

    let served = async {
        boot(&core).await?;
        let sys = crate::systemd_server::serve(&core, SimScope::System, &paths.system_bus).await?;
        let _ = core.system_conn.set(sys);
        let user = crate::systemd_server::serve(&core, SimScope::User, &paths.user_bus).await?;
        let _ = core.user_conn.set(user);
        let listener = tokio::net::UnixListener::bind(&paths.docker_socket)
            .with_context(|| format!("binding {}", paths.docker_socket.display()))?;
        anyhow::Ok(listener)
    }
    .await;
    let listener = match served {
        Ok(l) => l,
        Err(e) => {
            teardown(&core, system_bus, user_bus).await;
            return Err(e);
        }
    };
    let docker = tokio::spawn(crate::docker_server::serve(core.clone(), listener));
    let ticks = {
        let core = core.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_millis(300));
            let booted = Instant::now();
            let mut last_io = booted;
            loop {
                tick.tick().await;
                chatter_tick(&core);
                supervise_tick(&core).await;
                if last_io.elapsed() >= Duration::from_secs(1) {
                    last_io = Instant::now();
                    let ms = u64::try_from(booted.elapsed().as_millis()).unwrap_or(u64::MAX);
                    if let Err(e) = crate::storage::write_diskstats(&storage, ms) {
                        eprintln!("crabeye-sim: diskstats: {e}");
                    }
                }
            }
        })
    };
    std::fs::write(&paths.ready_file, format!("{}\n", std::process::id()))?;
    let (n_units, n_containers) = {
        let st = core.state();
        (st.units.len(), st.containers.len())
    };
    eprintln!(
        "crabeye-sim: simulated VPS ready in {} ({n_units} units, {n_containers} containers)",
        paths.dir.display()
    );

    shutdown.await;
    ticks.abort();
    docker.abort();
    teardown(&core, system_bus, user_bus).await;
    Ok(())
}

async fn teardown(core: &Arc<Core>, system_bus: Bus, user_bus: Bus) {
    let helpers: Vec<Helper> = {
        let mut st = core.state();
        let mut hs: Vec<Helper> = st
            .units
            .iter_mut()
            .filter_map(|u| u.helper.take())
            .collect();
        hs.extend(st.containers.iter_mut().filter_map(|c| c.helper.take()));
        hs
    };
    let _ = tokio::task::spawn_blocking(move || {
        std::thread::scope(|s| {
            for h in helpers {
                s.spawn(move || h.stop());
            }
        });
    })
    .await;
    core.spawner.close();
    if let Some(c) = core.system_conn.get() {
        let _ = c.clone().close().await;
    }
    if let Some(c) = core.user_conn.get() {
        let _ = c.clone().close().await;
    }
    drop(system_bus);
    drop(user_bus);
    let _ = std::fs::remove_file(&core.paths.docker_socket);
    let _ = std::fs::remove_file(&core.paths.ready_file);
}
