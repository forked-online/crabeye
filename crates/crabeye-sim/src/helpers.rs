//! Idle helper processes standing in for daemons (real PIDs, recognisable
//! names). Each is spawned directly (no shell) from a symlink named after the
//! daemon, so `/proc/<pid>/comm` reads `nginx`, `postgres`, ...; `argv[0]` is
//! set to the daemon's usual command line.
//!
//! A helper asks the kernel for SIGTERM when its parent thread dies
//! (`PR_SET_PDEATHSIG`), so every spawn happens on one long-lived thread
//! ([`Spawner`]): a tokio blocking-pool thread exiting would kill helpers.

use std::io;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use nix::sys::signal::{kill, Signal};
use nix::unistd::Pid;
use tokio::sync::oneshot;

use crate::catalog::ProcessSpec;

/// Set in a helper's environment to the simulator's PID: the binary then
/// idles instead of serving (and exits when that parent goes away).
pub const IDLE_PARENT_ENV: &str = "CRABEYE_SIM_IDLE_PARENT";

pub struct Helper {
    child: Child,
}

impl Helper {
    /// Spawn on the calling thread (see [`Spawner`] for why that matters).
    pub fn spawn(dir: &Path, exe: &Path, p: &ProcessSpec) -> io::Result<Self> {
        if p.comm.is_empty() || p.comm.contains('/') || p.comm.starts_with('.') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "bad helper name",
            ));
        }
        std::fs::create_dir_all(dir)?;
        let link = dir.join(p.comm);
        if std::fs::symlink_metadata(&link).is_err() {
            std::os::unix::fs::symlink(exe, &link)?;
        }
        let child = Command::new(&link)
            .arg0(p.argv0)
            .env_clear()
            .env(IDLE_PARENT_ENV, std::process::id().to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        Ok(Self { child })
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// `Some(code)` once the helper has exited (128 + signal when killed).
    pub fn exited(&mut self) -> Option<i32> {
        use std::os::unix::process::ExitStatusExt;
        match self.child.try_wait() {
            Ok(Some(st)) => Some(st.code().unwrap_or_else(|| 128 + st.signal().unwrap_or(0))),
            Ok(None) => None,
            Err(_) => Some(255),
        }
    }

    /// SIGTERM, up to 1 s grace, then SIGKILL; always reaped. Blocking.
    pub fn stop(mut self) {
        if self.exited().is_some() {
            return;
        }
        if let Ok(pid) = i32::try_from(self.child.id()) {
            let _ = kill(Pid::from_raw(pid), Signal::SIGTERM);
        }
        let deadline = Instant::now() + Duration::from_secs(1);
        while Instant::now() < deadline {
            if self.exited().is_some() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

type Request = (ProcessSpec, oneshot::Sender<io::Result<Helper>>);

/// Spawns helpers on one dedicated thread that lives as long as the simulator.
pub struct Spawner {
    tx: std::sync::Mutex<Option<std::sync::mpsc::Sender<Request>>>,
}

impl Spawner {
    pub fn start(dir: PathBuf, exe: PathBuf) -> Self {
        let (tx, rx) = std::sync::mpsc::channel::<Request>();
        std::thread::Builder::new()
            .name("helper-spawner".into())
            .spawn(move || {
                while let Ok((spec, reply)) = rx.recv() {
                    let _ = reply.send(Helper::spawn(&dir, &exe, &spec));
                }
            })
            .ok();
        Self {
            tx: std::sync::Mutex::new(Some(tx)),
        }
    }

    pub async fn spawn(&self, spec: ProcessSpec) -> io::Result<Helper> {
        let (reply, rx) = oneshot::channel();
        let sent = match &*self.tx.lock().unwrap_or_else(|e| e.into_inner()) {
            Some(tx) => tx.send((spec, reply)).is_ok(),
            None => false,
        };
        if !sent {
            return Err(io::Error::other("helper spawner stopped"));
        }
        rx.await
            .unwrap_or_else(|_| Err(io::Error::other("helper spawner stopped")))
    }

    /// Let the spawner thread end (after every helper has been stopped).
    pub fn close(&self) {
        self.tx.lock().unwrap_or_else(|e| e.into_inner()).take();
    }
}

/// The helper body: idle until the parent is gone or a signal ends us.
pub fn run_idle(parent: &str) -> ! {
    let parent: i32 = parent.trim().parse().unwrap_or(0);
    let _ = nix::sys::prctl::set_pdeathsig(Signal::SIGTERM);
    if parent <= 1 || nix::unistd::getppid().as_raw() != parent {
        // The simulator died before we got here: nothing to stand in for.
        std::process::exit(0);
    }
    loop {
        std::thread::sleep(Duration::from_secs(3600));
    }
}
