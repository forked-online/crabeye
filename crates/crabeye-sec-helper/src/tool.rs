//! Running an external tool: a fixed absolute path, typed arguments, a cleared
//! environment (`PATH=/usr/sbin:/usr/bin:/sbin:/bin`, `LC_ALL=C`), no stdin,
//! capped output and a timeout bounded by the run's deadline. Never a shell,
//! never a `PATH` lookup. A SIGTERM to the helper (the agent's, relayed by
//! sudo) ends the running tool at once and refuses further tools, so the run
//! answers and exits instead of leaving tools behind.

use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

/// The only environment a tool sees.
pub const TOOL_PATH_ENV: &str = "/usr/sbin:/usr/bin:/sbin:/bin";
/// Longest a tool may run (less when the run's deadline is nearer).
pub const TOOL_TIMEOUT: Duration = Duration::from_secs(15);
/// How long the output readers may take after the tool ended (a grandchild
/// that keeps the pipes open must not hold the run, G2-L11).
const READER_GRACE: Duration = Duration::from_millis(500);
/// Output kept per stream.
const MAX_STDOUT: usize = 8 * 1024 * 1024;
const MAX_STDERR: usize = 64 * 1024;

fn terminated_flag() -> &'static Arc<AtomicBool> {
    static FLAG: OnceLock<Arc<AtomicBool>> = OnceLock::new();
    FLAG.get_or_init(|| Arc::new(AtomicBool::new(false)))
}

/// Install the SIGTERM handler (sets a flag; no work in the handler).
pub fn watch_sigterm() {
    let _ = signal_hook::flag::register(signal_hook::consts::SIGTERM, terminated_flag().clone());
}

/// A SIGTERM arrived: stop starting tools.
pub fn terminated() -> bool {
    terminated_flag().load(Ordering::Relaxed)
}

/// `250 ms`, `3 s`, `1.5 s` (G2-L10: never "within 0 s").
pub fn human(d: Duration) -> String {
    let ms = d.as_millis();
    if ms < 1_000 {
        format!("{ms} ms")
    } else if ms.is_multiple_of(1_000) {
        format!("{} s", ms / 1_000)
    } else {
        format!("{:.1} s", d.as_secs_f64())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolOutput {
    /// `None` when killed by a signal.
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl ToolOutput {
    pub fn ok(&self) -> bool {
        self.code == Some(0)
    }

    /// stderr, else stdout, trimmed and shortened (for messages).
    pub fn why(&self) -> String {
        let text = if self.stderr.trim().is_empty() {
            self.stdout.trim()
        } else {
            self.stderr.trim()
        };
        let mut s: String = text.chars().take(300).collect();
        if s.is_empty() {
            s = format!("exit status {:?}", self.code);
        }
        s
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolError {
    /// Not installed (`ENOENT`) or not configured.
    Missing(String),
    /// `EACCES` / `EPERM` on spawn.
    Denied(String),
    Timeout(String),
    Io(String),
}

impl std::fmt::Display for ToolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ToolError::Missing(m) | ToolError::Denied(m) | ToolError::Timeout(m) | ToolError::Io(m) => {
                f.write_str(m)
            }
        }
    }
}

fn read_capped(mut r: impl Read, cap: usize) -> String {
    let mut buf = Vec::new();
    let _ = r.by_ref().take(cap as u64).read_to_end(&mut buf);
    // Drain the rest so the child never blocks on a full pipe.
    let _ = std::io::copy(&mut r, &mut std::io::sink());
    String::from_utf8_lossy(&buf).into_owned()
}

/// Run `path args...` and collect its output, ending it at `deadline` at
/// the latest (and at once on SIGTERM).
pub fn run(path: Option<&Path>, name: &str, args: &[String], deadline: Instant) -> Result<ToolOutput, ToolError> {
    let Some(path) = path else {
        return Err(ToolError::Missing(format!("{name} is not installed")));
    };
    if !path.is_absolute() {
        return Err(ToolError::Io(format!("{name}: {} is not an absolute path", path.display())));
    }
    let start = Instant::now();
    if terminated() || start >= deadline {
        return Err(ToolError::Timeout(format!("{name} not run: no time left in this helper run")));
    }
    let limit = TOOL_TIMEOUT.min(deadline.saturating_duration_since(start));
    let mut child = match Command::new(path)
        .args(args)
        .env_clear()
        .env("PATH", TOOL_PATH_ENV)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(ToolError::Missing(format!("{name} is not installed ({})", path.display())))
        }
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            return Err(ToolError::Denied(format!("{name}: permission denied ({e})")))
        }
        Err(e) => return Err(ToolError::Io(format!("{name}: {e}"))),
    };
    let (tx_out, rx_out) = std::sync::mpsc::channel();
    let (tx_err, rx_err) = std::sync::mpsc::channel();
    if let Some(s) = child.stdout.take() {
        std::thread::spawn(move || {
            let _ = tx_out.send(read_capped(s, MAX_STDOUT));
        });
    }
    if let Some(s) = child.stderr.take() {
        std::thread::spawn(move || {
            let _ = tx_err.send(read_capped(s, MAX_STDERR));
        });
    }
    let stop_at = start + limit;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Ok(s),
            Ok(None) if terminated() || Instant::now() >= stop_at => {
                let _ = child.kill();
                let _ = child.wait();
                break Err(ToolError::Timeout(if terminated() {
                    format!("{name} stopped: the helper was asked to stop")
                } else {
                    format!("{name} did not finish within {}", human(limit))
                }));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            Err(e) => break Err(ToolError::Io(format!("{name}: {e}"))),
        }
    };
    let status = status?;
    let wait = |rx: std::sync::mpsc::Receiver<String>| rx.recv_timeout(READER_GRACE).unwrap_or_default();
    Ok(ToolOutput {
        code: status.code(),
        stdout: wait(rx_out),
        stderr: wait(rx_err),
    })
}

/// Argument vector from string-like values (all typed and validated by the caller).
pub fn argv<I, S>(parts: I) -> Vec<String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    parts.into_iter().map(Into::into).collect()
}
