//! Running an external tool: a fixed absolute path, typed arguments, a cleared
//! environment (`PATH=/usr/sbin:/usr/bin:/sbin:/bin`, `LC_ALL=C`), no stdin,
//! capped output and a timeout. Never a shell, never a `PATH` lookup.

use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The only environment a tool sees.
pub const TOOL_PATH_ENV: &str = "/usr/sbin:/usr/bin:/sbin:/bin";
/// Longest a tool may run.
pub const TOOL_TIMEOUT: Duration = Duration::from_secs(15);
/// Output kept per stream.
const MAX_STDOUT: usize = 8 * 1024 * 1024;
const MAX_STDERR: usize = 64 * 1024;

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

/// Run `path args...` and collect its output.
pub fn run(path: Option<&Path>, name: &str, args: &[String]) -> Result<ToolOutput, ToolError> {
    let Some(path) = path else {
        return Err(ToolError::Missing(format!("{name} is not installed")));
    };
    if !path.is_absolute() {
        return Err(ToolError::Io(format!("{name}: {} is not an absolute path", path.display())));
    }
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
    let out = child.stdout.take().map(|s| std::thread::spawn(move || read_capped(s, MAX_STDOUT)));
    let err = child.stderr.take().map(|s| std::thread::spawn(move || read_capped(s, MAX_STDERR)));
    let deadline = Instant::now() + TOOL_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Ok(s),
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                break Err(ToolError::Timeout(format!(
                    "{name} did not finish within {} s",
                    TOOL_TIMEOUT.as_secs()
                )));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            Err(e) => break Err(ToolError::Io(format!("{name}: {e}"))),
        }
    };
    let stdout = out.and_then(|h| h.join().ok()).unwrap_or_default();
    let stderr = err.and_then(|h| h.join().ok()).unwrap_or_default();
    let status = status?;
    Ok(ToolOutput {
        code: status.code(),
        stdout,
        stderr,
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
