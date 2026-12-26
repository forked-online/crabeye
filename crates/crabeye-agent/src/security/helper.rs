//! Running `crabeye-sec-helper`: `sudo -n <fixed path>` (or the helper
//! directly in `direct` mode), one JSON request on stdin, capped stdout and
//! stderr, a cleared environment, a timeout. Failures map to capability
//! states: Unavailable (not installed) or Restricted (no sudo rights, the
//! helper not root, no answer).

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crabeye_proto::sec_helper::{
    HelperError, HelperErrorKind, HelperOp, HelperRequest, HelperResponse, HelperResult,
    SEC_HELPER_KILL_GRACE_MS, SEC_HELPER_MAX_RESPONSE_BYTES, SEC_HELPER_PROTOCOL,
    SEC_HELPER_TEST_CONFIG_ENV, SEC_HELPER_TIMEOUT_MS, SUDO_PATH,
};

use crate::actions::BoxFuture;
use crate::config::{SecHelperConfig, SecHelperMode};

const MAX_STDERR: u64 = 64 * 1024;
/// The only `PATH` the helper process sees.
const CHILD_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

pub const NOT_INSTALLED: &str = "crabeye-sec-helper is not installed";
pub const NO_SUDO_RIGHTS: &str =
    "no sudo rights for crabeye-sec-helper (install deploy/sudoers/crabeye-sec)";

/// Why a helper call did not produce a result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallError {
    /// The helper (or sudo) is not installed.
    Unavailable(String),
    /// No sudo rights, or the helper is not root: it did nothing.
    Restricted(String),
    /// The helper was started but gave no usable answer (timeout, killed, no
    /// JSON, oversized): it may have done its work (P3-B1). Shown as
    /// Restricted; a firewall apply reconciles with the helper's records.
    NoAnswer(String),
    /// The helper ran and answered an error (denied, failed, ...).
    Helper(HelperError),
}

impl CallError {
    pub fn message(&self) -> String {
        match self {
            CallError::Unavailable(m) | CallError::Restricted(m) | CallError::NoAnswer(m) => m.clone(),
            CallError::Helper(e) => e.message.clone(),
        }
    }
}

/// The seam the dead-man's switch and the snapshot use (tests use fakes).
pub trait SecHelper: Send + Sync {
    fn call<'a>(&'a self, op: HelperOp) -> BoxFuture<'a, Result<HelperResult, CallError>>;
}

/// Runs the real helper binary.
#[derive(Debug, Clone)]
pub struct HelperRunner {
    pub program: PathBuf,
    pub args: Vec<OsString>,
    /// Extra environment (only the test config in direct mode).
    pub env: Vec<(OsString, OsString)>,
    pub timeout: Duration,
    /// Checked before spawning: when it is missing the helper is not
    /// installed and sudo is never run.
    pub requires: Option<PathBuf>,
    pub sudo: bool,
}

impl HelperRunner {
    /// `sudo -n <helper>` with no arguments after the helper.
    pub fn sudo(helper: PathBuf) -> Self {
        Self {
            program: PathBuf::from(SUDO_PATH),
            args: vec![OsString::from("-n"), helper.clone().into_os_string()],
            env: Vec::new(),
            timeout: Duration::from_millis(SEC_HELPER_TIMEOUT_MS),
            requires: Some(helper),
            sudo: true,
        }
    }

    /// The helper directly (optionally with a test config).
    pub fn direct(helper: PathBuf, test_config: Option<PathBuf>) -> Self {
        Self {
            requires: Some(helper.clone()),
            program: helper,
            args: Vec::new(),
            env: test_config
                .map(|t| vec![(OsString::from(SEC_HELPER_TEST_CONFIG_ENV), t.into_os_string())])
                .unwrap_or_default(),
            timeout: Duration::from_millis(SEC_HELPER_TIMEOUT_MS),
            sudo: false,
        }
    }

    pub fn from_config(cfg: &SecHelperConfig) -> Self {
        match cfg.mode {
            SecHelperMode::Sudo => Self::sudo(cfg.path.clone()),
            SecHelperMode::Direct => Self::direct(cfg.path.clone(), cfg.test_config.clone()),
        }
    }

    pub async fn run(&self, op: HelperOp) -> Result<HelperResult, CallError> {
        if let Some(p) = &self.requires {
            if !p.exists() {
                return Err(CallError::Unavailable(NOT_INSTALLED.into()));
            }
        }
        let req = HelperRequest {
            v: SEC_HELPER_PROTOCOL,
            call: op,
        };
        let body = serde_json::to_vec(&req).map_err(|e| CallError::Restricted(e.to_string()))?;
        let mut cmd = tokio::process::Command::new(&self.program);
        cmd.args(&self.args)
            .env_clear()
            .env("PATH", CHILD_PATH)
            .env("LC_ALL", "C")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        for (k, v) in &self.env {
            cmd.env(k, v);
        }
        let child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(CallError::Unavailable(NOT_INSTALLED.into()))
            }
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                return Err(CallError::Restricted(format!("cannot run the helper: {e}")))
            }
            Err(e) => return Err(CallError::Restricted(format!("cannot run the helper: {e}"))),
        };
        // Whatever ends this call (an answer, the timeout, the caller going
        // away), the child is reaped: never an orphan helper (P3-M4).
        let mut guard = Reaper(Some(child));
        let child = guard.0.as_mut().expect("child");
        let mut stdin = child.stdin.take();
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let work = async {
            if let Some(mut s) = stdin.take() {
                let _ = s.write_all(&body).await;
                let _ = s.shutdown().await;
            }
            let mut out = Vec::new();
            let mut err = Vec::new();
            let read_out = async {
                if let Some(s) = stdout {
                    let _ = s.take(SEC_HELPER_MAX_RESPONSE_BYTES as u64 + 1).read_to_end(&mut out).await;
                }
            };
            let read_err = async {
                if let Some(s) = stderr {
                    let _ = s.take(MAX_STDERR).read_to_end(&mut err).await;
                }
            };
            tokio::join!(read_out, read_err);
            let status = child.wait().await;
            (status, out, err)
        };
        let (status, out, err) = match tokio::time::timeout(self.timeout, work).await {
            Ok(r) => {
                guard.0 = None;
                r
            }
            Err(_) => {
                if let Some(c) = guard.0.take() {
                    terminate(c).await;
                }
                return Err(CallError::NoAnswer(format!(
                    "helper did not answer within {}",
                    human(self.timeout)
                )));
            }
        };
        let code = status.ok().and_then(|s| s.code());
        if out.len() > SEC_HELPER_MAX_RESPONSE_BYTES {
            return Err(CallError::NoAnswer("helper answer exceeds 4 MiB".into()));
        }
        let text = String::from_utf8_lossy(&out);
        match serde_json::from_str::<HelperResponse>(text.trim()) {
            Ok(HelperResponse::Ok { result, .. }) => Ok(*result),
            Ok(HelperResponse::Error { error, .. }) if error.kind == HelperErrorKind::Restricted => {
                Err(CallError::Restricted(error.message))
            }
            Ok(HelperResponse::Error { error, .. }) => Err(CallError::Helper(error)),
            Err(_) => {
                let stderr = String::from_utf8_lossy(&err).to_ascii_lowercase();
                if stderr.contains("command not found") || stderr.contains("no such file") {
                    Err(CallError::Unavailable(NOT_INSTALLED.into()))
                } else if self.sudo && code != Some(0) {
                    Err(CallError::Restricted(NO_SUDO_RIGHTS.into()))
                } else {
                    tracing::warn!(?code, "crabeye-sec-helper answered no JSON: {}", stderr.trim());
                    Err(CallError::NoAnswer("helper did not answer".into()))
                }
            }
        }
    }
}

/// `250 ms`, `25 s`, `1.5 s` (G2-L10: never "within 0 s").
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

/// SIGTERM first (sudo relays it to the helper, which stops its tool and
/// answers or exits), SIGKILL after the grace, then reap.
async fn terminate(mut child: tokio::process::Child) {
    if let Some(pid) = child.id().and_then(|p| i32::try_from(p).ok()) {
        let _ = nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), nix::sys::signal::Signal::SIGTERM);
    }
    let grace = Duration::from_millis(SEC_HELPER_KILL_GRACE_MS);
    if tokio::time::timeout(grace, child.wait()).await.is_err() {
        let _ = child.kill().await;
    }
}

/// Owns a running helper child until it is reaped; dropped early (the call
/// was cancelled), it terminates the child in the background.
struct Reaper(Option<tokio::process::Child>);

impl Drop for Reaper {
    fn drop(&mut self) {
        if let Some(c) = self.0.take() {
            match tokio::runtime::Handle::try_current() {
                Ok(h) => {
                    h.spawn(terminate(c));
                }
                Err(_) => drop(c),
            }
        }
    }
}

impl SecHelper for HelperRunner {
    fn call<'a>(&'a self, op: HelperOp) -> BoxFuture<'a, Result<HelperResult, CallError>> {
        Box::pin(self.run(op))
    }
}
