//! Where the helper reads and writes, which tools it runs, and the clock.
//!
//! Production: every path is the fixed system path, every tool its fixed
//! absolute path, and every operation but `Probe` needs euid 0. Tests and the
//! showcase name a [`HelperTestConfig`] file in
//! `CRABEYE_SEC_HELPER_TEST_CONFIG`; it is honoured only when the helper does
//! NOT run as root (as root it is a hard error), and every path in it is
//! validated (absolute, canonical, owned by the invoking user).

use std::ffi::OsString;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use crabeye_proto::sec_helper::{
    HelperErrorKind, HelperTestConfig, FAIL2BAN_CLIENT_PATH, NFT_PATH, SEC_HELPER_DEADLINE_MS,
    SMARTCTL_PATH, SSHD_PATH, UFW_PATH,
};
use std::time::{Duration, Instant};

use crate::{err, HelperFailure};

/// Largest test config file read.
const MAX_TEST_CONFIG_BYTES: u64 = 64 * 1024;

/// The tools the helper may run. `None` means "not installed here" (in test
/// mode an unset tool is absent: tests never fall back to a real binary).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tools {
    pub fail2ban_client: Option<PathBuf>,
    pub ufw: Option<PathBuf>,
    pub nft: Option<PathBuf>,
    pub sshd: Option<PathBuf>,
    /// Phase 4: `smartctl` (read-only SMART).
    pub smartctl: Option<PathBuf>,
}

impl Tools {
    pub fn system() -> Self {
        Self {
            fail2ban_client: Some(PathBuf::from(FAIL2BAN_CLIENT_PATH)),
            ufw: Some(PathBuf::from(UFW_PATH)),
            nft: Some(PathBuf::from(NFT_PATH)),
            sshd: Some(PathBuf::from(SSHD_PATH)),
            smartctl: Some(PathBuf::from(SMARTCTL_PATH)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ctx {
    /// `None` = the real `/`.
    pub root: Option<PathBuf>,
    pub tools: Tools,
    pub test_mode: bool,
    /// Runs as root (or a test config with `assume_privileged`): what `Probe` reports.
    pub privileged: bool,
    /// May run operations at all (root, or test mode).
    pub can_act: bool,
    fixed_now_ms: Option<i64>,
    /// Test mode only: the step at which the run "crashes" (exit 86).
    crash_at: Option<String>,
    /// The run answers by then: every tool's timeout and the lock wait end
    /// here (P3-M4), so the agent's wait (a few seconds longer) always gets
    /// an answer and never has to leave a helper running.
    pub deadline: Instant,
}

fn default_deadline() -> Instant {
    Instant::now() + Duration::from_millis(SEC_HELPER_DEADLINE_MS)
}

impl Ctx {
    /// The production context for `euid`.
    pub fn system(euid: u32) -> Self {
        Self {
            root: None,
            tools: Tools::system(),
            test_mode: false,
            privileged: euid == 0,
            can_act: euid == 0,
            fixed_now_ms: None,
            crash_at: None,
            deadline: default_deadline(),
        }
    }

    /// A test context (used by unit tests and by [`Ctx::from_env`]).
    pub fn test(root: PathBuf, tools: Tools, now_ms: Option<i64>, assume_privileged: bool) -> Self {
        Self {
            root: Some(root),
            tools,
            test_mode: true,
            privileged: assume_privileged,
            can_act: true,
            fixed_now_ms: now_ms,
            crash_at: None,
            deadline: default_deadline(),
        }
    }

    /// Build the context from the test-config variable (if set), the
    /// effective uid and the real uid (injectable so tests can play root).
    pub fn from_env(test_config: Option<OsString>, euid: u32, uid: u32) -> Result<Self, HelperFailure> {
        let Some(path) = test_config.filter(|v| !v.is_empty()) else {
            return Ok(Self::system(euid));
        };
        if euid == 0 {
            return Err(err(
                HelperErrorKind::Invalid,
                "test overrides are refused when running as root",
            ));
        }
        let path = PathBuf::from(path);
        let cfg = load_test_config(&path, uid)
            .map_err(|m| err(HelperErrorKind::Invalid, format!("test config: {m}")))?;
        validate_test_config(&cfg, uid)
            .map_err(|m| err(HelperErrorKind::Invalid, format!("test config: {m}")))?;
        let mut ctx = Self::test(
            cfg.root,
            Tools {
                fail2ban_client: cfg.fail2ban_client,
                ufw: cfg.ufw,
                nft: cfg.nft,
                sshd: cfg.sshd,
                smartctl: cfg.smartctl,
            },
            cfg.now_unix_ms,
            cfg.assume_privileged,
        );
        ctx.crash_at = cfg.crash_at;
        if let Some(ms) = cfg.deadline_ms {
            ctx.deadline = Instant::now() + Duration::from_millis(ms);
        }
        Ok(ctx)
    }

    /// A system path (`/etc/...`) resolved under the test root.
    pub fn path(&self, system: &str) -> PathBuf {
        match &self.root {
            None => PathBuf::from(system),
            Some(root) => root.join(system.trim_start_matches('/')),
        }
    }

    /// Tests only (a test config is refused as root): stop the process here,
    /// with no answer and no cleanup, when the config names this step.
    pub fn crash_point(&self, step: &str) {
        if self.test_mode && self.crash_at.as_deref() == Some(step) {
            std::process::exit(86);
        }
    }

    /// The same context with an earlier deadline (an apply's forward part).
    pub fn with_deadline(&self, deadline: Instant) -> Self {
        let mut c = self.clone();
        c.deadline = deadline.min(self.deadline);
        c
    }

    /// Time left before the deadline.
    pub fn time_left(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }

    /// The deadline has passed, or the helper was asked to stop.
    pub fn out_of_time(&self) -> bool {
        crate::tool::terminated() || Instant::now() >= self.deadline
    }

    pub fn now_ms(&self) -> i64 {
        self.fixed_now_ms.unwrap_or_else(wall_ms)
    }
}

/// Wall clock in Unix milliseconds.
pub fn wall_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

fn load_test_config(path: &Path, uid: u32) -> Result<HelperTestConfig, String> {
    canonical_owned(path, uid, "config file")?;
    let meta = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    if meta.len() > MAX_TEST_CONFIG_BYTES {
        return Err(format!("{} is larger than 64 KiB", path.display()));
    }
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))
}

/// The path is absolute, has no `.`/`..` components, resolves to itself (no
/// symlink anywhere on it) and is owned by `uid`.
fn canonical_owned(path: &Path, uid: u32, what: &str) -> Result<(), String> {
    let shown = path.display();
    if !path.is_absolute() {
        return Err(format!("{what} {shown} is not an absolute path"));
    }
    if path
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(format!("{what} {shown} contains '.' or '..'"));
    }
    let real = std::fs::canonicalize(path).map_err(|e| format!("{what} {shown}: {e}"))?;
    if real != path {
        return Err(format!(
            "{what} {shown} is not canonical (it resolves to {}; symlinks are refused)",
            real.display()
        ));
    }
    let meta = std::fs::symlink_metadata(path).map_err(|e| format!("{what} {shown}: {e}"))?;
    if meta.uid() != uid {
        return Err(format!(
            "{what} {shown} is owned by uid {}, not by the invoking user ({uid})",
            meta.uid()
        ));
    }
    Ok(())
}

/// Validate every path of a test config (see the module docs).
pub fn validate_test_config(cfg: &HelperTestConfig, uid: u32) -> Result<(), String> {
    if cfg.root == Path::new("/") {
        return Err("root must not be /".into());
    }
    canonical_owned(&cfg.root, uid, "root")?;
    if !cfg.root.is_dir() {
        return Err(format!("root {} is not a directory", cfg.root.display()));
    }
    for (name, tool) in [
        ("fail2ban_client", &cfg.fail2ban_client),
        ("ufw", &cfg.ufw),
        ("nft", &cfg.nft),
        ("sshd", &cfg.sshd),
        ("smartctl", &cfg.smartctl),
    ] {
        let Some(tool) = tool else { continue };
        canonical_owned(tool, uid, name)?;
        let meta = std::fs::metadata(tool).map_err(|e| format!("{name} {}: {e}", tool.display()))?;
        if !meta.is_file() {
            return Err(format!("{name} {} is not a regular file", tool.display()));
        }
        if meta.permissions().mode() & 0o111 == 0 {
            return Err(format!("{name} {} is not executable", tool.display()));
        }
    }
    Ok(())
}
