//! The simulated VPS's security pillar for `demo.sh --showcase`: a tree
//! (`<sim>/sec-root`) standing in for `/etc` and `/var/lib`, stateful stand-ins
//! for `fail2ban-client`, `ufw`, `nft` and `sshd` (one binary,
//! `crabeye-sim-sectool`, copied under each name into `<sim>/sec-bin`), a real
//! Fail2ban SQLite database kept in step, and the test config that lets the
//! REAL `crabeye-sec-helper` run unprivileged against all of it.
//!
//! The stand-ins accept only the argv shapes the helper uses; anything else
//! exits 2 and is written to `calls.log`, like every state-changing call.
//! Demo tooling only: nothing here needs root or touches the real system.

use std::path::{Path, PathBuf};


/// The tools, by the file name the stand-in is copied to.
pub const TOOLS: &[(&str, &str)] = &[
    ("fail2ban_client", "fail2ban-client"),
    ("ufw", "ufw"),
    ("nft", "nft"),
    ("sshd", "sshd"),
];

/// SSH ports `sshd -T` reports on the simulated VPS.
pub const SSH_PORTS: [u16; 2] = [22, 2222];

/// The managed rule a previous Crabeye session left behind.
pub const EARLIER_MANAGED_RULE: &str =
    "allow proto tcp from 10.0.0.0/8 to any port 5432 comment 'crabeye:earlier-session'";

/// Initial UFW user rules (show-added form). The first one (an admin's deny
/// for the exporter port the simulator listens on) comes before the
/// tailscale0 allow, so that port reads FIREWALL_BLOCKED, not TAILNET_ONLY.
pub const INITIAL_UFW_RULES: &[&str] = &[
    "deny 9187/tcp",
    "allow 22/tcp",
    "allow 2222/tcp",
    "allow in on tailscale0",
    "allow 80,443/tcp",
    EARLIER_MANAGED_RULE,
];

/// Every path of the security pillar under the simulator's directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecPaths {
    /// Stands in for `/` for the helper (`HelperTestConfig.root`).
    pub root: PathBuf,
    /// The stand-in tools.
    pub bin: PathBuf,
    /// The helper test config (`[sec_helper] test_config`).
    pub config: PathBuf,
    /// `calls.log` of the simulator.
    pub calls_log: PathBuf,
}

impl SecPaths {
    pub fn new(sim_dir: &Path) -> Self {
        Self {
            root: sim_dir.join("sec-root"),
            bin: sim_dir.join("sec-bin"),
            config: sim_dir.join("sec-helper-test.json"),
            calls_log: sim_dir.join("calls.log"),
        }
    }

    /// The paths for a stand-in running from `exe` (`<sim>/sec-bin/<tool>`).
    pub fn for_tool(exe: &Path) -> Option<Self> {
        let sim = exe.parent()?.parent()?;
        Some(Self::new(sim))
    }

    pub fn path(&self, sys: &str) -> PathBuf {
        self.root.join(sys.trim_start_matches('/'))
    }

    pub fn f2b_state(&self) -> PathBuf {
        self.path("/var/lib/crabeye-sim/f2b.json")
    }

    pub fn f2b_db(&self) -> PathBuf {
        self.path("/var/lib/fail2ban/fail2ban.sqlite3")
    }

    pub fn ufw_rules(&self) -> PathBuf {
        self.path("/etc/ufw/user.rules")
    }

    pub fn ufw_rules6(&self) -> PathBuf {
        self.path("/etc/ufw/user6.rules")
    }

    pub fn ufw_defaults(&self) -> PathBuf {
        self.path("/etc/default/ufw")
    }
}

/// P3-M5 red: not built yet.
pub fn seed(_paths: &SecPaths, _sectool_exe: &Path) -> anyhow::Result<()> {
    anyhow::bail!("not implemented")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Output {
    pub stdout: String,
    pub stderr: String,
    pub code: i32,
}

pub fn run_tool(_paths: &SecPaths, _tool: &str, _args: &[String]) -> Output {
    Output { stdout: String::new(), stderr: "not implemented\n".into(), code: 2 }
}

pub fn words(_line: &str) -> Vec<String> {
    Vec::new()
}
