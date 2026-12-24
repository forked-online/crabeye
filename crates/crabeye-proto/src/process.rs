//! Process identity, Linux permissions, network exposure and the derived risk tier.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Who owns a process, read from `/proc/<pid>/cgroup`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "kind", content = "value")]
#[ts(export)]
pub enum CgroupOwner {
    /// A systemd system unit, e.g. `sshd.service`.
    Systemd(String),
    /// A Docker container id (short or full).
    Docker(String),
    /// A user login session or user manager slice.
    UserSession,
    /// Anything else (raw cgroup path).
    Other(String),
}

/// `Seccomp:` field of `/proc/<pid>/status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub enum SeccompMode {
    Disabled,
    Strict,
    Filter,
    Unknown,
}

/// Whether the agent could map sockets to processes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub enum SocketVisibility {
    /// Every readable process had its `fd/` table inspected.
    Full,
    /// At least one `/proc/<pid>/fd` returned `EACCES` (unprivileged agent).
    Restricted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub enum Proto {
    Tcp,
    Udp,
}

/// Where a bound address can be reached from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub enum Exposure {
    Loopback,
    Tailscale,
    PrivateLan,
    Public,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct ListeningPort {
    pub proto: Proto,
    pub bind_addr: String,
    pub port: u16,
    pub exposure: Exposure,
}

/// Derived risk tier, in strict precedence order (first match wins).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub enum RiskTier {
    PublicRoot,
    Root,
    ElevatedCaps,
    PublicNonRoot,
    Sandboxed,
    Standard,
}

/// One process row of a `ProcessSnapshot`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: u32,
    /// `/proc/<pid>/stat` field 22; with `pid` it identifies a process uniquely.
    pub start_time_ticks: u64,
    pub name: String,
    pub cmdline: Vec<String>,
    pub state: String,
    pub ruid: u32,
    pub euid: u32,
    pub rgid: u32,
    pub egid: u32,
    pub user: String,
    pub group: String,
    pub cgroup_owner: CgroupOwner,
    pub cpu_percent: f32,
    pub rss_bytes: u64,
    pub threads: u32,
    pub cap_eff_mask: u64,
    pub cap_prm_mask: u64,
    pub cap_eff: Vec<String>,
    pub no_new_privs: bool,
    pub seccomp: SeccompMode,
    pub socket_visibility: SocketVisibility,
    pub listening_ports: Vec<ListeningPort>,
    pub risk_tier: RiskTier,
    /// Agent will refuse to signal this process (pid <= 1, own/parent pid,
    /// kernel thread, or protected daemon). Advisory for the UI; the agent
    /// re-checks every guardrail itself at dispatch time.
    pub protected: bool,
}

/// Remote-access and Crabeye daemons that must never be signalled remotely.
pub const PROTECTED_DAEMONS: &[&str] = &[
    "systemd",
    "init",
    "tailscaled",
    "sshd",
    "crabeye-agent",
    "crabeye-hub",
];

/// Capabilities that lift a non-root process into `RiskTier::ElevatedCaps`.
pub const HIGH_PRIVILEGE_CAPS: &[&str] = &[
    "CAP_SYS_ADMIN",
    "CAP_NET_ADMIN",
    "CAP_SYS_PTRACE",
    "CAP_DAC_OVERRIDE",
    "CAP_DAC_READ_SEARCH",
    "CAP_SETUID",
    "CAP_SETGID",
    "CAP_SYS_RAWIO",
    "CAP_SYS_MODULE",
    "CAP_BPF",
];

/// Linux capability names indexed by bit number (see `capabilities(7)`).
pub const CAP_NAMES: &[&str] = &[];

/// Decode a `CapEff`/`CapPrm` bitmask into capability names.
pub fn decode_caps(_mask: u64) -> Vec<String> {
    todo!("M1 green: decode_caps")
}

/// Classify where a bound address is reachable from.
pub fn classify_exposure(_ip: IpAddr) -> Exposure {
    todo!("M1 green: classify_exposure")
}

/// Inputs to the risk classifier (kept separate so the agent can classify before building rows).
#[derive(Debug, Clone, Copy)]
pub struct RiskInputs<'a> {
    pub euid: u32,
    pub cap_eff: &'a [String],
    pub listening_ports: &'a [ListeningPort],
    pub no_new_privs: bool,
    pub seccomp: SeccompMode,
}

/// Single pure risk classifier shared by agent, hub and tests.
pub fn classify_risk_tier(_inputs: RiskInputs<'_>) -> RiskTier {
    todo!("M1 green: classify_risk_tier")
}

/// True when `comm` is one of [`PROTECTED_DAEMONS`].
pub fn is_protected_name(_comm: &str) -> bool {
    todo!("M1 green: is_protected_name")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("valid test ip")
    }

    fn port(exposure: Exposure) -> ListeningPort {
        ListeningPort {
            proto: Proto::Tcp,
            bind_addr: "test".into(),
            port: 80,
            exposure,
        }
    }

    fn caps(names: &[&str]) -> Vec<String> {
        names.iter().map(|s| (*s).to_string()).collect()
    }

    fn tier(
        euid: u32,
        cap_eff: &[String],
        ports: &[ListeningPort],
        nnp: bool,
        seccomp: SeccompMode,
    ) -> RiskTier {
        classify_risk_tier(RiskInputs {
            euid,
            cap_eff,
            listening_ports: ports,
            no_new_privs: nnp,
            seccomp,
        })
    }

    // ---- Exposure ---------------------------------------------------------

    #[test]
    fn exposure_loopback() {
        assert_eq!(classify_exposure(ip("127.0.0.1")), Exposure::Loopback);
        assert_eq!(classify_exposure(ip("127.10.0.3")), Exposure::Loopback);
        assert_eq!(classify_exposure(ip("::1")), Exposure::Loopback);
    }

    #[test]
    fn exposure_tailscale_cgnat() {
        assert_eq!(classify_exposure(ip("100.64.0.1")), Exposure::Tailscale);
        assert_eq!(classify_exposure(ip("100.85.184.35")), Exposure::Tailscale);
        assert_eq!(classify_exposure(ip("100.127.255.254")), Exposure::Tailscale);
        // Just outside 100.64.0.0/10 on both sides.
        assert_eq!(classify_exposure(ip("100.63.255.255")), Exposure::Public);
        assert_eq!(classify_exposure(ip("100.128.0.1")), Exposure::Public);
    }

    #[test]
    fn exposure_private_lan() {
        for s in ["10.0.0.1", "172.16.0.1", "172.31.255.1", "192.168.1.5", "fc00::1", "fd12::5", "fe80::1"] {
            assert_eq!(classify_exposure(ip(s)), Exposure::PrivateLan, "{s}");
        }
        assert_eq!(classify_exposure(ip("172.32.0.1")), Exposure::Public);
    }

    #[test]
    fn exposure_public_and_wildcards() {
        for s in ["0.0.0.0", "::", "203.0.113.10", "8.8.8.8", "2001:db8::1"] {
            assert_eq!(classify_exposure(ip(s)), Exposure::Public, "{s}");
        }
    }

    #[test]
    fn exposure_ipv4_mapped_ipv6_uses_inner_v4() {
        assert_eq!(classify_exposure(ip("::ffff:127.0.0.1")), Exposure::Loopback);
        assert_eq!(classify_exposure(ip("::ffff:100.85.184.35")), Exposure::Tailscale);
        assert_eq!(classify_exposure(ip("::ffff:192.168.0.2")), Exposure::PrivateLan);
    }

    // ---- Capability decoder ----------------------------------------------

    #[test]
    fn decode_full_root_mask() {
        let names = decode_caps(0x0000_01ff_ffff_ffff);
        assert_eq!(names.len(), 41);
        assert_eq!(names.first().map(String::as_str), Some("CAP_CHOWN"));
        assert_eq!(names.last().map(String::as_str), Some("CAP_CHECKPOINT_RESTORE"));
        assert!(names.iter().all(|n| !n.starts_with("CAP_BIT_")));
    }

    #[test]
    fn decode_single_bits() {
        assert_eq!(decode_caps(1 << 12), vec!["CAP_NET_ADMIN"]);
        assert_eq!(decode_caps(1 << 21), vec!["CAP_SYS_ADMIN"]);
        assert_eq!(decode_caps(1 << 2), vec!["CAP_DAC_READ_SEARCH"]);
        assert_eq!(decode_caps(1 << 19), vec!["CAP_SYS_PTRACE"]);
        assert_eq!(decode_caps((1 << 5) | (1 << 10)), vec!["CAP_KILL", "CAP_NET_BIND_SERVICE"]);
    }

    #[test]
    fn decode_zero_mask() {
        assert!(decode_caps(0).is_empty());
    }

    #[test]
    fn decode_unknown_high_bits_without_panic() {
        assert_eq!(decode_caps(1 << 41), vec!["CAP_BIT_41"]);
        let all = decode_caps(u64::MAX);
        assert_eq!(all.len(), 64);
        assert_eq!(all.last().map(String::as_str), Some("CAP_BIT_63"));
    }

    // ---- Risk tier (precedence: PublicRoot > Root > ElevatedCaps > PublicNonRoot > Sandboxed > Standard)

    #[test]
    fn tier_public_root_beats_everything() {
        let p = [port(Exposure::Loopback), port(Exposure::Public)];
        let c = caps(&["CAP_SYS_ADMIN"]);
        assert_eq!(tier(0, &c, &p, true, SeccompMode::Filter), RiskTier::PublicRoot);
    }

    #[test]
    fn tier_root_without_public_port() {
        let p = [port(Exposure::Tailscale), port(Exposure::Loopback)];
        assert_eq!(tier(0, &[], &p, true, SeccompMode::Filter), RiskTier::Root);
        assert_eq!(tier(0, &[], &[], false, SeccompMode::Disabled), RiskTier::Root);
    }

    #[test]
    fn tier_elevated_caps_beats_public_non_root() {
        let p = [port(Exposure::Public)];
        for cap in HIGH_PRIVILEGE_CAPS {
            let c = caps(&[cap]);
            assert_eq!(tier(1000, &c, &p, true, SeccompMode::Filter), RiskTier::ElevatedCaps, "{cap}");
        }
    }

    #[test]
    fn tier_low_caps_do_not_elevate() {
        let c = caps(&["CAP_NET_BIND_SERVICE", "CAP_KILL"]);
        assert_eq!(tier(1000, &c, &[], false, SeccompMode::Disabled), RiskTier::Standard);
    }

    #[test]
    fn tier_public_non_root() {
        let p = [port(Exposure::Public)];
        let c = caps(&["CAP_NET_BIND_SERVICE"]);
        assert_eq!(tier(33, &c, &p, true, SeccompMode::Filter), RiskTier::PublicNonRoot);
    }

    #[test]
    fn tier_sandboxed_needs_nnp_and_seccomp() {
        let p = [port(Exposure::Loopback)];
        assert_eq!(tier(999, &[], &p, true, SeccompMode::Filter), RiskTier::Sandboxed);
        assert_eq!(tier(999, &[], &p, true, SeccompMode::Strict), RiskTier::Sandboxed);
        assert_eq!(tier(999, &[], &p, true, SeccompMode::Disabled), RiskTier::Standard);
        assert_eq!(tier(999, &[], &p, false, SeccompMode::Filter), RiskTier::Standard);
    }

    #[test]
    fn tier_standard_default() {
        assert_eq!(tier(1000, &[], &[], false, SeccompMode::Unknown), RiskTier::Standard);
    }

    // ---- Protected daemons -----------------------------------------------

    #[test]
    fn protected_names() {
        for n in ["systemd", "init", "tailscaled", "sshd", "crabeye-agent", "crabeye-hub"] {
            assert!(is_protected_name(n), "{n}");
        }
        assert!(!is_protected_name("sleep"));
        assert!(!is_protected_name("sshd-session-x"));
        assert!(!is_protected_name(""));
    }
}
