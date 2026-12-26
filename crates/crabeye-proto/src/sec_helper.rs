//! `crabeye-sec-helper` wire types: one JSON request on stdin, one JSON
//! response on stdout. The agent runs the helper as
//! `/usr/bin/sudo -n /usr/local/libexec/crabeye-sec-helper` (no arguments,
//! no shell, cleared environment); the shipped sudoers file allows exactly that.
//! Tests and the showcase run the helper directly, unprivileged, with a test
//! config (see [`HelperTestConfig`]) that the helper refuses when it runs as root.

use std::net::IpAddr;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::capabilities::ModuleState;
use crate::fail2ban::{Fail2banSnapshot, JailName, WhitelistScope};
use crate::firewall::{
    ChangeId, FirewallBackend, FirewallChange, FirewallChangeResolution, FirewallStatus,
    PendingFirewallChange,
};
use crate::security::{Cidr, ProtectedIps};
use crate::smart::{SmartDevice, SmartDiskHealth};

/// Request/response schema version (`v`). The helper refuses any other.
pub const SEC_HELPER_PROTOCOL: u32 = 1;

/// Where the helper is installed (root:root 0755, the directory too).
pub const SEC_HELPER_PATH: &str = "/usr/local/libexec/crabeye-sec-helper";

/// The sudo the agent runs (`-n`: never prompt; fail instead).
pub const SUDO_PATH: &str = "/usr/bin/sudo";

/// Largest request the helper reads from stdin.
pub const SEC_HELPER_MAX_REQUEST_BYTES: usize = 64 * 1024;

/// Largest response the agent reads from stdout.
pub const SEC_HELPER_MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// The helper's own bound on one run (lock wait and every tool included):
/// it answers by then (P3-M4).
pub const SEC_HELPER_DEADLINE_MS: u64 = 20_000;

/// An apply changes the firewall only with at least this much of the run
/// left (at most half of it), so a failed change is restored in the run.
pub const SEC_HELPER_RESTORE_RESERVE_MS: u64 = 8_000;

/// How long the agent waits for one helper run: the helper's deadline plus a
/// margin. Then it sends SIGTERM (sudo relays it; the helper stops its tool
/// and answers or exits) and SIGKILL after [`SEC_HELPER_KILL_GRACE_MS`].
pub const SEC_HELPER_TIMEOUT_MS: u64 = SEC_HELPER_DEADLINE_MS + 5_000;

/// Between the agent's SIGTERM and SIGKILL of a helper run.
pub const SEC_HELPER_KILL_GRACE_MS: u64 = 2_000;

/// How long the agent waits for the helper's records after an apply that
/// got no answer (P3-B1).
pub const SEC_HELPER_RECONCILE_TIMEOUT_MS: u64 = 10_000;

/// Environment variable naming a [`HelperTestConfig`] JSON file. Honoured only
/// when the helper does not run as root; as root it is a hard error.
pub const SEC_HELPER_TEST_CONFIG_ENV: &str = "CRABEYE_SEC_HELPER_TEST_CONFIG";

/// Fixed tool paths (the helper never searches `PATH`).
pub const FAIL2BAN_CLIENT_PATH: &str = "/usr/bin/fail2ban-client";
pub const UFW_PATH: &str = "/usr/sbin/ufw";
pub const NFT_PATH: &str = "/usr/sbin/nft";
pub const SSHD_PATH: &str = "/usr/sbin/sshd";
/// Phase 4 (see [`crate::smart::smartctl_args`] for the argv).
pub use crate::smart::SMARTCTL_PATH;

/// Files the helper reads or writes (under the test root in tests).
pub const UFW_USER_RULES_PATH: &str = "/etc/ufw/user.rules";
pub const UFW_USER6_RULES_PATH: &str = "/etc/ufw/user6.rules";
pub const SSHD_CONFIG_PATH: &str = "/etc/ssh/sshd_config";
/// Root-owned state: `pending/<change_id>.json` + snapshots, `resolved/<change_id>.json`.
pub const SEC_STATE_DIR: &str = "/var/lib/crabeye-sec";

/// Test-only overrides, read from the file in [`SEC_HELPER_TEST_CONFIG_ENV`].
/// The helper validates every path: absolute, no `..`, `root` an existing
/// directory owned by the invoking uid and not `/`, tools existing regular
/// executable files. Every system path above is resolved under `root`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelperTestConfig {
    pub root: PathBuf,
    #[serde(default)]
    pub fail2ban_client: Option<PathBuf>,
    #[serde(default)]
    pub ufw: Option<PathBuf>,
    #[serde(default)]
    pub nft: Option<PathBuf>,
    #[serde(default)]
    pub sshd: Option<PathBuf>,
    /// Phase 4: the smartctl stand-in (unset: smartctl is absent).
    #[serde(default)]
    pub smartctl: Option<PathBuf>,
    /// Fixed clock for TTL tests (Unix ms).
    #[serde(default)]
    pub now_unix_ms: Option<i64>,
    /// Report `privileged: true` so states read Available (showcase).
    #[serde(default)]
    pub assume_privileged: bool,
    /// Tests only: exit at once (code 86, no answer, no cleanup) when the run
    /// reaches this named step, as a crash or power loss would.
    #[serde(default)]
    pub crash_at: Option<String>,
    /// Tests only: the run's own deadline instead of [`SEC_HELPER_DEADLINE_MS`].
    #[serde(default)]
    pub deadline_ms: Option<u64>,
}

/// Why the agent asks for a rollback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RollbackCause {
    Timeout,
    Operator,
    HubLost,
    AgentRestart,
}

/// Most extra SSH ports one `FirewallApply` may carry.
pub const MAX_EXTRA_SSH_PORTS: usize = 16;

/// One helper operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", deny_unknown_fields)]
pub enum HelperOp {
    /// What the helper can do here (privilege, Fail2ban, firewall backend).
    Probe,
    /// Jails, bans and the managed whitelist; the jail settings (bantime,
    /// findtime, maxretry, ignoreip) only for `settings_for`.
    Fail2banStatus {
        #[serde(default)]
        settings_for: Vec<JailName>,
    },
    Fail2banBan {
        jail: JailName,
        ip: IpAddr,
        #[serde(default)]
        protected: ProtectedIps,
    },
    Fail2banUnban {
        jail: JailName,
        ip: IpAddr,
    },
    WhitelistAdd {
        scope: WhitelistScope,
        cidr: Cidr,
    },
    WhitelistRemove {
        scope: WhitelistScope,
        cidr: Cidr,
        #[serde(default)]
        protected: ProtectedIps,
    },
    FirewallStatus,
    /// Snapshot, persist the pending record, apply, verify; restore on failure.
    FirewallApply {
        change_id: ChangeId,
        change: FirewallChange,
        #[serde(default)]
        protected: ProtectedIps,
        timeout_ms: u64,
        /// SSH ports the agent sees (sshd's listening sockets in `/proc`),
        /// added to the helper's own (`sshd -T`, config, `ssh.socket`) for
        /// the guard and the nft preamble. They can only add protection; at
        /// most [`MAX_EXTRA_SSH_PORTS`], never 0.
        #[serde(default)]
        extra_ssh_ports: Vec<u16>,
    },
    /// Keep the change; refused after the deadline (+2 s grace).
    FirewallConfirm {
        change_id: ChangeId,
    },
    /// Restore the snapshot now.
    FirewallRollback {
        change_id: ChangeId,
        cause: RollbackCause,
    },
    /// Pending records (with fresh `remaining_ms`) and unacknowledged resolutions.
    FirewallPendingList,
    /// Forget a resolution once the hub acknowledged it.
    FirewallAck {
        change_id: ChangeId,
    },
    /// Phase 4: `smartctl --json=c -n standby -a <device>` (read-only, no
    /// state lock). The helper re-checks that `device` is a whole disk listed
    /// in `/sys/block` (not a partition, not an NVMe controller) before it
    /// runs anything, and returns the classified result, never raw output.
    SmartRead {
        device: SmartDevice,
    },
}

/// The request on stdin: `{"v":1,"call":{"op":"Probe"}}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelperRequest {
    pub v: u32,
    pub call: HelperOp,
}

/// `Probe` result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperProbe {
    pub helper_version: String,
    /// Running as root (or a test config with `assume_privileged`).
    pub privileged: bool,
    pub test_mode: bool,
    pub fail2ban: ModuleState,
    pub fail2ban_detail: Option<String>,
    pub firewall: ModuleState,
    pub firewall_detail: Option<String>,
    pub backend: FirewallBackend,
    /// Phase 4: smartctl at its fixed path and the helper privileged
    /// (absent from an older helper: Unavailable, "helper too old").
    #[serde(default)]
    pub smart: ModuleState,
    #[serde(default)]
    pub smart_detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum HelperResult {
    Probe(HelperProbe),
    Fail2ban(Fail2banSnapshot),
    Firewall(FirewallStatus),
    /// A Fail2ban action or an ack: what was done.
    Done {
        message: String,
    },
    /// `FirewallApply`: applied, the timer starts now.
    Applied(PendingFirewallChange),
    /// `FirewallConfirm` / `FirewallRollback`.
    Resolved(FirewallChangeResolution),
    PendingList {
        pending: Vec<PendingFirewallChange>,
        resolved: Vec<FirewallChangeResolution>,
    },
    /// Phase 4: `SmartRead`.
    Smart(SmartDiskHealth),
}

/// Error classes; the agent maps them to verdicts and capability states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HelperErrorKind {
    /// The request failed validation (audited `failed`).
    Invalid,
    /// A guardrail refused it (audited `denied`).
    Denied,
    /// The tool ran and failed (audited `failed`).
    Failed,
    /// No privilege (EACCES/EPERM, not root): capability Restricted.
    Restricted,
    /// Tool or service missing: capability Unavailable.
    Unavailable,
    /// Confirm after the deadline.
    Expired,
    /// No such pending change.
    NotFound,
    /// Another helper run holds the state lock.
    Busy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperError {
    pub kind: HelperErrorKind,
    pub message: String,
}

/// The response on stdout (always exactly one JSON document, exit code 0 for
/// `ok`, 1 for `error`; no JSON plus a non-zero exit means sudo refused).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "lowercase")]
pub enum HelperResponse {
    Ok { v: u32, result: Box<HelperResult> },
    Error { v: u32, error: HelperError },
}

impl HelperResponse {
    pub fn ok(result: HelperResult) -> Self {
        HelperResponse::Ok {
            v: SEC_HELPER_PROTOCOL,
            result: Box::new(result),
        }
    }

    pub fn error(kind: HelperErrorKind, message: impl Into<String>) -> Self {
        HelperResponse::Error {
            v: SEC_HELPER_PROTOCOL,
            error: HelperError {
                kind,
                message: message.into(),
            },
        }
    }
}

/// Decode a request, refusing oversized input, unknown fields and other versions.
pub fn decode_request(text: &str) -> Result<HelperRequest, HelperError> {
    let invalid = |message: String| HelperError {
        kind: HelperErrorKind::Invalid,
        message,
    };
    if text.len() > SEC_HELPER_MAX_REQUEST_BYTES {
        return Err(invalid(format!(
            "request of {} bytes exceeds {SEC_HELPER_MAX_REQUEST_BYTES}",
            text.len()
        )));
    }
    let req: HelperRequest =
        serde_json::from_str(text).map_err(|e| invalid(format!("invalid request: {e}")))?;
    if req.v != SEC_HELPER_PROTOCOL {
        return Err(invalid(format!(
            "unsupported helper protocol {} (this helper speaks {SEC_HELPER_PROTOCOL})",
            req.v
        )));
    }
    Ok(req)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::{FirewallRuleSpec, PortRange, RuleAction, RuleProto};

    fn req(op: HelperOp) -> HelperRequest {
        HelperRequest {
            v: SEC_HELPER_PROTOCOL,
            call: op,
        }
    }

    #[test]
    fn requests_are_flat_and_round_trip() {
        let text = serde_json::to_string(&req(HelperOp::Probe)).expect("ser");
        assert_eq!(text, r#"{"v":1,"call":{"op":"Probe"}}"#);
        let ban = req(HelperOp::Fail2banBan {
            jail: JailName::parse("sshd").expect("jail"),
            ip: "203.0.113.7".parse().expect("ip"),
            protected: ProtectedIps::default(),
        });
        let text = serde_json::to_string(&ban).expect("ser");
        assert_eq!(
            text,
            r#"{"v":1,"call":{"op":"Fail2banBan","jail":"sshd","ip":"203.0.113.7","protected":{"hub":[],"operators":[]}}}"#
        );
        assert_eq!(decode_request(&text).expect("decode"), ban);
        let apply = req(HelperOp::FirewallApply {
            change_id: ChangeId::parse("c-1").expect("id"),
            change: FirewallChange::AddRule {
                rule: FirewallRuleSpec {
                    action: RuleAction::Allow,
                    proto: RuleProto::Tcp,
                    port: Some(PortRange::single(443).expect("p")),
                    source: None,
                    interface: None,
                },
            },
            protected: ProtectedIps::default(),
            timeout_ms: 60_000,
            extra_ssh_ports: vec![2222],
        });
        let text = serde_json::to_string(&apply).expect("ser");
        assert_eq!(decode_request(&text).expect("decode"), apply);
        // An agent without extra ports (older wire) still decodes.
        let old = text.replace(r#","extra_ssh_ports":[2222]"#, "");
        assert_ne!(old, text);
        match decode_request(&old).expect("decode").call {
            HelperOp::FirewallApply { extra_ssh_ports, .. } => assert!(extra_ssh_ports.is_empty()),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn decode_refuses_bad_requests() {
        for bad in [
            r#"{"v":2,"call":{"op":"Probe"}}"#,
            r#"{"call":{"op":"Probe"}}"#,
            r#"{"v":1,"call":{"op":"RunShell","cmd":"id"}}"#,
            r#"{"v":1,"call":{"op":"Probe"},"extra":true}"#,
            r#"{"v":1,"call":{"op":"Fail2banUnban","jail":"sshd","ip":"203.0.113.7","cmd":"id"}}"#,
            r#"{"v":1,"call":{"op":"Fail2banBan","jail":"-x","ip":"203.0.113.7"}}"#,
            r#"{"v":1,"call":{"op":"Fail2banBan","jail":"sshd","ip":"203.0.113.7; id"}}"#,
            r#"{"v":1,"call":{"op":"WhitelistAdd","scope":{"kind":"Global"},"cidr":"10.0.0.1/8"}}"#,
            r#"{"v":1,"call":{"op":"FirewallConfirm","change_id":"../../etc/shadow"}}"#,
            "not json",
        ] {
            let e = decode_request(bad).expect_err(bad);
            assert_eq!(e.kind, HelperErrorKind::Invalid, "{bad}");
        }
        let huge = format!(
            r#"{{"v":1,"call":{{"op":"Probe"}},"pad":"{}"}}"#,
            "a".repeat(SEC_HELPER_MAX_REQUEST_BYTES)
        );
        assert!(decode_request(&huge)
            .expect_err("huge")
            .message
            .contains("exceeds"));
    }

    #[test]
    fn responses_carry_status_and_version() {
        let ok = HelperResponse::ok(HelperResult::Done {
            message: "unbanned".into(),
        });
        assert_eq!(
            serde_json::to_string(&ok).expect("ser"),
            r#"{"status":"ok","v":1,"result":{"kind":"Done","message":"unbanned"}}"#
        );
        let err = HelperResponse::error(HelperErrorKind::Restricted, "not root");
        assert_eq!(
            serde_json::to_string(&err).expect("ser"),
            r#"{"status":"error","v":1,"error":{"kind":"restricted","message":"not root"}}"#
        );
        for r in [ok, err] {
            let text = serde_json::to_string(&r).expect("ser");
            assert_eq!(
                serde_json::from_str::<HelperResponse>(&text).expect("de"),
                r
            );
        }
    }

    #[test]
    fn smart_read_is_a_typed_request() {
        let r = req(HelperOp::SmartRead {
            device: SmartDevice::parse("/dev/nvme0n1").expect("dev"),
        });
        let text = serde_json::to_string(&r).expect("ser");
        assert_eq!(text, r#"{"v":1,"call":{"op":"SmartRead","device":"/dev/nvme0n1"}}"#);
        assert_eq!(decode_request(&text).expect("decode"), r);
        for bad in [
            r#"{"v":1,"call":{"op":"SmartRead","device":"/dev/sda; reboot"}}"#,
            r#"{"v":1,"call":{"op":"SmartRead","device":"/dev/mapper/root"}}"#,
            r#"{"v":1,"call":{"op":"SmartRead","device":"/dev/sda","args":["-s","on"]}}"#,
            r#"{"v":1,"call":{"op":"SmartRead"}}"#,
            r#"{"v":1,"call":{"op":"SmartRead","device":"-d"}}"#,
        ] {
            assert_eq!(decode_request(bad).expect_err(bad).kind, HelperErrorKind::Invalid, "{bad}");
        }
    }

    #[test]
    fn an_older_probe_without_smart_reads_unavailable() {
        let old = r#"{"helper_version":"0.1.0","privileged":true,"test_mode":false,"fail2ban":"Available","fail2ban_detail":null,"firewall":"Available","firewall_detail":null,"backend":"Ufw"}"#;
        let p: HelperProbe = serde_json::from_str(old).expect("decode");
        assert_eq!(p.smart, ModuleState::Unavailable);
        assert_eq!(p.smart_detail, None);
    }

    #[test]
    fn smart_results_round_trip() {
        let h = crate::smart::SmartDiskHealth::without_check(
            "sda",
            crate::smart::SmartState::Standby,
            "asleep",
            1,
        );
        let ok = HelperResponse::ok(HelperResult::Smart(h));
        let text = serde_json::to_string(&ok).expect("ser");
        assert!(text.starts_with(r#"{"status":"ok","v":1,"result":{"kind":"Smart","device":"sda""#), "{text}");
        assert_eq!(serde_json::from_str::<HelperResponse>(&text).expect("de"), ok);
    }

    #[test]
    fn test_config_names_the_smartctl_stand_in() {
        let cfg: HelperTestConfig =
            serde_json::from_str(r#"{"root":"/tmp/x","smartctl":"/tmp/x/bin/smartctl"}"#).expect("de");
        assert_eq!(cfg.smartctl.as_deref(), Some(std::path::Path::new("/tmp/x/bin/smartctl")));
        assert_eq!(SMARTCTL_PATH, "/usr/sbin/smartctl");
    }

    #[test]
    fn test_config_refuses_unknown_keys() {
        let cfg: HelperTestConfig =
            serde_json::from_str(r#"{"root":"/tmp/x","ufw":"/tmp/x/bin/ufw"}"#).expect("de");
        assert!(!cfg.assume_privileged);
        assert!(
            serde_json::from_str::<HelperTestConfig>(r#"{"root":"/tmp/x","shell":"/bin/sh"}"#)
                .is_err()
        );
    }
}
