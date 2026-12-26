//! Firewall: backends (UFW, Crabeye's own nftables table), the typed rule
//! model, typed changes, the dead-man's switch states and the lockout guard.

use std::fmt;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::capabilities::ModuleState;
use crate::protocol::ActionStatus;
use crate::security::{cidr_protection_reason, Cidr, ProtectedIps, ValueError, TAILNET_RANGES};

/// How long a firewall change waits for `ConfirmFirewallChange` before the
/// agent restores the snapshot taken before it.
pub const FIREWALL_CONFIRM_TIMEOUT_MS: u64 = 60_000;

/// While a change is pending the agent re-sends `FirewallPending` this often
/// (countdown re-sync for the hub and every UI).
pub const FIREWALL_PENDING_RESYNC_MS: u64 = 5_000;

/// Crabeye's own nftables table (`inet crabeye_managed`); no other table is touched.
pub const NFT_MANAGED_FAMILY: &str = "inet";
pub const NFT_MANAGED_TABLE: &str = "crabeye_managed";

/// UFW rules Crabeye adds carry the comment `crabeye:<change_id>`; only those are managed.
pub const UFW_MANAGED_COMMENT_PREFIX: &str = "crabeye:";

/// Interfaces never denied.
pub const TAILSCALE_INTERFACE: &str = "tailscale0";
pub const LOOPBACK_INTERFACE: &str = "lo";

/// SSH port assumed when neither `sshd -T` nor the config says otherwise.
pub const DEFAULT_SSH_PORT: u16 = 22;

/// Linux `IFNAMSIZ` is 16 including the NUL.
pub const INTERFACE_NAME_MAX_LEN: usize = 15;

/// Longest change id (an audit id: a UUID is 36 characters).
pub const CHANGE_ID_MAX_LEN: usize = 64;

/// Which tool edits the firewall on a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[ts(export)]
pub enum FirewallBackend {
    /// UFW is active: read with `ufw status verbose` / `ufw show added`,
    /// change only with `ufw` argv commands.
    Ufw,
    /// UFW absent or inactive and `nft` present: changes go only to the table
    /// `inet crabeye_managed`.
    Nftables,
    /// Neither tool can be used.
    None,
}

/// A chain's (or UFW's default incoming) policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "lowercase")]
#[ts(export)]
pub enum FirewallPolicy {
    Allow,
    Deny,
    Reject,
}

impl FirewallPolicy {
    pub fn blocks(self) -> bool {
        !matches!(self, FirewallPolicy::Allow)
    }
}

/// What a rule does with matching incoming traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "lowercase")]
#[ts(export)]
pub enum RuleAction {
    Allow,
    Deny,
    Reject,
    /// UFW's rate limit: allows, then denies an address after 6 connections in 30 s.
    Limit,
}

impl RuleAction {
    /// Deny and reject block; allow and limit let traffic in.
    pub fn blocks(self) -> bool {
        matches!(self, RuleAction::Deny | RuleAction::Reject)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            RuleAction::Allow => "allow",
            RuleAction::Deny => "deny",
            RuleAction::Reject => "reject",
            RuleAction::Limit => "limit",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "lowercase")]
#[ts(export)]
pub enum RuleProto {
    Tcp,
    Udp,
    Any,
}

impl RuleProto {
    /// The rule applies to traffic of `proto`.
    pub fn matches(self, proto: crate::process::Proto) -> bool {
        match self {
            RuleProto::Any => true,
            RuleProto::Tcp => proto == crate::process::Proto::Tcp,
            RuleProto::Udp => proto == crate::process::Proto::Udp,
        }
    }
}

/// Address family a rule applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[ts(export)]
pub enum IpFamily {
    V4,
    V6,
    Both,
}

#[derive(Deserialize)]
struct PortRangeRaw {
    start: u16,
    end: u16,
}

/// A port or an inclusive port range, `1..=65535`, `start <= end`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(try_from = "PortRangeRaw")]
#[ts(export)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

impl PortRange {
    pub fn new(start: u16, end: u16) -> Result<Self, ValueError> {
        if start == 0 || end < start {
            return Err(ValueError::BadPortRange { start, end });
        }
        Ok(Self { start, end })
    }

    pub fn single(port: u16) -> Result<Self, ValueError> {
        Self::new(port, port)
    }

    pub fn contains(&self, port: u16) -> bool {
        (self.start..=self.end).contains(&port)
    }

    pub fn is_single(&self) -> bool {
        self.start == self.end
    }
}

impl TryFrom<PortRangeRaw> for PortRange {
    type Error = ValueError;
    fn try_from(raw: PortRangeRaw) -> Result<Self, Self::Error> {
        PortRange::new(raw.start, raw.end)
    }
}

impl fmt::Display for PortRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_single() {
            write!(f, "{}", self.start)
        } else {
            write!(f, "{}:{}", self.start, self.end)
        }
    }
}

/// A network interface name: `[A-Za-z0-9_.-]`, 1..=15, no leading `-`, not `.`/`..`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, TS)]
#[serde(try_from = "String", into = "String")]
#[ts(export)]
pub struct InterfaceName(String);

impl InterfaceName {
    pub fn parse(name: &str) -> Result<Self, ValueError> {
        if name.is_empty() {
            return Err(ValueError::Empty);
        }
        if name.len() > INTERFACE_NAME_MAX_LEN {
            return Err(ValueError::TooLong {
                len: name.len(),
                max: INTERFACE_NAME_MAX_LEN,
            });
        }
        if let Some(c) = name
            .chars()
            .find(|c| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')))
        {
            return Err(ValueError::InvalidChar(c));
        }
        if name.starts_with('-') {
            return Err(ValueError::LeadingDash);
        }
        if name == "." || name == ".." {
            return Err(ValueError::Reserved);
        }
        Ok(Self(name.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for InterfaceName {
    type Error = ValueError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        InterfaceName::parse(&value)
    }
}

impl From<InterfaceName> for String {
    fn from(value: InterfaceName) -> Self {
        value.0
    }
}

impl fmt::Display for InterfaceName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Deserialize)]
struct RuleSpecRaw {
    action: RuleAction,
    proto: RuleProto,
    #[serde(default)]
    port: Option<PortRange>,
    #[serde(default)]
    source: Option<Cidr>,
    #[serde(default)]
    interface: Option<InterfaceName>,
}

/// One incoming rule: `<action> [in on <interface>] [proto <proto>] [from <source>] [to any port <port>]`.
/// `port: None` is every port; `source: None` is anywhere (IPv4 and IPv6).
/// A port range needs `tcp` or `udp`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(try_from = "RuleSpecRaw")]
#[ts(export)]
pub struct FirewallRuleSpec {
    pub action: RuleAction,
    pub proto: RuleProto,
    pub port: Option<PortRange>,
    pub source: Option<Cidr>,
    pub interface: Option<InterfaceName>,
}

impl FirewallRuleSpec {
    pub fn validate(&self) -> Result<(), ValueError> {
        if self.proto == RuleProto::Any && self.port.is_some_and(|p| !p.is_single()) {
            return Err(ValueError::RangeNeedsProto);
        }
        Ok(())
    }

    /// Source anywhere: no source, or `0.0.0.0/0` / `::/0`.
    pub fn from_anywhere(&self) -> bool {
        self.source.is_none_or(|s| s.is_any())
    }

    /// Families the rule applies to (from its source).
    pub fn family(&self) -> IpFamily {
        match &self.source {
            None => IpFamily::Both,
            Some(s) if s.is_ipv4() => IpFamily::V4,
            Some(_) => IpFamily::V6,
        }
    }

    /// The rule reaches TCP traffic to `port`.
    pub fn covers_tcp_port(&self, port: u16) -> bool {
        self.proto != RuleProto::Udp && self.port.is_none_or(|p| p.contains(port))
    }

    fn on_interface(&self, name: &str) -> bool {
        self.interface.as_ref().is_some_and(|i| i.as_str() == name)
    }
}

impl TryFrom<RuleSpecRaw> for FirewallRuleSpec {
    type Error = ValueError;
    fn try_from(raw: RuleSpecRaw) -> Result<Self, Self::Error> {
        let spec = FirewallRuleSpec {
            action: raw.action,
            proto: raw.proto,
            port: raw.port,
            source: raw.source,
            interface: raw.interface,
        };
        spec.validate()?;
        Ok(spec)
    }
}

impl fmt::Display for FirewallRuleSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.action.as_str())?;
        if let Some(i) = &self.interface {
            write!(f, " in on {i}")?;
        }
        match self.proto {
            RuleProto::Any => {}
            RuleProto::Tcp => f.write_str(" proto tcp")?,
            RuleProto::Udp => f.write_str(" proto udp")?,
        }
        match &self.source {
            Some(s) if !s.is_any() => write!(f, " from {s}")?,
            _ => f.write_str(" from any")?,
        }
        match &self.port {
            Some(p) => write!(f, " to any port {p}"),
            None => f.write_str(" to any"),
        }
    }
}

/// One rule as read from the node, in evaluation order within its chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct FirewallRule {
    /// Stable within one snapshot: `ufw:<n>` (from `ufw show added` order) or
    /// `nft:<table>:<chain>:<handle>`. Deletes also carry the spec as an identity check.
    pub id: String,
    /// The chain it belongs to ([`FirewallChain::id`]); UFW rules use `ufw`.
    pub chain: String,
    /// Order within the chain (0 first).
    pub position: u32,
    /// `None` when the rule is not representable (app profile, multiport,
    /// marks, other matches): shown raw, never edited, and the Effective
    /// Exposure engine marks its verdicts uncertain.
    pub spec: Option<FirewallRuleSpec>,
    pub family: IpFamily,
    /// The rule as the tool printed it.
    pub raw: String,
    /// Created by Crabeye (UFW comment `crabeye:` / table `inet crabeye_managed`).
    pub managed: bool,
    /// Never deleted (SSH, tailnet, loopback, the managed table's preamble).
    pub protected_reason: Option<String>,
}

/// A base chain that filters incoming traffic (UFW is one chain, `ufw`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct FirewallChain {
    /// `ufw`, or `<family> <table> <chain>` for nftables.
    pub id: String,
    pub policy: FirewallPolicy,
    pub managed: bool,
}

/// Where the SSH ports came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub enum SshPortSource {
    /// `sshd -T` (effective config).
    SshdT,
    /// `Port` / `ListenAddress` lines of `sshd_config` and `sshd_config.d/*.conf`.
    Config,
    /// Nothing readable: port 22.
    Default,
}

/// The node's firewall as the helper reads it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct FirewallStatus {
    /// Available: read as root. Restricted: no helper rights / EPERM.
    /// Unavailable: no ufw and no nft.
    pub state: ModuleState,
    pub detail: Option<String>,
    pub backend: FirewallBackend,
    /// Some chain filters incoming traffic (UFW active, or an nftables input
    /// chain with rules or a blocking policy). `false` gets the UI's
    /// prominent "no firewall" warning.
    pub active: bool,
    /// UFW's default incoming policy, or the managed chain's policy.
    pub default_incoming: Option<FirewallPolicy>,
    pub chains: Vec<FirewallChain>,
    pub rules: Vec<FirewallRule>,
    /// Rules that could not be parsed into a spec.
    pub unparsed_rules: u32,
    /// Never denied, never deleted. Union of the helper's detection and the
    /// agent's view of `sshd` listeners.
    pub ssh_ports: Vec<u16>,
    pub ssh_port_source: SshPortSource,
    /// nftables tables seen (`inet crabeye_managed`, `ip filter`, ...), names only.
    pub nft_tables: Vec<String>,
    /// Docker's chains (`DOCKER`, `DOCKER-USER`) are present.
    pub docker_chains: bool,
    /// The change awaiting confirmation, if any (at most one per node).
    pub pending: Option<PendingFirewallChange>,
    /// Human warnings ("no firewall filters incoming traffic", ...).
    pub warnings: Vec<String>,
}

impl FirewallStatus {
    /// An empty status in `state` with a reason (no helper, no tools).
    pub fn unavailable(state: ModuleState, detail: impl Into<String>) -> Self {
        Self {
            state,
            detail: Some(detail.into()),
            backend: FirewallBackend::None,
            active: false,
            default_incoming: None,
            chains: Vec::new(),
            rules: Vec::new(),
            unparsed_rules: 0,
            ssh_ports: vec![DEFAULT_SSH_PORT],
            ssh_port_source: SshPortSource::Default,
            nft_tables: Vec::new(),
            docker_chains: false,
            pending: None,
            warnings: Vec::new(),
        }
    }
}

/// An id naming one firewall change: the audit id of the action that applied
/// it. `[A-Za-z0-9-]`, 1..=64, no leading `-` (safe as a file name and a UFW
/// comment).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, TS)]
#[serde(try_from = "String", into = "String")]
#[ts(export)]
pub struct ChangeId(String);

impl ChangeId {
    pub fn parse(id: &str) -> Result<Self, ValueError> {
        if id.is_empty() {
            return Err(ValueError::Empty);
        }
        if id.len() > CHANGE_ID_MAX_LEN {
            return Err(ValueError::TooLong {
                len: id.len(),
                max: CHANGE_ID_MAX_LEN,
            });
        }
        if let Some(c) = id
            .chars()
            .find(|c| !(c.is_ascii_alphanumeric() || *c == '-'))
        {
            return Err(ValueError::InvalidChar(c));
        }
        if id.starts_with('-') {
            return Err(ValueError::LeadingDash);
        }
        Ok(Self(id.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ChangeId {
    type Error = ValueError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        ChangeId::parse(&value)
    }
}

impl From<ChangeId> for String {
    fn from(value: ChangeId) -> Self {
        value.0
    }
}

impl fmt::Display for ChangeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A typed firewall edit. Every one runs under the dead-man's switch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "op")]
#[ts(export)]
pub enum FirewallChange {
    AddRule {
        rule: FirewallRuleSpec,
    },
    /// Delete a Crabeye-managed rule. `rule` is the spec the UI showed; the
    /// helper refuses when the rule with `rule_id` no longer has it.
    DeleteRule {
        rule_id: String,
        rule: FirewallRuleSpec,
    },
    SetDefaultIncoming {
        policy: FirewallPolicy,
    },
}

impl FirewallChange {
    pub fn label(&self) -> &'static str {
        match self {
            FirewallChange::AddRule { .. } => "add-rule",
            FirewallChange::DeleteRule { .. } => "delete-rule",
            FirewallChange::SetDefaultIncoming { .. } => "default-incoming",
        }
    }
}

/// A change applied and waiting for `ConfirmFirewallChange`. The timer runs on
/// the agent. `remaining_ms` is computed by the sender when it sends the frame
/// (the agent, or the hub when it replays a cached one); clocks of agent, hub
/// and UI may differ, so the UI counts down from `remaining_ms` on receipt and
/// treats `deadline_unix_ms` (agent clock) as informational.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct PendingFirewallChange {
    pub change_id: ChangeId,
    pub change: FirewallChange,
    pub backend: FirewallBackend,
    pub applied_at_unix_ms: i64,
    pub deadline_unix_ms: i64,
    pub timeout_ms: u64,
    pub remaining_ms: u64,
}

/// How a pending change ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum FirewallChangeOutcome {
    /// `ConfirmFirewallChange` arrived in time: the change stays.
    Confirmed,
    /// No confirmation before the deadline.
    RolledBackTimeout,
    /// `RollbackFirewallChange` ("Rollback now").
    RolledBackByOperator,
    /// The agent lost its hub connection while the change was pending.
    RolledBackHubLost,
    /// The agent restarted and found the deadline passed (or could not resume).
    RolledBackAgentRestart,
    /// The helper's root sweeper (systemd timer) restored an expired change.
    RolledBackBySweeper,
    /// Applying failed; the snapshot was restored.
    ApplyFailed,
    /// Restoring the snapshot failed: the node needs a manual check.
    RollbackFailed,
}

impl FirewallChangeOutcome {
    /// The audit status of the change's own row.
    pub fn status(self) -> ActionStatus {
        match self {
            FirewallChangeOutcome::Confirmed => ActionStatus::Succeeded,
            FirewallChangeOutcome::RolledBackTimeout
            | FirewallChangeOutcome::RolledBackByOperator
            | FirewallChangeOutcome::RolledBackHubLost
            | FirewallChangeOutcome::RolledBackAgentRestart
            | FirewallChangeOutcome::RolledBackBySweeper => ActionStatus::RolledBack,
            FirewallChangeOutcome::ApplyFailed | FirewallChangeOutcome::RollbackFailed => {
                ActionStatus::Failed
            }
        }
    }
}

/// The final word on a change. The agent re-sends it after every reconnect
/// until the hub answers `FirewallResolvedAck`; the hub finalizes the change's
/// audit row (`change_id`) exactly once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct FirewallChangeResolution {
    pub change_id: ChangeId,
    pub change: FirewallChange,
    pub outcome: FirewallChangeOutcome,
    pub message: String,
    pub finished_at_ms: i64,
}

/// Whether `rule` lets traffic to an SSH port or the tailnet in, the kind of
/// rule that must never be deleted.
fn is_access_rule(rule: &FirewallRuleSpec, ssh_ports: &[u16]) -> bool {
    if rule.action.blocks() {
        return false;
    }
    let ssh = ssh_ports.iter().any(|p| rule.covers_tcp_port(*p));
    let tailnet = rule.on_interface(TAILSCALE_INTERFACE)
        || rule.source.is_some_and(|s| {
            TAILNET_RANGES
                .iter()
                .filter_map(|r| Cidr::parse(r).ok())
                .any(|r| r.overlaps(&s))
        });
    ssh || tailnet
}

/// Why a blocking rule is refused, or `None` (allow and limit rules only open).
pub fn blocking_rule_refusal(
    rule: &FirewallRuleSpec,
    ssh_ports: &[u16],
    protected: &ProtectedIps,
) -> Option<String> {
    if !rule.action.blocks() {
        return None;
    }
    for iface in [LOOPBACK_INTERFACE, TAILSCALE_INTERFACE] {
        if rule.on_interface(iface) {
            return Some(format!("never deny traffic on {iface}"));
        }
    }
    if let Some(p) = ssh_ports.iter().find(|p| rule.covers_tcp_port(**p)) {
        return Some(format!(
            "would deny SSH (port {p}/tcp): use a Fail2ban ban for a single address"
        ));
    }
    if let Some(src) = rule.source.filter(|s| !s.is_any()) {
        if let Some(why) = cidr_protection_reason(&src, protected) {
            return Some(format!("would deny a protected source: {why}"));
        }
    }
    None
}

/// Which (family, protocol) pairs a set of allow rules reaches from
/// anywhere: a rule with no source reaches both families, `0.0.0.0/0` only
/// IPv4 and `::/0` only IPv6; a narrower source reaches neither.
#[derive(Default)]
struct Coverage {
    v4: Vec<RuleProto>,
    v6: Vec<RuleProto>,
}

impl Coverage {
    fn add(&mut self, s: &FirewallRuleSpec) {
        let protos: &[RuleProto] = match s.proto {
            RuleProto::Any => &[RuleProto::Tcp, RuleProto::Udp],
            RuleProto::Tcp => &[RuleProto::Tcp],
            RuleProto::Udp => &[RuleProto::Udp],
        };
        let (v4, v6) = match s.source {
            None => (true, true),
            Some(c) if c.is_any() => (c.is_ipv4(), !c.is_ipv4()),
            Some(_) => (false, false),
        };
        for p in protos {
            if v4 {
                self.v4.push(*p);
            }
            if v6 {
                self.v6.push(*p);
            }
        }
    }

    /// Nothing at all reaches any of `protos`.
    fn none(&self, protos: &[RuleProto]) -> bool {
        !protos.iter().any(|p| self.v4.contains(p) || self.v6.contains(p))
    }

    fn missing_family(&self, protos: &[RuleProto]) -> Option<&'static str> {
        if protos.iter().any(|p| !self.v4.contains(p)) {
            Some("IPv4")
        } else if protos.iter().any(|p| !self.v6.contains(p)) {
            Some("IPv6")
        } else {
            None
        }
    }

    /// The first uncovered pair, worded ("UDP over IPv6").
    fn missing(&self, protos: &[RuleProto]) -> Option<String> {
        for (family, have) in [("IPv4", &self.v4), ("IPv6", &self.v6)] {
            for p in protos {
                if !have.contains(p) {
                    let name = if *p == RuleProto::Udp { "UDP" } else { "TCP" };
                    return Some(format!("{name} over {family}"));
                }
            }
        }
        None
    }
}

/// Why `change` is refused on a node whose firewall reads `status`, or `None`.
/// Server-side lockout guard, run by the hub (early), the agent and the helper:
/// one pending change at a time; never deny SSH, `tailscale0`, `lo`, the
/// tailnet, the hub or an operator; delete only managed, unprotected rules and
/// never an SSH/tailnet allow; default-deny incoming only once SSH and
/// `tailscale0` are explicitly allowed.
pub fn firewall_change_refusal(
    change: &FirewallChange,
    status: &FirewallStatus,
    protected: &ProtectedIps,
) -> Option<String> {
    if let Some(p) = &status.pending {
        return Some(format!(
            "another firewall change ({}) is awaiting confirmation",
            p.change_id
        ));
    }
    let ssh: &[u16] = if status.ssh_ports.is_empty() {
        &[DEFAULT_SSH_PORT]
    } else {
        &status.ssh_ports
    };
    match change {
        FirewallChange::AddRule { rule } => blocking_rule_refusal(rule, ssh, protected),
        FirewallChange::DeleteRule { rule_id, rule } => {
            let Some(current) = status.rules.iter().find(|r| &r.id == rule_id) else {
                return Some(format!("rule {rule_id} no longer exists"));
            };
            if current.spec.as_ref() != Some(rule) {
                return Some(format!("rule {rule_id} changed since it was shown"));
            }
            if !current.managed {
                return Some(
                    "foreign rule: Crabeye deletes only rules it created (UFW comment crabeye:..., table inet crabeye_managed)".to_string(),
                );
            }
            if let Some(why) = &current.protected_reason {
                return Some(format!("protected rule: {why}"));
            }
            if is_access_rule(rule, ssh) {
                return Some("deleting it would remove SSH or tailnet access".to_string());
            }
            None
        }
        FirewallChange::SetDefaultIncoming { policy } => {
            if !policy.blocks() {
                return None;
            }
            // What the allow rules matching `pred` cover, per family and
            // protocol (P3-M5: "from 0.0.0.0/0" is IPv4 only).
            let covered = |pred: &dyn Fn(&FirewallRuleSpec) -> bool| {
                let mut c = Coverage::default();
                for s in status.rules.iter().filter_map(|r| r.spec.as_ref()) {
                    if !s.action.blocks() && pred(s) {
                        c.add(s);
                    }
                }
                c
            };
            for p in ssh {
                let c = covered(&|s| s.covers_tcp_port(*p) && s.interface.is_none());
                if c.none(&[RuleProto::Tcp]) {
                    return Some(format!(
                        "default deny incoming needs an allow rule for SSH ({p}/tcp from anywhere) first"
                    ));
                }
                if let Some(family) = c.missing_family(&[RuleProto::Tcp]) {
                    return Some(format!(
                        "default deny incoming needs SSH ({p}/tcp) allowed from anywhere over {family} too (no source, or both 0.0.0.0/0 and ::/0)"
                    ));
                }
            }
            let both = [RuleProto::Tcp, RuleProto::Udp];
            let c = covered(&|s| s.on_interface(TAILSCALE_INTERFACE) && s.port.is_none());
            if c.none(&both) {
                return Some(format!(
                    "default deny incoming needs an allow rule for all traffic on {TAILSCALE_INTERFACE} first"
                ));
            }
            if let Some(missing) = c.missing(&both) {
                return Some(format!(
                    "default deny incoming needs all traffic on {TAILSCALE_INTERFACE} allowed for TCP and UDP from both families first ({missing} is not)"
                ));
            }
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process::Proto;

    fn cidr(s: &str) -> Cidr {
        Cidr::parse(s).expect("cidr")
    }

    fn spec(
        action: RuleAction,
        proto: RuleProto,
        port: Option<u16>,
        source: Option<&str>,
    ) -> FirewallRuleSpec {
        FirewallRuleSpec {
            action,
            proto,
            port: port.map(|p| PortRange::single(p).expect("port")),
            source: source.map(cidr),
            interface: None,
        }
    }

    fn on(iface: &str, action: RuleAction) -> FirewallRuleSpec {
        FirewallRuleSpec {
            action,
            proto: RuleProto::Any,
            port: None,
            source: None,
            interface: Some(InterfaceName::parse(iface).expect("iface")),
        }
    }

    fn rule(id: &str, spec: FirewallRuleSpec, managed: bool) -> FirewallRule {
        FirewallRule {
            id: id.into(),
            chain: "ufw".into(),
            position: 0,
            family: spec.family(),
            raw: spec.to_string(),
            spec: Some(spec),
            managed,
            protected_reason: None,
        }
    }

    fn status(rules: Vec<FirewallRule>) -> FirewallStatus {
        FirewallStatus {
            state: ModuleState::Available,
            detail: None,
            backend: FirewallBackend::Ufw,
            active: true,
            default_incoming: Some(FirewallPolicy::Allow),
            chains: vec![],
            rules,
            unparsed_rules: 0,
            ssh_ports: vec![22, 2222],
            ssh_port_source: SshPortSource::SshdT,
            nft_tables: vec![],
            docker_chains: false,
            pending: None,
            warnings: vec![],
        }
    }

    fn ops() -> ProtectedIps {
        ProtectedIps {
            hub: vec!["100.85.184.35".parse().expect("ip")],
            operators: vec!["198.51.100.20".parse().expect("ip")],
        }
    }

    fn add(rule: FirewallRuleSpec) -> FirewallChange {
        FirewallChange::AddRule { rule }
    }

    use RuleAction::{Allow, Deny, Limit, Reject};
    use RuleProto::{Any, Tcp, Udp};

    #[test]
    fn port_ranges_validate() {
        assert!(PortRange::new(0, 0).is_err());
        assert!(PortRange::new(10, 9).is_err());
        let r = PortRange::new(6000, 6007).expect("range");
        assert!(r.contains(6000) && r.contains(6007) && !r.contains(6008));
        assert_eq!(r.to_string(), "6000:6007");
        assert_eq!(PortRange::single(22).expect("p").to_string(), "22");
        assert!(serde_json::from_str::<PortRange>(r#"{"start":0,"end":5}"#).is_err());
        assert!(serde_json::from_str::<PortRange>(r#"{"start":9,"end":5}"#).is_err());
        assert_eq!(
            serde_json::from_str::<PortRange>(r#"{"start":80,"end":80}"#).expect("de"),
            PortRange::single(80).expect("p")
        );
    }

    #[test]
    fn interface_names_validate() {
        for ok in ["eth0", "tailscale0", "lo", "enp3s0", "br-1a2b3c", "wg0.5"] {
            assert_eq!(InterfaceName::parse(ok).expect(ok).as_str(), ok);
        }
        assert_eq!(InterfaceName::parse("-eth0"), Err(ValueError::LeadingDash));
        assert_eq!(InterfaceName::parse(".."), Err(ValueError::Reserved));
        assert_eq!(
            InterfaceName::parse("eth0;id"),
            Err(ValueError::InvalidChar(';'))
        );
        assert_eq!(
            InterfaceName::parse("eth 0"),
            Err(ValueError::InvalidChar(' '))
        );
        assert_eq!(
            InterfaceName::parse("eth0+"),
            Err(ValueError::InvalidChar('+'))
        );
        assert!(matches!(
            InterfaceName::parse("averyveryverylongif"),
            Err(ValueError::TooLong { .. })
        ));
    }

    #[test]
    fn change_ids_validate() {
        let uuid = "0b1c3f9e-2a44-4c2e-9d6a-1f2e3d4c5b6a";
        assert_eq!(ChangeId::parse(uuid).expect("uuid").as_str(), uuid);
        assert_eq!(ChangeId::parse(""), Err(ValueError::Empty));
        assert_eq!(ChangeId::parse("-x"), Err(ValueError::LeadingDash));
        assert_eq!(ChangeId::parse("../x"), Err(ValueError::InvalidChar('.')));
        assert_eq!(ChangeId::parse("a b"), Err(ValueError::InvalidChar(' ')));
        assert_eq!(ChangeId::parse("a'b"), Err(ValueError::InvalidChar('\'')));
        assert!(ChangeId::parse(&"a".repeat(65)).is_err());
    }

    #[test]
    fn rule_spec_validates_on_decode() {
        let ok = r#"{"action":"allow","proto":"tcp","port":{"start":6000,"end":6007},"source":"10.0.0.0/8","interface":null}"#;
        let s: FirewallRuleSpec = serde_json::from_str(ok).expect("de");
        assert_eq!(
            s.to_string(),
            "allow proto tcp from 10.0.0.0/8 to any port 6000:6007"
        );
        assert_eq!(serde_json::to_string(&s).expect("ser"), ok);
        for bad in [
            r#"{"action":"allow","proto":"any","port":{"start":6000,"end":6007}}"#,
            r#"{"action":"allow","proto":"tcp","port":{"start":0,"end":0}}"#,
            r#"{"action":"allow","proto":"tcp","source":"10.0.0.1/8"}"#,
            r#"{"action":"allow","proto":"tcp","interface":"eth0;reboot"}"#,
            r#"{"action":"accept","proto":"tcp"}"#,
            r#"{"action":"allow","proto":"icmp"}"#,
        ] {
            assert!(
                serde_json::from_str::<FirewallRuleSpec>(bad).is_err(),
                "{bad}"
            );
        }
        let minimal: FirewallRuleSpec =
            serde_json::from_str(r#"{"action":"deny","proto":"udp"}"#).expect("de");
        assert_eq!(minimal.to_string(), "deny proto udp from any to any");
        assert!(minimal.from_anywhere());
        assert_eq!(minimal.family(), IpFamily::Both);
    }

    #[test]
    fn rule_spec_helpers() {
        let s = spec(Allow, Tcp, Some(22), Some("0.0.0.0/0"));
        assert!(s.from_anywhere());
        assert_eq!(s.family(), IpFamily::V4);
        assert!(s.covers_tcp_port(22));
        assert!(!s.covers_tcp_port(23));
        assert!(!spec(Allow, Udp, Some(22), None).covers_tcp_port(22));
        assert!(spec(Allow, Any, None, None).covers_tcp_port(22));
        assert!(Tcp.matches(Proto::Tcp) && !Tcp.matches(Proto::Udp) && Any.matches(Proto::Udp));
        assert_eq!(
            spec(Deny, Tcp, Some(5432), Some("2001:db8::/32")).family(),
            IpFamily::V6
        );
        assert_eq!(
            on("tailscale0", Allow).to_string(),
            "allow in on tailscale0 from any to any"
        );
    }

    #[test]
    fn deny_rules_never_touch_ssh_tailnet_or_loopback() {
        let st = status(vec![]);
        let p = ops();
        for (rule, needle) in [
            (spec(Deny, Tcp, Some(22), None), "SSH (port 22"),
            (
                spec(Reject, Tcp, Some(2222), Some("203.0.113.0/24")),
                "SSH (port 2222",
            ),
            (spec(Deny, Any, Some(22), None), "SSH"),
            (spec(Deny, Any, None, None), "SSH"),
            (spec(Deny, Tcp, None, Some("203.0.113.0/24")), "SSH"),
            (
                FirewallRuleSpec {
                    port: Some(PortRange::new(20, 30).expect("r")),
                    ..spec(Deny, Tcp, None, None)
                },
                "SSH",
            ),
            (on("tailscale0", Deny), "tailscale0"),
            (on("lo", Reject), "lo"),
            (
                spec(Deny, Tcp, Some(8080), Some("100.64.0.0/10")),
                "Tailscale",
            ),
            (
                spec(Deny, Tcp, Some(8080), Some("100.0.0.0/8")),
                "Tailscale",
            ),
            (
                spec(Deny, Tcp, Some(8080), Some("100.85.184.35")),
                "Tailscale",
            ),
            (spec(Deny, Tcp, Some(8080), Some("127.0.0.0/8")), "loopback"),
            (spec(Deny, Tcp, Some(8080), Some("::1")), "loopback"),
            (
                spec(Deny, Tcp, Some(8080), Some("::ffff:100.64.0.0/106")),
                "Tailscale",
            ),
            (
                spec(Deny, Tcp, Some(8080), Some("198.51.100.0/24")),
                "operator",
            ),
            (
                spec(Deny, Tcp, Some(8080), Some("fd7a:115c:a1e0::/48")),
                "Tailscale IPv6",
            ),
        ] {
            let why = firewall_change_refusal(&add(rule.clone()), &st, &p);
            assert!(
                why.as_deref().is_some_and(|w| w.contains(needle)),
                "{rule}: {why:?}"
            );
        }
    }

    #[test]
    fn ordinary_rules_are_allowed() {
        let st = status(vec![]);
        let p = ops();
        for rule in [
            spec(Deny, Tcp, Some(8080), None),
            spec(Deny, Tcp, Some(8080), Some("0.0.0.0/0")),
            spec(Deny, Udp, Some(22), None),
            spec(Deny, Tcp, Some(5432), Some("203.0.113.0/24")),
            spec(Allow, Tcp, Some(22), None),
            spec(Allow, Any, None, Some("100.64.0.0/10")),
            spec(Limit, Tcp, Some(22), None),
            on("tailscale0", Allow),
        ] {
            assert_eq!(
                firewall_change_refusal(&add(rule.clone()), &st, &p),
                None,
                "{rule}"
            );
        }
    }

    #[test]
    fn only_one_change_may_be_pending() {
        let mut st = status(vec![]);
        st.pending = Some(PendingFirewallChange {
            change_id: ChangeId::parse("c-1").expect("id"),
            change: add(spec(Allow, Tcp, Some(80), None)),
            backend: FirewallBackend::Ufw,
            applied_at_unix_ms: 1,
            deadline_unix_ms: 60_001,
            timeout_ms: FIREWALL_CONFIRM_TIMEOUT_MS,
            remaining_ms: 42_000,
        });
        let why = firewall_change_refusal(&add(spec(Allow, Tcp, Some(443), None)), &st, &ops());
        assert!(why.is_some_and(|w| w.contains("c-1") && w.contains("awaiting confirmation")));
    }

    #[test]
    fn deletes_are_limited_to_managed_unprotected_non_access_rules() {
        let web = spec(Allow, Tcp, Some(8080), None);
        let block = spec(Deny, Tcp, Some(3306), None);
        let ssh = spec(Allow, Tcp, Some(22), None);
        let tail = on("tailscale0", Allow);
        let tailnet_src = spec(Allow, Any, None, Some("100.64.0.0/10"));
        let foreign = spec(Allow, Tcp, Some(443), None);
        let mut preamble = rule("nft:5", spec(Allow, Tcp, Some(9999), None), true);
        preamble.protected_reason = Some("managed table preamble".into());
        let st = status(vec![
            rule("ufw:1", web.clone(), true),
            rule("ufw:2", block.clone(), true),
            rule("ufw:3", ssh.clone(), true),
            rule("ufw:4", tail.clone(), true),
            rule("ufw:5", tailnet_src.clone(), true),
            rule("ufw:6", foreign.clone(), false),
            preamble.clone(),
        ]);
        let del = |id: &str, rule: &FirewallRuleSpec| FirewallChange::DeleteRule {
            rule_id: id.into(),
            rule: rule.clone(),
        };
        let p = ops();
        assert_eq!(firewall_change_refusal(&del("ufw:1", &web), &st, &p), None);
        assert_eq!(
            firewall_change_refusal(&del("ufw:2", &block), &st, &p),
            None
        );
        for (change, needle) in [
            (del("ufw:3", &ssh), "SSH or tailnet"),
            (del("ufw:4", &tail), "SSH or tailnet"),
            (del("ufw:5", &tailnet_src), "SSH or tailnet"),
            (del("ufw:6", &foreign), "foreign rule"),
            (
                del("nft:5", preamble.spec.as_ref().expect("spec")),
                "protected rule",
            ),
            (del("ufw:9", &web), "no longer exists"),
            (del("ufw:1", &block), "changed since"),
        ] {
            let why = firewall_change_refusal(&change, &st, &p);
            assert!(
                why.as_deref().is_some_and(|w| w.contains(needle)),
                "{change:?}: {why:?}"
            );
        }
    }

    #[test]
    fn default_deny_needs_ssh_and_tailscale_allows_first() {
        let deny = FirewallChange::SetDefaultIncoming {
            policy: FirewallPolicy::Deny,
        };
        let p = ops();
        let why = firewall_change_refusal(&deny, &status(vec![]), &p);
        assert!(why.is_some_and(|w| w.contains("22/tcp")));
        let only_22 = status(vec![rule("ufw:1", spec(Allow, Tcp, Some(22), None), false)]);
        let why = firewall_change_refusal(&deny, &only_22, &p);
        assert!(
            why.is_some_and(|w| w.contains("2222/tcp")),
            "every detected SSH port"
        );
        let no_tail = status(vec![
            rule("ufw:1", spec(Allow, Tcp, Some(22), None), false),
            rule("ufw:2", spec(Limit, Tcp, Some(2222), None), false),
        ]);
        let why = firewall_change_refusal(&deny, &no_tail, &p);
        assert!(why.is_some_and(|w| w.contains("tailscale0")));
        let narrow = status(vec![
            rule(
                "ufw:1",
                spec(Allow, Tcp, Some(22), Some("203.0.113.0/24")),
                false,
            ),
            rule("ufw:2", spec(Allow, Tcp, Some(2222), None), false),
            rule("ufw:3", on("tailscale0", Allow), false),
        ]);
        assert!(
            firewall_change_refusal(&deny, &narrow, &p).is_some(),
            "an SSH allow from one block does not count"
        );
        let ready = status(vec![
            rule("ufw:1", spec(Allow, Tcp, Some(22), None), false),
            rule("ufw:2", spec(Allow, Tcp, Some(2222), None), false),
            rule("ufw:3", on("tailscale0", Allow), false),
        ]);
        assert_eq!(firewall_change_refusal(&deny, &ready, &p), None);
        let reject = FirewallChange::SetDefaultIncoming {
            policy: FirewallPolicy::Reject,
        };
        assert!(firewall_change_refusal(&reject, &status(vec![]), &p).is_some());
        let allow = FirewallChange::SetDefaultIncoming {
            policy: FirewallPolicy::Allow,
        };
        assert_eq!(firewall_change_refusal(&allow, &status(vec![]), &p), None);
    }

    #[test]
    fn default_deny_needs_ssh_from_both_families_and_tailscale_tcp_and_udp() {
        // P3-M5 / G2-L6: an IPv4-only SSH allow ("from 0.0.0.0/0") counted as
        // "anywhere", so default deny locked SSH over IPv6 out; a TCP-only
        // tailscale0 allow left the tailnet's UDP (WireGuard, DNS) dropped.
        let deny = FirewallChange::SetDefaultIncoming { policy: FirewallPolicy::Deny };
        let p = ops();
        let tail = rule("ufw:9", on("tailscale0", Allow), false);
        let ssh_both = |extra: Vec<FirewallRule>| {
            let mut r = vec![
                rule("ufw:1", spec(Allow, Tcp, Some(22), None), false),
                rule("ufw:2", spec(Allow, Tcp, Some(2222), None), false),
            ];
            r.extend(extra);
            status(r)
        };
        // SSH 22 only from 0.0.0.0/0: refused, naming IPv6.
        let v4_only = status(vec![
            rule("ufw:1", spec(Allow, Tcp, Some(22), Some("0.0.0.0/0")), false),
            rule("ufw:2", spec(Allow, Tcp, Some(2222), None), false),
            tail.clone(),
        ]);
        let why = firewall_change_refusal(&deny, &v4_only, &p);
        assert!(why.as_deref().is_some_and(|w| w.contains("22/tcp") && w.contains("IPv6")), "{why:?}");
        // Only from ::/0: refused, naming IPv4.
        let v6_only = status(vec![
            rule("ufw:1", spec(Allow, Tcp, Some(22), Some("::/0")), false),
            rule("ufw:2", spec(Allow, Tcp, Some(2222), None), false),
            tail.clone(),
        ]);
        let why = firewall_change_refusal(&deny, &v6_only, &p);
        assert!(why.as_deref().is_some_and(|w| w.contains("22/tcp") && w.contains("IPv4")), "{why:?}");
        // Both 0.0.0.0/0 and ::/0 (as UFW lists "Anywhere" and "Anywhere (v6)"): fine.
        let split = status(vec![
            rule("ufw:1", spec(Allow, Tcp, Some(22), Some("0.0.0.0/0")), false),
            rule("ufw:2", spec(Allow, Tcp, Some(22), Some("::/0")), false),
            rule("ufw:3", spec(Allow, Tcp, Some(2222), None), false),
            tail.clone(),
        ]);
        assert_eq!(firewall_change_refusal(&deny, &split, &p), None);
        // tailscale0 TCP only: refused, naming UDP.
        let mut tcp_only = on("tailscale0", Allow);
        tcp_only.proto = Tcp;
        let why = firewall_change_refusal(&deny, &ssh_both(vec![rule("ufw:9", tcp_only.clone(), false)]), &p);
        assert!(why.as_deref().is_some_and(|w| w.contains("tailscale0") && w.contains("UDP")), "{why:?}");
        // tailscale0 TCP and UDP as two rules: fine; proto any: fine.
        let mut udp_only = on("tailscale0", Allow);
        udp_only.proto = Udp;
        let both = ssh_both(vec![rule("ufw:9", tcp_only, false), rule("ufw:10", udp_only, false)]);
        assert_eq!(firewall_change_refusal(&deny, &both, &p), None);
        assert_eq!(firewall_change_refusal(&deny, &ssh_both(vec![tail]), &p), None);
        // tailscale0 only from the IPv4 tailnet: IPv6 tailnet traffic would drop.
        let mut v4_tail = on("tailscale0", Allow);
        v4_tail.source = Some(cidr("100.64.0.0/10"));
        let why = firewall_change_refusal(&deny, &ssh_both(vec![rule("ufw:9", v4_tail, false)]), &p);
        assert!(why.as_deref().is_some_and(|w| w.contains("tailscale0")), "{why:?}");
    }

    #[test]
    fn empty_ssh_ports_fall_back_to_22() {
        let mut st = status(vec![]);
        st.ssh_ports.clear();
        let why = firewall_change_refusal(&add(spec(Deny, Tcp, Some(22), None)), &st, &ops());
        assert!(why.is_some_and(|w| w.contains("22")));
    }

    #[test]
    fn outcomes_map_to_audit_statuses() {
        use FirewallChangeOutcome::*;
        assert_eq!(Confirmed.status(), ActionStatus::Succeeded);
        for o in [
            RolledBackTimeout,
            RolledBackByOperator,
            RolledBackHubLost,
            RolledBackAgentRestart,
            RolledBackBySweeper,
        ] {
            assert_eq!(o.status(), ActionStatus::RolledBack, "{o:?}");
        }
        assert_eq!(ApplyFailed.status(), ActionStatus::Failed);
        assert_eq!(RollbackFailed.status(), ActionStatus::Failed);
        assert_eq!(
            serde_json::to_string(&RolledBackTimeout).expect("ser"),
            r#""rolled_back_timeout""#
        );
    }

    #[test]
    fn change_wire_shapes() {
        let c = add(spec(Allow, Tcp, Some(443), None));
        assert_eq!(
            serde_json::to_string(&c).expect("ser"),
            r#"{"op":"AddRule","rule":{"action":"allow","proto":"tcp","port":{"start":443,"end":443},"source":null,"interface":null}}"#
        );
        let d = FirewallChange::SetDefaultIncoming {
            policy: FirewallPolicy::Deny,
        };
        assert_eq!(
            serde_json::to_string(&d).expect("ser"),
            r#"{"op":"SetDefaultIncoming","policy":"deny"}"#
        );
        assert_eq!(c.label(), "add-rule");
        assert_eq!(d.label(), "default-incoming");
        let unavailable = FirewallStatus::unavailable(ModuleState::Unavailable, "no ufw or nft");
        assert_eq!(unavailable.backend, FirewallBackend::None);
        assert_eq!(unavailable.ssh_ports, vec![22]);
        assert!(!unavailable.active);
    }
}
