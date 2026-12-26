//! systemd units (system and user scope): validated unit names, unit rows,
//! actions and the protected-unit guardrail shared by agent, hub and UI.

use std::fmt;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::capabilities::ModuleState;

/// systemd's `UNIT_NAME_MAX` is 256 including the NUL, so 255 characters.
pub const UNIT_NAME_MAX_LEN: usize = 255;

/// Unit type suffixes systemd knows. A [`UnitName`] must end in one of them.
pub const UNIT_TYPE_SUFFIXES: &[&str] = &[
    ".service",
    ".socket",
    ".target",
    ".timer",
    ".mount",
    ".automount",
    ".swap",
    ".path",
    ".slice",
    ".scope",
    ".device",
];

/// Unit stems (name without the type suffix, or the template before `@`) that
/// may never be stopped or restarted remotely: remote access, the bus the agent
/// talks to, networking, and Crabeye itself. Compared case-insensitively.
pub const PROTECTED_UNIT_STEMS: &[&str] = &[
    "sshd",
    "ssh",
    "tailscaled",
    "crabeye-agent",
    "crabeye-hub",
    "crabeye",
    "dbus",
    "dbus-broker",
    "init",
    "networkmanager",
    "networking",
];

/// Unit name prefixes that are protected (`systemd-journald.service`,
/// `user@1000.service` which hosts a user's bus and manager, and every
/// `crabeye-*` unit, like `crabeye-*` containers).
pub const PROTECTED_UNIT_PREFIXES: &[&str] = &[
    "systemd-",
    "user@",
    "user-runtime-dir@",
    "crabeye-",
    "crabeye_",
];

/// Container runtime unit stems, protected for stop/restart like
/// [`PROTECTED_UNIT_STEMS`] (R3-M1): stopping the runtime stops every
/// container, the protected `crabeye-*` and `crabeye.protected=true` ones
/// included (Docker's `live-restore` is off by default), and the agent's own
/// Docker view goes with it. Start and Reload stay allowed.
///
/// - `docker`: `docker.service` and `docker.socket` from Docker CE, Debian's
///   and Ubuntu's `docker.io`, Fedora's `moby-engine`, Arch and NixOS
///   (`docker.service` `Requires=docker.socket`, so a socket stop cascades),
///   and rootless Docker's user unit of the same name.
/// - `containerd`: `containerd.service` (runs every container's shim).
/// - `snap.docker.dockerd`: the snap's `snap.docker.dockerd.service` (the snap
///   installs no `docker.service` alias).
/// - `docker-desktop`: Docker Desktop for Linux's user unit (its VM holds
///   every container).
/// - `podman`, `podman-restart`: the Docker-compatible API socket/service the
///   agent can be pointed at, and the unit whose stop stops containers that
///   have a restart policy.
///
/// Compared case-insensitively to the stem and the template base, like
/// [`PROTECTED_UNIT_STEMS`]; a unit whose stop cascades to one of these
/// (`RequiredBy=`, `BoundBy=`, ...) is refused by the agent's bus-side walk.
pub const CONTAINER_RUNTIME_UNIT_STEMS: &[&str] = &[
    "docker",
    "containerd",
    "snap.docker.dockerd",
    "docker-desktop",
    "podman",
    "podman-restart",
];

/// Why a name was rejected by [`UnitName::parse`], [`crate::ContainerId::parse`]
/// or [`crate::ComposeProjectName::parse`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NameError {
    Empty,
    TooLong { len: usize, max: usize },
    /// A leading `-` could be read as a command-line option.
    LeadingDash,
    InvalidChar(char),
    /// A unit name must end in a known type suffix and have a non-empty stem.
    MissingUnitType,
    /// A container id must be exactly 64 lowercase hex characters.
    BadContainerId,
    /// A compose project name must start with a letter or digit.
    BadProjectStart,
    /// A container name must start with a letter or digit.
    BadContainerName,
}

impl fmt::Display for NameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NameError::Empty => write!(f, "name is empty"),
            NameError::TooLong { len, max } => {
                write!(f, "name is {len} characters, longer than {max}")
            }
            NameError::LeadingDash => write!(f, "name must not start with '-'"),
            NameError::InvalidChar(c) => write!(f, "name contains the character {c:?}"),
            NameError::MissingUnitType => {
                write!(f, "unit name needs a stem and a type suffix such as .service")
            }
            NameError::BadContainerId => {
                write!(f, "container id must be 64 lowercase hex characters")
            }
            NameError::BadProjectStart => {
                write!(f, "compose project name must start with a letter or digit")
            }
            NameError::BadContainerName => {
                write!(f, "container name must start with a letter or digit")
            }
        }
    }
}

impl std::error::Error for NameError {}

/// A unit name proven to match `^[a-zA-Z0-9@_.:-]+$`, at most
/// [`UNIT_NAME_MAX_LEN`] characters, no leading `-`, ending in a known unit
/// type. Safe to pass as one `journalctl` argument or a D-Bus string.
/// Deserialization validates, so an invalid name can never reach a handler.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, TS)]
#[serde(try_from = "String", into = "String")]
#[ts(export)]
pub struct UnitName(String);

impl UnitName {
    pub fn parse(name: &str) -> Result<Self, NameError> {
        if name.is_empty() {
            return Err(NameError::Empty);
        }
        if name.len() > UNIT_NAME_MAX_LEN {
            return Err(NameError::TooLong {
                len: name.len(),
                max: UNIT_NAME_MAX_LEN,
            });
        }
        if name.starts_with('-') {
            return Err(NameError::LeadingDash);
        }
        if let Some(c) = name.chars().find(|c| !is_unit_char(*c)) {
            return Err(NameError::InvalidChar(c));
        }
        let typed = UNIT_TYPE_SUFFIXES
            .iter()
            .any(|suffix| name.len() > suffix.len() && name.ends_with(suffix));
        if !typed {
            return Err(NameError::MissingUnitType);
        }
        Ok(Self(name.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Name without the type suffix (`sshd@1.service` -> `sshd@1`).
    pub fn stem(&self) -> &str {
        // Every type suffix holds exactly one '.', and parse() proved one is present.
        self.0.rsplit_once('.').map_or(self.0.as_str(), |(stem, _)| stem)
    }

    /// Template base for instances (`getty@tty1.service` -> `getty`), else the stem.
    pub fn template_base(&self) -> &str {
        let stem = self.stem();
        stem.split_once('@').map_or(stem, |(base, _)| base)
    }
}

/// `[a-zA-Z0-9@_.:-]`.
fn is_unit_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '@' | '_' | '.' | ':' | '-')
}

impl TryFrom<String> for UnitName {
    type Error = NameError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        UnitName::parse(&value)
    }
}

impl From<UnitName> for String {
    fn from(value: UnitName) -> Self {
        value.0
    }
}

impl fmt::Display for UnitName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Which systemd manager a unit belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(tag = "kind")]
#[ts(export)]
pub enum UnitScope {
    /// PID 1's manager on `/run/dbus/system_bus_socket`.
    System,
    /// A user manager on that user's session bus (`/run/user/<uid>/bus`).
    User { uid: u32 },
}

impl fmt::Display for UnitScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UnitScope::System => write!(f, "system"),
            UnitScope::User { uid } => write!(f, "user:{uid}"),
        }
    }
}

/// A unit in a scope: the identity of every unit action, log stream and row.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct UnitRef {
    pub scope: UnitScope,
    pub name: UnitName,
}

impl fmt::Display for UnitRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.scope, self.name)
    }
}

/// `ActiveState` of a unit (`org.freedesktop.systemd1.Unit`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "lowercase")]
#[ts(export)]
pub enum UnitActiveState {
    Active,
    Reloading,
    Inactive,
    Failed,
    Activating,
    Deactivating,
    Maintenance,
    Refreshing,
    /// Any state a newer systemd adds.
    #[serde(other)]
    Unknown,
}

/// One unit row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct SystemdUnitInfo {
    pub scope: UnitScope,
    pub name: UnitName,
    pub description: String,
    /// `LoadState`: `loaded`, `not-found`, `masked`, ...
    pub load_state: String,
    pub active_state: UnitActiveState,
    /// `SubState`: `running`, `exited`, `dead`, ...
    pub sub_state: String,
    /// `UnitFileState`: `enabled`, `disabled`, `static`, ... when known.
    pub unit_file_state: Option<String>,
    /// `MainPID` of a service (0 on the bus becomes `None`). Deep-links to Processes.
    pub main_pid: Option<u32>,
    /// `ActiveEnterTimestamp` in Unix ms (0 on the bus becomes `None`).
    pub active_enter_unix_ms: Option<i64>,
    /// Set when Stop/Restart (or, for a power/run-state unit, every verb) are
    /// refused for this unit by name; the text says why. Advisory for the UI:
    /// the agent re-checks at dispatch time.
    pub protected_reason: Option<String>,
    /// Verbs refused for this unit by name (protected stop/restart, and every
    /// verb on a power/run-state unit). Advisory like `protected_reason`; a
    /// row from an older agent decodes with an empty list.
    #[serde(default)]
    pub blocked_actions: Vec<SystemdUnitAction>,
}

/// Reachability of one scope's bus, reported in every unit snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct SystemdScopeStatus {
    pub scope: UnitScope,
    /// Available: bus answered. Restricted: socket present but EACCES or
    /// AccessDenied. Unavailable: no socket or no systemd on the bus.
    pub state: ModuleState,
    pub detail: Option<String>,
}

/// Most units in one snapshot (the rest are counted in `truncated`).
pub const MAX_UNITS_PER_SNAPSHOT: usize = 2000;

/// Full unit list for every probed scope (sent on subscribe and after changes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct SystemdUnitsSnapshot {
    pub ts_unix_ms: i64,
    pub scopes: Vec<SystemdScopeStatus>,
    pub units: Vec<SystemdUnitInfo>,
    /// Units left out because their names fail [`UnitName`] validation
    /// (for example `\x2d`-escaped device units).
    pub skipped_invalid_names: u32,
    /// Units left out past [`MAX_UNITS_PER_SNAPSHOT`].
    pub truncated: u32,
}

/// Lifecycle verbs on a unit (D-Bus `StartUnit`/`StopUnit`/`RestartUnit`/`ReloadUnit`, mode `replace`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "lowercase")]
#[ts(export)]
pub enum SystemdUnitAction {
    Start,
    Stop,
    Restart,
    Reload,
}

impl SystemdUnitAction {
    pub fn as_str(self) -> &'static str {
        match self {
            SystemdUnitAction::Start => "start",
            SystemdUnitAction::Stop => "stop",
            SystemdUnitAction::Restart => "restart",
            SystemdUnitAction::Reload => "reload",
        }
    }

    /// Stop and Restart take a unit down; they are refused on protected units.
    pub fn is_disruptive(self) -> bool {
        matches!(self, SystemdUnitAction::Stop | SystemdUnitAction::Restart)
    }
}

/// Unit types the agent will ever start, stop, restart or reload. Everything
/// else (`.target`, `.slice`, `.scope`, `.mount`, `.swap`, `.device`, `.path`,
/// `.automount`) is refused for every verb: a slice stop cascades to every
/// unit in it, a target start can isolate or power off the machine, a mount
/// stop takes a filesystem away. Fail closed: a type not listed is refused.
pub const ACTIONABLE_UNIT_TYPES: &[&str] = &[".service", ".socket", ".timer"];

/// Unit stems (any type) that change the machine's power or run state when
/// started (and that no stop/restart should ever touch): `poweroff.target`,
/// `rescue.service`, `exit.target` (a user manager's poweroff), `umount.target`
/// (unmounts everything), ... Refused for EVERY verb, and refused when a unit
/// would pull one in (`Requires=`, `Wants=`, `OnFailure=`, ...). Compared
/// case-insensitively to the stem and the template base.
pub const POWER_STATE_UNIT_STEMS: &[&str] = &[
    "poweroff",
    "reboot",
    "halt",
    "kexec",
    "shutdown",
    "soft-reboot",
    "exit",
    "final",
    "umount",
    "rescue",
    "emergency",
    "ctrl-alt-del",
    "sleep",
    "suspend",
    "hibernate",
    "hybrid-sleep",
    "suspend-then-hibernate",
    "system-update",
    "initrd-switch-root",
];

/// Unit name prefixes refused for EVERY verb, like [`POWER_STATE_UNIT_STEMS`]:
/// the services behind the power targets (`systemd-poweroff.service`,
/// `systemd-reboot.service`, `systemd-suspend-then-hibernate.service`,
/// `systemd-exit.service`, ...) and the initrd units. Case-insensitive.
pub const POWER_STATE_UNIT_PREFIXES: &[&str] = &[
    "systemd-poweroff",
    "systemd-reboot",
    "systemd-halt",
    "systemd-kexec",
    "systemd-suspend",
    "systemd-hibernate",
    "systemd-hybrid-sleep",
    "systemd-soft-reboot",
    "systemd-exit",
    "systemd-sleep",
    "initrd-",
];

/// `(stem, template base)` of a raw unit name, lowercase. Works on names from
/// the bus that may not pass [`UnitName::parse`] (escaped `\x2d` names).
fn raw_stem_and_base(name: &str) -> (String, String) {
    let lower = name.to_ascii_lowercase();
    let stem = lower
        .rsplit_once('.')
        .map_or(lower.as_str(), |(stem, _)| stem)
        .to_string();
    let base = stem
        .split_once('@')
        .map_or(stem.as_str(), |(base, _)| base)
        .to_string();
    (stem, base)
}

/// True when `name` (raw, from a request or the bus) ends in one of
/// [`ACTIONABLE_UNIT_TYPES`] after a non-empty stem. Case-sensitive like
/// systemd: `nginx.SERVICE` is not a service.
pub fn is_actionable_unit_type(name: &str) -> bool {
    ACTIONABLE_UNIT_TYPES
        .iter()
        .any(|t| name.len() > t.len() && name.ends_with(t))
}

/// Why `name` (raw) changes the machine's power or run state, or `None`.
pub fn power_state_reason(name: &str) -> Option<String> {
    let full = name.to_ascii_lowercase();
    if let Some(p) = POWER_STATE_UNIT_PREFIXES
        .iter()
        .find(|p| full.starts_with(*p))
    {
        return Some(format!(
            "power/run-state unit: names starting with '{p}' power off, reboot, suspend or switch the machine"
        ));
    }
    let (stem, base) = raw_stem_and_base(name);
    POWER_STATE_UNIT_STEMS
        .iter()
        .find(|s| stem == **s || base == **s)
        .map(|s| {
            format!(
                "power/run-state unit: '{s}' powers off, reboots, suspends or switches the machine's run state"
            )
        })
}

/// [`unit_protection_reason`] on a raw name (an alias or dependency read from
/// the bus, which may not pass [`UnitName::parse`]).
pub fn name_protection_reason(name: &str, extra: &[String]) -> Option<String> {
    let full = name.to_ascii_lowercase();
    if let Some(prefix) = PROTECTED_UNIT_PREFIXES
        .iter()
        .find(|p| full.starts_with(*p))
    {
        let owner = if prefix.starts_with("crabeye") {
            "belong to Crabeye"
        } else {
            "belong to systemd itself or a user's session"
        };
        return Some(format!(
            "protected unit: names starting with '{prefix}' {owner}"
        ));
    }
    let (stem, base) = raw_stem_and_base(name);
    if let Some(s) = PROTECTED_UNIT_STEMS
        .iter()
        .find(|s| stem == **s || base == **s)
    {
        return Some(format!(
            "protected unit: '{s}' keeps remote access, the system bus, networking or Crabeye running"
        ));
    }
    if let Some(s) = CONTAINER_RUNTIME_UNIT_STEMS
        .iter()
        .find(|s| stem == **s || base == **s)
    {
        return Some(format!(
            "protected unit: '{s}' is a container runtime; stopping it stops every container, \
             protected ones included"
        ));
    }
    extra
        .iter()
        .map(|e| e.trim().to_ascii_lowercase())
        .find(|e| !e.is_empty() && (full == *e || stem == *e || base == *e))
        .map(|e| format!("protected unit: '{e}' is in this agent's extra_protected_units"))
}

/// Why `name` is protected, or `None`. `extra` is the agent's configured
/// blocklist (full unit names or stems). Matching is case-insensitive and
/// fails closed: stems, template bases and prefixes all count.
pub fn unit_protection_reason(name: &UnitName, extra: &[String]) -> Option<String> {
    name_protection_reason(name.as_str(), extra)
}

/// True when `name` is protected by the built-in list.
pub fn is_protected_unit(name: &UnitName) -> bool {
    unit_protection_reason(name, &[]).is_some()
}

/// The name-only verdict for `action` on a raw unit name (the request, or an
/// `Id`/alias the bus resolved it to): `Some(reason)` means refuse.
///
/// 1. Only [`ACTIONABLE_UNIT_TYPES`] are acted on, for every verb.
/// 2. Power/run-state units are refused for every verb.
/// 3. Protected units are refused for Stop and Restart (Start and Reload of
///    `sshd` stay allowed: bringing it back is the point).
///
/// This is the first layer. The agent then resolves the unit on the bus and
/// checks its `Id`, every alias in `Names` and what the job would pull in or
/// take down (see `crabeye-agent` `systemd::guard`).
pub fn name_action_refusal(
    name: &str,
    action: SystemdUnitAction,
    extra: &[String],
) -> Option<String> {
    let verb = action.as_str();
    if !is_actionable_unit_type(name) {
        return Some(format!(
            "{verb} refused for {name}: only .service, .socket and .timer units can be acted on \
             (a slice, target, scope or mount can take down or switch many units at once)"
        ));
    }
    if let Some(reason) = power_state_reason(name) {
        return Some(format!("{verb} refused for {name}: {reason}"));
    }
    if action.is_disruptive() {
        if let Some(reason) = name_protection_reason(name, extra) {
            return Some(format!("{verb} refused for {name}: {reason}"));
        }
    }
    None
}

/// The guardrail verdict for one unit action by name: `Some(reason)` means refuse.
pub fn unit_action_refusal(
    name: &UnitName,
    action: SystemdUnitAction,
    extra: &[String],
) -> Option<String> {
    name_action_refusal(name.as_str(), action, extra)
}

/// Every verb, in UI order.
pub const ALL_UNIT_ACTIONS: [SystemdUnitAction; 4] = [
    SystemdUnitAction::Start,
    SystemdUnitAction::Stop,
    SystemdUnitAction::Restart,
    SystemdUnitAction::Reload,
];

/// The verbs [`unit_action_refusal`] refuses for `name` (advisory for the UI
/// in [`SystemdUnitInfo::blocked_actions`]; the agent re-checks at dispatch).
pub fn blocked_unit_actions(name: &UnitName, extra: &[String]) -> Vec<SystemdUnitAction> {
    ALL_UNIT_ACTIONS
        .into_iter()
        .filter(|a| unit_action_refusal(name, *a, extra).is_some())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unit(s: &str) -> UnitName {
        UnitName::parse(s).unwrap_or_else(|e| panic!("{s:?} should be valid: {e}"))
    }

    // ---- UnitName validation ---------------------------------------------

    #[test]
    fn accepts_ordinary_and_template_names() {
        for ok in [
            "nginx.service",
            "getty@tty1.service",
            "foo@.service",
            "orca.service",
            "docker.socket",
            "backup.timer",
            "multi-user.target",
            "home.mount",
            "dev-sda1.device",
            "systemd-fsck-root.service",
            "a:b_c.d-e.service",
            "X.slice",
        ] {
            assert_eq!(unit(ok).as_str(), ok);
        }
    }

    #[test]
    fn rejects_empty() {
        assert_eq!(UnitName::parse(""), Err(NameError::Empty));
    }

    #[test]
    fn rejects_leading_dash() {
        assert_eq!(UnitName::parse("-.mount"), Err(NameError::LeadingDash));
        assert_eq!(UnitName::parse("-.slice"), Err(NameError::LeadingDash));
        assert_eq!(UnitName::parse("--help"), Err(NameError::LeadingDash));
        assert_eq!(
            UnitName::parse("-n9999.service"),
            Err(NameError::LeadingDash)
        );
    }

    #[test]
    fn rejects_shell_metacharacters_and_whitespace() {
        for (bad, c) in [
            ("a;b.service", ';'),
            ("a b.service", ' '),
            ("$(id).service", '$'),
            ("`id`.service", '`'),
            ("a|b.service", '|'),
            ("a&b.service", '&'),
            ("a>b.service", '>'),
            ("a*.service", '*'),
            ("a?.service", '?'),
            ("a[1].service", '['),
            ("a/b.service", '/'),
            ("a\\x2db.service", '\\'),
            ("a\nb.service", '\n'),
            ("a\0b.service", '\0'),
            ("a'b.service", '\''),
            ("a\"b.service", '"'),
            ("ünit.service", 'ü'),
        ] {
            assert_eq!(UnitName::parse(bad), Err(NameError::InvalidChar(c)), "{bad:?}");
        }
    }

    #[test]
    fn rejects_too_long_and_accepts_the_maximum() {
        let stem = "a".repeat(UNIT_NAME_MAX_LEN - ".service".len());
        let max = format!("{stem}.service");
        assert_eq!(max.len(), UNIT_NAME_MAX_LEN);
        assert!(UnitName::parse(&max).is_ok());
        let over = format!("a{max}");
        assert_eq!(
            UnitName::parse(&over),
            Err(NameError::TooLong {
                len: UNIT_NAME_MAX_LEN + 1,
                max: UNIT_NAME_MAX_LEN
            })
        );
    }

    #[test]
    fn rejects_missing_or_unknown_type_suffix() {
        for bad in ["sshd", ".service", "nginx.", "nginx.exe", "nginx.Service"] {
            assert_eq!(
                UnitName::parse(bad),
                Err(NameError::MissingUnitType),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn stem_and_template_base() {
        assert_eq!(unit("sshd.service").stem(), "sshd");
        assert_eq!(unit("sshd.service").template_base(), "sshd");
        assert_eq!(unit("getty@tty1.service").stem(), "getty@tty1");
        assert_eq!(unit("getty@tty1.service").template_base(), "getty");
        assert_eq!(unit("foo@.service").template_base(), "foo");
        assert_eq!(unit("a.b.timer").stem(), "a.b");
    }

    #[test]
    fn deserialization_validates() {
        let ok: UnitName = serde_json::from_str(r#""nginx.service""#).expect("valid");
        assert_eq!(ok.as_str(), "nginx.service");
        assert!(serde_json::from_str::<UnitName>(r#""rm -rf.service""#).is_err());
        assert!(serde_json::from_str::<UnitName>(r#""-x.service""#).is_err());
        assert!(serde_json::from_str::<UnitName>(r#""""#).is_err());
        assert_eq!(serde_json::to_string(&ok).expect("ser"), r#""nginx.service""#);
    }

    // ---- Protection ------------------------------------------------------

    #[test]
    fn spec_protected_units() {
        for name in [
            "sshd.service",
            "ssh.service",
            "tailscaled.service",
            "crabeye-agent.service",
            "crabeye-hub.service",
            "dbus.service",
        ] {
            assert!(is_protected_unit(&unit(name)), "{name}");
        }
    }

    #[test]
    fn systemd_prefix_is_protected() {
        for name in [
            "systemd-journald.service",
            "systemd-logind.service",
            "systemd-networkd.service",
            "systemd-resolved.service",
            "systemd-udevd.socket",
        ] {
            assert!(is_protected_unit(&unit(name)), "{name}");
        }
        // Only a prefix: a unit merely containing "systemd" is not protected.
        assert!(!is_protected_unit(&unit("my-systemd-helper.service")));
    }

    #[test]
    fn protection_covers_sockets_instances_and_case() {
        for name in [
            "ssh.socket",
            "sshd.socket",
            "sshd@0-10.0.0.1:22-10.0.0.2:5000.service",
            "dbus.socket",
            "dbus-broker.service",
            "SSHD.service",
            "NetworkManager.service",
            "user@1000.service",
            "init.scope",
        ] {
            assert!(is_protected_unit(&unit(name)), "{name}");
        }
    }

    #[test]
    fn ordinary_units_are_not_protected() {
        for name in [
            "nginx.service",
            "orca.service",
            // Round 3 (R3-M1): docker.service is no longer ordinary; the
            // container runtime units are protected (see the test below).
            "sshd-keygen-helper.service",
            "postgresql@16-main.service",
            "crabeyes.service",
        ] {
            assert!(!is_protected_unit(&unit(name)), "{name}");
        }
    }

    #[test]
    fn container_runtime_units_are_protected_for_stop_and_restart() {
        // R3-M1: stopping the runtime stops every container, the protected
        // `crabeye-*` / `crabeye.protected=true` ones included; docker.socket
        // takes docker.service down with it (Requires=docker.socket).
        for name in [
            "docker.service",
            "docker.socket",
            "containerd.service",
            "DOCKER.service",
            "snap.docker.dockerd.service",
            "docker-desktop.service",
            "podman.service",
            "podman.socket",
            "podman-restart.service",
        ] {
            let n = unit(name);
            for a in [SystemdUnitAction::Stop, SystemdUnitAction::Restart] {
                let r = unit_action_refusal(&n, a, &[])
                    .unwrap_or_else(|| panic!("{} of {name} must be refused", a.as_str()));
                assert!(r.contains("protected unit"), "{r}");
                assert!(r.contains("container runtime"), "{name}: {r}");
            }
            // Bringing the runtime (back) up stays allowed, and so does a reload.
            assert!(unit_action_refusal(&n, SystemdUnitAction::Start, &[]).is_none(), "{name}");
            assert!(unit_action_refusal(&n, SystemdUnitAction::Reload, &[]).is_none(), "{name}");
            assert_eq!(
                blocked_unit_actions(&n, &[]),
                vec![SystemdUnitAction::Stop, SystemdUnitAction::Restart],
                "{name}"
            );
        }
        // Raw names from the bus (aliases, reverse dependencies) count too.
        assert!(name_protection_reason("docker.service", &[]).is_some());
        assert!(name_protection_reason("containerd.service", &[]).is_some());
        // Lookalikes stay ordinary.
        for name in [
            "dockerize.service",
            "docker-compose@blog.service",
            "my-docker-backup.service",
            "containerd-exporter.service",
            "podman-auto-update.timer",
        ] {
            assert!(!is_protected_unit(&unit(name)), "{name}");
        }
    }

    #[test]
    fn every_crabeye_unit_is_protected() {
        // Q4 (decided): every `crabeye-*` unit is protected, like `crabeye-*` containers.
        for name in [
            "crabeye-demo-worker.service",
            "crabeye-agent.socket",
            "crabeye_backup.timer",
            "Crabeye-Hub.service",
            "crabeye.service",
        ] {
            assert!(is_protected_unit(&unit(name)), "{name}");
        }
        let r = unit_protection_reason(&unit("crabeye-demo-worker.service"), &[]).expect("protected");
        assert!(r.contains("Crabeye"), "{r}");
        assert!(!r.contains("user's session"), "reason names the right rule: {r}");
    }

    #[test]
    fn reason_names_the_rule() {
        let r = unit_protection_reason(&unit("sshd.service"), &[]).expect("protected");
        assert!(r.contains("sshd"), "{r}");
        let r = unit_protection_reason(&unit("systemd-logind.service"), &[]).expect("protected");
        assert!(r.contains("systemd-"), "{r}");
    }

    #[test]
    fn extra_blocklist_by_full_name_or_stem() {
        let extra = vec!["orca.service".to_string(), "Postgres".to_string()];
        assert!(unit_protection_reason(&unit("orca.service"), &extra).is_some());
        assert!(unit_protection_reason(&unit("postgres.service"), &extra).is_some());
        assert!(unit_protection_reason(&unit("postgres.socket"), &extra).is_some());
        assert!(unit_protection_reason(&unit("nginx.service"), &extra).is_none());
    }

    #[test]
    fn stop_and_restart_are_refused_on_protected_units() {
        let sshd = unit("sshd.service");
        assert!(unit_action_refusal(&sshd, SystemdUnitAction::Stop, &[]).is_some());
        assert!(unit_action_refusal(&sshd, SystemdUnitAction::Restart, &[]).is_some());
        // Bringing a protected unit (back) up is allowed.
        assert!(unit_action_refusal(&sshd, SystemdUnitAction::Start, &[]).is_none());
        assert!(unit_action_refusal(&sshd, SystemdUnitAction::Reload, &[]).is_none());
        let jd = unit("systemd-journald.service");
        assert!(unit_action_refusal(&jd, SystemdUnitAction::Restart, &[]).is_some());
        let nginx = unit("nginx.service");
        for a in [
            SystemdUnitAction::Start,
            SystemdUnitAction::Stop,
            SystemdUnitAction::Restart,
            SystemdUnitAction::Reload,
        ] {
            assert!(unit_action_refusal(&nginx, a, &[]).is_none());
        }
    }

    // ---- Hardening (round 1, G2-B1) ----------------------------------------

    const VERBS: [SystemdUnitAction; 4] = ALL_UNIT_ACTIONS;

    #[test]
    fn only_services_sockets_and_timers_are_actionable() {
        for name in [
            "system.slice",
            "user.slice",
            "user-1000.slice",
            "machine.slice",
            "poweroff.target",
            "reboot.target",
            "halt.target",
            "shutdown.target",
            "multi-user.target",
            "graphical.target",
            "network.target",
            "home.mount",
            "boot-efi.automount",
            "init.scope",
            "session-3.scope",
            "dev-sda1.device",
            "swapfile.swap",
            "cups.path",
        ] {
            for a in VERBS {
                let r = unit_action_refusal(&unit(name), a, &[])
                    .unwrap_or_else(|| panic!("{} of {name} must be refused", a.as_str()));
                assert!(r.contains("only .service, .socket and .timer"), "{r}");
            }
            assert_eq!(blocked_unit_actions(&unit(name), &[]), VERBS.to_vec(), "{name}");
        }
        for name in ["nginx.service", "docker.socket", "backup.timer"] {
            assert!(is_actionable_unit_type(name), "{name}");
        }
        // Raw names from the bus: the suffix is case-sensitive, like systemd.
        assert!(!is_actionable_unit_type("nginx.SERVICE"));
        assert!(!is_actionable_unit_type(".service"));
        assert!(!is_actionable_unit_type("nginx"));
    }

    #[test]
    fn power_and_run_state_units_are_refused_for_every_verb() {
        for name in [
            "systemd-poweroff.service",
            "systemd-reboot.service",
            "systemd-halt.service",
            "systemd-kexec.service",
            "systemd-suspend.service",
            "systemd-hibernate.service",
            "systemd-hybrid-sleep.service",
            "systemd-suspend-then-hibernate.service",
            "systemd-soft-reboot.service",
            "systemd-exit.service",
            "Systemd-Reboot.service",
            "rescue.service",
            "emergency.service",
            "initrd-switch-root.service",
            "initrd-cleanup.service",
            "reboot.socket",
            "poweroff@now.service",
        ] {
            for a in VERBS {
                let r = unit_action_refusal(&unit(name), a, &[])
                    .unwrap_or_else(|| panic!("{} of {name} must be refused", a.as_str()));
                assert!(r.contains("power/run-state"), "{name}: {r}");
            }
            assert!(power_state_reason(name).is_some(), "{name}");
        }
        // Lookalikes that are ordinary units.
        for name in [
            "rebooter.service",
            "exit-node.service",
            "sleepy.service",
            "halter.timer",
            "my-shutdown-hook.service",
            "nginx.service",
        ] {
            assert!(power_state_reason(name).is_none(), "{name}");
            assert!(unit_action_refusal(&unit(name), SystemdUnitAction::Start, &[]).is_none());
        }
        // Power targets by name too (they are also not actionable types).
        for name in ["poweroff.target", "exit.target", "umount.target", "kexec.target"] {
            assert!(power_state_reason(name).is_some(), "{name}");
        }
    }

    #[test]
    fn raw_bus_names_are_checked_like_unit_names() {
        // Aliases and dependencies read from the bus may not pass UnitName.
        let alias = "systemd-fsck@dev-disk-by\\x2duuid-1.service";
        assert!(name_protection_reason(alias, &[]).is_some());
        assert!(name_action_refusal(alias, SystemdUnitAction::Stop, &[]).is_some());
        assert!(name_protection_reason("SSHD.service", &[]).is_some());
        assert!(name_protection_reason("sshd@x.socket", &[]).is_some());
        assert!(name_protection_reason("dbus-org.freedesktop.resolve1.service", &[]).is_none());
        let extra = vec!["orca".to_string()];
        assert!(name_protection_reason("orca@2.service", &extra).is_some());
        assert_eq!(
            name_action_refusal("nginx.service", SystemdUnitAction::Restart, &[]),
            None
        );
    }

    #[test]
    fn blocked_actions_per_unit() {
        use SystemdUnitAction::*;
        assert_eq!(blocked_unit_actions(&unit("sshd.service"), &[]), vec![Stop, Restart]);
        assert_eq!(blocked_unit_actions(&unit("nginx.service"), &[]), vec![]);
        assert_eq!(
            blocked_unit_actions(&unit("systemd-reboot.service"), &[]),
            vec![Start, Stop, Restart, Reload]
        );
        assert_eq!(
            blocked_unit_actions(&unit("orca.service"), &["orca.service".to_string()]),
            vec![Stop, Restart]
        );
        // Older agents send no list: it decodes empty.
        let row = r#"{"scope":{"kind":"System"},"name":"a.service","description":"",
            "load_state":"loaded","active_state":"active","sub_state":"running",
            "unit_file_state":null,"main_pid":null,"active_enter_unix_ms":null,
            "protected_reason":null}"#;
        let info: SystemdUnitInfo = serde_json::from_str(row).expect("old row");
        assert!(info.blocked_actions.is_empty());
    }

    #[test]
    fn action_labels_and_disruption() {
        assert_eq!(SystemdUnitAction::Start.as_str(), "start");
        assert_eq!(SystemdUnitAction::Stop.as_str(), "stop");
        assert_eq!(SystemdUnitAction::Restart.as_str(), "restart");
        assert_eq!(SystemdUnitAction::Reload.as_str(), "reload");
        assert!(SystemdUnitAction::Stop.is_disruptive());
        assert!(SystemdUnitAction::Restart.is_disruptive());
        assert!(!SystemdUnitAction::Start.is_disruptive());
        assert!(!SystemdUnitAction::Reload.is_disruptive());
        assert_eq!(
            serde_json::to_string(&SystemdUnitAction::Restart).expect("ser"),
            r#""restart""#
        );
    }

    // ---- Wire shapes -----------------------------------------------------

    #[test]
    fn scope_wire_shape() {
        assert_eq!(
            serde_json::to_string(&UnitScope::System).expect("ser"),
            r#"{"kind":"System"}"#
        );
        assert_eq!(
            serde_json::to_string(&UnitScope::User { uid: 1000 }).expect("ser"),
            r#"{"kind":"User","uid":1000}"#
        );
        assert_eq!(UnitScope::User { uid: 1000 }.to_string(), "user:1000");
    }

    #[test]
    fn unknown_active_state_does_not_break_decoding() {
        let s: UnitActiveState = serde_json::from_str(r#""hibernating""#).expect("decode");
        assert_eq!(s, UnitActiveState::Unknown);
        let s: UnitActiveState = serde_json::from_str(r#""failed""#).expect("decode");
        assert_eq!(s, UnitActiveState::Failed);
    }

    #[test]
    fn unit_snapshot_round_trip() {
        let snap = SystemdUnitsSnapshot {
            ts_unix_ms: 1,
            scopes: vec![
                SystemdScopeStatus {
                    scope: UnitScope::System,
                    state: ModuleState::Available,
                    detail: None,
                },
                SystemdScopeStatus {
                    scope: UnitScope::User { uid: 1000 },
                    state: ModuleState::Restricted,
                    detail: Some("EACCES on /run/user/1000/bus".into()),
                },
            ],
            units: vec![SystemdUnitInfo {
                scope: UnitScope::User { uid: 1000 },
                name: unit("orca.service"),
                description: "Orca".into(),
                load_state: "loaded".into(),
                active_state: UnitActiveState::Active,
                sub_state: "running".into(),
                unit_file_state: Some("enabled".into()),
                main_pid: Some(4242),
                active_enter_unix_ms: Some(1_766_620_800_000),
                protected_reason: None,
                blocked_actions: vec![],
            }],
            skipped_invalid_names: 3,
            truncated: 0,
        };
        let text = serde_json::to_string(&snap).expect("ser");
        let back: SystemdUnitsSnapshot = serde_json::from_str(&text).expect("de");
        assert_eq!(back, snap);
    }
}
