//! Docker containers and Compose stacks: validated ids, container rows,
//! actions, stats and the protected-container guardrail.

use std::fmt;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::capabilities::ModuleState;
use std::net::IpAddr;

use crate::process::{classify_exposure, Exposure, Proto};
use crate::systemd::NameError;

/// Label that marks a container as protected (`crabeye.protected=true`).
pub const PROTECTED_CONTAINER_LABEL: &str = "crabeye.protected";

/// Compose labels used for stack grouping.
pub const COMPOSE_PROJECT_LABEL: &str = "com.docker.compose.project";
pub const COMPOSE_SERVICE_LABEL: &str = "com.docker.compose.service";

/// Longest compose project name accepted.
pub const COMPOSE_PROJECT_MAX_LEN: usize = 255;

/// Longest container name accepted in a request (without the leading '/').
pub const CONTAINER_NAME_MAX_LEN: usize = 255;

/// Check a container name as a request carries it: an optional leading `/`
/// (the Engine reports names that way), then Docker's name charset
/// `[a-zA-Z0-9][a-zA-Z0-9_.-]*`, at most [`CONTAINER_NAME_MAX_LEN`] characters.
pub fn validate_container_name(name: &str) -> Result<(), NameError> {
    let bare = name.strip_prefix('/').unwrap_or(name);
    if bare.is_empty() {
        return Err(NameError::Empty);
    }
    if bare.len() > CONTAINER_NAME_MAX_LEN {
        return Err(NameError::TooLong {
            len: bare.len(),
            max: CONTAINER_NAME_MAX_LEN,
        });
    }
    if bare.starts_with('-') {
        return Err(NameError::LeadingDash);
    }
    if let Some(c) = bare
        .chars()
        .find(|c| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')))
    {
        return Err(NameError::InvalidChar(c));
    }
    if !bare.starts_with(|c: char| c.is_ascii_alphanumeric()) {
        return Err(NameError::BadContainerName);
    }
    Ok(())
}

/// serde `deserialize_with` for a request's container name.
pub(crate) fn de_container_name<'de, D>(d: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let name = String::deserialize(d)?;
    validate_container_name(&name).map_err(serde::de::Error::custom)?;
    Ok(name)
}

/// A full Docker container id: exactly 64 lowercase hex characters. Docker's
/// API also accepts names and id prefixes in the same URL slot; requiring the
/// full id rules out ambiguity and any path characters.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, TS)]
#[serde(try_from = "String", into = "String")]
#[ts(export)]
pub struct ContainerId(String);

impl ContainerId {
    pub fn parse(id: &str) -> Result<Self, NameError> {
        if id.is_empty() {
            return Err(NameError::Empty);
        }
        let hex = id.len() == 64 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if !hex {
            return Err(NameError::BadContainerId);
        }
        Ok(Self(id.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// First 12 characters, as `docker ps` shows.
    pub fn short(&self) -> &str {
        // parse() proved 64 ASCII characters.
        self.0.get(..12).unwrap_or(&self.0)
    }
}

impl TryFrom<String> for ContainerId {
    type Error = NameError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        ContainerId::parse(&value)
    }
}

impl From<ContainerId> for String {
    fn from(value: ContainerId) -> Self {
        value.0
    }
}

impl fmt::Display for ContainerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A Compose project name: `[A-Za-z0-9_.-]`, starting with a letter or digit,
/// at most [`COMPOSE_PROJECT_MAX_LEN`]. Containers whose project label fails
/// this are shown without a stack.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, TS)]
#[serde(try_from = "String", into = "String")]
#[ts(export)]
pub struct ComposeProjectName(String);

impl ComposeProjectName {
    pub fn parse(name: &str) -> Result<Self, NameError> {
        if name.is_empty() {
            return Err(NameError::Empty);
        }
        if name.len() > COMPOSE_PROJECT_MAX_LEN {
            return Err(NameError::TooLong {
                len: name.len(),
                max: COMPOSE_PROJECT_MAX_LEN,
            });
        }
        if name.starts_with('-') {
            return Err(NameError::LeadingDash);
        }
        if let Some(c) = name
            .chars()
            .find(|c| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')))
        {
            return Err(NameError::InvalidChar(c));
        }
        if !name.starts_with(|c: char| c.is_ascii_alphanumeric()) {
            return Err(NameError::BadProjectStart);
        }
        Ok(Self(name.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ComposeProjectName {
    type Error = NameError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        ComposeProjectName::parse(&value)
    }
}

impl From<ComposeProjectName> for String {
    fn from(value: ComposeProjectName) -> Self {
        value.0
    }
}

impl fmt::Display for ComposeProjectName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// `State.Status` of a container.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "lowercase")]
#[ts(export)]
pub enum ContainerState {
    Created,
    Running,
    Paused,
    Restarting,
    Removing,
    Exited,
    Dead,
    #[serde(other)]
    Unknown,
}

/// One port of a container. `host_*` and `exposure` are set only when published.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct ContainerPort {
    pub proto: Proto,
    pub container_port: u16,
    pub host_ip: Option<String>,
    pub host_port: Option<u16>,
    /// Phase 1 classifier applied to `host_ip` (see [`classify_binding`]).
    pub exposure: Option<Exposure>,
}

/// One container row (list + inspect).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct DockerContainerInfo {
    pub id: ContainerId,
    /// Primary name without Docker's leading `/`.
    pub name: String,
    pub image: String,
    pub state: ContainerState,
    /// Docker's human status, e.g. `Up 3 hours (healthy)`.
    pub status: String,
    /// `State.Health.Status` (`starting`, `healthy`, `unhealthy`) when the image has a healthcheck.
    pub health: Option<String>,
    pub created_unix_ms: i64,
    /// `State.Pid` (0 becomes `None`). Deep-links to Processes.
    pub pid: Option<u32>,
    pub restart_count: u32,
    pub compose_project: Option<ComposeProjectName>,
    pub compose_service: Option<String>,
    pub ports: Vec<ContainerPort>,
    /// Set when Stop/Restart are refused; the text says why. Advisory for the
    /// UI: the agent re-checks at dispatch time.
    pub protected_reason: Option<String>,
}

/// Containers sharing a `com.docker.compose.project` label.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct ComposeStack {
    pub project: ComposeProjectName,
    /// Distinct `com.docker.compose.service` values, sorted.
    pub services: Vec<String>,
    /// Member containers, sorted by name.
    pub container_ids: Vec<ContainerId>,
    pub running: u32,
    pub total: u32,
    /// Members a stack restart would skip.
    pub protected_count: u32,
}

/// Docker module state plus every container and stack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct DockerSnapshot {
    pub ts_unix_ms: i64,
    /// Available: `/_ping` answered. Restricted: EACCES on the socket.
    /// Unavailable: no socket / refused / no answer.
    pub state: ModuleState,
    pub detail: Option<String>,
    pub engine_version: Option<String>,
    pub containers: Vec<DockerContainerInfo>,
    pub stacks: Vec<ComposeStack>,
}

/// One stats sample for a container (on-demand stream).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct ContainerStats {
    pub id: ContainerId,
    pub ts_unix_ms: i64,
    /// Across all host CPUs, 0..=100 * online CPUs as Docker computes it.
    pub cpu_pct: f32,
    pub mem_used_bytes: u64,
    pub mem_limit_bytes: u64,
    pub net_rx_bytes: u64,
    pub net_tx_bytes: u64,
    pub blk_read_bytes: u64,
    pub blk_write_bytes: u64,
    pub pids: u32,
}

/// The only container write verbs that exist. There is deliberately no
/// create/run/exec/rm variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "lowercase")]
#[ts(export)]
pub enum DockerContainerAction {
    Start,
    Stop,
    Restart,
}

impl DockerContainerAction {
    pub fn as_str(self) -> &'static str {
        match self {
            DockerContainerAction::Start => "start",
            DockerContainerAction::Stop => "stop",
            DockerContainerAction::Restart => "restart",
        }
    }

    /// Stop and Restart are refused on protected containers.
    pub fn is_disruptive(self) -> bool {
        matches!(
            self,
            DockerContainerAction::Stop | DockerContainerAction::Restart
        )
    }
}

/// Restart every non-protected container of one Compose project, one at a time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct DockerStackRestart {
    pub project: ComposeProjectName,
}

/// Why a container is protected, or `None`.
///
/// `name` may carry Docker's leading `/`. A name starting `crabeye-` or
/// `crabeye_`, or equal to `crabeye` (case-insensitive), is protected.
/// `protected_label` is the value of [`PROTECTED_CONTAINER_LABEL`] if present:
/// it protects unless it is `false`, `0`, `no` or `off` (case-insensitive,
/// trimmed), so a typo fails closed.
pub fn container_protection_reason(name: &str, protected_label: Option<&str>) -> Option<String> {
    let bare = name.strip_prefix('/').unwrap_or(name);
    let lower = bare.to_ascii_lowercase();
    if lower == "crabeye" || lower.starts_with("crabeye-") || lower.starts_with("crabeye_") {
        return Some(format!(
            "protected container: '{bare}' matches crabeye-* (Crabeye's own containers)"
        ));
    }
    let value = protected_label?.trim().to_ascii_lowercase();
    if matches!(value.as_str(), "false" | "0" | "no" | "off") {
        return None;
    }
    Some(format!(
        "protected container: label {PROTECTED_CONTAINER_LABEL}={value}"
    ))
}

pub fn is_protected_container(name: &str, protected_label: Option<&str>) -> bool {
    container_protection_reason(name, protected_label).is_some()
}

/// Exposure of a published port's host IP. Empty or missing means Docker bound
/// every interface (`0.0.0.0`), so `Public`; an unparsable address also counts
/// as `Public` (fail closed).
pub fn classify_binding(host_ip: Option<&str>) -> Exposure {
    match host_ip.map(str::trim) {
        None | Some("") => Exposure::Public,
        Some(ip) => ip
            .parse::<IpAddr>()
            .map_or(Exposure::Public, classify_exposure),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "4f1c2b3a4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8";

    #[test]
    fn container_id_accepts_full_lowercase_hex_only() {
        let id = ContainerId::parse(ID).expect("valid");
        assert_eq!(id.as_str(), ID);
        assert_eq!(id.short(), "4f1c2b3a4d5e");
        assert_eq!(ContainerId::parse(""), Err(NameError::Empty));
        for bad in [
            &ID[..12],
            &ID[..63],
            &format!("{ID}0")[..],
            &ID.to_uppercase()[..],
            "../../containers/create",
            "web-1",
            &format!("{}g", &ID[..63])[..],
        ] {
            assert_eq!(
                ContainerId::parse(bad),
                Err(NameError::BadContainerId),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn container_id_deserialization_validates() {
        assert!(serde_json::from_str::<ContainerId>(&format!("\"{ID}\"")).is_ok());
        assert!(serde_json::from_str::<ContainerId>(r#""web-1""#).is_err());
    }

    #[test]
    fn compose_project_names() {
        for ok in ["demo", "my_app", "app-2", "v1.2", "A1"] {
            assert_eq!(ComposeProjectName::parse(ok).expect(ok).as_str(), ok);
        }
        assert_eq!(ComposeProjectName::parse(""), Err(NameError::Empty));
        assert_eq!(
            ComposeProjectName::parse("-x"),
            Err(NameError::LeadingDash)
        );
        assert_eq!(
            ComposeProjectName::parse("_x"),
            Err(NameError::BadProjectStart)
        );
        assert_eq!(
            ComposeProjectName::parse("a b"),
            Err(NameError::InvalidChar(' '))
        );
        assert_eq!(
            ComposeProjectName::parse("a;rm"),
            Err(NameError::InvalidChar(';'))
        );
        let long = "a".repeat(COMPOSE_PROJECT_MAX_LEN + 1);
        assert_eq!(
            ComposeProjectName::parse(&long),
            Err(NameError::TooLong {
                len: COMPOSE_PROJECT_MAX_LEN + 1,
                max: COMPOSE_PROJECT_MAX_LEN
            })
        );
    }

    #[test]
    fn protected_by_name_prefix() {
        for name in [
            "crabeye-agent",
            "/crabeye-hub",
            "crabeye-hub-1",
            "crabeye_hub_1",
            "Crabeye-Agent",
            "crabeye",
        ] {
            assert!(is_protected_container(name, None), "{name}");
        }
        for name in ["web-1", "/demo-crabeye-1", "crabeyes", "xcrabeye-1"] {
            assert!(!is_protected_container(name, None), "{name}");
        }
    }

    #[test]
    fn protected_by_label_and_fails_closed() {
        for v in ["true", "TRUE", " true ", "1", "yes", "maybe", ""] {
            assert!(is_protected_container("web-1", Some(v)), "{v:?}");
        }
        for v in ["false", "FALSE", "0", "no", "off", " off "] {
            assert!(!is_protected_container("web-1", Some(v)), "{v:?}");
        }
        // A false label never unprotects a crabeye-* name.
        assert!(is_protected_container("crabeye-agent", Some("false")));
    }

    #[test]
    fn protection_reason_names_the_rule() {
        let r = container_protection_reason("/crabeye-hub", None).expect("protected");
        assert!(r.contains("crabeye-"), "{r}");
        let r = container_protection_reason("db", Some("true")).expect("protected");
        assert!(r.contains(PROTECTED_CONTAINER_LABEL), "{r}");
    }

    #[test]
    fn binding_exposure_reuses_phase1_classifier() {
        assert_eq!(classify_binding(None), Exposure::Public);
        assert_eq!(classify_binding(Some("")), Exposure::Public);
        assert_eq!(classify_binding(Some("0.0.0.0")), Exposure::Public);
        assert_eq!(classify_binding(Some("::")), Exposure::Public);
        assert_eq!(classify_binding(Some("127.0.0.1")), Exposure::Loopback);
        assert_eq!(classify_binding(Some("::1")), Exposure::Loopback);
        assert_eq!(classify_binding(Some("100.85.184.35")), Exposure::Tailscale);
        assert_eq!(classify_binding(Some("192.168.1.10")), Exposure::PrivateLan);
        assert_eq!(classify_binding(Some("not-an-ip")), Exposure::Public);
    }

    #[test]
    fn container_actions() {
        assert_eq!(DockerContainerAction::Start.as_str(), "start");
        assert_eq!(DockerContainerAction::Stop.as_str(), "stop");
        assert_eq!(DockerContainerAction::Restart.as_str(), "restart");
        assert!(!DockerContainerAction::Start.is_disruptive());
        assert!(DockerContainerAction::Stop.is_disruptive());
        assert!(DockerContainerAction::Restart.is_disruptive());
        assert!(serde_json::from_str::<DockerContainerAction>(r#""exec""#).is_err());
        assert!(serde_json::from_str::<DockerContainerAction>(r#""rm""#).is_err());
    }

    #[test]
    fn unknown_container_state_decodes() {
        let s: ContainerState = serde_json::from_str(r#""hibernating""#).expect("decode");
        assert_eq!(s, ContainerState::Unknown);
    }

    #[test]
    fn snapshot_round_trip() {
        let id = ContainerId::parse(ID).expect("id");
        let project = ComposeProjectName::parse("demo").expect("project");
        let snap = DockerSnapshot {
            ts_unix_ms: 1,
            state: ModuleState::Available,
            detail: None,
            engine_version: Some("27.3.1".into()),
            containers: vec![DockerContainerInfo {
                id: id.clone(),
                name: "demo-web-1".into(),
                image: "nginx:1.27".into(),
                state: ContainerState::Running,
                status: "Up 3 hours".into(),
                health: Some("healthy".into()),
                created_unix_ms: 1_766_620_800_000,
                pid: Some(5150),
                restart_count: 0,
                compose_project: Some(project.clone()),
                compose_service: Some("web".into()),
                ports: vec![ContainerPort {
                    proto: Proto::Tcp,
                    container_port: 80,
                    host_ip: Some("0.0.0.0".into()),
                    host_port: Some(8080),
                    exposure: Some(Exposure::Public),
                }],
                protected_reason: None,
            }],
            stacks: vec![ComposeStack {
                project,
                services: vec!["web".into()],
                container_ids: vec![id],
                running: 1,
                total: 1,
                protected_count: 0,
            }],
        };
        let text = serde_json::to_string(&snap).expect("ser");
        let back: DockerSnapshot = serde_json::from_str(&text).expect("de");
        assert_eq!(back, snap);
    }
}
