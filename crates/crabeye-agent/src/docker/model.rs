//! Engine rows -> contract types, Compose grouping, stats and log helpers.
//! Pure functions: nothing here talks to the Engine.

use std::collections::{BTreeMap, HashMap};

use crabeye_proto::{
    classify_binding, container_protection_reason, ComposeProjectName, ComposeStack, ContainerId,
    ContainerPort, ContainerState, DockerContainerInfo, Proto, COMPOSE_PROJECT_LABEL,
    COMPOSE_SERVICE_LABEL, PROTECTED_CONTAINER_LABEL,
};

/// One `GET /containers/json` row, reduced to what Crabeye uses.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RawContainer {
    pub id: String,
    /// The container's own name (the one without a `/` inside, else the
    /// first), without the leading `/`.
    pub name: String,
    /// Every name the Engine listed (legacy links add `other/alias` names, in
    /// any order), without the leading `/`. Protection checks all of them.
    pub names: Vec<String>,
    pub image: String,
    pub state: String,
    pub status: String,
    pub created_secs: i64,
    pub labels: HashMap<String, String>,
    pub ports: Vec<RawPort>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct RawPort {
    pub private_port: u16,
    pub public_port: Option<u16>,
    pub ip: Option<String>,
    pub proto: String,
}

/// One `GET /containers/{id}/json`, reduced.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RawInspect {
    pub id: String,
    /// Without the leading `/`.
    pub name: String,
    pub state: String,
    pub pid: Option<u32>,
    pub restart_count: u32,
    pub health: Option<String>,
    pub labels: HashMap<String, String>,
}

/// Strip Docker's leading `/` from a container name.
pub fn bare_name(name: &str) -> String {
    name.strip_prefix('/').unwrap_or(name).to_string()
}

/// The container's own name among the Engine's `Names`: the first without a
/// `/` inside (legacy link names look like `/other/alias`), else the first.
pub fn canonical_name(names: &[String]) -> String {
    names
        .iter()
        .map(|n| bare_name(n))
        .find(|n| !n.contains('/'))
        .or_else(|| names.first().map(|n| bare_name(n)))
        .unwrap_or_default()
}

/// The value of the `crabeye.protected` label, matching the key without
/// regard to case. Several spellings: a protective one wins (fail closed).
pub fn protected_label_value(labels: &HashMap<String, String>) -> Option<&str> {
    let mut found: Option<&str> = None;
    for (k, v) in labels {
        if !k.trim().eq_ignore_ascii_case(PROTECTED_CONTAINER_LABEL) {
            continue;
        }
        let off = matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "false" | "0" | "no" | "off"
        );
        if !off {
            return Some(v.as_str());
        }
        found = Some(v.as_str());
    }
    found
}

/// [`container_protection`] over every name of a container (and the alias
/// part of a link name): protected if any of them is.
pub fn container_protection_any(
    names: &[String],
    labels: &HashMap<String, String>,
    extra: &[String],
) -> Option<String> {
    for n in names {
        let bare = bare_name(n);
        let alias = bare.rsplit('/').next().unwrap_or(&bare).to_string();
        for candidate in [bare.as_str(), alias.as_str()] {
            if let Some(r) = container_protection(candidate, labels, extra) {
                return Some(r);
            }
        }
    }
    if names.is_empty() {
        return container_protection("", labels, extra);
    }
    None
}

/// Why actions that take the container down are refused, or `None`:
/// `crabeye-*` names, the `crabeye.protected` label (any key case; fails
/// closed) and the agent's `extra_protected_containers` (exact names,
/// case-insensitive).
pub fn container_protection(
    name: &str,
    labels: &HashMap<String, String>,
    extra: &[String],
) -> Option<String> {
    if let Some(r) = container_protection_reason(name, protected_label_value(labels)) {
        return Some(r);
    }
    let bare = name.strip_prefix('/').unwrap_or(name).to_ascii_lowercase();
    extra
        .iter()
        .map(|e| e.trim().to_ascii_lowercase())
        .find(|e| !e.is_empty() && *e == bare)
        .map(|e| format!("protected container: '{e}' is in this agent's extra_protected_containers"))
}

fn parse_state(s: &str) -> ContainerState {
    serde_json::from_value(serde_json::Value::String(s.to_ascii_lowercase()))
        .unwrap_or(ContainerState::Unknown)
}

fn parse_proto(s: &str) -> Proto {
    match s.to_ascii_lowercase().as_str() {
        "udp" => Proto::Udp,
        _ => Proto::Tcp,
    }
}

/// Port rows with the Phase 1 exposure classifier on published bindings.
pub fn ports(raw: &[RawPort]) -> Vec<ContainerPort> {
    let mut out: Vec<ContainerPort> = raw
        .iter()
        .map(|p| {
            let published = p.public_port.filter(|port| *port > 0);
            ContainerPort {
                proto: parse_proto(&p.proto),
                container_port: p.private_port,
                host_ip: published.and(p.ip.clone().filter(|ip| !ip.is_empty())),
                host_port: published,
                exposure: published.map(|_| classify_binding(p.ip.as_deref())),
            }
        })
        .collect();
    out.sort_by(|a, b| {
        (a.container_port, a.host_port, a.host_ip.clone())
            .cmp(&(b.container_port, b.host_port, b.host_ip.clone()))
    });
    out.dedup();
    out
}

/// A contract row. `None` for an id that is not 64 lowercase hex.
pub fn to_info(
    c: &RawContainer,
    inspect: Option<&RawInspect>,
    extra: &[String],
) -> Option<DockerContainerInfo> {
    let id = ContainerId::parse(&c.id).ok()?;
    let labels = inspect.map_or(&c.labels, |i| if i.labels.is_empty() { &c.labels } else { &i.labels });
    let name = c.name.clone();
    let compose_project = labels
        .get(COMPOSE_PROJECT_LABEL)
        .and_then(|p| ComposeProjectName::parse(p).ok());
    let compose_service = compose_project
        .as_ref()
        .and(labels.get(COMPOSE_SERVICE_LABEL).cloned());
    Some(DockerContainerInfo {
        id,
        image: c.image.clone(),
        state: parse_state(inspect.map_or(c.state.as_str(), |i| i.state.as_str())),
        status: c.status.clone(),
        health: inspect.and_then(|i| i.health.clone()),
        created_unix_ms: c.created_secs.saturating_mul(1000),
        pid: inspect.and_then(|i| i.pid),
        restart_count: inspect.map_or(0, |i| i.restart_count),
        compose_project,
        compose_service,
        ports: ports(&c.ports),
        protected_reason: container_protection_any(
            if c.names.is_empty() { std::slice::from_ref(&c.name) } else { &c.names },
            labels,
            extra,
        ),
        name,
    })
}

/// Compose stacks from the project/service labels, sorted by project.
pub fn group_stacks(containers: &[DockerContainerInfo]) -> Vec<ComposeStack> {
    let mut by_project: BTreeMap<ComposeProjectName, Vec<&DockerContainerInfo>> = BTreeMap::new();
    for c in containers {
        if let Some(p) = &c.compose_project {
            by_project.entry(p.clone()).or_default().push(c);
        }
    }
    by_project
        .into_iter()
        .map(|(project, mut members)| {
            members.sort_by(|a, b| a.name.cmp(&b.name));
            let mut services: Vec<String> = members
                .iter()
                .filter_map(|c| c.compose_service.clone())
                .collect();
            services.sort();
            services.dedup();
            let count = |f: &dyn Fn(&DockerContainerInfo) -> bool| {
                u32::try_from(members.iter().filter(|c| f(c)).count()).unwrap_or(u32::MAX)
            };
            ComposeStack {
                project,
                services,
                container_ids: members.iter().map(|c| c.id.clone()).collect(),
                running: count(&|c| c.state == ContainerState::Running),
                total: u32::try_from(members.len()).unwrap_or(u32::MAX),
                protected_count: count(&|c| c.protected_reason.is_some()),
            }
        })
        .collect()
}

/// Docker's CPU %: (container delta / system delta) x online CPUs x 100.
pub fn cpu_percent(
    total: u64,
    pre_total: u64,
    system: u64,
    pre_system: u64,
    online_cpus: u32,
) -> f32 {
    let cpu_delta = total.saturating_sub(pre_total) as f64;
    let sys_delta = system.saturating_sub(pre_system) as f64;
    if cpu_delta <= 0.0 || sys_delta <= 0.0 {
        return 0.0;
    }
    let pct = cpu_delta / sys_delta * f64::from(online_cpus.max(1)) * 100.0;
    if pct.is_finite() {
        pct as f32
    } else {
        0.0
    }
}

/// Split a Docker log line `2026-12-25T10:00:00.123456789Z text` into its
/// timestamp (Unix ms) and text. Lines without a timestamp pass through.
pub fn split_timestamp(line: &str) -> (Option<i64>, &str) {
    match line.split_once(' ') {
        Some((ts, rest)) => match parse_rfc3339_ms(ts) {
            Some(ms) => (Some(ms), rest),
            None => (None, line),
        },
        None => match parse_rfc3339_ms(line) {
            Some(ms) => (Some(ms), ""),
            None => (None, line),
        },
    }
}

/// `YYYY-MM-DDTHH:MM:SS[.frac](Z|+HH:MM|-HH:MM)` -> Unix ms.
pub fn parse_rfc3339_ms(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || !(b[10] == b'T' || b[10] == b't') {
        return None;
    }
    if b[13] != b':' || b[16] != b':' {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<i64> { s.get(r)?.parse::<i64>().ok() };
    let (y, mo, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (h, mi, sec) = (num(11..13)?, num(14..16)?, num(17..19)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || sec > 60 {
        return None;
    }
    let mut i = 19;
    let mut millis = 0i64;
    if b.get(i) == Some(&b'.') {
        i += 1;
        let start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        let frac = s.get(start..i)?;
        if frac.is_empty() {
            return None;
        }
        let ms3: String = frac.chars().chain("000".chars()).take(3).collect();
        millis = ms3.parse().ok()?;
    }
    let offset_secs = match s.get(i..)? {
        "Z" | "z" => 0,
        tz if tz.len() == 6 && (tz.starts_with('+') || tz.starts_with('-')) => {
            let oh: i64 = tz.get(1..3)?.parse().ok()?;
            let om: i64 = tz.get(4..6)?.parse().ok()?;
            let sign = if tz.starts_with('-') { -1 } else { 1 };
            sign * (oh * 3600 + om * 60)
        }
        _ => return None,
    };
    let days = days_from_civil(y, mo, d);
    let secs = days * 86_400 + h * 3600 + mi * 60 + sec - offset_secs;
    Some(secs * 1000 + millis)
}

// Howard Hinnant's days_from_civil.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Accumulates raw log bytes and yields complete lines (without `\n`/`\r\n`).
#[derive(Debug, Default)]
pub struct LineSplitter {
    pending: Vec<u8>,
}

impl LineSplitter {
    pub fn push(&mut self, chunk: &[u8]) -> Vec<String> {
        self.pending.extend_from_slice(chunk);
        let mut lines = Vec::new();
        while let Some(pos) = self.pending.iter().position(|b| *b == b'\n') {
            let mut line: Vec<u8> = self.pending.drain(..=pos).collect();
            line.pop();
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            lines.push(String::from_utf8_lossy(&line).into_owned());
        }
        // A runaway line without a newline is flushed in pieces (bounded memory).
        if self.pending.len() > crabeye_proto::LOG_LINE_MAX_BYTES * 2 {
            let rest = std::mem::take(&mut self.pending);
            lines.push(String::from_utf8_lossy(&rest).into_owned());
        }
        lines
    }

    /// Whatever is left when the stream ends.
    pub fn finish(&mut self) -> Option<String> {
        if self.pending.is_empty() {
            return None;
        }
        let rest = std::mem::take(&mut self.pending);
        Some(String::from_utf8_lossy(&rest).into_owned())
    }
}
