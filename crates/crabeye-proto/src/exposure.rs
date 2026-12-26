//! Effective Exposure: where each listening socket and published container
//! port can really be reached from, given the bind address (Phase 1), Docker's
//! port publishing (Phase 2) and the firewall (Phase 3). Pure and table-tested.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::capabilities::ModuleState;
use crate::docker::{ContainerId, DockerSnapshot};
use crate::firewall::{FirewallBackend, FirewallPolicy, FirewallRule, FirewallStatus, IpFamily};
use crate::firewall::{LOOPBACK_INTERFACE, TAILSCALE_INTERFACE};
use crate::process::{ProcessInfo, Proto};
use crate::security::{canonical_ip, is_private_ip, is_tailnet_ip, Cidr};

/// Entries per snapshot; the rest are counted in `exposure_truncated`.
pub const MAX_EXPOSURE_ENTRIES: usize = 2000;

/// Process name of Docker's userland proxy: its listeners duplicate a
/// container's published port and are folded into the container's entry.
pub const DOCKER_PROXY_NAME: &str = "docker-proxy";

/// Where a listener can be reached from, most exposed first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[ts(export)]
pub enum ExposureClass {
    /// Bound to every interface or a public address, and the firewall lets
    /// at least part of the internet in (or there is no firewall, or its state
    /// is unknown).
    InternetReachable,
    /// A Docker-published port on a public or wildcard address while a
    /// firewall is active: Docker's DNAT sends it through FORWARD, past UFW's
    /// (or the nftables input chain's) rules.
    DockerBypassesUfw,
    /// Bound to a private / link-local address, or the firewall admits only
    /// private sources.
    PrivateNetworkOnly,
    /// Bound to a tailnet address, or the firewall admits only `tailscale0` /
    /// tailnet sources.
    TailnetOnly,
    /// Bound publicly, but the firewall blocks every source.
    FirewallBlocked,
    /// Bound to loopback.
    LocalhostOnly,
}

/// Who listens.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(tag = "kind")]
#[ts(export)]
pub enum ExposureSubject {
    Process {
        pid: u32,
        start_time_ticks: u64,
        name: String,
    },
    Container {
        id: ContainerId,
        name: String,
        container_port: u16,
    },
}

/// One listener to classify. `bind_addr` is the text Phase 1 / Docker report
/// (`0.0.0.0`, `::`, `127.0.0.1`, `""` for Docker's every-interface).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct ExposureListener {
    pub subject: ExposureSubject,
    pub proto: Proto,
    pub bind_addr: String,
    pub port: u16,
}

/// One classified listener.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct ExposureEntry {
    pub subject: ExposureSubject,
    pub proto: Proto,
    pub bind_addr: String,
    pub port: u16,
    pub class: ExposureClass,
    /// One sentence saying why.
    pub reason: String,
    /// `false` when the firewall is unknown or has rules the engine cannot read.
    pub certain: bool,
    /// Ids of the rules that decided it.
    pub rule_ids: Vec<String>,
}

/// Reachability levels used inside the engine (higher = more exposed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Level {
    Blocked,
    Tailnet,
    Private,
    Internet,
}

impl Level {
    fn class(self) -> ExposureClass {
        match self {
            Level::Blocked => ExposureClass::FirewallBlocked,
            Level::Tailnet => ExposureClass::TailnetOnly,
            Level::Private => ExposureClass::PrivateNetworkOnly,
            Level::Internet => ExposureClass::InternetReachable,
        }
    }
}

struct Verdict {
    level: Level,
    reason: String,
    rule_ids: Vec<String>,
    /// `false` when a rule scoped to one interface took part: Crabeye does not
    /// know which interface the traffic arrives on.
    certain: bool,
}

enum Bind {
    Loopback,
    Tailnet,
    Private,
    /// Wildcard or public: the families it accepts.
    Open(Vec<IpFamily>),
}

fn bind_of(bind_addr: &str) -> (Bind, bool) {
    let text = bind_addr.trim();
    if text.is_empty() || text == "*" {
        return (Bind::Open(vec![IpFamily::V4, IpFamily::V6]), true);
    }
    let Ok(ip) = text
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
    else {
        // Unknown text: fail loud (treated as every interface), but uncertain.
        return (Bind::Open(vec![IpFamily::V4, IpFamily::V6]), false);
    };
    let ip = canonical_ip(ip);
    if ip.is_loopback() {
        return (Bind::Loopback, true);
    }
    if is_tailnet_ip(ip) {
        return (Bind::Tailnet, true);
    }
    if is_private_ip(ip) {
        return (Bind::Private, true);
    }
    let fam = match ip {
        IpAddr::V4(_) => vec![IpFamily::V4],
        IpAddr::V6(v6) if v6.is_unspecified() => vec![IpFamily::V4, IpFamily::V6],
        IpAddr::V6(_) => vec![IpFamily::V6],
    };
    (Bind::Open(fam), true)
}

fn source_level(source: &Cidr) -> Option<Level> {
    let net = source.net();
    let lo = net.network();
    let hi = net.broadcast();
    if lo.is_loopback() && hi.is_loopback() {
        return None;
    }
    if is_tailnet_ip(lo) && is_tailnet_ip(hi) {
        Some(Level::Tailnet)
    } else if is_private_ip(lo) && is_private_ip(hi) {
        Some(Level::Private)
    } else {
        Some(Level::Internet)
    }
}

fn family_matches(rule: IpFamily, f: IpFamily) -> bool {
    rule == IpFamily::Both || rule == f
}

/// First-match evaluation of one chain for one family.
fn eval_chain(
    rules: &[&FirewallRule],
    policy: FirewallPolicy,
    proto: Proto,
    port: u16,
    family: IpFamily,
) -> Verdict {
    let mut partial: Vec<(Level, &FirewallRule)> = Vec::new();
    let mut uncertain = false;
    for r in rules {
        let Some(s) = &r.spec else { continue };
        if !s.proto.matches(proto)
            || !s.port.is_none_or(|p| p.contains(port))
            || !family_matches(r.family, family)
        {
            continue;
        }
        let iface = s.interface.as_ref().map(|i| i.as_str());
        if iface == Some(LOOPBACK_INTERFACE) {
            continue;
        }
        let tailscale = iface == Some(TAILSCALE_INTERFACE);
        // A rule on one other interface (`in on eth0`, `in on wg0`) says
        // nothing about the rest: a deny does not decide the verdict, an allow
        // is only a partial opening; either way the verdict is uncertain (P3R2-M4).
        let scoped = iface.is_some() && !tailscale;
        if scoped {
            uncertain = true;
            if s.action.blocks() {
                continue;
            }
            let level = if s.from_anywhere() {
                Some(Level::Internet)
            } else {
                s.source.as_ref().and_then(source_level)
            };
            if let Some(level) = level {
                partial.push((level, r));
            }
            continue;
        }
        if s.from_anywhere() && !tailscale {
            if s.action.blocks() {
                let best = partial.iter().map(|(l, _)| *l).max();
                return match best {
                    Some(level) => Verdict {
                        level,
                        reason: format!("open only to {} (then '{}')", names(&partial), r.raw),
                        rule_ids: ids(&partial, Some(r)),
                        certain: !uncertain,
                    },
                    None => Verdict {
                        level: Level::Blocked,
                        reason: format!("blocked by '{}'", r.raw),
                        rule_ids: vec![r.id.clone()],
                        certain: !uncertain,
                    },
                };
            }
            return Verdict {
                level: Level::Internet,
                reason: format!("allowed from anywhere by '{}'", r.raw),
                rule_ids: vec![r.id.clone()],
                certain: !uncertain,
            };
        }
        if s.action.blocks() {
            continue;
        }
        let level = if tailscale {
            Some(Level::Tailnet)
        } else {
            s.source.as_ref().and_then(source_level)
        };
        if let Some(level) = level {
            partial.push((level, r));
        }
    }
    if !policy.blocks() {
        return Verdict {
            level: Level::Internet,
            reason: "the default incoming policy is allow".to_string(),
            rule_ids: vec![],
            certain: !uncertain,
        };
    }
    match partial.iter().map(|(l, _)| *l).max() {
        Some(level) => Verdict {
            level,
            reason: format!("open only to {}", names(&partial)),
            rule_ids: ids(&partial, None),
            certain: !uncertain,
        },
        None => Verdict {
            level: Level::Blocked,
            reason: "the default incoming policy blocks it".to_string(),
            rule_ids: vec![],
            certain: !uncertain,
        },
    }
}

fn names(partial: &[(Level, &FirewallRule)]) -> String {
    partial
        .iter()
        .map(|(_, r)| format!("'{}'", r.raw))
        .collect::<Vec<_>>()
        .join(", ")
}

fn ids(partial: &[(Level, &FirewallRule)], last: Option<&FirewallRule>) -> Vec<String> {
    partial
        .iter()
        .map(|(_, r)| r.id.clone())
        .chain(last.map(|r| r.id.clone()))
        .collect()
}

/// Evaluate every chain (a drop in any chain wins: the least exposed chain
/// decides) for every family the bind accepts (the most exposed family decides).
fn firewall_verdict(
    fw: &FirewallStatus,
    proto: Proto,
    port: u16,
    families: &[IpFamily],
) -> Verdict {
    let mut chains: Vec<(String, FirewallPolicy)> =
        fw.chains.iter().map(|c| (c.id.clone(), c.policy)).collect();
    if chains.is_empty() {
        // UFW with no chain listed: one chain with the default policy.
        chains.push((
            "ufw".to_string(),
            fw.default_incoming.unwrap_or(FirewallPolicy::Deny),
        ));
    }
    let mut best: Option<Verdict> = None;
    for family in families {
        let mut worst: Option<Verdict> = None;
        for (id, policy) in &chains {
            let mut rules: Vec<&FirewallRule> =
                fw.rules.iter().filter(|r| &r.chain == id).collect();
            rules.sort_by_key(|r| r.position);
            let v = eval_chain(&rules, *policy, proto, port, *family);
            if worst.as_ref().is_none_or(|w| v.level < w.level) {
                worst = Some(v);
            }
        }
        if let Some(w) = worst {
            if best.as_ref().is_none_or(|b| w.level > b.level) {
                best = Some(w);
            }
        }
    }
    best.unwrap_or(Verdict {
        level: Level::Internet,
        reason: "no chain filters incoming traffic".to_string(),
        rule_ids: vec![],
        certain: true,
    })
}

fn usable(fw: Option<&FirewallStatus>) -> Option<&FirewallStatus> {
    fw.filter(|f| f.state == ModuleState::Available)
}

fn backend_name(fw: &FirewallStatus) -> &'static str {
    match fw.backend {
        FirewallBackend::Ufw => "UFW",
        FirewallBackend::Nftables | FirewallBackend::None => "the nftables input chain",
    }
}

/// Classify one listener against the firewall (`None` or not Available = unknown).
///
/// Precedence: loopback bind -> `LOCALHOST_ONLY`; tailnet bind -> `TAILNET_ONLY`;
/// private bind -> `PRIVATE_NETWORK_ONLY`; then for a wildcard/public bind:
/// firewall unknown -> `INTERNET_REACHABLE` (uncertain); no active firewall ->
/// `INTERNET_REACHABLE`; a Docker-published port -> `DOCKER_BYPASSES_UFW`;
/// otherwise the firewall verdict (allowed from anywhere -> `INTERNET_REACHABLE`,
/// allowed only from some sources -> the most exposed of those,
/// blocked -> `FIREWALL_BLOCKED`).
pub fn classify_listener(
    listener: &ExposureListener,
    firewall: Option<&FirewallStatus>,
) -> ExposureEntry {
    let (bind, parsed) = bind_of(&listener.bind_addr);
    let what = format!("{}/{}", listener.port, proto_name(listener.proto));
    let entry = |class, reason: String, certain, rule_ids| ExposureEntry {
        subject: listener.subject.clone(),
        proto: listener.proto,
        bind_addr: listener.bind_addr.clone(),
        port: listener.port,
        class,
        reason,
        certain,
        rule_ids,
    };
    let families = match bind {
        Bind::Loopback => {
            return entry(
                ExposureClass::LocalhostOnly,
                format!("{what} is bound to loopback"),
                true,
                vec![],
            )
        }
        Bind::Tailnet => {
            return entry(
                ExposureClass::TailnetOnly,
                format!("{what} is bound to a tailnet address"),
                true,
                vec![],
            )
        }
        Bind::Private => {
            return entry(
                ExposureClass::PrivateNetworkOnly,
                format!("{what} is bound to a private address"),
                true,
                vec![],
            )
        }
        Bind::Open(f) => f,
    };
    let docker = matches!(listener.subject, ExposureSubject::Container { .. });
    let Some(fw) = usable(firewall) else {
        return entry(
            ExposureClass::InternetReachable,
            format!("{what} listens on every interface and the firewall state is unknown"),
            false,
            vec![],
        );
    };
    if !fw.active {
        return entry(
            ExposureClass::InternetReachable,
            format!("{what} listens on every interface and no firewall filters incoming traffic"),
            parsed,
            vec![],
        );
    }
    let v = firewall_verdict(fw, listener.proto, listener.port, &families);
    let certain = parsed && fw.unparsed_rules == 0 && fw.default_incoming.is_some() && v.certain;
    if docker {
        let would = if v.level == Level::Internet {
            "would allow it anyway".to_string()
        } else {
            format!("would not allow it ({})", v.reason)
        };
        return entry(
            ExposureClass::DockerBypassesUfw,
            format!(
                "Docker publishes {what} through its own iptables rules (DNAT, FORWARD), past {}; {} {would}",
                backend_name(fw),
                backend_name(fw)
            ),
            certain,
            v.rule_ids,
        );
    }
    entry(
        v.level.class(),
        format!("{what}: {}", v.reason),
        certain,
        v.rule_ids,
    )
}

fn proto_name(p: Proto) -> &'static str {
    match p {
        Proto::Tcp => "tcp",
        Proto::Udp => "udp",
    }
}

/// Every listener of a node: process sockets (Phase 1) and published container
/// ports (Phase 2). `docker-proxy` listeners that duplicate a published port
/// are dropped; duplicate container rows (Docker lists `0.0.0.0` and `::`)
/// fold into one.
pub fn listeners(
    processes: &[ProcessInfo],
    docker: Option<&DockerSnapshot>,
) -> Vec<ExposureListener> {
    let mut out: Vec<ExposureListener> = Vec::new();
    let mut published: Vec<(Proto, u16)> = Vec::new();
    for c in docker.map(|d| d.containers.as_slice()).unwrap_or_default() {
        for p in &c.ports {
            let Some(host_port) = p.host_port else {
                continue;
            };
            published.push((p.proto, host_port));
            let l = ExposureListener {
                subject: ExposureSubject::Container {
                    id: c.id.clone(),
                    name: c.name.clone(),
                    container_port: p.container_port,
                },
                proto: p.proto,
                bind_addr: p.host_ip.clone().unwrap_or_default(),
                port: host_port,
            };
            let wildcard = |a: &str| matches!(a.trim(), "" | "0.0.0.0" | "::" | "[::]");
            let dup = out.iter().any(|o| {
                o.subject == l.subject
                    && o.proto == l.proto
                    && o.port == l.port
                    && (o.bind_addr == l.bind_addr
                        || (wildcard(&o.bind_addr) && wildcard(&l.bind_addr)))
            });
            if !dup {
                out.push(l);
            }
        }
    }
    for p in processes {
        for lp in &p.listening_ports {
            if p.name == DOCKER_PROXY_NAME && published.contains(&(lp.proto, lp.port)) {
                continue;
            }
            out.push(ExposureListener {
                subject: ExposureSubject::Process {
                    pid: p.pid,
                    start_time_ticks: p.start_time_ticks,
                    name: p.name.clone(),
                },
                proto: lp.proto,
                bind_addr: lp.bind_addr.clone(),
                port: lp.port,
            });
        }
    }
    out
}

/// Classify every listener, sorted by port, proto and bind, capped at
/// [`MAX_EXPOSURE_ENTRIES`]. Returns the entries and how many were left out.
pub fn effective_exposure(
    processes: &[ProcessInfo],
    docker: Option<&DockerSnapshot>,
    firewall: Option<&FirewallStatus>,
) -> (Vec<ExposureEntry>, u32) {
    let mut all: Vec<ExposureEntry> = listeners(processes, docker)
        .iter()
        .map(|l| classify_listener(l, firewall))
        .collect();
    all.sort_by(|a, b| {
        (a.port, proto_name(a.proto), &a.bind_addr).cmp(&(
            b.port,
            proto_name(b.proto),
            &b.bind_addr,
        ))
    });
    let dropped = all.len().saturating_sub(MAX_EXPOSURE_ENTRIES);
    all.truncate(MAX_EXPOSURE_ENTRIES);
    (all, u32::try_from(dropped).unwrap_or(u32::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::{
        FirewallChain, FirewallRuleSpec, InterfaceName, PortRange, RuleAction, RuleProto,
        SshPortSource,
    };
    use ExposureClass::*;

    const CID: &str = "4f1c2b3a4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8";

    fn proc_listener(bind: &str, port: u16) -> ExposureListener {
        ExposureListener {
            subject: ExposureSubject::Process {
                pid: 812,
                start_time_ticks: 9,
                name: "nginx".into(),
            },
            proto: Proto::Tcp,
            bind_addr: bind.into(),
            port,
        }
    }

    fn ctr_listener(bind: &str, port: u16) -> ExposureListener {
        ExposureListener {
            subject: ExposureSubject::Container {
                id: ContainerId::parse(CID).expect("id"),
                name: "blog-web-1".into(),
                container_port: 80,
            },
            proto: Proto::Tcp,
            bind_addr: bind.into(),
            port,
        }
    }

    /// `"allow tcp 22 any"`, `"deny any - 10.0.0.0/8"`, `"allow any - - tailscale0"`.
    fn r(text: &str, pos: u32) -> FirewallRule {
        let f: Vec<&str> = text.split(' ').collect();
        let action = match f[0] {
            "allow" => RuleAction::Allow,
            "deny" => RuleAction::Deny,
            "reject" => RuleAction::Reject,
            _ => RuleAction::Limit,
        };
        let proto = match f[1] {
            "tcp" => RuleProto::Tcp,
            "udp" => RuleProto::Udp,
            _ => RuleProto::Any,
        };
        let port = f.get(2).filter(|p| **p != "-").map(|p| {
            let (a, b) = p.split_once(':').unwrap_or((p, p));
            PortRange::new(a.parse().expect("port"), b.parse().expect("port")).expect("range")
        });
        let source = f
            .get(3)
            .filter(|s| **s != "any")
            .map(|s| Cidr::parse(s).expect("cidr"));
        let interface = f.get(4).map(|i| InterfaceName::parse(i).expect("iface"));
        let spec = FirewallRuleSpec {
            action,
            proto,
            port,
            source,
            interface,
        };
        FirewallRule {
            id: format!("ufw:{pos}"),
            chain: "ufw".into(),
            position: pos,
            family: spec.family(),
            raw: text.into(),
            spec: Some(spec),
            managed: false,
            protected_reason: None,
        }
    }

    fn ufw(default: FirewallPolicy, rules: &[&str]) -> FirewallStatus {
        FirewallStatus {
            state: ModuleState::Available,
            detail: None,
            backend: FirewallBackend::Ufw,
            active: true,
            default_incoming: Some(default),
            chains: vec![FirewallChain {
                id: "ufw".into(),
                policy: default,
                managed: false,
            }],
            rules: rules
                .iter()
                .enumerate()
                .map(|(i, t)| r(t, i as u32))
                .collect(),
            unparsed_rules: 0,
            ssh_ports: vec![22],
            ssh_port_source: SshPortSource::Default,
            nft_tables: vec![],
            docker_chains: true,
            pending: None,
            warnings: vec![],
        }
    }

    use FirewallPolicy::{Allow as PAllow, Deny as PDeny};

    #[test]
    fn exposure_table() {
        // (listener, firewall, expected class, certain, reason needle)
        let deny_default = ufw(PDeny, &["allow tcp 22 any"]);
        let cases: Vec<(
            ExposureListener,
            Option<FirewallStatus>,
            ExposureClass,
            bool,
            &str,
        )> = vec![
            (
                proc_listener("127.0.0.1", 5432),
                None,
                LocalhostOnly,
                true,
                "loopback",
            ),
            (
                proc_listener("::1", 5432),
                None,
                LocalhostOnly,
                true,
                "loopback",
            ),
            (
                proc_listener("::ffff:127.0.0.1", 5432),
                None,
                LocalhostOnly,
                true,
                "loopback",
            ),
            (
                proc_listener("100.88.12.34", 8080),
                None,
                TailnetOnly,
                true,
                "tailnet",
            ),
            (
                proc_listener("fd7a:115c:a1e0::5", 8080),
                None,
                TailnetOnly,
                true,
                "tailnet",
            ),
            (
                proc_listener("10.0.0.5", 9100),
                None,
                PrivateNetworkOnly,
                true,
                "private",
            ),
            (
                proc_listener("0.0.0.0", 80),
                None,
                InternetReachable,
                false,
                "unknown",
            ),
            (
                proc_listener("0.0.0.0", 80),
                Some(FirewallStatus::unavailable(
                    ModuleState::Restricted,
                    "no sudo",
                )),
                InternetReachable,
                false,
                "unknown",
            ),
            (
                proc_listener("0.0.0.0", 80),
                Some(FirewallStatus {
                    active: false,
                    ..ufw(PAllow, &[])
                }),
                InternetReachable,
                true,
                "no firewall",
            ),
            (
                proc_listener("0.0.0.0", 22),
                Some(deny_default.clone()),
                InternetReachable,
                true,
                "allowed from anywhere",
            ),
            (
                proc_listener("0.0.0.0", 5432),
                Some(deny_default.clone()),
                FirewallBlocked,
                true,
                "default incoming policy",
            ),
            (
                proc_listener("::", 5432),
                Some(deny_default.clone()),
                FirewallBlocked,
                true,
                "blocks",
            ),
            (
                proc_listener("203.0.113.10", 22),
                Some(deny_default.clone()),
                InternetReachable,
                true,
                "anywhere",
            ),
            (
                proc_listener("0.0.0.0", 80),
                Some(ufw(PAllow, &[])),
                InternetReachable,
                true,
                "policy is allow",
            ),
            (
                proc_listener("0.0.0.0", 80),
                Some(ufw(PAllow, &["deny tcp 80 any"])),
                FirewallBlocked,
                true,
                "blocked by 'deny tcp 80 any'",
            ),
            (
                proc_listener("0.0.0.0", 80),
                Some(ufw(PAllow, &["allow tcp 80 any", "deny tcp 80 any"])),
                InternetReachable,
                true,
                "first match",
            ),
            (
                proc_listener("0.0.0.0", 5432),
                Some(ufw(PDeny, &["allow tcp 5432 100.64.0.0/10"])),
                TailnetOnly,
                true,
                "open only to",
            ),
            (
                proc_listener("0.0.0.0", 5432),
                Some(ufw(PDeny, &["allow any - any tailscale0"])),
                TailnetOnly,
                true,
                "tailscale0",
            ),
            (
                proc_listener("0.0.0.0", 5432),
                Some(ufw(
                    PDeny,
                    &["allow tcp 5432 10.0.0.0/8", "allow tcp 5432 100.64.0.0/10"],
                )),
                PrivateNetworkOnly,
                true,
                "10.0.0.0/8",
            ),
            (
                proc_listener("0.0.0.0", 5432),
                Some(ufw(PDeny, &["allow tcp 5432 203.0.113.0/24"])),
                InternetReachable,
                true,
                "open only to",
            ),
            (
                proc_listener("0.0.0.0", 5432),
                Some(ufw(
                    PAllow,
                    &["allow tcp 5432 10.0.0.0/8", "deny tcp 5432 any"],
                )),
                PrivateNetworkOnly,
                true,
                "then 'deny tcp 5432 any'",
            ),
            (
                proc_listener("0.0.0.0", 6001),
                Some(ufw(PDeny, &["allow tcp 6000:6007 any"])),
                InternetReachable,
                true,
                "6000:6007",
            ),
            (
                proc_listener("0.0.0.0", 53),
                Some(ufw(PDeny, &["allow udp 53 any"])),
                FirewallBlocked,
                true,
                "policy",
            ),
            (
                proc_listener("0.0.0.0", 8080),
                Some(ufw(PDeny, &["allow tcp 8080 2001:db8::/32"])),
                FirewallBlocked,
                true,
                "policy",
            ),
            (
                proc_listener("::", 8080),
                Some(ufw(PDeny, &["allow tcp 8080 2001:db8::/32"])),
                InternetReachable,
                true,
                "2001:db8::/32",
            ),
            (
                proc_listener("0.0.0.0", 80),
                Some(ufw(PDeny, &["allow tcp 80 any lo"])),
                FirewallBlocked,
                true,
                "policy",
            ),
            (
                proc_listener("0.0.0.0", 80),
                Some(FirewallStatus {
                    unparsed_rules: 2,
                    ..ufw(PDeny, &["allow tcp 80 any"])
                }),
                InternetReachable,
                false,
                "anywhere",
            ),
            (
                proc_listener("garbage", 80),
                Some(ufw(PDeny, &[])),
                FirewallBlocked,
                false,
                "policy",
            ),
            (
                ctr_listener("127.0.0.1", 8080),
                Some(deny_default.clone()),
                LocalhostOnly,
                true,
                "loopback",
            ),
            (
                ctr_listener("100.88.12.34", 8080),
                Some(deny_default.clone()),
                TailnetOnly,
                true,
                "tailnet",
            ),
            (
                ctr_listener("", 8080),
                Some(deny_default.clone()),
                DockerBypassesUfw,
                true,
                "past UFW",
            ),
            (
                ctr_listener("0.0.0.0", 8080),
                Some(deny_default.clone()),
                DockerBypassesUfw,
                true,
                // G3-L5: the verb stays ("UFW would not allow it (...)").
                "UFW would not allow it (",
            ),
            (
                ctr_listener("0.0.0.0", 22),
                Some(deny_default.clone()),
                DockerBypassesUfw,
                true,
                "allow it anyway",
            ),
            (
                ctr_listener("0.0.0.0", 8080),
                None,
                InternetReachable,
                false,
                "unknown",
            ),
            (
                ctr_listener("0.0.0.0", 8080),
                Some(FirewallStatus {
                    active: false,
                    ..ufw(PAllow, &[])
                }),
                InternetReachable,
                true,
                "no firewall",
            ),
            (
                ctr_listener("::", 8080),
                Some(FirewallStatus {
                    backend: FirewallBackend::Nftables,
                    ..deny_default.clone()
                }),
                DockerBypassesUfw,
                true,
                "nftables input chain",
            ),
        ];
        for (i, (l, fw, class, certain, needle)) in cases.iter().enumerate() {
            let e = classify_listener(l, fw.as_ref());
            assert_eq!(
                e.class, *class,
                "case {i} {}:{}: {}",
                l.bind_addr, l.port, e.reason
            );
            assert_eq!(e.certain, *certain, "case {i} certainty: {}", e.reason);
            if *needle != "first match" {
                assert!(
                    e.reason.contains(needle),
                    "case {i}: {:?} lacks {needle:?}",
                    e.reason
                );
            }
            assert_eq!(e.port, l.port);
            assert_eq!(e.subject, l.subject);
        }
    }

    #[test]
    fn an_interface_scoped_rule_does_not_decide_for_other_interfaces() {
        // P3R2-M4: `in on wg0` / `in on eth0` rules cover one interface only.
        let l = proc_listener("0.0.0.0", 3306);
        // (default, rule, expected class, needle)
        let cases = [
            (
                PAllow,
                "deny tcp 3306 any wg0",
                InternetReachable,
                "default incoming policy is allow",
            ),
            (
                PAllow,
                "deny tcp 3306 any eth0",
                InternetReachable,
                "default incoming policy is allow",
            ),
            (
                PDeny,
                "deny tcp 3306 any eth0",
                FirewallBlocked,
                "default incoming policy blocks",
            ),
            (
                PDeny,
                "allow tcp 3306 any eth0",
                InternetReachable,
                "open only to",
            ),
            (
                PDeny,
                "allow tcp 3306 any wg0",
                InternetReachable,
                "open only to",
            ),
            (
                PDeny,
                "allow tcp 3306 10.0.0.0/8 eth0",
                PrivateNetworkOnly,
                "open only to",
            ),
        ];
        for (i, (default, rule, class, needle)) in cases.iter().enumerate() {
            let e = classify_listener(&l, Some(&ufw(*default, &[rule])));
            assert_eq!(e.class, *class, "case {i} {rule}: {}", e.reason);
            assert!(!e.certain, "case {i} {rule} is uncertain: {}", e.reason);
            assert!(
                e.reason.contains(needle),
                "case {i}: {:?} lacks {needle:?}",
                e.reason
            );
        }
    }

    #[test]
    fn a_drop_in_any_chain_wins() {
        let mut fw = ufw(PAllow, &[]);
        fw.backend = FirewallBackend::Nftables;
        fw.chains = vec![
            FirewallChain {
                id: "inet crabeye_managed input".into(),
                policy: PAllow,
                managed: true,
            },
            FirewallChain {
                id: "ip filter INPUT".into(),
                policy: PDeny,
                managed: false,
            },
        ];
        let mut allow = r("allow tcp 443 any", 0);
        allow.chain = "inet crabeye_managed input".into();
        let mut foreign = r("allow tcp 443 10.0.0.0/8", 0);
        foreign.chain = "ip filter INPUT".into();
        fw.rules = vec![allow, foreign];
        let e = classify_listener(&proc_listener("0.0.0.0", 443), Some(&fw));
        assert_eq!(e.class, PrivateNetworkOnly, "{}", e.reason);
        let e = classify_listener(&proc_listener("0.0.0.0", 80), Some(&fw));
        assert_eq!(e.class, FirewallBlocked, "{}", e.reason);
    }

    #[test]
    fn rule_ids_name_the_deciding_rules() {
        let fw = ufw(PDeny, &["allow tcp 22 any", "allow tcp 5432 100.64.0.0/10"]);
        let e = classify_listener(&proc_listener("0.0.0.0", 22), Some(&fw));
        assert_eq!(e.rule_ids, vec!["ufw:0".to_string()]);
        let e = classify_listener(&proc_listener("0.0.0.0", 5432), Some(&fw));
        assert_eq!(e.rule_ids, vec!["ufw:1".to_string()]);
    }

    #[test]
    fn wire_names_are_screaming_snake_case() {
        for (c, s) in [
            (InternetReachable, "INTERNET_REACHABLE"),
            (FirewallBlocked, "FIREWALL_BLOCKED"),
            (DockerBypassesUfw, "DOCKER_BYPASSES_UFW"),
            (TailnetOnly, "TAILNET_ONLY"),
            (PrivateNetworkOnly, "PRIVATE_NETWORK_ONLY"),
            (LocalhostOnly, "LOCALHOST_ONLY"),
        ] {
            assert_eq!(serde_json::to_string(&c).expect("ser"), format!("\"{s}\""));
        }
    }

    mod collection {
        use super::*;
        use crate::docker::{ContainerPort, ContainerState, DockerContainerInfo};
        use crate::process::{
            CgroupOwner, Exposure, ListeningPort, RiskTier, SeccompMode, SocketVisibility,
        };

        fn process(name: &str, pid: u32, ports: &[(&str, u16)]) -> ProcessInfo {
            ProcessInfo {
                pid,
                ppid: 1,
                start_time_ticks: 7,
                name: name.into(),
                cmdline: vec![],
                state: "S".into(),
                ruid: 0,
                euid: 0,
                rgid: 0,
                egid: 0,
                user: "root".into(),
                group: "root".into(),
                cgroup_owner: CgroupOwner::Other("/".into()),
                cpu_percent: 0.0,
                rss_bytes: 0,
                threads: 1,
                cap_eff_mask: 0,
                cap_prm_mask: 0,
                cap_eff: vec![],
                no_new_privs: false,
                seccomp: SeccompMode::Disabled,
                socket_visibility: SocketVisibility::Full,
                listening_ports: ports
                    .iter()
                    .map(|(b, p)| ListeningPort {
                        proto: Proto::Tcp,
                        bind_addr: (*b).into(),
                        port: *p,
                        exposure: Exposure::Public,
                    })
                    .collect(),
                risk_tier: RiskTier::Standard,
                protected: false,
            }
        }

        fn docker() -> DockerSnapshot {
            DockerSnapshot {
                ts_unix_ms: 1,
                state: ModuleState::Available,
                detail: None,
                engine_version: None,
                containers: vec![DockerContainerInfo {
                    id: ContainerId::parse(CID).expect("id"),
                    name: "blog-web-1".into(),
                    image: "nginx".into(),
                    state: ContainerState::Running,
                    status: "Up".into(),
                    health: None,
                    created_unix_ms: 0,
                    pid: Some(4000),
                    restart_count: 0,
                    compose_project: None,
                    compose_service: None,
                    ports: vec![
                        ContainerPort {
                            proto: Proto::Tcp,
                            container_port: 80,
                            host_ip: Some("0.0.0.0".into()),
                            host_port: Some(8080),
                            exposure: Some(Exposure::Public),
                        },
                        ContainerPort {
                            proto: Proto::Tcp,
                            container_port: 80,
                            host_ip: Some("::".into()),
                            host_port: Some(8080),
                            exposure: Some(Exposure::Public),
                        },
                        ContainerPort {
                            proto: Proto::Tcp,
                            container_port: 9000,
                            host_ip: None,
                            host_port: None,
                            exposure: None,
                        },
                    ],
                    protected_reason: None,
                }],
                stacks: vec![],
            }
        }

        #[test]
        fn docker_proxy_and_dual_stack_rows_fold_into_one_container_entry() {
            let procs = vec![
                process("docker-proxy", 900, &[("0.0.0.0", 8080), ("::", 8080)]),
                process("sshd", 812, &[("0.0.0.0", 22)]),
            ];
            let ls = listeners(&procs, Some(&docker()));
            assert_eq!(ls.len(), 2, "{ls:?}");
            assert!(ls.iter().any(|l| matches!(
                l.subject,
                ExposureSubject::Container {
                    container_port: 80,
                    ..
                }
            ) && l.port == 8080));
            assert!(ls.iter().any(
                |l| matches!(&l.subject, ExposureSubject::Process { name, .. } if name == "sshd")
            ));
            let lone_proxy = listeners(
                &[process("docker-proxy", 900, &[("0.0.0.0", 7000)])],
                Some(&docker()),
            );
            assert_eq!(
                lone_proxy.len(),
                2,
                "a docker-proxy port with no published container stays"
            );
        }

        #[test]
        fn effective_exposure_sorts_and_caps() {
            let procs = vec![
                process("sshd", 812, &[("0.0.0.0", 22)]),
                process("postgres", 813, &[("127.0.0.1", 5432)]),
            ];
            let fw = ufw(PDeny, &["allow tcp 22 any"]);
            let (entries, dropped) = effective_exposure(&procs, Some(&docker()), Some(&fw));
            assert_eq!(dropped, 0);
            let summary: Vec<(u16, ExposureClass)> =
                entries.iter().map(|e| (e.port, e.class)).collect();
            assert_eq!(
                summary,
                vec![
                    (22, InternetReachable),
                    (5432, LocalhostOnly),
                    (8080, DockerBypassesUfw)
                ]
            );
            let many: Vec<ProcessInfo> = (0..2100u32)
                .map(|i| {
                    process(
                        "x",
                        10_000 + i,
                        &[("127.0.0.1", 1024 + (i % 60_000) as u16)],
                    )
                })
                .collect();
            let (entries, dropped) = effective_exposure(&many, None, None);
            assert_eq!(entries.len(), MAX_EXPOSURE_ENTRIES);
            assert_eq!(dropped, 100);
        }
    }
}
