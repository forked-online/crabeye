//! nftables: `nft -j list ruleset` parsing (input base chains, best-effort
//! rule specs) and the text of Crabeye's own table `inet crabeye_managed`,
//! the only table the helper ever writes (one atomic `nft -f` transaction).

use serde_json::Value;

use crabeye_proto::firewall::{
    FirewallPolicy, FirewallRuleSpec, InterfaceName, PortRange, RuleAction, RuleProto,
    LOOPBACK_INTERFACE, NFT_MANAGED_FAMILY, NFT_MANAGED_TABLE, TAILSCALE_INTERFACE,
    UFW_MANAGED_COMMENT_PREFIX,
};
use crabeye_proto::security::Cidr;

/// Comment on every preamble rule of the managed chain.
pub const PREAMBLE_COMMENT: &str = "crabeye-preamble";
/// The managed input chain's name.
pub const MANAGED_CHAIN: &str = "input";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NftChain {
    pub family: String,
    pub table: String,
    pub name: String,
    pub hook: Option<String>,
    pub policy: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NftRule {
    pub family: String,
    pub table: String,
    pub chain: String,
    pub handle: u64,
    pub spec: Option<FirewallRuleSpec>,
    pub comment: Option<String>,
    pub raw: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ruleset {
    pub tables: Vec<(String, String)>,
    pub chains: Vec<NftChain>,
    pub rules: Vec<NftRule>,
}

impl Ruleset {
    pub fn input_chains(&self) -> impl Iterator<Item = &NftChain> {
        self.chains.iter().filter(|c| c.hook.as_deref() == Some("input"))
    }

    pub fn has_managed_table(&self) -> bool {
        self.tables
            .iter()
            .any(|(f, n)| f == NFT_MANAGED_FAMILY && n == NFT_MANAGED_TABLE)
    }

    /// Docker's iptables-nft chains (`DOCKER`, `DOCKER-USER`, ...).
    pub fn docker_chains(&self) -> bool {
        self.chains.iter().any(|c| c.name.starts_with("DOCKER"))
    }
}

fn s(v: &Value, k: &str) -> Option<String> {
    v.get(k).and_then(Value::as_str).map(str::to_string)
}

/// Parse `nft -j list ruleset` (or `list table`).
pub fn parse_ruleset(text: &str) -> Result<Ruleset, String> {
    let v: Value = serde_json::from_str(text).map_err(|e| format!("nft -j output: {e}"))?;
    let items = v
        .get("nftables")
        .and_then(Value::as_array)
        .ok_or("nft -j output has no nftables array")?;
    let mut rs = Ruleset::default();
    for item in items {
        if let Some(t) = item.get("table") {
            if let (Some(f), Some(n)) = (s(t, "family"), s(t, "name")) {
                rs.tables.push((f, n));
            }
        } else if let Some(c) = item.get("chain") {
            rs.chains.push(NftChain {
                family: s(c, "family").unwrap_or_default(),
                table: s(c, "table").unwrap_or_default(),
                name: s(c, "name").unwrap_or_default(),
                hook: s(c, "hook"),
                policy: s(c, "policy"),
            });
        } else if let Some(r) = item.get("rule") {
            let expr = r.get("expr").and_then(Value::as_array).cloned().unwrap_or_default();
            rs.rules.push(NftRule {
                family: s(r, "family").unwrap_or_default(),
                table: s(r, "table").unwrap_or_default(),
                chain: s(r, "chain").unwrap_or_default(),
                handle: r.get("handle").and_then(Value::as_u64).unwrap_or(0),
                spec: parse_expr(&expr),
                comment: s(r, "comment"),
                raw: render_expr(&expr),
            });
        }
    }
    Ok(rs)
}

fn port_of(v: &Value) -> Option<PortRange> {
    if let Some(n) = v.as_u64() {
        return PortRange::single(u16::try_from(n).ok()?).ok();
    }
    let r = v.get("range")?.as_array()?;
    let a = u16::try_from(r.first()?.as_u64()?).ok()?;
    let b = u16::try_from(r.get(1)?.as_u64()?).ok()?;
    PortRange::new(a, b).ok()
}

fn cidr_of(v: &Value) -> Option<Cidr> {
    if let Some(a) = v.as_str() {
        return Cidr::parse(a).ok();
    }
    let p = v.get("prefix")?;
    let addr = p.get("addr")?.as_str()?;
    let len = p.get("len")?.as_u64()?;
    Cidr::parse(&format!("{addr}/{len}")).ok()
}

/// Best-effort spec of one rule; `None` for anything outside the subset
/// (sets, ct state, marks, jumps, NAT ...).
pub fn parse_expr(expr: &[Value]) -> Option<FirewallRuleSpec> {
    let mut action = None;
    let mut proto = RuleProto::Any;
    let mut proto_set = false;
    let mut port = None;
    let mut source = None;
    let mut interface = None;
    for e in expr {
        if action.is_some() {
            return None;
        }
        if e.get("counter").is_some() {
            continue;
        }
        if e.get("accept").is_some() {
            action = Some(RuleAction::Allow);
            continue;
        }
        if e.get("drop").is_some() {
            action = Some(RuleAction::Deny);
            continue;
        }
        if e.get("reject").is_some() {
            action = Some(RuleAction::Reject);
            continue;
        }
        let m = e.get("match")?;
        if m.get("op").and_then(Value::as_str) != Some("==") {
            return None;
        }
        let left = m.get("left")?;
        let right = m.get("right")?;
        if let Some(meta) = left.get("meta") {
            match meta.get("key")?.as_str()? {
                "iifname" => interface = Some(InterfaceName::parse(right.as_str()?).ok()?),
                "l4proto" => {
                    proto_set = true;
                    proto = match right.as_str() {
                        Some("tcp") => RuleProto::Tcp,
                        Some("udp") => RuleProto::Udp,
                        _ => {
                            let set = right.get("set")?.as_array()?;
                            let mut names: Vec<&str> = set.iter().filter_map(Value::as_str).collect();
                            names.sort_unstable();
                            if names != ["tcp", "udp"] {
                                return None;
                            }
                            RuleProto::Any
                        }
                    };
                }
                _ => return None,
            }
        } else {
            let pl = left.get("payload")?;
            let protocol = pl.get("protocol")?.as_str()?;
            let field = pl.get("field")?.as_str()?;
            match (protocol, field) {
                ("tcp" | "udp", "dport") => {
                    let p = if protocol == "tcp" { RuleProto::Tcp } else { RuleProto::Udp };
                    if proto_set && proto != p {
                        return None;
                    }
                    proto = p;
                    port = Some(port_of(right)?);
                }
                ("th", "dport") => port = Some(port_of(right)?),
                ("ip" | "ip6", "saddr") => source = Some(cidr_of(right)?),
                _ => return None,
            }
        }
    }
    let spec = FirewallRuleSpec {
        action: action?,
        proto,
        port,
        source,
        interface,
    };
    spec.validate().ok()?;
    Some(spec)
}

/// A short nft-like text of an expression list (JSON for unknown parts).
pub fn render_expr(expr: &[Value]) -> String {
    let mut parts: Vec<String> = Vec::new();
    for e in expr {
        let text = if let Some(m) = e.get("match") {
            let left = m.get("left").cloned().unwrap_or(Value::Null);
            let right = m.get("right").cloned().unwrap_or(Value::Null);
            let l = if let Some(meta) = left.get("meta") {
                meta.get("key").and_then(Value::as_str).unwrap_or("meta").to_string()
            } else if let Some(pl) = left.get("payload") {
                format!(
                    "{} {}",
                    pl.get("protocol").and_then(Value::as_str).unwrap_or("?"),
                    pl.get("field").and_then(Value::as_str).unwrap_or("?")
                )
            } else if let Some(ct) = left.get("ct") {
                format!("ct {}", ct.get("key").and_then(Value::as_str).unwrap_or("?"))
            } else {
                left.to_string()
            };
            let r = match &right {
                Value::String(s) => s.clone(),
                Value::Number(n) => n.to_string(),
                other => {
                    if let Some(p) = other.get("prefix") {
                        format!(
                            "{}/{}",
                            p.get("addr").and_then(Value::as_str).unwrap_or("?"),
                            p.get("len").and_then(Value::as_u64).unwrap_or(0)
                        )
                    } else if let Some(r) = other.get("range").and_then(Value::as_array) {
                        format!(
                            "{}-{}",
                            r.first().map(Value::to_string).unwrap_or_default(),
                            r.get(1).map(Value::to_string).unwrap_or_default()
                        )
                    } else {
                        other.to_string()
                    }
                }
            };
            format!("{l} {r}")
        } else if let Some(obj) = e.as_object() {
            obj.keys().next().cloned().unwrap_or_default()
        } else {
            e.to_string()
        };
        parts.push(text);
    }
    let mut out = parts.join(" ");
    if out.len() > 300 {
        out.truncate(300);
    }
    out
}

/// nft syntax of one managed rule.
pub fn render_rule(spec: &FirewallRuleSpec, comment: &str) -> Result<String, String> {
    if spec.action == RuleAction::Limit {
        return Err("limit rules need UFW (the nftables backend has no equivalent here)".into());
    }
    let mut w: Vec<String> = Vec::new();
    if let Some(i) = &spec.interface {
        w.push(format!("iifname \"{i}\""));
    }
    if let Some(src) = spec.source.filter(|s| !s.is_any()) {
        w.push(format!("{} saddr {src}", if src.is_ipv4() { "ip" } else { "ip6" }));
    }
    let port = spec.port.map(|p| {
        if p.is_single() {
            p.start.to_string()
        } else {
            format!("{}-{}", p.start, p.end)
        }
    });
    match (spec.proto, port) {
        (RuleProto::Tcp, Some(p)) => w.push(format!("tcp dport {p}")),
        (RuleProto::Udp, Some(p)) => w.push(format!("udp dport {p}")),
        (RuleProto::Tcp, None) => w.push("meta l4proto tcp".into()),
        (RuleProto::Udp, None) => w.push("meta l4proto udp".into()),
        (RuleProto::Any, Some(p)) => w.push(format!("meta l4proto {{ tcp, udp }} th dport {p}")),
        (RuleProto::Any, None) => {}
    }
    w.push(
        match spec.action {
            RuleAction::Allow | RuleAction::Limit => "accept",
            RuleAction::Deny => "drop",
            RuleAction::Reject => "reject",
        }
        .to_string(),
    );
    w.push(format!("comment \"{comment}\""));
    Ok(w.join(" "))
}

/// A managed rule with its comment (`crabeye:<id>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedRule {
    pub spec: FirewallRuleSpec,
    pub comment: String,
}

/// The managed table's user rules and policy, read back from the ruleset.
pub fn managed_state(rs: &Ruleset) -> (Vec<(u64, ManagedRule)>, FirewallPolicy) {
    let rules = rs
        .rules
        .iter()
        .filter(|r| {
            r.family == NFT_MANAGED_FAMILY && r.table == NFT_MANAGED_TABLE && r.chain == MANAGED_CHAIN
        })
        .filter_map(|r| {
            let comment = r.comment.clone()?;
            if !comment.starts_with(UFW_MANAGED_COMMENT_PREFIX) {
                return None;
            }
            Some((r.handle, ManagedRule { spec: r.spec.clone()?, comment }))
        })
        .collect();
    let policy = rs
        .chains
        .iter()
        .find(|c| {
            c.family == NFT_MANAGED_FAMILY && c.table == NFT_MANAGED_TABLE && c.name == MANAGED_CHAIN
        })
        .and_then(|c| c.policy.as_deref())
        .map_or(FirewallPolicy::Allow, |p| {
            if p == "drop" {
                FirewallPolicy::Deny
            } else {
                FirewallPolicy::Allow
            }
        });
    (rules, policy)
}

const HEAD: &str = "table inet crabeye_managed\ndelete table inet crabeye_managed\n";

/// The whole managed table: protected preamble first, then `rules` in order.
pub fn render_table(rules: &[ManagedRule], policy: FirewallPolicy, ssh_ports: &[u16]) -> Result<String, String> {
    let policy = if policy.blocks() { "drop" } else { "accept" };
    let ssh = ssh_ports.iter().map(u16::to_string).collect::<Vec<_>>().join(", ");
    let mut out = String::from(HEAD);
    out.push_str("table inet crabeye_managed {\n");
    out.push_str(&format!("\tchain {MANAGED_CHAIN} {{\n"));
    out.push_str(&format!("\t\ttype filter hook input priority filter - 1; policy {policy};\n"));
    for line in [
        format!("iifname \"{LOOPBACK_INTERFACE}\" accept"),
        "ct state established,related accept".to_string(),
        // P3-B4: what a host needs to stay on the network, which conntrack
        // does not mark established: IPv6 neighbour/router discovery (only
        // on-link, hop limit 255, RFC 4861), MLD from link-local (switches
        // with MLD snooping stop forwarding NS otherwise), ICMP errors (PMTU,
        // unreachable), DHCPv4 and DHCPv6 replies (lease renewals).
        "icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255 accept".to_string(),
        "icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept".to_string(),
        "ip6 saddr fe80::/10 icmpv6 type { mld-listener-query, mld-listener-report, mld-listener-done, mld2-listener-report } accept".to_string(),
        "icmp type { destination-unreachable, time-exceeded, parameter-problem } accept".to_string(),
        "meta nfproto ipv4 udp sport 67 udp dport 68 accept".to_string(),
        "ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept".to_string(),
        format!("iifname \"{TAILSCALE_INTERFACE}\" accept"),
        "ip saddr 100.64.0.0/10 accept".to_string(),
        "ip6 saddr fd7a:115c:a1e0::/48 accept".to_string(),
        format!("tcp dport {{ {ssh} }} accept"),
    ] {
        out.push_str(&format!("\t\t{line} comment \"{PREAMBLE_COMMENT}\"\n"));
    }
    for r in rules {
        out.push_str(&format!("\t\t{}\n", render_rule(&r.spec, &r.comment)?));
    }
    out.push_str("\t}\n}\n");
    Ok(out)
}

/// Restore text: drop the managed table and re-create it from a saved
/// `nft list table` (or only drop it when it did not exist).
pub fn restore_text(saved: Option<&str>) -> String {
    let mut out = String::from(HEAD);
    if let Some(t) = saved {
        out.push_str(t);
        if !t.ends_with('\n') {
            out.push('\n');
        }
    }
    out
}
