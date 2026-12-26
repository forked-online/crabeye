//! UFW: `status verbose` / `show added` parsing and the strict argv for
//! changes. Rules Crabeye adds carry `comment crabeye:<change id>`.

use crabeye_proto::firewall::{
    FirewallPolicy, FirewallRuleSpec, InterfaceName, PortRange, RuleAction, RuleProto,
    UFW_MANAGED_COMMENT_PREFIX,
};
use crabeye_proto::security::Cidr;

/// `Status: active` and the incoming default of `ufw status verbose`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UfwStatus {
    pub active: bool,
    pub default_incoming: Option<FirewallPolicy>,
}

pub fn parse_status(text: &str) -> UfwStatus {
    let active = text
        .lines()
        .any(|l| l.trim().eq_ignore_ascii_case("status: active"));
    let default_incoming = text.lines().find_map(|l| {
        let rest = l.trim().strip_prefix("Default:")?;
        rest.split(',').find_map(|part| {
            let part = part.trim();
            let word = part.strip_suffix("(incoming)")?.trim();
            policy_word(word)
        })
    });
    UfwStatus {
        active,
        default_incoming,
    }
}

/// `DEFAULT_INPUT_POLICY` of `/etc/default/ufw` (`"ACCEPT"`, `"DROP"`, `"REJECT"`).
pub fn defaults_input_policy(text: &str) -> Option<FirewallPolicy> {
    text.lines().find_map(|l| {
        let v = l.trim().strip_prefix("DEFAULT_INPUT_POLICY=")?;
        match v.trim().trim_matches('"') {
            "ACCEPT" => Some(FirewallPolicy::Allow),
            "DROP" => Some(FirewallPolicy::Deny),
            "REJECT" => Some(FirewallPolicy::Reject),
            _ => None,
        }
    })
}

fn policy_word(w: &str) -> Option<FirewallPolicy> {
    match w {
        "allow" => Some(FirewallPolicy::Allow),
        "deny" => Some(FirewallPolicy::Deny),
        "reject" => Some(FirewallPolicy::Reject),
        _ => None,
    }
}

/// One line of `ufw show added`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UfwRule {
    /// The command as UFW prints it, without the leading `ufw `.
    pub line: String,
    pub spec: Option<FirewallRuleSpec>,
    pub comment: Option<String>,
}

impl UfwRule {
    pub fn managed(&self) -> bool {
        self.comment
            .as_deref()
            .is_some_and(|c| c.starts_with(UFW_MANAGED_COMMENT_PREFIX))
    }
}

/// Split a UFW command line into words; `'...'` and `"..."` quote one word.
pub fn words(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut started = false;
    for c in line.chars() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => cur.push(c),
            None if c == '\'' || c == '"' => {
                quote = Some(c);
                started = true;
            }
            None if c.is_whitespace() => {
                if started {
                    out.push(std::mem::take(&mut cur));
                    started = false;
                }
            }
            None => {
                cur.push(c);
                started = true;
            }
        }
    }
    if started {
        out.push(cur);
    }
    out
}

fn parse_ports(text: &str) -> Option<PortRange> {
    if text.contains(',') {
        return None;
    }
    match text.split_once(':') {
        Some((a, b)) => PortRange::new(a.parse().ok()?, b.parse().ok()?).ok(),
        None => PortRange::single(text.parse().ok()?).ok(),
    }
}

fn parse_proto(text: &str) -> Option<RuleProto> {
    match text {
        "tcp" => Some(RuleProto::Tcp),
        "udp" => Some(RuleProto::Udp),
        "any" => Some(RuleProto::Any),
        _ => None,
    }
}

/// The comment of a rule (`comment 'x'`), wherever it stands.
fn comment_of(w: &[String]) -> Option<String> {
    w.iter()
        .position(|t| t == "comment")
        .and_then(|i| w.get(i + 1).cloned())
}

/// Parse the words after `ufw` into a spec, when representable.
pub fn parse_spec(w: &[String]) -> Option<FirewallRuleSpec> {
    let mut i = 0;
    let action = match w.first()?.as_str() {
        "allow" => RuleAction::Allow,
        "deny" => RuleAction::Deny,
        "reject" => RuleAction::Reject,
        "limit" => RuleAction::Limit,
        _ => return None,
    };
    i += 1;
    let mut interface = None;
    match w.get(i).map(String::as_str) {
        Some("in") => {
            i += 1;
            if w.get(i).map(String::as_str) == Some("on") {
                interface = Some(InterfaceName::parse(w.get(i + 1)?).ok()?);
                i += 2;
            }
        }
        Some("out" | "log" | "log-all" | "route") => return None,
        _ => {}
    }
    let rest: Vec<&str> = w[i..]
        .iter()
        .map(String::as_str)
        .take_while(|t| *t != "comment")
        .collect();
    let mut proto = RuleProto::Any;
    let mut port: Option<PortRange> = None;
    let mut source: Option<Cidr> = None;
    match rest.first() {
        None => {
            interface.as_ref()?;
        }
        Some(&("proto" | "from" | "to")) => {
            let mut j = 0;
            let mut seen_to = false;
            while j < rest.len() {
                match rest[j] {
                    "proto" => {
                        proto = parse_proto(rest.get(j + 1)?)?;
                        j += 2;
                    }
                    "from" => {
                        let src = *rest.get(j + 1)?;
                        if src != "any" {
                            source = Some(Cidr::parse(src).ok()?);
                        }
                        j += 2;
                    }
                    "to" => {
                        if *rest.get(j + 1)? != "any" {
                            return None;
                        }
                        seen_to = true;
                        j += 2;
                    }
                    "port" if seen_to => {
                        port = Some(parse_ports(rest.get(j + 1)?)?);
                        j += 2;
                    }
                    _ => return None,
                }
            }
        }
        Some(single) => {
            if rest.len() != 1 {
                return None;
            }
            let (p, pr) = match single.split_once('/') {
                Some((p, pr)) => (p, parse_proto(pr)?),
                None => (*single, RuleProto::Any),
            };
            port = Some(parse_ports(p)?);
            proto = pr;
        }
    }
    let spec = FirewallRuleSpec {
        action,
        proto,
        port,
        source,
        interface,
    };
    spec.validate().ok()?;
    Some(spec)
}

/// Every user rule of `ufw show added`, de-duplicated (IPv6 twins are one).
pub fn parse_show_added(text: &str) -> Vec<UfwRule> {
    let mut out: Vec<UfwRule> = Vec::new();
    for line in text.lines() {
        let Some(cmd) = line.trim().strip_prefix("ufw ") else {
            continue;
        };
        let cmd = cmd.trim().to_string();
        if out.iter().any(|r| r.line == cmd) {
            continue;
        }
        let w = words(&cmd);
        out.push(UfwRule {
            spec: parse_spec(&w),
            comment: comment_of(&w),
            line: cmd,
        });
    }
    out
}

/// The rule words for `spec` (as UFW's full syntax), with `comment`.
pub fn rule_words(spec: &FirewallRuleSpec, comment: Option<&str>) -> Vec<String> {
    let mut w: Vec<String> = vec![spec.action.as_str().to_string()];
    if let Some(i) = &spec.interface {
        w.extend(["in".into(), "on".into(), i.as_str().to_string()]);
    }
    match spec.proto {
        RuleProto::Tcp => w.extend(["proto".into(), "tcp".into()]),
        RuleProto::Udp => w.extend(["proto".into(), "udp".into()]),
        RuleProto::Any => {}
    }
    w.push("from".into());
    w.push(match &spec.source {
        Some(s) if !s.is_any() => s.to_string(),
        _ => "any".into(),
    });
    w.extend(["to".into(), "any".into()]);
    if let Some(p) = &spec.port {
        w.extend(["port".into(), p.to_string()]);
    }
    if let Some(c) = comment {
        w.extend(["comment".into(), c.to_string()]);
    }
    w
}

/// `ufw [prepend] <rule> comment crabeye:<id>` (deny/reject are prepended so
/// they take effect before existing allows).
pub fn add_argv(spec: &FirewallRuleSpec, change_id: &str) -> Vec<String> {
    let comment = format!("{UFW_MANAGED_COMMENT_PREFIX}{change_id}");
    let mut argv = Vec::new();
    if spec.action.blocks() {
        argv.push("prepend".to_string());
    }
    argv.extend(rule_words(spec, Some(&comment)));
    argv
}

/// `ufw --force delete <rule as added>`.
pub fn delete_argv(spec: &FirewallRuleSpec, comment: Option<&str>) -> Vec<String> {
    let mut argv = vec!["--force".to_string(), "delete".to_string()];
    argv.extend(rule_words(spec, comment));
    argv
}

/// `ufw default <policy> incoming`.
pub fn default_argv(policy: FirewallPolicy) -> Vec<String> {
    let word = match policy {
        FirewallPolicy::Allow => "allow",
        FirewallPolicy::Deny => "deny",
        FirewallPolicy::Reject => "reject",
    };
    vec!["default".into(), word.into(), "incoming".into()]
}
