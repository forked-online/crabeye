//! Phase 3 shared security primitives: validated addresses and CIDR blocks,
//! the protected-address guard (loopback, Tailscale, the hub, the operator) and
//! the `Security` topic snapshot.

use std::fmt;
use std::net::IpAddr;

use ipnet::{IpNet, Ipv4Net};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::capabilities::ModuleState;
use crate::exposure::ExposureEntry;
use crate::fail2ban::Fail2banSnapshot;
use crate::firewall::FirewallStatus;

/// Longest CIDR text accepted (`ffff:...:ffff/128` is 43 characters).
pub const CIDR_TEXT_MAX_LEN: usize = 64;

/// Most hub or operator addresses one action may carry.
pub const MAX_PROTECTED_IPS: usize = 16;

/// Addresses that must never be banned, denied or un-whitelisted, with the
/// label shown in a refusal. IPv4-mapped IPv6 forms are folded to IPv4 first.
pub const PROTECTED_RANGES: &[(&str, &str)] = &[
    ("127.0.0.0/8", "loopback (127.0.0.0/8)"),
    ("::1/128", "IPv6 loopback (::1)"),
    ("100.64.0.0/10", "Tailscale (100.64.0.0/10)"),
    (
        "fd7a:115c:a1e0::/48",
        "Tailscale IPv6 (fd7a:115c:a1e0::/48)",
    ),
];

/// Tailnet address ranges (IPv4 CGNAT and Tailscale's IPv6 ULA).
pub const TAILNET_RANGES: &[&str] = &["100.64.0.0/10", "fd7a:115c:a1e0::/48"];

/// Private and link-local ranges (reachable from a LAN, not the internet).
pub const PRIVATE_RANGES: &[&str] = &[
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "fc00::/7",
    "fe80::/10",
];

/// Why a Phase 3 value was rejected at decode time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValueError {
    Empty,
    TooLong {
        len: usize,
        max: usize,
    },
    /// A leading `-` could be read as a command-line option.
    LeadingDash,
    InvalidChar(char),
    /// Not an IP address or CIDR block.
    BadAddress(String),
    /// `10.1.2.3/24`: the block has host bits set; `canonical` is the block meant.
    HostBitsSet {
        canonical: String,
    },
    /// Port 0, or a range whose end is below its start.
    BadPortRange {
        start: u16,
        end: u16,
    },
    /// A port range needs `tcp` or `udp` (UFW refuses ranges for both).
    RangeNeedsProto,
    /// `.` and `..` are not names.
    Reserved,
}

impl fmt::Display for ValueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ValueError::Empty => write!(f, "value is empty"),
            ValueError::TooLong { len, max } => {
                write!(f, "value is {len} characters, longer than {max}")
            }
            ValueError::LeadingDash => write!(f, "value must not start with '-'"),
            ValueError::InvalidChar(c) => write!(f, "value contains the character {c:?}"),
            ValueError::BadAddress(text) => {
                write!(f, "{text:?} is not an IP address or CIDR block")
            }
            ValueError::HostBitsSet { canonical } => {
                write!(f, "the block has host bits set; did you mean {canonical}?")
            }
            ValueError::BadPortRange { start, end } => {
                write!(
                    f,
                    "port range {start}:{end} is invalid (1..=65535, start <= end)"
                )
            }
            ValueError::RangeNeedsProto => {
                write!(f, "a port range needs proto tcp or udp")
            }
            ValueError::Reserved => write!(f, "'.' and '..' are not valid names"),
        }
    }
}

impl std::error::Error for ValueError {}

/// Fold an IPv4-mapped IPv6 address (`::ffff:1.2.3.4`) to its IPv4 form.
/// Every guard compares canonical addresses.
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    ip.to_canonical()
}

/// A CIDR block with host bits zero. A bare address parses as a host block
/// (`/32`, `/128`), and an IPv4-mapped IPv6 block of prefix >= 96 becomes the
/// IPv4 block it maps (`::ffff:10.0.0.0/104` -> `10.0.0.0/8`). Zone ids,
/// whitespace and anything outside `[0-9A-Fa-f.:/]` are rejected, so the text
/// is safe as one argv element and in the Fail2ban whitelist file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, TS)]
#[serde(try_from = "String", into = "String")]
#[ts(export, type = "string")]
pub struct Cidr(IpNet);

impl Cidr {
    pub fn parse(text: &str) -> Result<Self, ValueError> {
        if text.is_empty() {
            return Err(ValueError::Empty);
        }
        if text.len() > CIDR_TEXT_MAX_LEN {
            return Err(ValueError::TooLong {
                len: text.len(),
                max: CIDR_TEXT_MAX_LEN,
            });
        }
        if let Some(c) = text
            .chars()
            .find(|c| !(c.is_ascii_hexdigit() || matches!(c, '.' | ':' | '/')))
        {
            return Err(ValueError::InvalidChar(c));
        }
        let bad = || ValueError::BadAddress(text.to_string());
        let net = if text.contains('/') {
            text.parse::<IpNet>().map_err(|_| bad())?
        } else {
            IpNet::from(text.parse::<IpAddr>().map_err(|_| bad())?)
        };
        let net = canonical_net(net);
        let trunc = net.trunc();
        if trunc != net {
            return Err(ValueError::HostBitsSet {
                canonical: trunc.to_string(),
            });
        }
        Ok(Self(net))
    }

    /// The host block of one address (canonical).
    pub fn from_ip(ip: IpAddr) -> Self {
        Self(IpNet::from(canonical_ip(ip)))
    }

    pub fn net(&self) -> IpNet {
        self.0
    }

    pub fn prefix_len(&self) -> u8 {
        self.0.prefix_len()
    }

    pub fn is_ipv4(&self) -> bool {
        matches!(self.0, IpNet::V4(_))
    }

    /// `0.0.0.0/0` or `::/0`.
    pub fn is_any(&self) -> bool {
        self.0.prefix_len() == 0
    }

    /// A single address (`/32` or `/128`).
    pub fn is_host(&self) -> bool {
        self.0.prefix_len() == self.0.max_prefix_len()
    }

    pub fn contains_ip(&self, ip: IpAddr) -> bool {
        self.0.contains(&canonical_ip(ip))
    }

    /// `self` holds every address of `other`.
    pub fn contains(&self, other: &Cidr) -> bool {
        self.0.contains(&other.0)
    }

    /// The blocks share at least one address (one contains the other).
    pub fn overlaps(&self, other: &Cidr) -> bool {
        self.0.contains(&other.0) || other.0.contains(&self.0)
    }
}

fn canonical_net(net: IpNet) -> IpNet {
    if let IpNet::V6(v6) = net {
        if let Some(v4) = v6.addr().to_ipv4_mapped() {
            if v6.prefix_len() >= 96 {
                if let Ok(n) = Ipv4Net::new(v4, v6.prefix_len() - 96) {
                    return IpNet::V4(n);
                }
            }
        }
    }
    net
}

impl TryFrom<String> for Cidr {
    type Error = ValueError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Cidr::parse(&value)
    }
}

impl From<Cidr> for String {
    fn from(value: Cidr) -> Self {
        value.0.to_string()
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

fn ranges(list: &[&str]) -> Vec<Cidr> {
    list.iter().filter_map(|c| Cidr::parse(c).ok()).collect()
}

/// The address lies in a tailnet range (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`).
pub fn is_tailnet_ip(ip: IpAddr) -> bool {
    ranges(TAILNET_RANGES).iter().any(|r| r.contains_ip(ip))
}

/// The address is private or link-local (RFC 1918, ULA outside the tailnet, `fe80::/10`).
pub fn is_private_ip(ip: IpAddr) -> bool {
    !is_tailnet_ip(ip) && ranges(PRIVATE_RANGES).iter().any(|r| r.contains_ip(ip))
}

/// Addresses the hub passes with every Phase 3 action (`ExecuteAction.protected_ips`)
/// and the agent passes on to `crabeye-sec-helper`: the hub's own addresses and
/// the operators' (the address the UI request came from, plus every open
/// `/ws/ui` connection). Absent on the wire when empty.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct ProtectedIps {
    #[serde(default)]
    pub hub: Vec<IpAddr>,
    #[serde(default)]
    pub operators: Vec<IpAddr>,
}

impl ProtectedIps {
    pub fn is_empty(&self) -> bool {
        self.hub.is_empty() && self.operators.is_empty()
    }

    /// Both lists canonical, de-duplicated and capped at [`MAX_PROTECTED_IPS`] each.
    pub fn normalized(&self) -> Self {
        let norm = |list: &[IpAddr]| {
            let mut out: Vec<IpAddr> = Vec::new();
            for ip in list.iter().map(|ip| canonical_ip(*ip)) {
                if !out.contains(&ip) && out.len() < MAX_PROTECTED_IPS {
                    out.push(ip);
                }
            }
            out
        };
        Self {
            hub: norm(&self.hub),
            operators: norm(&self.operators),
        }
    }

    /// Union of both (the agent adds the hub address its own connection sees).
    pub fn merged(&self, other: &ProtectedIps) -> Self {
        Self {
            hub: self.hub.iter().chain(&other.hub).copied().collect(),
            operators: self
                .operators
                .iter()
                .chain(&other.operators)
                .copied()
                .collect(),
        }
        .normalized()
    }
}

/// Why `ip` may not be banned (or denied as a host), or `None`. Refuses the
/// unspecified, multicast and broadcast addresses, [`PROTECTED_RANGES`], the
/// hub and the operators. Compares canonical forms, so `::ffff:127.0.0.1` is loopback.
pub fn ip_protection_reason(ip: IpAddr, protected: &ProtectedIps) -> Option<String> {
    let ip = canonical_ip(ip);
    if ip.is_unspecified() {
        return Some(format!("{ip} is the unspecified address, not a host"));
    }
    let broadcast = matches!(ip, IpAddr::V4(v4) if v4.is_broadcast());
    if ip.is_multicast() || broadcast {
        return Some(format!("{ip} is not a unicast host address"));
    }
    for (range, label) in PROTECTED_RANGES {
        if Cidr::parse(range).is_ok_and(|r| r.contains_ip(ip)) {
            return Some(format!("protected address: {ip} is {label}"));
        }
    }
    let p = protected.normalized();
    if p.hub.contains(&ip) {
        return Some(format!("protected address: {ip} is the hub's address"));
    }
    if p.operators.contains(&ip) {
        return Some(format!(
            "protected address: {ip} is an operator's address (a Crabeye UI connects from it)"
        ));
    }
    None
}

/// Why a block may not be denied or un-whitelisted, or `None`: it overlaps a
/// [`PROTECTED_RANGES`] entry or holds the hub's or an operator's address.
pub fn cidr_protection_reason(cidr: &Cidr, protected: &ProtectedIps) -> Option<String> {
    for (range, label) in PROTECTED_RANGES {
        if Cidr::parse(range).is_ok_and(|r| r.overlaps(cidr)) {
            return Some(format!("{cidr} overlaps {label}"));
        }
    }
    let p = protected.normalized();
    if let Some(ip) = p.hub.iter().find(|ip| cidr.contains_ip(**ip)) {
        return Some(format!("{cidr} contains the hub's address {ip}"));
    }
    if let Some(ip) = p.operators.iter().find(|ip| cidr.contains_ip(**ip)) {
        return Some(format!("{cidr} contains an operator's address {ip}"));
    }
    None
}

/// The `Security` topic frame: one node's Fail2ban, firewall and Effective
/// Exposure view. Sent on subscribe, every [`SECURITY_SNAPSHOT_INTERVAL_MS`]
/// and after every security action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct SecuritySnapshot {
    pub ts_unix_ms: i64,
    /// `crabeye-sec-helper`: Available (ran as root), Restricted (no sudo
    /// rights, or ran unprivileged), Unavailable (not installed).
    pub helper: ModuleState,
    pub helper_detail: Option<String>,
    pub fail2ban: Fail2banSnapshot,
    pub firewall: FirewallStatus,
    pub exposure: Vec<ExposureEntry>,
    /// Entries left out past [`crate::MAX_EXPOSURE_ENTRIES`].
    pub exposure_truncated: u32,
}

/// How often the agent re-sends the `Security` snapshot while subscribed.
pub const SECURITY_SNAPSHOT_INTERVAL_MS: u64 = 10_000;

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("test ip")
    }

    fn cidr(s: &str) -> Cidr {
        Cidr::parse(s).expect("test cidr")
    }

    fn ops(hub: &[&str], operators: &[&str]) -> ProtectedIps {
        ProtectedIps {
            hub: hub.iter().map(|s| ip(s)).collect(),
            operators: operators.iter().map(|s| ip(s)).collect(),
        }
    }

    #[test]
    fn canonical_ip_folds_mapped_ipv6() {
        assert_eq!(canonical_ip(ip("::ffff:127.0.0.1")), ip("127.0.0.1"));
        assert_eq!(canonical_ip(ip("::ffff:100.64.1.2")), ip("100.64.1.2"));
        assert_eq!(canonical_ip(ip("2001:db8::1")), ip("2001:db8::1"));
        assert_eq!(canonical_ip(ip("1.2.3.4")), ip("1.2.3.4"));
    }

    #[test]
    fn cidr_parses_blocks_and_bare_addresses() {
        assert_eq!(cidr("10.0.0.0/8").to_string(), "10.0.0.0/8");
        assert_eq!(cidr("203.0.113.7").to_string(), "203.0.113.7/32");
        assert_eq!(cidr("2001:db8::/32").to_string(), "2001:db8::/32");
        assert_eq!(cidr("2001:db8::1").to_string(), "2001:db8::1/128");
        assert!(cidr("203.0.113.7").is_host());
        assert!(cidr("0.0.0.0/0").is_any());
        assert!(cidr("::/0").is_any());
        assert!(cidr("10.0.0.0/8").is_ipv4());
        assert!(!cidr("::/0").is_ipv4());
    }

    #[test]
    fn cidr_folds_ipv4_mapped_blocks() {
        assert_eq!(cidr("::ffff:10.0.0.0/104").to_string(), "10.0.0.0/8");
        assert_eq!(cidr("::ffff:127.0.0.1").to_string(), "127.0.0.1/32");
        assert!(cidr("::ffff:127.0.0.1").is_ipv4());
    }

    #[test]
    fn cidr_rejects_host_bits_with_the_canonical_hint() {
        assert_eq!(
            Cidr::parse("10.1.2.3/24"),
            Err(ValueError::HostBitsSet {
                canonical: "10.1.2.0/24".into()
            })
        );
        assert_eq!(
            Cidr::parse("2001:db8::1/64"),
            Err(ValueError::HostBitsSet {
                canonical: "2001:db8::/64".into()
            })
        );
    }

    #[test]
    fn cidr_rejects_hostile_text() {
        assert_eq!(Cidr::parse(""), Err(ValueError::Empty));
        for (bad, c) in [
            ("1.2.3.4; reboot", ';'),
            (" 1.2.3.4", ' '),
            ("1.2.3.4\n", '\n'),
            ("fe80::1%eth0", '%'),
            ("-1.2.3.4", '-'),
            ("$(id)", '$'),
            ("10.0.0.0/8 ", ' '),
            ("1.2.3.4,5.6.7.8", ','),
            ("example.com", 'x'),
        ] {
            assert_eq!(Cidr::parse(bad), Err(ValueError::InvalidChar(c)), "{bad:?}");
        }
        for bad in [
            "1.2.3.4/33",
            "::/129",
            "1.2.3",
            "1.2.3.4/",
            "/8",
            "1.2.3.4/8/8",
            "::::",
        ] {
            assert!(
                matches!(Cidr::parse(bad), Err(ValueError::BadAddress(_))),
                "{bad:?}"
            );
        }
        assert!(matches!(
            Cidr::parse(&"1".repeat(65)),
            Err(ValueError::TooLong { len: 65, max: 64 })
        ));
    }

    #[test]
    fn cidr_wire_is_a_string_and_validates_on_decode() {
        let c = cidr("192.168.1.0/24");
        let text = serde_json::to_string(&c).expect("ser");
        assert_eq!(text, r#""192.168.1.0/24""#);
        assert_eq!(serde_json::from_str::<Cidr>(&text).expect("de"), c);
        assert!(serde_json::from_str::<Cidr>(r#""192.168.1.1/24""#).is_err());
        assert!(serde_json::from_str::<Cidr>(r#""1.2.3.4 && id""#).is_err());
    }

    #[test]
    fn cidr_containment_and_overlap() {
        let tailnet = cidr("100.64.0.0/10");
        assert!(tailnet.contains_ip(ip("100.100.1.1")));
        assert!(tailnet.contains_ip(ip("::ffff:100.100.1.1")));
        assert!(!tailnet.contains_ip(ip("100.128.0.1")));
        assert!(cidr("100.0.0.0/8").overlaps(&tailnet));
        assert!(tailnet.overlaps(&cidr("100.64.5.0/24")));
        assert!(!tailnet.overlaps(&cidr("100.128.0.0/9")));
        assert!(!cidr("10.0.0.0/8").overlaps(&cidr("::/0")));
        assert!(cidr("0.0.0.0/0").contains(&tailnet));
        assert!(!tailnet.contains(&cidr("0.0.0.0/0")));
    }

    #[test]
    fn tailnet_and_private_ranges() {
        assert!(is_tailnet_ip(ip("100.88.12.34")));
        assert!(is_tailnet_ip(ip("fd7a:115c:a1e0::1")));
        assert!(!is_tailnet_ip(ip("100.128.0.1")));
        assert!(is_private_ip(ip("10.1.2.3")));
        assert!(is_private_ip(ip("192.168.0.10")));
        assert!(is_private_ip(ip("fd00::1")));
        assert!(is_private_ip(ip("fe80::1")));
        assert!(
            !is_private_ip(ip("fd7a:115c:a1e0::1")),
            "the tailnet ULA is not LAN"
        );
        assert!(!is_private_ip(ip("203.0.113.7")));
    }

    #[test]
    fn protected_ips_cannot_be_banned() {
        let p = ops(&["192.0.2.10"], &["198.51.100.20"]);
        for (addr, needle) in [
            ("127.0.0.1", "loopback"),
            ("127.9.9.9", "loopback"),
            ("::1", "loopback"),
            ("::ffff:127.0.0.1", "loopback"),
            ("100.64.0.1", "Tailscale"),
            ("100.127.255.254", "Tailscale"),
            ("::ffff:100.100.100.100", "Tailscale"),
            ("fd7a:115c:a1e0:ab12::1", "Tailscale IPv6"),
            ("100.85.184.35", "Tailscale"),
            ("192.0.2.10", "hub"),
            ("::ffff:192.0.2.10", "hub"),
            ("198.51.100.20", "operator"),
            ("::ffff:198.51.100.20", "operator"),
            ("0.0.0.0", "unspecified"),
            ("::", "unspecified"),
            ("224.0.0.1", "unicast"),
            ("255.255.255.255", "unicast"),
            ("ff02::1", "unicast"),
        ] {
            let why = ip_protection_reason(ip(addr), &p);
            assert!(
                why.as_deref().is_some_and(|w| w.contains(needle)),
                "{addr}: {why:?}"
            );
        }
        for ok in [
            "203.0.113.7",
            "100.128.0.1",
            "100.63.255.255",
            "2001:db8::7",
            "10.0.0.5",
        ] {
            assert_eq!(ip_protection_reason(ip(ok), &p), None, "{ok}");
        }
    }

    #[test]
    fn protected_blocks_overlap_checks() {
        let p = ops(&["203.0.113.1"], &["198.51.100.20"]);
        for (block, needle) in [
            ("100.0.0.0/8", "Tailscale"),
            ("100.64.5.0/24", "Tailscale"),
            ("127.0.0.0/16", "loopback"),
            ("::1/128", "loopback"),
            ("fd7a::/16", "Tailscale IPv6"),
            ("203.0.113.0/24", "hub"),
            ("198.51.100.0/24", "operator"),
            ("0.0.0.0/0", "loopback"),
        ] {
            let why = cidr_protection_reason(&cidr(block), &p);
            assert!(
                why.as_deref().is_some_and(|w| w.contains(needle)),
                "{block}: {why:?}"
            );
        }
        for ok in ["192.0.2.0/24", "100.128.0.0/9", "2001:db8::/32"] {
            assert_eq!(cidr_protection_reason(&cidr(ok), &p), None, "{ok}");
        }
    }

    #[test]
    fn protected_ips_normalize_merge_and_cap() {
        let a = ops(&["::ffff:10.0.0.1", "10.0.0.1"], &["198.51.100.20"]);
        let n = a.normalized();
        assert_eq!(n.hub, vec![ip("10.0.0.1")]);
        let b = ops(&["10.0.0.2"], &["198.51.100.20", "198.51.100.21"]);
        let m = a.merged(&b);
        assert_eq!(m.hub, vec![ip("10.0.0.1"), ip("10.0.0.2")]);
        assert_eq!(m.operators, vec![ip("198.51.100.20"), ip("198.51.100.21")]);
        let many = ProtectedIps {
            hub: (0..40u8).map(|i| ip(&format!("192.0.2.{i}"))).collect(),
            operators: vec![],
        };
        assert_eq!(many.normalized().hub.len(), MAX_PROTECTED_IPS);
        assert!(ProtectedIps::default().is_empty());
        assert_eq!(
            serde_json::to_string(&ops(&["10.0.0.1"], &[])).expect("ser"),
            r#"{"hub":["10.0.0.1"],"operators":[]}"#
        );
        assert_eq!(
            serde_json::from_str::<ProtectedIps>("{}").expect("de"),
            ProtectedIps::default()
        );
    }
}
