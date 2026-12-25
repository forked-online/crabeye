//! Fail2ban: validated jail names, jails with their banned addresses, the
//! Crabeye-managed whitelist, and the whitelist guard.

use std::fmt;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::capabilities::ModuleState;
use crate::security::{cidr_protection_reason, Cidr, ProtectedIps, ValueError};

/// Longest jail name accepted.
pub const JAIL_NAME_MAX_LEN: usize = 64;

/// Banned addresses listed per jail; the rest are counted in `banned_truncated`.
pub const MAX_BANS_PER_JAIL: usize = 1000;

/// Jails listed per snapshot.
pub const MAX_JAILS: usize = 64;

/// Entries the managed whitelist file may hold.
pub const MAX_WHITELIST_ENTRIES: usize = 256;

/// Narrowest IPv4 / IPv6 prefix a whitelist entry may have: a wider block
/// would switch Fail2ban off for a large part of the internet.
pub const WHITELIST_MIN_PREFIX_V4: u8 = 8;
pub const WHITELIST_MIN_PREFIX_V6: u8 = 32;

/// The only Fail2ban file Crabeye writes (atomically, with a managed header).
pub const MANAGED_WHITELIST_PATH: &str = "/etc/fail2ban/jail.d/99-crabeye-whitelist.local";

/// Fail2ban's SQLite database (read only, for ban times and TTLs).
pub const FAIL2BAN_DB_PATH: &str = "/var/lib/fail2ban/fail2ban.sqlite3";

/// A jail name proven to match `^[A-Za-z0-9_.-]{1,64}$` with no leading `-`
/// (and not `.` or `..`): safe as one `fail2ban-client` argument and as an INI
/// section name.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, TS)]
#[serde(try_from = "String", into = "String")]
#[ts(export)]
pub struct JailName(String);

impl JailName {
    pub fn parse(name: &str) -> Result<Self, ValueError> {
        if name.is_empty() {
            return Err(ValueError::Empty);
        }
        if name.len() > JAIL_NAME_MAX_LEN {
            return Err(ValueError::TooLong {
                len: name.len(),
                max: JAIL_NAME_MAX_LEN,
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

impl TryFrom<String> for JailName {
    type Error = ValueError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        JailName::parse(&value)
    }
}

impl From<JailName> for String {
    fn from(value: JailName) -> Self {
        value.0
    }
}

impl fmt::Display for JailName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Where a whitelist entry applies: every jail (`[DEFAULT]`) or one jail.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, TS)]
#[serde(tag = "kind")]
#[ts(export)]
pub enum WhitelistScope {
    Global,
    Jail { jail: JailName },
}

impl fmt::Display for WhitelistScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WhitelistScope::Global => f.write_str("all jails"),
            WhitelistScope::Jail { jail } => write!(f, "jail {jail}"),
        }
    }
}

/// One entry of the managed whitelist file.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct WhitelistEntry {
    pub scope: WhitelistScope,
    pub cidr: Cidr,
}

/// One banned address. Times come from Fail2ban's database; `None` when the
/// database could not be read or has no row for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct BannedIp {
    pub ip: IpAddr,
    pub banned_at_unix_ms: Option<i64>,
    /// The ban length Fail2ban applied; `None` when unknown or permanent.
    pub ban_secs: Option<i64>,
    pub expires_at_unix_ms: Option<i64>,
    /// Seconds left at snapshot time (0 when overdue); `None` when unknown or permanent.
    pub remaining_secs: Option<i64>,
    /// `bantime = -1`.
    pub permanent: bool,
    /// Fail2ban's `bancount` (0.11+), how often this address was banned.
    pub ban_count: Option<u32>,
    /// Set when a protected address is banned (the UI warns; Unban stays allowed).
    pub protected_reason: Option<String>,
}

/// One jail as `fail2ban-client status <jail>` and `get <jail> ...` report it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct Fail2banJail {
    pub name: JailName,
    pub currently_failed: u32,
    pub total_failed: u32,
    pub currently_banned: u32,
    pub total_banned: u32,
    pub bantime_secs: Option<i64>,
    pub findtime_secs: Option<i64>,
    pub maxretry: Option<u32>,
    pub banned: Vec<BannedIp>,
    /// Banned addresses left out past [`MAX_BANS_PER_JAIL`].
    pub banned_truncated: u32,
    /// `fail2ban-client get <jail> ignoreip`, as Fail2ban prints them (may
    /// hold host names, so plain text).
    pub ignore_ips: Vec<String>,
}

/// Where ban times came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub enum BanTimeSource {
    /// `bips` table (Fail2ban 0.11+): one row per address and jail.
    Bips,
    /// `bans` table with a `bantime` column (0.10+).
    Bans,
    /// `bans` table without `bantime` (0.9): the jail's `bantime` is used.
    BansWithJailBantime,
    /// No database read (missing, unreadable or unknown schema).
    Unavailable,
}

/// Fail2ban as one node sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct Fail2banSnapshot {
    /// Available: the server answered. Restricted: no helper rights or EACCES
    /// on the socket. Unavailable: not installed or the server is not running.
    pub state: ModuleState,
    pub detail: Option<String>,
    pub version: Option<String>,
    pub ban_times: BanTimeSource,
    pub jails: Vec<Fail2banJail>,
    /// Jails left out past [`MAX_JAILS`].
    pub jails_truncated: u32,
    /// The managed whitelist file's entries (the only ones Crabeye can remove).
    pub whitelist: Vec<WhitelistEntry>,
}

impl Fail2banSnapshot {
    /// An empty snapshot in `state` (Unavailable/Restricted) with a reason.
    pub fn unavailable(state: ModuleState, detail: impl Into<String>) -> Self {
        Self {
            state,
            detail: Some(detail.into()),
            version: None,
            ban_times: BanTimeSource::Unavailable,
            jails: Vec::new(),
            jails_truncated: 0,
            whitelist: Vec::new(),
        }
    }
}

/// Why adding `cidr` to the whitelist is refused, or `None`: a block wider
/// than [`WHITELIST_MIN_PREFIX_V4`]/[`WHITELIST_MIN_PREFIX_V6`] would switch
/// Fail2ban off for that part of the internet.
pub fn whitelist_add_refusal(cidr: &Cidr) -> Option<String> {
    let min = if cidr.is_ipv4() {
        WHITELIST_MIN_PREFIX_V4
    } else {
        WHITELIST_MIN_PREFIX_V6
    };
    if cidr.prefix_len() < min {
        return Some(format!(
            "{cidr} is too broad to whitelist (narrowest allowed prefix is /{min}): Fail2ban would ignore that whole block"
        ));
    }
    None
}

/// Why removing `cidr` from the whitelist is refused, or `None`: removing an
/// entry that covers a protected range, the hub or an operator would let
/// Fail2ban ban that address automatically.
pub fn whitelist_remove_refusal(cidr: &Cidr, protected: &ProtectedIps) -> Option<String> {
    cidr_protection_reason(cidr, protected).map(|why| {
        format!("removing this entry could let Fail2ban lock out a protected address: {why}")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cidr(s: &str) -> Cidr {
        Cidr::parse(s).expect("cidr")
    }

    #[test]
    fn jail_names_follow_the_spec_regex() {
        for ok in [
            "sshd",
            "nginx-http-auth",
            "recidive",
            "postfix.sasl",
            "my_jail-2",
            "a",
        ] {
            assert_eq!(JailName::parse(ok).expect(ok).as_str(), ok);
        }
        assert_eq!(JailName::parse(""), Err(ValueError::Empty));
        assert_eq!(JailName::parse("-sshd"), Err(ValueError::LeadingDash));
        assert_eq!(JailName::parse("--all"), Err(ValueError::LeadingDash));
        assert_eq!(JailName::parse("."), Err(ValueError::Reserved));
        assert_eq!(JailName::parse(".."), Err(ValueError::Reserved));
        for (bad, c) in [
            ("sshd;id", ';'),
            ("ssh d", ' '),
            ("sshd\n", '\n'),
            ("../etc", '/'),
            ("sshd]", ']'),
            ("[DEFAULT", '['),
            ("jäil", 'ä'),
            ("$(reboot)", '$'),
        ] {
            assert_eq!(
                JailName::parse(bad),
                Err(ValueError::InvalidChar(c)),
                "{bad:?}"
            );
        }
        assert!(matches!(
            JailName::parse(&"j".repeat(65)),
            Err(ValueError::TooLong { len: 65, max: 64 })
        ));
    }

    #[test]
    fn jail_name_validates_on_decode() {
        assert_eq!(
            serde_json::from_str::<JailName>(r#""sshd""#).expect("de"),
            JailName::parse("sshd").expect("valid")
        );
        assert!(serde_json::from_str::<JailName>(r#""-x""#).is_err());
        assert!(serde_json::from_str::<WhitelistScope>(r#"{"kind":"Jail","jail":"a b"}"#).is_err());
    }

    #[test]
    fn whitelist_scope_wire_shape() {
        assert_eq!(
            serde_json::to_string(&WhitelistScope::Global).expect("ser"),
            r#"{"kind":"Global"}"#
        );
        let jail = WhitelistScope::Jail {
            jail: JailName::parse("sshd").expect("valid"),
        };
        let text = serde_json::to_string(&jail).expect("ser");
        assert_eq!(text, r#"{"kind":"Jail","jail":"sshd"}"#);
        assert_eq!(
            serde_json::from_str::<WhitelistScope>(&text).expect("de"),
            jail
        );
        assert_eq!(jail.to_string(), "jail sshd");
        assert_eq!(WhitelistScope::Global.to_string(), "all jails");
    }

    #[test]
    fn whitelist_add_refuses_too_broad_blocks() {
        for bad in ["0.0.0.0/0", "::/0", "10.0.0.0/7", "2001:db8::/31"] {
            assert!(whitelist_add_refusal(&cidr(bad)).is_some(), "{bad}");
        }
        for ok in [
            "10.0.0.0/8",
            "203.0.113.7",
            "2001:db8::/32",
            "100.64.0.0/10",
        ] {
            assert_eq!(whitelist_add_refusal(&cidr(ok)), None, "{ok}");
        }
    }

    #[test]
    fn whitelist_remove_keeps_protected_entries() {
        let p = ProtectedIps {
            hub: vec!["203.0.113.1".parse().expect("ip")],
            operators: vec!["198.51.100.20".parse().expect("ip")],
        };
        for bad in [
            "100.64.0.0/10",
            "127.0.0.1",
            "203.0.113.0/24",
            "198.51.100.20",
        ] {
            let why = whitelist_remove_refusal(&cidr(bad), &p);
            assert!(why.is_some_and(|w| w.contains("lock out")), "{bad}");
        }
        assert_eq!(whitelist_remove_refusal(&cidr("192.0.2.0/24"), &p), None);
    }

    #[test]
    fn unavailable_snapshot_is_empty() {
        let s = Fail2banSnapshot::unavailable(ModuleState::Restricted, "no sudo rights");
        assert_eq!(s.state, ModuleState::Restricted);
        assert_eq!(s.detail.as_deref(), Some("no sudo rights"));
        assert!(s.jails.is_empty() && s.whitelist.is_empty());
        assert_eq!(s.ban_times, BanTimeSource::Unavailable);
    }
}
