//! Fail2ban through `fail2ban-client` argv calls (never the socket, never
//! pickle) and a read-only SQLite read of its database for ban times.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::str::FromStr;

use rusqlite::{Connection, OpenFlags};

use crabeye_proto::fail2ban::{
    BanTimeSource, BannedIp, Fail2banJail, Fail2banSnapshot, JailName, FAIL2BAN_DB_PATH,
    MAX_BANS_PER_JAIL, MAX_JAILS,
};
use crabeye_proto::sec_helper::{HelperErrorKind, HelperResult};
use crabeye_proto::security::{canonical_ip, ip_protection_reason, ProtectedIps};
use crabeye_proto::ModuleState;

use crate::ctx::Ctx;
use crate::tool::{self, ToolError, ToolOutput};
use crate::{err, HelperFailure};

const NAME: &str = "fail2ban-client";

fn client(ctx: &Ctx, args: &[String]) -> Result<ToolOutput, ToolError> {
    tool::run(ctx.tools.fail2ban_client.as_deref(), NAME, args, ctx.deadline)
}

fn args(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| s.to_string()).collect()
}

/// Map a failed `ping` (or a tool error) to a module state and a reason.
fn classify_failure(out: Result<&ToolOutput, &ToolError>) -> (ModuleState, String) {
    match out {
        Err(ToolError::Missing(m)) => (ModuleState::Unavailable, m.clone()),
        Err(ToolError::Denied(m)) => (ModuleState::Restricted, m.clone()),
        Err(e) => (ModuleState::Unavailable, e.to_string()),
        Ok(o) => {
            let text = format!("{}\n{}", o.stdout, o.stderr).to_ascii_lowercase();
            if text.contains("permission denied") {
                (ModuleState::Restricted, format!("fail2ban socket: permission denied ({})", o.why()))
            } else if text.contains("failed to access socket") || text.contains("is fail2ban-server running") {
                (ModuleState::Unavailable, "fail2ban-server is not running".to_string())
            } else {
                (ModuleState::Unavailable, format!("fail2ban-client ping failed: {}", o.why()))
            }
        }
    }
}

/// `ping` -> `Server replied: pong`.
pub fn probe(ctx: &Ctx) -> (ModuleState, Option<String>) {
    match client(ctx, &args(&["ping"])) {
        Ok(o) if o.ok() && o.stdout.contains("pong") => (ModuleState::Available, None),
        Ok(o) => {
            let (s, d) = classify_failure(Ok(&o));
            (s, Some(d))
        }
        Err(e) => {
            let (s, d) = classify_failure(Err(&e));
            (s, Some(d))
        }
    }
}

/// `Jail list:\t sshd, nginx-http-auth` -> names (invalid names skipped).
pub fn parse_jail_list(text: &str) -> Vec<String> {
    text.lines()
        .find_map(|l| l.split_once("Jail list:").map(|(_, rest)| rest.to_string()))
        .map(|rest| {
            rest.split(|c: char| c == ',' || c.is_whitespace())
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// Counters and the banned list of `status <jail>`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JailStatus {
    pub currently_failed: u32,
    pub total_failed: u32,
    pub currently_banned: u32,
    pub total_banned: u32,
    pub banned: Vec<IpAddr>,
    /// Tokens of the banned list that are not addresses.
    pub skipped: u32,
}

fn field<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines()
        .find_map(|l| l.split_once(key).map(|(_, rest)| rest.trim()))
}

pub fn parse_jail_status(text: &str) -> JailStatus {
    let num = |key: &str| field(text, key).and_then(|v| v.parse().ok()).unwrap_or(0);
    let mut st = JailStatus {
        currently_failed: num("Currently failed:"),
        total_failed: num("Total failed:"),
        currently_banned: num("Currently banned:"),
        total_banned: num("Total banned:"),
        ..JailStatus::default()
    };
    if let Some(list) = field(text, "Banned IP list:") {
        for tok in list.split_whitespace() {
            match IpAddr::from_str(tok) {
                Ok(ip) => {
                    let ip = canonical_ip(ip);
                    if !st.banned.contains(&ip) {
                        st.banned.push(ip);
                    }
                }
                Err(_) => st.skipped += 1,
            }
        }
    }
    st
}

/// `get <jail> ignoreip`: the list under "These IP addresses/networks are ignored:".
pub fn parse_ignoreip(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|l| {
            let l = l.trim();
            l.strip_prefix("|-").or_else(|| l.strip_prefix("`-")).map(|v| v.trim().to_string())
        })
        .filter(|v| !v.is_empty())
        .collect()
}

/// `Fail2Ban v1.0.2` -> `(1, 0)`.
pub fn parse_version(text: &str) -> Option<(u32, u32)> {
    let v = text.split_whitespace().find_map(|w| w.strip_prefix('v'))?;
    let mut it = v.split('.');
    let major = it.next()?.parse().ok()?;
    let minor = it.next()?.trim_end_matches(|c: char| !c.is_ascii_digit()).parse().ok()?;
    Some((major, minor))
}

/// The current jails (`status`), validated.
pub fn jails(ctx: &Ctx) -> Result<Vec<JailName>, HelperFailure> {
    let out = client(ctx, &args(&["status"])).map_err(tool_failure)?;
    if !out.ok() {
        let (state, why) = classify_failure(Ok(&out));
        return Err(err(state_kind(state), why));
    }
    Ok(parse_jail_list(&out.stdout)
        .iter()
        .filter_map(|n| JailName::parse(n).ok())
        .collect())
}

fn state_kind(state: ModuleState) -> HelperErrorKind {
    match state {
        ModuleState::Restricted => HelperErrorKind::Restricted,
        _ => HelperErrorKind::Unavailable,
    }
}

pub fn tool_failure(e: ToolError) -> HelperFailure {
    match e {
        ToolError::Missing(m) => err(HelperErrorKind::Unavailable, m),
        ToolError::Denied(m) => err(HelperErrorKind::Restricted, m),
        ToolError::Timeout(m) | ToolError::Io(m) => err(HelperErrorKind::Failed, m),
    }
}

/// The jail must exist now (no `set` call otherwise).
pub fn require_jail(ctx: &Ctx, jail: &JailName) -> Result<Vec<JailName>, HelperFailure> {
    let all = jails(ctx)?;
    if !all.contains(jail) {
        return Err(err(
            HelperErrorKind::Failed,
            format!("unknown jail {jail} (not in fail2ban-client status)"),
        ));
    }
    Ok(all)
}

/// The installed Fail2ban version, if `--version` answers.
pub fn version(ctx: &Ctx) -> Option<String> {
    let out = client(ctx, &args(&["--version"])).ok()?;
    out.stdout.lines().chain(out.stderr.lines()).map(str::trim).find(|l| !l.is_empty()).map(str::to_string)
}

fn get_number(ctx: &Ctx, jail: &JailName, key: &str) -> Option<i64> {
    let out = client(ctx, &args(&["get", jail.as_str(), key])).ok()?;
    if !out.ok() {
        return None;
    }
    out.stdout.trim().lines().last()?.trim().parse().ok()
}

/// Ban time detail for one address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BanTime {
    pub timeofban_s: i64,
    pub bantime_s: Option<i64>,
    pub bancount: Option<u32>,
}

/// Open Fail2ban's database read-only (`SQLITE_OPEN_READ_ONLY`, the
/// equivalent of `mode=ro`) with `query_only` on. Never `immutable`: the
/// database is live, and immutable would skip locking and the WAL.
pub fn open_db(path: &Path) -> rusqlite::Result<Connection> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(std::time::Duration::from_secs(2))?;
    conn.pragma_update(None, "query_only", "ON")?;
    Ok(conn)
}

fn columns(conn: &Connection, table: &str) -> rusqlite::Result<Vec<String>> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(1))?;
    rows.collect()
}

/// Which schema a database has.
pub fn detect_schema(conn: &Connection) -> rusqlite::Result<BanTimeSource> {
    let bips = columns(conn, "bips")?;
    let has = |cols: &[String], names: &[&str]| names.iter().all(|n| cols.iter().any(|c| c == n));
    if has(&bips, &["ip", "jail", "timeofban", "bantime", "bancount"]) {
        return Ok(BanTimeSource::Bips);
    }
    let bans = columns(conn, "bans")?;
    if has(&bans, &["ip", "jail", "timeofban", "bantime"]) {
        return Ok(BanTimeSource::Bans);
    }
    if has(&bans, &["ip", "jail", "timeofban"]) {
        return Ok(BanTimeSource::BansWithJailBantime);
    }
    Ok(BanTimeSource::Unavailable)
}

/// Ban times per address for `jail`.
pub fn read_ban_times(
    conn: &Connection,
    source: BanTimeSource,
    jail: &str,
) -> rusqlite::Result<HashMap<IpAddr, BanTime>> {
    let sql = match source {
        BanTimeSource::Bips => "SELECT ip, timeofban, bantime, bancount FROM bips WHERE jail = ?1",
        BanTimeSource::Bans if columns(conn, "bans")?.iter().any(|c| c == "bancount") => {
            "SELECT ip, MAX(timeofban), bantime, bancount FROM bans WHERE jail = ?1 GROUP BY ip"
        }
        BanTimeSource::Bans => {
            "SELECT ip, MAX(timeofban), bantime, NULL FROM bans WHERE jail = ?1 GROUP BY ip"
        }
        BanTimeSource::BansWithJailBantime => {
            "SELECT ip, MAX(timeofban), NULL, NULL FROM bans WHERE jail = ?1 GROUP BY ip"
        }
        BanTimeSource::Unavailable => return Ok(HashMap::new()),
    };
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map([jail], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, Option<i64>>(2)?,
            r.get::<_, Option<i64>>(3)?,
        ))
    })?;
    let mut out = HashMap::new();
    for row in rows {
        let (ip, timeofban_s, bantime_s, bancount) = row?;
        if let Ok(ip) = IpAddr::from_str(ip.trim()) {
            out.insert(
                canonical_ip(ip),
                BanTime {
                    timeofban_s,
                    bantime_s,
                    bancount: bancount.and_then(|c| u32::try_from(c).ok()),
                },
            );
        }
    }
    Ok(out)
}

/// One banned address with its times (`now_ms` for the TTL).
pub fn banned_ip(ip: IpAddr, t: Option<BanTime>, jail_bantime: Option<i64>, now_ms: i64) -> BannedIp {
    let mut b = BannedIp {
        ip,
        banned_at_unix_ms: None,
        ban_secs: None,
        expires_at_unix_ms: None,
        remaining_secs: None,
        permanent: false,
        ban_count: None,
        protected_reason: ip_protection_reason(ip, &ProtectedIps::default()),
    };
    let Some(t) = t else { return b };
    b.banned_at_unix_ms = Some(t.timeofban_s.saturating_mul(1000));
    b.ban_count = t.bancount;
    match t.bantime_s.or(jail_bantime) {
        Some(bt) if bt < 0 => b.permanent = true,
        Some(bt) => {
            let expires_ms = t.timeofban_s.saturating_add(bt).saturating_mul(1000);
            b.ban_secs = Some(bt);
            b.expires_at_unix_ms = Some(expires_ms);
            b.remaining_secs = Some((expires_ms.saturating_sub(now_ms) / 1000).max(0));
        }
        None => {}
    }
    b
}

/// The whole Fail2ban view.
/// Leave at least this much of the run for one more `fail2ban-client` call.
const MIN_CALL_TIME: std::time::Duration = std::time::Duration::from_millis(300);

/// One snapshot (P3-M4): `status` (the jail list; it also tells whether the
/// server answers), `--version`, one `status <jail>` per jail; `get <jail>
/// bantime` only where the database has no per-ban time; the four settings
/// only for `settings_for` (the agent caches them). Jails left when the run's
/// time is nearly up are counted in `jails_truncated` with a note.
pub fn snapshot(ctx: &Ctx, settings_for: &[JailName]) -> Fail2banSnapshot {
    let mut snap = Fail2banSnapshot::unavailable(ModuleState::Available, "");
    snap.detail = None;
    let names = match jails(ctx) {
        Ok(n) => n,
        Err(e) => {
            return Fail2banSnapshot::unavailable(
                if e.kind == HelperErrorKind::Restricted {
                    ModuleState::Restricted
                } else {
                    ModuleState::Unavailable
                },
                e.message,
            )
        }
    };
    snap.version = version(ctx);
    snap.jails_truncated = u32::try_from(names.len().saturating_sub(MAX_JAILS)).unwrap_or(u32::MAX);
    let mut notes: Vec<String> = Vec::new();

    let db = open_db(&ctx.path(FAIL2BAN_DB_PATH)).and_then(|c| {
        let s = detect_schema(&c)?;
        Ok((c, s))
    });
    let db = match db {
        Ok((c, s)) if s != BanTimeSource::Unavailable => Some((c, s)),
        Ok(_) => {
            notes.push("Fail2ban database has an unknown schema; no ban times".into());
            None
        }
        Err(e) => {
            notes.push(format!("Fail2ban database not readable ({e}); no ban times"));
            None
        }
    };
    snap.ban_times = db.as_ref().map_or(BanTimeSource::Unavailable, |(_, s)| *s);

    let now = ctx.now_ms();
    let mut skipped = 0u32;
    let mut unread = 0u32;
    for name in names.iter().take(MAX_JAILS) {
        if ctx.out_of_time() || ctx.time_left() < MIN_CALL_TIME {
            unread += 1;
            continue;
        }
        let wants_settings = settings_for.contains(name);
        let status = match client(ctx, &args(&["status", name.as_str()])) {
            Ok(o) if o.ok() => parse_jail_status(&o.stdout),
            Ok(o) => {
                notes.push(format!("status {name}: {}", o.why()));
                JailStatus::default()
            }
            Err(e) => {
                notes.push(format!("status {name}: {e}"));
                JailStatus::default()
            }
        };
        skipped += status.skipped;
        let needs_bantime = wants_settings || snap.ban_times == BanTimeSource::BansWithJailBantime;
        let bantime = needs_bantime.then(|| get_number(ctx, name, "bantime")).flatten();
        let times = match &db {
            Some((c, s)) => read_ban_times(c, *s, name.as_str()).unwrap_or_else(|e| {
                notes.push(format!("ban times for {name}: {e}"));
                HashMap::new()
            }),
            None => HashMap::new(),
        };
        let jail_bantime = (snap.ban_times == BanTimeSource::BansWithJailBantime)
            .then_some(bantime)
            .flatten();
        let banned: Vec<BannedIp> = status
            .banned
            .iter()
            .take(MAX_BANS_PER_JAIL)
            .map(|ip| banned_ip(*ip, times.get(ip).copied(), jail_bantime, now))
            .collect();
        let ignore_ips = if wants_settings {
            client(ctx, &args(&["get", name.as_str(), "ignoreip"]))
                .ok()
                .filter(ToolOutput::ok)
                .map(|o| parse_ignoreip(&o.stdout))
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        snap.jails.push(Fail2banJail {
            name: name.clone(),
            currently_failed: status.currently_failed,
            total_failed: status.total_failed,
            currently_banned: status.currently_banned,
            total_banned: status.total_banned,
            bantime_secs: bantime,
            findtime_secs: wants_settings.then(|| get_number(ctx, name, "findtime")).flatten(),
            maxretry: wants_settings
                .then(|| get_number(ctx, name, "maxretry"))
                .flatten()
                .and_then(|v| u32::try_from(v).ok()),
            banned_truncated: u32::try_from(status.banned.len().saturating_sub(MAX_BANS_PER_JAIL))
                .unwrap_or(u32::MAX),
            banned,
            ignore_ips,
        });
    }
    if skipped > 0 {
        notes.push(format!("{skipped} banned entries were not IP addresses and were skipped"));
    }
    if unread > 0 {
        snap.jails_truncated = snap.jails_truncated.saturating_add(unread);
        notes.push(format!(
            "{unread} jails were not read within the helper's time budget (the next snapshot tries again)"
        ));
    }
    snap.whitelist = match crate::whitelist::read(ctx) {
        Ok(w) => w,
        Err(e) => {
            notes.push(e.message);
            Vec::new()
        }
    };
    if !notes.is_empty() {
        snap.detail = Some(notes.join("; "));
    }
    snap
}

fn set(ctx: &Ctx, jail: &JailName, verb: &str, value: &str) -> Result<ToolOutput, HelperFailure> {
    let out = client(ctx, &args(&["set", jail.as_str(), verb, value])).map_err(tool_failure)?;
    if !out.ok() {
        return Err(err(
            HelperErrorKind::Failed,
            format!("fail2ban-client set {jail} {verb} failed: {}", out.why()),
        ));
    }
    Ok(out)
}

/// `set <jail> banip <ip>` after the guard (protected addresses are never banned).
pub fn ban(ctx: &Ctx, jail: &JailName, ip: IpAddr, protected: &ProtectedIps) -> Result<HelperResult, HelperFailure> {
    let ip = canonical_ip(ip);
    if let Some(why) = ip_protection_reason(ip, protected) {
        return Err(err(HelperErrorKind::Denied, why));
    }
    require_jail(ctx, jail)?;
    set(ctx, jail, "banip", &ip.to_string())?;
    Ok(HelperResult::Done {
        message: format!("banned {ip} in jail {jail}"),
    })
}

/// `set <jail> unbanip <ip>` (unbanning a protected address is allowed).
pub fn unban(ctx: &Ctx, jail: &JailName, ip: IpAddr) -> Result<HelperResult, HelperFailure> {
    let ip = canonical_ip(ip);
    require_jail(ctx, jail)?;
    set(ctx, jail, "unbanip", &ip.to_string())?;
    Ok(HelperResult::Done {
        message: format!("unbanned {ip} from jail {jail}"),
    })
}

/// Live whitelist change on one jail.
pub fn set_ignoreip(ctx: &Ctx, jail: &JailName, add: bool, cidr: &str) -> Result<(), HelperFailure> {
    set(ctx, jail, if add { "addignoreip" } else { "delignoreip" }, cidr).map(|_| ())
}
