//! The journal the simulator writes (one JSON-lines file per unit) and the
//! strict argv of the journalctl stand-in.

use std::path::{Path, PathBuf};

use crabeye_proto::UnitName;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JournalScope {
    System,
    User(u32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalQuery {
    pub scope: JournalScope,
    pub unit: UnitName,
    pub lines: usize,
    pub follow: bool,
}

fn unit_name(v: &str) -> Result<UnitName, String> {
    UnitName::parse(v).map_err(|e| format!("invalid unit name {v:?}: {e}"))
}

/// Parse exactly the argv the agent builds; anything else is an error:
///
/// - `-u <unit>` (system), `--user -u <unit>` (the caller's user manager),
///   `_SYSTEMD_USER_UNIT=<unit> _UID=<uid>` (another uid's user unit),
/// - then `-n <lines> -o json --no-pager`, then optionally `-f`.
pub fn parse_journal_argv<S: AsRef<str>>(args: &[S], own_uid: u32) -> Result<JournalQuery, String> {
    let a: Vec<&str> = args.iter().map(AsRef::as_ref).collect();
    let (scope, unit, rest) = match a.as_slice() {
        ["-u", name, rest @ ..] => (JournalScope::System, unit_name(name)?, rest),
        ["--user", "-u", name, rest @ ..] => (JournalScope::User(own_uid), unit_name(name)?, rest),
        [m, u, rest @ ..] if m.starts_with("_SYSTEMD_USER_UNIT=") && u.starts_with("_UID=") => {
            let name = unit_name(&m["_SYSTEMD_USER_UNIT=".len()..])?;
            let uid: u32 = u["_UID=".len()..]
                .parse()
                .map_err(|_| format!("invalid uid in {u:?}"))?;
            (JournalScope::User(uid), name, rest)
        }
        _ => {
            return Err(format!(
                "unsupported arguments {a:?} (this is the Crabeye showcase journalctl stand-in)"
            ))
        }
    };
    let (lines, follow) = match rest {
        ["-n", n, "-o", "json", "--no-pager"] => (*n, false),
        ["-n", n, "-o", "json", "--no-pager", "-f"] => (*n, true),
        _ => return Err(format!(
            "unsupported arguments {rest:?} after the unit (expected -n N -o json --no-pager [-f])"
        )),
    };
    let lines: usize = lines
        .parse()
        .map_err(|_| format!("invalid line count {lines:?}"))?;
    Ok(JournalQuery {
        scope,
        unit,
        lines,
        follow,
    })
}

/// `<program dir>/../journal` for the stand-in at `program` (its argv[0]).
/// `None` for a bare name (no directory to anchor on).
pub fn journal_root_for_program(program: &Path) -> Option<PathBuf> {
    if !program.is_absolute() {
        return None;
    }
    Some(program.parent()?.parent()?.join("journal"))
}

pub fn scope_dir(scope: JournalScope) -> String {
    match scope {
        JournalScope::System => "system".into(),
        JournalScope::User(uid) => format!("user-{uid}"),
    }
}

/// The validated unit name cannot hold `/`, so the file stays in its scope directory.
pub fn journal_file(root: &Path, scope: JournalScope, unit: &UnitName) -> PathBuf {
    root.join(scope_dir(scope))
        .join(format!("{}.jsonl", unit.as_str()))
}

#[derive(Debug, Clone, Copy)]
pub struct JournalEntry<'a> {
    pub ts_us: u64,
    pub priority: u8,
    pub unit: &'a str,
    pub identifier: &'a str,
    pub pid: u32,
    pub message: &'a str,
    /// `Some(uid)` for a user unit.
    pub user_uid: Option<u32>,
}

/// One `journalctl -o json` line.
pub fn entry_json(e: &JournalEntry<'_>) -> String {
    let mut m = serde_json::Map::new();
    let s = |v: String| serde_json::Value::String(v);
    m.insert("__REALTIME_TIMESTAMP".into(), s(e.ts_us.to_string()));
    m.insert("PRIORITY".into(), s(e.priority.to_string()));
    m.insert("SYSLOG_IDENTIFIER".into(), s(e.identifier.into()));
    m.insert("_PID".into(), s(e.pid.to_string()));
    m.insert("_HOSTNAME".into(), s("vps-showcase".into()));
    match e.user_uid {
        Some(uid) => {
            m.insert("_SYSTEMD_USER_UNIT".into(), s(e.unit.into()));
            m.insert("_UID".into(), s(uid.to_string()));
        }
        None => {
            m.insert("_SYSTEMD_UNIT".into(), s(e.unit.into()));
        }
    }
    m.insert("MESSAGE".into(), s(e.message.into()));
    serde_json::Value::Object(m).to_string()
}

/// The last `n` lines of `text` (a trailing newline does not count as a line).
pub fn last_lines(text: &str, n: usize) -> Vec<&str> {
    let all: Vec<&str> = text.lines().collect();
    all[all.len().saturating_sub(n)..].to_vec()
}
