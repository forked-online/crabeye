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

/// Parse exactly the argv the agent builds; anything else is an error.
pub fn parse_journal_argv<S: AsRef<str>>(_args: &[S], _own_uid: u32) -> Result<JournalQuery, String> {
    Err("not implemented".into())
}

/// `<program dir>/../journal` for the stand-in at `program` (its argv[0]).
pub fn journal_root_for_program(_program: &Path) -> Option<PathBuf> {
    None
}

pub fn scope_dir(scope: JournalScope) -> String {
    match scope {
        JournalScope::System => "system".into(),
        JournalScope::User(uid) => format!("user-{uid}"),
    }
}

pub fn journal_file(root: &Path, scope: JournalScope, unit: &UnitName) -> PathBuf {
    root.join(scope_dir(scope)).join(unit.as_str())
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
pub fn entry_json(_e: &JournalEntry<'_>) -> String {
    String::new()
}

/// The last `n` complete lines of `text`.
pub fn last_lines(_text: &str, _n: usize) -> Vec<&str> {
    Vec::new()
}
