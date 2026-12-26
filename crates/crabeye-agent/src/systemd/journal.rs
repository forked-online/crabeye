//! `journalctl` argv (zero shell, one argument per value) and its JSON output.

use crabeye_proto::{truncate_log_text, LogLine, LogStream, UnitRef, UnitScope};

/// The journalctl binary. Run as `Command::new(JOURNALCTL).args(argv)`.
pub const JOURNALCTL: &str = "journalctl";

/// The argv (without the program) that reads `unit`'s journal.
///
/// - system scope: `-u <unit>`
/// - user scope, the agent's own uid: `--user -u <unit>`
/// - user scope, another uid: `_SYSTEMD_USER_UNIT=<unit> _UID=<uid>` (needs the
///   `systemd-journal` group). `--user`/`--user-unit` would add `_UID=<agent uid>`.
///
/// Always `-n 200 -o json --no-pager`, plus `-f` when following. The unit name is
/// a validated [`crabeye_proto::UnitName`] (no leading `-`, no spaces or
/// metacharacters) and is always a single argument.
pub fn journal_args(unit: &UnitRef, agent_uid: u32, follow: bool) -> Vec<String> {
    let name = unit.name.as_str();
    let mut argv: Vec<String> = match unit.scope {
        UnitScope::System => vec!["-u".into(), name.into()],
        UnitScope::User { uid } if uid == agent_uid => {
            vec!["--user".into(), "-u".into(), name.into()]
        }
        UnitScope::User { uid } => {
            vec![format!("_SYSTEMD_USER_UNIT={name}"), format!("_UID={uid}")]
        }
    };
    argv.extend(
        [
            "-n",
            &crabeye_proto::LOG_INITIAL_TAIL_LINES.to_string(),
            "-o",
            "json",
            "--no-pager",
        ]
        .map(String::from),
    );
    if follow {
        argv.push("-f".into());
    }
    argv
}

/// One `journalctl -o json` line as a [`LogLine`]. A line that is not a JSON
/// object is passed through as text.
pub fn parse_journal_line(line: &str) -> LogLine {
    let value: Option<serde_json::Map<String, serde_json::Value>> =
        serde_json::from_str::<serde_json::Value>(line)
            .ok()
            .and_then(|v| match v {
                serde_json::Value::Object(m) => Some(m),
                _ => None,
            });
    let Some(entry) = value else {
        return text_line(line, None, None);
    };
    let message = match entry.get("MESSAGE") {
        Some(serde_json::Value::String(s)) => s.clone(),
        // Non-UTF-8 messages come as a byte array.
        Some(serde_json::Value::Array(bytes)) => {
            let raw: Vec<u8> = bytes
                .iter()
                .filter_map(|b| b.as_u64().and_then(|n| u8::try_from(n).ok()))
                .collect();
            String::from_utf8_lossy(&raw).into_owned()
        }
        _ => String::new(),
    };
    let priority = entry
        .get("PRIORITY")
        .and_then(|p| match p {
            serde_json::Value::String(s) => s.trim().parse::<u8>().ok(),
            serde_json::Value::Number(n) => n.as_u64().and_then(|n| u8::try_from(n).ok()),
            _ => None,
        })
        .filter(|p| *p <= 7);
    let ts = entry
        .get("__REALTIME_TIMESTAMP")
        .and_then(|t| match t {
            serde_json::Value::String(s) => s.trim().parse::<i64>().ok(),
            serde_json::Value::Number(n) => n.as_i64(),
            _ => None,
        })
        .map(|us| us / 1000);
    text_line(&message, ts, priority)
}

fn text_line(text: &str, ts_unix_ms: Option<i64>, priority: Option<u8>) -> LogLine {
    let (kept, truncated) = truncate_log_text(text);
    LogLine {
        ts_unix_ms,
        stream: LogStream::Journal,
        priority,
        text: kept.to_string(),
        truncated,
    }
}

/// The message for a journalctl run that ended without output we could use.
pub fn journal_failure_message(stderr: &str) -> String {
    let stderr = stderr.trim();
    if stderr.contains("insufficient permissions") || stderr.contains("Permission denied") {
        return "journalctl could not open the journal: add the agent's user to the \
                systemd-journal group to read unit logs"
            .to_string();
    }
    if stderr.is_empty() {
        "journalctl exited with an error".to_string()
    } else {
        let first = stderr.lines().next().unwrap_or(stderr);
        let (first, _) = truncate_log_text(first);
        format!("journalctl failed: {first}")
    }
}
