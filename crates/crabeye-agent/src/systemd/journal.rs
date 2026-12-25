//! `journalctl` argv and JSON output (P2-M2 red: not implemented yet).

use crabeye_proto::{LogLine, LogStream, UnitRef};

pub const JOURNALCTL: &str = "journalctl";

pub fn journal_args(_unit: &UnitRef, _agent_uid: u32, _follow: bool) -> Vec<String> {
    Vec::new()
}

pub fn parse_journal_line(line: &str) -> LogLine {
    LogLine {
        ts_unix_ms: None,
        stream: LogStream::Stdout,
        priority: None,
        text: line.to_string(),
        truncated: false,
    }
}

pub fn journal_failure_message(_stderr: &str) -> String {
    String::new()
}
