//! On-demand, refcounted streams (unit lists, Docker, logs, container stats)
//! and the bounded log batching contract.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::docker::ContainerId;
use crate::systemd::UnitRef;

/// Lines of history sent when a log stream starts (`journalctl -n 200`, Docker `tail=200`).
pub const LOG_INITIAL_TAIL_LINES: usize = 200;
/// The agent flushes a [`LogBatch`] at most this often per stream.
pub const LOG_BATCH_INTERVAL_MS: u64 = 100;
/// Largest encoded `AgentMessage::LogBatch` frame, envelope included.
pub const LOG_BATCH_MAX_BYTES: usize = 64 * 1024;
/// Lines held per stream while waiting to be sent; the oldest is dropped past this.
pub const LOG_RING_MAX_LINES: usize = 2000;
/// Bytes of line text held per stream; the oldest is dropped past this.
pub const LOG_RING_MAX_BYTES: usize = 1024 * 1024;
/// A longer line is cut (at a char boundary) and marked `truncated`.
pub const LOG_LINE_MAX_BYTES: usize = 8 * 1024;

// A batch can always carry one maximal line, JSON-escaped at the worst 6 bytes
// per byte (`\u0001`), plus the envelope; and a batch is far below the WS cap.
const _: () = assert!(LOG_LINE_MAX_BYTES * 6 + 1024 < LOG_BATCH_MAX_BYTES);
const _: () = assert!(LOG_BATCH_MAX_BYTES < crate::MAX_WS_FRAME_BYTES);

/// Where a log stream comes from.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(tag = "kind")]
#[ts(export)]
pub enum LogSource {
    /// `journalctl` for one unit.
    Unit { unit: UnitRef },
    /// Docker `logs?follow=1` for one container.
    Container { id: ContainerId },
}

/// One refcounted on-demand stream. The hub tells the agent to start a topic on
/// its first UI subscriber and to stop it when the last one leaves.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(tag = "kind")]
#[ts(export)]
pub enum StreamTopic {
    /// Unit lists for every probed scope, re-sent after D-Bus change signals.
    SystemdUnits,
    /// Containers and stacks, re-sent after Docker events.
    Docker,
    Logs { source: LogSource },
    ContainerStats { id: ContainerId },
    /// Phase 3: Fail2ban, firewall and Effective Exposure (`SecuritySnapshot`).
    Security,
    /// Phase 4: pools, disks, SMART, Docker df (`StorageSnapshot`) and live
    /// disk I/O (`DiskIo`).
    Storage,
}

impl StreamTopic {
    /// Lowest agent protocol that understands this topic; the hub never sends
    /// `SetStream` for it to an older agent.
    pub fn min_protocol(&self) -> u32 {
        match self {
            StreamTopic::Security => crate::MIN_PROTOCOL_PHASE3,
            StreamTopic::Storage => crate::MIN_PROTOCOL_PHASE4,
            _ => crate::MIN_PROTOCOL_PHASE2,
        }
    }
}

/// Which output a line came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub enum LogStream {
    Stdout,
    Stderr,
    Journal,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct LogLine {
    /// Journal `__REALTIME_TIMESTAMP` or Docker's timestamp, in Unix ms.
    pub ts_unix_ms: Option<i64>,
    pub stream: LogStream,
    /// Journal `PRIORITY` 0 (emerg) ..= 7 (debug).
    pub priority: Option<u8>,
    pub text: String,
    /// The text was cut at [`LOG_LINE_MAX_BYTES`].
    pub truncated: bool,
}

/// Lines flushed for one stream (every [`LOG_BATCH_INTERVAL_MS`], at most
/// [`LOG_BATCH_MAX_BYTES`] encoded).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct LogBatch {
    pub source: LogSource,
    /// Which stream start this batch belongs to: the agent picks a new epoch
    /// every time it (re)starts a stream (a new `journalctl -n 200 -f`, a
    /// Docker log re-attach), unique and increasing within one agent process
    /// (it starts from the agent's clock in Unix ms). A new epoch means `seq`
    /// restarted at 0 and the first lines repeat the 200-line tail; the UI
    /// de-duplicates them against what it already shows. 0 from older agents.
    #[serde(default)]
    pub epoch: u64,
    /// 0 for the first batch after the stream (re)started, then +1 per batch.
    /// A gap tells the UI that batches were lost between agent and UI.
    pub seq: u64,
    pub lines: Vec<LogLine>,
    /// Lines dropped (oldest first) since this stream started, cumulative.
    pub dropped_lines: u64,
    /// Set by the hub on the batch it replays to a late subscriber (its last
    /// lines of this epoch, carrying the latest `seq`); never set by agents.
    #[serde(default)]
    pub replay: bool,
    /// Something the viewer should know about the stream itself, e.g.
    /// [`CONTAINER_STOPPED_NOTICE`]. Usually on a batch with no lines.
    #[serde(default)]
    pub notice: Option<String>,
}

/// The notice a container log stream sends when the container stops; the
/// agent re-attaches (a new epoch) when it starts again.
pub const CONTAINER_STOPPED_NOTICE: &str = "container stopped; logs resume when it starts";

/// The notice when Docker ends a log stream while the container still runs;
/// the agent re-attaches (a new epoch).
pub const LOG_STREAM_REATTACH_NOTICE: &str =
    "the log stream ended while the container is running; re-attaching";

/// Cut `text` to at most [`LOG_LINE_MAX_BYTES`] on a char boundary.
/// Returns the kept text and whether anything was cut.
pub fn truncate_log_text(text: &str) -> (&str, bool) {
    if text.len() <= LOG_LINE_MAX_BYTES {
        return (text, false);
    }
    let mut end = LOG_LINE_MAX_BYTES;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    (&text[..end], true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::systemd::{UnitName, UnitScope};

    const ID: &str = "4f1c2b3a4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8";

    fn unit_source() -> LogSource {
        LogSource::Unit {
            unit: UnitRef {
                scope: UnitScope::System,
                name: UnitName::parse("nginx.service").expect("valid"),
            },
        }
    }

    #[test]
    fn topic_wire_shapes() {
        assert_eq!(
            serde_json::to_string(&StreamTopic::SystemdUnits).expect("ser"),
            r#"{"kind":"SystemdUnits"}"#
        );
        assert_eq!(
            serde_json::to_string(&StreamTopic::Logs {
                source: unit_source()
            })
            .expect("ser"),
            r#"{"kind":"Logs","source":{"kind":"Unit","unit":{"scope":{"kind":"System"},"name":"nginx.service"}}}"#
        );
        let stats = StreamTopic::ContainerStats {
            id: ContainerId::parse(ID).expect("id"),
        };
        let text = serde_json::to_string(&stats).expect("ser");
        assert_eq!(text, format!(r#"{{"kind":"ContainerStats","id":"{ID}"}}"#));
        assert_eq!(
            serde_json::from_str::<StreamTopic>(&text).expect("de"),
            stats
        );
    }

    #[test]
    fn topics_with_invalid_names_do_not_decode() {
        assert!(serde_json::from_str::<StreamTopic>(
            r#"{"kind":"Logs","source":{"kind":"Unit","unit":{"scope":{"kind":"System"},"name":"x; reboot"}}}"#
        )
        .is_err());
        assert!(serde_json::from_str::<StreamTopic>(
            r#"{"kind":"Logs","source":{"kind":"Container","id":"web-1"}}"#
        )
        .is_err());
    }

    #[test]
    fn topics_are_hashable_keys() {
        let mut set = std::collections::HashSet::new();
        assert!(set.insert(StreamTopic::Docker));
        assert!(set.insert(StreamTopic::Logs {
            source: unit_source()
        }));
        assert!(!set.insert(StreamTopic::Logs {
            source: unit_source()
        }));
    }

    #[test]
    fn batch_round_trip() {
        let batch = LogBatch {
            source: LogSource::Container {
                id: ContainerId::parse(ID).expect("id"),
            },
            seq: 7,
            lines: vec![LogLine {
                ts_unix_ms: Some(1),
                stream: LogStream::Stderr,
                priority: None,
                text: "boom".into(),
                truncated: false,
            }],
            dropped_lines: 1234,
            epoch: 1_766_620_800_123,
            replay: true,
            notice: Some(CONTAINER_STOPPED_NOTICE.into()),
        };
        let text = serde_json::to_string(&batch).expect("ser");
        assert_eq!(serde_json::from_str::<LogBatch>(&text).expect("de"), batch);
    }

    #[test]
    fn a_batch_from_an_older_agent_decodes_with_epoch_0_and_no_replay_or_notice() {
        let old = r#"{"source":{"kind":"Unit","unit":{"scope":{"kind":"System"},"name":"nginx.service"}},
            "seq":3,"lines":[],"dropped_lines":0}"#;
        let b: LogBatch = serde_json::from_str(old).expect("old batch");
        assert_eq!((b.epoch, b.replay, b.notice), (0, false, None));
    }

    #[test]
    fn backpressure_constants() {
        assert_eq!(LOG_INITIAL_TAIL_LINES, 200);
        assert_eq!(LOG_BATCH_INTERVAL_MS, 100);
        assert_eq!(LOG_BATCH_MAX_BYTES, 65_536);
        // The size relations are checked at compile time (see the const block above).
        assert_eq!(LOG_LINE_MAX_BYTES, 8192);
    }

    #[test]
    fn truncation_keeps_short_lines() {
        assert_eq!(truncate_log_text("hello"), ("hello", false));
        let exact = "a".repeat(LOG_LINE_MAX_BYTES);
        assert_eq!(truncate_log_text(&exact), (exact.as_str(), false));
    }

    #[test]
    fn truncation_cuts_long_lines_on_a_char_boundary() {
        let long = "a".repeat(LOG_LINE_MAX_BYTES + 10);
        let (kept, cut) = truncate_log_text(&long);
        assert!(cut);
        assert_eq!(kept.len(), LOG_LINE_MAX_BYTES);
        // 3-byte chars straddling the limit: never split one.
        let wide = "€".repeat(LOG_LINE_MAX_BYTES);
        let (kept, cut) = truncate_log_text(&wide);
        assert!(cut);
        assert!(kept.len() <= LOG_LINE_MAX_BYTES);
        assert!(kept.len() > LOG_LINE_MAX_BYTES - 3);
        assert!(kept.chars().all(|c| c == '€'));
    }
}
