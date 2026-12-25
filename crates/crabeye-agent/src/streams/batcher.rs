//! Turns a [`LogRing`] into `LogBatch` frames of at most `max_bytes` encoded.

use crabeye_proto::{encode, AgentMessage, LogBatch, LogSource};

use super::ring::LogRing;

/// Room kept for the frame envelope (type tag, source, seq, counters).
const ENVELOPE_RESERVE: usize = 512;

#[derive(Debug)]
pub struct Batcher {
    source: LogSource,
    max_bytes: usize,
    seq: u64,
    sent_dropped: u64,
    source_len: usize,
}

impl Batcher {
    pub fn new(source: LogSource, max_bytes: usize) -> Self {
        let source_len = serde_json::to_string(&source).map_or(256, |s| s.len());
        Self {
            source,
            max_bytes,
            seq: 0,
            sent_dropped: 0,
            source_len,
        }
    }

    /// The next frame, or `None` when there is nothing new to say. Lines leave
    /// the ring oldest first; a line that would push the frame past
    /// `max_bytes` stays for the next batch.
    pub fn next_frame(&mut self, ring: &mut LogRing) -> Option<AgentMessage> {
        let dropped = ring.dropped();
        if ring.is_empty() && dropped == self.sent_dropped {
            return None;
        }
        let budget = self
            .max_bytes
            .saturating_sub(ENVELOPE_RESERVE + self.source_len);
        let mut lines = Vec::new();
        let mut used = 0usize;
        while let Some(line) = ring.front() {
            let cost = serde_json::to_string(line).map_or(usize::MAX, |s| s.len() + 1);
            if !lines.is_empty() && used.saturating_add(cost) > budget {
                break;
            }
            used = used.saturating_add(cost);
            if let Some(l) = ring.pop_front() {
                lines.push(l);
            }
            if used > budget {
                break;
            }
        }
        let mut msg = AgentMessage::LogBatch(LogBatch {
            source: self.source.clone(),
            seq: self.seq,
            lines,
            dropped_lines: dropped,
        });
        // The estimate is conservative; the encoded frame is the real check.
        while encode(&msg).map_or(usize::MAX, |t| t.len()) > self.max_bytes {
            let AgentMessage::LogBatch(b) = &mut msg else {
                break;
            };
            match b.lines.pop() {
                Some(l) => ring.push_front(l),
                None => break,
            }
        }
        if let AgentMessage::LogBatch(b) = &msg {
            if b.lines.is_empty() && dropped == self.sent_dropped {
                return None;
            }
        }
        self.seq += 1;
        self.sent_dropped = dropped;
        Some(msg)
    }
}
