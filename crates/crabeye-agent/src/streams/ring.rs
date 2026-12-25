//! Bounded per-stream line buffer (P2-M4 red: unbounded, counts nothing).

use std::collections::VecDeque;

use crabeye_proto::LogLine;

#[derive(Debug)]
pub struct LogRing {
    lines: VecDeque<LogLine>,
}

impl LogRing {
    pub fn new(_max_lines: usize, _max_bytes: usize) -> Self {
        Self {
            lines: VecDeque::new(),
        }
    }

    pub fn push(&mut self, line: LogLine) {
        self.lines.push_back(line);
    }

    pub fn pop_front(&mut self) -> Option<LogLine> {
        self.lines.pop_front()
    }

    pub fn push_front(&mut self, line: LogLine) {
        self.lines.push_front(line);
    }

    pub fn front(&self) -> Option<&LogLine> {
        self.lines.front()
    }

    pub fn len(&self) -> usize {
        self.lines.len()
    }

    pub fn is_empty(&self) -> bool {
        self.lines.is_empty()
    }

    pub fn bytes(&self) -> usize {
        0
    }

    pub fn dropped(&self) -> u64 {
        0
    }
}
