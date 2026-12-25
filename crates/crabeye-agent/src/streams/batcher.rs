//! LogBatch framing (P2-M4 red: not implemented yet).

use crabeye_proto::{AgentMessage, LogSource};

use super::ring::LogRing;

#[derive(Debug)]
pub struct Batcher {
    _source: LogSource,
}

impl Batcher {
    pub fn new(source: LogSource, _max_bytes: usize) -> Self {
        Self { _source: source }
    }

    pub fn next_frame(&mut self, _ring: &mut LogRing) -> Option<AgentMessage> {
        None
    }
}
