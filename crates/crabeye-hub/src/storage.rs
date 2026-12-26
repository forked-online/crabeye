//! Phase 4 hub storage wiring helpers: the per-node `RefreshSmart` flood
//! guard (decision D8: the hub forwards at most one "Check now" per node
//! per `refresh_smart_every`; the agent enforces the 60 s per-disk floor).

use std::collections::HashMap;
use std::time::{Duration, Instant};

/// When each node last had a `RefreshSmart` forwarded.
#[derive(Debug, Default)]
pub struct RefreshGuard {
    last: HashMap<String, Instant>,
}

impl RefreshGuard {
    /// `true` (and remembered) when `node` may get a `RefreshSmart` at `now`.
    pub fn allow(&mut self, node: &str, now: Instant, every: Duration) -> bool {
        if let Some(at) = self.last.get(node) {
            if now.saturating_duration_since(*at) < every {
                return false;
            }
        }
        self.last.insert(node.to_string(), now);
        true
    }

    /// Forget a node (its agent went away).
    pub fn forget(&mut self, node: &str) {
        self.last.remove(node);
    }
}
