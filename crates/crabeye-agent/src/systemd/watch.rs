//! Debounced full snapshots: change signals mark the list dirty, a snapshot
//! goes out at most once per `min_gap`, and a resync runs every `resync`.

use std::future::Future;
use std::time::Duration;

use futures_util::{Stream, StreamExt};
use tokio::time::{sleep_until, Instant};

/// Minimum gap between two unit snapshots.
pub const UNIT_SNAPSHOT_MIN_GAP: Duration = Duration::from_millis(500);
/// Full re-list even without change signals.
pub const RESYNC_EVERY: Duration = Duration::from_secs(30);

/// Emit once now, then after changes (coalesced to one per `min_gap`) and every
/// `resync`. Runs until the caller drops the future. A change stream that ends
/// (bus gone) leaves the resync running.
pub async fn debounced<S, F, Fut>(mut changes: S, min_gap: Duration, resync: Duration, mut emit: F)
where
    S: Stream<Item = ()> + Unpin,
    F: FnMut() -> Fut,
    Fut: Future<Output = ()>,
{
    emit().await;
    let mut last = Instant::now();
    let mut resync_at = last + resync;
    let mut dirty = false;
    let mut ended = false;
    loop {
        let wake = if dirty { last + min_gap } else { resync_at };
        tokio::select! {
            change = changes.next(), if !ended => match change {
                Some(()) => dirty = true,
                None => ended = true,
            },
            _ = sleep_until(wake) => {
                emit().await;
                last = Instant::now();
                resync_at = last + resync;
                dirty = false;
            }
        }
    }
}
