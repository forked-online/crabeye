//! Debounced snapshots (P2-M2 red: not implemented yet).

use std::future::Future;
use std::time::Duration;

use futures_util::Stream;

pub const UNIT_SNAPSHOT_MIN_GAP: Duration = Duration::from_millis(500);
pub const RESYNC_EVERY: Duration = Duration::from_secs(30);

pub async fn debounced<S, F, Fut>(_changes: S, _min_gap: Duration, _resync: Duration, _emit: F)
where
    S: Stream<Item = ()> + Unpin,
    F: FnMut() -> Fut,
    Fut: Future<Output = ()>,
{
    std::future::pending::<()>().await;
}
