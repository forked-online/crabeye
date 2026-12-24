//! 24/7 fleet aggregator, WebSocket stream broker, SQLite WAL store, and API server.

pub mod api;
pub mod broker;
pub mod db;

use std::future::Future;
use std::sync::Arc;

pub use api::{AppState, HubOptions};
pub use crabeye_proto::{MAX_WS_FRAME_BYTES, PROTOCOL_VERSION};

/// Build state, start background tasks (fleet push, vitals retention) and serve
/// until `shutdown` resolves.
pub async fn serve(
    _listener: tokio::net::TcpListener,
    _db: Arc<db::Db>,
    _opts: HubOptions,
    _shutdown: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    todo!("M4 green: serve")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hub_shares_protocol_constants() {
        assert_eq!(PROTOCOL_VERSION, 1);
        assert_eq!(MAX_WS_FRAME_BYTES, 4 * 1024 * 1024);
    }
}
