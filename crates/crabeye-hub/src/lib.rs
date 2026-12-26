//! 24/7 fleet aggregator, WebSocket stream broker, SQLite WAL store, and API server.

pub use crabeye_proto::{MAX_WS_FRAME_BYTES, PROTOCOL_VERSION};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hub_shares_protocol_constants() {
        assert_eq!(PROTOCOL_VERSION, 1);
        assert_eq!(MAX_WS_FRAME_BYTES, 4 * 1024 * 1024);
    }
}
