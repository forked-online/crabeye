//! Shared wire protocol, domain models, Linux capability decoder, and risk classifier.

/// Hard cap on inbound/outbound WebSocket frame size (4 MiB).
pub const MAX_WS_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Protocol version advertised during Agent <-> Hub handshake.
pub const PROTOCOL_VERSION: u32 = 1;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_cap_is_four_mib() {
        assert_eq!(MAX_WS_FRAME_BYTES, 4_194_304);
        assert_eq!(PROTOCOL_VERSION, 1);
    }
}
