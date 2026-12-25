//! Native Linux collector, guarded action runner, and outbound Tailscale WS client.

pub mod actions;
pub mod config;
pub mod docker;
pub mod procfs;
pub mod security;
pub mod storage;
pub mod streams;
pub mod systemd;
pub mod ws_client;

pub use crabeye_proto::{PROTECTED_DAEMONS, PROTOCOL_VERSION};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_daemons_include_remote_access_services() {
        assert!(PROTECTED_DAEMONS.contains(&"sshd"));
        assert!(PROTECTED_DAEMONS.contains(&"tailscaled"));
        assert!(PROTECTED_DAEMONS.contains(&"systemd"));
        assert!(PROTECTED_DAEMONS.contains(&"crabeye-agent"));
    }
}
