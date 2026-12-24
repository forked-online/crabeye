//! Native Linux collector, guarded action runner, and outbound Tailscale WS client.

pub use crabeye_proto::PROTOCOL_VERSION;

/// Default daemons hard-protected from remote process signals to prevent VPS lockouts.
pub const PROTECTED_DAEMONS: &[&str] = &[
    "systemd",
    "init",
    "tailscaled",
    "sshd",
    "crabeye-agent",
    "crabeye-hub",
];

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
