//! A simulated VPS for `scripts/demo.sh --showcase`.
//!
//! The showcase registers a second, REAL `crabeye-agent` and points it at:
//! - two private `dbus-daemon`s (system and user scope) on which this crate
//!   owns `org.freedesktop.systemd1` and serves a small systemd Manager,
//! - a Docker Engine API on a temp Unix socket,
//! - a journalctl stand-in (`crabeye-sim-journalctl`) reading the journal
//!   files this crate writes,
//! - Phase 3: stateful `fail2ban-client` / `ufw` / `nft` / `sshd` stand-ins
//!   (`crabeye-sim-sectool`) under a fake root, so the REAL
//!   `crabeye-sec-helper` runs unprivileged against them (see [`security`]).
//!
//! Services and containers that "run" are real idle helper processes with
//! recognisable names, so a MainPID or `State.Pid` deep-link lands on a real
//! row of the node's Processes tab. Nothing here needs root, touches `/etc`,
//! the system bus or a Docker daemon, and nothing runs a shell.

pub mod catalog;
pub mod helpers;
pub mod journal;
pub mod machine;
pub mod runtime;
pub mod security;
pub mod storage;
pub mod timefmt;

mod docker_server;
mod systemd_server;
