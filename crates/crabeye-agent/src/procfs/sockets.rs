//! Listening sockets from `/proc/net/{tcp,tcp6,udp,udp6}` joined with
//! `/proc/<pid>/fd/*` `socket:[inode]` links.

use std::collections::HashMap;
use std::net::IpAddr;

use crabeye_proto::{ListeningPort, Proto};

use super::{ProcError, ProcFs};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocketEntry {
    pub inode: u64,
    pub ip: IpAddr,
    pub port: u16,
    pub proto: Proto,
}

/// Result of scanning one process's `fd/` directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FdScan {
    Inodes(Vec<u64>),
    /// `EACCES`/`EPERM` on `fd/`: the agent lacks `CAP_DAC_READ_SEARCH`.
    Restricted,
}

pub fn decode_ipv4_hex(_hex: &str) -> Result<IpAddr, ProcError> {
    todo!()
}

pub fn decode_ipv6_hex(_hex: &str) -> Result<IpAddr, ProcError> {
    todo!()
}

/// Parse one `/proc/net/*` table, keeping only listening sockets
/// (TCP `LISTEN`, UDP unconnected with remote port 0).
pub fn parse_net_table(_text: &str, _proto: Proto, _v6: bool) -> Vec<SocketEntry> {
    todo!()
}

/// `socket:[12345]` -> `12345`.
pub fn parse_socket_link(_target: &str) -> Option<u64> {
    todo!()
}

impl ProcFs {
    /// inode -> listening port, across all four tables.
    pub fn listening_sockets(&self) -> HashMap<u64, ListeningPort> {
        todo!()
    }

    pub fn socket_inodes(&self, _pid: u32) -> FdScan {
        todo!()
    }
}
