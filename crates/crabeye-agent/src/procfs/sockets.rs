//! Listening sockets from `/proc/net/{tcp,tcp6,udp,udp6}` joined with
//! `/proc/<pid>/fd/*` `socket:[inode]` links.

use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crabeye_proto::{classify_exposure, ListeningPort, Proto};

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

const TCP_LISTEN: &str = "0A";
const UDP_UNCONNECTED: &str = "07";

/// The kernel prints each 32-bit word of the address in host byte order.
fn word(hex: &str) -> Result<[u8; 4], ProcError> {
    u32::from_str_radix(hex, 16)
        .map(u32::to_ne_bytes)
        .map_err(|e| ProcError::parse("/proc/net address", e.to_string()))
}

pub fn decode_ipv4_hex(hex: &str) -> Result<IpAddr, ProcError> {
    if hex.len() != 8 {
        return Err(ProcError::parse(
            "/proc/net address",
            "ipv4 needs 8 hex chars",
        ));
    }
    Ok(IpAddr::V4(Ipv4Addr::from(word(hex)?)))
}

pub fn decode_ipv6_hex(hex: &str) -> Result<IpAddr, ProcError> {
    if hex.len() != 32 || !hex.is_ascii() {
        return Err(ProcError::parse(
            "/proc/net address",
            "ipv6 needs 32 hex chars",
        ));
    }
    let mut bytes = [0u8; 16];
    for (i, chunk) in bytes.chunks_mut(4).enumerate() {
        chunk.copy_from_slice(&word(&hex[i * 8..i * 8 + 8])?);
    }
    Ok(IpAddr::V6(Ipv6Addr::from(bytes)))
}

fn parse_row(line: &str, proto: Proto, v6: bool) -> Option<SocketEntry> {
    let cols: Vec<&str> = line.split_whitespace().collect();
    let (local, remote, state, inode) = (cols.get(1)?, cols.get(2)?, cols.get(3)?, cols.get(9)?);
    let listening = match proto {
        Proto::Tcp => *state == TCP_LISTEN,
        Proto::Udp => *state == UDP_UNCONNECTED && remote.rsplit(':').next() == Some("0000"),
    };
    if !listening {
        return None;
    }
    let (addr_hex, port_hex) = local.rsplit_once(':')?;
    let ip = if v6 {
        decode_ipv6_hex(addr_hex).ok()?
    } else {
        decode_ipv4_hex(addr_hex).ok()?
    };
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    let inode = inode.parse::<u64>().ok()?;
    (inode != 0).then_some(SocketEntry {
        inode,
        ip,
        port,
        proto,
    })
}

/// Parse one `/proc/net/*` table, keeping only listening sockets
/// (TCP `LISTEN`, UDP unconnected with remote port 0). Bad rows are skipped.
pub fn parse_net_table(text: &str, proto: Proto, v6: bool) -> Vec<SocketEntry> {
    text.lines()
        .skip(1)
        .filter_map(|l| parse_row(l, proto, v6))
        .collect()
}

/// `socket:[12345]` -> `12345`.
pub fn parse_socket_link(target: &str) -> Option<u64> {
    target
        .strip_prefix("socket:[")?
        .strip_suffix(']')?
        .parse::<u64>()
        .ok()
}

impl ProcFs {
    /// inode -> listening port, across all four tables.
    pub fn listening_sockets(&self) -> HashMap<u64, ListeningPort> {
        let tables = [
            ("net/tcp", Proto::Tcp, false),
            ("net/tcp6", Proto::Tcp, true),
            ("net/udp", Proto::Udp, false),
            ("net/udp6", Proto::Udp, true),
        ];
        let mut out = HashMap::new();
        for (rel, proto, v6) in tables {
            let Ok(text) = self.read_proc(rel) else {
                continue;
            };
            for e in parse_net_table(&text, proto, v6) {
                out.insert(
                    e.inode,
                    ListeningPort {
                        proto: e.proto,
                        bind_addr: e.ip.to_string(),
                        port: e.port,
                        exposure: classify_exposure(e.ip),
                    },
                );
            }
        }
        out
    }

    /// Socket inodes held open by `pid`. `EACCES`/`EPERM` -> `Restricted`;
    /// a vanished process yields an empty list.
    pub fn socket_inodes(&self, pid: u32) -> FdScan {
        let dir = match std::fs::read_dir(self.proc_path(format!("{pid}/fd"))) {
            Ok(d) => d,
            Err(e) if e.kind() == ErrorKind::PermissionDenied => return FdScan::Restricted,
            Err(_) => return FdScan::Inodes(Vec::new()),
        };
        let mut inodes = Vec::new();
        for entry in dir {
            let entry = match entry {
                Ok(e) => e,
                Err(e) if e.kind() == ErrorKind::PermissionDenied => return FdScan::Restricted,
                Err(_) => continue,
            };
            match std::fs::read_link(entry.path()) {
                Ok(target) => {
                    if let Some(ino) = target.to_str().and_then(parse_socket_link) {
                        inodes.push(ino);
                    }
                }
                Err(e) if e.kind() == ErrorKind::PermissionDenied => return FdScan::Restricted,
                Err(_) => continue,
            }
        }
        FdScan::Inodes(inodes)
    }
}
