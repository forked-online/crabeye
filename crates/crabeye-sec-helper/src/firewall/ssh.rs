//! Which ports sshd listens on: `sshd -T` (needs root; `port` and
//! `listenaddress` lines), else `Port` / `ListenAddress` in `sshd_config` and
//! `sshd_config.d/*.conf`, else 22; always plus the `ListenStream=` ports of
//! `ssh.socket` / `sshd.socket` (socket activation).

use crabeye_proto::firewall::{SshPortSource, DEFAULT_SSH_PORT};
use crabeye_proto::sec_helper::SSHD_CONFIG_PATH;

use crate::ctx::Ctx;
use crate::tool;

fn push(ports: &mut Vec<u16>, p: u16) {
    if p != 0 && !ports.contains(&p) {
        ports.push(p);
    }
}

/// The port of a `host:port` / `[v6]:port` address (`None` for a bare host).
fn address_port(value: &str) -> Option<u16> {
    let port = if let Some(rest) = value.strip_prefix('[') {
        rest.split_once("]:").map(|(_, p)| p)
    } else if value.matches(':').count() == 1 {
        value.split_once(':').map(|(_, p)| p)
    } else {
        None
    };
    port.and_then(|p| p.parse().ok())
}

/// `port N` and `listenaddress host:port` lines of `sshd -T` (P3-M2: sshd
/// prints `port 22` even when every ListenAddress names its own port, and
/// then listens only on those; both are kept, which only adds protection).
pub fn parse_sshd_t(text: &str) -> Vec<u16> {
    let mut ports = Vec::new();
    for line in text.lines() {
        let mut it = line.split_whitespace();
        let key = it.next().unwrap_or_default();
        let value = it.next();
        if key.eq_ignore_ascii_case("port") {
            if let Some(p) = value.and_then(|v| v.parse().ok()) {
                push(&mut ports, p);
            }
        } else if key.eq_ignore_ascii_case("listenaddress") {
            if let Some(p) = value.and_then(address_port) {
                push(&mut ports, p);
            }
        }
    }
    ports
}

/// `ListenStream=` ports of a systemd socket unit or drop-in: `22`,
/// `0.0.0.0:22`, `[::]:22` (paths and other families are skipped). An empty
/// `ListenStream=` (a reset) is ignored: every port ever listed is kept.
pub fn parse_socket_unit(text: &str) -> Vec<u16> {
    let mut ports = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        let Some((key, value)) = line.split_once('=') else { continue };
        if key.trim() != "ListenStream" {
            continue;
        }
        let value = value.trim();
        let port = if value.bytes().all(|b| b.is_ascii_digit()) && !value.is_empty() {
            value.parse().ok()
        } else {
            address_port(value)
        };
        if let Some(p) = port {
            push(&mut ports, p);
        }
    }
    ports
}

/// Socket-activated sshd (`ssh.socket` on Debian/Ubuntu, `sshd.socket`
/// elsewhere): the unit and its drop-ins in the usual unit directories,
/// including the generator's `addresses.conf`.
const SOCKET_UNITS: [&str; 2] = ["ssh.socket", "sshd.socket"];
const UNIT_DIRS: [&str; 5] = [
    "/etc/systemd/system",
    "/run/systemd/system",
    "/run/systemd/generator",
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
];

fn socket_unit_ports(ctx: &Ctx) -> Vec<u16> {
    let mut ports = Vec::new();
    for dir in UNIT_DIRS {
        for unit in SOCKET_UNITS {
            let mut files = vec![ctx.path(&format!("{dir}/{unit}"))];
            if let Ok(rd) = std::fs::read_dir(ctx.path(&format!("{dir}/{unit}.d"))) {
                let mut dropins: Vec<_> = rd
                    .filter_map(Result::ok)
                    .map(|e| e.path())
                    .filter(|p| p.extension().is_some_and(|x| x == "conf"))
                    .collect();
                dropins.sort();
                files.extend(dropins);
            }
            for f in files.iter().filter(|f| f.is_file()) {
                if let Ok(t) = std::fs::read_to_string(f) {
                    for p in parse_socket_unit(&t) {
                        push(&mut ports, p);
                    }
                }
            }
        }
    }
    ports
}

/// `Port N` and `ListenAddress host:port` / `[v6]:port` lines (first level,
/// stopping at the first `Match` block, which applies only conditionally).
pub fn parse_sshd_config(text: &str) -> Vec<u16> {
    let mut ports = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }
        let mut it = line.split(|c: char| c.is_whitespace() || c == '=').filter(|s| !s.is_empty());
        let Some(key) = it.next() else { continue };
        if key.eq_ignore_ascii_case("match") {
            break;
        }
        let Some(value) = it.next() else { continue };
        if key.eq_ignore_ascii_case("port") {
            if let Ok(p) = value.parse() {
                push(&mut ports, p);
            }
        } else if key.eq_ignore_ascii_case("listenaddress") {
            if let Some(p) = address_port(value) {
                push(&mut ports, p);
            }
        }
    }
    ports
}

/// SSH ports: `sshd -T`, else the config files, else 22; plus the ports of
/// a socket-activated sshd in every case.
pub fn detect(ctx: &Ctx) -> (Vec<u16>, SshPortSource) {
    let (mut ports, source) = detect_sshd(ctx);
    for p in socket_unit_ports(ctx) {
        push(&mut ports, p);
    }
    (ports, source)
}

fn detect_sshd(ctx: &Ctx) -> (Vec<u16>, SshPortSource) {
    if let Ok(out) = tool::run(ctx.tools.sshd.as_deref(), "sshd", &tool::argv(["-T"]), ctx.deadline) {
        if out.ok() {
            let ports = parse_sshd_t(&out.stdout);
            if !ports.is_empty() {
                return (ports, SshPortSource::SshdT);
            }
        }
    }
    let main = ctx.path(SSHD_CONFIG_PATH);
    let mut texts: Vec<String> = Vec::new();
    if let Ok(t) = std::fs::read_to_string(&main) {
        texts.push(t);
    }
    let dropin = ctx.path("/etc/ssh/sshd_config.d");
    if let Ok(rd) = std::fs::read_dir(&dropin) {
        let mut files: Vec<_> = rd
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "conf") && p.is_file())
            .collect();
        files.sort();
        for f in files {
            if let Ok(t) = std::fs::read_to_string(f) {
                texts.push(t);
            }
        }
    }
    let mut ports = Vec::new();
    for t in &texts {
        for p in parse_sshd_config(t) {
            push(&mut ports, p);
        }
    }
    if ports.is_empty() {
        (vec![DEFAULT_SSH_PORT], SshPortSource::Default)
    } else {
        (ports, SshPortSource::Config)
    }
}
