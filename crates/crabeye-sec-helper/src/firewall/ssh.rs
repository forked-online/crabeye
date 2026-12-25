//! Which ports sshd listens on: `sshd -T` (needs root), else `Port` /
//! `ListenAddress` in `sshd_config` and `sshd_config.d/*.conf`, else 22.

use crabeye_proto::firewall::{SshPortSource, DEFAULT_SSH_PORT};
use crabeye_proto::sec_helper::SSHD_CONFIG_PATH;

use crate::ctx::Ctx;
use crate::tool;

fn push(ports: &mut Vec<u16>, p: u16) {
    if p != 0 && !ports.contains(&p) {
        ports.push(p);
    }
}

/// `port N` lines of `sshd -T`.
pub fn parse_sshd_t(text: &str) -> Vec<u16> {
    let mut ports = Vec::new();
    for line in text.lines() {
        let mut it = line.split_whitespace();
        if it.next().is_some_and(|k| k.eq_ignore_ascii_case("port")) {
            if let Some(p) = it.next().and_then(|v| v.parse().ok()) {
                push(&mut ports, p);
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
            let port = if let Some(rest) = value.strip_prefix('[') {
                rest.split_once("]:").map(|(_, p)| p)
            } else if value.matches(':').count() == 1 {
                value.split_once(':').map(|(_, p)| p)
            } else {
                None
            };
            if let Some(p) = port.and_then(|p| p.parse().ok()) {
                push(&mut ports, p);
            }
        }
    }
    ports
}

pub fn detect(ctx: &Ctx) -> (Vec<u16>, SshPortSource) {
    if let Ok(out) = tool::run(ctx.tools.sshd.as_deref(), "sshd", &tool::argv(["-T"])) {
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
