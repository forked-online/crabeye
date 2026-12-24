//! Per-process readers: `/proc/<pid>/{stat,status,cmdline,cgroup}`.

use crabeye_proto::{CgroupOwner, SeccompMode};

use super::{ProcError, ProcFs};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatFields {
    pub pid: u32,
    pub comm: String,
    pub state: char,
    pub ppid: u32,
    pub utime: u64,
    pub stime: u64,
    pub num_threads: u32,
    pub start_time_ticks: u64,
    pub rss_pages: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusFields {
    pub ruid: u32,
    pub euid: u32,
    pub rgid: u32,
    pub egid: u32,
    pub cap_eff: u64,
    pub cap_prm: u64,
    pub no_new_privs: bool,
    pub seccomp: SeccompMode,
    pub has_vm_size: bool,
}

/// Parse `/proc/<pid>/stat`. `comm` may hold spaces and parentheses, so the
/// command name ends at the *last* `)` (the classic `rfind(')')` rule).
pub fn parse_stat(text: &str) -> Result<StatFields, ProcError> {
    const W: &str = "/proc/<pid>/stat";
    let open = text
        .find('(')
        .ok_or_else(|| ProcError::parse(W, "no '('"))?;
    let close = text
        .rfind(')')
        .ok_or_else(|| ProcError::parse(W, "no ')'"))?;
    if close < open {
        return Err(ProcError::parse(W, "')' before '('"));
    }
    let pid = text[..open]
        .trim()
        .parse::<u32>()
        .map_err(|e| ProcError::parse(W, format!("pid: {e}")))?;
    let comm = text[open + 1..close].to_string();
    let rest: Vec<&str> = text[close + 1..].split_whitespace().collect();
    // rest[0] is field 3 (state); field N lives at rest[N - 3].
    let field = |n: usize| -> Result<&str, ProcError> {
        rest.get(n - 3)
            .copied()
            .ok_or_else(|| ProcError::parse(W, format!("missing field {n}")))
    };
    let num = |n: usize| -> Result<u64, ProcError> {
        field(n)?
            .parse::<u64>()
            .map_err(|e| ProcError::parse(W, format!("field {n}: {e}")))
    };
    let state = field(3)?
        .chars()
        .next()
        .ok_or_else(|| ProcError::parse(W, "empty state"))?;
    let to_u32 = |v: u64, what: &str| {
        u32::try_from(v).map_err(|_| ProcError::parse(W, format!("{what} out of range")))
    };
    Ok(StatFields {
        pid,
        comm,
        state,
        ppid: to_u32(num(4)?, "ppid")?,
        utime: num(14)?,
        stime: num(15)?,
        num_threads: to_u32(num(20)?, "num_threads")?,
        start_time_ticks: num(22)?,
        rss_pages: num(24)?,
    })
}

fn status_value<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix(':').map(str::trim))
}

fn id_pair(text: &str, key: &str) -> Result<(u32, u32), ProcError> {
    const W: &str = "/proc/<pid>/status";
    let v = status_value(text, key).ok_or_else(|| ProcError::parse(W, format!("no {key}")))?;
    let mut it = v.split_whitespace().map(str::parse::<u32>);
    match (it.next(), it.next()) {
        (Some(Ok(real)), Some(Ok(eff))) => Ok((real, eff)),
        _ => Err(ProcError::parse(W, format!("bad {key} line"))),
    }
}

fn hex_mask(text: &str, key: &str) -> u64 {
    status_value(text, key)
        .and_then(|v| u64::from_str_radix(v, 16).ok())
        .unwrap_or(0)
}

pub fn parse_status(text: &str) -> Result<StatusFields, ProcError> {
    let (ruid, euid) = id_pair(text, "Uid")?;
    let (rgid, egid) = id_pair(text, "Gid")?;
    let seccomp = match status_value(text, "Seccomp") {
        Some("0") => SeccompMode::Disabled,
        Some("1") => SeccompMode::Strict,
        Some("2") => SeccompMode::Filter,
        _ => SeccompMode::Unknown,
    };
    Ok(StatusFields {
        ruid,
        euid,
        rgid,
        egid,
        cap_eff: hex_mask(text, "CapEff"),
        cap_prm: hex_mask(text, "CapPrm"),
        no_new_privs: status_value(text, "NoNewPrivs") == Some("1"),
        seccomp,
        has_vm_size: status_value(text, "VmSize").is_some(),
    })
}

/// Classify the owning unit from `/proc/<pid>/cgroup` (v2 `0::` line preferred,
/// then the v1 `name=systemd` hierarchy, then the first line).
pub fn parse_cgroup(text: &str) -> CgroupOwner {
    let paths: Vec<(&str, &str)> = text
        .lines()
        .filter_map(|l| {
            let mut parts = l.splitn(3, ':');
            let id = parts.next()?;
            let ctrl = parts.next()?;
            let path = parts.next()?;
            Some((
                if id == "0" && ctrl.is_empty() {
                    "v2"
                } else {
                    ctrl
                },
                path,
            ))
        })
        .collect();
    let path = paths
        .iter()
        .find(|(k, _)| *k == "v2")
        .or_else(|| paths.iter().find(|(k, _)| *k == "name=systemd"))
        .or_else(|| paths.first())
        .map(|(_, p)| p.trim())
        .unwrap_or("");
    classify_cgroup_path(path)
}

const UNIT_SUFFIXES: &[&str] = &[".service", ".scope", ".socket", ".mount", ".timer"];

fn classify_cgroup_path(path: &str) -> CgroupOwner {
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    // Docker: systemd driver `docker-<id>.scope`, cgroupfs driver `/docker/<id>`.
    for (i, part) in parts.iter().enumerate() {
        if let Some(id) = part
            .strip_prefix("docker-")
            .and_then(|r| r.strip_suffix(".scope"))
        {
            return CgroupOwner::Docker(id.to_string());
        }
        if *part == "docker" {
            if let Some(id) = parts.get(i + 1) {
                return CgroupOwner::Docker((*id).to_string());
            }
        }
    }
    match parts.first().copied() {
        Some("user.slice") => CgroupOwner::UserSession,
        Some("init.scope") => CgroupOwner::Systemd("init.scope".to_string()),
        Some("system.slice") => parts
            .iter()
            .skip(1)
            .find(|p| UNIT_SUFFIXES.iter().any(|s| p.ends_with(s)))
            .map(|unit| CgroupOwner::Systemd((*unit).to_string()))
            .unwrap_or_else(|| CgroupOwner::Other(path.to_string())),
        _ => CgroupOwner::Other(path.to_string()),
    }
}

/// NUL-separated argv; a trailing NUL is not an extra empty argument.
pub fn parse_cmdline(bytes: &[u8]) -> Vec<String> {
    if bytes.is_empty() {
        return Vec::new();
    }
    let trimmed = bytes.strip_suffix(&[0]).unwrap_or(bytes);
    trimmed
        .split(|b| *b == 0)
        .map(|a| String::from_utf8_lossy(a).into_owned())
        .collect()
}

/// Kernel threads have an empty cmdline and no `VmSize:` line.
pub fn is_kernel_thread(cmdline: &[String], status: &StatusFields) -> bool {
    cmdline.is_empty() && !status.has_vm_size
}

impl ProcFs {
    pub fn list_pids(&self) -> Vec<u32> {
        let Ok(dir) = std::fs::read_dir(self.proc_root()) else {
            return Vec::new();
        };
        dir.filter_map(Result::ok)
            .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
            .collect()
    }

    pub fn read_stat(&self, pid: u32) -> Result<StatFields, ProcError> {
        parse_stat(&self.read_proc(format!("{pid}/stat"))?)
    }

    pub fn read_status(&self, pid: u32) -> Result<StatusFields, ProcError> {
        parse_status(&self.read_proc(format!("{pid}/status"))?)
    }

    pub fn read_cmdline(&self, pid: u32) -> Result<Vec<String>, ProcError> {
        let path = self.proc_path(format!("{pid}/cmdline"));
        let bytes = std::fs::read(&path).map_err(|source| ProcError::Io { path, source })?;
        Ok(parse_cmdline(&bytes))
    }

    pub fn read_cgroup(&self, pid: u32) -> Result<CgroupOwner, ProcError> {
        Ok(parse_cgroup(&self.read_proc(format!("{pid}/cgroup"))?))
    }
}
