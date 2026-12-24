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

pub fn parse_stat(_text: &str) -> Result<StatFields, ProcError> {
    todo!()
}

pub fn parse_status(_text: &str) -> Result<StatusFields, ProcError> {
    todo!()
}

pub fn parse_cgroup(_text: &str) -> CgroupOwner {
    todo!()
}

pub fn parse_cmdline(_bytes: &[u8]) -> Vec<String> {
    todo!()
}

/// Kernel threads have an empty cmdline and no `VmSize:` line.
pub fn is_kernel_thread(_cmdline: &[String], _status: &StatusFields) -> bool {
    todo!()
}

impl ProcFs {
    pub fn list_pids(&self) -> Vec<u32> {
        todo!()
    }

    pub fn read_stat(&self, _pid: u32) -> Result<StatFields, ProcError> {
        todo!()
    }

    pub fn read_status(&self, _pid: u32) -> Result<StatusFields, ProcError> {
        todo!()
    }

    pub fn read_cmdline(&self, _pid: u32) -> Result<Vec<String>, ProcError> {
        todo!()
    }

    pub fn read_cgroup(&self, _pid: u32) -> Result<CgroupOwner, ProcError> {
        todo!()
    }
}
