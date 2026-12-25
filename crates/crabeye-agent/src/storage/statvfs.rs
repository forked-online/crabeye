//! `statvfs(3)` per pool, behind a seam: the real syscall on the host, or
//! `<test_root>/statvfs.json` for a simulated tree (which has no real
//! filesystems behind it). Never called for network or FUSE mounts.

use std::collections::HashMap;

use serde::Deserialize;

use super::fs::StorageFs;

/// Largest `statvfs.json` read.
pub const STATVFS_JSON_MAX_BYTES: usize = 64 * 1024;
/// File name of the simulated answers under a test root.
pub const STATVFS_JSON: &str = "/statvfs.json";

/// The fields Crabeye uses (counts in `frsize` units).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawStatvfs {
    pub frsize: u64,
    pub blocks: u64,
    pub bfree: u64,
    pub bavail: u64,
    pub files: u64,
    pub ffree: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StatvfsError {
    /// `EACCES`: the pool says "permission denied", the snapshot Restricted.
    PermissionDenied,
    /// No answer for this mount (simulated tree) or another error.
    Unknown(String),
}

/// The seam (tests inject blocking or refusing providers).
pub trait StatvfsProvider: Send + Sync {
    fn statvfs(&self, mount_point: &[u8]) -> Result<RawStatvfs, StatvfsError>;
}

/// The real syscall.
pub struct HostStatvfs;

impl StatvfsProvider for HostStatvfs {
    #[allow(clippy::unnecessary_cast)]
    fn statvfs(&self, mount_point: &[u8]) -> Result<RawStatvfs, StatvfsError> {
        use std::os::unix::ffi::OsStrExt;
        let path = std::ffi::OsStr::from_bytes(mount_point);
        match nix::sys::statvfs::statvfs(path) {
            Ok(s) => Ok(RawStatvfs {
                frsize: s.fragment_size() as u64,
                blocks: s.blocks() as u64,
                bfree: s.blocks_free() as u64,
                bavail: s.blocks_available() as u64,
                files: s.files() as u64,
                ffree: s.files_free() as u64,
            }),
            Err(nix::errno::Errno::EACCES) | Err(nix::errno::Errno::EPERM) => Err(StatvfsError::PermissionDenied),
            Err(e) => Err(StatvfsError::Unknown(e.desc().to_string())),
        }
    }
}

/// Answers from `<root>/statvfs.json`, re-read on every call (the
/// simulator may change it): `{"<mount point>": {frsize, blocks, ...}}`.
pub struct JsonStatvfs {
    fs: StorageFs,
}

impl JsonStatvfs {
    pub fn new(fs: StorageFs) -> Self {
        Self { fs }
    }

    fn table(&self) -> Result<HashMap<String, RawStatvfs>, String> {
        let _ = &self.fs;
        todo!("P4-M2 JsonStatvfs::table")
    }
}

impl StatvfsProvider for JsonStatvfs {
    fn statvfs(&self, mount_point: &[u8]) -> Result<RawStatvfs, StatvfsError> {
        let _ = (mount_point, self.table());
        todo!("P4-M2 JsonStatvfs::statvfs")
    }
}
