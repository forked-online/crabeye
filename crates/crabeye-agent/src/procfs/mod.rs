//! Native, shell-free Linux `/proc` + `/etc` collectors.
//!
//! Every reader is parameterised over a root directory so unit tests run
//! against deterministic fixture trees (`tests/fixtures/proc_sample/`) and
//! production reads the real `/proc` and `/etc`.

pub mod collector;
pub mod process;
pub mod sockets;
pub mod users;
pub mod vitals;

use std::path::{Path, PathBuf};

pub use collector::{ProcessCollector, SelfIdentity, Snapshot};

/// Root paths for `/proc` and `/etc`.
#[derive(Debug, Clone)]
pub struct ProcFs {
    proc_root: PathBuf,
    etc_root: PathBuf,
}

impl ProcFs {
    pub fn new(proc_root: impl Into<PathBuf>, etc_root: impl Into<PathBuf>) -> Self {
        Self {
            proc_root: proc_root.into(),
            etc_root: etc_root.into(),
        }
    }

    /// The real host: `/proc` and `/etc`.
    pub fn host() -> Self {
        Self::new("/proc", "/etc")
    }

    pub fn proc_root(&self) -> &Path {
        &self.proc_root
    }

    pub fn proc_path(&self, rel: impl AsRef<Path>) -> PathBuf {
        self.proc_root.join(rel)
    }

    pub fn etc_path(&self, rel: impl AsRef<Path>) -> PathBuf {
        self.etc_root.join(rel)
    }

    pub(crate) fn read_proc(&self, rel: impl AsRef<Path>) -> Result<String, ProcError> {
        read_text(&self.proc_path(rel))
    }

    pub(crate) fn read_etc(&self, rel: impl AsRef<Path>) -> Result<String, ProcError> {
        read_text(&self.etc_path(rel))
    }
}

fn read_text(path: &Path) -> Result<String, ProcError> {
    std::fs::read_to_string(path).map_err(|source| ProcError::Io {
        path: path.to_path_buf(),
        source,
    })
}

/// Errors from reading or parsing `/proc` files.
#[derive(Debug, thiserror::Error)]
pub enum ProcError {
    #[error("reading {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("parsing {what}: {detail}")]
    Parse { what: &'static str, detail: String },
}

impl ProcError {
    pub(crate) fn parse(what: &'static str, detail: impl Into<String>) -> Self {
        ProcError::Parse {
            what,
            detail: detail.into(),
        }
    }

    /// True when the process (or file) disappeared: `ENOENT` / `ESRCH`.
    pub fn is_not_found(&self) -> bool {
        match self {
            ProcError::Io { source, .. } => {
                source.kind() == std::io::ErrorKind::NotFound || source.raw_os_error() == Some(3)
            }
            ProcError::Parse { .. } => false,
        }
    }
}
