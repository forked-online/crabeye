//! Reads under a storage root (`/` in production, a simulated tree for the
//! showcase and tests). Every symlink on a path is resolved by hand, in
//! system coordinates, so a link can never lead out of the root: a target
//! that climbs above `/` after `..` folding is unreadable, and an absolute
//! target is taken relative to the root. No `canonicalize` of host paths.

use std::collections::VecDeque;
use std::ffi::OsString;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

/// Symlink hops followed on one path before it counts as a loop.
pub const MAX_LINK_HOPS: usize = 40;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageFs {
    root: PathBuf,
}

impl StorageFs {
    /// The real `/`.
    pub fn host() -> Self {
        Self { root: PathBuf::from("/") }
    }

    /// A simulated tree (validated by the config before it gets here).
    pub fn at(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn is_host(&self) -> bool {
        self.root == Path::new("/")
    }

    fn on_disk(&self, sys: &Path) -> PathBuf {
        match sys.strip_prefix("/") {
            Ok(rel) => self.root.join(rel),
            Err(_) => self.root.join(sys),
        }
    }

    /// `sys` (absolute, system coordinates) with every symlink resolved,
    /// still in system coordinates; `None` when a link climbs above `/` or
    /// the hops run out (a loop). Missing components are kept lexically.
    pub fn resolve(&self, sys: &Path) -> Option<PathBuf> {
        if !sys.is_absolute() {
            return None;
        }
        let mut pending: VecDeque<OsString> = sys
            .components()
            .filter_map(|c| match c {
                Component::Normal(n) => Some(n.to_os_string()),
                Component::ParentDir => Some(OsString::from("..")),
                _ => None,
            })
            .collect();
        let mut out = PathBuf::from("/");
        let mut hops = 0usize;
        let mut missing = false;
        while let Some(c) = pending.pop_front() {
            if c == ".." {
                if !out.pop() {
                    return None;
                }
                continue;
            }
            let cand = out.join(&c);
            if missing {
                out = cand;
                continue;
            }
            match std::fs::symlink_metadata(self.on_disk(&cand)) {
                Ok(m) if m.file_type().is_symlink() => {
                    hops += 1;
                    if hops > MAX_LINK_HOPS {
                        return None;
                    }
                    let target = std::fs::read_link(self.on_disk(&cand)).ok()?;
                    if target.is_absolute() {
                        out = PathBuf::from("/");
                    }
                    let parts: Vec<OsString> = target
                        .components()
                        .filter_map(|c| match c {
                            Component::Normal(n) => Some(n.to_os_string()),
                            Component::ParentDir => Some(OsString::from("..")),
                            _ => None,
                        })
                        .collect();
                    for p in parts.into_iter().rev() {
                        pending.push_front(p);
                    }
                }
                Ok(_) => out = cand,
                Err(_) => {
                    missing = true;
                    out = cand;
                }
            }
        }
        Some(out)
    }

    /// The on-disk path of `sys` after resolution (never outside the root).
    pub fn real(&self, sys: impl AsRef<Path>) -> Option<PathBuf> {
        self.resolve(sys.as_ref()).map(|p| self.on_disk(&p))
    }

    pub fn exists(&self, sys: impl AsRef<Path>) -> bool {
        self.real(sys).is_some_and(|p| std::fs::symlink_metadata(p).is_ok())
    }

    pub fn is_dir(&self, sys: impl AsRef<Path>) -> bool {
        self.real(sys).is_some_and(|p| p.is_dir())
    }

    /// At most `cap` bytes of a file (`Err` when unreadable or past the cap).
    pub fn read_capped(&self, sys: impl AsRef<Path>, cap: usize) -> std::io::Result<Vec<u8>> {
        let sys = sys.as_ref();
        let p = self.real(sys).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::NotFound, format!("{} leaves the storage root", sys.display()))
        })?;
        let f = std::fs::File::open(p)?;
        let mut buf = Vec::new();
        f.take(cap as u64 + 1).read_to_end(&mut buf)?;
        if buf.len() > cap {
            return Err(std::io::Error::other(format!("{} is larger than {cap} bytes", sys.display())));
        }
        Ok(buf)
    }

    /// A small sysfs attribute, trimmed (`None` when missing or empty).
    pub fn attr(&self, sys: impl AsRef<Path>) -> Option<String> {
        let bytes = self.read_capped(sys, 4096).ok()?;
        let s = String::from_utf8_lossy(&bytes).trim().to_string();
        (!s.is_empty()).then_some(s)
    }

    /// Entry names of one directory (single level), sorted.
    pub fn names(&self, sys: impl AsRef<Path>) -> Vec<String> {
        let Some(p) = self.real(sys) else {
            return Vec::new();
        };
        let mut out: Vec<String> = std::fs::read_dir(p)
            .map(|rd| {
                rd.filter_map(Result::ok)
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        out.sort();
        out
    }

    /// The last component of where the symlink at `sys` points, read without
    /// following anything (`/dev/disk/by-uuid/<uuid>` -> `dm-0`).
    pub fn link_basename(&self, sys: impl AsRef<Path>) -> Option<String> {
        let sys = sys.as_ref();
        let dir = self.resolve(sys.parent()?)?;
        let at = self.on_disk(&dir.join(sys.file_name()?));
        let t = std::fs::read_link(at).ok()?;
        t.file_name().map(|n| n.to_string_lossy().into_owned())
    }
}
