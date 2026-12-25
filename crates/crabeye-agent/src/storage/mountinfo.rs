//! `/proc/self/mountinfo` parsing (plan section 3.2).
//!
//! `id parent major:minor root mount_point mount_opts [optional...] - fstype source super_opts`.
//! Fields are split on single spaces; optional fields run until the lone
//! `-`. A line without the separator or with fewer than 10 fields is skipped.
//! `root`, `mount_point` and `source` are octal-unescaped on bytes (`\040`,
//! `\011`, `\012`, `\134`, any `\ooo` <= 0o377; anything else is kept).

/// One parsed mount.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountEntry {
    pub id: u32,
    pub parent: u32,
    pub major: u32,
    pub minor: u32,
    /// Unescaped bytes (for statvfs) and their lossy UTF-8 form (for display).
    pub root_raw: Vec<u8>,
    pub root: String,
    pub mount_point_raw: Vec<u8>,
    pub mount_point: String,
    pub read_only: bool,
    pub fstype: String,
    pub source: String,
    pub super_opts: String,
}

impl MountEntry {
    /// A `key=value` super option (`subvol`, `subvolid`).
    pub fn super_opt(&self, key: &str) -> Option<&str> {
        self.super_opts
            .split(',')
            .find_map(|o| o.strip_prefix(key).and_then(|r| r.strip_prefix('=')))
    }
}

/// Undo mountinfo's octal escapes; an invalid escape is kept literally.
pub fn unescape(field: &[u8]) -> Vec<u8> {
    let _ = field;
    todo!("P4-M2 unescape")
}

/// Every well-formed line, and how many lines were skipped.
pub fn parse_mountinfo(text: &[u8]) -> (Vec<MountEntry>, usize) {
    let _ = text;
    todo!("P4-M2 parse_mountinfo")
}
