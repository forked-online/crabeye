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
    let mut out = Vec::with_capacity(field.len());
    let mut i = 0;
    while i < field.len() {
        if field[i] == b'\\' && i + 4 <= field.len() {
            let d = &field[i + 1..i + 4];
            let octal = |b: u8| (b'0'..=b'7').contains(&b);
            if octal(d[0]) && octal(d[1]) && octal(d[2]) && d[0] <= b'3' {
                out.push((d[0] - b'0') * 64 + (d[1] - b'0') * 8 + (d[2] - b'0'));
                i += 4;
                continue;
            }
        }
        out.push(field[i]);
        i += 1;
    }
    out
}

fn split_dev(s: &[u8]) -> Option<(u32, u32)> {
    let s = std::str::from_utf8(s).ok()?;
    let (a, b) = s.split_once(':')?;
    Some((a.parse().ok()?, b.parse().ok()?))
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn parse_line(line: &[u8]) -> Option<MountEntry> {
    let fields: Vec<&[u8]> = line.split(|b| *b == b' ').collect();
    if fields.len() < 10 {
        return None;
    }
    let sep = fields.iter().skip(6).position(|f| *f == b"-")? + 6;
    if fields.len() < sep + 4 {
        return None;
    }
    let id = std::str::from_utf8(fields[0]).ok()?.parse().ok()?;
    let parent = std::str::from_utf8(fields[1]).ok()?.parse().ok()?;
    let (major, minor) = split_dev(fields[2])?;
    let root_raw = unescape(fields[3]);
    let mount_point_raw = unescape(fields[4]);
    if root_raw.is_empty() || mount_point_raw.is_empty() {
        return None;
    }
    let read_only = fields[5].split(|b| *b == b',').any(|o| o == b"ro");
    let fstype = text(fields[sep + 1]);
    let source = text(&unescape(fields[sep + 2]));
    let super_opts = text(fields[sep + 3]);
    if fstype.is_empty() {
        return None;
    }
    Some(MountEntry {
        id,
        parent,
        major,
        minor,
        root: text(&root_raw),
        root_raw,
        mount_point: text(&mount_point_raw),
        mount_point_raw,
        read_only,
        fstype,
        source,
        super_opts,
    })
}

/// Every well-formed line, and how many lines were skipped.
pub fn parse_mountinfo(text: &[u8]) -> (Vec<MountEntry>, usize) {
    let mut out = Vec::new();
    let mut skipped = 0;
    for line in text.split(|b| *b == b'\n') {
        if line.is_empty() {
            continue;
        }
        match parse_line(line) {
            Some(e) => out.push(e),
            None => skipped += 1,
        }
    }
    if skipped > 0 {
        tracing::debug!("mountinfo: {skipped} malformed lines skipped");
    }
    (out, skipped)
}
