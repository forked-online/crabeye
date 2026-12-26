//! Cached UID/GID -> name resolution from `/etc/passwd` and `/etc/group`.

use std::collections::HashMap;

use super::ProcFs;

#[derive(Debug, Clone, Default)]
pub struct UserDb {
    users: HashMap<u32, String>,
    groups: HashMap<u32, String>,
}

/// `name:x:id:...` lines -> id -> name. Malformed lines are skipped.
fn parse_id_file(text: &str) -> HashMap<u32, String> {
    text.lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .filter_map(|l| {
            let mut f = l.split(':');
            let name = f.next()?.trim();
            let _password = f.next()?;
            let id = f.next()?.trim().parse::<u32>().ok()?;
            (!name.is_empty()).then(|| (id, name.to_string()))
        })
        .collect()
}

impl UserDb {
    pub fn parse(passwd: &str, group: &str) -> Self {
        Self {
            users: parse_id_file(passwd),
            groups: parse_id_file(group),
        }
    }

    pub fn load(fs: &ProcFs) -> Self {
        Self::parse(
            &fs.read_etc("passwd").unwrap_or_default(),
            &fs.read_etc("group").unwrap_or_default(),
        )
    }

    /// Name for `uid`, or the number itself when unknown.
    pub fn user_name(&self, uid: u32) -> String {
        self.users
            .get(&uid)
            .cloned()
            .unwrap_or_else(|| uid.to_string())
    }

    pub fn group_name(&self, gid: u32) -> String {
        self.groups
            .get(&gid)
            .cloned()
            .unwrap_or_else(|| gid.to_string())
    }
}
