//! Cached UID/GID -> name resolution from `/etc/passwd` and `/etc/group`.

use std::collections::HashMap;

use super::ProcFs;

#[derive(Debug, Clone, Default)]
pub struct UserDb {
    users: HashMap<u32, String>,
    groups: HashMap<u32, String>,
}

impl UserDb {
    pub fn parse(_passwd: &str, _group: &str) -> Self {
        todo!()
    }

    pub fn load(_fs: &ProcFs) -> Self {
        todo!()
    }

    /// Name for `uid`, or the number itself when unknown.
    pub fn user_name(&self, _uid: u32) -> String {
        let _ = &self.users;
        todo!()
    }

    pub fn group_name(&self, _gid: u32) -> String {
        let _ = &self.groups;
        todo!()
    }
}
