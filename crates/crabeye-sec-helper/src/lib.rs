//! `crabeye-sec-helper` (P3-M2 red): the API the tests drive, not built yet.

pub mod ctx {
    use std::ffi::OsString;
    use std::path::PathBuf;

    use crabeye_proto::sec_helper::{HelperError, HelperErrorKind};

    #[derive(Debug, Clone)]
    pub struct Ctx {
        pub test_mode: bool,
        pub privileged: bool,
        pub can_act: bool,
    }

    impl Ctx {
        pub fn from_env(_cfg: Option<OsString>, _euid: u32, _uid: u32) -> Result<Self, HelperError> {
            Err(HelperError { kind: HelperErrorKind::Failed, message: "not implemented".into() })
        }

        pub fn path(&self, _system: &str) -> PathBuf {
            PathBuf::new()
        }
    }
}

pub mod whitelist {
    use std::path::Path;

    pub fn atomic_write_with(
        _path: &Path,
        _bytes: &[u8],
        _mode: u32,
        _persist: impl FnOnce(tempfile::NamedTempFile, &Path) -> std::io::Result<()>,
    ) -> std::io::Result<()> {
        Err(std::io::Error::other("not implemented"))
    }

    pub fn atomic_write(_path: &Path, _bytes: &[u8], _mode: u32) -> std::io::Result<()> {
        Err(std::io::Error::other("not implemented"))
    }
}

pub mod fail2ban {
    pub fn open_db(_path: &std::path::Path) -> rusqlite::Result<rusqlite::Connection> {
        rusqlite::Connection::open_in_memory()
    }

    pub fn parse_version(_text: &str) -> Option<(u32, u32)> {
        None
    }

    pub fn parse_jail_list(_text: &str) -> Vec<String> {
        Vec::new()
    }
}

pub mod firewall {
    pub mod ssh {
        pub fn parse_sshd_t(_text: &str) -> Vec<u16> {
            Vec::new()
        }

        pub fn parse_sshd_config(_text: &str) -> Vec<u16> {
            Vec::new()
        }
    }
}

pub fn main_with_args(_args: &[String]) -> i32 {
    println!(r#"{{"status":"error","v":1,"error":{{"kind":"failed","message":"not implemented"}}}}"#);
    1
}
