//! Library-level checks that need an injected fault or uid.

use std::ffi::OsString;

use crabeye_sec_helper::ctx::Ctx;
use crabeye_sec_helper::{fail2ban, whitelist};

#[test]
fn test_overrides_are_refused_when_running_as_root() {
    let e = Ctx::from_env(Some(OsString::from("/tmp/whatever.json")), 0, 1000).expect_err("root");
    assert_eq!(e.kind, crabeye_proto::sec_helper::HelperErrorKind::Invalid);
    assert_eq!(e.message, "test overrides are refused when running as root");
    // Without the variable, root gets the system context.
    let ctx = Ctx::from_env(None, 0, 0).expect("system");
    assert!(ctx.privileged && ctx.can_act && !ctx.test_mode);
    assert_eq!(ctx.path("/etc/ufw/user.rules"), std::path::PathBuf::from("/etc/ufw/user.rules"));
    let ctx = Ctx::from_env(None, 1000, 1000).expect("unprivileged");
    assert!(!ctx.can_act);
}

#[test]
fn a_failed_rename_leaves_the_old_file_intact() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("dir");
    let target = dir.path().join("99-crabeye-whitelist.local");
    std::fs::write(&target, "old\n").expect("old");
    let r = whitelist::atomic_write_with(&target, b"new\n", 0o644, |_tmp, _t| Err(std::io::Error::other("power cut")));
    assert!(r.is_err());
    assert_eq!(std::fs::read_to_string(&target).expect("read"), "old\n");
    let left: Vec<_> = std::fs::read_dir(dir.path()).expect("ls").collect();
    assert_eq!(left.len(), 1, "the temp file is cleaned up");
    whitelist::atomic_write(&target, b"new\n", 0o644).expect("write");
    assert_eq!(std::fs::read_to_string(&target).expect("read"), "new\n");
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(&target).expect("meta").permissions().mode() & 0o777, 0o644);
}

#[test]
fn the_fail2ban_database_is_opened_read_only() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("dir");
    let path = dir.path().join("fail2ban.sqlite3");
    rusqlite::Connection::open(&path)
        .expect("db")
        .execute_batch("CREATE TABLE bips(ip TEXT, jail TEXT, timeofban INTEGER, bantime INTEGER, bancount INTEGER, data JSON);")
        .expect("seed");
    let conn = fail2ban::open_db(&path).expect("open");
    let w = conn.execute("INSERT INTO bips VALUES ('1.2.3.4','sshd',1,1,1,'{}')", []);
    assert!(w.is_err(), "writes fail on the read-only handle");
    let q: i64 = conn.query_row("PRAGMA query_only", [], |r| r.get(0)).expect("pragma");
    assert_eq!(q, 1);
    // A missing database is an error, never created.
    let missing = dir.path().join("nope.sqlite3");
    assert!(fail2ban::open_db(&missing).is_err());
    assert!(!missing.exists());
}

#[test]
fn parsers_for_tool_output() {
    use crabeye_sec_helper::firewall::ssh;
    assert_eq!(fail2ban::parse_version("Fail2Ban v1.0.2"), Some((1, 0)));
    assert_eq!(fail2ban::parse_version("Fail2Ban v0.9.6"), Some((0, 9)));
    assert_eq!(fail2ban::parse_jail_list("Status\n|- Number of jail:\t2\n`- Jail list:\tsshd, nginx-http-auth\n"), ["sshd", "nginx-http-auth"]);
    assert_eq!(ssh::parse_sshd_t("port 22\nport 2222\nlistenaddress 0.0.0.0:22\n"), [22, 2222]);
    assert_eq!(ssh::parse_sshd_config("Port 2200\nListenAddress [::1]:2201\nListenAddress ::\nMatch all\nPort 9\n"), [2200, 2201]);
}
