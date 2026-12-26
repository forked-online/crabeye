//! The journalctl stand-in: it accepts exactly the agent's argv and prints
//! `journalctl -o json` lines for the simulated units.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crabeye_agent::systemd::journal::{journal_args, parse_journal_line};
use crabeye_proto::{UnitName, UnitRef, UnitScope};
use crabeye_sim::journal::{
    entry_json, journal_file, journal_root_for_program, last_lines, parse_journal_argv,
    JournalEntry, JournalScope,
};

fn unit(scope: UnitScope, name: &str) -> UnitRef {
    UnitRef {
        scope,
        name: UnitName::parse(name).expect("name"),
    }
}

#[test]
fn accepts_exactly_the_agent_argv_for_every_scope() {
    let me = 1000;
    for follow in [false, true] {
        let q = parse_journal_argv(
            &journal_args(&unit(UnitScope::System, "nginx.service"), me, follow),
            me,
        )
        .expect("system");
        assert_eq!(q.scope, JournalScope::System);
        assert_eq!(q.unit.as_str(), "nginx.service");
        assert_eq!((q.lines, q.follow), (200, follow));

        let own = unit(UnitScope::User { uid: me }, "syncthing.service");
        let q = parse_journal_argv(&journal_args(&own, me, follow), me).expect("own user");
        assert_eq!(q.scope, JournalScope::User(me));

        let other = unit(UnitScope::User { uid: 1001 }, "orca.service");
        let q = parse_journal_argv(&journal_args(&other, me, follow), me).expect("other user");
        assert_eq!(q.scope, JournalScope::User(1001));
        assert_eq!(q.unit.as_str(), "orca.service");
    }
}

#[test]
fn refuses_anything_else() {
    let bad: &[&[&str]] = &[
        &[],
        &["-u", "nginx.service"],
        &["-u", "nginx.service", "-n", "200", "-o", "json"],
        &[
            "-u",
            "nginx.service",
            "-n",
            "200",
            "-o",
            "short",
            "--no-pager",
        ],
        &["-u", "nginx.service", "-n", "x", "-o", "json", "--no-pager"],
        &[
            "-u",
            "../etc/passwd",
            "-n",
            "200",
            "-o",
            "json",
            "--no-pager",
        ],
        &["-u", "a;b.service", "-n", "200", "-o", "json", "--no-pager"],
        &[
            "-u",
            "nginx.service",
            "-n",
            "200",
            "-o",
            "json",
            "--no-pager",
            "-f",
            "--since",
            "x",
        ],
        &[
            "--user",
            "nginx.service",
            "-n",
            "200",
            "-o",
            "json",
            "--no-pager",
        ],
        &[
            "_SYSTEMD_USER_UNIT=x.service",
            "-n",
            "200",
            "-o",
            "json",
            "--no-pager",
        ],
        &[
            "_SYSTEMD_USER_UNIT=x.service",
            "_UID=abc",
            "-n",
            "200",
            "-o",
            "json",
            "--no-pager",
        ],
        &[
            "-D",
            "/var/log/journal",
            "-u",
            "nginx.service",
            "-n",
            "200",
            "-o",
            "json",
            "--no-pager",
        ],
    ];
    for argv in bad {
        assert!(
            parse_journal_argv(argv, 1000).is_err(),
            "{argv:?} must be refused"
        );
    }
}

#[test]
fn entries_parse_back_with_the_agent_parser() {
    let line = entry_json(&JournalEntry {
        ts_us: 1_766_656_800_123_456,
        priority: 3,
        unit: "certbot.service",
        identifier: "certbot",
        pid: 4242,
        message: "Challenge failed for domain \"blog.example.com\"",
        user_uid: None,
    });
    let parsed = parse_journal_line(&line);
    assert_eq!(
        parsed.text,
        "Challenge failed for domain \"blog.example.com\""
    );
    assert_eq!(parsed.priority, Some(3));
    assert_eq!(parsed.ts_unix_ms, Some(1_766_656_800_123));
    let v: serde_json::Value = serde_json::from_str(&line).expect("json");
    assert_eq!(v["_SYSTEMD_UNIT"], "certbot.service");
    let user = entry_json(&JournalEntry {
        ts_us: 1,
        priority: 6,
        unit: "syncthing.service",
        identifier: "syncthing",
        pid: 1,
        message: "m",
        user_uid: Some(1000),
    });
    let v: serde_json::Value = serde_json::from_str(&user).expect("json");
    assert_eq!(v["_SYSTEMD_USER_UNIT"], "syncthing.service");
    assert_eq!(v["_UID"], "1000");
}

#[test]
fn files_live_under_the_program_directory() {
    let root = journal_root_for_program(Path::new("/tmp/x/sim/bin/journalctl")).expect("root");
    assert_eq!(root, PathBuf::from("/tmp/x/sim/journal"));
    assert_eq!(journal_root_for_program(Path::new("journalctl")), None);
    let name = UnitName::parse("nginx.service").expect("name");
    assert_eq!(
        journal_file(&root, JournalScope::System, &name),
        PathBuf::from("/tmp/x/sim/journal/system/nginx.service.jsonl")
    );
    assert_eq!(
        journal_file(&root, JournalScope::User(1000), &name),
        PathBuf::from("/tmp/x/sim/journal/user-1000/nginx.service.jsonl")
    );
    assert_eq!(last_lines("a\nb\nc\n", 2), ["b", "c"]);
    assert_eq!(last_lines("a\nb\nc", 5), ["a", "b", "c"]);
    assert!(last_lines("", 3).is_empty());
}

/// `$tmp/sim/bin/journalctl` -> the built stand-in, as the demo lays it out.
fn layout() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let dir = tempfile::tempdir().expect("tmp");
    let bin = dir.path().join("sim/bin");
    std::fs::create_dir_all(&bin).expect("bin");
    let prog = bin.join("journalctl");
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_crabeye-sim-journalctl"), &prog)
        .expect("symlink");
    let file = dir.path().join("sim/journal/system/nginx.service.jsonl");
    std::fs::create_dir_all(file.parent().expect("parent")).expect("journal dir");
    (dir, prog, file)
}

fn entry(i: usize) -> String {
    entry_json(&JournalEntry {
        ts_us: 1_766_656_800_000_000 + i as u64,
        priority: 6,
        unit: "nginx.service",
        identifier: "nginx",
        pid: 10,
        message: &format!("line {i}"),
        user_uid: None,
    })
}

#[test]
fn the_binary_prints_the_last_200_entries() {
    let (_dir, prog, file) = layout();
    let text: String = (0..250).map(|i| entry(i) + "\n").collect();
    std::fs::write(&file, text).expect("write");
    let argv = journal_args(&unit(UnitScope::System, "nginx.service"), 0, false);
    let out = Command::new(&prog)
        .args(&argv)
        .env_clear()
        .output()
        .expect("run");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let lines: Vec<String> = String::from_utf8(out.stdout)
        .expect("utf8")
        .lines()
        .map(|l| parse_journal_line(l).text)
        .collect();
    assert_eq!(lines.len(), 200);
    assert_eq!(lines.first().map(String::as_str), Some("line 50"));
    assert_eq!(lines.last().map(String::as_str), Some("line 249"));

    // Strict argv: anything else is an error with a message, nothing printed.
    let out = Command::new(&prog)
        .args(["--since", "today"])
        .env_clear()
        .output()
        .expect("run");
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    assert!(!out.stderr.is_empty());
}

#[test]
fn the_binary_follows_appended_entries() {
    let (_dir, prog, file) = layout();
    std::fs::write(&file, entry(0) + "\n").expect("write");
    let argv = journal_args(&unit(UnitScope::System, "nginx.service"), 0, true);
    let mut child = Command::new(&prog)
        .args(&argv)
        .env_clear()
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn");
    let mut out = BufReader::new(child.stdout.take().expect("stdout"));
    let mut first = String::new();
    out.read_line(&mut first).expect("read");
    assert_eq!(parse_journal_line(first.trim_end()).text, "line 0");
    let start = Instant::now();
    {
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&file)
            .expect("open");
        // A partial line first: it must not be printed until it is complete.
        let e = entry(1);
        let (a, b) = e.split_at(10);
        f.write_all(a.as_bytes()).expect("write");
        f.flush().expect("flush");
        std::thread::sleep(Duration::from_millis(400));
        f.write_all(format!("{b}\n").as_bytes()).expect("write");
    }
    let mut next = String::new();
    out.read_line(&mut next).expect("read");
    assert_eq!(parse_journal_line(next.trim_end()).text, "line 1");
    assert!(start.elapsed() < Duration::from_secs(5));
    let _ = child.kill();
    let _ = child.wait();
}
