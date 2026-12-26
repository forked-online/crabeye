//! journalctl stand-in for the showcase's simulated units. Accepts exactly the
//! argv the agent builds (`crabeye_sim::journal::parse_journal_argv`) and
//! prints `-o json` lines from the simulator's journal files under
//! `<dir of argv[0]>/../journal`, following appended lines with `-f`.
//!
//! The agent runs it with a cleared environment, so the journal location comes
//! from argv[0] (the `journalctl` symlink the simulator lays out), never env.

use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::time::Duration;

use crabeye_sim::journal::{
    journal_file, journal_root_for_program, last_lines, parse_journal_argv,
};

const POLL: Duration = Duration::from_millis(200);

fn fail(msg: &str) -> ! {
    eprintln!("journalctl (crabeye showcase stand-in): {msg}");
    std::process::exit(1);
}

fn main() {
    let mut args = std::env::args_os();
    let argv0 = PathBuf::from(args.next().unwrap_or_default());
    let rest: Vec<String> = args
        .map(|a| {
            a.into_string()
                .unwrap_or_else(|_| fail("non-UTF-8 argument"))
        })
        .collect();
    let query =
        parse_journal_argv(&rest, nix::unistd::geteuid().as_raw()).unwrap_or_else(|e| fail(&e));
    let root = journal_root_for_program(&argv0).unwrap_or_else(|| {
        fail("run me through the simulator's bin/journalctl symlink (absolute path)")
    });
    let path = journal_file(&root, query.scope, &query.unit);
    let mut out = std::io::stdout().lock();
    // A missing file is a unit without entries (journalctl -o json prints nothing).
    let text = std::fs::read(&path).unwrap_or_default();
    let complete = text.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
    let shown = String::from_utf8_lossy(&text[..complete]);
    for line in last_lines(&shown, query.lines) {
        if writeln!(out, "{line}").is_err() {
            return;
        }
    }
    if out.flush().is_err() || !query.follow {
        return;
    }
    let mut offset = complete as u64;
    let mut pending: Vec<u8> = Vec::new();
    loop {
        std::thread::sleep(POLL);
        let Ok(mut f) = std::fs::File::open(&path) else {
            continue;
        };
        let len = f.metadata().map(|m| m.len()).unwrap_or(0);
        if len < offset {
            // Truncated or replaced: start over from the beginning.
            offset = 0;
            pending.clear();
        }
        if len == offset || f.seek(SeekFrom::Start(offset)).is_err() {
            continue;
        }
        let mut buf = Vec::new();
        if f.read_to_end(&mut buf).is_err() {
            continue;
        }
        offset += buf.len() as u64;
        pending.extend_from_slice(&buf);
        // Print only complete lines; keep a partial tail for the next poll.
        if let Some(end) = pending.iter().rposition(|b| *b == b'\n') {
            let ready: Vec<u8> = pending.drain(..=end).collect();
            if out.write_all(&ready).is_err() || out.flush().is_err() {
                return;
            }
        }
    }
}
