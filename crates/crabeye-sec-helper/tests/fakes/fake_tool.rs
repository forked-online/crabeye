//! Test-only scripted tool (fail2ban-client, ufw, nft, sshd, sudo stand-in).
//!
//! The test hard-links this binary as `<dir>/<name>` and writes
//! `<dir>/<name>.script.json`. Each run appends one JSON line to
//! `<dir>/<name>.calls.jsonl` (argv, the environment, and the content of every
//! argument that names an existing file), then answers with the first rule
//! whose `args` match (`"*"` matches any one argument) and whose `state`
//! matches the current state (`<dir>/<name>.state`, initially `initial`).
//! A rule may switch the state (`next`) and write files (`write`).
//! The helper clears the environment, so everything is found from this
//! binary's own path. No shell anywhere.

use std::io::Write;
use std::path::{Path, PathBuf};

use serde::Deserialize;

#[derive(Deserialize, Default)]
struct Script {
    #[serde(default)]
    rules: Vec<Rule>,
}

#[derive(Deserialize)]
struct Rule {
    args: Vec<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    next: Option<String>,
    #[serde(default)]
    stdout: String,
    #[serde(default)]
    stderr: String,
    #[serde(default)]
    exit: i32,
    #[serde(default)]
    write: Vec<WriteFile>,
    #[serde(default)]
    sleep_ms: u64,
}

#[derive(Deserialize)]
struct WriteFile {
    path: PathBuf,
    content: String,
}

fn side(exe: &Path, suffix: &str) -> PathBuf {
    let mut name = exe.file_name().unwrap_or_default().to_os_string();
    name.push(suffix);
    exe.with_file_name(name)
}

fn matches(pattern: &[String], args: &[String]) -> bool {
    pattern.len() == args.len() && pattern.iter().zip(args).all(|(p, a)| p == "*" || p == a)
}

fn main() {
    let exe = std::env::args_os()
        .next()
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| std::env::current_exe().ok())
        .unwrap_or_default();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let state_path = side(&exe, ".state");
    let state = std::fs::read_to_string(&state_path)
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "initial".to_string());

    let mut files = serde_json::Map::new();
    for a in &args {
        let p = Path::new(a);
        if p.is_absolute() && p.is_file() {
            if let Ok(text) = std::fs::read_to_string(p) {
                files.insert(a.clone(), serde_json::Value::String(text));
            }
        }
    }
    let env: serde_json::Map<String, serde_json::Value> = std::env::vars()
        .map(|(k, v)| (k, serde_json::Value::String(v)))
        .collect();
    let line = serde_json::json!({ "args": args, "env": env, "state": state, "files": files });
    if let Ok(mut log) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(side(&exe, ".calls.jsonl"))
    {
        let _ = writeln!(log, "{line}");
    }

    let script: Script = std::fs::read_to_string(side(&exe, ".script.json"))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default();
    let Some(rule) = script.rules.iter().find(|r| {
        matches(&r.args, &args) && r.state.as_deref().is_none_or(|s| s == state)
    }) else {
        eprintln!("fake tool: no rule for {args:?} in state {state}");
        std::process::exit(2);
    };
    if rule.sleep_ms > 0 {
        std::thread::sleep(std::time::Duration::from_millis(rule.sleep_ms));
    }
    for w in &rule.write {
        let _ = std::fs::write(&w.path, &w.content);
    }
    if let Some(next) = &rule.next {
        let _ = std::fs::write(&state_path, next);
    }
    print!("{}", rule.stdout);
    eprint!("{}", rule.stderr);
    let _ = std::io::stdout().flush();
    std::process::exit(rule.exit);
}
