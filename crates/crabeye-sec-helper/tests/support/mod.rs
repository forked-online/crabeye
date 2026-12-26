//! A sandbox for helper tests: a temp "root" tree (never the real `/etc` or
//! `/var/lib`), scripted fake tools hard-linked from `crabeye-sec-fake-tool`,
//! a test config, and a runner for the real helper binary.
#![allow(dead_code)]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{json, Value};

pub const HELPER: &str = env!("CARGO_BIN_EXE_crabeye-sec-helper");
pub const FAKE: &str = env!("CARGO_BIN_EXE_crabeye-sec-fake-tool");

pub struct Sandbox {
    _dir: tempfile::TempDir,
    pub base: PathBuf,
    pub root: PathBuf,
    pub bin: PathBuf,
    pub tools: serde_json::Map<String, Value>,
    pub now_ms: Option<i64>,
    pub assume_privileged: bool,
    /// The step at which the helper "crashes" (test config `crash_at`).
    pub crash_at: Option<String>,
    /// The helper's own run deadline (test config `deadline_ms`).
    pub deadline_ms: Option<u64>,
}

/// One recorded tool call.
#[derive(Debug, Clone)]
pub struct Call {
    pub args: Vec<String>,
    pub env: serde_json::Map<String, Value>,
    pub files: serde_json::Map<String, Value>,
}

pub fn rule(args: &[&str], stdout: &str) -> Value {
    json!({ "args": args, "stdout": stdout })
}

pub fn rule_exit(args: &[&str], stdout: &str, stderr: &str, exit: i32) -> Value {
    json!({ "args": args, "stdout": stdout, "stderr": stderr, "exit": exit })
}

pub fn in_state(mut r: Value, state: &str) -> Value {
    r["state"] = json!(state);
    r
}

pub fn then(mut r: Value, next: &str) -> Value {
    r["next"] = json!(next);
    r
}

impl Sandbox {
    pub fn new() -> Self {
        let dir = tempfile::Builder::new()
            .prefix("sec-helper-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("tempdir");
        let base = std::fs::canonicalize(dir.path()).expect("canonical");
        let root = base.join("root");
        let bin = base.join("bin");
        for d in ["etc/fail2ban/jail.d", "etc/ufw", "etc/ssh", "var/lib/fail2ban"] {
            std::fs::create_dir_all(root.join(d)).expect("mkdir");
        }
        std::fs::create_dir_all(&bin).expect("bin");
        Self {
            _dir: dir,
            base,
            root,
            bin,
            tools: serde_json::Map::new(),
            now_ms: None,
            assume_privileged: false,
            crash_at: None,
            deadline_ms: None,
        }
    }

    /// Install a fake tool named `name` (`fail2ban_client`, `ufw`, `nft`,
    /// `sshd`) with these rules.
    pub fn fake(&mut self, key: &str, rules: Vec<Value>) -> PathBuf {
        let path = self.bin.join(key);
        if !path.exists() && std::fs::hard_link(FAKE, &path).is_err() {
            std::fs::copy(FAKE, &path).expect("copy fake");
        }
        self.script(key, rules);
        self.tools.insert(key.to_string(), json!(path));
        path
    }

    /// Replace a fake's script (and reset its state).
    pub fn script(&self, key: &str, rules: Vec<Value>) {
        let path = self.bin.join(key);
        std::fs::write(
            path.with_file_name(format!("{key}.script.json")),
            serde_json::to_string(&json!({ "rules": rules })).expect("json"),
        )
        .expect("script");
        let _ = std::fs::remove_file(path.with_file_name(format!("{key}.state")));
    }

    pub fn set_state(&self, key: &str, state: &str) {
        std::fs::write(self.bin.join(format!("{key}.state")), state).expect("state");
    }

    pub fn calls(&self, key: &str) -> Vec<Call> {
        let text = std::fs::read_to_string(self.bin.join(format!("{key}.calls.jsonl"))).unwrap_or_default();
        text.lines()
            .map(|l| {
                let v: Value = serde_json::from_str(l).expect("call json");
                Call {
                    args: v["args"]
                        .as_array()
                        .expect("args")
                        .iter()
                        .map(|a| a.as_str().expect("arg").to_string())
                        .collect(),
                    env: v["env"].as_object().cloned().unwrap_or_default(),
                    files: v["files"].as_object().cloned().unwrap_or_default(),
                }
            })
            .collect()
    }

    /// Calls whose argv starts with `prefix`.
    pub fn calls_with(&self, key: &str, prefix: &[&str]) -> Vec<Vec<String>> {
        self.calls(key)
            .into_iter()
            .map(|c| c.args)
            .filter(|a| a.len() >= prefix.len() && a.iter().zip(prefix).all(|(x, y)| x == y))
            .collect()
    }

    pub fn clear_calls(&self, key: &str) {
        let _ = std::fs::remove_file(self.bin.join(format!("{key}.calls.jsonl")));
    }

    pub fn config_value(&self) -> Value {
        let mut cfg = serde_json::Map::new();
        cfg.insert("root".into(), json!(self.root));
        for (k, v) in &self.tools {
            cfg.insert(k.clone(), v.clone());
        }
        if let Some(n) = self.now_ms {
            cfg.insert("now_unix_ms".into(), json!(n));
        }
        if self.assume_privileged {
            cfg.insert("assume_privileged".into(), json!(true));
        }
        if let Some(step) = &self.crash_at {
            cfg.insert("crash_at".into(), json!(step));
        }
        if let Some(ms) = self.deadline_ms {
            cfg.insert("deadline_ms".into(), json!(ms));
        }
        Value::Object(cfg)
    }

    pub fn write_config(&self, value: &Value) -> PathBuf {
        let path = self.base.join("helper-test.json");
        std::fs::write(&path, serde_json::to_string(value).expect("json")).expect("config");
        path
    }

    /// Run the helper with this sandbox's config; returns (exit code, response JSON).
    pub fn run_raw(&self, stdin: &[u8], args: &[&str]) -> (i32, Value) {
        let cfg = self.write_config(&self.config_value());
        run_helper(Some(&cfg), stdin, args)
    }

    /// One call: `op` is the `call` object.
    pub fn call(&self, op: Value) -> Value {
        let req = json!({ "v": 1, "call": op });
        let (code, resp) = self.run_raw(req.to_string().as_bytes(), &[]);
        let expect = if resp["status"] == "ok" { 0 } else { 1 };
        assert_eq!(code, expect, "exit code matches status: {resp}");
        resp
    }

    /// One call that is expected to crash at `crash_at`: the exit code and
    /// stdout (no JSON answer).
    pub fn call_crashing(&self, op: Value) -> (i32, String) {
        let req = json!({ "v": 1, "call": op });
        let cfg = self.write_config(&self.config_value());
        let mut cmd = Command::new(HELPER);
        cmd.env_clear()
            .env("CRABEYE_SEC_HELPER_TEST_CONFIG", &cfg)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("spawn helper");
        child.stdin.take().expect("stdin").write_all(req.to_string().as_bytes()).ok();
        let out = child.wait_with_output().expect("helper output");
        (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).into_owned())
    }

    pub fn path(&self, sys: &str) -> PathBuf {
        self.root.join(sys.trim_start_matches('/'))
    }

    pub fn state_dir(&self) -> PathBuf {
        self.path("/var/lib/crabeye-sec")
    }
}

/// Run the helper binary with a cleared environment (plus the config variable).
pub fn run_helper(config: Option<&Path>, stdin: &[u8], args: &[&str]) -> (i32, Value) {
    let mut cmd = Command::new(HELPER);
    cmd.args(args).env_clear().stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    if let Some(c) = config {
        cmd.env("CRABEYE_SEC_HELPER_TEST_CONFIG", c);
    }
    let mut child = cmd.spawn().expect("spawn helper");
    child.stdin.take().expect("stdin").write_all(stdin).ok();
    let out = child.wait_with_output().expect("helper output");
    let text = String::from_utf8_lossy(&out.stdout);
    let v: Value = serde_json::from_str(text.trim()).unwrap_or_else(|e| {
        panic!("helper printed no JSON ({e}): {text} / {}", String::from_utf8_lossy(&out.stderr))
    });
    (out.status.code().unwrap_or(-1), v)
}

pub fn ok_result(resp: &Value) -> &Value {
    assert_eq!(resp["status"], "ok", "expected ok: {resp}");
    &resp["result"]
}

pub fn error_kind(resp: &Value) -> String {
    assert_eq!(resp["status"], "error", "expected an error: {resp}");
    resp["error"]["kind"].as_str().expect("kind").to_string()
}

pub fn error_message(resp: &Value) -> String {
    resp["error"]["message"].as_str().unwrap_or_default().to_string()
}

// ---- canned tool output ------------------------------------------------------

pub const PONG: &str = "Server replied: pong\n";

pub fn jail_list(names: &[&str]) -> String {
    format!(
        "Status\n|- Number of jail:\t{}\n`- Jail list:\t{}\n",
        names.len(),
        names.join(", ")
    )
}

pub fn jail_status(name: &str, banned: &[&str]) -> String {
    format!(
        "Status for the jail: {name}\n|- Filter\n|  |- Currently failed:\t3\n|  |- Total failed:\t120\n|  `- File list:\t/var/log/auth.log\n`- Actions\n   |- Currently banned:\t{}\n   |- Total banned:\t15\n   `- Banned IP list:\t{}\n",
        banned.len(),
        banned.join(" ")
    )
}

/// A complete, healthy fail2ban-client script for `jails` with `banned`.
pub fn f2b_rules(jails: &[(&str, &[&str])], version: &str) -> Vec<Value> {
    let names: Vec<&str> = jails.iter().map(|(n, _)| *n).collect();
    let mut rules = vec![
        rule(&["ping"], PONG),
        rule(&["--version"], &format!("Fail2Ban {version}\n")),
        rule(&["status"], &jail_list(&names)),
    ];
    for (name, banned) in jails {
        rules.push(rule(&["status", name], &jail_status(name, banned)));
        rules.push(rule(&["get", name, "bantime"], "600\n"));
        rules.push(rule(&["get", name, "findtime"], "600\n"));
        rules.push(rule(&["get", name, "maxretry"], "5\n"));
        rules.push(rule(
            &["get", name, "ignoreip"],
            "These IP addresses/networks are ignored:\n|- 127.0.0.1/8\n`- ::1\n",
        ));
        rules.push(rule(&["set", name, "banip", "*"], "1\n"));
        rules.push(rule(&["set", name, "unbanip", "*"], "1\n"));
        rules.push(rule(&["set", name, "addignoreip", "*"], "\n"));
        rules.push(rule(&["set", name, "delignoreip", "*"], "\n"));
    }
    rules
}

pub fn ufw_status(default_in: &str) -> String {
    format!(
        "Status: active\nLogging: on (low)\nDefault: {default_in} (incoming), allow (outgoing), disabled (routed)\nNew profiles: skip\n\nTo                         Action      From\n--                         ------      ----\n"
    )
}

pub fn show_added(lines: &[&str]) -> String {
    let mut s = String::from("Added user rules (see 'ufw status' for running firewall):\n");
    for l in lines {
        s.push_str("ufw ");
        s.push_str(l);
        s.push('\n');
    }
    s
}
