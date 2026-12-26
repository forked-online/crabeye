//! The simulated VPS's security pillar for `demo.sh --showcase`: a tree
//! (`<sim>/sec-root`) standing in for `/etc` and `/var/lib`, stateful stand-ins
//! for `fail2ban-client`, `ufw`, `nft` and `sshd` (one binary,
//! `crabeye-sim-sectool`, copied under each name into `<sim>/sec-bin`), a real
//! Fail2ban SQLite database kept in step, and the test config that lets the
//! REAL `crabeye-sec-helper` run unprivileged against all of it.
//!
//! The stand-ins accept only the argv shapes the helper uses; anything else
//! exits 2 and is written to `calls.log`, like every state-changing call.
//! Demo tooling only: nothing here needs root or touches the real system.

use std::io::Write;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

/// The tools, by the file name the stand-in is copied to.
pub const TOOLS: &[(&str, &str)] = &[
    ("fail2ban_client", "fail2ban-client"),
    ("ufw", "ufw"),
    ("nft", "nft"),
    ("sshd", "sshd"),
    // Phase 4: the SMART stand-in (see `crate::storage`).
    ("smartctl", "smartctl"),
];

/// SSH ports `sshd -T` reports on the simulated VPS.
pub const SSH_PORTS: [u16; 2] = [22, 2222];

/// The managed rule a previous Crabeye session left behind.
pub const EARLIER_MANAGED_RULE: &str =
    "allow proto tcp from 10.0.0.0/8 to any port 5432 comment 'crabeye:earlier-session'";

/// Initial UFW user rules (show-added form). The first one (an admin's deny
/// for the exporter port the simulator listens on) comes before the
/// tailscale0 allow, so that port reads FIREWALL_BLOCKED, not TAILNET_ONLY.
pub const INITIAL_UFW_RULES: &[&str] = &[
    "deny 9187/tcp",
    "allow 22/tcp",
    "allow 2222/tcp",
    "allow in on tailscale0",
    "allow 80,443/tcp",
    EARLIER_MANAGED_RULE,
];

/// Every path of the security pillar under the simulator's directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecPaths {
    /// Stands in for `/` for the helper (`HelperTestConfig.root`).
    pub root: PathBuf,
    /// The stand-in tools.
    pub bin: PathBuf,
    /// The helper test config (`[sec_helper] test_config`).
    pub config: PathBuf,
    /// `calls.log` of the simulator.
    pub calls_log: PathBuf,
}

impl SecPaths {
    pub fn new(sim_dir: &Path) -> Self {
        Self {
            root: sim_dir.join("sec-root"),
            bin: sim_dir.join("sec-bin"),
            config: sim_dir.join("sec-helper-test.json"),
            calls_log: sim_dir.join("calls.log"),
        }
    }

    /// The paths for a stand-in running from `exe` (`<sim>/sec-bin/<tool>`).
    pub fn for_tool(exe: &Path) -> Option<Self> {
        let sim = exe.parent()?.parent()?;
        Some(Self::new(sim))
    }

    pub fn path(&self, sys: &str) -> PathBuf {
        self.root.join(sys.trim_start_matches('/'))
    }

    pub fn f2b_state(&self) -> PathBuf {
        self.path("/var/lib/crabeye-sim/f2b.json")
    }

    pub fn f2b_db(&self) -> PathBuf {
        self.path("/var/lib/fail2ban/fail2ban.sqlite3")
    }

    pub fn ufw_rules(&self) -> PathBuf {
        self.path("/etc/ufw/user.rules")
    }

    pub fn ufw_rules6(&self) -> PathBuf {
        self.path("/etc/ufw/user6.rules")
    }

    pub fn ufw_defaults(&self) -> PathBuf {
        self.path("/etc/default/ufw")
    }
}

fn record(paths: &SecPaths, line: &str) {
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&paths.calls_log) {
        let us = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_micros())
            .unwrap_or(0);
        let _ = writeln!(f, "{us} {line}");
    }
}

fn now_s() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
}

const UFW_RULES_HEADER: &str = "# crabeye-sim: UFW user rules (simplified; one rule per line, `ufw show added` form)\n";
const UFW_RULES6_HEADER: &str = "# crabeye-sim: UFW IPv6-only user rules\n";

fn initial_f2b(now: i64) -> Value {
    json!({ "jails": [
        { "name": "sshd", "bantime": 600, "findtime": 600, "maxretry": 5,
          "currently_failed": 4, "total_failed": 231, "total_banned": 42,
          "ignoreip": ["127.0.0.1/8", "::1"],
          "bans": [
            { "ip": "203.0.113.7", "timeofban": now - 120, "bantime": 600, "bancount": 3 },
            { "ip": "198.51.100.23", "timeofban": now - 480, "bantime": 600, "bancount": 1 },
            { "ip": "192.0.2.44", "timeofban": now - 30, "bantime": 600, "bancount": 2 },
            { "ip": "2001:db8::bad", "timeofban": now - 200, "bantime": 600, "bancount": 1 }
          ] },
        { "name": "nginx-http-auth", "bantime": 3600, "findtime": 600, "maxretry": 3,
          "currently_failed": 1, "total_failed": 17, "total_banned": 3,
          "ignoreip": ["127.0.0.1/8", "::1"],
          "bans": [ { "ip": "203.0.113.99", "timeofban": now - 1000, "bantime": 3600, "bancount": 1 } ] },
        { "name": "recidive", "bantime": 604800, "findtime": 86400, "maxretry": 5,
          "currently_failed": 0, "total_failed": 6, "total_banned": 1,
          "ignoreip": ["127.0.0.1/8", "::1"],
          "bans": [ { "ip": "198.51.100.66", "timeofban": now - 86400, "bantime": -1, "bancount": 5 } ] }
    ]})
}

/// Write the whole tree, copy the stand-ins and write the helper test config.
pub fn seed(paths: &SecPaths, sectool_exe: &Path) -> anyhow::Result<()> {
    use anyhow::Context;
    for d in [
        "/etc/fail2ban/jail.d",
        "/etc/ufw",
        "/etc/default",
        "/etc/ssh/sshd_config.d",
        "/var/lib/fail2ban",
        "/var/lib/crabeye-sim",
    ] {
        std::fs::create_dir_all(paths.path(d)).with_context(|| format!("creating {d}"))?;
    }
    // Phase 4: the whole disks the helper's SmartRead check looks for.
    for disk in crate::storage::SMART_DISKS {
        std::fs::create_dir_all(paths.path(&format!("/sys/block/{disk}")))
            .with_context(|| format!("creating sys/block/{disk}"))?;
    }
    std::fs::create_dir_all(&paths.bin)?;
    for (_, name) in TOOLS {
        let target = paths.bin.join(name);
        let _ = std::fs::remove_file(&target);
        if std::fs::hard_link(sectool_exe, &target).is_err() {
            std::fs::copy(sectool_exe, &target)
                .with_context(|| format!("copying {} to {}", sectool_exe.display(), target.display()))?;
        }
    }
    std::fs::write(paths.path("/etc/ssh/sshd_config"), "Include /etc/ssh/sshd_config.d/*.conf\nPort 22\nPort 2222\nPermitRootLogin no\n")?;
    let mut rules = String::from(UFW_RULES_HEADER);
    for r in INITIAL_UFW_RULES {
        rules.push_str(r);
        rules.push('\n');
    }
    std::fs::write(paths.ufw_rules(), rules)?;
    std::fs::write(paths.ufw_rules6(), UFW_RULES6_HEADER)?;
    std::fs::write(
        paths.ufw_defaults(),
        "IPV6=yes\nDEFAULT_INPUT_POLICY=\"DROP\"\nDEFAULT_OUTPUT_POLICY=\"ACCEPT\"\nDEFAULT_FORWARD_POLICY=\"DROP\"\n",
    )?;
    let state = initial_f2b(now_s());
    std::fs::write(paths.f2b_state(), serde_json::to_string_pretty(&state)?)?;
    sync_db(paths, &state)?;
    let root = std::fs::canonicalize(&paths.root)?;
    let bin = std::fs::canonicalize(&paths.bin)?;
    let mut cfg = serde_json::Map::new();
    cfg.insert("root".into(), json!(root));
    for (key, name) in TOOLS {
        cfg.insert((*key).into(), json!(bin.join(name)));
    }
    cfg.insert("assume_privileged".into(), json!(true));
    std::fs::write(&paths.config, serde_json::to_string_pretty(&Value::Object(cfg))?)?;
    Ok(())
}

/// Rewrite Fail2ban's `bips` table from the state (0.11+ schema).
fn sync_db(paths: &SecPaths, state: &Value) -> anyhow::Result<()> {
    let conn = rusqlite::Connection::open(paths.f2b_db())?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS bips(ip TEXT NOT NULL, jail TEXT NOT NULL, timeofban INTEGER NOT NULL, bantime INTEGER NOT NULL, bancount INTEGER NOT NULL DEFAULT 1, data JSON, PRIMARY KEY(ip, jail));
         DELETE FROM bips;",
    )?;
    for j in state["jails"].as_array().into_iter().flatten() {
        for b in j["bans"].as_array().into_iter().flatten() {
            conn.execute(
                "INSERT INTO bips(ip, jail, timeofban, bantime, bancount, data) VALUES (?1, ?2, ?3, ?4, ?5, '{}')",
                rusqlite::params![
                    b["ip"].as_str().unwrap_or_default(),
                    j["name"].as_str().unwrap_or_default(),
                    b["timeofban"].as_i64().unwrap_or(0),
                    b["bantime"].as_i64().unwrap_or(0),
                    b["bancount"].as_i64().unwrap_or(1),
                ],
            )?;
        }
    }
    Ok(())
}

/// What a stand-in prints and exits with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Output {
    pub stdout: String,
    pub stderr: String,
    pub code: i32,
}

fn ok(stdout: impl Into<String>) -> Output {
    Output {
        stdout: stdout.into(),
        stderr: String::new(),
        code: 0,
    }
}

fn err(stderr: impl Into<String>, code: i32) -> Output {
    Output {
        stdout: String::new(),
        stderr: stderr.into(),
        code,
    }
}

fn refused(paths: &SecPaths, tool: &str, args: &[String]) -> Output {
    record(paths, &format!("REFUSED {tool} {}", args.join(" ")));
    err(format!("crabeye-sim {tool}: argv not accepted: {args:?}\n"), 2)
}

/// Run one stand-in (`tool` is the file name: `fail2ban-client`, `ufw`, `nft`, `sshd`).
pub fn run_tool(paths: &SecPaths, tool: &str, args: &[String]) -> Output {
    match tool {
        "fail2ban-client" => fail2ban(paths, args),
        "ufw" => ufw(paths, args),
        "nft" => nft(paths, args),
        "sshd" => match args {
            [t] if t == "-T" => ok(format!(
                "port {}\nport {}\naddressfamily any\nlistenaddress [::]:22\npermitrootlogin no\n",
                SSH_PORTS[0], SSH_PORTS[1]
            )),
            _ => refused(paths, tool, args),
        },
        "smartctl" => match crate::storage::smartctl(args) {
            Some((stdout, code)) => {
                record(paths, &format!("smartctl {}", args.last().map(String::as_str).unwrap_or("")));
                Output {
                    stdout,
                    stderr: String::new(),
                    code,
                }
            }
            None => refused(paths, tool, args),
        },
        _ => refused(paths, tool, args),
    }
}

// ---- fail2ban-client ---------------------------------------------------------

fn load_f2b(paths: &SecPaths) -> Value {
    std::fs::read_to_string(paths.f2b_state())
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_else(|| json!({ "jails": [] }))
}

fn save_f2b(paths: &SecPaths, state: &Value) -> Output {
    let text = serde_json::to_string_pretty(state).unwrap_or_default();
    if let Err(e) = std::fs::write(paths.f2b_state(), text) {
        return err(format!("crabeye-sim: {e}\n"), 1);
    }
    if let Err(e) = sync_db(paths, state) {
        return err(format!("crabeye-sim: database: {e}\n"), 1);
    }
    ok("")
}

fn jail_index(state: &Value, name: &str) -> Option<usize> {
    state["jails"].as_array()?.iter().position(|j| j["name"] == name)
}

/// A host address or CIDR block as the helper passes it (validated loosely: digits, hex, `.:/`).
fn addrish(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.chars().all(|c| c.is_ascii_hexdigit() || matches!(c, '.' | ':' | '/'))
}

fn fail2ban(paths: &SecPaths, args: &[String]) -> Output {
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut state = load_f2b(paths);
    let names: Vec<String> = state["jails"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|j| j["name"].as_str().map(str::to_string))
        .collect();
    let no_jail = |j: &str| err(format!("ERROR  Sorry but the jail '{j}' does not exist\n"), 255);
    match a.as_slice() {
        ["ping"] => ok("Server replied: pong\n"),
        ["--version"] => ok("Fail2Ban v1.0.2\n"),
        ["status"] => ok(format!(
            "Status\n|- Number of jail:\t{}\n`- Jail list:\t{}\n",
            names.len(),
            names.join(", ")
        )),
        ["status", j] => {
            let Some(i) = jail_index(&state, j) else { return no_jail(j) };
            let jail = &state["jails"][i];
            let bans: Vec<&str> = jail["bans"].as_array().into_iter().flatten().filter_map(|b| b["ip"].as_str()).collect();
            ok(format!(
                "Status for the jail: {j}\n|- Filter\n|  |- Currently failed:\t{}\n|  |- Total failed:\t{}\n|  `- File list:\t/var/log/auth.log\n`- Actions\n   |- Currently banned:\t{}\n   |- Total banned:\t{}\n   `- Banned IP list:\t{}\n",
                jail["currently_failed"], jail["total_failed"], bans.len(), jail["total_banned"], bans.join(" ")
            ))
        }
        ["get", j, key @ ("bantime" | "findtime" | "maxretry")] => {
            let Some(i) = jail_index(&state, j) else { return no_jail(j) };
            ok(format!("{}\n", state["jails"][i][*key]))
        }
        ["get", j, "ignoreip"] => {
            let Some(i) = jail_index(&state, j) else { return no_jail(j) };
            let list: Vec<String> = state["jails"][i]["ignoreip"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect();
            if list.is_empty() {
                return ok("No IP address/network is ignored\n");
            }
            let mut out = String::from("These IP addresses/networks are ignored:\n");
            for (n, ip) in list.iter().enumerate() {
                out.push_str(if n + 1 == list.len() { "`- " } else { "|- " });
                out.push_str(ip);
                out.push('\n');
            }
            ok(out)
        }
        ["set", j, verb @ ("banip" | "unbanip" | "addignoreip" | "delignoreip"), value] if addrish(value) => {
            let Some(i) = jail_index(&state, j) else { return no_jail(j) };
            record(paths, &format!("fail2ban-client set {j} {verb} {value}"));
            let jail = &mut state["jails"][i];
            let reply = match *verb {
                "banip" => {
                    let bantime = jail["bantime"].as_i64().unwrap_or(600);
                    let bans = jail["bans"].as_array_mut();
                    if let Some(bans) = bans {
                        if !bans.iter().any(|b| b["ip"] == *value) {
                            bans.push(json!({ "ip": value, "timeofban": now_s(), "bantime": bantime, "bancount": 1 }));
                        }
                    }
                    "1\n".to_string()
                }
                "unbanip" => {
                    let before = jail["bans"].as_array().map_or(0, Vec::len);
                    if let Some(bans) = jail["bans"].as_array_mut() {
                        bans.retain(|b| b["ip"] != *value);
                    }
                    let after = jail["bans"].as_array().map_or(0, Vec::len);
                    format!("{}\n", before - after)
                }
                "addignoreip" => {
                    if let Some(l) = jail["ignoreip"].as_array_mut() {
                        if !l.iter().any(|v| v == *value) {
                            l.push(json!(value));
                        }
                    }
                    "\n".to_string()
                }
                _ => {
                    if let Some(l) = jail["ignoreip"].as_array_mut() {
                        l.retain(|v| v != *value);
                    }
                    "\n".to_string()
                }
            };
            let saved = save_f2b(paths, &state);
            if saved.code != 0 {
                return saved;
            }
            ok(reply)
        }
        _ => refused(paths, "fail2ban-client", args),
    }
}

// ---- ufw -----------------------------------------------------------------------

/// Words of a UFW command line (`'...'` quotes one word).
pub fn words(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut started = false;
    for c in line.chars() {
        match c {
            '\'' => {
                quoted = !quoted;
                started = true;
            }
            c if c.is_whitespace() && !quoted => {
                if started {
                    out.push(std::mem::take(&mut cur));
                    started = false;
                }
            }
            c => {
                cur.push(c);
                started = true;
            }
        }
    }
    if started {
        out.push(cur);
    }
    out
}

fn rule_lines(path: &Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect()
}

fn write_rules(path: &Path, header: &str, lines: &[String]) -> std::io::Result<()> {
    let mut text = String::from(header);
    for l in lines {
        text.push_str(l);
        text.push('\n');
    }
    std::fs::write(path, text)
}

fn default_policy(paths: &SecPaths) -> &'static str {
    let text = std::fs::read_to_string(paths.ufw_defaults()).unwrap_or_default();
    if text.contains("DEFAULT_INPUT_POLICY=\"ACCEPT\"") {
        "allow"
    } else if text.contains("DEFAULT_INPUT_POLICY=\"REJECT\"") {
        "reject"
    } else {
        "deny"
    }
}

/// The rule line for a full-syntax rule as the helper sends it.
fn line_of(w: &[String]) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut i = 0;
    while i < w.len() {
        if w[i] == "comment" && i + 1 < w.len() {
            out.push("comment".into());
            out.push(format!("'{}'", w[i + 1]));
            i += 2;
        } else {
            out.push(w[i].clone());
            i += 1;
        }
    }
    out.join(" ")
}

fn valid_rule_words(w: &[String]) -> bool {
    matches!(w.first().map(String::as_str), Some("allow" | "deny" | "reject" | "limit"))
        && w.iter().any(|x| x == "from")
        && w.iter().all(|x| !x.is_empty() && x.len() <= 64 && !x.contains(['\n', ';', '$', '`', '|', '&']))
}

fn ufw(paths: &SecPaths, args: &[String]) -> Output {
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    match a.as_slice() {
        ["status", "verbose"] => {
            let mut out = format!(
                "Status: active\nLogging: on (low)\nDefault: {} (incoming), allow (outgoing), deny (routed)\nNew profiles: skip\n\nTo                         Action      From\n--                         ------      ----\n",
                default_policy(paths)
            );
            for l in rule_lines(&paths.ufw_rules()).iter().chain(rule_lines(&paths.ufw_rules6()).iter()) {
                out.push_str(&format!("{l:<26} (simulated)\n"));
            }
            ok(out)
        }
        ["show", "added"] => {
            let mut out = String::from("Added user rules (see 'ufw status' for running firewall):\n");
            for l in rule_lines(&paths.ufw_rules()).iter().chain(rule_lines(&paths.ufw_rules6()).iter()) {
                out.push_str("ufw ");
                out.push_str(l);
                out.push('\n');
            }
            ok(out)
        }
        ["reload"] => {
            record(paths, "ufw reload");
            ok("Firewall reloaded\n")
        }
        ["default", p @ ("allow" | "deny" | "reject"), "incoming"] => {
            record(paths, &format!("ufw default {p} incoming"));
            let word = match *p {
                "allow" => "ACCEPT",
                "reject" => "REJECT",
                _ => "DROP",
            };
            let text = std::fs::read_to_string(paths.ufw_defaults()).unwrap_or_default();
            let mut lines: Vec<String> = text
                .lines()
                .filter(|l| !l.starts_with("DEFAULT_INPUT_POLICY="))
                .map(str::to_string)
                .collect();
            lines.insert(1.min(lines.len()), format!("DEFAULT_INPUT_POLICY=\"{word}\""));
            if let Err(e) = std::fs::write(paths.ufw_defaults(), lines.join("\n") + "\n") {
                return err(format!("ERROR: {e}\n"), 1);
            }
            ok(format!("Default incoming policy changed to '{p}'\n(be sure to update your rules accordingly)\n"))
        }
        ["--force", "delete", rest @ ..] => {
            let w: Vec<String> = rest.iter().map(|s| s.to_string()).collect();
            if !valid_rule_words(&w) {
                return refused(paths, "ufw", args);
            }
            record(paths, &format!("ufw {}", args.join(" ")));
            for (path, header) in [(paths.ufw_rules(), UFW_RULES_HEADER), (paths.ufw_rules6(), UFW_RULES6_HEADER)] {
                let mut lines = rule_lines(&path);
                if let Some(pos) = lines.iter().position(|l| words(l) == w) {
                    lines.remove(pos);
                    return match write_rules(&path, header, &lines) {
                        Ok(()) => ok("Rule deleted\n"),
                        Err(e) => err(format!("ERROR: {e}\n"), 1),
                    };
                }
            }
            err("Could not delete non-existent rule\n", 1)
        }
        [first, ..] if matches!(*first, "prepend" | "allow" | "deny" | "reject" | "limit") => {
            let prepend = *first == "prepend";
            let w: Vec<String> = args.iter().skip(usize::from(prepend)).cloned().collect();
            if !valid_rule_words(&w) {
                return refused(paths, "ufw", args);
            }
            record(paths, &format!("ufw {}", args.join(" ")));
            let path = paths.ufw_rules();
            let mut lines = rule_lines(&path);
            if lines.iter().any(|l| words(l) == w) {
                return ok("Skipping adding existing rule\n");
            }
            let line = line_of(&w);
            if prepend {
                lines.insert(0, line);
            } else {
                lines.push(line);
            }
            match write_rules(&path, UFW_RULES_HEADER, &lines) {
                Ok(()) => ok(if prepend { "Rule inserted\nRule inserted (v6)\n" } else { "Rule added\nRule added (v6)\n" }),
                Err(e) => err(format!("ERROR: {e}\n"), 1),
            }
        }
        _ => refused(paths, "ufw", args),
    }
}

// ---- nft -----------------------------------------------------------------------

/// Docker's iptables-nft chains are there (so the bypass is visible); no
/// input-hook chain and no `inet crabeye_managed` (the showcase runs UFW).
pub fn nft_ruleset() -> Value {
    json!({ "nftables": [
        { "metainfo": { "version": "1.0.6", "release_name": "Lester Gooch #5", "json_schema_version": 1 } },
        { "table": { "family": "ip", "name": "filter", "handle": 1 } },
        { "chain": { "family": "ip", "table": "filter", "name": "FORWARD", "handle": 1, "type": "filter", "hook": "forward", "prio": 0, "policy": "drop" } },
        { "chain": { "family": "ip", "table": "filter", "name": "DOCKER", "handle": 2 } },
        { "chain": { "family": "ip", "table": "filter", "name": "DOCKER-USER", "handle": 3 } },
        { "chain": { "family": "ip", "table": "filter", "name": "DOCKER-ISOLATION-STAGE-1", "handle": 4 } },
        { "table": { "family": "ip", "name": "nat", "handle": 2 } },
        { "chain": { "family": "ip", "table": "nat", "name": "DOCKER", "handle": 1 } }
    ]})
}

fn nft(paths: &SecPaths, args: &[String]) -> Output {
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    match a.as_slice() {
        ["-j", "list", "ruleset"] => ok(nft_ruleset().to_string()),
        ["list", "table", "inet", "crabeye_managed"] => {
            err("Error: No such file or directory\nlist table inet crabeye_managed\n                 ^^^^^^^^^^^^^^^\n", 1)
        }
        ["-c", "-f", file] | ["-f", file] if Path::new(file).is_absolute() && file.starts_with(&*paths.root.to_string_lossy()) => {
            record(paths, &format!("nft {}", args.join(" ")));
            ok("")
        }
        _ => refused(paths, "nft", args),
    }
}
