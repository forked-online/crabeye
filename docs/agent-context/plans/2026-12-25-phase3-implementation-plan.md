# Phase 3 implementation plan: security posture (Fail2ban, firewall with dead-man's switch, Effective Exposure) (Epic #10)

Branch `feat/phase3-epic-10` (worktree `/home/claude/crabeye-p3`), stacked on `feat/phase2-epic-9`
(PR #13, under review). Keep Phase 3 out of Phase 2 files where possible so a rebase onto later
Phase 2 fixes stays easy: new code lives in new modules (`security.rs`, `fail2ban.rs`, `firewall.rs`,
`exposure.rs`, `sec_helper.rs`, `phase3_wire.rs` tests; agent `security/`; hub `security.rs`;
UI `SecurityTab*`), and Phase 2 files only gain enum arms and small hooks.
Inputs: Epic #10 (P3-M1..M4), the Phase 3 mission spec (authoritative where they differ: it adds the
operator-IP guard, the managed whitelist path, ROLLED_BACK, the showcase pillars and the docs list).

Status: **P3-M1 contract locked**; **P3-M2 helper green** (`crates/crabeye-sec-helper`, 33 tests,
`deploy/sudoers/`, sweeper units); **P3-M3 agent + hub green** (25 tests incl. a full-stack hub +
agent + helper test); **P3-M5 showcase + docs green** (`crabeye-sim` security pillar, `demo.sh
--showcase --check` 17 security checks, ADR `decisions/2026-12-25-phase3-security-helper.md`).
**P3-M4 UI green** (Security tab, dead-man's switch countdown, Effective Exposure, human tour
`docs/human/Phase3-Security/tour.html`); the matrix in section 13 says who owns what.

---

## 0. Ground rules that shape every milestone

- Zero shell. The only new child processes are `sudo -n <fixed helper path>` (agent) and, inside
  the helper, `fail2ban-client`, `ufw`, `nft`, `sshd` at fixed absolute paths, each built as
  `Command::new(FIXED_PATH).args([...])` from typed values (`JailName`, `IpAddr`, `Cidr`,
  `PortRange`, `InterfaceName`, `ChangeId`). `env_clear()` plus `PATH=/usr/sbin:/usr/bin:/sbin:/bin`
  and `LC_ALL=C` (stable output to parse). Never `sh -c`, never a string command line.
- No pickle, no `fail2ban.sock`: Fail2ban is read through `fail2ban-client` argv and a read-only
  SQLite open of its database.
- Every guardrail runs server-side three times: the hub (early, before dispatch, audited `denied`),
  the agent (before calling the helper) and the helper (last line, as root). The pure guard functions
  live in `crabeye-proto` so all three run the same code. `protected_reason` fields are advisory.
- The hub writes `audit_log` (pending) before anything is dispatched and finalizes it exactly once.
  New final status `rolled_back`.
- Tests run unprivileged. The helper is exercised by running its binary directly against a temp
  "root" tree and fake tool binaries, never `/etc` or a real firewall. The real host must degrade to
  `Restricted`/`Unavailable` (no sudo rights, no fail2ban/ufw here).
- Red then green per milestone, Conventional Commits, no AI attribution, no pushes, no `main`.

## 1. Crate versions (all build on Rust 1.100.1; `asclaude cargo test --workspace` green with M1)

| crate | version | features | used by |
|---|---|---|---|
| `ipnet` | `2.11` (lock: `2.12.3`, already in the tree via reqwest) | default (`std`) | proto (`Cidr`), helper |
| `rusqlite` | `0.37` (lock: `0.37.0`, as the hub) | `bundled` | helper (read-only Fail2ban db), `crabeye-sim` (writes the fake db) |
| `nix` | `0.32` (as agent/hub) | `user`, `fs` | helper (`geteuid`, `getuid`, ownership checks) |
| `serde`, `serde_json` | `1` | | helper |
| `tempfile` | `3` | | helper/agent tests, helper atomic writes (`NamedTempFile::new_in(dir)` + `persist`) |

No new crate in the hub or the agent. `crates/crabeye-sec-helper` is a new workspace member
(binary + lib for tests), depending on `crabeye-proto` (shared `sec_helper` module) and nothing async.

## 2. The locked contract (`crates/crabeye-proto`, P3-M1, done)

New modules `security.rs`, `fail2ban.rs`, `firewall.rs`, `exposure.rs`, `sec_helper.rs`; additions in
`capabilities.rs`, `protocol.rs`, `streams.rs`, `lib.rs`. Everything UI-visible is `#[ts(export)]`
(31 new files in `apps/ui/src/types/generated/`). `sec_helper.rs` types are Rust-only.

### 2.1 Validated values (deserialization validates; a bad value never reaches a handler)

- `Cidr(IpNet)`, wire: string. Chars `[0-9A-Fa-f.:/]` only (no zone ids, whitespace, `-`, `;`),
  ≤ 64 chars, host bits must be zero (`10.1.2.3/24` → `HostBitsSet { canonical: "10.1.2.0/24" }`),
  a bare address is a host block (`/32`, `/128`), an IPv4-mapped IPv6 block of prefix ≥ 96 folds to
  IPv4 (`::ffff:10.0.0.0/104` → `10.0.0.0/8`). `contains_ip` (canonicalizes), `contains`, `overlaps`,
  `is_any`, `is_host`, `is_ipv4`, `prefix_len`.
- `canonical_ip(IpAddr)` = `IpAddr::to_canonical` (`::ffff:127.0.0.1` → `127.0.0.1`). Every guard
  compares canonical forms. `IpAddr` fields stay plain `IpAddr` on the wire (spec), canonicalized at use.
- `JailName`: `^[A-Za-z0-9_.-]{1,64}$`, no leading `-`, not `.`/`..` (safe argv element and INI
  section name).
- `InterfaceName`: same charset, 1..=15 (IFNAMSIZ), no leading `-`, not `.`/`..`.
- `ChangeId`: `[A-Za-z0-9-]{1,64}`, no leading `-`; it is the audit id (UUID) of the apply action,
  safe as a file name in the helper's state dir and inside the UFW comment `crabeye:<id>`.
- `PortRange { start, end }`: `1..=65535`, `start <= end`; `FirewallRuleSpec` refuses a range with
  `proto: any` (`RangeNeedsProto`, UFW refuses it too).
- Errors: `ValueError { Empty, TooLong, LeadingDash, InvalidChar, BadAddress, HostBitsSet,
  BadPortRange, RangeNeedsProto, Reserved }` (new; `NameError` of Phase 2 untouched).

### 2.2 Protected addresses (`security.rs`)

- `PROTECTED_RANGES`: `127.0.0.0/8`, `::1/128`, `100.64.0.0/10`, `fd7a:115c:a1e0::/48` (Tailscale's
  IPv6 ULA; added on top of the spec because a tailnet peer can come in over IPv6).
  `TAILNET_RANGES`, `PRIVATE_RANGES` (RFC 1918, `169.254/16`, `fc00::/7`, `fe80::/10`; the tailnet ULA
  is not private), `is_tailnet_ip`, `is_private_ip`.
- `ProtectedIps { hub: Vec<IpAddr>, operators: Vec<IpAddr> }` (`normalized()` canonical + dedup + cap
  16 each, `merged()`, `is_empty()`).
- `ip_protection_reason(ip, &ProtectedIps)`: unspecified, multicast and broadcast (not hosts), the
  ranges, the hub, the operators. `cidr_protection_reason(&Cidr, &ProtectedIps)`: the block overlaps a
  range (either direction) or contains a hub/operator address.

### 2.3 Fail2ban (`fail2ban.rs`)

- `WhitelistScope { Global | Jail { jail } }` (tag `kind`), `WhitelistEntry { scope, cidr }`.
- `BannedIp { ip, banned_at_unix_ms?, ban_secs?, expires_at_unix_ms?, remaining_secs?, permanent,
  ban_count?, protected_reason? }`.
- `Fail2banJail { name, currently_failed, total_failed, currently_banned, total_banned,
  bantime_secs?, findtime_secs?, maxretry?, banned, banned_truncated, ignore_ips: Vec<String> }`.
- `BanTimeSource { Bips, Bans, BansWithJailBantime, Unavailable }`.
- `Fail2banSnapshot { state, detail?, version?, ban_times, jails, jails_truncated, whitelist }`,
  `Fail2banSnapshot::unavailable(state, detail)`.
- Limits: `MAX_BANS_PER_JAIL` 1000, `MAX_JAILS` 64, `MAX_WHITELIST_ENTRIES` 256.
- Guards: `whitelist_add_refusal(cidr)` (wider than `/8` v4 or `/32` v6 refused: it would switch
  Fail2ban off for that block), `whitelist_remove_refusal(cidr, protected)` (an entry covering a
  protected range/hub/operator is never removed, or Fail2ban could ban it automatically).
- Paths: `MANAGED_WHITELIST_PATH` `/etc/fail2ban/jail.d/99-crabeye-whitelist.local`,
  `FAIL2BAN_DB_PATH` `/var/lib/fail2ban/fail2ban.sqlite3`.

### 2.4 Firewall (`firewall.rs`)

- `FirewallBackend { Ufw, Nftables, None }`, `FirewallPolicy { allow, deny, reject }`,
  `RuleAction { allow, deny, reject, limit }` (`blocks()`: deny/reject), `RuleProto { tcp, udp, any }`,
  `IpFamily { V4, V6, Both }`.
- `FirewallRuleSpec { action, proto, port: Option<PortRange>, source: Option<Cidr>,
  interface: Option<InterfaceName> }` (`None` port = every port, `None` source = anywhere). `Display`
  is UFW wording (`allow proto tcp from 10.0.0.0/8 to any port 6000:6007`); the UI mirrors it in
  `lib/format.ts::describeRule`.
- `FirewallRule { id, chain, position, spec: Option<FirewallRuleSpec>, family, raw, managed,
  protected_reason? }`. `id` = `ufw:<n>` (n = 1-based order of `ufw show added`) or
  `nft:<family>:<table>:<chain>:<handle>`. `spec: None` = not representable (app profile like
  `OpenSSH`, multiport `80,443`, marks, other matches): shown raw, never edited.
- `FirewallChain { id, policy, managed }` (UFW: one chain `ufw` with the default policy; nftables:
  every base chain hooked on `input`).
- `FirewallStatus { state, detail?, backend, active, default_incoming?, chains, rules, unparsed_rules,
  ssh_ports, ssh_port_source (SshdT|Config|Default), nft_tables, docker_chains, pending?, warnings }`,
  `FirewallStatus::unavailable(state, detail)`.
- `FirewallChange` (tag `op`): `AddRule { rule }`, `DeleteRule { rule_id, rule }` (the spec the UI
  showed: identity check, like Docker's name), `SetDefaultIncoming { policy }`; `label()`.
- Dead-man's switch: `PendingFirewallChange { change_id, change, backend, applied_at_unix_ms,
  deadline_unix_ms, timeout_ms, remaining_ms }`; `FirewallChangeOutcome { confirmed,
  rolled_back_timeout, rolled_back_by_operator, rolled_back_hub_lost, rolled_back_agent_restart,
  rolled_back_by_sweeper, apply_failed, rollback_failed }` with `status()` (confirmed → succeeded,
  rolled_back_* → rolled_back, apply_failed/rollback_failed → failed);
  `FirewallChangeResolution { change_id, change, outcome, message, finished_at_ms }`.
- Constants: `FIREWALL_CONFIRM_TIMEOUT_MS` 60 000, `FIREWALL_PENDING_RESYNC_MS` 5 000,
  `NFT_MANAGED_FAMILY`/`NFT_MANAGED_TABLE` (`inet crabeye_managed`), `UFW_MANAGED_COMMENT_PREFIX`
  `crabeye:`, `TAILSCALE_INTERFACE`, `LOOPBACK_INTERFACE`, `DEFAULT_SSH_PORT` 22.
- Guards: `blocking_rule_refusal(rule, ssh_ports, protected)` and
  `firewall_change_refusal(change, &FirewallStatus, protected)`, section 6.

### 2.5 Effective Exposure (`exposure.rs`)

`ExposureClass` (wire SCREAMING_SNAKE_CASE): `INTERNET_REACHABLE`, `DOCKER_BYPASSES_UFW`,
`PRIVATE_NETWORK_ONLY`, `TAILNET_ONLY`, `FIREWALL_BLOCKED`, `LOCALHOST_ONLY`.
`ExposureSubject { Process { pid, start_time_ticks, name } | Container { id, name, container_port } }`,
`ExposureListener { subject, proto, bind_addr, port }`, `ExposureEntry { subject, proto, bind_addr,
port, class, reason, certain, rule_ids }`. Pure functions `classify_listener(&listener,
Option<&FirewallStatus>)`, `listeners(&[ProcessInfo], Option<&DockerSnapshot>)`,
`effective_exposure(...) -> (Vec<ExposureEntry>, truncated)` (cap `MAX_EXPOSURE_ENTRIES` 2000).
Logic in section 9.

### 2.6 Capabilities

`NodeCapabilities.sec_helper: Option<ModuleState>` (`#[serde(default, skip_serializing_if = "Option::is_none")]`,
TS `sec_helper?:`): `None` reads Unavailable, so Phase 1/2 rows and frames keep their exact shape
(pinned). `fail2ban` and `firewall` already existed. `NodeCapabilities::phase3(phase2, sec_helper,
fail2ban, firewall)`, `sec_helper_state()`.

### 2.7 Protocol (`PROTOCOL_VERSION = 3`, `MIN_PROTOCOL_PHASE3 = 3`)

- `ActionRequest` gains `UnbanIp { jail, ip }`, `BanIp { jail, ip }`, `AddWhitelist { scope, cidr }`,
  `RemoveWhitelist { scope, cidr }`, `FirewallChange { change }`, `ConfirmFirewallChange { change_id }`,
  `RollbackFirewallChange { change_id }`. `action_type()`: `Fail2ban(unban|ban|whitelist-add|
  whitelist-remove)`, `Firewall(add-rule|delete-rule|default-incoming|confirm|rollback)`.
  `min_protocol()` (1 / 2 / 3) and `is_security()`.
- `ActionStatus::RolledBack` (`"rolled_back"`, `as_str`/`parse`).
- `ActionReport::FirewallPending(PendingFirewallChange)` and
  `ActionReport::FirewallResolution(FirewallChangeResolution)`.
- Hub → Agent: `ExecuteSecurityAction { action_id, request, protected_ips: ProtectedIps }` (a
  separate frame, so `ExecuteAction`'s Phase 1/2 shape is untouched and an old agent can never get
  a security action; `protected_ips` is required), `FirewallResolvedAck { change_id }`.
- Agent → Hub: `SecuritySnapshot(Box<SecuritySnapshot>)` (topic `Security`),
  `FirewallPending(PendingFirewallChange)`, `FirewallResolved(FirewallChangeResolution)`.
- Hub → UI: `SecuritySnapshot { node_id, snapshot }`, `FirewallPending { node_id, pending }`,
  `FirewallResolved { node_id, resolution }`.
- `StreamTopic::Security` with `StreamTopic::min_protocol()` (3).
- `SecuritySnapshot { ts_unix_ms, helper, helper_detail?, fail2ban, firewall, exposure,
  exposure_truncated }`; `SECURITY_SNAPSHOT_INTERVAL_MS` 10 000.
- Gating (already wired in M1): the broker sends `SetStream` only when
  `agent.protocol_version >= topic.min_protocol()` (also on reconnect), `submit_action` audits
  `failed` "agent too old" when `protocol < request.min_protocol()`, and `Broker::dispatch` sends
  security actions as `ExecuteSecurityAction` (M1 passes empty `protected_ips`; M3 fills them).
  The agent runs `ExecuteSecurityAction` through the same `ActionRunner` (no handler yet → `failed`
  "no handler registered") and logs `FirewallResolvedAck`.

Wire examples (pinned by tests):
```
{"kind":"UnbanIp","jail":"sshd","ip":"203.0.113.7"}
{"kind":"AddWhitelist","scope":{"kind":"Global"},"cidr":"198.51.100.0/24"}
{"kind":"FirewallChange","change":{"op":"AddRule","rule":{"action":"allow","proto":"tcp","port":{"start":443,"end":443},"source":null,"interface":null}}}
{"kind":"ConfirmFirewallChange","change_id":"0b1c3f9e-2a44-4c2e-9d6a-1f2e3d4c5b6a"}
{"type":"ExecuteSecurityAction","data":{"action_id":"y","request":{"kind":"BanIp","jail":"sshd","ip":"2001:db8::7"},"protected_ips":{"hub":["100.85.184.35"],"operators":["198.51.100.20"]}}}
"rolled_back"   (ActionStatus)      "rolled_back_timeout"   (FirewallChangeOutcome)
```

### 2.8 Helper wire types (`sec_helper.rs`, Rust only)

- `HelperRequest { v: 1, call: HelperOp }` (`deny_unknown_fields` on both), e.g.
  `{"v":1,"call":{"op":"Fail2banBan","jail":"sshd","ip":"203.0.113.7","protected":{"hub":[],"operators":[]}}}`.
- `HelperOp` (tag `op`): `Probe`, `Fail2banStatus`, `Fail2banBan { jail, ip, protected }`,
  `Fail2banUnban { jail, ip }`, `WhitelistAdd { scope, cidr }`, `WhitelistRemove { scope, cidr,
  protected }`, `FirewallStatus`, `FirewallApply { change_id, change, protected, timeout_ms }`,
  `FirewallConfirm { change_id }`, `FirewallRollback { change_id, cause: RollbackCause
  (timeout|operator|hub_lost|agent_restart) }`, `FirewallPendingList`, `FirewallAck { change_id }`.
- `HelperResponse` (tag `status`): `{"status":"ok","v":1,"result":{"kind":...}}` /
  `{"status":"error","v":1,"error":{"kind":"restricted","message":"..."}}`.
  `HelperResult { Probe(HelperProbe), Fail2ban(Fail2banSnapshot), Firewall(FirewallStatus),
  Done { message }, Applied(PendingFirewallChange), Resolved(FirewallChangeResolution),
  PendingList { pending, resolved } }`.
  `HelperErrorKind { invalid, denied, failed, restricted, unavailable, expired, not_found, busy }`.
- `HelperProbe { helper_version, privileged, test_mode, fail2ban, fail2ban_detail?, firewall,
  firewall_detail?, backend }`.
- `decode_request(text)`: ≤ 64 KiB (`SEC_HELPER_MAX_REQUEST_BYTES`), unknown fields and `v != 1`
  refused as `invalid`.
- `HelperTestConfig { root, fail2ban_client?, ufw?, nft?, sshd?, now_unix_ms?, assume_privileged }`
  (`deny_unknown_fields`), file named by `CRABEYE_SEC_HELPER_TEST_CONFIG`.
- Constants: `SEC_HELPER_PATH` `/usr/local/libexec/crabeye-sec-helper`, `SUDO_PATH` `/usr/bin/sudo`,
  `FAIL2BAN_CLIENT_PATH` `/usr/bin/fail2ban-client`, `UFW_PATH` `/usr/sbin/ufw`, `NFT_PATH`
  `/usr/sbin/nft`, `SSHD_PATH` `/usr/sbin/sshd`, `UFW_USER_RULES_PATH`/`UFW_USER6_RULES_PATH`,
  `SSHD_CONFIG_PATH`, `SEC_STATE_DIR` `/var/lib/crabeye-sec`, `SEC_HELPER_MAX_RESPONSE_BYTES` 4 MiB,
  `SEC_HELPER_TIMEOUT_MS` 20 000.

## 3. `crabeye-sec-helper` (P3-M2)

### 3.1 Invocation and trust boundary

- Agent (unprivileged user `crabeye`) runs
  `Command::new("/usr/bin/sudo").args(["-n", "/usr/local/libexec/crabeye-sec-helper"])`, writes one
  request to stdin, closes it, reads stdout (cap 4 MiB) and stderr (cap 64 KiB), kills after 20 s.
  `env_clear()`. No arguments after the helper path: the sudoers line allows exactly that (an empty
  argument list `""`).
- The helper trusts nothing in the request beyond its types: it re-validates every value (serde),
  re-runs the proto guards with its own fresh `FirewallStatus`, refuses unknown jails (not in
  `fail2ban-client status`), and enforces `PROTECTED_RANGES` even when `protected` is empty. A
  compromised `crabeye` user can therefore only do what the typed, guarded API allows.
- Exit: always one JSON document on stdout; exit 0 for `ok`, 1 for `error`. If the agent sees no
  JSON and a non-zero exit, sudo refused (see 3.3).
- Single-flight: the helper takes an exclusive `flock` on `SEC_STATE_DIR/lock` (via
  `nix::fcntl::Flock`; `busy` after 5 s) for every mutating op and `FirewallStatus` (so a status
  never reads a half-applied change).
- `--sweep` (the only argv form, root-run by the optional systemd timer, never via sudo): restores
  every pending change whose deadline + 5 s grace passed (`rolled_back_by_sweeper`).

### 3.2 Test mode (unprivileged tests and the showcase)

- `CRABEYE_SEC_HELPER_TEST_CONFIG=/abs/path.json` names a `HelperTestConfig`. Honoured only when
  `geteuid() != 0`; when the helper runs as root and the variable is set, it answers
  `{"status":"error","error":{"kind":"invalid","message":"test overrides are refused when running as root"}}`.
  sudo's `env_reset` strips it anyway; the euid check is the real guard.
- Validation: `root` absolute, canonical (no `..`, no symlink components), an existing directory,
  owned by the invoking uid, not `/`; tool paths absolute, existing regular files, executable,
  owned by the invoking uid. Every system path (`/etc/...`, `/var/lib/...`) is resolved as
  `root.join(path.strip_prefix("/"))`. `now_unix_ms` fixes the clock for TTL tests.
  `assume_privileged: true` makes `Probe` report `privileged: true` so states read Available.
- Without a test config and not root: every op that needs root answers `restricted`
  ("crabeye-sec-helper is not running as root").

### 3.3 Restricted / Unavailable detection (agent side, `security/helper.rs`)

| observation | `sec_helper` state | detail |
|---|---|---|
| helper path (or sudo) missing (`ENOENT` on spawn or sudo prints "command not found") | Unavailable | "crabeye-sec-helper is not installed" |
| sudo exits non-zero with no JSON (stderr "a password is required" / "not allowed to execute") | Restricted | "no sudo rights for crabeye-sec-helper (install deploy/sudoers/crabeye-sec)" |
| helper answers `restricted` (not root, EACCES/EPERM from a tool) | Restricted | the helper's message |
| `Probe` ok with `privileged: true` | Available | |
| timeout / garbage JSON | Restricted | "helper did not answer" (and log) |

Module states come from `Probe`: `fail2ban` Unavailable when `/usr/bin/fail2ban-client` is missing
or `ping` fails with "Failed to access socket" / server not running, Restricted on permission denied,
Available on `Server replied: pong`. `firewall` Unavailable when neither ufw nor nft exists,
Restricted on EPERM ("Operation not permitted") or "You need to be root", else Available. The agent
re-probes every 30 s with the existing capability re-probe and sends `CapabilitiesChanged`.

The agent works without the helper: Hello carries `sec_helper` Restricted/Unavailable, the Security
snapshot carries `Fail2banSnapshot::unavailable` and `FirewallStatus::unavailable`, and Effective
Exposure still runs with an unknown firewall (wildcard binds → `INTERNET_REACHABLE`, uncertain).

### 3.4 sudoers (`deploy/sudoers/crabeye-sec`, shipped, never installed)

```
# /etc/sudoers.d/crabeye-sec, shipped by Crabeye. Install with:
#   install -m 0440 -o root -g root crabeye-sec /etc/sudoers.d/crabeye-sec && visudo -cf /etc/sudoers.d/crabeye-sec
# The agent (user crabeye) may run exactly one command as root, with no arguments.
Cmnd_Alias CRABEYE_SEC = /usr/local/libexec/crabeye-sec-helper ""
Defaults!CRABEYE_SEC env_reset, !setenv, !requiretty, !lecture
crabeye ALL=(root) NOPASSWD: CRABEYE_SEC
```

`deploy/sudoers/README.md`: install steps, the helper's ownership (`root:root 0755`, directory
root-owned), `visudo -c`, how to verify (`sudo -n -l -U crabeye`), what it cannot do, and the
optional sweeper units `deploy/systemd/crabeye-sec-sweep.{service,timer}` (`OnUnitActiveSec=15s`,
`ExecStart=/usr/local/libexec/crabeye-sec-helper --sweep`). A test (M2) drift-checks the file:
`SEC_HELPER_PATH` appears in the `Cmnd_Alias`, the argument list is `""`, no wildcard, no `ALL`
command.

### 3.5 Fail2ban read path

argv (fixed path `/usr/bin/fail2ban-client`, every argument a validated value, never starting `-`):

| purpose | argv |
|---|---|
| availability | `["ping"]` → `Server replied: pong` |
| version | `["--version"]` (client version line) |
| jail list | `["status"]` → `Jail list:\t sshd, nginx-http-auth` |
| jail detail | `["status", jail]` → currently/total failed, currently/total banned, `Banned IP list:` |
| settings | `["get", jail, "bantime"]`, `["get", jail, "findtime"]`, `["get", jail, "maxretry"]`, `["get", jail, "ignoreip"]` |
| ban / unban | `["set", jail, "banip", ip]`, `["set", jail, "unbanip", ip]` |
| live whitelist | `["set", jail, "addignoreip", cidr]`, `["set", jail, "delignoreip", cidr]` |

As built after review round 1 (P3-M4): a snapshot runs `status`, `--version` and one `status <jail>` per jail (no `ping`); `get <jail> bantime` only when the database has no per-ban time; the four settings only for `Fail2banStatus.settings_for` (the agent asks for at most 3 jails per snapshot and caches them for 5 minutes or until a whitelist change). Every call is bounded by the run's deadline (section 3.1 addendum in the ADR).

No `reload` (it can re-ban and re-read every file); the live apply plus the managed file make it
unnecessary. Banned addresses are parsed with `IpAddr::from_str` (anything else is skipped and
counted in `detail`). The status list is authoritative for *who* is banned; the database only adds times.

SQLite: open `file:/var/lib/fail2ban/fail2ban.sqlite3?mode=ro` with
`SQLITE_OPEN_READ_ONLY | SQLITE_OPEN_URI | SQLITE_OPEN_NO_MUTEX`, `busy_timeout` 2 s,
`PRAGMA query_only = ON`. **Not** `immutable=1`: immutable tells SQLite the file never changes, so it
skips locking and ignores the WAL/journal; on a database Fail2ban is writing, that can return torn or
stale pages or "database disk image is malformed". `mode=ro` takes normal shared locks (fine as root)
and never writes. If the database uses WAL and its `-shm` is missing, `mode=ro` may fail with
`SQLITE_CANTOPEN`; then `ban_times = Unavailable` and the jails still list (no TTLs).

Schema detection by `PRAGMA table_info`, not by version string:

| Fail2ban | tables / columns | query | `BanTimeSource` |
|---|---|---|---|
| 0.11, 1.0 (Ubuntu 24.04 ships 1.0.2) | `bips(ip, jail, timeofban, bantime, bancount, data)` PK (ip, jail) | `SELECT ip, timeofban, bantime, bancount FROM bips WHERE jail = ?1` | `Bips` |
| 0.10 | `bans(jail, ip, timeofban, bantime, bancount, data)` | latest row per ip: `... FROM bans WHERE jail = ?1 GROUP BY ip HAVING timeofban = MAX(timeofban)` | `Bans` |
| 0.9 | `bans(jail, ip, timeofban, data)` | latest `timeofban` per ip; `bantime` from `get <jail> bantime` | `BansWithJailBantime` |
| anything else | | none | `Unavailable` |

`timeofban` is Unix seconds; `bantime = -1` means permanent (`permanent: true`, no expiry). TTL:
`expires = timeofban + bantime`, `remaining = max(0, expires - now)`. Each banned address also gets
`protected_reason = ip_protection_reason(ip, protected)` (the UI warns; Unban stays allowed). M2 ships
three fixture databases (one per schema) built by the test itself with rusqlite.

### 3.6 Fail2ban actions

- Ban: `JailName` must be a current jail; `ip_protection_reason(ip, protected)` → `denied`; then
  `set <jail> banip <ip>` with the canonical address.
- Unban: current jail; `set <jail> unbanip <ip>` (unbanning a protected address is allowed).
- Whitelist add/remove: guards (2.3); `Jail` scope must be a current jail. Write the managed file
  atomically, then live-apply to every affected jail (`Global` = every jail in `status`). If a live
  apply fails, the file stays written (it is the durable truth after a Fail2ban restart) and the result
  is `failed` with "saved; live apply failed for jail X: ...".

Managed file `/etc/fail2ban/jail.d/99-crabeye-whitelist.local` (the helper never edits any other file):
```
# Managed by Crabeye (crabeye-sec-helper). Do not edit by hand: Crabeye rewrites this file.
# crabeye-whitelist-version: 1
[DEFAULT]
ignoreip = %(known/ignoreip)s 198.51.100.0/24 203.0.113.7/32

[sshd]
ignoreip = %(known/ignoreip)s 192.0.2.0/24
```
`%(known/ignoreip)s` keeps whatever `jail.conf`/`jail.local` set for that section and appends ours,
so the user's own `ignoreip` (often `127.0.0.1/8 ::1`) is never clobbered (Fail2ban ≥ 0.10; with
0.9 the whitelist op answers `unavailable` "Fail2ban 0.9 cannot extend ignoreip from jail.d").
Sections sorted (`DEFAULT` first, then jails by name), entries sorted and de-duplicated, ≤ 256.
Reading back: the helper parses only its own format (header line must match exactly); a file
without the header is refused (`failed` "99-crabeye-whitelist.local exists but is not Crabeye's")
and left untouched.
Atomic write: `NamedTempFile::new_in("/etc/fail2ban/jail.d")` (same filesystem), write, `fsync` the
file, set mode `0644` root:root, `persist` (rename) over the target, `fsync` the directory. Never
follow a symlink at the target (`symlink_metadata` first; a symlink → `failed`).

### 3.7 Firewall backend detection and read

1. `ufw` present and `ufw status verbose` says `Status: active` → `Ufw`. Read: `ufw status verbose`
   (status + `Default: deny (incoming), allow (outgoing), disabled (routed)`) and `ufw show added`
   (every user rule in command syntax: `ufw allow from 10.0.0.0/8 to any port 5432 proto tcp
   comment 'crabeye:<id>'`), parsed into `FirewallRuleSpec` where representable (`ufw:<n>` ids,
   `managed` = comment starts `crabeye:`); IPv6 duplicates of "anywhere" rules are one rule
   (`family: Both`). Also `nft -j list ruleset` (when nft exists) for `nft_tables` and `docker_chains`.
2. Else `nft` present → `Nftables`. Read `nft -j list ruleset`: every base chain with `hook: input`
   becomes a `FirewallChain` (policy), its rules parsed best-effort (`tcp dport`, `udp dport`,
   `ip saddr`/`ip6 saddr`, `iifname`, verdict accept/drop/reject; anything else → `spec: None`).
   `inet crabeye_managed` rules are `managed`; its preamble is `protected`.
3. Else `None`, state Unavailable.

`active` = UFW active, or some input base chain has a blocking policy or at least one rule.
`active == false` adds the warning "no firewall filters incoming traffic" (UI: prominent banner).

SSH ports: `sshd -T` (fixed path, needs root; lines `port N`) → `SshdT`; else `Port` and
`ListenAddress host:port` lines of `sshd_config` + `sshd_config.d/*.conf` (sorted, first-level only)
→ `Config`; else `[22]` → `Default`. The agent unions in every port an `sshd` process listens on
(Phase 1 sockets) before it runs the guard and before it sends the status.

### 3.8 Firewall apply and the snapshot

Order inside `FirewallApply` (all under the lock):
1. Read fresh status; `firewall_change_refusal(change, status, protected)` → `denied`; a pending
   record already present → `denied` "another change is awaiting confirmation".
2. Snapshot: UFW → copy `/etc/ufw/user.rules`, `/etc/ufw/user6.rules` and `/etc/default/ufw`
   (bytes; as built: the default policy lives in `/etc/default/ufw`, so a rolled-back
   `SetDefaultIncoming` needs it, pinned by `firewall::a_default_policy_change_rolls_back_with_ufws_defaults_file`); nftables →
   `nft -j list table inet crabeye_managed` (or "absent"). Write `SEC_STATE_DIR/pending/<id>/`
   (`record.json` = `PendingFirewallChange` + backend + cause-less; snapshot files), `fsync`, before
   anything changes. Directory mode 0700 root.
3. Apply:
   - UFW add: `ufw [--force] <allow|deny|reject|limit> [in on <iface>] [proto <p>] [from <cidr>|from any]
     [to any port <range>] comment crabeye:<id>` as separate argv elements; deny/reject use
     `ufw prepend ...` (UFW ≥ 0.36) so they take effect before existing allows. Range ports as
     `6000:6007`.
   - UFW delete: `ufw --force delete <same argv as the add, without prepend>`.
   - UFW default: `ufw default <allow|deny|reject> incoming`.
   - nftables: render the whole managed table into `SEC_STATE_DIR/pending/<id>/apply.nft`
     (`table inet crabeye_managed` / `delete table inet crabeye_managed` / full table text), check it
     with `nft -c -f <file>`, apply with `nft -f <file>` (one atomic transaction). The managed input
     chain is `type filter hook input priority filter - 1; policy <accept|drop>;` and always starts
     with the protected preamble: `iifname "lo" accept`, `ct state established,related accept`,
     `iifname "tailscale0" accept`, `ip saddr 100.64.0.0/10 accept`, `ip6 saddr fd7a:115c:a1e0::/48
     accept`, `tcp dport { <ssh ports> } accept`. Note for users: an `accept` in our table cannot
     override a `drop` in another table (nftables evaluates every base chain), so allow rules only
     matter against our own policy/denies.
4. Verify: re-read status; the change must be visible (added rule present / deleted rule gone /
   policy set). On any failure in 3 or 4: restore the snapshot immediately, remove the pending record,
   return `Resolved(apply_failed)` ("apply failed: ...; previous rules restored"); if the restore also
   fails, `Resolved(rollback_failed)` and keep the record for the sweeper.
5. Return `Applied(PendingFirewallChange)` with `deadline = now + timeout_ms` (helper clock).

Restore: UFW → write both files back atomically (same temp → fsync → rename), `ufw reload`, verify
the parsed rules equal the snapshot's; nftables → `nft -f restore.nft` where the file is
`table inet crabeye_managed\ndelete table inet crabeye_managed\n` + saved table (or only the delete
when the table did not exist). After a restore, the record moves to `resolved/<id>.json` with its
outcome until `FirewallAck`.

Confirm: record exists, `now <= deadline + 2 s` → delete snapshot + record, write
`resolved/<id>.json` (`confirmed`), return `Resolved(confirmed)`. After the deadline: `expired`
(the agent then rolls back). Rollback: restore, `Resolved(<cause>)`. `FirewallPendingList`: every
pending record with `remaining_ms` recomputed + every unacknowledged resolution.

## 4. Dead-man's switch state machine (agent `security/deadman.rs`, P3-M3)

```
            FirewallApply ok                   Confirm ok (helper)
  idle ───────────────────────────▶ pending ─────────────────────────────▶ resolved(confirmed)
   ▲        (ActionResult pending      │  deadline (tokio sleep_until)   ─▶ resolved(rolled_back_timeout)
   │         + FirewallPending)        │  RollbackFirewallChange          ─▶ resolved(rolled_back_by_operator)
   │                                   │  hub session ends                ─▶ resolved(rolled_back_hub_lost)
   │                                   │  apply/rollback error            ─▶ resolved(rollback_failed)
   └──── FirewallResolvedAck ◀── resolved (persisted in helper resolved/, re-sent on every connect)
```

- The timer lives in the agent (a task owned by the agent runtime, not the WS session), so it fires
  whether or not the hub or any UI is alive. One pending change per node (guard + helper record).
- Hub lost: when the session that applied the change ends (socket closed, heartbeat timeout), the
  agent rolls back immediately (`hub_lost`), without waiting for the deadline: losing the hub right
  after a firewall edit is exactly the lockout the switch exists for. A hub restart therefore rolls
  back a pending change (safe direction; documented).
- Agent restart: on start the agent calls `FirewallPendingList`. A pending record whose deadline has
  passed is rolled back at once (`agent_restart`); one still running resumes with
  `remaining = min(deadline - now, timeout)` (wall clock, capped, so a clock jump never extends it);
  the agent cannot know whether its old session's hub is still there, so a resumed change also rolls
  back if no hub session is up within 10 s. Unacknowledged resolutions are queued for the next session.
- Helper dies: the snapshot and record are written before any change (3.8 step 2), so a helper killed
  mid-apply leaves a record; the next `FirewallPendingList` / timer / sweeper restores it. A rollback
  call that fails (non-zero, timeout) is retried 3 times (1 s, 2 s, 4 s); then the resolution is
  `rollback_failed` (audited `failed`, message "rollback failed: manual check needed"), the record
  stays and the root sweeper keeps trying.
- Agent dies and never returns: the optional `crabeye-sec-sweep.timer` (root) restores expired
  records (`rolled_back_by_sweeper`); the agent reports the resolution when it comes back. Without the
  timer this is a KNOWN-GAP (documented in the ADR and `deploy/sudoers/README.md`).
- Countdown sync: the agent sends `FirewallPending` with a fresh `remaining_ms` on apply, every 5 s
  and right after each (re)connect. The hub caches the last one per node with its receive `Instant`
  and rewrites `remaining_ms` when it replays to a late UI. The UI counts down locally from
  `remaining_ms` at receipt (never compares clocks) and snaps to each re-sync.
- Confirm/rollback races: the agent serializes every transition through one `Mutex`; whichever of
  timer / confirm / rollback / hub-lost takes it first wins, the others answer "already resolved"
  (confirm after rollback → its own audit row `failed` "too late: the change was already rolled back").
- Configurable timeout: agent config `firewall_confirm_timeout_ms` (default 60 000, allowed
  10 000..=300 000; the showcase uses 10 000 so `--showcase --check` sees a rollback quickly).

Audit lifecycle:

| row | created | finalized by | status |
|---|---|---|---|
| `Firewall(add-rule)` etc. (`change_id` = its id) | pending, before dispatch | `FirewallResolved` (any session, any time later) | succeeded / rolled_back / failed |
| `Firewall(confirm)` | pending, before dispatch | the agent's `ActionResult` | succeeded (change confirmed) / failed (too late, unknown id) |
| `Firewall(rollback)` | pending, before dispatch | `ActionResult` | succeeded (restored) / failed |

The apply action's `ActionResult` is `status: pending` + `report: FirewallPending(..)`: the hub keeps
the row pending (stores the report), returns HTTP 202 with the pending `AuditEntry`, broadcasts
`UiServerMessage::FirewallPending`. A `pending` verdict without that report stays invalid (`failed`).
The hub must not fail such a row on agent disconnect (Phase 2 fails pending actions on disconnect):
it is no longer waiting for a verdict, it waits for a resolution, which the agent re-sends after
reconnecting. On `FirewallResolved` the hub finalizes the row with `outcome.status()`, the message and
`report: FirewallResolution`, broadcasts `Audit` + `UiServerMessage::FirewallResolved`, then sends
`FirewallResolvedAck` (also when the row was already final: idempotent, `Conflict` counts as done).

## 5. Agent (P3-M3)

- Config (`deny_unknown_fields` stays, all optional):
  `[sec_helper] mode = "sudo" | "direct"` (default sudo), `path` (default `SEC_HELPER_PATH`; in sudo
  mode it must equal `SEC_HELPER_PATH`), `test_config` (direct mode only: passed as
  `CRABEYE_SEC_HELPER_TEST_CONFIG` to the child), `firewall_confirm_timeout_ms`.
- Module `security/`: `helper.rs` (spawn, caps, timeout, mapping of 3.3), `deadman.rs` (section 4),
  `snapshot.rs` (builds `SecuritySnapshot`: helper `Fail2banStatus` + `FirewallStatus` + Phase 1
  process collector + Phase 2 Docker snapshot when available → `effective_exposure`), `actions.rs`
  (`AsyncActionHandler` for the 7 security requests: agent-side guards first, then the helper).
- `ExecuteSecurityAction`: `protected_ips` merged with the hub address the agent's own WS connection
  sees (peer address of the TCP stream under `tokio_tungstenite`'s `MaybeTlsStream::Plain`) before
  the guards and the helper call.
- Topic `Security`: snapshot on start, every 10 s, right after each security action, and after a
  `FirewallPending`/`FirewallResolved` transition. Helper errors become states in the snapshot, never
  a `StreamError`, except when the helper is Unavailable at topic start (snapshot still sent).
- Verdict mapping: helper `denied` → `denied`, `invalid`/`failed`/`not_found`/`expired`/`busy` →
  `failed`, `restricted`/`unavailable` → `failed` with the helper's message (and capability update).

## 6. Lockout guard (proto, run by hub, agent and helper)

- One pending change per node.
- Blocking rules (deny/reject) are refused when they: name `lo` or `tailscale0`; reach any SSH port
  over TCP (port `None` = every port counts, any source: use a Fail2ban ban for one address); or have a
  specific source (not anywhere) overlapping `PROTECTED_RANGES` or containing the hub/an operator.
  A deny from anywhere on a specific non-SSH port is allowed (it does not touch the agent's outbound
  hub connection; conntrack keeps replies flowing).
- Allow/limit rules are always allowed (they only open).
- Delete: only an existing rule whose spec equals the one shown, `managed`, without
  `protected_reason`, and not an allow/limit that covers an SSH port, `tailscale0` or a tailnet source.
- `SetDefaultIncoming { deny | reject }` only when allow/limit rules exist for every SSH port over TCP
  from anywhere with no interface, and for all traffic on `tailscale0` (epic invariant). In the
  nftables backend the preamble satisfies this structurally.
- Fail2ban: ban refused by `ip_protection_reason`; whitelist add by `whitelist_add_refusal`;
  whitelist remove by `whitelist_remove_refusal`.

## 7. Hub (P3-M3)

- Operator addresses: `axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())`;
  `submit_action` takes `ConnectInfo<SocketAddr>`; the canonical peer address is the request's
  operator. `X-Forwarded-For` is ignored (no trusted proxies in the MVP; hub config
  `trusted_proxies` is a later option). `ui_ws` records each open socket's peer address in the broker
  (`ui_peers: HashMap<conn_id, IpAddr>`), removed on close; `protected_ips.operators` = request peer
  + every open UI peer (normalized, cap 16).
- Hub addresses: the hub's bound address when not unspecified, plus `--public-ip` (repeatable,
  validated `IpAddr`) for the address agents dial (the Tailscale IP). The agent adds what it sees.
- Server-side validation before audit: typed body (422 on bad values, nothing audited, as Phase 2).
  Guard checks that the hub can run without the agent (`ip_protection_reason` for `BanIp`,
  `whitelist_add_refusal`, `whitelist_remove_refusal`, and `firewall_change_refusal` against the
  cached `SecuritySnapshot.firewall` when one exists) run after the pending row: such a refusal is
  finalized `denied` without dispatch (audit before dispatch holds; the showcase check counts it).
- Dispatch: `Broker::dispatch(node, id, request, protected_ips)`; `ExecuteSecurityAction` only to
  protocol ≥ 3 (else `failed` "agent too old", already wired in M1).
- Routing: `AgentMessage::SecuritySnapshot` → cache per node (for late `Subscribe`), broadcast to
  topic subscribers; `FirewallPending` → cache + broadcast to every UI socket; `FirewallResolved` →
  finalize + broadcast + ack (section 4); cached pending cleared on resolution.
- Timeouts: Fail2ban actions 10 s (default), firewall apply 30 s (snapshot + apply + verify), confirm
  and rollback 30 s.
- REST stays `POST /api/nodes/:id/actions`; firewall apply answers 202 with the pending entry.

## 8. UI Security tab (P3-M4)

Replaces the placeholder (tab id `security`, key `4`). Layout at 1500x950 (two columns) and 390x844
(stacked cards, 44 px touch targets, no page overflow):

- Header strip: helper / Fail2ban / firewall capability chips with details; a full-width red banner
  "No firewall is filtering incoming traffic on <node>" when `firewall.active == false` (and an amber
  one when the firewall state is unknown: helper Restricted/Unavailable, with the sudoers hint).
- **Countdown bar** (sticky at the top of every tab, not only Security, while any node has a pending
  change): "Firewall change on <node>: <change text>. Confirm connectivity within 0:47", a progress
  bar draining from `remaining_ms`, buttons **Confirm connectivity** (posts `ConfirmFirewallChange`)
  and **Rollback now** (posts `RollbackFirewallChange`), both straight through the confirm modal with a
  prefilled reason (speed matters here; the modal still records who and why). It turns into a
  "rolled back"/"confirmed" toast on `FirewallResolved`. Screen-reader live region announces every
  15 s and at 10 s.
- **Fail2ban** card: jails table (name, currently/total failed and banned, bantime, findtime,
  maxretry); expandable banned list per jail (IP, banned at, TTL remaining counting down, permanent
  badge, ban count, protected warning) with **Unban**; **Ban IP** form (jail select, IP input validated
  client-side with the same rules; protected addresses explained before submit); **Whitelist** list
  (managed entries with scope and **Remove**; protected entries' Remove disabled with the reason) and an
  add form (scope + CIDR, host-bits hint).
- **Firewall** card: backend + default incoming policy, rules table in evaluation order (raw text,
  parsed spec, managed vs foreign badge, protected lock with reason, chain for nftables), **Delete** only
  on managed unprotected rules (disabled with the reason otherwise); **Add rule** form (action, proto,
  port/range, source CIDR, interface) that runs the proto guard client-side to explain refusals; and a
  default-incoming switch. Every change goes through `ActionConfirmModal` (new `firewall` target that
  states "this change rolls back automatically unless you confirm within 60 s").
- **Effective Exposure** card: one row per listener (port/proto, bind, subject with PID deep-link to
  Processes or container link to Docker Stacks, class badge, reason, "uncertain" marker, rule ids
  highlighting the rules in the Firewall card); filter by class; `DOCKER_BYPASSES_UFW` rows get a
  red badge and a one-line explainer. The Docker Stacks tab shows the same badge on the port chip.
- Audit drawer: `rolled_back` already styled (Phase 2); targets via `describeTarget` (M1 added the
  Phase 3 cases); firewall reports render the outcome.
- Client: `useTopic("Security")`, `FirewallPending`/`FirewallResolved` handled globally in the client
  store (any tab), action timeouts 35 s for firewall applies.

## 9. Effective Exposure engine (proto, done in M1)

Inputs: Phase 1 `ProcessInfo.listening_ports` (proto, bind text, port), Phase 2
`DockerContainerInfo.ports` (published `host_ip`/`host_port`), Phase 3 `FirewallStatus`
(`None` or not Available = unknown).

Listener collection: container ports with a host port (Docker's `0.0.0.0` and `::` rows fold into one);
process sockets, except `docker-proxy` sockets duplicating a published port (folded into the container).

Precedence (first match wins):
1. bind loopback (incl. `::ffff:127.x`) → `LOCALHOST_ONLY`
2. bind in a tailnet range → `TAILNET_ONLY`
3. bind private/link-local → `PRIVATE_NETWORK_ONLY`
4. wildcard or public bind (or unparsable text, `certain: false`):
   a. firewall unknown → `INTERNET_REACHABLE`, `certain: false`
   b. firewall not active → `INTERNET_REACHABLE` ("no firewall")
   c. Docker-published port → `DOCKER_BYPASSES_UFW` (Docker's DNAT goes through FORWARD, past UFW's
      and an nftables input chain's rules; the reason says whether the firewall would have blocked it)
   d. firewall verdict: per chain, first match in order among rules matching proto, port and family
      (`lo` rules ignored): the first "anywhere" rule (no/any source, not `tailscale0`) decides for the
      internet (allow/limit → `INTERNET_REACHABLE`); if it blocks, or no such rule and the policy
      blocks, the allows seen before it with specific sources decide the most exposed level (public
      source → `INTERNET_REACHABLE` "open only to ...", private → `PRIVATE_NETWORK_ONLY`, `tailscale0`
      or tailnet source → `TAILNET_ONLY`), else `FIREWALL_BLOCKED`. Across chains the least exposed
      wins (a drop in any chain drops); across families the most exposed wins (`::` = IPv4 + IPv6).
   `certain` is false when the bind did not parse, the firewall has `unparsed_rules`, or UFW's default
   is unknown. `rule_ids` name the deciding rules.

Table tests (`exposure.rs::exposure_table`, 36 rows) cover every branch, plus chain combination, rule
ids, docker-proxy folding, sorting and the cap.

## 10. Showcase (P3-M5)

`crabeye-sim` gains fakes, all demo tooling only:
- `crabeye-sim-fail2ban-client`: accepts only the helper's argv shapes (anything else → exit 2 and a
  line in `calls.log`), state in `<sim>/sec-root/var/lib/crabeye-sim/f2b.json` (jails `sshd`,
  `nginx-http-auth`, `recidive`; bans with times), and it keeps a real SQLite database at
  `<sim>/sec-root/var/lib/fail2ban/fail2ban.sqlite3` (0.11+ schema with `bips`) in step, so the
  helper's read-only SQL path runs for real.
- `crabeye-sim-ufw`: `status verbose`, `show added`, add/prepend/delete/`default`/`reload` with the
  helper's argv; state is `<sim>/sec-root/etc/ufw/user.rules` + `user6.rules` in a simplified format
  (the helper only copies those files), so snapshot/restore is exercised for real. Starts active,
  default deny incoming, rules: `allow 22/tcp`, `allow 2222/tcp`, `allow in on tailscale0`,
  `allow 80,443/tcp` (multiport: shown raw, unparsed), one managed rule from an earlier session.
- `crabeye-sim-nft`: `-j list ruleset` (with Docker's chains present, so `docker_chains` is true),
  `-c -f` / `-f` for the managed table (Nftables backend is covered by helper tests; the showcase runs UFW).
- `crabeye-sim-sshd`: `-T` prints `port 22` and `port 2222`.
- `<sim>/sec-root/etc/ssh/sshd_config`, `etc/fail2ban/jail.d/` (empty), test config JSON with
  `assume_privileged: true`. The showcase agent runs the real `crabeye-sec-helper` in `direct` mode
  with that test config and `firewall_confirm_timeout_ms = 10000`.
- Docker: `blog-web-1` already publishes `0.0.0.0:8080` → `DOCKER_BYPASSES_UFW`; the simulated
  `postgres` binds `127.0.0.1:5432` → `LOCALHOST_ONLY`; `grafana` on the Tailscale IP → `TAILNET_ONLY`;
  a helper process listening on `0.0.0.0:9100` → `FIREWALL_BLOCKED`.
  As built: one stand-in binary `crabeye-sim-sectool` copied under the four tool names into
  `<sim>/sec-bin`; the simulator itself listens on `0.0.0.0:9187` (seeded foreign `deny 9187/tcp`
  ahead of `allow in on tailscale0` → `FIREWALL_BLOCKED`; with the tailscale0 allow first it would be
  `TAILNET_ONLY`) and `0.0.0.0:2222` (allowed → `INTERNET_REACHABLE`); prometheus on 10.0.0.5 →
  `PRIVATE_NETWORK_ONLY`. The hub runs with `--public-ip 100.85.184.35`.

`--showcase --check` gains: capabilities `sec_helper`/`fail2ban`/`firewall` Available; a Security
snapshot with 3 jails, bans with TTLs, UFW active/deny, SSH ports 22+2222, a managed and a foreign rule
and the four exposure classes above; `BanIp` of the hub's Tailscale IP and of `127.0.0.1` → `denied`
with no fake call; `UnbanIp` → `succeeded` and gone from the next snapshot; `AddWhitelist` →
`succeeded`, managed file with header, `addignoreip` logged; firewall `allow 8443/tcp` → 202 pending →
`ConfirmFirewallChange` → change row `succeeded`; firewall `allow 9443/tcp` → no confirm → after
~10 s change row `rolled_back` and `user.rules` byte-identical to before; `deny 22/tcp` → `denied`
with no fake call; final audit counts. Plain `demo.sh --check` gets one check: Security topic on the
local node answers with `helper` Unavailable/Restricted (the sandbox has no sudo rights for it) and
`FIREWALL` unknown → exposure `certain: false`.

## 11. Testing strategy (unprivileged, fakes only)

- Proto: unit + table tests (done: 215 proto tests).
- Helper (M2): integration tests run the built binary (`env!("CARGO_BIN_EXE_crabeye-sec-helper")`)
  with a temp root (`tempfile::TempDir`) and fake tools written by the test as tiny Rust test binaries
  (`[[bin]]` under `tests/fakes/` with `test = false`, or a `src/bin/fake-*.rs` gated by name) that
  record their argv to a file and print canned output. No shell scripts as fakes (zero-shell rule
  applies to test code too). Assert exact argv vectors.
- Agent (M3): the helper runner against the real helper binary in direct mode + test config; the
  dead-man state machine with `tokio::time::pause()` (mock timer) and a fake helper trait for failure
  paths (helper dies, rollback fails 3x, confirm vs timeout race, hub lost, restart resume).
- Hub (M3): in-process e2e with a fake agent (protocol 3) for pending → resolved, ack, disconnect
  keeps the row pending, late UI gets the cached countdown, operator IP from `ConnectInfo`.
- UI (M4): Vitest for the tab, countdown (fake timers), modal, banners, exposure table; live QA
  screenshots on the showcase node at 1500x950 and 390x844.
- Demo (M5): section 10 checks.

## 12. Milestones and ownership

1. **P3-M1 contract** (this commit pair, Subagent A). Done.
2. **P3-M2 `crabeye-sec-helper`**: sections 3, 6; `deploy/sudoers/*`, sweeper units; matrix rows
   owned `M2`.
3. **P3-M3 agent + hub**: sections 4, 5, 7; `M3` rows.
4. **P3-M4 UI**: section 8; `M4` rows.
5. **P3-M5 showcase + docs**: section 10, ADR, KNOWN-GAPS, `docs/human/Phase3-Security/tour.html`
   (showcase node only), STATUS; `M5` rows.

M2 and the hub half of M3 can run in parallel (the hub needs only the contract); the agent half of M3
needs M2's binary; M4 needs the hub frames; M5 needs all.

## 13. Edge-case test matrix

`L` = layer (P proto, S sec-helper, A agent, H hub, U UI, D demo `--check`). Owner = milestone.
"done" = covered by tests in the M1 green commit.

| # | case | L | expected | owner | status / where |
|---|---|---|---|---|---|
| E1 | ban `127.0.0.1`, `127.9.9.9`, `::1`, `::ffff:127.0.0.1` | P,S,A,H,D | denied "loopback", nothing called | M1/M2/M3/M5 | P done `security::protected_ips_cannot_be_banned`; S done `fail2ban::protected_addresses_are_never_banned_and_nothing_runs`; A done `security::agent_guards_refuse_before_the_helper_is_asked`; H done `phase3::the_hub_refuses_protected_bans_broad_whitelists_and_ssh_denies_without_dispatch`; D done `demo.sh --showcase --check` (BanIp 127.0.0.1) |
| E2 | ban `100.64.0.1`, `100.127.255.254`, `::ffff:100.100.100.100`, `fd7a:115c:a1e0::1` | P,S,A,H | denied "Tailscale" | M1/M2/M3 | P done (same test); S done `fail2ban::protected_addresses_are_never_banned_and_nothing_runs`; A, H done (same tests) |
| E3 | ban the hub address (also as `::ffff:` form) | P,S,A,H,D | denied "hub's address" | M1/M2/M3/M5 | P done; S done `fail2ban::protected_addresses_are_never_banned_and_nothing_runs`; A done (hub address the agent sees, `::ffff:` form); H done (`--public-ip`, `::ffff:` form); D done `demo.sh --showcase --check` (BanIp of the hub `--public-ip` 100.85.184.35) |
| E4 | ban the operator address (request peer; another open UI socket's peer) | P,H,A | denied "operator's address" | M1/M3 | P done; H done `phase3::security_actions_travel_with_the_hub_and_operator_addresses` (request peer + open UI sockets, X-Forwarded-For ignored); A done `agent_guards_refuse_before_the_helper_is_asked` |
| E5 | ban `0.0.0.0`, `::`, `224.0.0.1`, `255.255.255.255`, `ff02::1` | P | denied "not a host/unicast" | M1 | done |
| E6 | ban `100.128.0.1`, `100.63.255.255` (just outside CGNAT) | P | allowed | M1 | done |
| E7 | ban with `ip` = `203.0.113.7/32`, `evil.example`, `fe80::1%eth0`, `1.2.3.4; id` | P,H | does not decode → 422, no audit row | M1/M3 | P done `phase3_wire::hostile_security_requests_do_not_decode`, `sec_helper::decode_refuses_bad_requests`; H done (typed body, unchanged Phase 2 422 path) |
| E8 | jail `sshd;id`, `-c`, `--all`, `.`, `..`, `[DEFAULT`, `jäil`, 65 chars | P | `ValueError` | M1 | done `fail2ban::jail_names_follow_the_spec_regex` |
| E9 | jail valid but not in `fail2ban-client status` | S | failed "unknown jail", no `set` call | M2 | S done `fail2ban::ban_and_unban_use_canonical_addresses_and_known_jails`, `whitelist::broad_or_protecting_entries_are_refused_without_calls` |
| E10 | CIDR with host bits (`10.1.2.3/24`) | P,U | `HostBitsSet` with canonical hint; UI shows the hint | M1/M4 | P done; U done `lib/security.test.ts` (validateCidr), `SecurityTab.test.tsx` (whitelist hint + "Use 10.1.2.0/24", add-rule source) |
| E11 | CIDR `::ffff:10.0.0.0/104` → `10.0.0.0/8`; mapped host → v4 | P | folded | M1 | done |
| E12 | CIDR zone id, whitespace, `,`, `-`, `$(`, > 64 chars, `/33`, `/129` | P | rejected | M1 | done |
| E13 | whitelist `0.0.0.0/0`, `::/0`, `10.0.0.0/7`, `2001:db8::/31` | P,S,H | denied "too broad" | M1/M2/M3 | P done; S done `whitelist::broad_or_protecting_entries_are_refused_without_calls`; H done `phase3::the_hub_refuses_...` |
| E14 | remove whitelist entry covering tailnet / loopback / hub / operator | P,S,H | denied "lock out" | M1/M2/M3 | P done; S done (same test); H done (same test); A done `agent_guards_refuse_before_the_helper_is_asked` |
| E15 | whitelist file absent → created with header; present with header → rewritten; present without header → refused untouched; target is a symlink → refused | S | as stated | M2 | S done `whitelist::add_writes_the_managed_file_and_applies_live`, `whitelist::foreign_files_and_symlinks_are_left_alone` |
| E16 | whitelist atomic write: temp in same dir, fsync, rename, dir fsync; crash between (simulate by failing rename) leaves the old file intact | S | old content intact | M2 | S done `units::a_failed_rename_leaves_the_old_file_intact` |
| E17 | whitelist live apply fails for one jail | S | file saved; failed "saved; live apply failed for jail X" | M2 | S done `whitelist::a_failed_live_apply_keeps_the_saved_file` |
| E18 | Fail2ban 0.9 (no `known/`) whitelist | S | unavailable "cannot extend ignoreip" | M2 | S done `whitelist::fail2ban_0_9_cannot_extend_ignoreip` |
| E19 | `%(known/ignoreip)s` keeps the user's `jail.local` ignoreip | S | rendered file pinned by test | M2 | S done `whitelist::add_writes_the_managed_file_and_applies_live` (exact file pinned) |
| E20 | db schema 0.9 / 0.10 / 0.11+ (fixtures) | S | times from bans / bans+bantime / bips; source reported | M2 | S done `fail2ban::bips_schema_gives_times_ttl_permanent_and_overdue`, `fail2ban::bans_schemas_of_older_fail2ban` |
| E21 | db missing, unreadable (EACCES), WAL without `-shm`, unknown schema | S | jails listed, `ban_times: Unavailable` | M2 | S done `fail2ban::unreadable_or_unknown_databases_still_list_jails` (WAL without `-shm`: SQLite may still read it through the `-wal`; either way the jails list) |
| E22 | db opened `mode=ro` + `query_only`: any write attempt fails; never `immutable` | S | pinned by test (attempted INSERT errors) | M2 | S done `units::the_fail2ban_database_is_opened_read_only` (`SQLITE_OPEN_READ_ONLY` = `mode=ro`, `query_only`) |
| E23 | `bantime = -1` | S,U | permanent, no TTL; UI badge | M2/M4 | S done `fail2ban::bips_schema_gives_times_ttl_permanent_and_overdue`; U done `SecurityTab.test.tsx` (PERMANENT badge, TTL counting down, overdue) |
| E24 | ban expired in db but still in status (overdue) | S | remaining 0 | M2 | S done (same test) |
| E25 | > 1000 bans in a jail; > 64 jails | S | truncated counts | M2 | S done `fail2ban::bans_are_capped_and_non_ip_tokens_skipped` |
| E26 | banned list holds a non-IP token | S | skipped, counted in detail | M2 | S done (same test) |
| E27 | protected address currently banned | S,U | `protected_reason` set, Unban allowed, UI warning | M2/M4 | S done `fail2ban::a_banned_protected_address_is_flagged`; U done `SecurityTab.test.tsx` (warning, Unban enabled and sent) |
| E28 | `fail2ban-client` missing / server down / socket EACCES | S,A | Unavailable / Unavailable / Restricted | M2/M3 | S done `fail2ban::missing_down_and_forbidden_fail2ban_degrade`; A done `security::without_a_helper_the_snapshot_says_unavailable_and_nothing_is_spawned` |
| E29 | deny rule on any SSH port (detected 22 and 2222), port range covering 22, every port, proto any | P,S,H,D | denied "would deny SSH" | M1/M2/M3/M5 | P done `firewall::deny_rules_never_touch_ssh_tailnet_or_loopback`; S done `firewall::lockout_changes_are_refused_before_any_change`; A done `agent_runner::the_agents_timer_rolls_a_real_helper_change_back`, `security::agent_guards_refuse_before_the_helper_is_asked`; H done `phase3::the_hub_refuses_...`, `the_security_topic_is_routed_cached_and_used_by_the_hub_guard` (cached SSH port 2222); D done `demo.sh --showcase --check` (deny 22/tcp, nothing reaches the simulated ufw) |
| E30 | deny `udp 22` | P | allowed (SSH is TCP) | M1 | done `ordinary_rules_are_allowed` |
| E31 | deny on `tailscale0` / `lo` | P,S | denied | M1/M2 | P done; S done `firewall::lockout_changes_are_refused_before_any_change` |
| E32 | deny from `100.64.0.0/10`, `100.0.0.0/8`, a tailnet host, `127.0.0.0/8`, `::1`, `fd7a:115c:a1e0::/48`, `::ffff:100.64.0.0/106` | P | denied | M1 | done |
| E33 | deny from a block containing the operator / hub | P | denied | M1 | done |
| E34 | deny from anywhere (`None`, `0.0.0.0/0`) on 8080 | P | allowed | M1 | done |
| E35 | allow / limit rules (incl. on SSH, tailnet) | P | allowed | M1 | done |
| E36 | second change while one is pending | P,S,A | denied "awaiting confirmation" | M1/M2/M3 | P done `only_one_change_may_be_pending`; S done `firewall::add_allow_then_confirm_keeps_the_change`; A done `security::a_confirmed_change_stays_and_a_second_change_waits`; H done `phase3::a_firewall_change_is_202_pending_until_its_resolution_and_acked` |
| E37 | delete foreign rule / protected (preamble) rule / unknown id / spec changed since shown | P,S | denied with reason | M1/M2 | P done; S done `firewall::lockout_changes_are_refused_before_any_change`, `firewall::nftables_backend_writes_only_its_own_table` |
| E38 | delete managed SSH allow / tailscale0 allow / tailnet-source allow | P | denied "SSH or tailnet access" | M1 | done |
| E39 | delete managed deny or ordinary allow | P | allowed | M1 | done |
| E40 | default deny without SSH allow; with 22 but not 2222; SSH allow only from one block; no tailscale0 allow; all present | P | denied ×4, allowed | M1 | done `default_deny_needs_ssh_and_tailscale_allows_first` |
| E41 | empty `ssh_ports` | P | treated as `[22]` | M1 | done |
| E42 | port 0, start > end, range with proto any, interface with `;`/space/`+`/16 chars, change id with `/`, `'`, space | P | rejected at decode | M1 | done |
| E43 | UFW argv for add (append), deny (prepend), delete, default, comment `crabeye:<id>` as one element | S | exact argv vectors | M2 | S done `firewall::add_allow_then_confirm_keeps_the_change`, `deny_is_prepended_and_rollback_restores_files_byte_for_byte`, `delete_and_default_use_the_strict_argv` |
| E44 | UFW inactive + nft present → Nftables; neither → None + warning; UFW present but not root → Restricted | S | as stated | M2 | S done `firewall::backend_detection_and_degraded_states` |
| E45 | `ufw show added` parsing: app profile (`OpenSSH`), multiport, `(v6)` duplicates, comments, interface rules, ranges | S | parsed or `spec: None` + `unparsed_rules` | M2 | S done `firewall::ufw_status_parses_rules_ids_managed_and_protected` |
| E46 | nft: never touches other tables; managed table rendered with preamble; `nft -c` before `nft -f`; table absent → restore deletes it | S | exact files and argv | M2 | S done `firewall::nftables_backend_writes_only_its_own_table` |
| E47 | snapshot written and fsynced before the first change | S | record present if the apply step is made to fail | M2 | S done `firewall::a_failed_restore_keeps_the_record_for_the_sweeper` (record + snapshot present after a failed apply) |
| E48 | apply fails (tool exits 1) → snapshot restored, `apply_failed`, record gone | S,A,H | audit failed "previous rules restored" | M2/M3 | S done `firewall::a_failed_apply_is_restored_and_reported`; A done `security::a_failed_apply_is_a_failed_verdict_with_its_resolution` |
| E49 | apply verify fails (rule not visible after) → restored | S | `apply_failed` | M2 | S done (same test, "not visible") |
| E50 | restore fails → `rollback_failed`, record kept, sweeper retries | S,A | audit failed "manual check needed" | M2/M3 | S done `firewall::a_failed_restore_keeps_the_record_for_the_sweeper` (sweeper restores after the 5 s grace); A done `security::a_failing_rollback_is_retried_three_times_then_reported` |
| E51 | confirm in time → change kept, change row succeeded, confirm row succeeded | S,A,H,D | as stated | M2/M3/M5 | S done `firewall::add_allow_then_confirm_keeps_the_change`; A done `security::a_confirmed_change_stays_and_a_second_change_waits`; H+A+S done `full_stack::firewall_changes_through_hub_agent_and_helper`; D done `demo.sh --showcase --check` (allow 8443 → 202 → confirm → row succeeded) |
| E52 | no confirm → rollback at deadline (mock timer) → change row `rolled_back` | A,H,D | ROLLED_BACK, files byte-identical | M3/M5 | A done `security::an_unconfirmed_change_rolls_back_at_the_deadline_with_countdown_resyncs`, `agent_runner::the_agents_timer_rolls_a_real_helper_change_back` (byte-identical); D done `demo.sh --showcase --check` (allow 9443 unconfirmed → row rolled_back after 10 s, user.rules byte-identical) |
| E53 | "Rollback now" → change row `rolled_back` (`rolled_back_by_operator`), rollback row succeeded | A,H,U | as stated | M3/M4 | A done `security::rollback_now_restores_and_a_later_confirm_is_too_late` |
| E54 | hub connection drops while pending | A | immediate rollback `rolled_back_hub_lost`, resolution delivered after reconnect | M3 | A done `security::losing_the_hub_rolls_back_at_once_and_the_resolution_waits_for_an_ack`, `full_stack::firewall_changes_through_hub_agent_and_helper` (hub stopped -> files restored -> reported to the returning hub) |
| E55 | agent restarts with an expired record / with time left | A | rollback `agent_restart` / resume with capped remaining | M3 | A done `security::an_agent_restart_rolls_back_expired_changes_and_resumes_capped_ones` |
| E56 | helper killed mid-apply (record exists, no Applied) | A,S | next PendingList → rollback | M3/M2 | A done (same test: a record with no Applied verdict is rolled back on recovery) |
| E57 | confirm after deadline / after rollback / unknown id | S,A | `expired` / "too late" / `not_found` → confirm row failed | M2/M3 | S done `firewall::confirm_after_the_deadline_expires_and_unknown_ids_are_not_found`, `deny_is_prepended_and_rollback_restores_files_byte_for_byte`; A done `security::rollback_now_restores_and_a_later_confirm_is_too_late`, `a_confirm_after_the_helpers_deadline_rolls_back_and_says_too_late` |
| E58 | confirm and timer fire together | A | exactly one transition; one resolution | M3 | A done `security::confirm_and_deadline_racing_resolve_exactly_once` |
| E59 | resolution re-sent until `FirewallResolvedAck`; duplicate resolution after final row | A,H | finalized once; ack sent both times | M3 | A done `security::losing_the_hub_rolls_back_at_once_and_the_resolution_waits_for_an_ack`; H done `phase3::a_firewall_change_is_202_pending_until_its_resolution_and_acked` |
| E60 | agent disconnects while a change is pending | H | change row stays pending (not failed "agent disconnected") | M3 | H done `phase3::a_firewall_change_is_202_pending_until_its_resolution_and_acked` |
| E61 | late UI subscriber gets the countdown with rewritten `remaining_ms` | H,U | bar shows the right remaining time | M3/M4 | H done (same test, rewritten `remaining_ms`); U done `FirewallCountdown.test.tsx` (late subscriber, snapping to re-sends), `App.countdown.test.tsx` |
| E62 | `pending` verdict without `FirewallPending` report | H | failed "invalid pending verdict" (unchanged) | M3 | H done `phase3::a_pending_verdict_without_the_countdown_report_is_invalid` |
| E63 | security action to a protocol-2 agent | H | failed "agent too old", nothing dispatched | M1 | done in hub gating (`request.min_protocol()`); H done `phase3::an_old_agent_gets_no_security_actions_and_no_security_topic` |
| E64 | `SetStream Security` to a protocol-2 agent (also on reconnect) | H | never sent | M1 | wired (`topic.min_protocol()`); H done (same test) |
| E65 | helper missing / sudo refuses (no JSON, exit 1) / helper not root / timeout / garbage | A | Unavailable / Restricted / Restricted / Restricted / Restricted | M3 | A done `agent_runner::sudo_refusals_map_to_restricted_and_unavailable`, `agent_runner::direct_mode_runs_the_real_helper`, `security::probe_states_map_privilege_and_failures` |
| E66 | test config honoured unprivileged; refused as root (simulate euid via injectable check) ; root path `/`, relative, `..`, symlink, other owner; tool not executable | S | invalid with reason | M2 | S done `wire::test_config_paths_are_validated`, `units::test_overrides_are_refused_when_running_as_root` |
| E67 | helper request > 64 KiB, unknown field, `v: 2`, unknown op | P,S | invalid | M1/M2 | P done; S done `wire::hostile_requests_are_invalid` |
| E68 | sudoers file drift (path, `""`, no wildcard) | S | test fails on drift | M2 | S done `sudoers::sudoers_allows_exactly_the_helper_with_no_arguments` |
| E69 | helper env: `env_clear`, fixed PATH, `LC_ALL=C`; never `PATH` lookup | S | pinned (fake tool records env) | M2 | S done `wire::tools_run_with_a_cleared_environment_and_fixed_path` |
| E70 | Exposure: loopback / tailnet / private / unknown fw / no fw / default deny / allow anywhere / deny first / first-match order / tailnet-only allow / tailscale0 allow / private+tailnet / public partial / allow then deny / range / udp vs tcp / v6-only rule on v4 bind / `::` dual stack / `lo` rule ignored / unparsed rules / unparsable bind | P | per table | M1 | done `exposure::exposure_table` (36 rows) |
| E71 | Exposure: Docker on `127.0.0.1` / tailnet / wildcard with UFW (blocked → "would not", allowed → "anyway") / unknown fw / no fw / nftables backend | P | LOCALHOST / TAILNET / DOCKER_BYPASSES_UFW ×2 / INTERNET (uncertain) / INTERNET / DOCKER_BYPASSES_UFW | M1 | done (same table) |
| E72 | Exposure: two chains, drop in one wins; rule ids | P | least exposed chain decides | M1 | done `a_drop_in_any_chain_wins`, `rule_ids_name_the_deciding_rules` |
| E73 | docker-proxy listener folded into the container; Docker's `0.0.0.0` + `::` rows fold | P | one entry | M1 | done `docker_proxy_and_dual_stack_rows_fold_into_one_container_entry` |
| E74 | > 2000 listeners | P | capped, count reported | M1 | done `effective_exposure_sorts_and_caps` |
| E75 | capabilities without `sec_helper` (Phase 1/2 JSON) | P | decodes, reads Unavailable, re-encodes identically | M1 | done `missing_sec_helper_reads_unavailable`, `phase2_agents_frames_still_decode` |
| E76 | `ExecuteAction` wire shape unchanged; `ExecuteSecurityAction` requires `protected_ips` | P | pinned | M1 | done `security_actions_travel_with_protected_ips`, existing `wire_shape_is_stable` |
| E77 | UI: no-firewall banner; unknown-firewall banner with sudoers hint | U | shown | M4 | done `SecurityTab.test.tsx` (red alarm role=alert only when the firewall was read; helper banner with the sudoers hint; Docker bypass warning); live: showcase |
| E78 | UI: countdown drains from `remaining_ms` with fake timers, re-sync snaps, closes on resolution, visible on every tab, phone layout | U | as stated | M4 | done `FirewallCountdown.test.tsx`, `App.countdown.test.tsx` (every tab, fleet chip, Confirm/Rollback, 202, resolution, hub silence, audit reconciliation); live: confirm, auto-rollback, Rollback now, hub SIGSTOP at 1500x950 and 390x844 |
| E79 | UI: Delete disabled on foreign/protected rules with the reason; Add form explains a refusal before submit | U | as stated | M4 | done `SecurityTab.test.tsx`, `lib/security.test.ts` (guards); live: deny 22/tcp refused before submit |
| E80 | UI: exposure badges per class, uncertain marker, PID deep-link, Docker tab bypass badge | U | as stated | M4 | done `SecurityTab.test.tsx`, `App.phase3.test.tsx` (PID and container deep-links), `DockerTab.test.tsx` (bypasses UFW badge) |
| E81 | UI: audit drawer `rolled_back` badge and firewall resolution text | U | as stated | M4 | done `AuditLogDrawer.test.tsx` (ROLLED_BACK + resolution in plain words + pending report), `ActionConfirmModal.test.tsx` (outcome report) |
| E82 | showcase: every pillar (section 10) | D | all checks pass | M5 | D done `demo.sh --showcase --check` (17 security checks) + `crabeye-sim` `tests/security.rs` (4); plain `--check` adds the local Security check |
| E83 | `describeTarget` for every Phase 3 kind | U | wording pinned | M1 | done `format.test.ts` |
| E84 | (round 1, P3-B1) apply outlives the helper timeout: record adopted (timer, Rollback now), resolution reported, no trace = nothing applied, unreadable = unknown and blocks; unmanaged record adopted on a snapshot | A | as stated | fix-r1 | A `security::an_apply_that_outlives_the_helper_timeout_is_adopted_from_the_helpers_record`, `an_adopted_change_still_rolls_back_at_its_deadline`, `an_apply_the_helper_never_recorded_is_a_plain_failure_and_one_it_resolved_reports_that`, `an_outcome_that_cannot_be_read_blocks_changes_until_a_snapshot_reconciles_it`, `a_pending_record_the_agent_does_not_know_is_adopted_and_rolls_back` |
| E85 | (P3-B2) restore with a read-only parent dir; unchanged files untouched; default policy checked after restore | S | restored in place / no write / failed | fix-r1 | S `firewall::restore_works_when_the_parent_directory_is_not_writable`, `a_rollback_writes_only_the_files_that_changed`, `a_restore_that_does_not_bring_the_default_policy_back_fails` |
| E86 | (P3-B3) shipped units: optional sandbox paths with `-`; README creates the state dir first | S | lint passes | fix-r1 | S `sudoers::shipped_units_never_fail_on_a_missing_optional_path`, `the_readme_creates_the_root_owned_state_directory_before_the_drop_in` |
| E87 | (P3-B4) nft preamble keeps ND/RA, MLD, ICMP errors, DHCP/DHCPv6; UFW never writes before*.rules | S | lines before user rules; files identical | fix-r1 | S `firewall::the_managed_table_keeps_neighbour_discovery_icmp_errors_and_dhcp_replies`, `ufw_changes_never_touch_before_rules` |
| E88 | (P3-M1, G2-L1, G2-L3) hub waits 70 s; a resolution replaces timeout / sweep / rollback_failed, never a denial; countdown cache expires | H | as stated | fix-r1 | H `phase3::a_resolution_replaces_a_hub_timeout_and_a_failed_rollback_but_never_a_real_verdict`, `the_hub_waits_longer_for_a_firewall_action_than_the_agent_can_take`, `the_startup_sweep_leaves_live_firewall_changes_to_their_resolution`, `broker::a_firewall_countdown_whose_resolution_was_lost_expires`; A `security::a_resolution_the_helper_made_on_its_own_reaches_the_hub` |
| E89 | (P3-M2) SSH ports from ListenAddress, ssh.socket ListenStream, agent `/proc` (add-only) | S,A | denied on every such port; preamble lists them | fix-r1 | S `firewall::ssh_ports_include_listenaddress_ports_and_ssh_socket`, `the_agent_may_add_ssh_ports_but_never_remove_any`; A `security::the_agents_own_ssh_ports_travel_with_the_apply` |
| E90 | (P3-M3) every crash point of apply (7) and rollback (3); unreadable record; lost snapshot file; world-writable state dir | S | restored by the next run / fail closed | fix-r1 | S `firewall::every_crash_point_of_an_apply_ends_restored_by_the_next_run`, `every_crash_point_of_a_rollback_ends_restored_by_the_next_run`, `an_unreadable_pending_record_is_pending_and_rolled_back_from_its_snapshot`, `a_lost_snapshot_file_is_never_taken_for_a_file_that_did_not_exist`, `a_state_directory_others_can_write_is_refused` |
| E91 | (P3-M4) helper deadline, hung tool killed, apply needs restore time, 1 call per jail, settings on request + agent cache, no orphan helper | S,A | as stated | fix-r1 | S `fail2ban::a_snapshot_costs_one_call_per_jail_and_settings_only_on_request`, `the_helper_answers_within_its_own_deadline_and_kills_a_hung_tool`, `firewall::an_apply_never_starts_changing_without_time_left_to_restore`, `agent_runner::a_helper_past_the_agents_timeout_is_terminated_with_its_tool_and_reaped`; A `security::jail_settings_are_cached_a_few_jails_per_snapshot_and_refreshed_after_whitelist_changes` |
| E92 | (P3-M5, G2-L6) default deny: SSH from both families, tailscale0 TCP+UDP both families | P,U | refused with the missing family / protocol | fix-r1 | P `firewall::default_deny_needs_ssh_from_both_families_and_tailscale_tcp_and_udp`; U `lib/security.test.ts` |
| E93 | (P3-M6 + UI lows) phone banned list across the card, Unban unwrapped; Confirm dialog after the change ended; ban field clears; port placeholder | U | as stated; live 390/360 | fix-r1 | U `layout.test.ts`, `App.countdown.test.tsx`, `SecurityTab.test.tsx`; live `/mnt/project-files/crabeye-qa/pr-p3/fix-r1/m6-report.txt` |

## 14. Decisions taken here (to record in the Phase 3 ADR, M5)

- D1 Separate `ExecuteSecurityAction` frame (instead of a new optional field on `ExecuteAction`):
  the Phase 1/2 wire shape stays byte-identical, `protected_ips` is required where it matters, and an
  old agent can never receive a security action by mistake.
- D2 Sixth exposure class `PRIVATE_NETWORK_ONLY` (on top of the spec's five): a socket bound to a
  private address, or a port the firewall opens only to private sources, is neither internet-reachable
  nor tailnet-only; folding it into either would mislead.
- D3 `DOCKER_BYPASSES_UFW` also for the nftables backend (Docker's FORWARD path skips any input-hook
  chain); the reason text names the backend. It is reported whenever a firewall is active, whether or
  not the firewall would have blocked the port (the reason says which).
- D4 Tailscale's IPv6 range `fd7a:115c:a1e0::/48` is protected and counts as tailnet.
- D5 SSH denies are refused regardless of source (strict reading of "never deny SSH"); a single
  attacker address goes through a Fail2ban ban instead.
- D6 The dead-man timer lives in the agent; the helper persists snapshot + pending record before any
  change, so restart and helper death are recoverable; an optional root sweeper timer covers an agent
  that never comes back. Losing the hub rolls back immediately.
- D7 The apply verdict is `pending` + `ActionReport::FirewallPending` (HTTP 202); the change row is
  finalized by `FirewallResolved`, acknowledged by the hub, idempotent.
- D8 Fail2ban SQLite opened `mode=ro` + `query_only`, not `immutable` (live database).
- D9 Whitelist via `%(known/ignoreip)s` in a managed `jail.d` file (never clobbers the user's
  `ignoreip`), live-applied with `addignoreip`/`delignoreip`; no `reload`.
- D10 UFW deny/reject rules are prepended (`ufw prepend`) so they take effect; allows append.
- D11 Helper test overrides only via a config file named in an env var, honoured only when not root.
- D12 `sec_helper` capability is `Option<ModuleState>` (absent = Unavailable) to keep old rows identical.
- D13 Confirm timeout configurable on the agent (10 s to 300 s, default 60 s) so the showcase can
  demonstrate a rollback quickly; the pending frame carries `timeout_ms` so the UI bar scales.

## 15. Open questions (with the recommended answer, so the build proceeds)

- Q1 Seed the managed whitelist with the tailnet ranges and the hub on first write? **Recommended:
  no** silent seeding (it changes Fail2ban policy beyond the request); the UI offers a one-click
  "Whitelist the tailnet (100.64.0.0/10, fd7a:115c:a1e0::/48)" button when they are missing.
- Q2 Roll back immediately on hub loss, or wait out the deadline? **Recommended: immediately**
  (section 4); revisit if hub restarts during maintenance become a nuisance.
- Q3 `X-Forwarded-For` behind a reverse proxy for the operator address? **Recommended: ignore** in the
  MVP (the hub is reached directly over Tailscale); add `trusted_proxies` later.
- Q4 Should the Docker bypass be fixable from the UI (a `DOCKER-USER` rule)? **Recommended: not in
  Phase 3**; the row explains the fix (bind to `127.0.0.1` or the tailnet IP, or a `DOCKER-USER`
  rule) and links nothing that mutates iptables.
- Q5 Ship the sweeper timer enabled by default in the deploy docs? **Recommended: yes, documented as
  recommended** (`systemctl enable --now crabeye-sec-sweep.timer`), still never installed by Crabeye.
