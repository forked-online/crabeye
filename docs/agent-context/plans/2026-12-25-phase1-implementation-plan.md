# Phase 1 Implementation Plan: Crabeye Fleet Core + Process & Permissions Inspector

- **Date**: 2026-12-25
- **Decision record**: [2026-12-25-architecture-and-phase1.md](../decisions/2026-12-25-architecture-and-phase1.md)
- **Target**: Resumable handoff plan — any engineer/agent can pick this up from this file alone and execute via strict TDD (Red → Green → Refactor).
- **Branch policy**: Never commit to `main`/`master` directly. Work on a feature branch (e.g. `feature/phase1-fleet-core`), open PR, keep history clean.

---

## 1. Prerequisites & Environment Quirks

1. **Rust toolchain**: `rustup` on `agent-hub` currently has `1.100.1-x86_64-unknown-linux-gnu` installed with **no default set**. Pin the toolchain at repo root via `rust-toolchain.toml` (channel `"1.100.1"` or `"stable"` once confirmed) so `cargo` works reliably in every worktree.
2. **Git branch mismatch**: Initial local branch is `master`, remote tracks `origin/main` at `8270ee8`. Branch off `origin/main` (`git checkout -b feature/phase1-fleet-core origin/main`).
3. **Never `sudo` on `agent-hub`**: All unit/integration tests MUST run unprivileged and verify the graceful `Restricted` fallback when `/proc/<pid>/fd` returns `EACCES`.
4. **Verify loop**:
   - Rust: `cargo check --workspace && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`
   - UI (TS): `cd apps/ui && pnpm exec tsc --noEmit && pnpm test`

---

## 2. Target Repository Layout

```text
crabeye/
├── Cargo.toml                     # Workspace root (resolver = "2")
├── rust-toolchain.toml            # Pins rustc toolchain
├── crates/
│   ├── crabeye-proto/             # Shared domain models, wire frames, risk classifier, ts-rs exports
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── vitals.rs          # HostInfo, HostVitals
│   │       ├── process.rs         # ProcessInfo, LinuxCap, SeccompMode, Exposure, RiskTier, SocketVisibility
│   │       ├── protocol.rs        # AgentMessage, HubMessage, UiEvent, ActionRequest, ActionResult
│   │       └── capabilities.rs    # NodeCapabilities (extension seam for Phases 2-4)
│   ├── crabeye-agent/             # Native Linux collector + action runner + outbound WS client
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── main.rs            # CLI: crabeye-agent --hub-url ... --token-file ...
│   │       ├── procfs/
│   │       │   ├── mod.rs         # Trait-abstracted ProcFs reader (testable with fixture dirs!)
│   │       │   ├── vitals.rs      # /proc/stat, /proc/meminfo, /proc/loadavg, /proc/uptime, /etc/os-release
│   │       │   ├── process.rs     # /proc/<pid>/stat, status, cmdline, cgroup, CapEff/CapPrm bitmask decoder
│   │       │   ├── sockets.rs     # /proc/net/{tcp,tcp6,udp,udp6} + /proc/<pid>/fd inode mapper
│   │       │   └── users.rs       # /etc/passwd + /etc/group cached UID/GID resolver
│   │       ├── actions/
│   │       │   ├── mod.rs         # ActionHandler trait (seam for Phases 2-4)
│   │       │   └── signal.rs      # SignalProcess + PID-reuse & protected-daemon guardrails
│   │       ├── ws_client.rs       # Outbound WS with auth header, heartbeat, backoff reconnect, on-demand stream
│   │       └── config.rs          # TOML config + 0600 permission check warning
│   └── crabeye-hub/               # Axum API + WS broker + SQLite + static UI server + CLI
│       └── src/
│           ├── lib.rs
│           ├── main.rs            # CLI: crabeye-hub serve | token create/list/revoke | ui-token create
│           ├── db/
│           │   ├── mod.rs         # rusqlite (bundled) + schema migrations + WAL mode
│           │   ├── nodes.rs       # Node registry + token hash verification (SHA-256 + constant-time eq)
│           │   ├── vitals.rs      # Time-series vitals insert + query + retention prune
│           │   └── audit.rs       # AuditLog create (pending) + finalize (succeeded/denied/failed)
│           ├── broker.rs          # Connected agents map, live UI subscribers, on-demand SubscribeNode refcount
│           ├── api/
│           │   ├── mod.rs         # Axum router + Bearer auth middleware + optional ServeDir for React dist/
│           │   ├── agent_ws.rs    # /ws/agent endpoint (max frame 4 MiB, token auth, heartbeat timeout)
│           │   ├── ui_ws.rs       # /ws/ui endpoint (live fleet vitals + subscribed node process stream)
│           │   └── rest.rs        # GET /api/nodes, GET /api/nodes/:id/vitals, POST /api/nodes/:id/actions, GET /api/audit
│           └── config.rs
├── apps/
│   └── ui/                        # React + TypeScript + Vite + Tailwind + Tauri v2
│       ├── package.json
│       ├── src/
│       │   ├── types/generated/   # Auto-generated from crabeye-proto via ts-rs
│       │   ├── api/               # REST + WebSocket client (configurable Hub URL + Bearer token)
│       │   ├── components/
│       │   │   ├── FleetOverview.tsx
│       │   │   ├── NodeDetail.tsx
│       │   │   ├── ProcessPermissionsTable.tsx   # Risk badges, Caps chips, Exposure badges, filter/search
│       │   │   ├── ActionConfirmModal.tsx        # Explicit PID/user/cmd/node confirmation
│       │   │   └── AuditLogDrawer.tsx
│       │   └── App.tsx
│       └── src-tauri/             # Tauri v2 shell (desktop + mobile-ready config)
└── deploy/
    └── systemd/
        ├── crabeye-agent.service  # Least-privilege user=crabeye + AmbientCapabilities
        └── crabeye-hub.service    # Runs on agent-hub, bound to Tailscale IP
```

---

## 3. Core Data Contracts & Security Specs

### 3.1 Process Security & Exposure Model (`crabeye-proto`)
Each `ProcessInfo` includes:
- Identity: `pid: u32`, `ppid: u32`, `start_time_ticks: u64`, `name: String`, `cmdline: Vec<String>`, `state: char`
- Ownership: `ruid: u32`, `euid: u32`, `rgid: u32`, `egid: u32`, `user: String`, `group: String`, `cgroup_owner: CgroupOwner` (`Systemd(String) | Docker(String) | UserSession | Other(String)`)
- Resources: `cpu_percent: f32`, `rss_bytes: u64`, `threads: u32`
- Permissions & Sandbox:
  - `cap_eff_mask: u64`, `cap_prm_mask: u64`
  - `cap_eff: Vec<String>` (decoded Linux capability names, e.g. `CAP_NET_ADMIN`, `CAP_SYS_ADMIN`)
  - `no_new_privs: bool`
  - `seccomp: SeccompMode` (`Disabled | Strict | Filter | Unknown`)
- Network Exposure:
  - `socket_visibility: SocketVisibility` (`Full | Restricted`)
  - `listening_ports: Vec<ListeningPort>` (`proto: Tcp|Udp`, `bind_addr: String`, `port: u16`, `exposure: Exposure`)
  - `Exposure` classification:
    - `127.0.0.0/8`, `::1` → `Loopback`
    - `100.64.0.0/10` (RFC 6598 / Tailscale CGNAT) → `Tailscale`
    - `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`, `fe80::/10` → `PrivateLan`
    - `0.0.0.0`, `::`, or public routable IP → `Public`
- Derived `RiskTier` (single pure function in `crabeye-proto`):
  1. `PublicRoot`: `euid == 0` AND any `listening_ports` has `exposure == Public`
  2. `Root`: `euid == 0`
  3. `ElevatedCaps`: non-root AND `cap_eff` contains any high-privilege cap (`CAP_SYS_ADMIN`, `CAP_NET_ADMIN`, `CAP_SYS_PTRACE`, `CAP_DAC_OVERRIDE`, `CAP_DAC_READ_SEARCH`, `CAP_SETUID`, `CAP_SETGID`, `CAP_SYS_RAWIO`, `CAP_SYS_MODULE`, `CAP_BPF`)
  4. `PublicNonRoot`: non-root AND any `listening_ports` has `exposure == Public`
  5. `Sandboxed`: `no_new_privs == true` AND `seccomp != Disabled`
  6. `Standard`: everything else

### 3.2 WebSocket Wire Protocol (`crabeye-proto`)
- **Limits**: Max WS frame size = `4 * 1024 * 1024` bytes (4 MiB). Heartbeat every 10s; Hub marks node offline after 30s without frame.
- **Agent → Hub (`AgentMessage`)**:
  - `Hello { agent_version, host_info, capabilities: NodeCapabilities }`
  - `Heartbeat { ts_unix_ms }`
  - `Vitals(HostVitals)`
  - `ProcessSnapshot { ts_unix_ms, socket_visibility, processes: Vec<ProcessInfo> }`
  - `ActionResult { action_id: String, status: ActionStatus, message: String, finished_at_ms: i64 }`
- **Hub → Agent (`HubMessage`)**:
  - `Welcome { node_id: String, vitals_interval_ms: u64 }`
  - `SetProcessStream { enabled: bool, interval_ms: u64 }` (refcounted on Hub: enabled only while ≥1 UI subscriber watches that node!)
  - `ExecuteAction { action_id: String, request: ActionRequest }`

### 3.3 SQLite Schema (`crabeye-hub`, WAL mode)
1. `nodes (id TEXT PK, name TEXT UNIQUE NOT NULL, token_hash BLOB NOT NULL, revoked_at INTEGER, os_name TEXT, kernel TEXT, arch TEXT, tailscale_ip TEXT, capabilities_json TEXT, last_seen_ms INTEGER, online INTEGER NOT NULL DEFAULT 0)`
2. `ui_tokens (id TEXT PK, label TEXT NOT NULL, token_hash BLOB NOT NULL, created_at_ms INTEGER NOT NULL, revoked_at_ms INTEGER)`
3. `vitals_samples (node_id TEXT NOT NULL, ts_ms INTEGER NOT NULL, cpu_pct REAL NOT NULL, load_1m REAL NOT NULL, mem_used_bytes INTEGER NOT NULL, mem_total_bytes INTEGER NOT NULL, swap_used_bytes INTEGER NOT NULL, uptime_secs INTEGER NOT NULL, PRIMARY KEY (node_id, ts_ms))`
4. `audit_log (id TEXT PK, created_at_ms INTEGER NOT NULL, finished_at_ms INTEGER, actor TEXT NOT NULL, node_id TEXT NOT NULL, action_type TEXT NOT NULL, target_json TEXT NOT NULL, reason TEXT NOT NULL, status TEXT NOT NULL, result_message TEXT)`

### 3.4 Agent Action Guardrails (`SignalProcess`)
Hard-enforced in `crabeye-agent/src/actions/signal.rs` BEFORE invoking `kill`:
1. Reject `pid <= 1`.
2. Reject `pid == std::process::id()` and `pid == parent_pid` (when parent is service manager / supervisor).
3. Re-read `/proc/<pid>/stat` and `/proc/<pid>/status`:
   - Reject if process not found (`ESRCH`).
   - Reject if `stat.start_time_ticks != req.start_time_ticks` (PID reuse protection!).
   - Reject kernel threads (empty `/proc/<pid>/cmdline` AND no `VmSize:` line in `/proc/<pid>/status`).
   - Reject protected comm names: `["systemd", "init", "tailscaled", "sshd", "crabeye-agent", "crabeye-hub"]`.
4. Send `SIGTERM` or `SIGKILL` via safe libc/nix wrapper; translate `EPERM` cleanly to `ActionStatus::Denied`.

---

## 4. TDD Implementation Milestones (Red → Green → Refactor)

Every milestone MUST start with failing tests verifying the contract before writing production code.

### Milestone 1 — Workspace & `crabeye-proto` (Pure Domain & Risk Engine)
- **Red tests**:
  - `RiskTier` classification across all 6 tiers (PublicRoot, Root, ElevatedCaps, PublicNonRoot, Sandboxed, Standard).
  - `Exposure` classification for IPv4 & IPv6 (`127.0.0.1`, `::1`, `100.85.184.35`, `100.64.0.1`, `192.168.1.5`, `0.0.0.0`, `::`, `203.0.113.10`).
  - Linux capability bitmask decoder (`0x000001ffffffffff` full root, `1 << 12` = `CAP_NET_ADMIN`, `1 << 21` = `CAP_SYS_ADMIN`, unknown high bits handled safely without panic).
  - Protocol round-trip JSON encode → decode for every `AgentMessage` and `HubMessage` variant.
- **Green**: Implement `crates/crabeye-proto` + `ts-rs` export test generating `apps/ui/src/types/generated/`.

### Milestone 2 — `crabeye-agent` Linux `/proc` Collectors (Fixture-Tested + Live Smoke)
- **Design**: Parameterize `ProcFs` root path (default `/proc`, test fixtures in `tests/fixtures/proc_sample/`) so unit tests are 100% deterministic and never flaky!
- **Red tests**:
  - `/proc/stat` two-sample CPU % delta calculation (including zero-delta edge case, no NaN/div-by-zero).
  - `/proc/meminfo`, `/proc/loadavg`, `/proc/uptime`, `/etc/os-release` parsing (including Omarchy & Ubuntu formats).
  - `/proc/<pid>/stat` parsing when `comm` contains spaces and parentheses (classic Linux bug: `(Web Content)` or `(foo (bar))` — must parse using `rfind(')')`!).
  - `/proc/<pid>/status` parsing (`Uid`, `Gid`, `CapEff`, `CapPrm`, `NoNewPrivs`, `Seccomp`, `VmSize`).
  - `/proc/<pid>/cgroup` parsing (`0::/system.slice/sshd.service` → `Systemd("sshd.service")`, `0::/system.slice/docker-<id>.scope` → `Docker(...)`).
  - `/proc/net/tcp` + `/proc/net/tcp6` hex little-endian IPv4/IPv6 + port decoding, joined with `/proc/<pid>/fd` `socket:[inode]` symlinks.
  - Graceful `EACCES` fallback: unreadable `fd/` directory yields `SocketVisibility::Restricted` with zero errors.
  - Live smoke test on host `/proc`: reads own process (`std::process::id()`) cleanly without elevated privileges.
- **Green**: Implement `crates/crabeye-agent/src/procfs/`.

### Milestone 3 — `crabeye-agent` Safe Action Runner (`SignalProcess`)
- **Red tests**:
  - Rejects `pid == 0`, `pid == 1`, own PID, protected daemon names (`sshd`, `tailscaled`, `systemd`, `crabeye-agent`).
  - Rejects mismatched `start_time_ticks` (PID reuse guard).
  - Rejects kernel-thread fixture (empty cmdline + missing `VmSize`).
  - Integration test: spawn a disposable child process (`sleep 60` via `std::process::Command`), read its real `(pid, start_time_ticks)`, invoke `SignalProcess(SigTerm)`, assert `Succeeded` and verify child exits cleanly!
- **Green**: Implement `crates/crabeye-agent/src/actions/`.

### Milestone 4 — `crabeye-hub` SQLite Store, Auth, WS Broker & REST API
- **Red tests**:
  - SQLite migrations + WAL mode + token hashing (plaintext token never stored; constant-time verification; revoked token rejected).
  - Vitals persistence + time-range query + retention pruning.
  - Audit log lifecycle (`Pending` → `Succeeded` / `Denied` / `Failed`).
  - End-to-end Hub ↔ Agent WebSocket integration test (in-process Axum server on ephemeral port `127.0.0.1:0`):
    1. Agent with invalid token → rejected (`401`).
    2. Agent with valid token → connects, sends `Hello` + `Vitals`, Hub marks node online.
    3. UI subscribes to node → Hub sends `SetProcessStream { enabled: true }` → Agent streams `ProcessSnapshot` → UI receives live snapshot.
    4. UI disconnects → Hub refcount hits 0 → sends `SetProcessStream { enabled: false }`.
    5. UI sends `POST /api/nodes/:id/actions` → Hub writes `audit_log(Pending)` → forwards to Agent → Agent returns `ActionResult` → Hub updates `audit_log(Succeeded)` and returns response.
    6. Oversized frame (> 4 MiB) → connection rejected cleanly.
- **Green**: Implement `crates/crabeye-hub` + `ws_client.rs` in `crabeye-agent`.

### Milestone 5 — React + Tauri v2 Command Center UI (`apps/ui`)
- **Red tests (Vitest + Testing Library)**:
  - `FleetOverview`: renders online/offline nodes, CPU/RAM/load, Tailscale IP, clicks through to node detail.
  - `ProcessPermissionsTable`: filters by search + risk tier (`PublicRoot`, `ElevatedCaps`, `Public`), displays decoded `CAP_*` chips, `Seccomp`/`NoNewPrivs` indicators, color-coded exposure badges, and a clear banner when `socket_visibility == Restricted`.
  - `ActionConfirmModal`: requires explicit confirmation showing PID, command, user, and node; disables kill button on protected processes; displays audit outcome.
  - `AuditLogDrawer`: renders chronological audit entries with status badges.
- **Green**: Build React/Tailwind UI + Tauri v2 shell (`apps/ui/src-tauri`) + wire `crabeye-hub` static file serving for `apps/ui/dist/`.
- **Live E2E verification (required before done-claim)**:
  1. Run `crabeye-hub` + `crabeye-agent` locally on `agent-hub`, open the UI, inspect real live processes/permissions/ports, trigger a real `SIGTERM` on a disposable `sleep` process, verify confirmation + live disappearance + persisted `audit_log` entry!
  2. Deploy/run `crabeye-agent` on `vmi3115148` (Contabo VPS) over Tailscale with the systemd unit (`deploy/systemd/crabeye-agent.service`) and confirm both `agent-hub` and `vmi3115148` appear live side-by-side in the Fleet Overview.

---

## 5. Extension Seams Reserved for Phases 2–4 (Do Not Build Now, Keep Clean)

- `NodeCapabilities` struct already carries `systemd`, `docker`, `fail2ban`, `firewall`, `storage` status slots (`Unavailable` in Phase 1).
- `ActionRequest` is an extensible tagged enum (`SignalProcess { ... }`, future: `SystemdUnit { ... }`, `DockerContainer { ... }`, `Fail2banUnban { ... }`, `Fail2banWhitelist { ... }`).
- `deploy/systemd/crabeye-agent.service` uses least-privilege `User=crabeye` + `AmbientCapabilities=CAP_DAC_READ_SEARCH CAP_SYS_PTRACE CAP_KILL`, with documented comments on which supplementary groups/polkit rules unlock Phases 2–4 (`docker`, `fail2ban`, `disk`).
