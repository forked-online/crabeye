# ADR: Crabeye Architecture, Security Model & Phase 1 Scope

- **Date**: 2026-12-25
- **Status**: Accepted (all decisions confirmed with owner)
- **Scope**: Overall fleet architecture + Phase 1 vertical slice (Processes, Linux Permissions & Host Vitals + safe action pipeline)

## 1. Problem Statement & Product Vision

Manage a personal multi-machine Linux fleet connected over Tailscale (`agent-hub` 24/7 laptop server, `vmi3115148` Contabo VPS, `vixyz` main laptop, `i2405` Android phone) from a single high-performance visual command center instead of scattered terminal sessions.

### Full Product Roadmap (Modular Phases)
- **Phase 1 (v0 — Current Plan)**: Fleet Core + **Host Vitals, Process Tree & Linux Permissions/Exposure Inspector** + end-to-end safe-action & audit-log pipeline (`SIGTERM`/`SIGKILL` with guardrails).
- **Phase 2**: **Systemd Services & Docker Containers/Compose** (D-Bus via `zbus`, Docker Unix socket via `bollard`, live logs, start/stop/restart).
- **Phase 3**: **Security Posture** (Fail2ban jails, banned/whitelisted IPs, unban/whitelist actions; UFW/nftables firewall rules).
- **Phase 4**: **Storage & Disks** (`/proc/mounts`, `statvfs`, `/sys/block`, I/O stats, SMART health via `smartctl --json`).

## 2. Accepted Decisions

| # | Decision | Choice | Why | Rejected Alternatives |
|---|---|---|---|---|
| D1 | **Node telemetry & control engine** | **Native Rust Agent (`crabeye-agent`)** reading OS interfaces directly (`/proc`, `/sys`, D-Bus, Docker Unix socket; strict `argv` exec without shell only when no socket exists) | ~2 ms reads, ~5–10 MB RAM, uniform across Omarchy/Arch and Debian/Ubuntu, live event streaming, zero shell-injection surface | Agentless SSH polling (spawns processes every cycle, breaks across distro CLI output differences, needs broad root SSH shell); Hybrid dual-collector (double maintenance) |
| D2 | **Topology** | **24/7 Rust Hub (`crabeye-hub`) on `agent-hub`** + Agents on every managed node | Always-on SQLite vitals history, audit log, 3 AM alerts, and a single endpoint for Desktop & Mobile clients | Direct App → Agents (no history/alerts when laptop/phone closed; node list sync per client) |
| D3 | **Connection direction** | **Agent dials OUT to Hub** over persistent WebSocket on Tailscale | Auto-registration of new nodes, instant online/offline detection via heartbeat, survives IP/sleep changes, no static IP list in Hub | Hub connects IN to each Agent (requires static node inventory + open listening port per agent) |
| D4 | **UI & Client Stack** | **Tauri v2 + React (TypeScript)** with shared Rust engine (`crabeye-hub` also serves the same static React `dist/` over HTTP) | Single React codebase compiles to Linux/macOS/Windows desktop, Android/iOS mobile, and optional Tailnet browser access; Rust stays the entire backend engine | Pure Rust WASM UI (smaller component ecosystem for rich tables/charts); Desktop-only without mobile path |
| D5 | **Control posture** | **Read-first + safe allowlisted actions** with explicit confirmation modal & Hub audit log | Useful command center from Day 1 without exposing raw shell execution | Strictly read-only (defers proving the action/security boundary); Unrestricted read/write from Day 1 (high blast radius) |
| D6 | **Linux privilege model** | **Least-privilege `crabeye` user + systemd `AmbientCapabilities`** per enabled module (`CAP_DAC_READ_SEARCH`, `CAP_SYS_PTRACE`, optional `CAP_KILL` for Phase 1) + **graceful unprivileged fallback** | Minimizes root attack surface; enables safe unprivileged local dev/CI (returns `Restricted` for inaccessible fields instead of crashing) | Always running as full `root` (broader blast radius than needed for Phase 1) |
| D7 | **Auth inside Tailscale** | **Defense-in-depth**: Tailscale WireGuard transport + **per-node revocable enrollment token** (Agent ↔ Hub, hashed in SQLite) + **UI bearer/session token** (UI ↔ Hub) | Protects against compromised local/Tailnet processes; works seamlessly in local dev, desktop Tauri, and Android Tauri without requiring `tailscale serve` upfront | Tailscale `WhoIs` only (harder in local dev/mobile before `tailscale serve` is configured; single layer of trust) |
| D8 | **Phase 1 action proof** | **Include `SignalProcess` (`SIGTERM` / `SIGKILL`)** with hard Agent-side guardrails + confirmation + Hub SQLite `audit_log` | Validates the full UI → Hub → Audit → Agent → OS action pipeline before wiring Docker/Fail2ban in Phases 2–3 | Defer all actions to Phase 2 (leaves action architecture untested until later) |

## 3. Edge Cases & Mandatory Invariants

1. **PID-Reuse Race Protection**: Processes are always targeted by `(pid, start_time_ticks)` from `/proc/<pid>/stat` field 22. Right before sending a signal, the agent re-reads `/proc/<pid>/stat` and aborts if `start_time_ticks` does not match.
2. **Remote-Lockout Guardrails (Agent-Enforced)**: `SignalProcess` MUST reject:
   - `pid <= 1`
   - Kernel threads (empty `/proc/<pid>/cmdline` and no `VmSize` in `/proc/<pid>/status`)
   - `crabeye-agent` own PID (`std::process::id()`) and parent PID if supervised
   - Protected remote-access daemons by default: `systemd`, `init`, `tailscaled`, `sshd`, `crabeye-agent`, `crabeye-hub` (prevents locking the owner out of a remote VPS).
3. **Graceful Unprivileged Fallback**: When `/proc/<pid>/fd` returns `EACCES` (local dev/tests without `CAP_DAC_READ_SEARCH`), the agent succeeds and marks `socket_visibility = Restricted` instead of failing collection.
4. **On-Demand Process Streaming**: Vitals stream continuously every 2s (persisted every 10s, downsampled). Heavy process + permission snapshots (~200–500 rows/node) only stream when at least one UI client is subscribed to that node (`SubscribeNode`), avoiding idle CPU/network waste.
5. **SQLite Storage Guard**: Only node inventory, hashed tokens, downsampled host vitals, and audit logs are written to SQLite. Process snapshots stay ephemeral in memory.
6. **Hostile-Input & Frame Bounds**: Enforce WebSocket max message size (e.g. 4 MiB), reject unknown/oversized frames, validate all numeric conversions via `try_into()` (no unchecked `as usize`/`as u32`), never construct shell strings (`sh -c`).
7. **Capability Discovery Seam (Phases 2–4)**: On WebSocket handshake, the agent advertises `NodeCapabilities { processes, systemd, docker, fail2ban, firewall, storage }` with `Available | Restricted | Unavailable`. Nodes missing Docker or Fail2ban degrade cleanly in the UI.

## 4. Verified Environment Facts & Unverified Items

### Verified (this session on `agent-hub`, 2026-12-25)
- Host OS: Omarchy Linux (`7.2.5-3-omarchy`, `x86_64`).
- Repo: `/home/vixyz/orca/projects/crabeye`, clean initial commit `8270ee8`, local branch `master`, remote `origin = https://github.com/forked-online/crabeye.git` (`origin/main`).
- Toolchains installed: `rustup` with `1.100.1-x86_64-unknown-linux-gnu` (**no default toolchain configured yet** — needs `rust-toolchain.toml` or `rustup default`), `node v26.8.2`, `pnpm 10.34.3`, `tailscale 1.102.3`, Android SDK (`sqlite3 3.50.6`).
- Tailscale fleet observed via `tailscale status`:
  - `agent-hub` (`100.85.184.35`, linux)
  - `vmi3115148` (`100.95.157.52`, linux — Contabo VPS)
  - `vixyz` (`100.73.67.98`, linux — laptop)
  - `i2405` (`100.116.137.21`, android — phone)

### Unverified / Open Before Production Rollout
- **VPS (`vmi3115148`) distro/kernel/glibc version**: Unverified (needed when cross-compiling or building static/musl release binaries for `crabeye-agent` on the VPS).
- **Tauri Linux system deps on `agent-hub` / `vixyz`** (`webkit2gtk-4.1`, `libappindicator`, etc.): Unverified — check before running `pnpm tauri dev`.
- **Android NDK / Rust Android targets** (`aarch64-linux-android`): Unverified — only needed when building the Tauri mobile APK.
