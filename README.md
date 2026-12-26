# Crabeye

**Tailscale-native visual command center for multi-machine Linux fleets.**

Manage processes, per-process Linux permissions & network exposure, systemd services, Docker containers, Fail2ban/firewall posture, and storage across your VPS and 24/7 home servers from one fast interface — without scattered SSH terminals.

## Architecture

- **Native Rust Agents (`crates/crabeye-agent`)**: Tiny (~5–10 MB RAM) per-node daemon reading Linux kernel interfaces directly (`/proc`, `/sys`, D-Bus, Docker Unix socket) — zero `bash -c` spawning. Dials **OUT** over Tailscale to the Hub via persistent WebSocket.
- **24/7 Rust Hub (`crates/crabeye-hub`)**: Runs on the home server (`agent-hub`), maintains live agent streams, refcounted on-demand process subscriptions, SHA-256 hashed per-node & UI tokens, WAL SQLite vitals history, and an immutable `audit_log`. Also serves the static React UI over HTTP for any Tailnet browser.
- **Shared Protocol & Risk Classifier (`crates/crabeye-proto`)**: Single source of truth for wire frames, Linux capability bitmask decoding (`CapEff`/`CapPrm`), IPv4/IPv6 network exposure classification, 6-tier `RiskTier`, and `ts-rs` TypeScript bindings.
- **One UI Everywhere (`apps/ui`)**: React + TypeScript + Tailwind packaged with Tauri v2 for desktop (Linux/macOS/Windows) and mobile (Android/iOS), plus Hub static HTTP serving.

## Product Roadmap

| Phase | Scope | Status |
|---|---|---|
| **Phase 1** | Fleet Core (Hub + outbound Agents + SQLite + Auth) · Host Vitals · Process & Linux Permissions/Exposure Inspector · Guarded `SignalProcess` + Audit Log · React/Tauri v2 UI + Working Demo | Implemented on `feat/phase1-epic-2` (Epic #2), pending review |
| **Phase 2** | Systemd Services (D-Bus via `zbus`) & Docker Containers/Compose (Unix socket via `bollard`) + live logs & controls | Seam reserved (`NodeCapabilities`) |
| **Phase 3** | Security Posture: Fail2ban jails, banned/whitelisted IPs, unban/whitelist actions, UFW/nftables rules | Seam reserved |
| **Phase 4** | Storage & Disks: `/proc/mounts`, `statvfs`, `/sys/block` I/O, SMART health (`smartctl --json`) | Seam reserved |

## Security & Runtime Invariants

1. **No shell construction**: Never invoke `sh -c` or `bash -c`. Use direct OS APIs (`/proc`, D-Bus, Unix sockets) or strict `Command::new(...).arg(...)` with validated typed arguments.
2. **Least-privilege agent**: Runs as `crabeye` user with narrow systemd `AmbientCapabilities` (`CAP_DAC_READ_SEARCH`, `CAP_SYS_PTRACE`, optional `CAP_KILL`). Local dev/CI runs unprivileged with graceful `SocketVisibility::Restricted` fallback on `EACCES`.
3. **Defense-in-depth auth**: Tailscale WireGuard + revocable hashed per-node enrollment tokens + UI Bearer tokens.
4. **Server-side action guardrails**: Every `SignalProcess` verifies `pid > 1`, non-kernel-thread, protected daemon blocklist (`systemd`, `init`, `tailscaled`, `sshd`, `crabeye-agent`, `crabeye-hub`), and exact `(pid, start_time_ticks)` match before signaling. Hub writes `audit_log(pending)` before dispatch.

## Key Design & Handoff Artifacts

- Resume point: [`docs/agent-context/STATUS.md`](docs/agent-context/STATUS.md)
- Architecture Decision Record (D1–D8): [`docs/agent-context/decisions/2026-12-25-architecture-and-phase1.md`](docs/agent-context/decisions/2026-12-25-architecture-and-phase1.md)
- Phase 1 TDD Implementation Plan (M1–M5): [`docs/agent-context/plans/2026-12-25-phase1-implementation-plan.md`](docs/agent-context/plans/2026-12-25-phase1-implementation-plan.md)
- Phase 1 Working Demo Spec: [`docs/agent-context/plans/2026-12-25-phase1-working-demo-spec.md`](docs/agent-context/plans/2026-12-25-phase1-working-demo-spec.md)
- Interactive HLD/LLD Blueprint (open in browser): [`docs/agent-context/plans/crabeye-design.html`](docs/agent-context/plans/crabeye-design.html)
- Interactive UI Prototype Target (open in browser): [`docs/agent-context/plans/crabeye-ui-prototype.html`](docs/agent-context/plans/crabeye-ui-prototype.html)

## Run the Working Demo

```bash
scripts/demo.sh           # build, boot hub + agent + a disposable `sleep 300`, print URL/token/PID; Ctrl-C cleans up
scripts/demo.sh --check   # same, then run the automated end-to-end checks and exit
scripts/demo.sh --showcase           # also register a simulated VPS node (systemd + Docker + logs, no sudo)
scripts/demo.sh --showcase --check   # showcase, then every check plus the showcase checks
```

`--showcase` adds `vps-showcase`: a second, real `crabeye-agent` pointed at `crabeye-sim` (private D-Bus buses with a simulated systemd, a simulated Docker Engine socket and a journalctl stand-in), so the Services and Docker tabs have data on hosts without systemd or Docker. See [`docs/guides/showcase.md`](docs/guides/showcase.md).

Runs unprivileged from a `mktemp -d` (SQLite DB, tokens, 0600 agent config). Open the printed `http://127.0.0.1:7474/#token=…` link, stop the `sleep 300` target from the confirmation modal, and check the Audit Log drawer.

## Verify Loop

```bash
# Rust workspace
cargo check --workspace && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace

# React / TypeScript UI
cd apps/ui && pnpm exec tsc --noEmit && pnpm test && pnpm build
```
