# Status

## Now
- Foundation baseline built on branch `chore/phase1-foundation` (branched from `origin/main` at `8270ee8`):
  - Root context & agent instructions: `README.md`, `AGENTS.md`, `CLAUDE.md` (symlink → `AGENTS.md`), `rust-toolchain.toml` (`1.100.1`), `.gitignore`, and `deploy/systemd/` least-privilege unit templates.
  - Compiling Rust workspace (`crates/crabeye-proto`, `crates/crabeye-agent`, `crates/crabeye-hub`) passing `cargo check`, `cargo clippy -- -D warnings`, and `cargo test`.
  - Compiling React/TypeScript/Tailwind/Vitest UI starter (`apps/ui`) passing `tsc --noEmit`, `pnpm test`, and `pnpm build`.
  - Complete handoff package in `docs/agent-context/`:
    - Architecture decisions: [decisions/2026-12-25-architecture-and-phase1.md](decisions/2026-12-25-architecture-and-phase1.md)
    - Phase 1 TDD plan (M1–M5): [plans/2026-12-25-phase1-implementation-plan.md](plans/2026-12-25-phase1-implementation-plan.md)
    - Working Demo acceptance spec: [plans/2026-12-25-phase1-working-demo-spec.md](plans/2026-12-25-phase1-working-demo-spec.md)
    - Interactive HLD/LLD Blueprint: [plans/crabeye-design.html](plans/crabeye-design.html)
    - Interactive UI Target Prototype: [plans/crabeye-ui-prototype.html](plans/crabeye-ui-prototype.html)

## Next
- Merge foundation PR (`chore/phase1-foundation` → `main`), then hand the Phase 1 GitHub Epic & child issues (M1–M5) to Claude Duet for autonomous TDD implementation + working demo (`scripts/demo.sh`).

## Open questions
- VPS (`vmi3115148`) distro/glibc version needs verification before cross-building release binaries for the VPS agent in Milestone 5.
- Tauri Linux & Android native deps (`webkit2gtk`, Android NDK, `aarch64-linux-android`) need verification before Milestone 5 packaging.

## Ledger (append-only)
- 2026-12-25: agent-context set up. Locked full architecture (Tauri v2 React + 24/7 Rust Hub on `agent-hub` + Native Rust Agents dialing out over Tailscale + least-privilege `AmbientCapabilities` + defense-in-depth tokens) and wrote resumable Phase 1 TDD plan.
- 2026-12-25: Created owner-approved repo `AGENTS.md` and interactive HLD/LLD blueprint `docs/agent-context/plans/crabeye-design.html` (`check.mjs` PASS, visually verified).
- 2026-12-25: Built foundation baseline on `chore/phase1-foundation` (Rust workspace, React/Vitest UI starter, `CLAUDE.md` symlink, `README.md`, `rust-toolchain.toml`, systemd templates, interactive UI target prototype `crabeye-ui-prototype.html`, and working demo acceptance spec); opened foundation PR and Phase 1 GitHub Epic + 5 child issues (M1–M5).
- 2026-12-25: M1 (#3) green on `feat/phase1-epic-2`: `crabeye-proto` domain models, `decode_caps`, `classify_exposure`, 6-tier `classify_risk_tier`, wire codec with 4 MiB decode cap, `NodeCapabilities` seam, ts-rs bindings in `apps/ui/src/types/generated/` (50 tests).
- 2026-12-25: M2 (#4) green: shell-free `/proc` + `/etc` collectors in `crabeye-agent/src/procfs/` (vitals, `rfind(")")` stat parser, status/cgroup/cmdline, tcp/tcp6/udp/udp6 + fd inode join, `EACCES` -> `SocketVisibility::Restricted`), fixture tree `tests/fixtures/proc_sample/`, live unprivileged host smoke test (30 tests). Kernel threads are left out of snapshots; snapshots cap at 2000 rows.
- 2026-12-25: M3 (#5) green: `crabeye-agent/src/actions/` `ActionHandler` seam + `ActionRunner` + guarded `SignalGuard` (pid<=1, self/parent, fresh `/proc` re-read, `start_time_ticks` PID-reuse check, kernel thread, protected daemon names; `EPERM` -> denied, `ESRCH` -> failed) using `kill(2)` via `nix`. Residual risk: a microsecond window between the re-read and `kill(2)`; `pidfd_send_signal` would close it but needs `unsafe` (workspace denies it), so it is deferred (11 tests incl. real `sleep 60` child).
- 2026-12-25: M4 (#6) green: `crabeye-hub` SQLite WAL store (migrations via `user_version`, SHA-256 tokens + constant-time compare, revocation, vitals 10s rollup + 7-day prune, audit pending -> final exactly once), refcounted broker, Axum `/ws/agent` (Bearer, 4 MiB cap, 30s heartbeat), `/ws/ui` (`?token=` since browsers cannot set WS headers), REST, SPA static serving, CLI (`serve`, `token`, `ui-token`); agent outbound WS client with backoff+jitter and on-demand process stream (28 new tests, in-process e2e on `127.0.0.1:0` incl. real agent killing a real child).
