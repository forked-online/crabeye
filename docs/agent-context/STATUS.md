# Status

## Now
- Phase 1 Epic #2 (M1–M5, issues #3–#7) implemented test-first on `feat/phase1-epic-2`, stacked on the open foundation PR #1 (`chore/phase1-foundation`); PR opened against that branch.
  - Rust: `crabeye-proto`, `crabeye-agent` (`procfs/`, `actions/`, `config.rs`, `ws_client.rs`), `crabeye-hub` (`db/`, `broker.rs`, `api/`, CLI) — 125 tests, clippy clean, all unprivileged.
  - UI: `apps/ui` React command center aligned to `plans/crabeye-ui-prototype.html` — Vitest suite (91 tests after the PR #8 review) + an env-gated live test (`src/live.e2e.test.tsx`) that drives the real UI against a running demo.
  - `scripts/demo.sh` (one command, unprivileged, `mktemp -d`, trap cleanup) and `scripts/demo.sh --check` (10 live checks against host `/proc` and a disposable `sleep 300`).
  - Tauri v2 shell config in `apps/ui/src-tauri/` (excluded from the workspace; not built here, see KNOWN-GAPS).

## Next
- Review + merge PR #1, then the Epic PR (it retargets to `main` once #1 merges).
- M5 step 2: deploy `crabeye-agent` to `vmi3115148` with `deploy/systemd/crabeye-agent.service` and confirm both nodes side by side.

## Open questions
- VPS (`vmi3115148`) distro/glibc version needs verification before cross-building release binaries for the VPS agent.
- Tauri Linux & Android native deps (`webkit2gtk`, Android NDK, `aarch64-linux-android`) need verification before packaging.

## Ledger (append-only)
- 2026-12-25: agent-context set up. Locked full architecture (Tauri v2 React + 24/7 Rust Hub on `agent-hub` + Native Rust Agents dialing out over Tailscale + least-privilege `AmbientCapabilities` + defense-in-depth tokens) and wrote resumable Phase 1 TDD plan.
- 2026-12-25: Created owner-approved repo `AGENTS.md` and interactive HLD/LLD blueprint `docs/agent-context/plans/crabeye-design.html` (`check.mjs` PASS, visually verified).
- 2026-12-25: Built foundation baseline on `chore/phase1-foundation` (Rust workspace, React/Vitest UI starter, `CLAUDE.md` symlink, `README.md`, `rust-toolchain.toml`, systemd templates, interactive UI target prototype `crabeye-ui-prototype.html`, and working demo acceptance spec); opened foundation PR and Phase 1 GitHub Epic + 5 child issues (M1–M5).
- 2026-12-25: M1 (#3) green on `feat/phase1-epic-2`: `crabeye-proto` domain models, `decode_caps`, `classify_exposure`, 6-tier `classify_risk_tier`, wire codec with 4 MiB decode cap, `NodeCapabilities` seam, ts-rs bindings in `apps/ui/src/types/generated/` (50 tests).
- 2026-12-25: M2 (#4) green: shell-free `/proc` + `/etc` collectors in `crabeye-agent/src/procfs/` (vitals, `rfind(")")` stat parser, status/cgroup/cmdline, tcp/tcp6/udp/udp6 + fd inode join, `EACCES` -> `SocketVisibility::Restricted`), fixture tree `tests/fixtures/proc_sample/`, live unprivileged host smoke test (30 tests). Kernel threads are left out of snapshots; snapshots cap at 2000 rows.
- 2026-12-25: M3 (#5) green: `crabeye-agent/src/actions/` `ActionHandler` seam + `ActionRunner` + guarded `SignalGuard` (pid<=1, self/parent, fresh `/proc` re-read, `start_time_ticks` PID-reuse check, kernel thread, protected daemon names; `EPERM` -> denied, `ESRCH` -> failed) using `kill(2)` via `nix`. Residual risk: a microsecond window between the re-read and `kill(2)`; `pidfd_send_signal` would close it but needs `unsafe` (workspace denies it), so it is deferred (11 tests incl. real `sleep 60` child).
- 2026-12-25: M4 (#6) green: `crabeye-hub` SQLite WAL store (migrations via `user_version`, SHA-256 tokens + constant-time compare, revocation, vitals 10s rollup + 7-day prune, audit pending -> final exactly once), refcounted broker, Axum `/ws/agent` (Bearer, 4 MiB cap, 30s heartbeat), `/ws/ui` (`?token=` since browsers cannot set WS headers), REST, SPA static serving, CLI (`serve`, `token`, `ui-token`); agent outbound WS client with backoff+jitter and on-demand process stream (28 new tests, in-process e2e on `127.0.0.1:0` incl. real agent killing a real child).
- 2026-12-25: M5 (#7) green: React command center (FleetOverview, ProcessPermissionsTable, ActionConfirmModal, AuditLogDrawer, ConnectScreen with `#token=` hand-off), Tauri v2 config, `scripts/demo.sh` (+ `--check`). Verified live in a sandbox: demo `--check` 11/11, real UI run stopped a real `sleep 300` via the modal with a `succeeded` audit row. Browser screenshots could not be captured in that sandbox (no browser available).
- 2026-12-25: Correction to the M5 entry above: `scripts/demo.sh --check` runs 10 checks, not 11; browser screenshots were captured later in the PR #8 review (next entry).
- 2026-12-25: PR #8 review fixes (CTO/QA findings + review gates 1 to 3): Node 25/26 `localStorage` shadowing fixed by an always-on in-memory Storage in `apps/ui/src/test/setup.ts` (verified on Node v26.8.2 and Node 22 with/without `--experimental-webstorage`); capability chips capped at 4 with `+N more` (41-cap rows 95 px, was ~900 px), search reveals hidden caps; phone layout (390 px, no page overflow); hub status visible on phones with stale/last-known state while the hub socket is down; modal/drawer Escape, focus trap/return; hub/agent error logging. Gate 3 used live headless Chromium 158 (npm `@sparticuz/chromium`) at 1500x950 and 390x844. Phase 1 tour: `docs/human/Phase1-Processes/tour.html`. UI 91 tests, Rust 125.
