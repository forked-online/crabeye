# Phase 1 Working Demo Acceptance Spec

- **Date**: 2026-12-25
- **Owner**: Fleet Operator
- **Audience**: Autonomous implementation agent (Claude Duet) + CTO/QA reviewer
- **UI Visual Target**: [crabeye-ui-prototype.html](crabeye-ui-prototype.html)

## Goal of the Working Demo

Phase 1 is **NOT** done when unit tests pass in isolation. Phase 1 is done when a reviewer can run **one local demo command** (unprivileged, no `sudo` required) and exercise the entire live end-to-end flow on a real Linux host.

## Demo Script Contract (`scripts/demo.sh`)

Implement `scripts/demo.sh` (POSIX/bash script, executable, cleans up all spawned child processes on `EXIT` / `SIGINT` via `trap`):

1. **Build**:
   - Builds `crabeye-hub` and `crabeye-agent` (`cargo build --workspace`) and the React UI static bundle (`cd apps/ui && pnpm build`).
2. **Ephemeral Setup (temp directory, zero repo pollution)**:
   - Creates a temporary directory via `mktemp -d` for SQLite DB + node config.
   - Initializes a fresh SQLite DB and creates:
     - One per-node agent enrollment token (`crabeye-hub token create --name local-demo ...`) written to a `0600` temp agent config file.
     - One UI Bearer token (`crabeye-hub ui-token create --label demo-ui ...`).
3. **Boot Stack**:
   - Starts `crabeye-hub serve` on `127.0.0.1:7474` serving `apps/ui/dist/` and the API/WS endpoints.
   - Starts `crabeye-agent` dialing OUT to `ws://127.0.0.1:7474/ws/agent` with the temp config.
   - Spawns **one disposable target process** (`sleep 300`) and prints its exact PID so the user/reviewer can safely stop it from the UI!
4. **Print Ready Banner**:
   - Prints:
     - Dashboard URL (`http://127.0.0.1:7474`)
     - Ephemeral UI Bearer token (only printed in local demo mode; never committed)
     - Disposable demo target PID (`sleep 300`, PID `XXXX`)
     - Instructions to test: (a) inspect live processes/capabilities/ports, (b) confirm protected daemons (`sshd`, `systemd`, `crabeye-agent`) cannot be signaled, (c) stop the disposable `sleep 300` PID via the confirmation modal, (d) open the Audit Log drawer to verify the persisted `succeeded` entry.

## Required Demo Proof (Before Marking Epic Done)

The implementing agent MUST run and record real verification output for:

1. **Full automated suite green**:
   - `cargo check --workspace && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`
   - `cd apps/ui && pnpm exec tsc --noEmit && pnpm test && pnpm build`
2. **Real live demo flow exercised** (via automated headless browser / Playwright / curl + WS + live process check against running `scripts/demo.sh`):
   - `GET /api/nodes` returns `local-demo` online with real OS/kernel/CPU/RAM vitals.
   - UI loads cleanly at `http://127.0.0.1:7474`, authenticates with the UI token, and displays live processes from host `/proc` (including graceful `SocketVisibility::Restricted` banner if running unprivileged).
   - Attempting `SignalProcess` on `pid: 1` or `crabeye-agent`'s own PID returns `Denied` and records a `denied` entry in `audit_log`.
   - Clicking **Stop** on the disposable `sleep 300` process shows the confirmation modal with exact PID/user/command, dispatches `SIGTERM`, terminates the real OS process, removes it from the live table, and persists `status = succeeded` in `GET /api/audit`.
3. **Screenshots / verification evidence** attached in the final Milestone 5 / Epic PR showing:
   - Fleet Overview with live `local-demo` vitals
   - Process & Permissions Inspector showing real RiskTier/CAP_*/Exposure badges (and Restricted banner if unprivileged)
   - Audit Log showing both a blocked/protected rejection and the real `SIGTERM` on the disposable target process.
