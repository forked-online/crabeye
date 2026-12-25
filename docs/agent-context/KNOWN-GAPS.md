# Known gaps

- **VPS (`vmi3115148`) OS/glibc unverified**: Required before producing release binaries for remote agent deployment (check via SSH when ready to deploy Milestone 5).
- **Tauri Linux & Android build prerequisites unverified**: Native `webkit2gtk`, Android NDK, and `aarch64-linux-android` targets have not been checked yet; verify before Milestone 5 Tauri packaging.
- **Local vs remote default branch naming**: Local repo originally started on `master`, while `origin/HEAD` tracks `origin/main` (`8270ee8`). Always branch feature work off `origin/main`.
- **Screenshots cover a sandbox host, not `agent-hub`**: live Chromium QA ran against a cloud sandbox's real `/proc` (Ubuntu 24.04, ext4). Real Omarchy/Btrfs host screenshots are still to be taken on `agent-hub`.
- **Tauri shell never built**: `apps/ui/src-tauri/` config was checked with `tauri info` only; no `webkit2gtk` / NDK in the sandbox. Run `pnpm tauri dev` on a desktop before relying on it.
- **VPS side-by-side check (M5 step 2) not done**: needs the `vmi3115148` deploy over Tailscale.
- **Signal race window**: the agent re-reads `/proc/<pid>` immediately before `kill(2)`; a microsecond PID-reuse window remains. `pidfd_open` + `pidfd_send_signal` would close it but needs `unsafe` (denied workspace-wide) or a crate that wraps it.
- **UI WebSocket token in the query string** (`/ws/ui?token=`): browsers cannot set headers on WebSockets, so the token shows in proxy logs and browser console errors. Scheduled for Phase 2: single-use `POST /api/ws-ticket`.
- **`u64` fields as JS numbers**: ts-rs exports `u64` as `number` (JSON reality). Values above 2^53 (e.g. a full 64-bit capability mask) lose precision in the UI only; the decoded `cap_eff` names are exact.
- **Kernel threads and zombies are left out of process snapshots** (empty cmdline + no `VmSize`); snapshots cap at 2000 rows.
- **UI live stream is not re-authenticated**: a UI token revoked while its `/ws/ui` socket is open keeps receiving snapshots until the socket drops (REST actions are refused at once). Phase 2's single-use WS ticket keeps tokens out of URLs; periodic re-check of the token behind an open socket is still to do.
- **Fleet database faults on a live socket are quiet in the UI**: if `list_nodes` keeps failing, the UI socket skips fleet pushes (never an empty fleet) and REST answers 500, but a tab already connected just keeps its last fleet with no banner, and the hub logs one error per UI session per push interval (2 s). A rate-limited log and a degraded signal to the UI are still to do.
- **Lagged UI sockets drop broadcasts silently**: `ui_ws.rs` skips `RecvError::Lagged` without a log or resync, so a slow tab can miss Audit events until it reconnects (Fleet recovers on the next tick).
- **Empty or unreadable fleet main pane**: the main pane still says "Select a node." and the pill reads "0/0 Nodes Online" when the fleet is empty or could not be read; the sidebar and banner carry the real reason.
