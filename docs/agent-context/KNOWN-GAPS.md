# Known gaps

- **VPS (`vmi3115148`) OS/glibc unverified**: Required before producing release binaries for remote agent deployment (check via SSH when ready to deploy Milestone 5).
- **Tauri Linux & Android build prerequisites unverified**: Native `webkit2gtk`, Android NDK, and `aarch64-linux-android` targets have not been checked yet; verify before Milestone 5 Tauri packaging.
- **Local vs remote default branch naming**: Local repo originally started on `master`, while `origin/HEAD` tracks `origin/main` (`8270ee8`). Always branch feature work off `origin/main`.
- **No browser screenshots in the Epic PR yet**: the implementing sandbox had no headless browser, so the live UI was exercised through jsdom (`apps/ui/src/live.e2e.test.tsx`) against a real hub/agent. Capture screenshots locally with `scripts/demo.sh` before closing #7.
- **Tauri shell never built**: `apps/ui/src-tauri/` config was checked with `tauri info` only; no `webkit2gtk` / NDK in the sandbox. Run `pnpm tauri dev` on a desktop before relying on it.
- **VPS side-by-side check (M5 step 2) not done**: needs the `vmi3115148` deploy over Tailscale.
- **Signal race window**: the agent re-reads `/proc/<pid>` immediately before `kill(2)`; a microsecond PID-reuse window remains. `pidfd_open` + `pidfd_send_signal` would close it but needs `unsafe` (denied workspace-wide) or a crate that wraps it.
- **UI WebSocket token in the query string** (`/ws/ui?token=`): browsers cannot set headers on WebSockets. Fine on loopback/Tailscale; switch to a short-lived ticket endpoint before exposing the hub more widely.
- **`u64` fields as JS numbers**: ts-rs exports `u64` as `number` (JSON reality). Values above 2^53 (e.g. a full 64-bit capability mask) lose precision in the UI only; the decoded `cap_eff` names are exact.
- **Kernel threads and zombies are left out of process snapshots** (empty cmdline + no `VmSize`); snapshots cap at 2000 rows.
- **`docs/human/` Phase 1 tour not written**: it needs real screenshots (see above).
