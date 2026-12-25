# Phase 2: systemd, Docker, on-demand streams, WS tickets (2026-12-25)

Status: accepted (Epic #9). Detail and the edge-case matrix:
`plans/2026-12-25-phase2-implementation-plan.md`.

## Context
Phase 2 adds systemd units and Docker containers/Compose stacks to every node,
with live logs and stats, and closes three PR #8 review carry-overs. The agent
runs unprivileged (`crabeye` user), dials out, and must never become a remote
shell.

## Decisions
- **systemd over D-Bus with zbus 6.8.0**, never `systemctl`. EXTERNAL auth only.
  Scopes are probed independently (`systemd_system`, `systemd_user`): socket
  missing → Unavailable, `EACCES` or rejected credentials → Restricted, no
  `org.freedesktop.systemd1` owner → Unavailable ("PID 1 is not systemd").
  Unit lists are full snapshots, debounced to one per 500 ms on
  UnitNew/UnitRemoved/JobRemoved/PropertiesChanged, resynced every 30 s (D6).
- **Docker over its socket with bollard 0.22.0**, wrapped in `docker/engine.rs`,
  the only file that imports bollard. The wrapper is the allowlist: read = ping,
  version, info, list, inspect, stats, logs, events; write = start, stop,
  restart. No create/exec/remove/kill/rename exists in the agent (a test scans
  the sources).
- **Guardrails in the agent, before any bus or Engine call**: protected units
  (spec list, stems across unit types and template bases, `systemd-`, `user@`,
  and every `crabeye-*`/`crabeye_*` unit, Q4) refuse stop and restart; start
  and reload stay allowed. Containers named `crabeye-*`/`crabeye_*`/`crabeye`,
  labelled `crabeye.protected` (fail closed on any value but false/0/no/off) or
  in `extra_protected_containers` refuse stop/restart. A container action
  re-inspects by full id and is denied if the name differs from what the UI
  showed (D5). Validated `UnitName`/`ContainerId`/`ComposeProjectName` reject
  bad targets at decode (hub 422, nothing audited) (D1, D2).
- **Outcomes**: polkit `AccessDenied` → denied; `NoSuchUnit` → failed; a job
  without `JobRemoved` in 8 s → failed "outcome unknown: the job was still
  running; check the unit's state" (Q2). Docker 304 → succeeded "already ...".
  Stack restarts are sequential, skip protected members, continue after a
  failure and return a structured `StackRestartReport` persisted in
  `audit_log.result_report_json` (migration 2) (D9). The hub waits 60 s for a
  stack restart, 25 s for a single container start/stop/restart (above
  Docker's 10 s stop grace; amended 2026-12-25, the UI waits 30 s), 10 s
  otherwise (Q3).
- **Other users' user units are read-only** (Q1): listed if that bus lets the
  agent in, logs via `_SYSTEMD_USER_UNIT=` + `_UID=`, actions refused; acting
  on them needs a per-user agent.
- **Logs**: `journalctl` is the only child process, built from a typed argv
  (`-u`/`--user -u`/`_SYSTEMD_USER_UNIT=` per scope, `-n 200 -o json
  --no-pager -f`), cleared environment, killed on drop. Docker logs come from
  bollard with timestamps.
- **Backpressure** (D7): streams run only while a UI subscribes. The hub
  refcounts per `(node, StreamTopic)` and sends `SetStream` on 0↔1 (and again
  to a reconnecting agent). The agent keeps a ring per log stream (2000 lines /
  1 MiB, drop oldest, cumulative `dropped_lines`), sends at most one batch per
  100 ms of at most 64 KiB, and only when a bounded lane (8 frames) has room;
  snapshots and results keep the unbounded lane. `seq` gaps tell the UI about
  frames lost after the agent. The hub keeps the latest snapshots and a
  200-line replay per active log topic for late joiners.
- **Protocol 2 gate** (D8): `SetStream` and Phase 2 `ExecuteAction` only go to
  agents announcing protocol ≥ 2; for older agents a Phase 2 action is audited
  pending then failed "agent too old for this action; nothing was dispatched".
- **WS tickets** (D10): `POST /api/ws-ticket` (UI bearer) returns a random,
  single-use ticket valid 30 s, stored as a SHA-256 hash in memory (1024
  outstanding at most); `/ws/ui?ticket=` consumes it. `?token=` is refused;
  non-browser clients may send the bearer header.
- **SQLite off the runtime**: every hub database call goes through
  `AppState::db`, which runs it on `spawn_blocking`.
- **Empty audit reasons are not allowed** (D11): the hub answers 400; the UI
  disables Confirm until a reason is typed.

## Consequences
- The polkit rule `deploy/polkit/50-crabeye-systemd.rules` is shipped (not
  installed) and drift-checked against the agent's lists.
- Tests never touch the host's system bus or a Docker daemon: a private
  `dbus-daemon` with a fake zbus Manager and an axum fake Engine on temp Unix
  sockets; the demo shows Unavailable states on hosts without systemd/Docker.
- Known gaps: per-user agent for other users' units, real-host verification of
  zbus/bollard/polkit (the single container stop near the hub wait was fixed
  by the 25 s container wait).

## Addendum (2026-12-25): showcase node
- `demo.sh --showcase` demonstrates Phase 2 on hosts without systemd/Docker by
  running a **second real agent** against `crates/crabeye-sim` rather than a
  parallel fake protocol: a simulated `org.freedesktop.systemd1` on private
  `dbus-daemon`s, a simulated Engine API on a temp socket and a journalctl
  stand-in. Hub, UI and agent code are unchanged by the demo.
- Agent config gains `journalctl_path` (default `journalctl`; absolute path or
  bare name, nothing relative or option-like) and `[host_info_override]`
  (validated hostname/os/kernel, Tailscale-range IP). The journal stand-in
  finds its files from argv[0] because the agent clears the child environment.
- Simulated MainPID/State.Pid values are real idle helper processes so PID
  deep-links land on real Processes rows; helpers are spawned from one
  long-lived thread because `PR_SET_PDEATHSIG` follows the spawning thread.
