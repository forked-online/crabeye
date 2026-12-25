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
- **Guardrails in the agent**: the name rules run before any bus or Engine
  call, then a read-only bus-side guard (`LoadUnit` + `GetAll`, the job-graph
  walk; round 1 addendum) or a fresh Engine inspect runs before any job or
  write call. Protected units
  (spec list, stems across unit types and template bases, `systemd-`, `user@`,
  every `crabeye-*`/`crabeye_*` unit, Q4, and since round 3 the container
  runtime units, see the round 3 addendum) refuse stop and restart; start
  and reload stay allowed. Containers named `crabeye-*`/`crabeye_*`/`crabeye`,
  labelled `crabeye.protected` (fail closed on any value but false/0/no/off) or
  in `extra_protected_containers` refuse stop/restart. A container action
  re-inspects by full id and is denied if the name differs from what the UI
  showed (D5); its protection check uses every name Docker lists for it (link
  aliases included), like the snapshot and the stack restart (round 4). Validated `UnitName`/`ContainerId`/`ComposeProjectName` reject
  bad targets at decode (hub 422, nothing audited) (D1, D2).
- **Outcomes**: polkit `AccessDenied` → denied; `NoSuchUnit` → failed; a job
  without `JobRemoved` in 8 s → failed "outcome unknown: the job was still
  running; check the unit's state" (Q2). Since round 4 one 9 s deadline bounds
  the whole unit action (guard, every bus call, the job wait), below the
  hub's 10 s wait. Docker 304 → succeeded "already ...".
  Stack restarts are sequential, skip protected members, continue after a
  failure and return a structured `StackRestartReport` persisted in
  `audit_log.result_report_json` (migration 2) (D9). The hub waits 25 s per
  member a stack restart will restart (counted from its cached Docker
  snapshot; 60 s floor, 300 s cap; 60 s when the snapshot does not know the
  stack; the UI waits 5 s longer; amended in review round 1), 25 s for a single
  container start/stop/restart (above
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
  100 ms of at most 64 KiB, and only when a bounded lane (8 frames) has room.
  Unit and Docker snapshots go on a latest-only lane (a newer snapshot replaces
  one still waiting; review round 1); process snapshots and action results keep
  the unbounded lane. `seq` gaps tell the UI about
  frames lost after the agent. The hub keeps the latest snapshots and a
  200-line replay per active log topic for late joiners.
- **Protocol 2 gate** (D8): `SetStream` and Phase 2 `ExecuteAction` only go to
  agents announcing protocol ≥ 2; for older agents a Phase 2 action is audited
  pending then failed "agent too old for this action; nothing was dispatched".
- **WS tickets** (D10): `POST /api/ws-ticket` (UI bearer) returns a random,
  single-use ticket valid 30 s, stored as a SHA-256 hash in memory (1024
  outstanding at most); `/ws/ui?ticket=` consumes it. `?token=` is refused;
  non-browser clients may send the bearer header.
- **Liveness** (review round 1): on a tick whose fleet read fails the hub
  sends `UiServerMessage::Heartbeat`, so every UI socket gets a frame at least
  every 2 s; the UI's silence watchdog shows "Hub not responding" after 8 s
  without a frame and drops and reopens the socket after 20 s (and, since
  round 3, gives up on a socket stuck connecting after 20 s).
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

## Addendum (2026-12-25, review round 1): unit guardrail hardening (G2-B1)
Round 1 review found the protected-unit guardrail checked only the literal
requested name and only Stop/Restart, while every unit type was allowed and
Start was never checked. On a real host that let a hub user stop `system.slice`
or `user.slice` (cascading to sshd, tailscaled and the agent), stop an alias
(`dbus-org.freedesktop.resolve1.service` is `systemd-resolved.service`), or
start `poweroff.target` / `systemd-reboot.service`. The polkit rule granted
`start` on every unit and stop/restart on slices. Decisions:
- **Type allowlist, fail closed**: only `.service`, `.socket` and `.timer` are
  ever acted on (`ACTIONABLE_UNIT_TYPES`), for every verb, in the agent (before
  any bus contact) and in the polkit rule. Slices, targets, scopes, mounts,
  swaps, devices, paths and automounts are refused; a type not listed is refused.
- **Power/run-state units refused for every verb** (`POWER_STATE_UNIT_STEMS`,
  `POWER_STATE_UNIT_PREFIXES`): poweroff/reboot/halt/kexec/shutdown/soft-reboot/
  exit/final/umount/rescue/emergency/ctrl-alt-del/sleep/suspend/hibernate/
  hybrid-sleep/suspend-then-hibernate/system-update/initrd-switch-root, the
  `systemd-{poweroff,reboot,halt,kexec,suspend*,hibernate,hybrid-sleep,
  soft-reboot,exit,sleep}*` services and `initrd-*`. Start included.
- **Resolve before acting** (`crabeye-agent` `systemd::guard`): `LoadUnit`,
  then `GetAll` on the unit object. The `Id` and every `Names` entry must be
  valid unit names, must include the requested name, and must each pass the
  name rules; an identity that cannot be read or looks odd is refused. A
  `NoSuchUnit` stays `failed` (the unit does not exist).
- **Check what the job changes, not only its unit**: a start walks the units it
  would start (`Requires`, `Requisite`, `Wants`, `BindsTo`, `Upholds`,
  `Triggers` of units not already up) and refuses a power unit anywhere in it,
  an `OnFailure=`/`OnSuccess=` power unit, or a `FailureAction`/
  `SuccessAction`/`StartLimitAction`/`JobTimeoutAction` other than `none`; it
  collects every `Conflicts`/`ConflictedBy` unit as something it would stop. A
  stop (and the stop half of a restart) walks reverse dependencies
  (`RequiredBy`, `RequisiteOf`, `BoundBy`, `ConsistsOf`, `PropagatesStopTo`)
  through stopped units too, and refuses if a protected unit (built-in or
  `extra_protected_units`) is reached while it is up or unreadable (round 4:
  see the addendum below). At most 256 units and 1.5 s; past either
  the action is refused. Missing optional properties (older systemd) read as
  empty lists; a present property of the wrong type is refused.
- **Same rules on the user scope**, where polkit does not apply at all.
- **Rows carry `blocked_actions`** (proto, `#[serde(default)]`): the verbs the
  name rules refuse, so the UI disables Start on a power unit too;
  `protected_reason` carries the power reason first. Advisory only.
- **polkit stays the second layer**: it sees the canonical id and the verb, so
  it enforces the type allowlist, power units and protected stop/restart; it
  cannot see the job graph or `extra_protected_units` (documented in
  `deploy/polkit/README.md`). A test evaluates the rule under node against a
  verdict table, besides the list drift check.
- **Tests cannot pass vacuously**: the D-Bus and showcase tests fail when
  `dbus-daemon` is missing unless `CRABEYE_SKIP_DBUS_TESTS=1` is set.
- Residual risk (KNOWN-GAPS): what a unit's own `ExecStart=` does is out of any
  job-graph check; a `daemon-reload` between the check and the job could change
  the graph; start-side pull-ins of already-active units are not expanded.

## Addendum (2026-12-25, review round 3): the container runtime is protected (R3-M1)
Round 3 found `docker.service`, `docker.socket` and `containerd.service`
treated as ordinary units: a stop or restart succeeded while protected
containers (`crabeye-hub`, `crabeye.protected=true`) ran. Without Docker's
`live-restore` (off by default) that stops every container, and the packaged
`docker.service` `Requires=docker.socket`, so a socket stop cascades.
- `CONTAINER_RUNTIME_UNIT_STEMS` (proto) joins the protected stems for stop and
  restart: `docker` (Docker CE, Debian/Ubuntu `docker.io`, Fedora
  `moby-engine`, Arch, NixOS; rootless Docker's user unit has the same name),
  `containerd`, `snap.docker.dockerd` (the snap installs no `docker.service`),
  `docker-desktop` (Docker Desktop's user unit), `podman` and
  `podman-restart`. Same matching (case-insensitive stem or template base);
  the reason says "container runtime". Start and Reload stay allowed.
- Because they are protected names, the bus-side stop walk refuses any unit
  whose stop reaches one (`RequiredBy=`, `BoundBy=`, ...), on both scopes.
- The polkit rule mirrors the list as `RUNTIME_STEMS` (drift-checked and
  evaluated under node). The simulator models `docker.service`
  `Requires=docker.socket` / `Wants=containerd.service`, and
  `--showcase --check` proves `stop docker.socket` and `restart docker.service`
  are denied with no job call reaching the simulator.
- Not covered (KNOWN-GAPS): other runtimes (`k3s`, `rke2`, `crio`, `lxd`,
  `incus`), and template units that run a compose project
  (`docker-compose@app.service`), whose stop stops that project's containers.

## Addendum (2026-12-25, review round 3): action finalization outlives the request (R3-M2)
`POST /api/nodes/{id}/actions` validates the reason and node in the handler,
then runs the pending audit row, dispatch, the wait and the finalize (and both
broadcasts) in a spawned task that the handler awaits. A client that goes away
drops only the handler: the row still ends with the agent's verdict, "timed
out" or "agent disconnected" while the hub runs. No other handler writes a
pending row (the UI socket submits no actions). Round 4 (R4-L1): a hub stop
or crash can still leave a row pending (a task dropped at exit), so the
action tasks are tracked and a graceful stop waits up to `shutdown_grace`
(10 s) for them, and at startup every row still pending is failed "hub
restarted before the verdict; outcome unknown" before the hub serves.

## Addendum (2026-12-25, review round 4): the stop walk judges protected units by state (R4-M2)
Round 4 found the stop walk refusing a protected *name* before reading the
unit, so a job that would stop nothing protected was denied: chronyd
`Conflicts=ntpd.service systemd-timesyncd.service` (Arch, Fedora, RHEL)
could not be restarted while timesyncd was inactive, and on a real host every
start of a default-dependency service was denied, because each such service
`Conflicts=shutdown.target` and `shutdown.target` is `RequiredBy=` the loaded,
inactive `systemd-poweroff.service` (and reboot/halt).
- The walk now reads each unit first. A protected unit (any name of it: the
  requested one, `Id`, `Names`) refuses the job when its `ActiveState` is
  anything but `inactive`/`failed` (`active`, `activating`, `deactivating`,
  `reloading`, `refreshing`, `maintenance`, a state a later systemd adds),
  whatever its `LoadState` (a unit whose file was removed while it runs is
  `not-found` and `active`), or when it cannot be read (fail closed; the
  reason names the protected unit). A protected unit that is down, or that
  the bus answers `NoSuchUnit` for, stops nothing and does not refuse.
- Down units, protected or not, are still expanded through `RequiredBy`/
  `RequisiteOf`/`BoundBy`/`ConsistsOf`/`PropagatesStopTo`, so a cascade
  through a stopped unit to an up protected unit stays refused.
- Unchanged: the name rules (type allowlist, power units, protected
  stop/restart of the requested unit and its aliases) run before any bus
  call; the start side still refuses power pull-ins (`Requires=shutdown.target`
  included) and emergency actions; same on the user scope.
- `crabeye-sim` models `shutdown.target` `RequiredBy=systemd-poweroff/reboot/
  halt.service` (graph-only, `DefaultDependencies=no`, `Requires=
  shutdown.target`), so the showcase's nginx restart and every ordinary start
  go through that shape.

## Addendum (2026-12-25, review round 4): lows fixed
- **R4-L1**: see the round 3 action-finalization addendum (startup sweep of
  pending rows, graceful stop waits for tracked action tasks, bounded).
- **R4-L2**: `SystemdSettings::action_deadline` (9 s) is one deadline for the
  whole unit action: the guard gets `min(1.5 s, what is left)`, every bus
  call `min(call_timeout, what is left)` and the job wait `min(8 s, what is
  left)`. The verdicts keep their meaning ("did not answer ... nothing was
  started" before the job call, "outcome unknown" once it went out) and say
  when the deadline, not the call's own limit, ended them.
- **R4-L3**: a single container stop/restart checks protection over the
  inspect name plus every name `GET /containers/json` lists for that id (a
  read-only list with an `id` filter), with `container_protection_any`; if
  the names cannot be read, it is refused (fail closed).
