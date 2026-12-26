# Phase 2 implementation plan: systemd services and Docker stacks (Epic #9)

Branch `feat/phase2-epic-9`, stacked on `feat/phase1-epic-2` (PR #8, itself on PR #1).
Inputs: Epic #9 (P2-M1..M4, no child issues filed yet), the Phase 2 mission spec, the three
PR #8 carry-overs in `KNOWN-GAPS.md`. Where Epic #9 and the mission spec differ, the mission
spec wins (it adds the 5-tab shell, ws-ticket, spawn_blocking and the modal reason change).

Status: P2-M1 contract locked; agent systemd (M2), agent Docker (M3), streams/backpressure, hub wiring + carry-overs and the UI (tab shell, Services, Docker Stacks, log panel, PID deep-link) are green (see the matrix).

---

## 0. Ground rules that shape every milestone

- Zero shell. The only child process Phase 2 adds is `journalctl`, built as
  `Command::new("journalctl").args([...])` from typed values (`UnitName`, `u32` uid). Docker
  is bollard over the Unix socket (never the `docker` CLI). systemd is zbus (never `systemctl`).
- Every guardrail runs in the agent at dispatch time. The `protected_reason` fields in rows are
  advisory for the UI only.
- The hub writes `audit_log` (pending) before anything is dispatched and finalizes it exactly once
  (`succeeded` / `denied` / `failed`), as Phase 1 does.
- Tests run unprivileged and never touch the live system bus, `/etc`, or a Docker daemon: fakes on
  temp Unix sockets only (section 8). The real host must degrade to `Unavailable`/`Restricted`.
- Red then green per milestone, Conventional Commits, no AI attribution, no pushes.

## 1. Crate versions (verified on Rust 1.100.1 in a scratch crate, `asclaude cargo test`)

| crate | version | features | used by |
|---|---|---|---|
| `zbus` | `6.8.0` (MSRV 1.89) | `default-features = false, features = ["tokio", "proxy", "service"]` | agent (proxy), agent tests (service, fake Manager) |
| `bollard` | `0.22.0` (pulls `bollard-stubs 1.57.0-rc.29.10.0`, `hyper 1.13.1`, `hyperlocal 0.9.1`) | `default-features = false, features = ["pipe"]` | agent |
| `axum` | `0.8.9` (already in the lock) | default | agent **dev-dependency** for the fake Docker Engine on a `tokio::net::UnixListener` |
| `tokio` | `1.55` | agent adds `process`, `io-util` | `journalctl` child + line reader |

Verified in the scratch crate: `bollard::Docker::connect_with_unix(path, 5, bollard::API_DEFAULT_VERSION)`
→ `ping()` and `list_containers(None::<bollard::query_parameters::ListContainersOptions>)` against an
axum fake; zbus 6 `connection::Builder::address("unix:path=...")` builder methods are infallible
(`.name(..)`, `.serve_at(..)` return the builder; errors surface at `.build().await`), a
`#[zbus::interface(name = "org.freedesktop.systemd1.Manager")]` fake served on a private
`dbus-daemon` answered a `#[zbus::proxy]` call, and `fdo::Error::AccessDenied` reached the client as
`zbus::Error::FDO(AccessDenied(..))`. zbus 6 renames `zvariant::OwnedObjectPath` to
`zbus::OwnedObjectPath` (the old path is deprecated, which `-D warnings` turns into an error).
bollard prefixes paths with `/v1.xx/`: the fake must route both `/_ping` and `/{ver}/...`.

## 2. The locked contract (`crates/crabeye-proto`)

New modules `systemd.rs`, `docker.rs`, `streams.rs`; additions in `capabilities.rs`, `protocol.rs`,
`lib.rs`. Every type is `#[ts(export)]` into `apps/ui/src/types/generated/`.

### 2.1 Validated newtypes (deserialization validates: an invalid name never reaches a handler)

- `UnitName(String)`: chars `[a-zA-Z0-9@_.:-]` only, 1..=255 chars (`UNIT_NAME_MAX_LEN`, systemd's
  `UNIT_NAME_MAX` 256 incl. NUL), no leading `-`, must end in a known type suffix
  (`UNIT_TYPE_SUFFIXES`: `.service .socket .target .timer .mount .automount .swap .path .slice .scope .device`)
  with a non-empty stem. `stem()`, `template_base()` (`getty@tty1.service` → `getty`).
  Consequence: `-.slice`/`-.mount` and `\x2d`-escaped device units cannot be represented; the agent
  skips them and counts them in `SystemdUnitsSnapshot.skipped_invalid_names`.
- `ContainerId(String)`: exactly 64 lowercase hex. Docker's URL slot also takes names and id prefixes;
  the full id removes ambiguity and any path characters (`../../containers/create`). `short()` = 12.
- `ComposeProjectName(String)`: `[A-Za-z0-9_.-]`, first char alphanumeric, ≤ 255. A container whose
  project label fails this is shown without a stack.
- `NameError` (Display + Error) is shared by all three.

### 2.2 systemd

- `UnitScope { System | User { uid } }` (`#[serde(tag = "kind")]`), `UnitRef { scope, name }`.
- `UnitActiveState` (lowercase, `#[serde(other)] Unknown`).
- `SystemdUnitInfo { scope, name, description, load_state, active_state, sub_state,
  unit_file_state?, main_pid?, active_enter_unix_ms?, protected_reason? }` (`main_pid` 0 → None).
- `SystemdScopeStatus { scope, state: ModuleState, detail? }`.
- `SystemdUnitsSnapshot { ts_unix_ms, scopes, units, skipped_invalid_names, truncated }`
  (`MAX_UNITS_PER_SNAPSHOT = 2000`).
- `SystemdUnitAction { start | stop | restart | reload }`; `is_disruptive()` = stop/restart.
- Protection: `PROTECTED_UNIT_STEMS` = sshd, ssh, tailscaled, crabeye-agent, crabeye-hub, dbus,
  dbus-broker, init, networkmanager, networking; `PROTECTED_UNIT_PREFIXES` = `systemd-`, `user@`,
  `user-runtime-dir@`. Stems and template bases match case-insensitively for **every** unit type
  (so `ssh.socket`, `sshd@<conn>.service`, `SSHD.service` are protected); prefixes match the full name.
  `unit_protection_reason(name, extra)` (extra = agent config blocklist, full names or stems),
  `is_protected_unit(name)`, `unit_action_refusal(name, action, extra)` = reason only for disruptive
  actions. **Start and Reload of protected units are allowed** (bringing sshd back up is the point;
  the spec blocks stop and restart).

### 2.3 Docker

- `ContainerState` (lowercase + `Unknown`), `ContainerPort { proto, container_port, host_ip?,
  host_port?, exposure? }`.
- `DockerContainerInfo { id, name (no leading '/'), image, state, status, health?, created_unix_ms,
  pid?, restart_count, compose_project?, compose_service?, ports, protected_reason? }`.
- `ComposeStack { project, services (sorted), container_ids (sorted by name), running, total,
  protected_count }`. Grouping is the agent's job (labels `COMPOSE_PROJECT_LABEL` /
  `COMPOSE_SERVICE_LABEL`).
- `DockerSnapshot { ts_unix_ms, state, detail?, engine_version?, containers, stacks }`.
- `ContainerStats { id, ts_unix_ms, cpu_pct, mem_used_bytes, mem_limit_bytes, net_rx_bytes,
  net_tx_bytes, blk_read_bytes, blk_write_bytes, pids }`.
- `DockerContainerAction { start | stop | restart }` (no other verb exists in the type).
  `DockerStackRestart { project }`.
- `container_protection_reason(name, protected_label_value)`: name (leading `/` stripped,
  case-insensitive) starting `crabeye-` or `crabeye_` or equal to `crabeye`; or label
  `crabeye.protected` present with any value except `false/0/no/off` (trimmed, case-insensitive),
  so a typo fails closed. A `false` label never unprotects a `crabeye-*` name.
- `classify_binding(host_ip)` reuses the Phase 1 `classify_exposure`; empty/missing = `0.0.0.0` =
  `Public`; unparsable = `Public` (fail closed).

### 2.4 Streams and logs (`streams.rs`)

- `LogSource { Unit { unit } | Container { id } }`,
  `StreamTopic { SystemdUnits | Docker | Logs { source } | ContainerStats { id } }` (Hash + Eq: the
  hub's refcount key is `(node_id, StreamTopic)`).
- `LogStream { Stdout | Stderr | Journal }`, `LogLine { ts_unix_ms?, stream, priority?, text, truncated }`,
  `LogBatch { source, seq, lines, dropped_lines }`. `seq` restarts at 0 per stream start, +1 per batch
  (a gap = batches lost after the agent, e.g. a lagged hub broadcast). `dropped_lines` is cumulative
  since the stream started (robust to lost frames; the UI shows the latest value).
- Constants: `LOG_INITIAL_TAIL_LINES 200`, `LOG_BATCH_INTERVAL_MS 100`, `LOG_BATCH_MAX_BYTES 65536`
  (whole encoded `AgentMessage::LogBatch` frame), `LOG_RING_MAX_LINES 2000`, `LOG_RING_MAX_BYTES 1 MiB`,
  `LOG_LINE_MAX_BYTES 8192`. `truncate_log_text()` cuts on a char boundary. A maximal line JSON-escaped
  at the worst 6x still fits one batch.

### 2.5 Capabilities

`NodeCapabilities` drops `systemd` for `systemd_system` + `systemd_user` (and `docker`), each
`#[serde(default)]` = `Unavailable`, so Phase 1 `capabilities_json` rows still decode (pinned by a
test). `NodeCapabilities::phase2(processes, systemd_system, systemd_user, docker)`.
`systemd_user` = best state across probed user buses; per-bus detail lives in unit snapshots.
`AgentMessage::CapabilitiesChanged` updates it after `Hello` (Docker started, a bus appeared).

### 2.6 Protocol

- `PROTOCOL_VERSION = 2`, `MIN_PROTOCOL_PHASE2 = 2`. The hub sends `SetStream` and Phase 2
  `ExecuteAction` only to agents whose `Hello.protocol_version >= 2`. For an older agent a Phase 2
  action is audited pending, then finalized `failed` "agent too old for this action; nothing was
  dispatched" (a Phase 1 agent cannot decode the new `ActionRequest` kinds and would drop the session).
- `ActionRequest` gains `SystemdUnit { unit: UnitRef, action }`, `DockerContainer { id, name, action }`
  (`name` is the name the UI showed; the agent refuses if the container's current name differs:
  identity check like `start_time_ticks`), `DockerStackRestart(DockerStackRestart)`.
  `action_type()`: `SystemdUnit(restart)`, `DockerContainer(stop)`, `DockerStackRestart`.
- `ActionResult.report?` and `AuditEntry.report?`: `ActionReport { StackRestart(StackRestartReport) }`;
  `StackRestartReport { project, restarted: [StackMember{id,name}], skipped_protected: [..],
  failed: [StackMemberFailure{id,name,error}] }`, `status()` (any failure → failed; none restarted and
  some skipped → denied; empty → failed; else succeeded), `summary()` for `result_message`.
  Absent on the wire when `None` (Phase 1 shape unchanged, pinned).
- Agent → Hub: `CapabilitiesChanged { capabilities }`, `SystemdUnits(SystemdUnitsSnapshot)`,
  `DockerSnapshot(DockerSnapshot)`, `LogBatch(LogBatch)`, `ContainerStats(ContainerStats)`,
  `StreamError { topic, message }`.
- Hub → Agent: `SetStream { topic, enabled }`.
- UI → Hub: `Subscribe { node_id, topic }`, `Unsubscribe { node_id, topic }` (Phase 1
  `SubscribeNode`/`UnsubscribeNode` unchanged, still the process stream).
- Hub → UI: `SystemdUnits { node_id, snapshot }`, `DockerSnapshot { node_id, snapshot }`,
  `LogBatch { node_id, batch }`, `ContainerStats { node_id, stats }`, `StreamError { node_id, topic, message }`.
- `WsTicket { ticket, expires_in_ms }`, `WS_TICKET_TTL_MS = 30_000`.

Wire examples (pinned by tests):
```
{"type":"SetStream","data":{"topic":{"kind":"SystemdUnits"},"enabled":false}}
{"kind":"SystemdUnit","unit":{"scope":{"kind":"User","uid":1000},"name":"orca.service"},"action":"restart"}
{"kind":"DockerStackRestart","project":"demo"}
{"kind":"Logs","source":{"kind":"Unit","unit":{"scope":{"kind":"System"},"name":"nginx.service"}}}
```

## 3. Agent (P2-M2 systemd, P2-M3 Docker)

### 3.1 Config (`config.rs`, all optional, `deny_unknown_fields` stays)

```toml
system_bus_path = "/run/dbus/system_bus_socket"   # default
user_bus_paths  = ["/run/user/1000/bus"]           # default: [] plus $XDG_RUNTIME_DIR/bus if set
docker_socket   = "/var/run/docker.sock"           # default
extra_protected_units = ["orca.service"]           # added to the built-in list
extra_protected_containers = []                    # names, exact, case-insensitive
```
The uid of a user bus is the owner uid of its socket file (`metadata().uid()`), never parsed from text.

### 3.2 Module layout

```
crates/crabeye-agent/src/
  streams/
    mod.rs        TopicManager: HashMap<StreamTopic, JoinHandle + CancellationToken>; enable/disable
                  from SetStream; disable aborts the task and kills its child (kill_on_drop)
    ring.rs       LogRing: VecDeque<LogLine>, max lines + max bytes, push = drop oldest, dropped counter
    batcher.rs    run_batcher(ring, out: mpsc::Sender<AgentMessage> (bounded), interval, max_bytes)
  systemd/
    mod.rs        SystemdModule: probe(), list(scope), watch(), action handler
    bus.rs        trait UnitBus (async): list_units, unit_props(path), start/stop/restart/reload,
                  subscribe_changes() -> Stream<Change>, wait_job(path, timeout)
    zbus_bus.rs   ZbusUnitBus: #[zbus::proxy] Manager / Unit / Service; connect by path
    probe.rs      socket -> ModuleState mapping (section 6 table)
    journal.rs    JournalArgs::for_unit(&UnitRef, agent_uid, follow) -> Vec<OsString>;
                  parse_journal_json_line(&str) -> Option<LogLine>
    actions.rs    UnitActionHandler: impl ActionHandler (guardrail -> bus -> wait job)
  docker/
    mod.rs        DockerModule
    api.rs        trait DockerApi: ping, version, list, inspect, stats_stream, logs_stream,
                  events_stream, start, stop, restart  (nothing else exists in the trait)
    bollard_api.rs BollardApi: the only file that imports bollard
    model.rs      bollard models -> DockerContainerInfo; group_stacks(&[DockerContainerInfo])
    actions.rs    ContainerActionHandler, StackRestartHandler: impl ActionHandler
```

**As built (PR #13 review round 1, G2-M3).** The layout above was the plan; the code differs and
the code is the reference:

```
crates/crabeye-agent/src/
  streams/   mod.rs (TopicManager, LatestLane, pumps, container-log reattach), ring.rs, batcher.rs
  systemd/   mod.rs (SystemdModule: probe, list, change stream, action handler with call_timeout),
             bus.rs (connect by path + errno -> state mapping; zbus proxies Manager incl.
                     LoadUnit, Unit, Service; no UnitBus trait),
             guard.rs (identity + job-graph guardrail before every unit action),
             journal.rs (journalctl argv + JSON parser), watch.rs (debounce/resync)
  docker/    mod.rs (DockerModule: probe, list, actions, stack restart),
             engine.rs (the only file that imports bollard; the allowlist lives here),
             model.rs (bollard models -> DockerContainerInfo, stacks, protection)
```

There is no `actions.rs` in either module, no `DockerApi` trait and no `bollard_api.rs`: the
action handlers live in each module's `mod.rs`, and tests drive the real zbus/bollard code against a
private `dbus-daemon` with a fake Manager and a fake Engine on a temp socket instead of a trait
double. There is no `probe.rs`: `mod.rs` runs the probes and `bus.rs` maps errno values. The source scan that keeps bollard to the allowlist
reads `docker/engine.rs`.

`ActionHandler::handle` is synchronous (Phase 1 runs it on `spawn_blocking`). D-Bus and Docker
actions are async: add `AsyncActionHandler` (`async fn handle(&self, &ActionRequest) -> Option<Verdict>`
via a boxed future) and let `ActionRunner` try async handlers first on the runtime, then the sync ones
on `spawn_blocking`. Do not block the runtime with `Handle::block_on` inside `spawn_blocking`.

`ws_client.rs`: `HubMessage::SetStream` → `TopicManager`; Hello uses `NodeCapabilities::phase2(...)`
from the probes; a 30 s re-probe sends `CapabilitiesChanged` only when the value changed.

### 3.3 systemd details

- List: `Manager.ListUnitsByPatterns([], ["*.service", "*.socket", "*.timer"])` (falls back to
  `ListUnits` + client filter if the method is missing on old systemd). `MainPID` comes from
  `org.freedesktop.systemd1.Service` on each service's object path; `UnitFileState` and
  `ActiveEnterTimestamp` from `org.freedesktop.systemd1.Unit`. Names that fail `UnitName` are skipped
  and counted. Cap at 2000 (`truncated`).
- Live updates: call `Manager.Subscribe()`, watch `UnitNew`, `UnitRemoved`, `JobRemoved` and
  `PropertiesChanged` on unit paths; any of them marks the list dirty; a debounced re-list sends a
  full `SystemdUnits` snapshot at most every 500 ms; plus a resync every 30 s. Full snapshots, not
  deltas: simpler hub cache, about 1 MB worst case, inside the 4 MiB frame cap.
- Actions: `StartUnit/StopUnit/RestartUnit/ReloadUnit(name, "replace")` → job path; wait for
  `JobRemoved` with that path up to 8 s (the hub waits 10 s): `done` → succeeded; `failed`,
  `timeout`, `dependency`, `canceled`, `skipped` → failed with the result; no `JobRemoved` in 8 s →
  failed "job still running after 8 s; outcome unknown, see the unit's state" (open question Q2).
  D-Bus `AccessDenied` / `InteractiveAuthorizationRequired` → denied (polkit said no); `NoSuchUnit`
  → failed. Order: refuse protected (no bus contact at all) → scope must be a probed scope, else
  denied "scope not managed by this agent" → bus call.
- User scope: the agent connects to `/run/user/<uid>/bus` as itself. The user bus only accepts its
  own uid (EXTERNAL auth), so a `crabeye` agent gets `Restricted` for other users' buses (detail names
  both uids). Listing and actions then need an agent running as that user (Q1).
- Logs: argv built only by `JournalArgs::for_unit`:
  - System: `["-u", name, "-n", "200", "-o", "json", "--no-pager"]` + `"-f"` when following.
  - User, uid == agent euid: `["--user", "-u", name, "-n", "200", "-o", "json", "--no-pager"]` (+ `-f`).
  - User, other uid: `[format!("_SYSTEMD_USER_UNIT={name}"), format!("_UID={uid}"), "-n", "200",
    "-o", "json", "--no-pager"]` (+ `-f`). Needs the `systemd-journal` group. `--user`/`--user-unit`
    are wrong here: both add `_UID=<caller uid>`.
  - `Command::new("journalctl").args(argv).stdin(null).stdout(piped).stderr(piped).kill_on_drop(true)`,
    env cleared except `PATH`/`LANG`, `SYSTEMD_PAGER` unset. Missing binary → `StreamError`
    "journalctl not found"; non-zero exit with "No journal files were opened due to insufficient
    permissions" → `StreamError` naming the `systemd-journal` group.
  - JSON line → `LogLine`: `MESSAGE` (string, or byte array decoded lossily), `PRIORITY`,
    `__REALTIME_TIMESTAMP` (µs → ms). A line that is not JSON is passed through as text.

### 3.4 Docker details

- Probe: connect `docker_socket`; `ENOENT`/`ECONNREFUSED`/timeout → Unavailable, `EACCES` →
  Restricted, `/_ping` OK → Available (+ `version()` for `engine_version`).
- List: `list_containers(all=true)` then `inspect_container` per container for `State.Pid`,
  `RestartCount`, `State.Health`. Ports from `NetworkSettings.Ports` / list `Ports`:
  `exposure = classify_binding(host_ip)` when published. `protected_reason` from
  `container_protection_reason(name, labels.get("crabeye.protected"))` plus `extra_protected_containers`.
  `group_stacks()` from compose labels.
- Live: `events(filters type=container)`; debounce 250 ms, re-list, send `DockerSnapshot`; resync 30 s.
- Stats (topic `ContainerStats`): bollard `stats(id, stream=true)`; forward one sample per 2 s
  (Docker sends ~1/s); CPU % = Docker's formula (cpu delta / system delta × online CPUs × 100).
- Logs (topic `Logs{Container}`): `logs(id, follow, stdout, stderr, timestamps, tail="200")`;
  split on `\n`; parse the RFC 3339 timestamp prefix.
- Actions: verb → `start_container` / `stop_container(t=10)` / `restart_container(t=10)`. Order:
  inspect (fresh, by full id) → name must equal the request's `name` else denied "container name
  changed" → protection (by current name + label) → call. 304 Not Modified (already in that state)
  → succeeded "already started/stopped". 404 → failed.
- Stack restart: fresh list filtered by `com.docker.compose.project == project`; sort by name;
  protected → `skipped_protected`; others restarted one at a time (sequential, 10 s each), each error
  into `failed` and continue; whole stack bounded by the hub timeout (see Q3); verdict from
  `StackRestartReport::status()`, message from `summary()`, `report` attached.
- The allowlist is structural: `DockerApi` has no create/exec/rm/run method, and `bollard_api.rs` is
  the only bollard importer (a unit test greps the agent sources for `create_container`,
  `create_exec`, `remove_container`, `start_exec` and fails if they appear).

## 4. Backpressure (logs and stats)

```
producer task (journalctl stdout lines | bollard log stream)
   └─ truncate_log_text → LogRing.push (drop oldest past 2000 lines or 1 MiB; dropped_lines += n)
batcher task (tick every 100 ms)
   └─ if out_tx has capacity: drain ring into a LogBatch until the encoded frame would pass 64 KiB
        (estimate per line = serde_json::to_string(&line).len() + 1, envelope reserve 512 B),
      try_send(AgentMessage::LogBatch{seq, dropped_lines}) on a bounded mpsc (capacity 8)
   └─ if the channel is full: send nothing this tick; lines stay in the ring (and age out)
writer task: the existing outbound WS writer
```

- Phase 1's outbound channel is unbounded. Phase 2 adds a second, **bounded** lane for stream frames
  (logs, stats; capacity 8) merged by the writer, so a slow hub link fills the ring (and drops oldest)
  instead of growing memory. Vitals, heartbeats, snapshots and action results keep the unbounded lane.
- Initial tail: the first 200 lines arrive as one burst from `-n 200` / `tail=200` and leave in as many
  64 KiB batches as needed.
- Refcounting lives in the hub broker: `HashMap<(node_id, StreamTopic), usize>`; 0 → 1 sends
  `SetStream{enabled:true}`, 1 → 0 sends `SetStream{enabled:false}` and drops caches. On agent
  (re)connect the hub re-sends `SetStream{enabled:true}` for every topic with subscribers (as
  `register_agent` does for processes). On UI socket close every topic it held is released.
- Late joiners: the hub keeps the latest `SystemdUnits`/`DockerSnapshot` per node while subscribed,
  and a replay ring of the last 200 log lines per active `Logs` topic; a new subscriber gets the
  cached snapshot / one replay `LogBatch` (same `seq` as the latest, current `dropped_lines`).
- Hub → UI: `ui_ws` forwards topic frames only to sockets subscribed to that `(node_id, topic)`.
  The broadcast channel's `Lagged` drops become visible as `seq` gaps (UI shows "some lines were lost
  in transit"); the hub logs `Lagged` at warn (closes the KNOWN-GAPS item for log frames).
- Frame cap: agent asserts each encoded stream frame ≤ 64 KiB; the hub's 4 MiB cap stays.

## 5. Hub (P2-M4 part 1)

- `api/ticket.rs`: `POST /api/ws-ticket` (UiActor) → `WsTicket`. 32 random bytes, hex, prefix
  `ce_wst_`. Store `HashMap<[u8; 32] (SHA-256 of ticket), (actor, expires_at)>` in memory under a
  `Mutex`; single use = `remove()` under the lock; expired entries swept on every issue; at most 1024
  outstanding (else 429). `/ws/ui` accepts `?ticket=` (consumed, then bound actor kept for the session)
  or an `Authorization: Bearer` header (non-browser clients). `?token=` is removed (401). The three
  `?token=` uses in `tests/e2e.rs` move to a ticket helper (behaviour change, not a test weakening).
- spawn_blocking: `Db` keeps its `Mutex<Connection>`. Add `AppState::db<T>(&self, f: impl FnOnce(&Db)
  -> Result<T, DbError> + Send + 'static) -> Result<T, DbError>` that runs `f` on
  `tokio::task::spawn_blocking` (JoinError → `DbError::Task`). Every call from an async context goes
  through it: `UiActor`, both WS auth paths, REST handlers, `fleet()`/`publish_fleet()`, Hello
  recording, vitals persist, audit create/finalize. A test with a `current_thread` runtime and a DB
  holding its lock proves a handler does not stall the runtime.
- Broker: `topic_subs: HashMap<(String, StreamTopic), usize>`, `unit_cache`, `docker_cache`,
  `log_replay: HashMap<(String, LogSource), VecDeque<LogLine>>`, agent handle gains
  `protocol_version`. New methods `subscribe_topic`, `unsubscribe_topic`, `on_units`, `on_docker`,
  `on_log_batch`, `on_stats`, `on_stream_error`; the `ui_tx` broadcast carries the new
  `UiServerMessage` variants; `ui_ws` filters by its own `(node_id, topic)` set.
- Actions: `submit_action` keeps "audit pending → dispatch → finalize". Added: protocol gate
  (section 2.6) after the pending row; `report` persisted. DB migration 2:
  `ALTER TABLE audit_log ADD COLUMN result_report_json TEXT` (NULL for Phase 1 rows), finalize stores
  `serde_json(report)`. Server-side validation is the typed deserialization (invalid names → axum's
  `Json` rejection, **422**, nothing audited) plus the existing reason check (1..=500 chars).
  Stack restarts get a longer wait: `action_timeout_stack = 60 s` (Q3). Single container
  actions wait `action_timeout_container = 25 s` (above Docker's 10 s stop grace; the UI request
  timeout for them is 30 s), others 10 s.
- `CapabilitiesChanged` → `record_hello`-style update of `capabilities_json` + fleet push.

## 6. Capability state mapping (agent probes)

| probe | condition | state | detail |
|---|---|---|---|
| system bus | socket missing | Unavailable | "no /run/dbus/system_bus_socket" |
| system bus | connect/auth `EACCES` / AccessDenied | Restricted | errno text |
| system bus | connected, `org.freedesktop.systemd1` not on the bus (ServiceUnknown) | Unavailable | "no systemd on the bus (PID 1 is not systemd)" |
| system bus | Manager answers `ListUnits` | Available | – |
| user bus (each) | path missing | (bus not reported) | – |
| user bus | EACCES / EXTERNAL auth rejected (other uid) | Restricted | "uid N bus rejects agent uid M" |
| user bus | Manager answers | Available | – |
| `systemd_user` | no user bus configured or found | Unavailable | – |
| `systemd_user` | ≥1 bus | best of the per-bus states | per bus in `SystemdUnitsSnapshot.scopes` |
| docker | `ENOENT`, `ECONNREFUSED`, timeout 2 s | Unavailable | errno text |
| docker | `EACCES` | Restricted | "add the agent to the docker group" |
| docker | `/_ping` OK | Available | engine version |

On this sandbox host: no systemd PID 1 and no dockerd, so the demo shows `Unavailable` for
`systemd_system`, `systemd_user` and `docker` (graceful states, zero errors).

## 7. UI (P2-M4 part 2)

- Tab shell in `App.tsx`: `Processes | Services | Docker | Security | Storage`, a `role="tablist"`
  with roving focus; keys `1`–`5` switch tabs, `/` focuses the active tab's search, `Esc` closes the
  topmost overlay (modal > log panel > audit drawer; existing stacking rules). Shortcuts are ignored
  while focus is in an input/textarea/select, with Ctrl/Alt/Meta, or while the modal, audit drawer
  or log panel is open. As built: the tab is kept in `#tab=<id>` (replaceState, no history entries)
  so a reload keeps it; the `#token=` hand-off is read and cleared first, so it still wins and the
  first load opens on Processes. Opening the log panel closes the audit drawer and vice versa, so
  only one of them owns Escape. Security/Storage render
  "Coming in Phase 3" / "Coming in Phase 4".
- Subscriptions follow visibility: Services tab subscribes `SystemdUnits`; Docker tab subscribes
  `Docker`; an open log panel subscribes `Logs{source}`; an expanded container row subscribes
  `ContainerStats{id}`. Unsubscribe on tab change / close / node change. `client.ts` gains
  `subscribeTopic(nodeId, topic)` / `unsubscribeTopic`, keyed by `JSON.stringify(topic)`, re-sent on
  reconnect.
- `ServicesTab`: scope groups (System, `User uid N`), each with its `SystemdScopeStatus` banner when
  not Available (Unavailable: "systemd is not running on this node"; Restricted: detail text). Rows:
  name, description, active/sub state chip, enabled state, MainPID link, actions Start/Stop/Restart/
  Reload. Protected rows: Stop and Restart disabled with `protected_reason` as visible text and
  `aria-describedby` (Start/Reload stay enabled). "N units hidden (names outside the allowed set)"
  when `skipped_invalid_names > 0`. Search filters by name/description.
- `DockerTab`: stack cards (project, `running/total`, services, `Restart stack` button that names
  how many protected members will be skipped), then "Standalone containers". Rows: name, image,
  state/health, ports with Exposure chips (same colours as Processes), PID link, Start/Stop/Restart,
  protected rows disabled with reason. Expanding a row shows live stats. After a stack restart the
  result toast/modal lists restarted / skipped (protected) / failed from `report`.
- `LogPanel`: side panel (full-screen sheet at 390 px), monospace lines, stderr and priority ≤ 3 in
  the error colour, auto-scroll with "pause on scroll up", visible counter "N lines dropped" when
  `dropped_lines > 0`, "some lines were lost in transit" on a `seq` gap, `StreamError` shown inline.
  DOM capped at 2000 lines (oldest removed; counted separately as "older lines trimmed from view").
- `ActionConfirmModal` generalised: it takes a `target` descriptor `{ title, subtitle, request,
  verbs?, protectedReason? }` instead of a `ProcessInfo`; process signal selection stays a variant.
  **Reason**: the input starts empty; the old default text becomes the `placeholder`; Confirm is
  disabled until the trimmed reason is non-empty (the hub already rejects empty reasons with 400, so
  allowing it in the UI would only produce an error).
- PID deep-link: clicking a `main_pid` / container `pid` sets `{tab: "processes", highlightPid}`; the
  Processes table scrolls the row into view, highlights it (CSS class + `aria-current="true"`) and
  clears the search if it hides the row. If the PID is not in the current snapshot (exited, kernel
  thread, beyond the 2000-row cap, or another PID namespace) a notice says "PID N is not in this
  node's process list". The highlight clears on the next user interaction.
- ws-ticket: `connect()` calls `POST /api/ws-ticket` before every (re)open and opens
  `/ws/ui?ticket=...`; a 401 on the ticket call signs out as today.
- Layout checks at 1500x950 and 390x844 (tabs scroll horizontally on phones; action buttons collapse
  into a row menu).

## 8. Testing strategy (fakes only, unprivileged)

- **Pure unit tests** (proto, agent): validation, protection, journal argv builder, journal JSON
  parser, bollard model mapping, stack grouping, LogRing, batcher (driven with
  `tokio::time::pause()`), stack report.
- **Fake systemd on a private bus** (`crates/crabeye-agent/tests/support/fake_systemd.rs`):
  write a busconfig to a `tempfile::tempdir()` (`<type>session</type>`,
  `<listen>unix:path=$TMP/bus</listen>`, `<auth>EXTERNAL</auth>`, allow-all policy), spawn
  `Command::new("dbus-daemon").args(["--config-file", conf, "--nofork", "--nopidfile"])` with
  `kill_on_drop(true)`, wait for the socket, then serve with zbus
  `connection::Builder::address(..).name("org.freedesktop.systemd1").serve_at("/org/freedesktop/systemd1", FakeManager)`.
  `FakeManager` implements `ListUnits`, `ListUnitsByPatterns`, `Subscribe`, `Start/Stop/Restart/ReloadUnit`
  (records calls, returns a job path, emits `JobRemoved` with a scripted result), `GetUnit`, and
  emits `UnitNew`/`UnitRemoved` on demand; unit objects serve `org.freedesktop.systemd1.Unit` and
  `.Service` (`MainPID`). Scripted errors: `AccessDenied`, `NoSuchUnit`, never-finishing job. If the
  `dbus-daemon` binary is absent the test prints why and returns (it never touches the system bus).
  The agent is pointed at the temp socket through config (`system_bus_path`).
- **Fake Docker Engine** (`tests/support/fake_docker.rs`): axum 0.8 router on
  `tokio::net::UnixListener::bind($TMP/docker.sock)`; routes `/_ping`, `/{ver}/_ping`,
  `/{ver}/version`, `/{ver}/containers/json`, `/{ver}/containers/{id}/json`,
  `/{ver}/containers/{id}/{start|stop|restart}` (records calls; scripted 204/304/404/500),
  `/{ver}/containers/{id}/stats`, `/{ver}/containers/{id}/logs` (multiplexed stream frames, 8-byte
  headers), `/{ver}/events` (chunked JSON). A fallback route records any other path and the test
  asserts it was never hit (allowlist proof at the HTTP level).
- **Restricted / Unavailable**: a socket file `chmod 000` in a temp dir for `EACCES` (skip with a note
  when running as root, where EACCES cannot be produced); a missing path for ENOENT; a bound but
  closed listener for ECONNREFUSED. The real host is probed once in a smoke test that only asserts
  "no panic, a state is returned".
- **Hub**: broker unit tests for topic refcounts; e2e tests with the in-process hub on `127.0.0.1:0`
  plus a fake agent WS (as Phase 1 `tests/e2e.rs` does) for SetStream routing, caches, replay, audit
  order, protocol gate, ticket flow. One full-stack e2e: real agent + fake systemd + fake Docker.
- **UI**: Vitest + Testing Library with fake `HubApi` (existing pattern) for tabs/shortcuts, Services,
  Docker, LogPanel, modal reason, deep-link; `live.e2e.test.tsx` extended for the demo.

## 9. Edge-case test matrix

`L` = layer (P proto, A agent, H hub, U UI, D demo `--check`). "Done" = covered by the locked
contract tests in this commit.

| # | case | L | expected | status / where |
|---|---|---|---|---|
| E1 | each spec unit (`sshd ssh tailscaled crabeye-agent crabeye-hub dbus .service`) | P,A | stop and restart refused; start/reload allowed | P done `systemd.rs::spec_protected_units`; A done `tests/systemd.rs::protected_units_are_refused_for_stop_and_restart_without_bus_contact` (fake records zero bus calls) |
| E2 | `systemd-*` prefix (journald, logind, networkd, resolved, udevd.socket) | P,A | protected; `my-systemd-helper` not | done `systemd_prefix_is_protected`; A covered by `protected_units_are_refused_for_stop_and_restart_without_bus_contact` (`systemd-journald.service`) |
| E3 | restart of protected unit | P,A,H,U | denied, audit pending→denied, Restart button disabled with reason | P done; A done `protected_units_are_refused_for_stop_and_restart_without_bus_contact`; H done `tests/phase2.rs::the_audit_row_exists_before_unit_container_and_stack_actions_are_dispatched` (pending→denied), `full_stack_units_containers_stacks_and_logs` (real agent, sshd stop denied, zero bus calls); U done `ServicesTab.test.tsx` (protected Stop/Restart disabled, reason as accessible description, Start/Reload enabled), `ActionConfirmModal.test.tsx` (protected unit refused in the modal), `App.phase2.test.tsx` |
| E4 | `ssh.socket`, `sshd@<conn>.service`, `SSHD.service`, `user@1000.service`, `init.scope` | P | protected | done `protection_covers_sockets_instances_and_case` |
| E5 | extra blocklist (full name, stem, case) | P,A | protected | P done `extra_blocklist_by_full_name_or_stem`; A done `tests/systemd.rs::extra_protected_units_come_from_the_config` |
| E6 | unit name with `; space $( ) \` \| & > * ? [ / \ \n \0 ' " ü` | P,H | `InvalidChar`; hub 422, no audit row | P done `rejects_shell_metacharacters_and_whitespace`, `requests_with_invalid_targets_do_not_decode`; H done `tests/phase2.rs::invalid_targets_are_rejected_with_422_and_never_audited`; D done (demo `--check`) |
| E7 | leading dash (`-.mount`, `--help`, `-n9999.service`) | P | `LeadingDash` | done `rejects_leading_dash` |
| E8 | empty name | P | `Empty` | done `rejects_empty` |
| E9 | 255 chars ok, 256 `TooLong` | P | as stated | done `rejects_too_long_and_accepts_the_maximum` |
| E10 | no / unknown / wrong-case suffix (`sshd`, `.service`, `nginx.Service`) | P | `MissingUnitType` | done `rejects_missing_or_unknown_type_suffix` |
| E11 | `\x2d`-escaped and `-.slice` units from D-Bus | A | skipped, counted in `skipped_invalid_names` | A done `tests/systemd.rs::snapshot_lists_units_with_pids_and_skips_invalid_names` (fake lists `\x2d` and `-.service` names: skipped, counted 2) |
| E12 | journalctl argv per scope (system; user == agent uid; other uid) | A | exactly the argv in 3.3; no shell; name is one arg | A done `tests/systemd.rs::journal_argv_per_scope_is_exact_and_shell_free` |
| E13 | journalctl missing / permission error | A | `StreamError` with group hint | A done `journal_permission_failure_names_the_group` (message), `tests/streams.rs::a_missing_journalctl_becomes_one_error`, `a_failing_command_reports_its_stderr`, `set_stream_starts_and_stops_topics` (StreamError on the lane) |
| E14 | user scope uid: action on a scope the agent did not probe | A | denied "scope not managed by this agent" | A done `tests/systemd.rs::a_scope_the_agent_did_not_probe_is_denied` |
| E15 | user bus of another uid | A | `Restricted` with both uids | A done (Q1: read-only) `another_uids_user_bus_is_read_only` (agent uid injected), `a_user_bus_that_rejects_our_credentials_is_restricted` (ANONYMOUS-only bus) |
| E16 | system bus socket missing | A | `systemd_system` Unavailable, no error log spam | A done `tests/systemd.rs::missing_system_bus_is_unavailable` |
| E17 | bus socket `EACCES` | A | Restricted | A done `tests/systemd.rs::eacces_on_the_bus_socket_is_restricted` (skips as root) |
| E18 | bus up but no systemd name | A | Unavailable "PID 1 is not systemd" | A done `tests/systemd.rs::bus_without_systemd_is_unavailable` |
| E19 | D-Bus `AccessDenied` (polkit) on stop | A | denied | A done `tests/systemd.rs::polkit_access_denied_is_denied_and_no_such_unit_is_failed` |
| E20 | `NoSuchUnit` | A | failed | A done `polkit_access_denied_is_denied_and_no_such_unit_is_failed` |
| E21 | job never finishes | A | failed "still running after 8 s" | A done (Q2) `tests/systemd.rs::a_job_that_never_finishes_is_failed_with_outcome_unknown` |
| E22 | `UnitNew`/`UnitRemoved`/`PropertiesChanged` storm | A | ≤ 1 snapshot per 500 ms, final state correct | A done `tests/systemd.rs::change_storms_produce_at_most_one_snapshot_per_500ms` (paused time) + `change_signals_reach_the_change_stream` (real UnitNew) |
| E23 | docker protected by name (`crabeye-*`, `/crabeye-hub`, `crabeye_hub_1`, case) | P,A | stop/restart denied | P done `protected_by_name_prefix`; A done `tests/docker.rs::protected_containers_refuse_stop_and_restart_before_any_call` (zero Engine calls) |
| E24 | docker protected by label `crabeye.protected=true`; `false/0/no/off` not; garbage value protected; `false` cannot unprotect `crabeye-*` | P,A | as stated | P done `protected_by_label_and_fails_closed`; A done `protected_containers_refuse_stop_and_restart_before_any_call`, `snapshot_maps_rows_ports_protection_and_stacks` (garbage label protected) |
| E25 | container id not 64 lowercase hex, path injection `../../containers/create` | P,H | rejected at decode; hub 422 | P done `container_id_accepts_full_lowercase_hex_only`; H done `invalid_targets_are_rejected_with_422_and_never_audited` |
| E26 | container renamed between UI view and action | A | denied "container name changed" | A done `tests/docker.rs::a_renamed_container_is_refused` |
| E27 | start on running (304) / stop on stopped (304) | A | succeeded "already ..." | A done `tests/docker.rs::start_stop_restart_and_not_modified` |
| E28 | stack restart skips protected and reports which | P,A,H,U | `skipped_protected` lists them; status rule | P done; A done `stack_restart_skips_protected_members_and_reports_them`; H done `tests/phase2.rs::a_stack_restart_report_is_persisted_and_stack_restarts_get_a_longer_wait`, `full_stack_units_containers_stacks_and_logs`; U done `ActionConfirmModal.test.tsx` (members restarted vs skipped before confirm, report in the outcome), `AuditLogDrawer.test.tsx` (report rendered), `App.phase2.test.tsx::restarts a stack through the modal and shows the report` |
| E29 | stack where every member is protected | P,A | denied, nothing restarted | P done; A done `tests/docker.rs::a_stack_of_only_protected_members_is_denied` |
| E30 | stack member restart fails mid-way | A | continues, `failed` lists it, status failed | A done `tests/docker.rs::a_member_failing_mid_way_does_not_stop_the_rest` |
| E31 | stack restart is sequential (no overlapping calls) | A | fake records strictly ordered start/finish | A done `tests/docker.rs::stack_restart_is_sequential` (60 ms per restart, strictly begin/end pairs) |
| E32 | unknown compose project / invalid project label | A,P | failed "no containers"; invalid label → no stack | P done `compose_project_names`; A done `an_unknown_project_fails_with_no_containers`, invalid label in `snapshot_maps_rows_ports_protection_and_stacks` |
| E33 | docker socket missing / refused / EACCES | A | Unavailable / Unavailable / Restricted | A done `tests/docker.rs::missing_and_refused_sockets_are_unavailable`, `eacces_on_the_docker_socket_is_restricted` (skips as root) |
| E34 | allowlist: no create/exec/rm/run reachable | P,A | no such verb decodes; fake fallback route never hit; source grep | P done; A done `tests/docker.rs::only_allowlisted_docker_calls_exist_in_the_agent` (source scan) + every fake test asserts the fallback route was never hit |
| E35 | port exposure on bindings (0.0.0.0, ::, 127.0.0.1, ::1, 100.64/10, 192.168, garbage) | P | Public/Public/Loopback/Loopback/Tailscale/PrivateLan/Public | done `binding_exposure_reuses_phase1_classifier`; A done `snapshot_maps_rows_ports_protection_and_stacks` (0.0.0.0, ::, 127.0.0.1, Tailscale, unpublished) |
| E36 | log ring overflow | A | oldest dropped, `dropped_lines` exact, newest kept | A done `tests/streams.rs::ring_drops_oldest_past_the_line_cap_and_counts_exactly` |
| E37 | ring byte cap with long lines | A | drops by bytes too | A done `tests/streams.rs::ring_drops_by_bytes_too` |
| E38 | line > 8 KiB, multibyte boundary | P | cut on char boundary, `truncated` | done `truncation_*` |
| E39 | batch frame size ≤ 64 KiB incl. worst-case escaping (`\u0001` lines) | A | every encoded frame ≤ 65536 | A done `tests/streams.rs::batches_never_exceed_64_kib_even_with_worst_case_escaping` |
| E40 | batch cadence 100 ms | A | no frame sooner than 100 ms after the previous (paused time) | A done `tests/streams.rs::batches_leave_at_most_every_100ms` (paused time) |
| E41 | slow consumer (bounded lane full) | A | memory bounded, drops counted | A done `tests/streams.rs::a_slow_consumer_bounds_memory_and_counts_drops` (every line delivered or counted) |
| E42 | initial tail 200 lines | A | argv `-n 200` / `tail=200`; first batches carry them | A done `journal_argv_per_scope_is_exact_and_shell_free` (`-n 200`), `the_initial_tail_of_200_lines_arrives_in_the_first_batches_in_order`, `docker_topics_stream_snapshots_logs_and_rate_limited_stats` (`tail=200`) |
| E43 | refcount 0→1 sends SetStream true once; 2 UIs; 1→0 sends false and stops the stream | H,A | exactly one start/stop; agent kills journalctl child | H done `tests/broker.rs::topics::topic_refcount_sends_set_stream_only_on_zero_crossings`, `tests/phase2.rs::topics_are_refcounted_across_ui_sockets_and_released_on_close`; A done `tests/streams.rs::set_stream_starts_and_stops_topics`, `dropping_a_log_stream_kills_its_child` |
| E44 | UI socket drops while subscribed | H | topics released (refcount back to 0) | H done `tests/phase2.rs::topics_are_refcounted_across_ui_sockets_and_released_on_close` (socket close → SetStream false) |
| E45 | agent reconnects while topics are subscribed | H | SetStream true re-sent for each | H done `tests/broker.rs::topics::a_reconnecting_agent_gets_every_subscribed_topic_again`, `tests/phase2.rs::a_late_joiner_gets_a_log_replay_and_a_reconnecting_agent_gets_its_topics` |
| E46 | late joiner on an active log topic | H | replay batch ≤ 200 lines | H done `tests/broker.rs::topics::late_joiners_get_the_cached_snapshot_and_a_log_replay`, `tests/phase2.rs::a_late_joiner_gets_a_log_replay_and_a_reconnecting_agent_gets_its_topics` |
| E47 | `seq` gap | U | "lines lost in transit" notice | U done `LogPanel.test.tsx` (gap notice with batch count, restart notice on seq back to 0, same-seq replay ignored, latest `dropped_lines`) |
| E48 | Phase 1 agent (protocol 1) gets a Phase 2 action | H | audit pending→failed "agent too old", nothing sent, session stays up | H done `tests/broker.rs::topics::a_phase1_agent_never_gets_set_stream`, `tests/phase2.rs::a_phase1_agent_gets_no_phase2_frames_and_phase2_actions_are_audited_failed` |
| E49 | Phase 1 `capabilities_json` row decodes | P | defaults Unavailable | done `phase1_capabilities_json_still_decodes` |
| E50 | Phase 1 `ActionResult` without `report` | P | decodes, re-encodes identically | done `action_result_report_is_optional_on_the_wire`; H `tests/db.rs::migration_2_adds_reports_and_keeps_phase1_rows` (Phase 1 audit rows decode, report None) |
| E51 | ticket reuse | H | second `/ws/ui?ticket=` → 401 | H done `tests/phase2.rs::a_ticket_opens_the_ui_socket_once_and_the_token_query_is_refused`; D done |
| E52 | ticket expiry (31 s, paused clock or injected clock) | H | 401 | H done `tests/phase2.rs::an_expired_ticket_is_refused` (TTL option 200 ms) |
| E53 | `?token=` on `/ws/ui` | H,D | 401 | H done `a_ticket_opens_the_ui_socket_once_and_the_token_query_is_refused`; D done (`/ws/ui?token=` → 401) |
| E54 | ticket issue without bearer / revoked token | H | 401 | H done `tests/phase2.rs::issuing_a_ticket_needs_a_valid_ui_bearer` |
| E55 | ticket store cap | H | 1025th outstanding → 429 | H done `tests/phase2.rs::outstanding_tickets_are_capped_at_1024` |
| E56 | audit row written before dispatch for unit/container/stack actions | H | fake agent sees ExecuteAction only after the pending row exists | H done `tests/phase2.rs::the_audit_row_exists_before_unit_container_and_stack_actions_are_dispatched` |
| E57 | blocking DB does not stall the runtime | H | current_thread runtime test | H done `tests/phase2.rs::a_busy_database_does_not_stall_the_runtime` (current_thread runtime, SQLite write lock held) |
| E58 | PID deep-link to an existing PID | U | Processes tab, row highlighted, in view | U done `App.phase2.test.tsx` (MainPID and container PID: tab switch, search cleared, scrollIntoView on the row, `aria-current` + `hl`, cleared on next interaction); live on vps-showcase |
| E59 | PID deep-link to a missing PID (exited / not in snapshot / no snapshot yet) | U | notice, no crash, no stale highlight | U done `App.phase2.test.tsx` (missing PID notice + Dismiss, nothing highlighted; no snapshot yet → "Looking for PID n" then resolves) |
| E60 | Services/Docker tab with Unavailable and Restricted states | U | banners with detail, no action buttons | U done `ServicesTab.test.tsx` (Unavailable, Restricted, read-only banners; read-only rows fully disabled), `DockerTab.test.tsx` (Unavailable and Restricted with the docker-group hint) |
| E61 | keyboard: `1`–`5`, `/`, `Esc`; ignored while typing or with a modal open | U | as stated | U done `App.phase2.test.tsx` (digits, modifiers, typing, drawer/modal/log panel open, `/`, arrows/Home/End, Esc closes the log panel), `LogPanel.test.tsx` (Esc respects an overlay above) |
| E62 | modal reason empty → Confirm disabled; placeholder shows the example | U | as stated | U done `ActionConfirmModal.test.tsx::starts with an empty reason, shows the old default as a placeholder, and requires a reason` (every target kind) |
| E63 | 1500x950 and 390x844 layouts | U | no page overflow; log panel full-screen on phone | U done live (headless Chromium on `demo.sh --showcase`, vps-showcase): every tab, log panel, stats, modal, drawer at both sizes, `scrollWidth == innerWidth`; phone rows render as cards, tab strip scrolls sideways |
| E64 | unknown `ActiveState` / container state from a newer daemon | P | decodes as `Unknown` | done (P); A `snapshot_lists_units_with_pids_and_skips_invalid_names` maps an unknown ActiveState to `Unknown` |
| E65 | demo `--check`: capability states reported, ticket flow, `?token=` refused, protected unit stop denied with audit, invalid unit 422 | D | PASS lines | D done: `scripts/demo.sh --check` capability states, ticket 101 then 401, `?token=` 401, Subscribe SystemdUnits snapshot (`scripts/ws-subscribe-check.mjs`), sshd stop denied + audited, invalid unit 422 with no audit row (18 checks) |

## 10. Polkit rule (`deploy/polkit/50-crabeye-systemd.rules`, shipped, never installed)

JavaScript rule for `action.id == "org.freedesktop.systemd1.manage-units"` and
`subject.user == "crabeye"`: read `action.lookup("unit")` and `action.lookup("verb")` (systemd ≥ 226);
no unit → `NO`; verbs `stop`, `restart`, `try-restart`, `reload-or-restart`, `kill` on a unit matching
the same protected stems/prefixes as `PROTECTED_UNIT_STEMS`/`PROTECTED_UNIT_PREFIXES` → `NO`; `start`,
`stop`, `restart`, `reload` otherwise → `YES`; anything else → fall through (default deny for a
non-interactive system user). Document in `deploy/polkit/README.md` how to install it by hand and that
the agent enforces the same list first. A unit test in the agent parses the rule file and checks its
stem/prefix lists equal the proto constants, so they cannot drift.

## 11. Demo

`scripts/demo.sh` keeps working on this host (systemd/docker Unavailable). `--check` adds: Hello
capabilities contain `systemd_system`/`systemd_user`/`docker`; `POST /api/ws-ticket` 200 and the ticket
opens `/ws/ui` once (second use 401, `?token=` 401); a `Subscribe SystemdUnits` returns a snapshot with
an Unavailable scope; `SystemdUnit stop sshd.service` → audit `denied` (the agent refuses before any bus
contact); an invalid unit name → 422 with no audit row. `--showcase` (simulated VPS with fake systemd
and fake Docker) is optional now, mandatory by Phase 4. **Done 2026-12-25**: `crates/crabeye-sim` +
`demo.sh --showcase [--check]`, see `docs/guides/showcase.md` and the ADR addendum.

## 12. Milestones and ownership

1. **P2-M1 contract** (this commit pair). Done.
2. **P2-M2 agent systemd** + polkit file: sections 3.1–3.3, 4 (shared streams/ring/batcher), 6, 8.
3. **P2-M3 agent Docker**: 3.4, 4, 6, 8.
4. **P2-M4 hub + UI + demo**: 5, 7, 11. Hub first (UI depends on topics and tickets).

M2 and M3 can run in parallel after the shared `streams/` module lands (M2 owns it).

## 13. Decisions taken here (to record in the Phase 2 ADR)

- D1 Validated newtypes for unit names, container ids and project names; validation at decode.
- D2 Unit names require a known type suffix (stricter than the spec regex) and units outside the
  charset are skipped, not escaped.
- D3 Protection extends the spec list by stem across unit types, template bases, `user@`, networking
  and dbus-broker; Start/Reload of protected units stay allowed.
- D4 Docker protection fails closed (label values other than false/0/no/off; `crabeye`/`crabeye_`).
- D5 Actions target the full container id plus the shown name (identity check).
- D6 Full snapshots (debounced) instead of deltas for units and containers.
- D7 `dropped_lines` cumulative + `seq` per batch; bounded stream lane in the agent; replay ring in the hub.
- D8 `PROTOCOL_VERSION` 2 gates Phase 2 frames; capabilities stay pure reachability states.
- D9 Stack restart report is structured (`ActionReport`), persisted in a new audit column.
- D10 WS ticket in `?ticket=` (single use, 30 s, hashed in memory); `?token=` removed; header bearer kept.
- D11 Empty audit reason not allowed (Confirm disabled; hub already returns 400).

## 14. Open questions (decided 2026-12-25)

Decisions: **Q1** read-only (units of another uid's user bus are listed when that bus lets the agent in, logs via `_SYSTEMD_USER_UNIT=<name> _UID=<uid>`; actions refused by the agent; a per-user agent is the way to act, see KNOWN-GAPS). **Q2** `failed` with "outcome unknown: the job was still running; check the unit's state", no new status. **Q3** stack restart timeout 60 s, single actions keep 10 s (amended: single container actions wait 25 s, since Docker's stop grace alone is 10 s). **Q4** every `crabeye-*`/`crabeye_*` unit (and `crabeye.service`) is protected: `PROTECTED_UNIT_PREFIXES` gains `crabeye-`, `crabeye_`; `PROTECTED_UNIT_STEMS` gains `crabeye` (contract change in P2-M2, red→green, polkit rule mirrors it).


- Q1 User units of another user (`orca.service`, uid 1000, home server): the user bus only accepts its
  own uid, so a `crabeye` agent can read their logs (journal group) but cannot list or act. Options: a
  second agent instance running as that user (`crabeye-agent --config ~/.config/crabeye/agent.toml`
  as a user unit) or accept read-only. Needs the owner's choice before M2 wires actions for other uids.
- Q2 A job still running after 8 s is audited `failed` ("outcome unknown"). Alternative: a new
  `ActionStatus::Accepted`, which would touch the audit lifecycle. Decide before M2 ships actions.
- Q3 Stack restart duration: sequential restarts with `t=10` can exceed the 10 s action timeout; plan
  uses a 60 s timeout for stack restarts. Confirm, or make it `10 s × members`, capped.
- Q4 Should `crabeye-*` units (not only agent/hub) be protected like `crabeye-*` containers? Currently
  only the two named units.
