# PR #13 (Phase 2) round 1 gate findings to fix (Gate 2 r1 FAIL 2B/3M/13L; Gate 3 r1 FAIL 0B/3M/8L)

## Must fix (blockers / mediums)
G2-B1 Protected-unit guardrail bypass. agent systemd/mod.rs execute (~346-375), proto systemd.rs (~299,307), deploy/polkit/50-crabeye-systemd.rules (~58-62).
  Protection only checks the literal requested name and only stop/restart; all unit types allowed; Start never checked.
  Real-host bypasses: stop system.slice / user.slice (cascade kills sshd/tailscaled/agent); stop alias names
  (dbus-org.freedesktop.resolve1.service -> systemd-resolved, dbus-org.freedesktop.network1.service, dbus-org.freedesktop.NetworkManager.service);
  start poweroff.target / reboot.target / halt.target / shutdown.target / systemd-poweroff.service / systemd-reboot.service.
  Polkit rule grants start on every unit and stop/restart on slices. User scope has no polkit.
  Fix: actions only on .service/.socket/.timer (agent AND polkit rule); refuse every *.target and systemd-{poweroff,reboot,halt,kexec,suspend,hibernate,hybrid-sleep,suspend-then-hibernate,soft-reboot}* for every verb;
  before acting resolve the unit via LoadUnit/GetUnit and check its Id and every entry of Names against protected lists (refuse if resolution fails in a way that hides the identity; the sim must model Id/Names so the showcase and tests exercise it); tests for every case; the sim should model at least one alias (e.g. dbus-org.freedesktop.resolve1.service -> systemd-resolved.service) and system.slice and poweroff.target so tests/showcase check denial.
G2-M1 + G3-M1 Log continuity across stream restarts. UI LogPanel.tsx:64 `if (b.seq === last) return;` drops the first batch of a restarted stream (seq restarts at 0), and on UI reconnect the agent restarts journalctl -n 200 -f and the UI appends the whole tail again (201->402->603 lines with duplicates).
  Fix: add a stream epoch/generation id to LogBatch (proto change, ts-rs regenerate) set by the agent per stream start, and mark hub replay frames (e.g. `replay: true`) so the UI can tell replay vs new stream; UI on a new epoch: de-duplicate against what it already shows (e.g. by (ts_unix_ms, text) cursor: drop tail lines at or before the last shown line) or clear-and-replace with a marker; never silently drop the first batch of a new epoch. Tests for: replay skip, restart with seq 0 when last==0, reconnect with identical tail produces no duplicates, genuinely new lines after the gap are shown.
G2-M2 Container logs stop silently when the container stops/restarts (agent streams/mod.rs ~391 and ~234): log producer ends with None, pump returns, no StreamError; hub still counts the topic so never re-sends SetStream.
  Fix: when the docker log producer ends, re-attach on the container's next start (watch events) and/or send a StreamError/notice ("container stopped; logs resume when it starts") and resume; UI shows the notice. Tests.
G3-M2 A hung hub is never shown as stale: SIGSTOP hub 30 s -> UI keeps "Hub Connected", actions enabled. Fix: UI heartbeat / no-frames watchdog (the process stream arrives every 2 s; hub may also send an explicit heartbeat/ping frame every N s — choose and document) -> after ~8 s of silence mark the socket stale (stale banners, actions disabled, "Hub not responding"), and force a reconnect after a longer silence. Tests with fake timers.
G3-M3 Docker monitoring stack table clipped at 1500x950 (scrollWidth 1223 vs clientWidth 1128): Restart/Stats buttons past the card edge; at 1280/1024 all Docker tables scroll. Fix layout so the Actions column fits at 1500 (and ideally 1280) without clipping (e.g. wrap/condense columns, put image under name, compact port badges, action menu), no page overflow on mobile.
G2-M3 PR/plan point at code that does not exist (systemd/actions.rs, docker/actions.rs, DockerApi trait, bollard_api.rs). Fix plan §3 with an "as built" note (the session lead fixes the PR body).

## Lows to fix if reasonably cheap (do them unless risky)
G2-L1 streams/mod.rs ~241: capacity()>0 then try_send race loses popped lines uncounted. Use try_reserve() before draining the ring.
G2-L2 snapshot lane unbounded on the agent: coalesce systemd/docker snapshots to latest-only.
G2-L3 reprobe pile-up behind a hung bus (ws_client.rs ~290, systemd/mod.rs ~382): add timeouts to D-Bus probe/list calls and skip a reprobe while one is running; a hung bus must not block Hello forever.
G2-L4 broker.rs ~175 unregister_agent should fail pending actions immediately ("agent disconnected before replying") instead of waiting the timeout.
G2-L5 stack restart fixed 60 s: scale hub timeout by member count (cap it) or agent deadline + partial report; keep audit correct.
G2-L6 docker: protection uses names[0] only (engine.rs ~150) -> check all names; crabeye.protected label key match exact/case-sensitive (model.rs ~61) -> accept case-insensitive key.
G2-L7 db/mod.rs ~107 migration user_version set outside the transaction -> set it inside.
G2-L8 fake_systemd.rs ~75: D-Bus tests pass vacuously without dbus-daemon -> fail unless an explicit env opt-out (e.g. CRABEYE_SKIP_DBUS_TESTS=1) is set.
G2-L9 allowlist source-scan test: also forbid inspect_exec, create_exec, start_exec, remove_image, create_volume, remove_volume, create_network, remove_network, prune_*, commit_container, import_image, build_image, upload_to_container, kill_container, remove_container, create_container, update_container, rename_container, pause/unpause.
G2-L10 agent-side cap on concurrent log topics (e.g. 32) with a StreamError when exceeded.
G2-L11 document in deploy/polkit/README.md that the polkit rule cannot see extra_protected_units.
G2-L12 UI: aria-controls points at unrendered panels (render panels hidden or drop aria-controls for unrendered); Services/Docker show "Waiting…" forever for protocol-1 or offline nodes -> use node.capabilities/online to show an empty state.
G2-L13 UI broadcast capacity 1024 can pin memory: lower it or document; keep lag handling.
G3-L1 reload resets the selected node to the first online node: persist node in the hash (#node=) alongside #tab=.
G3-L2 Docker search with no matches shows nothing: add "No containers match".
G3-L3 certbot start failure: add a hint "Open the unit's logs for details" (with a button if easy).
G3-L4 desktop log panel covers the top bar's Audit Log/Sign out: start the panel below the top bar; show in the panel when its stream is stale/hub down.
G3-L5 truncated placeholders: shorter placeholder text for the unit search and the reason input on mobile.
G3-L6 mobile touch targets: action buttons, PID links, name links, search inputs at least 40-44 px tall on touch.
G3-L7 mobile: on tab/node change scroll the tab content into view (or collapse the fleet list on phones).
G3-L8 local-demo: hide filter chips/search when systemd/docker is unavailable.
QA tooling (not repo): /opt/qa/stop-demo.sh pkills by name and can kill other demos; leave it, the lead will fix it.
