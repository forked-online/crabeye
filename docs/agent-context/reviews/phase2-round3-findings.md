# PR #13 round 3 findings at 37b4562 (two Gate 2 reviewers, two Gate 3 testers)
Owner rule: low findings go to KNOWN-GAPS (no new round); blockers and mediums are fixed and re-reviewed.

## Mediums to fix (root cause, red→green)
R3-M1 (Gate 2 A; also B as L2) Docker's own systemd units bypass container protection.
  `docker.service`, `docker.socket` (and `containerd.service`) are ordinary units: stop/restart SUCCEEDS on vps-showcase while protected
  containers (crabeye-hub, label crabeye.protected=true) run. On a real host without live-restore, stopping docker.service stops every
  container; docker.socket cascades (docker.service Requires=docker.socket).
  Where: proto systemd.rs ~32-55 (PROTECTED_UNIT_STEMS/PREFIXES), the test near ~685 asserting docker.service is ordinary,
  agent systemd/guard.rs stop_side ~332-366, deploy/polkit/50-crabeye-systemd.rules ~48-54.
  Fix: protect the container runtime units for stop/restart by default (docker.service, docker.socket, containerd.service, and the
  usual aliases e.g. `docker.io`? check; podman.service/podman.socket if trivial), make them protected targets in the stop walk so
  RequiredBy cascades are refused, mirror in polkit (drift test), model docker.socket RequiredBy docker.service and containerd in
  crabeye-sim, tests, and a `--showcase --check` denial (stop docker.socket and restart docker.service DENIED, nothing reached the sim).
  The proto test that asserts docker.service is ordinary changes because the contract changes (say so in the commit message).
R3-M2 (Gate 2 B) Audit row stays PENDING forever if the HTTP client goes away mid-action, though the action ran.
  Where: hub api/rest.rs ~78-174 submit_action (wait ~133, finalize ~163-171). Dropping the request future skips finalize; broker.cancel never runs.
  Repro: `curl -m 0.15 -X POST .../actions` with a DockerStackRestart → calls.log shows restarts ran; audit stays pending > 70 s.
  Fix: run dispatch + wait + finalize + publish in a tokio::spawn'ed task; the handler awaits its JoinHandle (task survives the
  handler being dropped). Test: drop the client mid-wait and assert the row is finalized with the real verdict (and a timeout path
  finalizes "timed out"). Apply the same to any other handler that writes a pending row and waits (check ui_ws action paths too).
R3-M3 (Gate 3 B M1) Phones: after a PID deep-link the page jumps by itself (~3000 px) within ~1.5-2 s; the highlighted row leaves the
  screen. Also happens with no deep-link when the 390 px Processes list is scrolled (scrollY jumps -2171 etc.). Likely browser scroll
  anchoring (overflow-anchor:auto) following re-sorted cards on each 2 s snapshot.
  Fix: `overflow-anchor: none` on the process list/cards container (and check the Services/Docker lists), and while a deep-link
  highlight is active keep the highlighted row stable (e.g. pin it in view after each snapshot, or freeze ordering until the next
  interaction). Verify live at 390x844 and 360x780 with a 100 ms position trace over 15 s.
R3-M4 (Gate 3 B M2) Phones: a stale-PID deep-link shows its "PID N is not in the current process list" notice above the viewport
  (top -151..-1771); the page stays at the Services scroll offset. Side effect of `selectTab(..., { reveal: false })`.
  Fix: when the PID is not found (or while "Looking for PID n"), scroll the notice into view; tests.
R3-M5 (Gate 3 A M1) Docker monitoring table clips Stop/Stats at 1280x800 depending on live text ("Up About a minute (healthy)",
  "· 1 restarts", "Hide stats"): scrollWidth 945-953 vs clientWidth 908. Also the already-known Services Reload clip at 1280
  (972 vs 934). Fix the layout so no action is clipped at 1280 and 1500 regardless of status text length (wrap or ellipsize the
  status/meta text with title tooltips, fixed-width action column, same "Hide stats"/"Stats" width), for both Docker and Services.
  Verify live at 1280x800 and 1500x950 after a stack restart and with Stats open.

## Lows (record in KNOWN-GAPS; fix only if trivial and safe)
G2A-L1 ADR stale on stack waits (now 25 s/member, 60 s floor, 300 s cap) → fix the ADR text (trivial).
G2B-L4 ADR main body also stale on the unbounded lane (systemd/Docker snapshots now latest-only) and misses Heartbeat/watchdog → fix ADR (trivial).
G2A-L2 run_job's Subscribe/StartUnit/... calls have no timeout (only JobRemoved wait is bounded) → wrap in call_timeout (small, do it).
G2A-L3 snapshot churn: PropertiesChanged on unlisted unit types marks dirty; per-unit property reads.
G2A-L4 ContainerStats topics not capped in the agent (logs capped at 32) → cap (small, do it).
G2A-L5 UI watchdog ignores a socket stuck CONNECTING → connect deadline 20 s (small, do it).
G2A-L6 journalctl stderr not drained while following (rare pipe-full block).
G2A-L7 / G2B-L5 PR and demo wording: "before any bus call" → name rules before any bus call, then read-only bus-side guard; "no call reached the simulator" → "no job or Engine write call reached the simulator" (fix wording, trivial).
G2B-L1 Docker events / systemd change streams are not re-attached when they end or when the capability comes back; falls back to the 30 s resync.
G2B-L3 DockerContainer request `name` unvalidated/unbounded → validate (≤ 255, Docker name charset, optional leading '/') (small, do it).
G3B-L1 360x780: action toast covers the modal's Close for 3.2 s.
G3B-L2 360: long token in modal outcome (org.freedesktop.systemd1.UnitInactive:) overflows the modal → overflow-wrap:anywhere (trivial).
G3B-L3 Docker port chips break mid-word on phones → white-space:nowrap per chip (trivial).
G3B-L4 / G3A-L6 "All" filter chip 36x44 (width < 44) on coarse pointers → min-width 44 (trivial).
G3B-L5 modal has no max-height/scroll; phone landscape pushes Close off screen → max-height + overflow:auto (trivial).
G3B-L6 log sheet with zero journal entries shows "Waiting for log lines…" forever (no "no entries" state).
G3B-L7 once, autoscroll paused itself after a socket drop (not reproduced).
G3B-L8 Start enabled on running units/containers and Stop on exited ones (no-op actions).
G3A-L1 1024x768: PID and Actions columns need sideways scroll; tab strip clips first tab label.
G3A-L2 "1 restarts" → "1 restart" (trivial).
G3A-L3 opening the Audit drawer closes the open log panel.
G3A-L4 `#token=…&tab=…&node=…` link drops tab and node after sign-in.
G3A-L5 audit toast covers the last log lines for a few seconds.
G3A note: HEAD commit title claims the row is kept on screen; drift is R3-M3 now.
