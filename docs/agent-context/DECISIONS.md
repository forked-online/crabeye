# Decisions index

Read this; open a record in `decisions/` only when you need the detail.
Newest first, one line per file in `decisions/`: `- YYYY-MM-DD [slug](decisions/YYYY-MM-DD-slug.md) — the decision in one line.`

- 2026-12-25 [phase4-storage-smart](decisions/2026-12-25-phase4-storage-smart.md) — one pool per filesystem (dedupe by `major:minor` then fsid/UUID, subvolumes and binds nested), pseudo/tmpfs hidden, network/FUSE never `statvfs`'d; whole-disk I/O with 512 B sectors; SMART classified in proto inside the helper (`SmartRead`, `-n standby`, 10 min cache, 60 s floor, hub 10 s guard, only while the tab is open); `DockerPrune` = stopped unprotected containers one by one (`v/force/link=false`), dangling images, build cache `all=true`, never volumes; `SEC_HELPER_PROTOCOL` stays 1.

- 2026-12-25 [phase3-security-helper](decisions/2026-12-25-phase3-security-helper.md) — one root helper (`crabeye-sec-helper`, typed JSON, zero shell, fixed tool paths) behind one no-argument sudoers line; Fail2ban via `fail2ban-client` argv + read-only SQLite and a managed `jail.d` whitelist; UFW or Crabeye's own `inet crabeye_managed` table; snapshot before every change and a dead-man's switch in the agent (60 s, rollback on hub loss, restart recovery, optional root sweeper); hub audits before dispatch with hub/operator addresses.

- 2026-12-25 [phase2-systemd-docker-streams](decisions/2026-12-25-phase2-systemd-docker-streams.md) — systemd via zbus and Docker via an allowlisted bollard wrapper, guardrails in the agent, refcounted on-demand streams with bounded rings and drop counters, single-use WS tickets, SQLite off the async runtime; addendum: the `--showcase` node is a second real agent against `crabeye-sim`, plus `journalctl_path` and `[host_info_override]` agent config.

- 2026-12-25 [architecture-and-phase1](decisions/2026-12-25-architecture-and-phase1.md) — Native Rust outbound agents + 24/7 Rust Hub (SQLite) on `agent-hub` + Tauri v2 React UI, least-privilege `AmbientCapabilities`, defense-in-depth tokens over Tailscale, Phase 1 = Process/Permissions/Vitals + guarded `SignalProcess` action with audit log.
