# Decisions index

Read this; open a record in `decisions/` only when you need the detail.
Newest first, one line per file in `decisions/`: `- YYYY-MM-DD [slug](decisions/YYYY-MM-DD-slug.md) — the decision in one line.`

- 2026-12-25 [architecture-and-phase1](decisions/2026-12-25-architecture-and-phase1.md) — Native Rust outbound agents + 24/7 Rust Hub (SQLite) on `agent-hub` + Tauri v2 React UI, least-privilege `AmbientCapabilities`, defense-in-depth tokens over Tailscale, Phase 1 = Process/Permissions/Vitals + guarded `SignalProcess` action with audit log.
