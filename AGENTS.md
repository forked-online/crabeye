# Crabeye — Repo Instructions

## Agent Context & Resume Point
- Read `docs/agent-context/STATUS.md` first on every session.
- Indexes: `docs/agent-context/DECISIONS.md`, `docs/agent-context/BLOCKERS.md`, `docs/agent-context/KNOWN-GAPS.md`.
- Plans live in `docs/agent-context/plans/`; durable architectural decisions in `docs/agent-context/decisions/`.
- Human feature tours live in `docs/human/` (update when a phase/module ships).
- Commits are gated by the `agent-context` commit-msg hook: stage a `docs/agent-context/` update or end the commit message with `Agent-Context: n/a — <reason>`.

## Verify Loop
- Rust: `cargo check --workspace && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`
- UI (`apps/ui`): `pnpm exec tsc --noEmit && pnpm test`

## Security & Runtime Invariants
- Never construct shell commands (`sh -c`, `bash -c`). Use direct OS interfaces (`/proc`, D-Bus, Unix sockets) or strict `Command::new(...).arg(...)` with validated typed arguments.
- Agent actions must enforce guardrails server-side (PID-reuse `start_time_ticks` check, protected daemon list including `sshd`/`tailscaled`/`systemd`/`crabeye-*`) and write Hub `audit_log` before dispatch.
- All agent tests must pass unprivileged (graceful `SocketVisibility::Restricted` fallback on `EACCES`).
- Branch feature work off `origin/main`; never commit directly to `main`/`master`.
