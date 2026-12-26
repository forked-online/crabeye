# CrabEye handover (2026-12-26)

The owner stopped the review loop on 2026-12-26 and asked for every phase to be shipped as a PR so a
fresh agent can take over. This file is the cold-start brief. Read it first, then `STATUS.md`,
`KNOWN-GAPS.md` and the plan and spec for the phase you pick up.

**To the next agent:** implement everything that is left against the plans and specs listed below,
with the same red→green TDD and review gates, and keep this file, `STATUS.md`, `KNOWN-GAPS.md` and
each PR's description consistent with each other. Nothing is merged to `main` yet. Do not merge
unless the owner asks; when they do, merge in stack order (#1, #8, #13, #14, #15), retarget each PR to
`main` as its base merges, and re-run Gate 1 after each retarget.

## The PR stack

| PR | Branch | Base | Epic | State |
|---|---|---|---|---|
| [#1](https://github.com/forked-online/crabeye/pull/1) | `chore/phase1-foundation` | `main` | foundation | Open, not merged. |
| [#8](https://github.com/forked-online/crabeye/pull/8) | `feat/phase1-epic-2` | `chore/phase1-foundation` | #2 Processes & Permissions | All four gates passed (Gate 4 at 5732a11). Merge-ready once #1 merges. |
| [#13](https://github.com/forked-online/crabeye/pull/13) | `feat/phase2-epic-9` | `feat/phase1-epic-2` | #9 systemd + Docker | Review rounds 1–5 done; round 5 was clean twice (Gate 2 and Gate 3) at beaba9d. Gate 4 failed only on the stale human tour; refreshed 2026-12-26, Gate 4 re-check pending. |
| [#14](https://github.com/forked-online/crabeye/pull/14) | `feat/phase3-epic-10` | `feat/phase2-epic-9` | #10 security | WIP. Built; review round 1 fixed; round 2: Gate 3 passed, Gate 2 found 5 mediums, 1 fixed (not re-reviewed), 4 open. |
| [#15](https://github.com/forked-online/crabeye/pull/15) | `feat/phase4-epic-11` | `feat/phase3-epic-10` | #11 storage | Phase 3 merged in; Gate 1/3 green and own Gate 2 clean (2026-12-26); Neon review mediums fixed (2026-12-26); Gate 4 pending. Draft. |

Each branch contains the ones below it (Phase 3 merged Phase 2 at beaba9d; Phase 4 merged Phase 3 at
c8cce1d). After you change a lower branch, merge it up (`git merge --no-ff`) into the branches above.

## Where the plan and spec live

| Phase | Spec (scope) | Plan (design, decisions, edge-case matrix) | ADR |
|---|---|---|---|
| 1 | `plans/2026-12-25-phase1-working-demo-spec.md` | `plans/2026-12-25-phase1-implementation-plan.md` | `decisions/2026-12-25-architecture-and-phase1.md` |
| 2 | `plans/2026-12-25-phase2-spec.md` | `plans/2026-12-25-phase2-implementation-plan.md` (matrix §9) | `decisions/2026-12-25-phase2-systemd-docker-streams.md` |
| 3 | `plans/2026-12-25-phase3-spec.md` (on #14) | `plans/2026-12-25-phase3-implementation-plan.md` (matrix §13, decisions §14) | `decisions/2026-12-25-phase3-security-helper.md` |
| 4 | `plans/2026-12-25-phase4-spec.md` (on #15) | `plans/2026-12-25-phase4-implementation-plan.md` (matrix §13, decisions §14) | `decisions/2026-12-25-phase4-storage-smart.md` |

Paths are under `docs/agent-context/`. Review findings from every round are in
`docs/agent-context/reviews/` (Phase 2 rounds on #13, Phase 3 rounds on #14). UI design reference:
`plans/crabeye-ui-prototype.html` and `plans/crabeye-design.html`. Human tours: `docs/human/`.
Showcase guide: `docs/guides/showcase.md`.

## What is left, per phase

### Phase 2 (#13): tour refreshed, Gate 4 re-check left
- The stale-tour docs fix is done (2026-12-26, on `agent-hub`): `tour.html` has the real counts
  (358 Rust, 214 UI + 1 skipped, 18 and 38 demo checks), the container-runtime units and the type and
  power-unit rules, the full `LogBatch` fields, 25 s per member stack waits (60 s floor, 300 s cap), 15
  system units, and no "a few lines can show twice". `img/01-services.webp`, `img/12-phone-services.webp`
  and `img/05-deeplink-row.webp` were retaken (runtime units show Protected; the deep-link row has no user
  or cgroup).
- Left: a Gate 4 re-check (docs only) by the coordinator.
- Found and fixed on the way: `local-demo` reported `docker: Unavailable` on `agent-hub` because the Docker client did not negotiate the API version (Engine 29.7.2 is older than bollard's default 1.57); `Engine::connect` now negotiates. Counts are now 358 Rust tests.

### Phase 3 (#14): four review findings, then two more review rounds
Round 2 findings are in `reviews/phase3-round2-findings.md`.
- **P3R2-M1:** fixed in e21d2e4 (tests pass, not re-reviewed). A stale status could re-adopt a change
  that was just confirmed.
- **P3R2-M2 (fixed, not re-reviewed):** on the nftables backend, deleting a managed rule fails unless it is the last
  one. Verify by the `crabeye:<id>` comment, not the handle.
- **P3R2-M3 (fixed, not re-reviewed):** a failing `ufw status` makes a UFW host fall back to the nftables backend.
- **P3R2-M4 (fixed, not re-reviewed):** Effective Exposure treats an interface-scoped rule (`in on wg0`) as applying to
  every interface.
- **P3R2-M5 (fixed, not re-reviewed; late-result replacement left in KNOWN-GAPS):** Fail2ban actions keep the hub's 10 s wait while the helper may take 20 s.
- The cheap round 2 lows (A-L5, G3-L1, G3-L2) are fixed; the rest are in KNOWN-GAPS. Red d23ba0b, green 24570b6.
- Then Gate 2 and Gate 3 until two clean passes, then Gate 4.

### Phase 4 (#15): reviews not done
- Done 2026-12-26: Phase 3's latest (dc16b0d) is merged into Phase 4.
- 2026-12-26 own pass: Gate 2 clean (0 blockers, 0 mediums) and Gate 3 clean on the showcase and the real agent-hub; still owed: an independent full-stack review (coordinator), then Gate 4.
- Then the usual fix loop and Gate 4. Open items the builders noted are in KNOWN-GAPS (Phase 4
  entries).

### Not started anywhere
- Real-hardware checks: the Tauri run and bundle (`apps/ui/src-tauri` only passes `cargo check` on
  `agent-hub`), the VPS deploy (`vmi3115148`), Omarchy/Btrfs storage screenshots (Phase 4).
- Running against a real systemd, polkitd, Docker, fail2ban, UFW/nft and smartctl host: everything
  was verified against fakes and the simulator only.
- GitHub child issues for Epics #9, #10 and #11 (Epic #9 asked for them before execution).

## How to run things

Toolchain: Rust 1.100.1 (`rust-toolchain.toml`), Node 25/26 with pnpm 10. Tests run unprivileged.

```
cargo check --workspace && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace
cd apps/ui && pnpm install --frozen-lockfile && pnpm exec tsc --noEmit && pnpm test && pnpm build
./scripts/demo.sh --check                 # real host data, graceful Unavailable states
./scripts/demo.sh --showcase --check      # adds the simulated vps-showcase node (needs dbus-daemon)
./scripts/demo.sh --showcase              # interactive; prints the dashboard URL with #token=
CRABEYE_DEMO_BIND=127.0.0.1:7600 ./scripts/demo.sh --showcase   # another port
```

The D-Bus tests need the `dbus-daemon` binary and fail without it unless `CRABEYE_SKIP_DBUS_TESTS=1`.
One agent systemd test was seen to fail once with "Connection refused" on its fake bus under heavy
parallel load and pass on rerun (KNOWN-GAPS).

## The review gates the owner asked for

Every PR passes:
1. **Gate 1:** the commands above.
2. **Gate 2:** a fresh adversarial line-by-line review.
3. **Gate 3:** a fresh live browser pass at 1500x950 and 390x844 on the showcase.
4. **Gate 4:** two consecutive clean passes, clean history, docs, and the PR template (WHAT, WHY,
   CHANGES, HOW VERIFIED, BEHAVIOR BEFORE/AFTER, RISK / ROLLBACK, REVIEW FOCUS, KNOWN GAPS /
   FOLLOW-UPS).

Owner rule since 2026-12-25: low findings go to KNOWN-GAPS without another round; blockers and
mediums are fixed and re-reviewed from scratch.

## Guardrails (owner's words)

No `sh -c`/`bash -c`; unprivileged tests; server-side PID-reuse and protected-daemon checks; Hub
`audit_log` before dispatch; no commits to `main`; no AI attribution trailers. Never run `sudo` or
touch a live `/etc` or live daemons outside temp dirs and fixtures. Never modify a test just to make it
pass. If the same fix fails twice, write the failed hypothesis to `docs/agent-context/blockers/`.
Commits follow Conventional Commits, red then green, and satisfy the agent-context hook (stage a
`docs/agent-context/` file or end with `Agent-Context: n/a — <reason>`).

## Owner action items
- Every PR description edited from the previous environment ends with a "Generated by Claude Code"
  footer that the environment appended; delete it on GitHub if unwanted. PR #13's footer was removed on
  2026-12-26; check #1, #8, #14 and #15.
- Every commit is authored "Claude <noreply@anthropic.com>"; changing that needs a force-push.
