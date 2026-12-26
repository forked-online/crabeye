# Phase 3: the security helper, sudoers rule and dead-man's switch (2026-12-25)

Status: accepted (Epic #10; P3-M1 contract, P3-M2 helper, P3-M3 agent + hub, P3-M5 showcase).
Detail and the edge-case matrix: `plans/2026-12-25-phase3-implementation-plan.md`
(sections 3 to 7, 10, 13). The UI (P3-M4) builds on the frames described there.

## Context
Fail2ban and the firewall need root; the agent runs as the unprivileged user
`crabeye` and must never become a remote shell. A firewall edit is also the one
action that can cut the operator off from the box they are fixing.

## Decisions
- **One privileged binary, one sudoers line.** `crates/crabeye-sec-helper` is the
  only Crabeye code that runs as root. The agent runs
  `/usr/bin/sudo -n /usr/local/libexec/crabeye-sec-helper` with no arguments and a
  cleared environment; `deploy/sudoers/crabeye-sec` allows exactly that path with
  an empty argument list (`""`), `env_reset`, `!setenv`, no wildcard, no `ALL`
  command (drift-checked by a test). Shipped, never installed.
- **Typed JSON, zero shell.** One request on stdin (≤ 64 KiB, unknown fields and
  other versions refused), one response on stdout (exit 0/1). Every value is a
  validated type (`JailName`, `IpAddr`, `Cidr`, `PortRange`, `InterfaceName`,
  `ChangeId`). Tools run at fixed absolute paths (`fail2ban-client`, `ufw`, `nft`,
  `sshd`) with `PATH=/usr/sbin:/usr/bin:/sbin:/bin`, `LC_ALL=C`, capped output and
  a 15 s timeout. The guards of `crabeye-proto` run three times: hub, agent, helper
  (the helper with its own fresh firewall read; protected ranges hold even with
  empty `protected` lists).
- **Fail2ban without pickle or the socket (D8, D9).** `fail2ban-client` argv for
  status/get/set, and a read-only SQLite open of its database
  (`SQLITE_OPEN_READ_ONLY`, the equivalent of `mode=ro`, plus `query_only`; never
  `immutable`, the database is live), schema detected by `PRAGMA table_info`
  (`bips`, `bans`, 0.9 `bans`). The whitelist lives in one managed file
  `jail.d/99-crabeye-whitelist.local` using `%(known/ignoreip)s` (the user's own
  `ignoreip` is kept), written atomically (temp in the same directory → fsync →
  rename → directory fsync; header required, symlink refused) and live-applied
  with `addignoreip`/`delignoreip`; no `reload`.
- **Firewall backends.** UFW when active (strict argv; deny/reject prepended, D10;
  managed rules carry `comment crabeye:<change id>`); otherwise Crabeye's own
  nftables table `inet crabeye_managed` written as a whole file with `nft -c -f`
  then `nft -f` (one transaction), always starting with a protected preamble
  (lo, established, tailscale0, `100.64.0.0/10`, `fd7a:115c:a1e0::/48`, the SSH
  ports). No other table is ever touched. No backend → Unavailable with the
  "no firewall filters incoming traffic" warning.
- **Dead-man's switch in the agent (D6, D7, D13).** The helper snapshots
  (`user.rules`, `user6.rules` and, as built, `/etc/default/ufw`; or the managed
  table) and writes the pending record, both fsynced, before any change; applies;
  verifies; restores on failure (`apply_failed` / `rollback_failed`). The timer
  lives in the agent runtime (default 60 s, `firewall_confirm_timeout_ms`
  10 000..300 000; the showcase uses 10 s), so it fires with no hub or UI. One
  async mutex serialises apply, confirm, rollback, deadline, hub loss and
  recovery. The apply verdict is `pending` + `ActionReport::FirewallPending`
  (HTTP 202); the change's audit row is finalized by `FirewallResolved`
  (`succeeded` / `rolled_back` / `failed`, exactly once) and acknowledged with
  `FirewallResolvedAck`; resolutions are re-sent on every reconnect until acked.
- **Open questions closed.** Q1: no silent whitelist seeding (the UI offers a
  one-click "whitelist the tailnet"). Q2: losing the hub session that applied a
  change rolls it back at once (`rolled_back_hub_lost`). Q3: `X-Forwarded-For` is
  ignored; the operator address is the TCP peer of the request plus every open
  `/ws/ui` socket. Q4: no UI fix for the Docker bypass in Phase 3 (the exposure
  row explains the manual fix: bind to `127.0.0.1` / the tailnet IP or a
  `DOCKER-USER` rule). Q5: the root sweeper (`crabeye-sec-sweep.timer`, every
  15 s, 5 s grace) is documented as recommended, never installed.
- **Restart recovery.** On start the agent reads the helper's pending records:
  expired → rolled back (`agent_restart`); time left → resumed, capped by the
  configured timeout, and rolled back if no hub session comes within 10 s
  (`hub_lost`). Rollbacks are retried 1 s / 2 s / 4 s, then `rollback_failed`
  ("manual check needed"), leaving the record for the sweeper or the next start.
- **Hub addresses.** The hub's own addresses are its bound address (when not
  unspecified) plus `--public-ip` (repeatable); the agent adds the peer address
  of its own WebSocket connection. They travel in `ExecuteSecurityAction`.
- **Hub-side guard.** After the pending row and before dispatch: ban / whitelist
  guards, a cached pending change on the node, and `firewall_change_refusal`
  against the cached Security snapshot (or, without one, the blocking-rule guard
  against port 22). A refusal is finalized `denied` with nothing dispatched.

## As built (added during P3-M2 to P3-M5)
- **The agent's systemd sandbox must be widened for sudo.** sudo cannot gain
  root under `NoNewPrivileges=yes`; a root child keeps the agent's capability
  bounding set (no `CAP_NET_ADMIN` → no UFW/nft) and `ProtectSystem=strict`
  makes the helper's files read-only. `deploy/systemd/crabeye-agent.service.d/10-sec-helper.conf`
  (shipped, never installed) relaxes exactly that; the typed helper API stays
  the boundary.
- **A missing helper is Unavailable without running sudo** (the agent checks the
  path first), so nodes without the helper never log sudo attempts.
- **`direct` mode** (`[sec_helper] mode = "direct"`, a validated absolute `path`
  and `test_config`) runs the helper without sudo; sudo mode accepts only the
  shipped path and no test config. The showcase uses it to run the REAL helper
  unprivileged against `crabeye-sim`'s stand-ins; run unprivileged for real, the
  helper answers Restricted.
- **Test overrides** come only from `CRABEYE_SEC_HELPER_TEST_CONFIG` (validated:
  absolute, canonical, owned by the invoking uid, tools executable) and are a hard
  error as root. Helper tests use a scripted fake tool (`crabeye-sec-fake-tool`,
  records argv / environment / file arguments) and never touch `/etc` or a real
  firewall.
- **UFW's default policy is part of the snapshot** (`/etc/default/ufw`), so a
  rolled-back `SetDefaultIncoming` restores it byte for byte.
- **Exposure in the showcase**: the simulator seeds a foreign `deny 9187/tcp`
  ahead of `allow in on tailscale0`, because with a tailscale0 allow first every
  other port is correctly TAILNET_ONLY, never FIREWALL_BLOCKED.

## Consequences
- Every security action is audited before dispatch, guarded three times, and a
  firewall edit undoes itself unless a human confirms connectivity.
- A hub restart during the confirmation window rolls the change back (safe
  direction). An agent that dies and never returns needs the sweeper timer.
- The helper was verified against fakes only (no fail2ban/ufw/sudo here): see
  KNOWN-GAPS.

## Addendum (2026-12-25, review round 1)

**The helper keeps running in the agent's namespace (sudo child).** Considered: a
socket-activated root unit (`crabeye-sec-helper.socket` + `@.service`, the agent
connecting to a Unix socket), which would let the agent keep `NoNewPrivileges=yes`
and its own narrow sandbox. Not taken now: it is a second transport for every
helper call (and for Phase 4's SMART op built on the same runner), a second unit
to install and sandbox, and the per-call sudo model already gives one typed,
audited entry point. What makes apply AND rollback work under the shipped
`ProtectSystem=strict` sandbox instead:
- every write the helper or `ufw` makes lands on a path the drop-in names:
  `-/var/lib/crabeye-sec -/etc/fail2ban/jail.d -/etc/ufw -/etc/default/ufw /run`
  (`-` = skipped when missing, so the agent starts on hosts without Fail2ban or
  UFW; `/run` always exists);
- `/etc/default/ufw` is bind-mounted alone, so its directory stays read-only and a
  rename onto it fails (EROFS/EBUSY): a restore writes a file only when it differs
  from the snapshot, atomically where the directory is writable, otherwise in
  place (as `ufw` itself does); `ufw` writes its own files via `/tmp` (private)
  and copies in place, which the same paths allow;
- the state directory cannot be created inside the sandbox: the README creates
  it (0700, root) first, and the helper refuses one another user can write.
A lint test checks every shipped unit for optional paths without `-`, and a
restore test runs with a read-only parent directory.

**Crash safety.** Records are atomic; `change.json` precedes the snapshot; a
snapshot marks absent files explicitly; reads have no side effects and a locked
`tidy` removes only resolved leftovers and directories without a record (nothing
was applied before the record). An unreadable record fails closed: it is pending
with its time up and its snapshot is restored. Test-only crash points prove each
step of apply and rollback ends restored by the next run.

**Timeouts, layered.** Helper: one deadline per run (20 s, lock wait included);
tools get the time left (at most 15 s); an apply changes nothing once less than
the restore reserve (8 s, at most half) is left; SIGTERM ends the current tool and
the run. Agent: waits deadline + 5 s, then SIGTERM (sudo relays it) and SIGKILL
after 2 s, always reaping; an apply with no answer reads the helper's records
(10 s) and adopts, reports or fails; every snapshot reconciles with the helper's
status (adopts unmanaged records, fetches resolutions the sweeper made). Hub:
2 x (25 + 2) + 10 + 6 = 70 s; a later `FirewallResolved` replaces a provisional
failure (hub timeout, startup sweep, outcome unknown) or a `rollback_failed`,
never a denial or final verdict. The startup sweep leaves firewall change rows
younger than 15 minutes pending.

**Lockout surface.** The nft preamble also accepts IPv6 ND/RA (hop limit 255),
MLD from link-local, ICMP/ICMPv6 errors and DHCP/DHCPv6 replies; UFW's
`before*.rules` are never written. SSH ports add `sshd -T` ListenAddress ports,
`ssh.socket`/`sshd.socket` ListenStream ports and the agent's `/proc` view
(`extra_ssh_ports`, add-only). Default deny needs SSH from both families and
`tailscale0` for TCP and UDP from both families.
