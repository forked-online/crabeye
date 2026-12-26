# Phase 3 (feat/phase3-epic-10 @ dc6bc9e) round 1 findings: Gate 2 FAIL 4B/5M/13L, Gate 3 FAIL 0B/1M/9L
Owner rule: lows go to KNOWN-GAPS (no new round); blockers/mediums are fixed and re-reviewed.

## Blockers
P3-B1 An apply that outlives the agent's 20 s helper timeout is never rolled back (reproduced). agent security/deadman.rs apply's
  Err arm records FAILED and sets no active/timer; helper.rs timeout+kill_on_drop; in sudo mode killing sudo doesn't stop the root
  helper, so the apply finishes with a pending record the agent ignores until restart; every later change denied ("another firewall
  change awaiting confirmation"); UI stuck at "Time is up"; Rollback says "no pending firewall change". Fix: on any non-definitive
  answer (timeout, no JSON, Restricted after spawn) call FirewallPendingList and adopt the record for this change id (start its timer)
  or roll it back; also reconcile against the helper's pending list on each snapshot/tick. Test with a slow fake tool + short timeout.
P3-B2 With the shipped systemd drop-in every UFW rollback fails: helper runs in the agent's mount namespace (ProtectSystem=strict);
  ReadWritePaths=/etc/default/ufw bind-mounts only the file; restore() rewrites /etc/default/ufw via NamedTempFile::new_in("/etc/default")
  → EROFS (and rename onto a bind-mounted file fails anyway) → ufw reload never runs → live firewall keeps the change → rollback_failed.
  Fix: rewrite /etc/default/ufw in place (open, truncate, write, fsync, like ufw does) or restore the policy via `ufw default <p> incoming`;
  consider whether the helper should run outside the agent's namespace (separate root unit/socket) — decide, document. Test that restore
  works when the parent dir is not writable (simulate with a read-only dir in the fake root where possible).
P3-B3 Following the README makes the agent fail to start: ReadWritePaths= entries without '-' must exist (226/NAMESPACE);
  /var/lib/crabeye-sec is never created; /etc/fail2ban/jail.d missing on hosts without fail2ban; /etc/ufw and /etc/default/ufw on nft-only
  hosts. Fix: '-' prefix optional paths; README `install -d -m 0700 -o root /var/lib/crabeye-sec`; a test that lints the drop-in.
P3-B4 nft default-deny drops IPv6 neighbour discovery (and DHCP/DHCPv6 replies): delayed lockout the switch can't catch.
  firewall/nft.rs::render_table preamble lacks icmpv6 nd-neighbor-solicit/advert, nd-router-advert (and router-solicit as needed),
  ipv6-icmp errors (destination-unreachable, packet-too-big, time-exceeded, parameter-problem), IPv4 ICMP essentials, DHCPv4 (udp 68 from
  67) and DHCPv6 (udp 546 from 547) replies. Fix + tests on the rendered table. Check the UFW path too (UFW's before.rules already allow
  these by default — confirm Crabeye never removes them).

## Mediums
P3-M1 Hub firewall timeout 30 s < agent path (FirewallStatus ≤20 s + apply ≤20 s + lock wait): row finalized FAILED "timed out" while
  the change applies; later FirewallResolved hits Conflict and is dropped. Fix: timeout ≥ 2× helper timeout + margin, and let
  FirewallResolved overwrite a "timed out" row (and fix the UI client timeout accordingly).
P3-M2 sshd -T parsing ignores `listenaddress host:port` (ListenAddress 0.0.0.0:2222 still prints `port 22`): helper protects only 22, lets
  "deny 2222" through; nft preamble uses only helper ports; agent's /proc union can miss ssh.socket owned by pid 1. Fix: parse listenaddress
  ports (IPv4, [IPv6]:port), and let the agent pass extra SSH ports the helper may only ADD.
P3-M3 Pending record rewritten non-atomically after apply (write_record uses File::create); unreadable records silently skipped → applied
  change invisible and never rolled back. Fix: atomic_write; treat an unreadable record as pending (fail closed) and roll back from its
  snapshot.
P3-M4 Fail2ban snapshot runs 3 + 5×jails sequential fail2ban-client processes; ~8-10 jails exceed the 20 s timeout (whole view Restricted);
  in sudo mode each timeout orphans a root helper. Fix: fewer calls (on-demand per-jail settings), an overall deadline inside the helper,
  no orphans (helper enforces its own deadline and exits; agent never leaves helpers running).
P3-M5 Default-deny guard accepts an IPv4-only SSH allow (`from 0.0.0.0/0` counts as anywhere): SSH over IPv6 locked out. Fix: require
  both families (no source, or both 0.0.0.0/0 and ::/0); same for tailscale0 allow protocol (L6 below: make it TCP+UDP or any).
P3-M6 (Gate 3) Phone 390x844: banned-IP list squeezed into half the card (tr.sub-row is a 2-col grid; td colSpan=4 sits in one column:
  153 of 342 px); Unban wraps "Unba / n". Fix: full-width stacked cards on phones; verify live at 390 and 360.

## Lows: do if cheap
G2-L6 tailscale0 check in the default-deny guard ignores protocol (fold into P3-M5). G2-L10 timeout message "within 0 s" for sub-second
timeouts. G2-L3 hub firewall_pending cache never expires if a resolution is lost → expire it after deadline + margin. G3-L3 Confirm modal
stays enabled after the change already rolled back → disable with the reason. G3-L5 Docker-bypass reason text loses the verb
(exposure.rs ~400). G3-L7 Ban input keeps the address after success → clear. G3-L9 Port placeholder truncated → shorter.

## Lows: record in KNOWN-GAPS
G2-L1 sweeper success after rollback_failed reaches the agent only on restart and is dropped by Conflict. G2-L2 hub loss during an
in-flight apply binds the change to no session → rolls back at the deadline, not at once. G2-L4 adding a managed rule identical to a
foreign UFW rule may relabel it. G2-L5 UFW prepended port denies also hit tailscale0/tailnet sources (nft preamble prevents it).
G2-L7 agent's own hub IP captured only for plain TCP, not TLS. G2-L8 README overstates protection against a compromised crabeye user
(it can confirm its own changes, 600 s timeout, open the firewall; NoNewPrivileges=no makes setuid binaries usable; /run rw broader than
needed). G2-L9 sudo log noise (~2 sudo calls / 10 s; consider `Defaults!CRABEYE_SEC !log_allowed`). G2-L11 tool::run joins reader
threads after a kill; a grandchild holding the pipes can stall it. G2-L12 live per-jail whitelist remove can drop an address still listed
globally; partial live-apply failure audited FAILED after the file was written. G2-L13 countdown bar only for the selected node.
G3-L1 focus to <body> after an automatic rollback. G3-L2 Exposure container link only switches tabs (no highlight). G3-L4 live region
speaks every second of the last 10 s (spec: every 15 s and at 10 s). G3-L6 rule-chip highlight never clears. G3-L8 showcase sshd bans go
"overdue" ~8 min after boot; recidive time lacks a date.
