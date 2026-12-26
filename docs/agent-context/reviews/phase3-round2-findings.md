# Phase 3 (feat/phase3-epic-10 @ c8cce1d) round 2: Gate 2 A FAIL 0B/3M/7L, Gate 2 B FAIL 0B/3M/6L, Gate 3 PASS 0B/0M/5L
Owner rule: lows go to KNOWN-GAPS (no new round); mediums are fixed and re-reviewed.

## Mediums
(Status 2026-12-26: P3R2-M1 and lows B-L1..B-L3, A-L2/B-L4 fixed in e21d2e4. P3R2-M2..M5 and lows A-L5, G3-L1, G3-L2 fixed red d23ba0b then green 24570b6; none re-reviewed. Deferred lows are in KNOWN-GAPS. M5: the late-ActionResult replacement is not done, see KNOWN-GAPS.)
P3R2-M1 (both reviewers) reconcile re-adopts a change that was just confirmed or rolled back, from a stale FirewallStatus read before
  the switch lock: zombie countdown, new changes refused until the deadline, then a false "rollback failed: manual check needed (no
  pending firewall change)" broadcast (hub DB rejects with Conflict but the broker still broadcasts it). Where:
  crates/crabeye-agent/src/security/deadman.rs reconcile adopt branch (~426-449), security/mod.rs ~300-306.
  Fix: never adopt an id with any resolution in recent/unacked; re-read FirewallPendingList under the switch lock before adopting; when
  the active change has neither a pending record nor a resolution in the helper, finish it as resolved (outcome from the helper's view
  or "unknown") instead of leaving it active. Regression test like the reviewers' repro (apply, take status, confirm, ack,
  reconcile(&stale)).
P3R2-M2 (reviewer A) nft backend: deleting a managed rule always fails unless it is the last one: verify checks the rule id by handle,
  and render_table recreates the table so handles renumber (confirmed with real nft 1.0.9). Where: sec-helper firewall/mod.rs verify
  (~796-798). Fix: verify deletes (and adds) by the rule's `crabeye:<id>` comment from before.ruleset, not by handle; test with a fake
  nft that renumbers like real nft.
P3R2-M3 (reviewer A) a failing `ufw status` (xtables lock contention, iptables problem, timeout) makes a UFW host use the nftables
  backend (ufw_state None → Nftables because iptables-nft answers `nft -j list ruleset`); an AddRule then creates inet crabeye_managed on
  a UFW host, hidden from the UI afterwards. Where: firewall/mod.rs ~126-146, ~180-216. Fix: use nft only when UFW is not installed or
  reports `Status: inactive`; otherwise Unavailable/Restricted with the UFW error. Test.
P3R2-M4 (reviewer B M2; reviewer A L1) Effective Exposure: a rule scoped to an interface other than lo/tailscale0 is treated as applying to
  every interface: `deny in on wg0 ... 3306` makes 0.0.0.0:3306 FIREWALL_BLOCKED certain=true (under-reports exposure); an allow on one
  interface counts as reachable from the internet. Where: crabeye-proto/src/exposure.rs eval_chain (~196-220). Fix: a deny on a specific
  non-lo interface does not decide the verdict for other interfaces (skip / partial); an allow on a specific interface is a partial at
  Internet level; mark such verdicts uncertain; table rows for `in on eth0/wg0` deny and allow.
P3R2-M5 (reviewer B M3) Fail2ban actions (BanIp, UnbanIp, AddWhitelist, RemoveWhitelist) keep the hub's 10 s wait (UI 15 s) while the
  helper may take 20 s + the agent's margin: audit FAILED "timed out" for a change that completes. Where: hub api/rest.rs run_action
  timeout match; api/mod.rs:72; UI actionTimeoutMs. Fix: hub wait ≥ SEC_HELPER timeout + kill grace + margin (~30 s), UI ~5 s above;
  and let a late ActionResult for a timed-out security action replace the provisional failure if cheap (else KNOWN-GAPS). Tests.

## Lows: do if cheap
B-L1 broadcast a FirewallResolved only when the DB accepted it or the row is still pending. B-L2 ack FirewallResolved only on Ok,
Conflict or NotFound (not on busy/I/O errors). B-L3 record_firewall_pending must skip cache/broadcast when the row is already final.
A-L2 / B-L4 apply failed + restore failed: remember the resolution in `recent` (or refuse Confirm for such records) so reconcile does
not offer Confirm for a change that never applied. A-L5 state-directory error message has a run of spaces. G3-L1 Docker-bypass badge
overlaps its neighbour at 390/360 (allow wrapping). G3-L2 rollback dialog wording before dispatch should be future tense
("Rolls the change back now: the previous rules are restored").

## Lows: record in KNOWN-GAPS
A-L3 a source of 0.0.0.0/0 or ::/0 is written as "from any" (covers both families) while the guard treats it as one family.
A-L4 resolve_locked holds the switch mutex up to ~55 s across rollback retries (confirm/snapshot wait behind it).
A-L6 refreshAudit removes a countdown whose row is final without a resolution report; the agent's 5 s re-send adds it back (flicker).
A-L7 the UFW restore default-policy check passes silently when `ufw status verbose` cannot be parsed.
B-L5 ProtectedIps::normalized caps operators at 16 (extra operator addresses silently left out).
B-L6 "banned … ago" compares the agent's banned_at with the browser clock (skew).
G3-L3 firewall card lags 1-2.5 s behind the resolved banner. G3-L4 focus to <body> after Dismiss on the resolved banner, after a
keyboard PID deep-link and the container link. G3-L5 deny/any with no port/source/interface is disabled with only the generic hint;
the Ban form accepts fe80::1, ::127.0.0.1, 64:ff9b::7f00:1 (not operator-path lockouts).
