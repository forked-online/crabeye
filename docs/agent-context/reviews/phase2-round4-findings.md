# PR #13 round 4 findings at 1530f97 (Gate 2 A/B FAIL 1M each; Gate 3 A FAIL 1M, Gate 3 B PASS)
Owner rule: lows go to KNOWN-GAPS (no new round); mediums are fixed and re-reviewed.

## Mediums
R4-M1 (Gate 2 B + Gate 3 A) Desktop: after a PID deep-link, scrolling away with the mouse wheel / trackpad / scrollbar does not end the
  highlight pin (only pointerdown/keydown end it), so on each 2 s snapshot the page scrolls by however far the off-screen highlighted
  row moved (0→904, 0→3845 px...). Where: apps/ui/src/components/ProcessPermissionsTable.tsx ~135-186 (layout effect scrollBy per
  commit; scroll listener moves the baseline; highlight ends on pointerdown/keydown only).
  Fix: stop pinning as soon as the operator scrolls themselves (wheel, touchstart/touchmove, scrollbar drag, PageUp/Down/Home/End
  already end it): e.g. listen to wheel + touchstart, and treat any scroll event whose position is not where the last pin scrollBy
  left the page as the operator's → end the pin (keep the highlight styling if you like, but never scroll again). Optionally also end
  the pin after ~15 s. Keep the phone behaviour that passed round 4 (row held within ~2 px for 15 s with no input). Tests: a scroll the
  pin did not cause, then a re-sort, produces no scrollBy; wheel ends the pin.
R4-M2 (Gate 2 A) The unit guard falsely refuses Start/Restart when the stop walk reaches a protected NAME that is stopped or not
  installed. Where: crates/crabeye-agent/src/systemd/guard.rs ~340-351 (stop_side: name_protection_reason runs before the unit's
  facts are read and ignores state); start_side ~303-306 feeds Conflicts=/ConflictedBy= into it.
  Real cases: chronyd.service Conflicts=ntpd.service systemd-timesyncd.service (Arch/Fedora/RHEL): restart chronyd DENIED while
  timesyncd is inactive; nginx Conflicts=shutdown.target and shutdown.target RequiredBy=systemd-poweroff.service (inactive but loaded
  on real systemd): every Start of a default-dependencies service DENIED.
  Fix: in stop_side read facts first; refuse a protected name only when the unit is loaded and not down (active/activating/
  deactivating/reloading/refreshing) or its state cannot be read (fail closed); keep expanding STOP_PROPAGATES through down units;
  treat not-found as a no-op. Model shutdown.target RequiredBy=systemd-poweroff.service (+ reboot/halt) in crabeye-sim (and make sure
  the showcase start/restart checks still pass and the protection denials still hold). Tests: Start/Restart of a unit that Conflicts=
  a protected unit succeeds while that unit is inactive or not-found and is denied while it is active; a cascade through an inactive
  unit to an active protected unit is still denied; a default-dependencies service starts while systemd-poweroff.service is loaded;
  power-unit pull-ins on start are still refused.

## Lows: do these (cheap, real)
R4-L1 (G2 A+B) Pending audit rows can be stranded by a hub stop/crash after the client left (detached run_action task dropped at
  shutdown; no startup sweep). Fix: at hub startup finalize leftover pending rows as FAILED "hub restarted before the verdict;
  outcome unknown" (except Phase 3 firewall rows if present on this branch — Phase 2 has none), and track action tasks so graceful
  shutdown waits for them (bounded). Correct the ADR "never pending" wording to match. Test.
R4-L2 (G2 A+B) run_job: guard 1.5 s + four 5 s call timeouts + 8 s job wait can reach ~29.5 s vs the hub's 10 s unit wait. Fix: one
  overall deadline below the hub's wait (e.g. 9 s) shared by all calls, with the precise verdicts kept. Test.
R4-L3 (G2 A) execute_container checks protection on the inspect name only; snapshot/stack restart use all names incl. link aliases.
  Fix: use the same container_protection_any over all names in execute_container. Test.
R4-L4 (G2 A+B) Docs: KNOWN-GAPS round 3 entry wrongly says the PR still has old wording (drop that line). The lead fixes the PR text
  (RISK line "protected lists checked before any bus or socket call", and the allowlist source-scan sentence).

## Lows: record in KNOWN-GAPS (concise)
G2B-R4-L3 deep-link focus lands on <body> and screen readers hear nothing (also G3A R4A-L3, after dismissing the stale-PID notice).
G2A-R4-L3 journalctl child inherits the agent's ambient capabilities (CAP_DAC_READ_SEARCH etc.), so it can read every journal without the systemd-journal group the docs mention.
G3B-R4-L1 action toast covers the modal's Close in phone landscape too (844x390), not only 360x780.
G3B-R4-L2 inserting a banner/notice into the log panel pushes the newest line out of view (58-125 px) until the next line.
G3B-R4-L3 modal text breaks mid-word (container names, UnitInactive) after overflow-wrap:anywhere; prefer overflow-wrap:break-word plus anywhere only for long tokens.
G3B-R4-L4 sign-in fields 32 px tall on coarse pointers; hover background sticks on touched cards.
G3A-R4A-L1 a token that is not first in the hash is ignored and stays in the URL.
G3A-R4A-L2 repeated "log stream restarted" notices pile up after quick drops.
