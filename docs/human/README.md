# Feature tours

One self-contained HTML tour per feature or module, so collaborators can learn a feature end to end without reading the whole codebase. A `tour.html` opens from a local checkout.

| Feature | Tour | Covers |
|---|---|---|
| Phase 1: processes & permissions | [tour](Phase1-Processes/tour.html) | Fleet vitals, process/capability inspector, guarded SIGTERM, audit log |
| Phase 2: services & Docker | [tour](Phase2-Services-Docker/tour.html) | Five-tab shell and shortcuts, systemd units, Docker stacks and stats, live logs, PID deep-links, stack restart reports |
| Phase 3: security | [tour](Phase3-Security/tour.html) | Fail2ban jails, bans and whitelist, firewall rules with the lockout guard, the dead-man's switch countdown (confirm, rollback, auto-rollback), Effective Exposure |
| Phase 4: storage & SMART | [tour](Phase4-Storage-SMART/tour.html) | Storage pools (Btrfs on LUKS shown once, subvolumes, bind mounts, byte and inode use), live disk I/O, SMART health with Check now, Docker reclaim with an audited prune, fleet sidebar pulse, sparklines and P1–P4 pills |

## What a tour contains
1. **Verdict**: the headline result in numbers.
2. **Feature**: what it does, for whom, and the decisions behind it (link the `docs/agent-context/decisions/` record).
3. **Technical**: architecture diagram, code map (repo-relative paths), the key contract or code excerpts.
4. **Tests**: real command output and where the feature's tests live.
5. **Staging evidence**: one entry per check, each with expected vs observed and screenshots.
6. **Findings & gaps**: what is wrong or untested, linked to issues.

## Rules
- Lives at `docs/human/<Feature>/tour.html`, screenshots beside it in `img/` (compressed WebP, about 1280px wide).
- Self-contained: inline CSS and JS, repo-relative links only.
- Screenshots show test accounts and test data only. Git history is permanent, so real people's data stays out.
- Add or update the tour when an epic or module ships, and add a row above.
