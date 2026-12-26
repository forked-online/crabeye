# polkit rule for the Crabeye agent (not installed by anything)

`50-crabeye-systemd.rules` lets the `crabeye` system user (the agent, see
`deploy/systemd/crabeye-agent.service`) start, stop, restart and reload systemd
units through D-Bus without an interactive password, with three exceptions:

1. **Only `.service`, `.socket` and `.timer` units.** Slices, targets, scopes,
   mounts, swaps, devices, paths and automounts are refused for every verb:
   stopping `system.slice` or `user.slice` takes down everything in it (sshd,
   tailscaled, the agent), starting a target can isolate or power off the box.
2. **Power/run-state units are refused for every verb, start included:**
   stems `poweroff`, `reboot`, `halt`, `kexec`, `shutdown`, `soft-reboot`,
   `exit`, `final`, `umount`, `rescue`, `emergency`, `ctrl-alt-del`, `sleep`,
   `suspend`, `hibernate`, `hybrid-sleep`, `suspend-then-hibernate`,
   `system-update`, `initrd-switch-root`, and prefixes `systemd-poweroff`,
   `systemd-reboot`, `systemd-halt`, `systemd-kexec`, `systemd-suspend`,
   `systemd-hibernate`, `systemd-hybrid-sleep`, `systemd-soft-reboot`,
   `systemd-exit`, `systemd-sleep`, `initrd-`.
3. **Protected units are never stopped or restarted:**
   - stems (name without the type suffix, or the template base before `@`):
     `sshd`, `ssh`, `tailscaled`, `crabeye-agent`, `crabeye-hub`, `crabeye`,
     `dbus`, `dbus-broker`, `init`, `networkmanager`, `networking`
   - prefixes: `systemd-`, `user@`, `user-runtime-dir@`, `crabeye-`, `crabeye_`
   - container runtimes (`RUNTIME_STEMS`, same matching): `docker`
     (`docker.service`, `docker.socket`), `containerd`, `snap.docker.dockerd`,
     `docker-desktop`, `podman`, `podman-restart`. Stopping the runtime stops
     every container, the protected `crabeye-*` ones included, and
     `docker.service` `Requires=docker.socket`.

   Starting or reloading a protected unit stays allowed (bringing `sshd` back up
   is the point). Everything else (`enable`, `mask`, `kill`, `isolate`, ...) is
   not granted.

systemd hands polkit the unit's canonical id after alias resolution, so
`dbus-org.freedesktop.resolve1.service` reaches this rule as
`systemd-resolved.service` and is protected by the `systemd-` prefix.

## What this rule cannot see (the agent covers it)

polkit is the second, weaker layer. The agent enforces all of the above itself
**before** any D-Bus call, and then checks things polkit never sees:

- **`extra_protected_units` from the agent's config.** The rule has only the
  built-in lists. A unit you add there is protected by the agent alone; if the
  agent were bypassed, polkit would still let `crabeye` stop it. To make polkit
  refuse it too, add it to `PROTECTED_STEMS` (and to the built-in list in
  `crabeye-proto`, or the drift test fails) on your nodes.
- **The job graph.** The agent resolves the unit (`LoadUnit`, `Id`, every
  alias in `Names`) and refuses a start that would stop a protected unit
  (`Conflicts=`/`ConflictedBy=`, and what requires those) or pull in a power
  unit (`Requires=`, `Wants=`, `BindsTo=`, `Upholds=`, `Triggers=`,
  `OnFailure=`/`OnSuccess=`, or a `FailureAction=`/`SuccessAction=`/
  `StartLimitAction=`/`JobTimeoutAction=` other than `none`), and a stop that
  would cascade to a protected unit (`RequiredBy=`, `BoundBy=`, `ConsistsOf=`,
  `RequisiteOf=`, `PropagatesStopTo=`). polkit sees one unit id and one verb.
- **User managers.** `systemctl --user` managers do not use polkit at all; for
  user-scope units the agent's checks are the only guardrail. An agent can
  only manage its own uid's user units.

Tests: `crates/crabeye-agent/tests/systemd.rs` fails if the lists here drift
from `crabeye-proto`, and evaluates this rule under node with a stub `polkit`
object (`tests/support/polkit_harness.cjs`) against a table of unit/verb
verdicts.

## Install by hand (on a node, as root)

```sh
install -m 0644 deploy/polkit/50-crabeye-systemd.rules /etc/polkit-1/rules.d/
```

polkitd reloads rules on its own. Remove the file to undo. Needs systemd 226 or
newer (polkit `unit`/`verb` details).

Without this rule, the agent still lists units and reads logs (journal access
needs the `systemd-journal` group); actions come back `denied` with the polkit
error in the audit log.
