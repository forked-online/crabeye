# polkit rule for the Crabeye agent (not installed by anything)

`50-crabeye-systemd.rules` lets the `crabeye` system user (the agent, see
`deploy/systemd/crabeye-agent.service`) start, stop, restart and reload systemd
units through D-Bus without an interactive password, **except** protected
units, which it may never stop or restart:

- stems (name without the type suffix, or the template base before `@`):
  `sshd`, `ssh`, `tailscaled`, `crabeye-agent`, `crabeye-hub`, `crabeye`, `dbus`,
  `dbus-broker`, `init`, `networkmanager`, `networking`
- prefixes: `systemd-`, `user@`, `user-runtime-dir@`, `crabeye-`, `crabeye_`

Starting or reloading a protected unit stays allowed (bringing `sshd` back up is
the point). Everything else (`enable`, `mask`, `kill`, ...) is not granted.

The agent enforces the same list itself **before** any D-Bus call; this rule is
the second layer, in case the agent is ever bypassed. A test in
`crates/crabeye-agent/tests/systemd.rs` fails if the lists here drift from
`crabeye-proto`.

## Install by hand (on a node, as root)

```sh
install -m 0644 deploy/polkit/50-crabeye-systemd.rules /etc/polkit-1/rules.d/
```

polkitd reloads rules on its own. Remove the file to undo. Needs systemd 226 or
newer (polkit `unit`/`verb` details). User managers (`systemctl --user`) do not
use polkit; an agent can only manage its own uid's user units.

Without this rule, the agent still lists units and reads logs (journal access
needs the `systemd-journal` group); actions come back `denied` with the polkit
error in the audit log.
