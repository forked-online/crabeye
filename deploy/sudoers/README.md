# crabeye-sec: the sudoers rule for the security helper (not installed by anything)

The agent runs as the unprivileged user `crabeye`. Fail2ban and the firewall
need root, so Phase 3 adds one small, separate binary,
`crabeye-sec-helper`, and this sudoers rule that lets the agent run exactly
that binary as root, with no arguments:

```
Cmnd_Alias CRABEYE_SEC = /usr/local/libexec/crabeye-sec-helper ""
Defaults!CRABEYE_SEC env_reset, !setenv, !requiretty, !lecture
crabeye ALL=(root) NOPASSWD: CRABEYE_SEC
```

Without it the agent still runs: the Security tab shows the helper as
Restricted (no sudo rights) or Unavailable (helper not installed), and
Effective Exposure still classifies ports with an unknown firewall.

## Install

```
# 1. The helper: root-owned, in a root-owned directory, not writable by crabeye,
#    and its state directory (snapshots, pending records): root-owned, 0700.
#    The helper refuses a state directory any other user can write, and it
#    cannot create it from inside the agent's sandbox. Do not use
#    StateDirectory= for it (that makes it the crabeye user's).
install -d -m 0755 -o root -g root /usr/local/libexec
install -m 0755 -o root -g root crabeye-sec-helper /usr/local/libexec/crabeye-sec-helper
install -d -m 0700 -o root -g root /var/lib/crabeye-sec

# 2. The rule (check it before it goes live; a broken sudoers file locks sudo).
install -m 0440 -o root -g root deploy/sudoers/crabeye-sec /etc/sudoers.d/crabeye-sec
visudo -cf /etc/sudoers.d/crabeye-sec

# 3. Let sudo work inside the agent's systemd sandbox (see the drop-in's comments).
#    Optional paths are '-'-prefixed: a host without Fail2ban or UFW still starts
#    the agent. If you install Fail2ban or UFW later, restart the agent so the
#    sandbox picks up /etc/fail2ban/jail.d or /etc/ufw.
install -D -m 0644 deploy/systemd/crabeye-agent.service.d/10-sec-helper.conf \
  /etc/systemd/system/crabeye-agent.service.d/10-sec-helper.conf
systemctl daemon-reload && systemctl restart crabeye-agent

# 4. Recommended: the sweeper (restores a firewall change if the agent dies
#    during the 60 s confirmation window and never comes back).
install -m 0644 deploy/systemd/crabeye-sec-sweep.service deploy/systemd/crabeye-sec-sweep.timer /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now crabeye-sec-sweep.timer
```

Verify: `sudo -n -l -U crabeye` lists exactly
`(root) NOPASSWD: /usr/local/libexec/crabeye-sec-helper ""`, and the node's
capability chip for the helper turns Available within 30 s.

## Why this is safe

- **One command, no arguments.** `""` in sudoers means "only with an empty
  argument list": `sudo crabeye-sec-helper --anything` is refused by sudo.
  The only argv form the helper itself accepts besides none is `--sweep`,
  which sudo never allows here. No wildcards, no `ALL` command, no `SETENV`.
- **Clean environment.** `env_reset` and `!setenv` drop everything the agent
  could set, including `CRABEYE_SEC_HELPER_TEST_CONFIG`; the helper also
  refuses test overrides outright when it runs as root.
- **Typed input only.** The request is one JSON document (at most 64 KiB) with
  unknown fields refused. Jail names, IP addresses, CIDR blocks, port ranges,
  interface names and change ids are validated types; nothing is ever
  passed to a shell. Tools run at fixed absolute paths
  (`/usr/bin/fail2ban-client`, `/usr/sbin/ufw`, `/usr/sbin/nft`,
  `/usr/sbin/sshd`, `/usr/sbin/smartctl` for SMART, package smartmontools) with a cleared environment and strict argv.
- **Guards run as root too.** The helper re-reads the firewall and re-runs
  the lockout guards: never ban loopback, Tailscale (`100.64.0.0/10`,
  `fd7a:115c:a1e0::/48`), the hub or an operator address; never deny SSH
  (the ports `sshd -T` reports), `tailscale0` or `lo`; delete only rules
  Crabeye created; one pending change at a time.
- **Narrow writes.** Fail2ban: only `/etc/fail2ban/jail.d/99-crabeye-whitelist.local`
  (atomic, refuses a file without Crabeye's header or a symlink). UFW: rules
  through `ufw` itself, plus `/etc/ufw/user.rules`/`user6.rules` and
  `/etc/default/ufw` (the default policy) restored byte-for-byte from the
  snapshot on rollback, and only when they differ from it (`/etc/default/ufw`
  in place, as `ufw` writes it, because the sandbox bind-mounts that file
  alone); `before.rules`/`before6.rules` (ICMP, neighbour discovery, DHCP)
  are never written. nftables: only the table `inet crabeye_managed`, whose
  preamble accepts loopback, established traffic, IPv6 neighbour/router
  discovery, MLD, ICMP errors, DHCP/DHCPv6 replies, the tailnet and SSH
  before any rule Crabeye adds. State: `/var/lib/crabeye-sec` (0700, root;
  refused when anyone else can write it); records are written atomically
  and an unreadable record counts as a pending change whose time is up (its
  snapshot is restored).
- **No pickle, no socket.** Fail2ban is read with `fail2ban-client` and a
  read-only SQLite open of its database.

What a compromised `crabeye` user can therefore do as root is exactly what
the typed API allows (unban/ban a non-protected address, edit the managed
whitelist, add an allow/deny rule that passes the guards, which rolls back
unless confirmed), never run an arbitrary command.

## The dead-man's switch and the sweeper

Every firewall change is snapshotted (and the snapshot fsynced) before it is
applied. The agent's timer rolls it back unless it is confirmed within the
timeout (60 s by default, `[sec_helper] firewall_confirm_timeout_ms`,
10 000 to 300 000), and right away when the agent loses its hub. After an
agent restart, a pending change is resumed or rolled back from the helper's
state. If the agent dies and never comes back, only the sweeper
(`crabeye-sec-sweep.timer`, root, every 15 s, 5 s grace past the deadline)
restores the change; without the timer that case needs a manual
`/usr/local/libexec/crabeye-sec-helper --sweep`.

Each helper run bounds itself (20 s, lock wait included; a firewall change is
applied only with enough of that left to restore it). The agent waits 25 s,
then sends SIGTERM (sudo relays it; the helper stops its tool and exits) and
SIGKILL 2 s later, so no helper is left running. If an apply got no answer,
the agent reads the helper's records: an applied change is adopted (its
countdown and rollback work as usual), and every 10 s snapshot reconciles with
the helper (a change the agent does not know is adopted or rolled back; a
restore the sweeper made is reported). Records are written atomically; an
unreadable record counts as a pending change whose time is up.

## Agent config

```
[sec_helper]
mode = "sudo"                                  # default
# path = "/usr/local/libexec/crabeye-sec-helper" # the only path sudo mode accepts
firewall_confirm_timeout_ms = 60000
```

`mode = "direct"` runs the helper without sudo (with a `test_config`): the
`--showcase` demo uses it to run the real helper against simulated tools.
Run unprivileged, the helper answers Restricted for everything real.

## SMART capabilities
`10-sec-helper.conf` adds `CAP_SYS_RAWIO` (SATA `SG_IO`) and `CAP_SYS_ADMIN`
(NVMe admin ioctls) to the unit's `CapabilityBoundingSet`: the helper runs under
sudo inside the agent's sandbox and cannot gain a capability outside it. They
are never ambient for the agent user; only the root helper's `SmartRead`
(`smartctl --json=c -n standby -a <whole disk>`, device validated) can use
them. Skip smartmontools and SMART stays Unavailable.
