# Showcase: a simulated VPS node (`scripts/demo.sh --showcase`)

`scripts/demo.sh` runs on the real host and shows graceful `Unavailable` states
where the host has no systemd as PID 1 or no Docker daemon. `--showcase` adds a
second node, **`vps-showcase`**, so every Phase 2 pillar (Services, Docker
Stacks, logs, guarded actions, PID deep-links) can be demonstrated and QA'd
without sudo, without systemd and without Docker. Phase 3 adds the Security
pillars (Fail2ban, the firewall with its dead-man's switch, Effective Exposure):
the REAL `crabeye-sec-helper` runs unprivileged against simulated tools.

```bash
scripts/demo.sh --showcase            # boot, print URL + token, wait for Ctrl-C
scripts/demo.sh --showcase --check    # boot, run every demo check plus the showcase checks, exit
```

Needs the `dbus-daemon` binary (package `dbus-daemon`/`dbus`) besides the usual
`cargo`, `pnpm`, `curl`, `node`. Open the printed
`http://127.0.0.1:7474/#token=…` link; the fleet lists `local-demo` and
`vps-showcase`. Ctrl-C (or the end of `--check`) stops everything and deletes the
temp directory.

## What is real and what is simulated

The showcase node is a **second, real `crabeye-agent` process** with its own
enrollment token. Nothing in the agent, hub or UI knows it is a demo; only its
config points at simulated endpoints served by `crabeye-sim`
(`crates/crabeye-sim`, demo tooling, never deployed):

| Agent path | Real code exercised | Simulated by |
|---|---|---|
| systemd (system scope) | zbus probe, `ListUnitsByPatterns`, unit/Service properties, `Subscribe`, `PropertiesChanged`/`JobRemoved` signals, `Start/Stop/Restart/ReloadUnit` jobs, guardrails | a private `dbus-daemon` (`$TMP/sim/system_bus_socket`) on which `crabeye-sim` owns `org.freedesktop.systemd1` |
| systemd (user scope) | the same, on a user bus owned by the agent's uid | a second private `dbus-daemon` (`$TMP/sim/user/bus`) |
| Docker | bollard client, list/inspect/events/logs/stats, start/stop/restart, stack restart, guardrails | an Engine API on `$TMP/sim/docker.sock` (anything outside the agent's allowlist answers 404 and is logged in `calls.log`) |
| unit logs | `journalctl` argv builder, child process, JSON parser, ring + 100 ms batcher | `crabeye-sim-journalctl`, linked as `$TMP/sim/bin/journalctl`; it accepts **only** the agent's exact argv and prints JSON lines from the journal files the simulator writes |
| host identity | `Hello` | `[host_info_override]`: hostname `vps-showcase`, Debian 12, kernel `6.1.0-28-cloud-amd64`, Tailscale IP `100.88.12.34` |
| Fail2ban | the REAL `crabeye-sec-helper` (direct mode, test config): `fail2ban-client` argv, read-only SQLite `bips` read, managed whitelist file, guards | `crabeye-sim-sectool` copied to `$TMP/sim/sec-bin/fail2ban-client` (jails sshd / nginx-http-auth / recidive, state in `sec-root/var/lib/crabeye-sim/f2b.json`, a real database at `sec-root/var/lib/fail2ban/fail2ban.sqlite3` kept in step) |
| firewall | the same helper: UFW parsing, strict argv, snapshot → apply → verify → restore, dead-man's switch in the agent (10 s here) | `sec-bin/ufw` (rules in `sec-root/etc/ufw/user.rules`, default policy in `sec-root/etc/default/ufw`), `sec-bin/nft` (Docker's chains only), `sec-bin/sshd` (`-T`: ports 22 and 2222) |
| storage pools, disks, I/O (Phase 4) | the REAL storage collector: mountinfo parsing and filter, dedupe by `major:minor` + Btrfs fsid, subvolumes and bind mounts, device chains from `/sys`, two-sample diskstats rates | `[storage] test_root = '$TMP/sim/storage-root'` (refused unless it holds the `CRABEYE-SIMULATED-STORAGE` marker, is owned by the agent's uid and is absolute; the agent logs a warning when it is set): `proc/self/mountinfo`, `proc/diskstats` (rewritten atomically every second with growing counters), `sys/block`, `sys/class/block`, `sys/dev/block`, `sys/fs/btrfs/<fsid>`, `dev/mapper`, `dev/disk/by-uuid`, and `statvfs.json` in place of `statvfs(2)` |
| SMART (Phase 4) | the REAL helper's `SmartRead` (exact argv `smartctl --json=c -n standby -a /dev/<disk>`, whole-disk check, timeout, output cap) and the shared classification in `crabeye-proto` | `sec-bin/smartctl` (a copy of `crabeye-sim-sectool`) answering only that argv with canned JSON; `sec-root/sys/block/<disk>` for the whole-disk check; every read goes to `calls.log` |
| Docker reclaim (Phase 4) | the REAL `/system/df` mapping and `DockerPrune` (stopped containers one by one after a sized inspect, `v=false, force=false, link=false`; images `dangling=true`; build cache `all=true`) | the same Engine socket gains `GET /system/df`, `GET /containers/{id}/json?size=true`, `DELETE /containers/{id}` (409 when running, 400 + `REFUSED` in `calls.log` for `force`/`v`/`link`), `POST /images/prune` (400 unless the filter is exactly `dangling=true`), `POST /build/prune`; any volume call answers 404 and is logged |
| processes, vitals | unchanged | **not simulated**: this host's real `/proc` (the simulator adds two wildcard listeners, 9187 and 2222, for Effective Exposure) |

Two agent config keys make this possible (both validated at load, both useful
outside the demo):

```toml
journalctl_path = "/usr/bin/journalctl"   # default "journalctl" (on PATH); absolute path or bare name only
[host_info_override]                        # optional; any subset
hostname = "vps-showcase"                   # DNS-style name
os_name = "Debian GNU/Linux 12 (bookworm)"  # 1..=128 chars, no control characters
kernel = "6.1.0-28-cloud-amd64"
tailscale_ip = "100.88.12.34"               # must be 100.64.0.0/10 or fd7a:115c:a1e0::/48
```

## What the node shows

**Services** (15 system + 3 user units listed; `system.slice`, `poweroff.target`,
`shutdown.target` and the power services `systemd-poweroff/reboot/halt.service`
are served on the bus for the guardrail's `LoadUnit` and dependency reads, never
listed. Like real systemd's default dependencies, every system service
`Conflicts=shutdown.target`, and `shutdown.target` is `RequiredBy=` the loaded,
inactive power services: the guardrail lets ordinary starts through because
those protected units are already down)

| Unit | State | Notes |
|---|---|---|
| nginx, postgresql, redis-server | active (running) | real helper process per MainPID, live log chatter |
| docker, containerd | active (running) | **protected** (container runtime): Stop/Restart refused, Start allowed; `docker.service` `Requires=docker.socket`, `Wants=containerd.service` |
| sshd, tailscaled, crabeye-agent, systemd-journald | active (running) | **protected**: Stop/Restart refused by the agent; `crabeye-agent.service`'s MainPID is the showcase agent's own PID |
| systemd-resolved | active (running) | **protected**; also answers to its alias `dbus-org.freedesktop.resolve1.service`, which the agent resolves (`LoadUnit` → `Id`/`Names`) and refuses to stop |
| certbot.service | failed | starting it fails again (audit `failed`, journal shows the ACME error) |
| apache2.service | inactive (disabled) | Start works; Reload is refused (`UnitInactive`, audit `failed`) |
| certbot.timer, logrotate.timer | active (waiting) | timers |
| docker.socket | active (listening) | socket unit; **protected** (container runtime, `RequiredBy=docker.service`) |
| user: syncthing.service | active (running) | user scope, real helper PID |
| user: restic-backup.service / .timer | inactive / waiting | user oneshot + timer |

Jobs really change state: Stop kills the helper (MainPID gone), Start/Restart
spawn a new one (a new MainPID), each phase writes systemd-style journal lines,
emits `PropertiesChanged`, and `JobRemoved` carries `done` or `failed`.

**Docker Stacks** (9 containers)

| Container | Stack | Ports (exposure) | Notes |
|---|---|---|---|
| blog-web-1 (nginx) | blog / web | 0.0.0.0:8080 and [::]:8080 (Public) | healthy |
| blog-db-1 (postgres) | blog / db | 127.0.0.1:5432 (Loopback) | healthy |
| blog-cache-1 (redis) | blog / cache | 6379 unpublished | |
| monitoring-grafana-1 | monitoring / grafana | 100.88.12.34:3000 (Tailscale) | healthy |
| monitoring-prometheus-1 | monitoring / prometheus | 10.0.0.5:9090 (PrivateLan) | |
| monitoring-node-exporter-1 | monitoring / node-exporter | 127.0.0.1:9100 | **protected** by label `crabeye.protected=true`: Restart stack skips it and reports it |
| uptime-kuma | standalone | [::]:3001 (Public) | healthy |
| restic-backup | standalone | – | exited (0): try Start |
| crabeye-hub | standalone | 100.88.12.34:7474 | **protected** by its `crabeye-*` name |

Logs follow (`logs?follow&tail=200`), stats stream once a second with plausible
CPU/memory/network numbers, and every state change is an Engine event.

**PID deep-links.** Every running service and container is an idle helper
process spawned by `crabeye-sim` from a symlink named after the daemon, so
`/proc/<pid>/comm` reads `nginx`, `postgres`, `redis-server`, `grafana`, ... and
the command line reads like the daemon's (`nginx: master process ...`). Clicking
a MainPID or `State.Pid` lands on that real row in vps-showcase's Processes tab
(the node's process list is this host's `/proc`). Helpers named like protected
daemons (`sshd`, `tailscaled`, `crabeye-hub`) are refused by the process guard
too. If you SIGTERM a helper from the Processes tab, the simulator notices: the
unit turns `failed` ("Main process exited, code=killed, status=15") or the
container `exited`, exactly as a crash would look.

**Security** (needs `[sec_helper] mode = 'direct'` in the showcase agent's config,
written by `demo.sh`):

| Pillar | What you see |
|---|---|
| Fail2ban | jails `sshd` (4 bans incl. IPv6), `nginx-http-auth`, `recidive` (a permanent ban); ban times and TTLs from the database; Unban, Ban (protected addresses refused: loopback, tailnet, the hub `100.85.184.35`, your own address) and the managed whitelist |
| Firewall | UFW active, default deny; SSH 22 + 2222 from `sshd -T`; rules: a foreign `deny 9187/tcp`, protected `allow 22/tcp`, `allow 2222/tcp`, `allow in on tailscale0`, an unparsed multiport `allow 80,443/tcp`, one Crabeye-managed rule from an "earlier session"; Docker's chains detected |
| Dead-man's switch | an applied change answers 202 and counts down 10 s; Confirm keeps it, Rollback now or doing nothing restores `user.rules` byte for byte (audit `rolled_back`) |
| Effective Exposure | blog-web 8080 `DOCKER_BYPASSES_UFW`, postgres 5432 `LOCALHOST_ONLY`, grafana on the Tailscale IP `TAILNET_ONLY`, prometheus on 10.0.0.5 `PRIVATE_NETWORK_ONLY`, the simulator's 9187 `FIREWALL_BLOCKED` and 2222 `INTERNET_REACHABLE` (plus this host's own sockets) |

**Storage & SMART** (Phase 4; needs `[storage] test_root`, written by `demo.sh`)

| Part | What you see |
|---|---|
| Pools | ONE Btrfs pool at `/` on `nvme0n1 → nvme0n1p2 → dm-0` (LUKS2), 41 % used, inodes N/A, with 4 subvolume mounts (`/@` `/`, `/@home` `/home`, `/@log` `/var/log`, `/@pkg` `/var/cache/pacman/pkg`) and the bind mount `/srv/my data` of `/@home/me/data`; ext4 `/data` on `sda1` (87 % of bytes, 93 % of inodes); xfs `/archive` on `sdb1`; ext4 `/cold` on `sdc1`; ext4 `/boot` on `vda1`; 7 pseudo mounts (proc, sysfs, devtmpfs, tmpfs, cgroup2, overlay, squashfs) hidden and counted |
| Disk I/O | read/write rates every 2 s for the whole disks `nvme0n1`, `sda`, `sdb`, `sdc`, `vda` (never `loop0`, partitions or `dm-0`) |
| SMART | `nvme0n1` Healthy, `sda` Warning (hot in the past), `sdb` Failing (reallocated + pending, FAILED), `sdc` Standby (not woken: `-n standby`), `vda` UnsupportedVirtual (never sent to smartctl). Read when the Storage tab opens, cached 10 min; "Check now" inside the 60 s floor answers from the cache |
| Docker reclaim | df with reclaimable images / containers / build cache, 2 dangling images, 3 volumes (`blog_pgdata`, `monitoring_prometheus`, `old_uploads`: shown, never touched); stopped candidates `old-migration` and `restic-backup` (removed by a prune), `crabeye-backup` (protected by name) and `db-snapshot` (`crabeye.protected=true`) kept. A prune changes the simulator's state until the demo restarts |

## `--showcase --check`

Runs every existing demo check against `local-demo` (unchanged), then 20
showcase checks: identity and `Available` systemd_system / systemd_user /
docker; a SystemdUnits snapshot (both scopes, sshd protected, certbot failed);
a DockerSnapshot (both stacks, both protected containers, all four exposure
classes); a LogBatch from the nginx journal and from blog-web-1; MainPID and
State.Pid are real `nginx` processes; `restart nginx.service` succeeds and the
old MainPID is gone; `stop sshd.service` is denied; `stop system.slice` is
denied (only services, sockets and timers are actionable); `stop
dbus-org.freedesktop.resolve1.service` is denied because the agent resolves the
alias to the protected `systemd-resolved.service`; `start poweroff.target` is
denied; `stop docker.socket` and `restart docker.service` are denied (container
runtime: either would stop every container, protected ones included); `DockerStackRestart monitoring` succeeds and reports the skipped member;
`restart blog-web-1` succeeds; `restart crabeye-hub` is denied; `calls.log`
shows that no job or Engine write call for any refused target (sshd, the slice,
the alias, the power target, the Docker runtime units, crabeye-hub) reached the
simulator; `audit_log` holds 3 succeeded + 7 denied rows for the node with the stack report persisted.

Then 17 security checks: `sec_helper` / `fail2ban` / `firewall` Available; the
Security snapshot's Fail2ban part (3 jails, `bips` times, a permanent ban, TTLs
counting down), firewall part (UFW active, default deny, SSH 22 + 2222 from
`sshd -T`, one managed rule, foreign and protected rules, Docker chains) and all
six exposure classes; `BanIp` of `127.0.0.1` and of the hub's Tailscale address
denied with no `banip` reaching the simulator; `UnbanIp 203.0.113.7` succeeds and
the address is gone from the next snapshot; `AddWhitelist 198.51.100.0/24`
succeeds (managed file with Crabeye's header, live `addignoreip`); `allow
8443/tcp` answers 202 pending and `ConfirmFirewallChange` makes the row
`succeeded`; `allow 9443/tcp` left unconfirmed is rolled back by the agent after
10 s (row `rolled_back`, `user.rules` byte-identical); `deny 22/tcp` is denied
with nothing reaching the simulated ufw; the security audit rows count 3 denied
+ 4 succeeded + 1 rolled back. Plain `demo.sh --check` gains one check: the
Security topic on `local-demo` answers with the helper Unavailable (not
installed) and an unknown firewall.

Then 12 storage checks (Phase 4): `storage` / `smart` Available; one Btrfs pool
shown once with 4 subvolumes, the bind mount and the LUKS2 chain, inodes N/A;
ext4 `/data` with 87 % bytes and 93 % inodes; the 7 pseudo mounts hidden and
counted; DiskIo samples with non-zero rates for whole disks only; SMART through
the real helper (Healthy / Warning / Failing / Standby / UnsupportedVirtual); a
RefreshSmart inside the 60 s floor answered from the cache (smartctl ran 4 times
in all, by `calls.log`); df (reclaimable space, 2 dangling images, 3 volumes,
candidates and protected containers); `DockerPrune` succeeded with
`old-migration` removed and both protected containers kept in its report; the
next df has 0 dangling images, only the protected stopped containers and the 3
volumes unchanged; no volume call and no protected removal in `calls.log`; the
audit row succeeded with its report. Plain `demo.sh --check` gains one more: the
Storage topic on `local-demo` (this host's pools, SMART Unavailable/Restricted
without a helper, DiskIo samples).

## Safety

- Unprivileged; no sudo; nothing touches `/etc`, the system or session bus, or a
  Docker daemon. Everything lives under the demo's `mktemp -d` (`$TMP/sim`, mode
  0700) and is removed on exit.
- Zero shell in Rust: `dbus-daemon`, the helpers and the journalctl stand-in are
  spawned with `Command::new(path).args([...])`. The script builds no command
  from untrusted input; the showcase agent config is written from the script's
  own temp paths (refused if they contain quotes, backslashes or newlines).
- Teardown: SIGTERM to `crabeye-sim` stops every helper (SIGTERM, then SIGKILL
  after 1 s), both `dbus-daemon`s and removes the sockets. Helpers also carry
  `PR_SET_PDEATHSIG`, so they die with the simulator even on SIGKILL.

## Layout of `$TMP/sim`

```
system_bus_socket   user/bus   docker.sock      sockets the showcase agent uses
bin/journalctl      -> crabeye-sim-journalctl   (journal root = <bin>/../journal)
journal/system/<unit>.jsonl   journal/user-<uid>/<unit>.jsonl
helpers/<daemon>    -> crabeye-sim              (idle helper symlinks)
sec-root/           stands in for / for crabeye-sec-helper (etc/ufw, etc/default/ufw,
                    etc/fail2ban/jail.d, etc/ssh, var/lib/fail2ban, var/lib/crabeye-sec)
sec-bin/<tool>      copies of crabeye-sim-sectool (fail2ban-client, ufw, nft, sshd, smartctl)
storage-root/       the showcase agent's [storage] test_root (marker file, proc/self/mountinfo,
                    proc/diskstats, sys/..., dev/..., statvfs.json)
sec-helper-test.json  the helper's test config (root, tools, assume_privileged)
calls.log           every state-changing call that reached the simulator
agent.pid           written by demo.sh: crabeye-agent.service's MainPID
ready               created once everything is served
```

To run the simulator alone: `target/debug/crabeye-sim serve --dir /tmp/somewhere`
(stop it with Ctrl-C), then point any agent config at the paths above.
