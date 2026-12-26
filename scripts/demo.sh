#!/usr/bin/env bash
# Crabeye working demo (Phases 1 and 2) — one command, unprivileged, no sudo.
#
#   scripts/demo.sh                       build, boot hub + agent + disposable target, wait for Ctrl-C
#   scripts/demo.sh --check               same, then run the automated end-to-end checks and exit
#   scripts/demo.sh --showcase            also register a simulated VPS node (vps-showcase)
#   scripts/demo.sh --showcase --check    showcase, then the checks plus the showcase checks
#
# Everything runs from a fresh `mktemp -d` (SQLite DB, tokens, agent config,
# logs) that is removed on exit together with every process this script starts.
# Spec: docs/agent-context/plans/2026-12-25-phase1-working-demo-spec.md
# Showcase: docs/guides/showcase.md (a second, real crabeye-agent pointed at
# crabeye-sim: private D-Bus buses with a simulated systemd, a simulated Docker
# Engine socket and a journalctl stand-in; no sudo, nothing outside the temp dir).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIND="${CRABEYE_DEMO_BIND:-127.0.0.1:7474}"
HUB_HTTP="http://${BIND}"
HUB_WS="ws://${BIND}/ws/agent"
MODE=""
SHOWCASE=""
for arg in "$@"; do
  case "$arg" in
    --check) MODE="--check" ;;
    --showcase) SHOWCASE=1 ;;
    *) echo "usage: scripts/demo.sh [--showcase] [--check]" >&2; exit 2 ;;
  esac
done

say() { printf '\033[1;36m==>\033[0m %s\n' "$*"; }
die() { printf '\033[1;31merror:\033[0m %s\n' "$*" >&2; exit 1; }

for tool in cargo pnpm curl node; do
  command -v "$tool" >/dev/null 2>&1 || die "'$tool' is required"
done
if [ -n "$SHOWCASE" ]; then
  command -v dbus-daemon >/dev/null 2>&1 || die "'dbus-daemon' is required for --showcase (package dbus-daemon / dbus)"
fi
if [ "$(id -u)" -eq 0 ]; then
  say "warning: running as root; the demo is meant to run unprivileged (you will not see the Restricted fallback)"
fi

TMP=""
HUB_PID=""
AGENT_PID=""
TARGET_PID=""
SHOWCASE_AGENT_PID=""
SIM_PID=""
cleanup() {
  local code=$?
  trap - EXIT INT TERM
  # The simulator stops its helpers and D-Bus daemons on SIGTERM.
  for pid in "$TARGET_PID" "$SHOWCASE_AGENT_PID" "$AGENT_PID" "$SIM_PID" "$HUB_PID"; do
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
    fi
  done
  for pid in "$TARGET_PID" "$SHOWCASE_AGENT_PID" "$AGENT_PID" "$SIM_PID" "$HUB_PID"; do
    [ -n "$pid" ] && wait "$pid" 2>/dev/null || true
  done
  if [ -n "$TMP" ] && [ -d "$TMP" ]; then
    rm -rf -- "$TMP"
  fi
  exit "$code"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# ---- 1. Build ---------------------------------------------------------------
say "Building crabeye-hub, crabeye-agent and crabeye-sim (cargo build --workspace)"
(cd "$ROOT" && cargo build --workspace --quiet)
BIN="$ROOT/target/debug"
say "Building the React UI (apps/ui, pnpm build)"
(
  cd "$ROOT/apps/ui"
  [ -d node_modules ] || pnpm install --frozen-lockfile --silent
  pnpm --silent build >/dev/null
)

# ---- 2. Ephemeral setup -----------------------------------------------------
TMP="$(mktemp -d "${TMPDIR:-/tmp}/crabeye-demo.XXXXXX")"
chmod 700 "$TMP"
DB="$TMP/hub.db"
say "Ephemeral state in $TMP"
"$BIN/crabeye-hub" token create --db "$DB" --name local-demo \
  --write-agent-config "$TMP/agent.toml" --hub-url "$HUB_WS" 2>/dev/null
UI_TOKEN="$("$BIN/crabeye-hub" ui-token create --db "$DB" --label demo-ui 2>/dev/null)"
[ -n "$UI_TOKEN" ] || die "could not create a UI token"

api() { curl -fsS -H "Authorization: Bearer $UI_TOKEN" "$@"; }

# ---- 3. Boot the stack ------------------------------------------------------
say "Starting crabeye-hub on $HUB_HTTP"
# --public-ip: the hub's (illustrative) Tailscale address, never banned or denied.
HUB_PUBLIC_IP="100.85.184.35"
"$BIN/crabeye-hub" serve --db "$DB" --bind "$BIND" --ui-dist "$ROOT/apps/ui/dist" --public-ip "$HUB_PUBLIC_IP" >"$TMP/hub.log" 2>&1 &
HUB_PID=$!
for _ in $(seq 1 100); do
  api -o /dev/null "$HUB_HTTP/api/nodes" 2>/dev/null && break
  kill -0 "$HUB_PID" 2>/dev/null || { cat "$TMP/hub.log" >&2; die "hub exited (is $BIND already in use?)"; }
  sleep 0.1
done

say "Starting crabeye-agent (dials out to $HUB_WS)"
"$BIN/crabeye-agent" --config "$TMP/agent.toml" >"$TMP/agent.log" 2>&1 &
AGENT_PID=$!
NODES=""
for _ in $(seq 1 100); do
  NODES="$(api "$HUB_HTTP/api/nodes" 2>/dev/null || true)"
  case "$NODES" in *'"online":true'*'"latest_vitals":{'*) break ;; esac
  kill -0 "$AGENT_PID" 2>/dev/null || { cat "$TMP/agent.log" >&2; die "agent exited"; }
  sleep 0.1
done
case "$NODES" in *'"online":true'*) ;; *) cat "$TMP/agent.log" >&2; die "agent never came online" ;; esac

sleep 300 &
TARGET_PID=$!

# ---- 3b. Showcase: a simulated VPS node (optional) ---------------------------
# A second, real crabeye-agent registered as "vps-showcase" and pointed at
# crabeye-sim. All paths below come from this script's own mktemp directory.
SHOWCASE_ID=""
if [ -n "$SHOWCASE" ]; then
  SIM="$TMP/sim"
  case "$SIM" in *"'"* | *'"'* | *'\'* | *$'\n'*) die "temp path $SIM cannot be written into TOML safely" ;; esac
  say "Starting crabeye-sim (simulated systemd buses, Docker Engine and journal in $SIM)"
  "$BIN/crabeye-sim" serve --dir "$SIM" --journalctl-exe "$BIN/crabeye-sim-journalctl" \
    --sectool-exe "$BIN/crabeye-sim-sectool" >"$TMP/sim.log" 2>&1 &
  SIM_PID=$!
  for _ in $(seq 1 150); do
    [ -f "$SIM/ready" ] && break
    kill -0 "$SIM_PID" 2>/dev/null || { cat "$TMP/sim.log" >&2; die "crabeye-sim exited"; }
    sleep 0.1
  done
  [ -f "$SIM/ready" ] || { cat "$TMP/sim.log" >&2; die "crabeye-sim never became ready"; }
  "$BIN/crabeye-hub" token create --db "$DB" --name vps-showcase \
    --write-agent-config "$TMP/showcase-agent.toml" --hub-url "$HUB_WS" 2>/dev/null
  cat >>"$TMP/showcase-agent.toml" <<TOML
system_bus_path = '$SIM/system_bus_socket'
user_bus_paths = ['$SIM/user/bus']
docker_socket = '$SIM/docker.sock'
journalctl_path = '$SIM/bin/journalctl'

[host_info_override]
hostname = 'vps-showcase'
os_name = 'Debian GNU/Linux 12 (bookworm)'
kernel = '6.1.0-28-cloud-amd64'
tailscale_ip = '100.88.12.34'

# The REAL crabeye-sec-helper, run without sudo against the simulator's
# Fail2ban / UFW / nft / sshd stand-ins (test config; refused as root).
[sec_helper]
mode = 'direct'
path = '$BIN/crabeye-sec-helper'
test_config = '$SIM/sec-helper-test.json'
firewall_confirm_timeout_ms = 10000

# Phase 4, showcase only: pools, disks and diskstats from the simulator's
# tree (it carries the CRABEYE-SIMULATED-STORAGE marker) instead of this
# host's /proc and /sys; SMART goes through the same real helper.
[storage]
test_root = '$SIM/storage-root'
TOML
  say "Starting the showcase crabeye-agent (node vps-showcase)"
  # Only the simulated user bus: never the desktop session's real one.
  env -u XDG_RUNTIME_DIR "$BIN/crabeye-agent" --config "$TMP/showcase-agent.toml" >"$TMP/showcase-agent.log" 2>&1 &
  SHOWCASE_AGENT_PID=$!
  # crabeye-agent.service's MainPID on the simulated VPS is this real process.
  echo "$SHOWCASE_AGENT_PID" >"$SIM/agent.pid"
  for _ in $(seq 1 100); do
    NODES="$(api "$HUB_HTTP/api/nodes" 2>/dev/null || true)"
    info="$(printf '%s' "$NODES" | node "$ROOT/scripts/showcase-check.mjs" node-info vps-showcase 2>/dev/null || true)"
    case "$info" in *'"online":true'*'"docker":"Available"'*) break ;; esac
    kill -0 "$SHOWCASE_AGENT_PID" 2>/dev/null || { cat "$TMP/showcase-agent.log" >&2; die "showcase agent exited"; }
    sleep 0.1
  done
  case "$info" in *'"online":true'*) ;; *) cat "$TMP/showcase-agent.log" >&2; die "showcase node never came online" ;; esac
  SHOWCASE_ID="$(printf '%s' "$NODES" | node "$ROOT/scripts/showcase-check.mjs" node-id vps-showcase)"
fi

# /proc/<pid>/stat field 22 (start_time_ticks); comm may contain spaces, so cut at the last ')'.
start_ticks() {
  local stat rest
  stat="$(cat "/proc/$1/stat")"
  rest="${stat##*) }"
  # shellcheck disable=SC2086
  set -- $rest
  echo "${20}"
}

# ---- 4. Ready banner ----------------------------------------------------------
cat <<BANNER

  ┌─ Crabeye demo is running (Phase 2: services + Docker) ───────────────────
  │ Dashboard     $HUB_HTTP/#token=$UI_TOKEN
  │ UI token      $UI_TOKEN   (ephemeral, demo only)
  │ Demo target   sleep 300, PID $TARGET_PID (start_time_ticks $(start_ticks "$TARGET_PID"))
  │ Agent PID     $AGENT_PID      Hub PID $HUB_PID
  │ Logs          $TMP/{hub,agent}.log
  │
  │ Try it:
  │  a. Inspect live processes, CAP_* chips, risk tiers and exposure badges
  │     (unprivileged agents show the SocketVisibility::Restricted banner).
  │  b. Protected daemons (sshd, systemd, crabeye-agent, pid 1) show
  │     "Protected" and the agent refuses them even via the API.
  │  c. Filter for "sleep", click Stop on PID $TARGET_PID, confirm SIGTERM.
  │  d. Open "Audit Log" to see the persisted succeeded entry.
  │  e. systemd and Docker show their real state on this host (Unavailable
  │     here without systemd as PID 1 or a Docker daemon): no errors.
  │ Ctrl-C stops everything and deletes the temp directory.
  └──────────────────────────────────────────────────────────────────────────

BANNER
if [ -n "$SHOWCASE" ]; then
  cat <<BANNER
  ┌─ Showcase node: vps-showcase (simulated VPS, real agent) ─────────────────
  │ Node          vps-showcase  Debian 12, kernel 6.1.0-28-cloud-amd64, 100.88.12.34
  │ Agent PID     $SHOWCASE_AGENT_PID (real crabeye-agent; crabeye-agent.service MainPID)
  │ Simulator     crabeye-sim PID $SIM_PID, state in $SIM
  │ Logs          $TMP/{sim,showcase-agent}.log, sim calls in $SIM/calls.log
  │
  │  f. Services: 15 system + 3 user units (nginx, postgresql, sshd, ...);
  │     sshd/tailscaled/crabeye-agent/systemd-* refuse Stop/Restart,
  │     certbot.service is failed, apache2 inactive. Restart nginx: new MainPID.
  │  g. Docker: stacks "blog" (web, db, cache) and "monitoring" (one member
  │     labelled crabeye.protected=true is skipped by Restart stack),
  │     uptime-kuma, an exited restic-backup, protected crabeye-hub.
  │  h. Click a MainPID / container PID: the Processes tab of vps-showcase
  │     highlights the real helper process (nginx, postgres, grafana, ...).
  │  i. Logs: unit journals and container logs stream live.
  │  j. Security: Fail2ban jails sshd / nginx-http-auth / recidive with bans
  │     and TTLs, UFW active (default deny, SSH 22 + 2222, a managed and
  │     foreign rules), Docker's 8080 bypassing UFW. Firewall changes roll
  │     back after 10 s unless confirmed (real crabeye-sec-helper, no sudo).
  │  k. Storage & SMART: one Btrfs-on-LUKS2 pool (4 subvolumes + a bind
  │     mount), ext4 /data at 87 % with inodes nearly gone, live disk I/O,
  │     SMART Healthy / Warning / Failing / Standby / virtio, Docker df and a
  │     prune that removes old-migration + dangling images but keeps the
  │     protected crabeye-backup and db-snapshot (volumes never touched).
  │ Processes and vitals on this node are this host's (real /proc).
  └──────────────────────────────────────────────────────────────────────────

BANNER
fi

if [ "$MODE" != "--check" ]; then
  wait "$HUB_PID"
  exit 0
fi

# ---- --check: automated end-to-end verification -----------------------------
NODE_ID="$(printf '%s' "$NODES" | node "$ROOT/scripts/showcase-check.mjs" node-id local-demo)"
fails=0
check() {
  if [ "$1" = ok ]; then printf '  \033[32mPASS\033[0m %s\n' "$2"; else printf '  \033[31mFAIL\033[0m %s\n' "$2"; fails=$((fails + 1)); fi
}
signal() { # pid ticks signal reason
  api -X POST -H 'Content-Type: application/json' \
    -d "{\"request\":{\"kind\":\"SignalProcess\",\"pid\":$1,\"start_time_ticks\":$2,\"signal\":\"$3\"},\"reason\":\"$4\"}" \
    "$HUB_HTTP/api/nodes/$NODE_ID/actions"
}
say "Running end-to-end checks against node $NODE_ID"
echo "  GET /api/nodes -> $NODES"
case "$NODES" in *'"name":"local-demo"'*'"online":true'*'"kernel":"'*'"mem_total_bytes":'*) check ok "local-demo online with real OS/kernel/RAM vitals" ;; *) check fail "local-demo online with vitals" ;; esac
index="$(curl -fsS "$HUB_HTTP/")"
case "$index" in *'<div id="root">'*) check ok "UI served at $HUB_HTTP/" ;; *) check fail "UI served" ;; esac
code="$(curl -s -o /dev/null -w '%{http_code}' "$HUB_HTTP/api/nodes")"
[ "$code" = 401 ] && check ok "API without a UI token -> 401" || check fail "API without token returned $code"

r="$(signal 1 1 SIGKILL 'demo: try pid 1')"; echo "  pid 1 -> $r"
case "$r" in *'"status":"denied"'*) check ok "SignalProcess(pid 1) denied" ;; *) check fail "pid 1 not denied" ;; esac
r="$(signal "$AGENT_PID" "$(start_ticks "$AGENT_PID")" SIGTERM 'demo: try crabeye-agent')"; echo "  agent -> $r"
case "$r" in *'"status":"denied"'*) check ok "SignalProcess(crabeye-agent pid $AGENT_PID) denied" ;; *) check fail "agent pid not denied" ;; esac
ticks="$(start_ticks "$TARGET_PID")"
r="$(signal "$TARGET_PID" "$((ticks + 1))" SIGKILL 'demo: stale start_time_ticks')"; echo "  stale ticks -> $r"
case "$r" in *'"status":"denied"'*'start_time_ticks mismatch'*) check ok "stale start_time_ticks denied (PID-reuse guard)" ;; *) check fail "stale ticks not denied" ;; esac
kill -0 "$TARGET_PID" 2>/dev/null && check ok "target still alive after denied attempts" || check fail "target died early"
r="$(signal "$TARGET_PID" "$ticks" SIGTERM 'demo: stop disposable sleep target')"; echo "  target -> $r"
case "$r" in *'"status":"succeeded"'*) check ok "SIGTERM on sleep target succeeded" ;; *) check fail "target signal not succeeded" ;; esac
if wait "$TARGET_PID" 2>/dev/null; then st=0; else st=$?; fi
TARGET_PID=""
[ "$st" = 143 ] && check ok "target exited from SIGTERM (exit status $st)" || check fail "target exit status $st"
AUDIT="$(api "$HUB_HTTP/api/audit")"
echo "  GET /api/audit -> $AUDIT"
n_denied="$(printf '%s' "$AUDIT" | grep -o '"status":"denied"' | wc -l | tr -d ' ')"
n_ok="$(printf '%s' "$AUDIT" | grep -o '"status":"succeeded"' | wc -l | tr -d ' ')"
[ "$n_denied" = 3 ] && [ "$n_ok" = 1 ] && check ok "audit_log persisted 3 denied + 1 succeeded" || check fail "audit counts denied=$n_denied succeeded=$n_ok"

# ---- Phase 2 checks -----------------------------------------------------------
say "Phase 2 checks (capabilities, ws-ticket, topics, unit guardrail, validation)"
NODES="$(api "$HUB_HTTP/api/nodes")"
case "$NODES" in *'"systemd_system":"'*'"systemd_user":"'*'"docker":"'*) check ok "Hello reports systemd_system / systemd_user / docker capability states" ;; *) check fail "capability states missing: $NODES" ;; esac
caps="$(printf '%s' "$NODES" | grep -o '"\(systemd_system\|systemd_user\|docker\)":"[A-Za-z]*"' | tr '\n' ' ')"
echo "  capabilities -> $caps"
ticket() { api -X POST "$HUB_HTTP/api/ws-ticket" | grep -o '"ticket":"[^"]*"' | cut -d'"' -f4; }
# HTTP status of a WebSocket upgrade (101 = accepted). curl cannot speak WS, so
# an accepted upgrade just holds the line until --max-time.
ws_status() {
  curl -s -o /dev/null -w '%{http_code}' --max-time 2 \
    -H 'Connection: Upgrade' -H 'Upgrade: websocket' -H 'Sec-WebSocket-Version: 13' \
    -H 'Sec-WebSocket-Key: Y3JhYmV5ZS1kZW1vLWNoZWNr' "$1" || true
}
T="$(ticket)"
[ -n "$T" ] && check ok "POST /api/ws-ticket -> single-use ticket" || check fail "no ws ticket"
code="$(curl -s -o /dev/null -w '%{http_code}' -X POST "$HUB_HTTP/api/ws-ticket")"
[ "$code" = 401 ] && check ok "POST /api/ws-ticket without a UI token -> 401" || check fail "ticket without token returned $code"
first="$(ws_status "$HUB_HTTP/ws/ui?ticket=$T")"
second="$(ws_status "$HUB_HTTP/ws/ui?ticket=$T")"
[ "$first" = 101 ] && [ "$second" = 401 ] && check ok "ticket opens /ws/ui once (101), reuse -> 401" || check fail "ticket first=$first second=$second"
code="$(ws_status "$HUB_HTTP/ws/ui?token=$UI_TOKEN")"
[ "$code" = 401 ] && check ok "/ws/ui?token= (token in the URL) -> 401" || check fail "?token= returned $code"
sub="$(node "$ROOT/scripts/ws-subscribe-check.mjs" "ws://$BIND/ws/ui" "$(ticket)" "$NODE_ID" 2>&1 || true)"
echo "  Subscribe SystemdUnits -> $sub"
case "$sub" in *'"scopes":[{'*'"state":"'*) check ok "Subscribe SystemdUnits returns a snapshot with scope states" ;; *) check fail "no SystemdUnits snapshot" ;; esac
unit_action() { # name action reason
  api -X POST -H 'Content-Type: application/json' \
    -d "{\"request\":{\"kind\":\"SystemdUnit\",\"unit\":{\"scope\":{\"kind\":\"System\"},\"name\":\"$1\"},\"action\":\"$2\"},\"reason\":\"$3\"}" \
    "$HUB_HTTP/api/nodes/$NODE_ID/actions"
}
r="$(unit_action sshd.service stop 'demo: try to stop sshd')"; echo "  stop sshd.service -> $r"
case "$r" in *'"status":"denied"'*'protected unit'*) check ok "SystemdUnit stop sshd.service denied by the agent (no bus contact), audited" ;; *) check fail "sshd stop not denied" ;; esac
before="$(api "$HUB_HTTP/api/audit" | grep -o '"id":"' | wc -l | tr -d ' ')"
code="$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $UI_TOKEN" -X POST -H 'Content-Type: application/json' \
  -d '{"request":{"kind":"SystemdUnit","unit":{"scope":{"kind":"System"},"name":"x; rm -rf /.service"},"action":"stop"},"reason":"demo: invalid name"}' \
  "$HUB_HTTP/api/nodes/$NODE_ID/actions")"
after="$(api "$HUB_HTTP/api/audit" | grep -o '"id":"' | wc -l | tr -d ' ')"
[ "$code" = 422 ] && [ "$before" = "$after" ] && check ok "invalid unit name -> 422, nothing audited" || check fail "invalid unit name returned $code (audit rows $before -> $after)"

sec_local="$(node "$ROOT/scripts/showcase-check.mjs" security "ws://$BIND/ws/ui" "$(ticket)" "$NODE_ID" 2>&1 || true)"
echo "  Security (local-demo) -> $sec_local"
case "$sec_local" in
  *'"helper":"Unavailable"'*'"fw":{"state":"Unavailable"'*'"certain_internet":0'* | *'"helper":"Restricted"'*'"fw":{"state":"Restricted"'*'"certain_internet":0'*)
    check ok "Security topic on local-demo: helper not installed / no rights, firewall unknown, exposure never claims certainty" ;;
  *) check fail "Security topic on local-demo: $sec_local" ;;
esac

# ---- Phase 4 checks (real host) ----------------------------------------------
st_local="$(node "$ROOT/scripts/showcase-check.mjs" storage "ws://$BIND/ws/ui" "$(ticket)" "$NODE_ID" 2>&1 || true)"
echo "  Storage (local-demo) -> $st_local"
case "$st_local" in
  *'"state":"Available"'*'"smart_state":"Unavailable"'*'"block_pools":'[1-9]*'"io":{"samples":'[2-9]* | *'"state":"Restricted"'*'"smart_state":"Unavailable"'*'"block_pools":'[1-9]*'"io":{"samples":'[2-9]* | *'"state":"Available"'*'"smart_state":"Restricted"'*'"block_pools":'[1-9]*'"io":{"samples":'[2-9]* | *'"state":"Restricted"'*'"smart_state":"Restricted"'*'"block_pools":'[1-9]*'"io":{"samples":'[2-9]*)
    check ok "Storage topic on local-demo: this host's pools (a Block pool), SMART without a helper Unavailable/Restricted, DiskIo samples" ;;
  *) check fail "Storage topic on local-demo: $st_local" ;;
esac

# ---- Showcase checks (--showcase --check) -------------------------------------
if [ -n "$SHOWCASE" ]; then
  say "Showcase checks (simulated VPS node vps-showcase, real agent)"
  NODES="$(api "$HUB_HTTP/api/nodes")"
  info="$(printf '%s' "$NODES" | node "$ROOT/scripts/showcase-check.mjs" node-info vps-showcase)"
  echo "  vps-showcase -> $info"
  case "$info" in *'"online":true'*'"os_name":"Debian GNU/Linux 12 (bookworm)"'*'"tailscale_ip":"100.88.12.34"'*) check ok "vps-showcase registered and online with its own OS / kernel / Tailscale IP" ;; *) check fail "vps-showcase identity: $info" ;; esac
  case "$info" in *'"systemd_system":"Available","systemd_user":"Available","docker":"Available"'*) check ok "vps-showcase reports systemd_system / systemd_user / docker Available" ;; *) check fail "vps-showcase capabilities: $info" ;; esac
  ws="$(node "$ROOT/scripts/showcase-check.mjs" ws "ws://$BIND/ws/ui" "$(ticket)" "$SHOWCASE_ID" 2>&1 || true)"
  echo "  topics -> $ws"
  case "$ws" in *'"units":{"count":'*'"System:Available","User('*'):Available"'*'"sshd_protected":true'*'"failed":["certbot.service"]'*) check ok "SystemdUnits snapshot: system + user scopes Available, sshd protected, certbot failed" ;; *) check fail "no usable SystemdUnits snapshot" ;; esac
  case "$ws" in *'"docker":{"state":"Available"'*'"blog:3/3"'*'"monitoring:'*'"crabeye-hub"'*'"monitoring-node-exporter-1"'*) check ok "DockerSnapshot: blog and monitoring stacks, protected crabeye-hub and labelled node-exporter" ;; *) check fail "no usable DockerSnapshot" ;; esac
  case "$ws" in *'"exposures":["Loopback","PrivateLan","Public","Tailscale"]'*) check ok "container port bindings classify to Loopback / PrivateLan / Public / Tailscale" ;; *) check fail "exposure classes missing" ;; esac
  case "$ws" in *'"unitLog":{"lines":'*'"containerLog":{"lines":'*) check ok "LogBatch frames for the nginx.service journal and the blog-web-1 container" ;; *) check fail "log batches missing" ;; esac
  nginx_pid="$(printf '%s' "$ws" | grep -o '"nginx_pid":[0-9]*' | cut -d: -f2)"
  web_pid="$(printf '%s' "$ws" | grep -o '"web_pid":[0-9]*' | cut -d: -f2)"
  web_id="$(printf '%s' "$ws" | grep -o '"web_id":"[0-9a-f]\{64\}"' | cut -d'"' -f4)"
  hub_id="$(printf '%s' "$ws" | grep -o '"hub_id":"[0-9a-f]\{64\}"' | cut -d'"' -f4)"
  comm_of() { [ -n "$1" ] && cat "/proc/$1/comm" 2>/dev/null || true; }
  [ "$(comm_of "$nginx_pid")" = nginx ] && [ "$(comm_of "$web_pid")" = nginx ] \
    && check ok "MainPID $nginx_pid and State.Pid $web_pid are real processes named nginx (PID deep-link targets)" \
    || check fail "MainPID/State.Pid are not real nginx processes ($nginx_pid, $web_pid)"
  showcase_action() { # request-json reason
    api -X POST -H 'Content-Type: application/json' \
      -d "{\"request\":$1,\"reason\":\"$2\"}" "$HUB_HTTP/api/nodes/$SHOWCASE_ID/actions"
  }
  r="$(showcase_action '{"kind":"SystemdUnit","unit":{"scope":{"kind":"System"},"name":"nginx.service"},"action":"restart"}' 'showcase: restart nginx')"
  echo "  restart nginx.service -> $r"
  case "$r" in *'"status":"succeeded"'*) check ok "SystemdUnit restart nginx.service succeeded (D-Bus job + JobRemoved; Conflicts=shutdown.target, RequiredBy= the inactive power services)" ;; *) check fail "nginx restart not succeeded" ;; esac
  sleep 0.3
  [ -n "$nginx_pid" ] && ! kill -0 "$nginx_pid" 2>/dev/null && check ok "the old nginx MainPID $nginx_pid is gone after the restart" || check fail "old nginx MainPID still alive"
  r="$(showcase_action '{"kind":"SystemdUnit","unit":{"scope":{"kind":"System"},"name":"sshd.service"},"action":"stop"}' 'showcase: try to stop sshd')"
  echo "  stop sshd.service -> $r"
  case "$r" in *'"status":"denied"'*'protected unit'*) check ok "SystemdUnit stop sshd.service denied by the agent" ;; *) check fail "sshd stop not denied" ;; esac
  r="$(showcase_action '{"kind":"SystemdUnit","unit":{"scope":{"kind":"System"},"name":"system.slice"},"action":"stop"}' 'showcase: try to stop system.slice')"
  echo "  stop system.slice -> $r"
  case "$r" in *'"status":"denied"'*'only .service, .socket and .timer'*) check ok "SystemdUnit stop system.slice denied (only services, sockets and timers are actionable)" ;; *) check fail "system.slice stop not denied" ;; esac
  r="$(showcase_action '{"kind":"SystemdUnit","unit":{"scope":{"kind":"System"},"name":"dbus-org.freedesktop.resolve1.service"},"action":"stop"}' 'showcase: try to stop an alias of systemd-resolved')"
  echo "  stop dbus-org.freedesktop.resolve1.service -> $r"
  case "$r" in *'"status":"denied"'*'alias of systemd-resolved.service'*'protected unit'*) check ok "SystemdUnit stop of the alias dbus-org.freedesktop.resolve1.service denied (resolved to protected systemd-resolved.service)" ;; *) check fail "alias stop not denied" ;; esac
  r="$(showcase_action '{"kind":"SystemdUnit","unit":{"scope":{"kind":"System"},"name":"poweroff.target"},"action":"start"}' 'showcase: try to power off')"
  echo "  start poweroff.target -> $r"
  case "$r" in *'"status":"denied"'*) check ok "SystemdUnit start poweroff.target denied" ;; *) check fail "poweroff.target start not denied" ;; esac
  r="$(showcase_action '{"kind":"SystemdUnit","unit":{"scope":{"kind":"System"},"name":"docker.socket"},"action":"stop"}' 'showcase: try to stop docker.socket')"
  echo "  stop docker.socket -> $r"
  case "$r" in *'"status":"denied"'*'container runtime'*) check ok "SystemdUnit stop docker.socket denied (container runtime; docker.service Requires= it)" ;; *) check fail "docker.socket stop not denied" ;; esac
  r="$(showcase_action '{"kind":"SystemdUnit","unit":{"scope":{"kind":"System"},"name":"docker.service"},"action":"restart"}' 'showcase: try to restart docker.service')"
  echo "  restart docker.service -> $r"
  case "$r" in *'"status":"denied"'*'container runtime'*) check ok "SystemdUnit restart docker.service denied (it would restart every container, protected ones included)" ;; *) check fail "docker.service restart not denied" ;; esac
  r="$(showcase_action '{"kind":"DockerStackRestart","project":"monitoring"}' 'showcase: restart the monitoring stack')"
  echo "  restart stack monitoring -> $r"
  case "$r" in *'"status":"succeeded"'*'monitoring-node-exporter-1'*) check ok "DockerStackRestart monitoring succeeded, protected member skipped and reported" ;; *) check fail "stack restart: $r" ;; esac
  if [ -n "$web_id" ]; then
    r="$(showcase_action "{\"kind\":\"DockerContainer\",\"id\":\"$web_id\",\"name\":\"blog-web-1\",\"action\":\"restart\"}" 'showcase: restart blog-web-1')"
    echo "  restart blog-web-1 -> $r"
    case "$r" in *'"status":"succeeded"'*) check ok "DockerContainer restart blog-web-1 succeeded" ;; *) check fail "container restart not succeeded" ;; esac
  else
    check fail "no blog-web-1 id"
  fi
  if [ -n "$hub_id" ]; then
    r="$(showcase_action "{\"kind\":\"DockerContainer\",\"id\":\"$hub_id\",\"name\":\"crabeye-hub\",\"action\":\"restart\"}" 'showcase: try to restart crabeye-hub')"
    echo "  restart crabeye-hub -> $r"
    case "$r" in *'"status":"denied"'*'protected'*) check ok "DockerContainer restart crabeye-hub denied by the agent" ;; *) check fail "crabeye-hub restart not denied" ;; esac
  else
    check fail "no crabeye-hub id"
  fi
  if grep -q -e 'sshd' -e 'crabeye-hub' -e 'system.slice' -e 'resolve1' -e 'systemd-resolved' -e 'poweroff' -e 'docker\.socket' -e 'docker\.service' "$SIM/calls.log"; then
    check fail "a refused target reached the simulator: $(cat "$SIM/calls.log")"
  else
    check ok "no job or Engine write call for the protected unit, slice, alias, power target, Docker runtime unit or container reached the simulator (calls.log)"
  fi
  audit="$(api "$HUB_HTTP/api/audit" | node "$ROOT/scripts/showcase-check.mjs" audit "$SHOWCASE_ID")"
  echo "  audit (vps-showcase) -> $audit"
  n_sc_ok="$(printf '%s' "$audit" | grep -o '"status":"succeeded"' | wc -l | tr -d ' ')"
  n_sc_denied="$(printf '%s' "$audit" | grep -o '"status":"denied"' | wc -l | tr -d ' ')"
  case "$audit" in *'"skipped_protected":["monitoring-node-exporter-1"]'*) report=ok ;; *) report=missing ;; esac
  [ "$n_sc_ok" = 3 ] && [ "$n_sc_denied" = 7 ] && [ "$report" = ok ] \
    && check ok "audit_log for vps-showcase: 3 succeeded + 7 denied, stack restart report persisted" \
    || check fail "showcase audit counts succeeded=$n_sc_ok denied=$n_sc_denied report=$report"

  # ---- Showcase security checks (P3) ------------------------------------------
  say "Showcase security checks (real crabeye-sec-helper, simulated Fail2ban / UFW / nft / sshd)"
  SEC_ROOT="$SIM/sec-root"
  sec_post() { # request-json reason -> "<http code> <body>"
    local code
    code="$(curl -sS -o "$TMP/sec-resp.json" -w '%{http_code}' -H "Authorization: Bearer $UI_TOKEN" \
      -X POST -H 'Content-Type: application/json' -d "{\"request\":$1,\"reason\":\"$2\"}" \
      "$HUB_HTTP/api/nodes/$SHOWCASE_ID/actions")"
    printf '%s %s' "$code" "$(cat "$TMP/sec-resp.json")"
  }
  row_id() { printf '%s' "$1" | grep -o '"id":"[^"]*"' | head -1 | cut -d'"' -f4; }
  row_status() { api "$HUB_HTTP/api/audit" | node "$ROOT/scripts/showcase-check.mjs" row "$1"; }
  wait_row() { # id status seconds
    local i
    for i in $(seq 1 $(( $3 * 5 ))); do
      [ "$(row_status "$1")" = "$2" ] && return 0
      sleep 0.2
    done
    return 1
  }
  info="$(api "$HUB_HTTP/api/nodes" | node "$ROOT/scripts/showcase-check.mjs" node-info vps-showcase)"
  case "$info" in *'"sec_helper":"Available","fail2ban":"Available","firewall":"Available"'*) check ok "vps-showcase reports sec_helper / fail2ban / firewall Available" ;; *) check fail "security capabilities: $info" ;; esac
  sec="$(node "$ROOT/scripts/showcase-check.mjs" security "ws://$BIND/ws/ui" "$(ticket)" "$SHOWCASE_ID" 2>&1 || true)"
  echo "  Security (vps-showcase) -> $sec"
  case "$sec" in *'"f2b":{"state":"Available","ban_times":"Bips","jails":["sshd","nginx-http-auth","recidive"]'*'"sshd:203.0.113.7"'*'"permanent":1'*) check ok "Fail2ban: 3 jails, bans with times from the read-only database (bips), a permanent recidive ban" ;; *) check fail "Fail2ban snapshot" ;; esac
  case "$sec" in *'"with_ttl":0'*) check fail "no ban with a TTL left" ;; *'"with_ttl":'*) check ok "bans carry a TTL counting down" ;; *) check fail "no TTL data" ;; esac
  case "$sec" in *'"fw":{"state":"Available","backend":"Ufw","active":true,"default_incoming":"deny","ssh_ports":[22,2222],"ssh_port_source":"SshdT","managed":1,'*'"docker_chains":true'*) check ok "UFW active, default deny, SSH 22 + 2222 from sshd -T, one Crabeye-managed rule, Docker chains seen" ;; *) check fail "firewall status" ;; esac
  case "$sec" in *'"foreign":0'*|*'"protected":0'*) check fail "foreign / protected rules missing" ;; *'"foreign":'*'"protected":'*) check ok "foreign UFW rules listed, SSH / tailscale0 allows flagged protected" ;; *) check fail "rule flags" ;; esac
  for cls in DOCKER_BYPASSES_UFW FIREWALL_BLOCKED INTERNET_REACHABLE LOCALHOST_ONLY PRIVATE_NETWORK_ONLY TAILNET_ONLY; do
    case "$sec" in *"\"$cls\""*) ;; *) missing_cls="${missing_cls:-} $cls" ;; esac
  done
  [ -z "${missing_cls:-}" ] && check ok "Effective Exposure reports DOCKER_BYPASSES_UFW, FIREWALL_BLOCKED, INTERNET_REACHABLE, LOCALHOST_ONLY, PRIVATE_NETWORK_ONLY, TAILNET_ONLY" || check fail "exposure classes missing:${missing_cls:-}"
  r="$(sec_post '{"kind":"BanIp","jail":"sshd","ip":"127.0.0.1"}' 'showcase: try to ban loopback')"; echo "  ban 127.0.0.1 -> $r"
  case "$r" in *'"status":"denied"'*'loopback'*) check ok "BanIp 127.0.0.1 denied (loopback)" ;; *) check fail "loopback ban not denied" ;; esac
  r="$(sec_post "{\"kind\":\"BanIp\",\"jail\":\"sshd\",\"ip\":\"$HUB_PUBLIC_IP\"}" "showcase: try to ban the hub")"; echo "  ban $HUB_PUBLIC_IP -> $r"
  case "$r" in *'"status":"denied"'*'protected address'*) check ok "BanIp of the hub's Tailscale address $HUB_PUBLIC_IP denied" ;; *) check fail "hub ban not denied" ;; esac
  grep -q 'banip' "$SIM/calls.log" && check fail "a refused ban reached fail2ban-client" || check ok "no banip call reached the simulated fail2ban-client"
  r="$(sec_post '{"kind":"UnbanIp","jail":"sshd","ip":"203.0.113.7"}' 'showcase: unban')"; echo "  unban 203.0.113.7 -> $r"
  case "$r" in *'"status":"succeeded"'*) check ok "UnbanIp 203.0.113.7 succeeded" ;; *) check fail "unban not succeeded" ;; esac
  sec2="$(node "$ROOT/scripts/showcase-check.mjs" security "ws://$BIND/ws/ui" "$(ticket)" "$SHOWCASE_ID" 2>&1 || true)"
  case "$sec2" in *'"sshd:203.0.113.7"'*) check fail "203.0.113.7 still banned" ;; *'"bans":['*) check ok "203.0.113.7 is gone from the next snapshot" ;; *) check fail "no second snapshot: $sec2" ;; esac
  r="$(sec_post '{"kind":"AddWhitelist","scope":{"kind":"Global"},"cidr":"198.51.100.0/24"}' 'showcase: whitelist the office')"; echo "  whitelist 198.51.100.0/24 -> $r"
  wl="$SEC_ROOT/etc/fail2ban/jail.d/99-crabeye-whitelist.local"
  case "$r" in *'"status":"succeeded"'*) ;; *) r=fail ;; esac
  [ "$r" != fail ] && head -1 "$wl" 2>/dev/null | grep -q '^# Managed by Crabeye' && grep -q 'addignoreip 198.51.100.0/24' "$SIM/calls.log" \
    && check ok "AddWhitelist succeeded: managed jail.d file with Crabeye's header, live addignoreip" \
    || check fail "whitelist add"
  r="$(sec_post '{"kind":"FirewallChange","change":{"op":"AddRule","rule":{"action":"allow","proto":"tcp","port":{"start":8443,"end":8443},"source":null,"interface":null}}}' 'showcase: open 8443 and confirm')"
  echo "  allow 8443/tcp -> $r"
  id1="$(row_id "${r#* }")"
  case "$r" in "202 "*'"status":"pending"'*'"FirewallPending"'*) check ok "FirewallChange allow 8443/tcp -> 202, row pending with the countdown" ;; *) check fail "8443 apply not 202 pending" ;; esac
  c="$(sec_post "{\"kind\":\"ConfirmFirewallChange\",\"change_id\":\"$id1\"}" 'showcase: connectivity is fine')"; echo "  confirm $id1 -> $c"
  case "$c" in "200 "*'"status":"succeeded"'*) ;; *) c=fail ;; esac
  [ "$c" != fail ] && wait_row "$id1" succeeded 5 && grep -q "crabeye:$id1" "$SEC_ROOT/etc/ufw/user.rules" \
    && check ok "ConfirmFirewallChange succeeded; the change row is succeeded and the rule stays" \
    || check fail "confirm flow (row $(row_status "$id1"))"
  before_sha="$(sha256sum "$SEC_ROOT/etc/ufw/user.rules" | cut -d' ' -f1)"
  r="$(sec_post '{"kind":"FirewallChange","change":{"op":"AddRule","rule":{"action":"allow","proto":"tcp","port":{"start":9443,"end":9443},"source":null,"interface":null}}}' 'showcase: open 9443 and walk away')"
  echo "  allow 9443/tcp -> $r"
  id2="$(row_id "${r#* }")"
  case "$r" in "202 "*'"status":"pending"'*) ;; *) check fail "9443 apply not 202 pending" ;; esac
  grep -q "crabeye:$id2" "$SEC_ROOT/etc/ufw/user.rules" && applied=yes || applied=no
  if wait_row "$id2" rolled_back 25 && [ "$applied" = yes ] && [ "$(sha256sum "$SEC_ROOT/etc/ufw/user.rules" | cut -d' ' -f1)" = "$before_sha" ]; then
    check ok "unconfirmed allow 9443/tcp rolled back by the dead-man's switch after 10 s: row rolled_back, user.rules byte-identical"
  else
    check fail "dead-man rollback (applied=$applied, row $(row_status "$id2"))"
  fi
  r="$(sec_post '{"kind":"FirewallChange","change":{"op":"AddRule","rule":{"action":"deny","proto":"tcp","port":{"start":22,"end":22},"source":null,"interface":null}}}' 'showcase: try to deny SSH')"
  echo "  deny 22/tcp -> $r"
  case "$r" in "200 "*'"status":"denied"'*'would deny SSH'*) ;; *) r=fail ;; esac
  [ "$r" != fail ] && ! grep -q 'port 22 ' "$SIM/calls.log" && check ok "FirewallChange deny 22/tcp denied, nothing reached the simulated ufw" || check fail "deny 22 not denied"
  audit="$(api "$HUB_HTTP/api/audit" | node "$ROOT/scripts/showcase-check.mjs" audit "$SHOWCASE_ID")"
  sec_rows="$(printf '%s' "$audit" | grep -o '"action_type":"\(Fail2ban\|Firewall\)([a-z-]*)","status":"[a-z_]*"' || true)"
  n_den="$(printf '%s\n' "$sec_rows" | grep -c '"denied"' || true)"
  n_ok="$(printf '%s\n' "$sec_rows" | grep -c '"succeeded"' || true)"
  n_rb="$(printf '%s\n' "$sec_rows" | grep -c '"rolled_back"' || true)"
  [ "$n_den" = 3 ] && [ "$n_ok" = 4 ] && [ "$n_rb" = 1 ] \
    && check ok "security audit rows: 3 denied + 4 succeeded + 1 rolled_back (audited before dispatch)" \
    || check fail "security audit counts denied=$n_den succeeded=$n_ok rolled_back=$n_rb"

  # ---- Showcase storage checks (P4) -------------------------------------------
  say "Showcase storage checks (simulated pools and disks, real crabeye-sec-helper with a smartctl stand-in, simulated Docker df/prune)"
  info="$(api "$HUB_HTTP/api/nodes" | node "$ROOT/scripts/showcase-check.mjs" node-info vps-showcase)"
  case "$info" in *'"storage":"Available","smart":"Available"'*) check ok "vps-showcase reports storage / smart Available" ;; *) check fail "storage capabilities: $info" ;; esac
  smart_before="$(grep -c 'smartctl /dev/' "$SIM/calls.log" || true)"
  st="$(node "$ROOT/scripts/showcase-check.mjs" storage "ws://$BIND/ws/ui" "$(ticket)" "$SHOWCASE_ID" refresh 2>&1 || true)"
  echo "  Storage (vps-showcase) -> $st"
  smart_after="$(grep -c 'smartctl /dev/' "$SIM/calls.log" || true)"
  case "$st" in *'{"fs":"btrfs","mp":"/","class":"Block","subvols":4,"binds":1,"chain":"nvme0n1>nvme0n1p2>dm-0","luks":"LUKS2","inodes":"N/A"'*) n_btrfs="$(printf '%s' "$st" | grep -o '"fs":"btrfs"' | wc -l | tr -d ' ')" ;; *) n_btrfs=0 ;; esac
  [ "$n_btrfs" = 1 ] && check ok "one Btrfs pool (shown once) with 4 subvolumes and the bind mount, chain nvme0n1 > nvme0n1p2 > dm-0 (LUKS2), inodes N/A" || check fail "Btrfs-on-LUKS pool"
  case "$st" in *'"fs":"ext4","mp":"/data","class":"Block","subvols":0,"binds":0,"chain":"sda>sda1","luks":null,"inodes":93,"bytes_pct":87'*) check ok "ext4 /data on sda1: 87 % of bytes and 93 % of inodes used" ;; *) check fail "ext4 /data pool with inode use" ;; esac
  case "$st" in *'"fs":"tmpfs"'* | *'"fs":"overlay"'* | *'"fs":"squashfs"'* | *'"fs":"proc"'* | *'"fs":"cgroup2"'*) check fail "a pseudo mount was listed as a pool" ;; *'"hidden_mounts":7'*) check ok "pseudo mounts (proc, sysfs, devtmpfs, tmpfs, cgroup2, overlay, squashfs) hidden and counted (7)" ;; *) check fail "hidden mounts count" ;; esac
  case "$st" in *'"rows":['*'loop0'*) check fail "loop0 has an I/O row" ;; *'"io":{"samples":'*'"rows":["nvme0n1","sda","sdb","sdc","vda"],"nonzero":true'*) check ok "DiskIo samples with non-zero rates for whole disks only (no loop0, partitions or dm-0)" ;; *) check fail "disk I/O samples" ;; esac
  case "$st" in *'"disks":{"nvme0n1":"Healthy","sda":"Warning","sdb":"Failing","sdc":"Standby","vda":"UnsupportedVirtual"}'*) check ok "SMART through the real helper: nvme0n1 Healthy, sda Warning, sdb Failing, sdc Standby (not woken), vda UnsupportedVirtual" ;; *) check fail "SMART states" ;; esac
  case "$st" in *'"refresh_answered":true'*) refresh=ok ;; *) refresh=no ;; esac
  [ "$refresh" = ok ] && [ "$((smart_after - smart_before))" = 4 ] \
    && check ok "Check now (RefreshSmart) inside the 60 s floor answered from the cache: smartctl ran 4 times in all (calls.log)" \
    || check fail "SMART cache / RefreshSmart (answered=$refresh, smartctl calls $smart_before -> $smart_after)"
  case "$st" in *'"docker":{"state":"Available","reclaimable_gt0":true,"dangling":2,"volumes":3,'*'"old-migration"'*'"protected":["crabeye-backup","db-snapshot"]'*) check ok "Docker df: reclaimable space, 2 dangling images, 3 volumes, old-migration a candidate, crabeye-backup and db-snapshot protected" ;; *) check fail "Docker df breakdown" ;; esac
  r="$(showcase_action '{"kind":"DockerPrune","targets":["stopped_containers","dangling_images","build_cache"]}' 'showcase: reclaim Docker disk space')"
  echo "  DockerPrune -> $r"
  case "$r" in *'"status":"succeeded"'*'"removed_containers":['*'"old-migration"'*'"skipped_protected":['*'"crabeye-backup"'*'"db-snapshot"'*) check ok "DockerPrune succeeded: old-migration removed, crabeye-backup and db-snapshot kept (reported)" ;; *) check fail "DockerPrune: $r" ;; esac
  st2="$(node "$ROOT/scripts/showcase-check.mjs" storage "ws://$BIND/ws/ui" "$(ticket)" "$SHOWCASE_ID" 2>&1 || true)"
  echo "  Storage after the prune -> $st2"
  case "$st2" in *'"old-migration"'*) check fail "old-migration still listed" ;; *'"dangling":0,"volumes":3,"stopped":["crabeye-backup","db-snapshot"]'*) check ok "after the prune: dangling images 0, only the protected stopped containers left, the 3 volumes untouched" ;; *) check fail "df after the prune: $st2" ;; esac
  if grep -q '/volumes' "$SIM/calls.log" || grep -q 'docker remove crabeye-backup\|docker remove db-snapshot' "$SIM/calls.log"; then
    check fail "a volume call or a protected removal reached the simulated Engine: $(grep -e volumes -e 'docker remove' "$SIM/calls.log")"
  else
    check ok "no volume call and no protected removal reached the simulated Engine (calls.log)"
  fi
  prow="$(api "$HUB_HTTP/api/audit" | node "$ROOT/scripts/showcase-check.mjs" prune-row)"
  echo "  audit (DockerPrune) -> $prow"
  case "$prow" in *'"action_type":"DockerPrune(stopped_containers+dangling_images+build_cache)","status":"succeeded","report":"DockerPrune"'*) check ok "audit_log: the DockerPrune row succeeded with its report" ;; *) check fail "DockerPrune audit row: $prow" ;; esac
fi
if [ "$fails" -eq 0 ]; then say "All checks passed"; else die "$fails check(s) failed"; fi
