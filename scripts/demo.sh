#!/usr/bin/env bash
# Crabeye Phase 1 working demo — one command, unprivileged, no sudo.
#
#   scripts/demo.sh            build, boot hub + agent + disposable target, wait for Ctrl-C
#   scripts/demo.sh --check    same, then run the automated end-to-end checks and exit
#
# Everything runs from a fresh `mktemp -d` (SQLite DB, tokens, agent config,
# logs) that is removed on exit together with every process this script starts.
# Spec: docs/agent-context/plans/2026-12-25-phase1-working-demo-spec.md
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIND="${CRABEYE_DEMO_BIND:-127.0.0.1:7474}"
HUB_HTTP="http://${BIND}"
HUB_WS="ws://${BIND}/ws/agent"
MODE="${1:-}"
case "$MODE" in
  "" | --check) ;;
  *) echo "usage: scripts/demo.sh [--check]" >&2; exit 2 ;;
esac

say() { printf '\033[1;36m==>\033[0m %s\n' "$*"; }
die() { printf '\033[1;31merror:\033[0m %s\n' "$*" >&2; exit 1; }

for tool in cargo pnpm curl; do
  command -v "$tool" >/dev/null 2>&1 || die "'$tool' is required"
done
if [ "$(id -u)" -eq 0 ]; then
  say "warning: running as root; the demo is meant to run unprivileged (you will not see the Restricted fallback)"
fi

TMP=""
HUB_PID=""
AGENT_PID=""
TARGET_PID=""
cleanup() {
  local code=$?
  trap - EXIT INT TERM
  for pid in "$TARGET_PID" "$AGENT_PID" "$HUB_PID"; do
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
    fi
  done
  for pid in "$TARGET_PID" "$AGENT_PID" "$HUB_PID"; do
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
say "Building crabeye-hub and crabeye-agent (cargo build --workspace)"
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
"$BIN/crabeye-hub" serve --db "$DB" --bind "$BIND" --ui-dist "$ROOT/apps/ui/dist" >"$TMP/hub.log" 2>&1 &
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

  ┌─ Crabeye Phase 1 demo is running ───────────────────────────────────────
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
  │ Ctrl-C stops everything and deletes the temp directory.
  └──────────────────────────────────────────────────────────────────────────

BANNER

if [ "$MODE" != "--check" ]; then
  wait "$HUB_PID"
  exit 0
fi

# ---- --check: automated end-to-end verification -----------------------------
NODE_ID="$(printf '%s' "$NODES" | grep -o '"id":"[^"]*"' | head -n1 | cut -d'"' -f4)"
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
if [ "$fails" -eq 0 ]; then say "All checks passed"; else die "$fails check(s) failed"; fi
