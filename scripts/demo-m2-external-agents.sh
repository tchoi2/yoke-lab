#!/usr/bin/env bash
# M2 Phase 1 Slice 1 end-to-end demo: External-Agent Registration.
# Fully isolated (temp HOME/TAWL_HOME/socket/config, loopback random ports, deterministic fake model).
# Never touches ~/.config/tawl, ~/.claude/sessions, or any running daemon.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ -z "${REPO:-}" ]; then
  if [ -f "$SCRIPT_DIR/../go.mod" ]; then
    REPO="$(cd "$SCRIPT_DIR/.." && pwd)"
  else
    REPO="$(pwd)"
  fi
fi

W="$(mktemp -d)"
DUMMY_PIDS=()
cleanup() {
  for p in "${DUMMY_PIDS[@]:-}"; do
    kill "$p" 2>/dev/null || true
  done
  for f in "$W/pid" "$W/model.pid"; do
    if [ -f "$f" ]; then
      kill "$(cat "$f")" 2>/dev/null || true
    fi
  done
  rm -rf "$W"
}
trap cleanup EXIT

(
  cd "$REPO"
  go build -o "$W/tawl" ./cmd/tawl
  go build -o "$W/fake-model" ./scripts/fake-model
)

"$W/fake-model" --listen 127.0.0.1:0 --model demo --reply "Acknowledged." --url-file "$W/model.url" >"$W/model.log" 2>&1 &
echo $! >"$W/model.pid"
for _ in $(seq 1 50); do
  [ -s "$W/model.url" ] && break
  sleep 0.1
done
MODEL_URL="$(cat "$W/model.url")"

mkdir -p "$W/home/.config/tawl" "$W/home/.claude/sessions" "$W/work" "$W/wt-codex"
cat >"$W/home/.config/tawl/config.toml" <<EOF
idle_close_after = "5s"
external_heartbeat_ttl = "3s"
model = "local/demo"
local_base_url = "$MODEL_URL"
local_api_key = "demo-key"
EOF

export HOME="$W/home"
export TAWL_HOME="$W/data"
export TAWL_SOCKET="$W/api.sock"
export TAWL_CONFIG="$W/home/.config/tawl/config.toml"
unset TAWL_SERVER CLAUDECODE || true

T="$W/tawl"
api() { curl -s --unix-socket "$TAWL_SOCKET" "http://localhost$1" "${@:2}"; }
api_code() { curl -s -o "$W/resp.json" -w "%{http_code}" --unix-socket "$TAWL_SOCKET" "http://localhost$1" "${@:2}"; }

"$T" serve --listen 127.0.0.1:0 >"$W/log" 2>&1 &
echo $! >"$W/pid"
for _ in $(seq 1 50); do
  [ -S "$TAWL_SOCKET" ] && break
  sleep 0.1
done

# Spawn dummy local processes so PID liveness checks observe real live & dead OS PIDs.
sleep 300 &
CODEX_PID=$!
DUMMY_PIDS+=("$CODEX_PID")

sleep 300 &
OPENCODE_PID=$!
DUMMY_PIDS+=("$OPENCODE_PID")

sleep 300 &
CC_PID=$!
DUMMY_PIDS+=("$CC_PID")

sleep 300 &
CC_UNREG_PID=$!
DUMMY_PIDS+=("$CC_UNREG_PID")

NOW_MS=$(( $(date +%s) * 1000 ))
cat >"$W/home/.claude/sessions/${CC_PID}.json" <<EOF
{"pid":${CC_PID},"sessionId":"cc-native-demo-1","cwd":"$W/work","kind":"interactive","entrypoint":"cli","tmux":"demo:@1.%55","name":"CC Discovered Dup","status":"idle","updatedAt":${NOW_MS}}
EOF
cat >"$W/home/.claude/sessions/${CC_UNREG_PID}.json" <<EOF
{"pid":${CC_UNREG_PID},"sessionId":"cc-native-demo-2","cwd":"$W/work","kind":"interactive","entrypoint":"cli","tmux":"demo:@1.%56","name":"CC Unregistered","status":"idle","updatedAt":${NOW_MS}}
EOF

echo "=== 1. Create native lead + register external codex/opencode/claude-code children ==="
set -x
"$T" sessions create --id lead --title "Lead" --model local/demo --cwd "$W/work"
"$T" agents register --id codex-mid --name "Codex Mid" --harness codex --parent lead \
  --charter "Coordinate external sub-tasks" --cwd "$W/work" --worktree "$W/wt-codex" --branch feat/codex-mid \
  --tmux "%41" --pid "$CODEX_PID" --native-session "cx-sess-1" --tag m2/external --tag harness/codex
"$T" agents register --id opencode-leaf --name "OpenCode Leaf" --harness opencode --parent codex-mid \
  --charter "Implement parser tests" --cwd "$W/work" --tmux "%42" --pid "$OPENCODE_PID" --tag m2/external
"$T" agents register --id cc-worker --name "CC Registered Worker" --harness claude-code --parent lead \
  --charter "Review API surface" --cwd "$W/work" --tmux "%55" --pid "$CC_PID" --native-session "cc-native-demo-1"
set +x

echo ""
echo "=== 2. Tree & ls showing mixed managed + external hierarchy ==="
set -x
"$T" agents ls
"$T" agents tree lead
set +x

echo ""
echo "=== 3. Inspect external agent (origin=external, state_source=reported, process row) ==="
set -x
"$T" agents inspect codex-mid
"$T" agents inspect codex-mid --json
set +x

echo ""
echo "=== 4. Resolve external agent via GET /v1/resolve/agent:codex-mid ==="
set -x
api /v1/resolve/agent:codex-mid
echo ""
set +x

echo ""
echo "=== 5. Jump feed with strict (harness, native_session_id) dedup ==="
JUMP_OUT="$("$T" sessions ls --format jump)"
echo "$JUMP_OUT"
if echo "$JUMP_OUT" | grep -q "CC Discovered Dup"; then
  echo "ERROR: discovered Claude Code session cc-native-demo-1 was NOT deduplicated!" >&2
  exit 1
fi
if ! echo "$JUMP_OUT" | grep -q "CC Registered Worker" || ! echo "$JUMP_OUT" | grep -q "CC Unregistered"; then
  echo "ERROR: jump feed missing expected registered or unregistered Claude Code session!" >&2
  exit 1
fi
echo "Verified: cc-native-demo-1 deduplicated (kept registered CC Registered Worker, omitted duplicate CC Discovered Dup; kept unregistered CC Unregistered)."

echo ""
echo "=== 6. Heartbeat update via tawl agents update ==="
set -x
"$T" agents update codex-mid --state idle --charter "Waiting on review"
set +x

echo ""
echo "=== 7. Guardrails: managed:true -> 400, PATCH managed lead -> 400 ==="
CODE_MANAGED="$(api_code /v1/agents -X POST -H 'Content-Type: application/json' -d '{"managed":true,"harness":"tawl"}')"
echo "POST /v1/agents managed:true -> HTTP $CODE_MANAGED ($(cat "$W/resp.json"))"
[ "$CODE_MANAGED" = "400" ]

CODE_PATCH_LEAD="$(api_code /v1/agents/lead -X PATCH -H 'Content-Type: application/json' -d '{"state":"idle"}')"
echo "PATCH /v1/agents/lead (managed) -> HTTP $CODE_PATCH_LEAD ($(cat "$W/resp.json"))"
[ "$CODE_PATCH_LEAD" = "400" ]

echo ""
echo "=== 8. Retire D1.5: reject_if_active -> 409, then reparent_to_grandparent keeping closed edge history ==="
CODE_REJECT="$(api_code /v1/agents/codex-mid/retire -X POST -H 'Content-Type: application/json' -d '{"child_policy":"reject_if_active"}')"
echo "POST /v1/agents/codex-mid/retire (reject_if_active) -> HTTP $CODE_REJECT ($(cat "$W/resp.json"))"
[ "$CODE_REJECT" = "409" ]

set -x
"$T" agents retire codex-mid --child-policy reparent_to_grandparent
"$T" agents tree lead
"$T" agents inspect opencode-leaf
set +x
api /v1/agents/opencode-leaf | grep -q '"valid_to":"20'
echo "Verified: opencode-leaf reparented to lead with closed reports_to edge history preserved."

echo ""
echo "=== 9. Liveness sweep: dead local PID -> unknown, and stale remote heartbeat -> unknown ==="
# Register a remote-host external agent with a fake remote PID; local /proc MUST NOT be probed!
"$T" agents register --id remote-codex --name "Remote Codex" --harness codex --host remote-gpu-01 --pid 999999 >/dev/null
REMOTE_INIT="$(api /v1/agents/remote-codex)"
echo "$REMOTE_INIT" | grep -q '"state":"active"'
echo "Verified: remote-codex stays active immediately after register (local /proc not probed for remote host)."

# Kill local CC_PID and wait for OS reap -> immediate sweep on read reports state=unknown and ended_at!
kill "$CC_PID" 2>/dev/null || true
wait "$CC_PID" 2>/dev/null || true
set -x
"$T" agents inspect cc-worker
set +x
api /v1/agents/cc-worker | grep -q '"state":"unknown"'
api /v1/agents/cc-worker | grep -q '"ended_at":"20'
echo "Verified: dead local PID immediately swept to state=unknown with process ended_at."

# Wait past external_heartbeat_ttl (3s) -> remote-codex sweeps to state=unknown!
sleep 4
set -x
"$T" agents inspect remote-codex
set +x
api /v1/agents/remote-codex | grep -q '"state":"unknown"'
api /v1/agents/remote-codex | grep -q '"ended_at":"20'
echo "Verified: expired heartbeat TTL swept remote-codex to state=unknown with process ended_at."

echo ""
echo "=== DEMO COMPLETE: ALL CHECKS PASSED ==="
