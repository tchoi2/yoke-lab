#!/usr/bin/env bash
# M1b end-to-end demo: fully isolated (temp HOME/YOKE_HOME/socket, loopback random ports).
# Uses a deterministic local fake model server; requires no API keys or external network,
# and never touches ~/.config/yoke or any running daemon.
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
cleanup() {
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
  go build -o "$W/yoke" ./cmd/yoke
  go build -o "$W/fake-model" ./scripts/fake-model
)

"$W/fake-model" --listen 127.0.0.1:0 --model demo --reply "Release notes drafted." --url-file "$W/model.url" >"$W/model.log" 2>&1 &
echo $! >"$W/model.pid"
for _ in $(seq 1 50); do
  [ -s "$W/model.url" ] && break
  sleep 0.1
done
MODEL_URL="$(cat "$W/model.url")"

mkdir -p "$W/home/.config/yoke" "$W/work"
cat >"$W/home/.config/yoke/config.toml" <<EOF
idle_close_after = "5s"
model = "local/demo"
local_base_url = "$MODEL_URL"
local_api_key = "demo-key"
EOF

export HOME="$W/home"
export YOKE_HOME="$W/data"
export YOKE_SOCKET="$W/api.sock"
export YOKE_CONFIG="$W/home/.config/yoke/config.toml"
unset YOKE_SERVER CLAUDECODE || true

T="$W/yoke"
api() { curl -s --unix-socket "$YOKE_SOCKET" "http://localhost$1" "${@:2}"; }

"$T" serve --listen 127.0.0.1:0 >"$W/log" 2>&1 &
echo $! >"$W/pid"
P="$(cat "$W/pid")"
for _ in $(seq 1 50); do
  [ -S "$YOKE_SOCKET" ] && break
  sleep 0.1
done

set -x
"$T" sessions create --id lead --title "Lead" --model local/demo --cwd "$W/work"
"$T" sessions create --id worker-1 --title "Worker one" --kind worker --parent lead --model local/demo --cwd "$W/work"
"$T" sessions create --id worker-2 --title "Worker two" --kind worker --parent lead --model local/demo --prompt "Write the release notes" --cwd "$W/work"
set +x

# Wait for worker-2's founding task to complete and for lead to receive the report.
for _ in $(seq 1 50); do
  if api "/v1/tasks?agent_id=worker-2" | grep -q '"status":"completed"' &&
     api "/v1/sessions/lead?tail=10" | grep -q 'WORKER COMPLETED: worker-2'; then
    break
  fi
  sleep 0.2
done

set -x
"$T" agents ls
"$T" agents tree lead
"$T" agents tag add worker-1 area:registry
"$T" agents link add worker-1 --provider tracker --type issue --external-id ISSUE-42 --url https://tracker.example/ISSUE-42
"$T" agents inspect worker-1
api /v1/resolve/link:tracker/issue/ISSUE-42
echo ""
api /v1/resolve/tag:area:registry
echo ""
api /v1/agents/lead/tree
echo ""
api /v1/tasks
echo ""
"$T" sessions inspect lead --tail 10
set +x

fds() { ls -l "/proc/$P/fd" 2>/dev/null | grep -c 'session.db$' || true; }
sleep 12
echo "open session.db handles (idle): $(fds)"
curl -s -N --unix-socket "$YOKE_SOCKET" http://localhost/v1/sessions/lead/events >/dev/null &
C=$!
sleep 1
echo "while watching lead: $(fds)"
kill "$C" 2>/dev/null || true
wait "$C" 2>/dev/null || true
sleep 12
echo "12s after disconnect: $(fds)"
