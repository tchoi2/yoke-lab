#!/usr/bin/env bash
# M2 Phase 1 Slice 1b end-to-end demo: Zone 1 Policy Compiler & git-backed AgentSpec@<hash> index.
# Fully isolated (temp HOME/TAWL_HOME/socket/config, loopback random port, temp git specs repo).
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
cleanup() {
  if [ -f "$W/pid" ]; then
    kill "$(cat "$W/pid")" 2>/dev/null || true
  fi
  rm -rf "$W"
}
trap cleanup EXIT

(
  cd "$REPO"
  go build -o "$W/tawl" ./cmd/tawl
)

# 1. Initialize a temporary git-backed specs repository and commit a flat custom .toml AgentSpec.
SPECS_REPO="$W/specs-repo"
mkdir -p "$SPECS_REPO" "$W/home/.config/tawl"
cat >"$SPECS_REPO/auditor.toml" <<'EOF'
api_version = "fabric.tawl/v1"
kind = "AgentSpec"

[metadata]
name = "auditor"
description = "Git-backed custom read-only security auditor"

[execution]
harnesses = ["claude-code", "opencode", "tawl-native"]
default_model = "sonnet"
min_isolation = "I0"
may_spawn = false
max_depth = 0
egress = "readonly-docs"
capabilities = ["artifacts"]

[execution.budget]
usd_per_task = 3.0
carve_from_parent = true

[execution.lifecycle]
idle_warm_grace = "2m"
sleep_to_hibernate = "24h"
wake_mode = "rollover:summary"

[execution.blocked_routing]
input = "parent_then_human"
approval = "human_only"
auth = "credential_broker"

[execution.context_policy]
compact_at = "400k"
keep_tail = "20k"
memory_flush = false
report_cap_bytes = 4096
output_cap_shell_bytes = 16384
cache_ttl = "5m"

[execution.workspace_policy]
ro_paths = ["."]
denied_paths = [".git/hooks/"]

[[context_recipe]]
source = "spec.instructions"

[[context_recipe]]
source = "agent.charter"

[payload]
instructions = "Inspect repository security posture without modifying files."
permission_mode = "plan"
trimmed = true

[payload.tools]
allow = ["read", "grep", "glob"]
deny = ["write", "edit", "bash"]
EOF

(
  cd "$SPECS_REPO"
  git init -q
  git config user.email "demo@tawl.local"
  git config user.name "TAWL Demo"
  git add auditor.toml
  git commit -q -m "feat: add auditor AgentSpec"
)

cat >"$W/home/.config/tawl/config.toml" <<EOF
specs_dir = "$SPECS_REPO"
idle_close_after = "5s"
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

echo "=== 1. List specs (6 built-in presets + git-backed custom auditor with content hash) ==="
set -x
"$T" specs ls
set +x
SPECS_JSON="$("$T" specs ls --json)"
for role in coordinator owner steward worker scout reviewer auditor; do
  grep -q "\"name\": \"$role\"" <<<"$SPECS_JSON"
done
AUDITOR_JSON="$("$T" specs inspect auditor --json)"
AUDITOR_HASH="$(sed -nE 's/^[[:space:]]*"hash":[[:space:]]*"([^"]+)".*/\1/p' <<<"$AUDITOR_JSON")"
echo "Resolved custom spec pin: spec:auditor@${AUDITOR_HASH}"
[ "${#AUDITOR_HASH}" -eq 12 ]

echo ""
echo "=== 2. C5 /v1/resolve/spec: returns 200 OK for built-in and pinned custom spec ==="
CODE_WORKER="$(api_code /v1/resolve/spec:worker)"
echo "GET /v1/resolve/spec:worker -> HTTP $CODE_WORKER"
cat "$W/resp.json"
[ "$CODE_WORKER" = "200" ]

CODE_AUDITOR="$(api_code "/v1/resolve/spec:auditor@${AUDITOR_HASH}")"
echo "GET /v1/resolve/spec:auditor@${AUDITOR_HASH} -> HTTP $CODE_AUDITOR"
cat "$W/resp.json"
[ "$CODE_AUDITOR" = "200" ]

CODE_UNKNOWN="$(api_code /v1/resolve/spec:auditor@000000000000)"
echo "GET /v1/resolve/spec:auditor@000000000000 -> HTTP $CODE_UNKNOWN ($(cat "$W/resp.json"))"
[ "$CODE_UNKNOWN" = "404" ]

echo ""
echo "=== 3. Compile worker across claude-code, opencode, and tawl-native (C7 profile + C6 policy.gap) ==="
set -x
"$T" specs compile spec:worker --harness claude-code --json
"$T" specs compile spec:worker --harness opencode
"$T" specs compile spec:worker --harness tawl-native
set +x
CC_WORKER="$("$T" specs compile spec:worker --harness claude-code --json)"
grep -q '"type": "policy.gap"' <<<"$CC_WORKER"
grep -q '"knob": "compact_at"' <<<"$CC_WORKER"
grep -q '"level": "measured"' <<<"$CC_WORKER"
OC_WORKER="$("$T" specs compile spec:worker --harness opencode --json)"
grep -q '"gaps": \[\]' <<<"$OC_WORKER"
NATIVE_WORKER="$("$T" specs compile spec:worker --harness tawl-native --json)"
grep -q '"gaps": \[\]' <<<"$NATIVE_WORKER"
echo "Verified: claude-code reports compact_at measured policy.gap C6 event; opencode and tawl-native enforce compact_at natively (0 gaps)."

echo ""
echo "=== 4. Security-relevant I0 gap fails closed under --strict-security unless --allow-advisory ==="
CODE_STRICT="$(api_code /v1/specs/compile -X POST -H 'Content-Type: application/json' \
  -d "{\"spec_ref\":\"spec:auditor@${AUDITOR_HASH}\",\"harness\":\"claude-code\",\"strict_security\":true,\"allow_advisory\":false}")"
echo "POST /v1/specs/compile (strict_security=true, allow_advisory=false) -> HTTP $CODE_STRICT ($(cat "$W/resp.json"))"
[ "$CODE_STRICT" = "400" ]

set -x
"$T" specs compile "spec:auditor@${AUDITOR_HASH}" --harness claude-code --strict-security --allow-advisory
set +x
ADV_JSON="$("$T" specs compile "spec:auditor@${AUDITOR_HASH}" --harness claude-code --strict-security --allow-advisory --json)"
grep -q '"security_relevant": true' <<<"$ADV_JSON"
echo "Verified: strict security fails closed (HTTP 400) until --allow-advisory is explicitly granted."

echo ""
echo "=== 5. Bounded tool/MCP overrides: allowed when idle, rejected 400 when --idle=false ==="
set -x
"$T" specs compile spec:worker --harness opencode --idle=true --add-tool view_image --add-mcp metrics-ro
set +x
OVR_OK="$("$T" specs compile spec:worker --harness opencode --idle=true --add-tool view_image --add-mcp metrics-ro --json)"
grep -q '"view_image"' <<<"$OVR_OK"
grep -q 'metrics-ro' <<<"$OVR_OK"

CODE_BUSY="$(api_code /v1/specs/compile -X POST -H 'Content-Type: application/json' \
  -d '{"spec_ref":"spec:worker","harness":"opencode","agent_idle":false,"overrides":{"add_allow_tools":["view_image"],"add_mcp_servers":["metrics-ro"]}}')"
echo "POST /v1/specs/compile (agent_idle=false with overrides) -> HTTP $CODE_BUSY ($(cat "$W/resp.json"))"
[ "$CODE_BUSY" = "400" ]

if "$T" specs compile spec:worker --harness opencode --idle=false --add-tool view_image >/dev/null 2>&1; then
  echo "ERROR: expected CLI compile with --idle=false and --add-tool to fail!" >&2
  exit 1
fi
echo "Verified: CLI also rejects --idle=false overrides cleanly."

echo ""
echo "=== 6. Dirty working tree detection: uncommitted edit warns locally, fails 400 with --remote ==="
printf '\n# uncommitted local tweak\n' >>"$SPECS_REPO/auditor.toml"
set -x
"$T" specs inspect spec:auditor
"$T" specs compile spec:auditor --harness tawl-native
set +x
DIRTY_LOCAL="$("$T" specs compile spec:auditor --harness tawl-native --json)"
grep -q '"dirty": true' <<<"$DIRTY_LOCAL"

CODE_DIRTY_REMOTE="$(api_code /v1/specs/compile -X POST -H 'Content-Type: application/json' \
  -d '{"spec_ref":"spec:auditor","harness":"tawl-native","remote":true}')"
echo "POST /v1/specs/compile (dirty spec + remote=true) -> HTTP $CODE_DIRTY_REMOTE ($(cat "$W/resp.json"))"
[ "$CODE_DIRTY_REMOTE" = "400" ]

if "$T" specs compile spec:auditor --harness tawl-native --remote >/dev/null 2>&1; then
  echo "ERROR: expected CLI compile of dirty spec with --remote to fail!" >&2
  exit 1
fi
echo "Verified: dirty spec warns locally and fails closed (HTTP 400) for --remote placement; committed pin spec:auditor@${AUDITOR_HASH} stays clean."
"$T" specs compile "spec:auditor@${AUDITOR_HASH}" --harness tawl-native --remote >/dev/null

echo ""
echo "=== DEMO COMPLETE: ALL CHECKS PASSED ==="
