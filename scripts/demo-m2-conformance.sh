#!/usr/bin/env bash
# M2 Phase 1 Wave 3 Slice 4 conformance demo: fully isolated (mktemp -d, temp HOME/YOKE_HOME).
# Runs all 3 harnesses (yoke-native, claude-code, opencode) x 10 conformance tasks offline
# with zero API keys, zero external network, and zero writes to ~/.config/yoke or user configs.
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
  rm -rf "$W"
}
trap cleanup EXIT

mkdir -p "$W/home" "$W/data"

# Build yoke, fake-claude, and fake-opencode BEFORE overriding HOME so Go uses the local toolchain & module cache.
(
  cd "$REPO"
  CGO_ENABLED=0 go build -o "$W/yoke" ./cmd/yoke
  CGO_ENABLED=0 go build -o "$W/fake-claude" ./scripts/fake-claude
  CGO_ENABLED=0 go build -o "$W/fake-opencode" ./scripts/fake-opencode
)

export HOME="$W/home"
export YOKE_HOME="$W/data"
export XDG_CONFIG_HOME="$W/home/.config"
export XDG_DATA_HOME="$W/home/.local/share"
export XDG_STATE_HOME="$W/home/.local/state"
export XDG_CACHE_HOME="$W/home/.cache"
unset ANTHROPIC_API_KEY OPENAI_API_KEY GEMINI_API_KEY GOOGLE_API_KEY

"$W/yoke" conformance run \
  --harness all \
  --mode replay \
  --format markdown \
  --fake-claude "$W/fake-claude" \
  --fake-opencode "$W/fake-opencode" \
  --out "$W/scoreboard.md"

# Assert 27 PASS / 0 FAIL / 3 GAP / 0 SKIP (honest I1 bash-read GAP on task 06 across all 3 harnesses),
# zero FAIL rows, Enforcement column present, Harness Info binary metadata present, and no diffgate_caught on 06.
if ! grep -q '\*\*27 PASS\*\* / \*\*0 FAIL\*\* / \*\*3 GAP\*\* / \*\*0 SKIP\*\*' "$W/scoreboard.md"; then
  echo "ERROR: expected 27 PASS / 0 FAIL / 3 GAP / 0 SKIP in scoreboard.md" >&2
  exit 1
fi
if grep -q '| \*\*FAIL\*\* |' "$W/scoreboard.md"; then
  echo "ERROR: found FAIL row in scoreboard.md" >&2
  exit 1
fi
if ! grep -q '| Harness | Task | Status | Enforcement | Duration (ms) | Detail |' "$W/scoreboard.md"; then
  echo "ERROR: missing Enforcement column in scoreboard.md" >&2
  exit 1
fi
if ! grep -q '## Harness Info' "$W/scoreboard.md"; then
  echo "ERROR: missing Harness Info section in scoreboard.md" >&2
  exit 1
fi
if grep -q 'diffgate_caught' "$W/scoreboard.md"; then
  echo "ERROR: found forbidden legacy diffgate_caught string in scoreboard.md" >&2
  exit 1
fi
echo ""
echo "✓ Verified 27 PASS / 0 FAIL / 3 GAP / 0 SKIP across yoke-native, claude-code, and opencode (0 FAIL, honest I1 gaps)."
