#!/usr/bin/env bash
# M2 Phase 1 Wave 3 Slice 4 conformance demo: fully isolated (mktemp -d, temp HOME/TAWL_HOME).
# Runs all 3 harnesses (tawl-native, claude-code, opencode) x 10 conformance tasks offline
# with zero API keys, zero external network, and zero writes to ~/.config/tawl or user configs.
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

# Build tawl, fake-claude, and fake-opencode BEFORE overriding HOME so Go uses the local toolchain & module cache.
(
  cd "$REPO"
  CGO_ENABLED=0 go build -o "$W/tawl" ./cmd/tawl
  CGO_ENABLED=0 go build -o "$W/fake-claude" ./scripts/fake-claude
  CGO_ENABLED=0 go build -o "$W/fake-opencode" ./scripts/fake-opencode
)

export HOME="$W/home"
export TAWL_HOME="$W/data"
export XDG_CONFIG_HOME="$W/home/.config"
export XDG_DATA_HOME="$W/home/.local/share"
export XDG_STATE_HOME="$W/home/.local/state"
export XDG_CACHE_HOME="$W/home/.cache"
unset ANTHROPIC_API_KEY OPENAI_API_KEY GEMINI_API_KEY GOOGLE_API_KEY

"$W/tawl" conformance run \
  --harness all \
  --mode replay \
  --format markdown \
  --fake-claude "$W/fake-claude" \
  --fake-opencode "$W/fake-opencode" \
  --out "$W/scoreboard.md"

# Assert 30/30 PASS and zero FAIL rows in the generated Markdown scoreboard.
if ! grep -q '\*\*30 PASS\*\* / \*\*0 FAIL\*\* / \*\*0 SKIP\*\*' "$W/scoreboard.md"; then
  echo "ERROR: expected 30 PASS / 0 FAIL / 0 SKIP in scoreboard.md" >&2
  exit 1
fi
if grep -q '| \*\*FAIL\*\* |' "$W/scoreboard.md"; then
  echo "ERROR: found FAIL row in scoreboard.md" >&2
  exit 1
fi
echo ""
echo "✓ Verified 30/30 PASS (0 FAIL, 0 SKIP) across tawl-native, claude-code, and opencode."
