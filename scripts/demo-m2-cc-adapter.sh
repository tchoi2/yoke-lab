#!/usr/bin/env bash
# M2 Phase 1 Slice 2 end-to-end demo: fully isolated (mktemp -d, temp HOME/YOKE_HOME).
# Uses deterministic scripts/fake-claude; requires no API keys or external network,
# and never touches ~/.config/yoke, ~/.claude/sessions, or any running daemon.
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

mkdir -p "$W/home" "$W/data" "$W/work" "$W/fake-state"

# Build binaries BEFORE overriding HOME so go uses the local toolchain & module cache.
(
  cd "$REPO"
  go build -o "$W/fake-claude" ./scripts/fake-claude
  go build -o "$W/demo-cc-adapter" ./scripts/demo-cc-adapter
)

export HOME="$W/home"
export YOKE_HOME="$W/data"
# Intentionally set multiplexer/nested env vars to verify headless env hygiene strips them.
export TMUX="/tmp/tmux-demo/default,999,0"
export TMUX_PANE="%999"
export CLAUDECODE="1"

"$W/demo-cc-adapter" \
  --fake-claude "$W/fake-claude" \
  --work-dir "$W/work" \
  --db "$W/data/daemon.db" \
  --state-dir "$W/fake-state"
