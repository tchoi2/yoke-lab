#!/usr/bin/env bash
# M2 Phase 1 Slice 3 end-to-end demo: fully isolated (mktemp -d, temp HOME/TAWL_HOME).
# Uses deterministic scripts/fake-opencode; requires no API keys or external network,
# and never touches ~/.config/tawl, ~/.local/share/opencode, or any running daemon.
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
  go build -o "$W/fake-opencode" ./scripts/fake-opencode
  go build -o "$W/demo-opencode-adapter" ./scripts/demo-opencode-adapter
)

export HOME="$W/home"
export TAWL_HOME="$W/data"
# Intentionally set multiplexer/nested env vars to verify headless env hygiene strips them.
export TMUX="/tmp/tmux-demo/default,999,0"
export TMUX_PANE="%999"
export CLAUDECODE="1"

"$W/demo-opencode-adapter" \
  --fake-opencode "$W/fake-opencode" \
  --work-dir "$W/work" \
  --db "$W/data/daemon.db" \
  --state-dir "$W/fake-state"
