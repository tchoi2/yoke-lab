#!/usr/bin/env bash
# M2 Phase 2 Slice P2-1 end-to-end live demo: fully isolated (mktemp -d, temp HOME/YOKE_HOME).
# Uses yoke-native + deterministic fakemodel + two orchestrator instances sharing one daemon.db.
# Requires zero API keys and zero external network, and never touches ~/.config/yoke or running daemons.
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

mkdir -p "$W/home" "$W/data" "$W/run"

# Build binary BEFORE overriding HOME so Go uses the local toolchain & module cache.
(
  cd "$REPO"
  CGO_ENABLED=0 go build -o "$W/demo-orchestrator-core" ./scripts/demo-orchestrator-core
)

export HOME="$W/home"
export YOKE_HOME="$W/data"

"$W/demo-orchestrator-core" --root "$W/run"
