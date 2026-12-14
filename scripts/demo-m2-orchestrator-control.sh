#!/usr/bin/env bash
# M2 Phase 2 Slice P2-2 end-to-end live demo: fully isolated (mktemp -d, temp HOME/YOKE_HOME/YOKE_SOCKET/YOKE_CONFIG).
# Proves managed POST /v1/agents with sticky 64-hex spec_pin, fenced spawn guardrails + carved budget return,
# C5 control verbs + steer fallback, single approval route + real `yoke approvals` CLI, TCP Bearer guard,
# and D2.6 transactional outbox blocked routing. Zero API keys, zero external network, zero touch to ~/.config.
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

# Build binaries BEFORE overriding HOME so Go uses the local toolchain & module cache.
(
  cd "$REPO"
  CGO_ENABLED=0 go build -o "$W/yoke" ./cmd/yoke
  CGO_ENABLED=0 go build -o "$W/demo-orchestrator-control" ./scripts/demo-orchestrator-control
)

export HOME="$W/home"
export YOKE_HOME="$W/data"
export YOKE_SOCKET="$W/run/api.sock"
export YOKE_CONFIG="$W/run/config.toml"

"$W/demo-orchestrator-control" --root "$W/run" --yoke-bin "$W/yoke"
