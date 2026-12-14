#!/usr/bin/env bash
# M2 Final Exit-Criteria E2E Demo (Slice P2-3):
# Fully offline & isolated (mktemp -d, temp HOME/YOKE_HOME/YOKE_SOCKET/YOKE_CONFIG/XDG_*).
# Proves ALL 7 M2 exit criteria + explicit adversarial misbehaving-agent probes with
# zero API keys, zero external network, and zero touch to ~/.config or live daemons.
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

# Build all binaries with CGO_ENABLED=0 BEFORE overriding HOME so Go uses the local toolchain & module cache.
(
  cd "$REPO"
  CGO_ENABLED=0 go build -o "$W/yoke" ./cmd/yoke
  CGO_ENABLED=0 go build -o "$W/fake-claude" ./scripts/fake-claude
  CGO_ENABLED=0 go build -o "$W/fake-opencode" ./scripts/fake-opencode
  CGO_ENABLED=0 go build -o "$W/demo-m2-e2e" ./scripts/demo-m2-e2e
)

export HOME="$W/home"
export YOKE_HOME="$W/data"
export YOKE_SOCKET="$W/run/api.sock"
export YOKE_CONFIG="$W/run/config.toml"
export XDG_CONFIG_HOME="$W/home/.config"
export XDG_DATA_HOME="$W/home/.local/share"
export XDG_STATE_HOME="$W/home/.local/state"
export XDG_CACHE_HOME="$W/home/.cache"
unset ANTHROPIC_API_KEY OPENAI_API_KEY GEMINI_API_KEY GOOGLE_API_KEY OPENCODE_SERVER_PASSWORD YOKE_TOKEN YOKE_AUTH_TOKEN YOKE_SERVER CLAUDECODE || true

"$W/demo-m2-e2e" \
  --root "$W/run" \
  --yoke-bin "$W/yoke" \
  --fake-claude "$W/fake-claude" \
  --fake-opencode "$W/fake-opencode"
