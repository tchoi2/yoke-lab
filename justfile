# yoke dev commands. `just` lists them.
#
# The dev server is isolated from your real yoke: its state lives in ./.dev/ (gitignored),
# it listens on :47171, and it never touches ~/.config/yoke or the systemd yoke.service.
# To route Gemini through a gateway instead of Google, set YOKE_DEV_GEMINI_BASE_URL (and
# YOKE_DEV_GEMINI_AUTH=bearer if the gateway wants a Bearer token) before the first `just up`.

set shell := ["bash", "-euo", "pipefail", "-c"]

dev     := justfile_directory() / ".dev"
port    := env("YOKE_DEV_PORT", "47171")
listen  := env("YOKE_DEV_LISTEN", "127.0.0.1:" + port)
token   := env("YOKE_DEV_TOKEN", "devtok")
gbase   := env("YOKE_DEV_GEMINI_BASE_URL", "")
gauth   := env("YOKE_DEV_GEMINI_AUTH", "")
bin     := justfile_directory() / "bin/yoke"

# Env shared by every command that talks to the dev server.
devenv := "YOKE_HOME=" + dev / "home" + " YOKE_SOCKET=" + dev / "api.sock" + " YOKE_CONFIG=" + dev / "config.toml"

default:
    @just --list

# Build ./bin/yoke from source
build:
    go build -o {{bin}} ./cmd/yoke

# go vet + full test suite (what CI runs)
check:
    go vet ./...
    go test -count=1 -timeout 30m ./...

# gofmt + go vet + race tests for the nested drivers/arp module (inherits GOPRIVATE)
driver-arp-check:
    #!/usr/bin/env bash
    set -euo pipefail
    cd drivers/arp
    unformatted="$(gofmt -l .)"
    if [ -n "$unformatted" ]; then
      echo "gofmt needed:" >&2
      echo "$unformatted" >&2
      exit 1
    fi
    go vet ./...
    go test -race -count=1 ./...

# Regenerate pkg/sandboxdriver/openrpc.json from pkg/sandboxdriver registry and types
openrpc-gen:
    cd tools/openrpcgen && go run . --out ../../pkg/sandboxdriver/openrpc.json

# Verify tools/openrpcgen compiles cleanly and pkg/sandboxdriver/openrpc.json has zero drift
openrpc-check:
    cd tools/openrpcgen && go vet ./... && go test -count=1 ./...

# Run tests for one package, e.g. `just test ./internal/web/`
test pkg="./...":
    go test -count=1 -timeout 30m {{pkg}}

# Run race detector tests with explicit timeout (internal/sandbox/bwrap and internal/workspace -race -count=3 exceed Go's 10m default)
test-race pkg="./..." count="3":
    go test -race -count={{count}} -timeout 40m {{pkg}}

# Build and run the dev server in the foreground (Ctrl-C to stop). YOKE_DEV_LISTEN=0.0.0.0:47171 just up  to expose it.
up: build _config
    @echo "dev server: http://{{listen}}  token={{token}}  state={{dev}}"
    @{{devenv}} YOKE_AUTH_TOKEN={{token}} GEMINI_API_KEY="${GEMINI_API_KEY:-}" \
      {{bin}} serve --listen {{listen}} --socket {{dev}}/api.sock

# List dev-server sessions
ls: _running
    @{{devenv}} {{bin}} sessions ls

# Unified jump feed (yoke + Claude Code sessions) from the dev server
jump: _running
    @{{devenv}} {{bin}} sessions ls --format jump

# Create a dev session: `just new demo`
new id: _running
    @{{devenv}} {{bin}} sessions create --id {{id}} --title {{id}} --cwd {{justfile_directory()}}

# Attach to a dev session: `just attach demo`
attach id: _running
    @{{devenv}} {{bin}} sessions attach {{id}}

# Open the synced TUI against the dev server
tui: _running
    @{{devenv}} {{bin}}

# Delete all dev-server state (server must be stopped)
reset:
    @if [ -S {{dev}}/api.sock ] && fuser {{dev}}/api.sock >/dev/null 2>&1; then echo "stop the dev server first" >&2; exit 1; fi
    rm -rf {{dev}}

# Install yoke into $GOBIN (your real binary; does not restart the service)
install:
    go install ./cmd/yoke

# Write .dev/config.toml once; adds a Gemini base URL and auth mode when they are set.
_config:
    #!/usr/bin/env bash
    set -euo pipefail
    mkdir -m 0700 -p {{dev}}
    [ -f {{dev}}/config.toml ] && exit 0
    {
      echo '# Dev-server config written by `just up`. Delete it (or `just reset`) to regenerate.'
      echo 'model = "gemini-4-neon"'
      if [ -n "{{gbase}}" ]; then echo 'gemini_base_url = "{{gbase}}"'; fi
      if [ -n "{{gauth}}" ]; then echo 'gemini_auth = "{{gauth}}"'; fi
    } > {{dev}}/config.toml

# Refuse to run client commands when the dev server is down. Without this, the CLI
# would auto-install and start the real systemd yoke.service.
_running:
    @[ -S {{dev}}/api.sock ] || { echo "dev server not running: run 'just up' in another pane" >&2; exit 1; }
