#!/usr/bin/env bash
# YOKE One-Command Installer (Linux & macOS)
# Inspired by uv, Ollama, Bun, and Tailscale.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/tchoi2/yoke/main/install.sh | bash
#
# With options or inline API key:
#   GEMINI_API_KEY="AIza..." curl -fsSL https://raw.githubusercontent.com/tchoi2/yoke/main/install.sh | bash
#   curl -fsSL https://raw.githubusercontent.com/tchoi2/yoke/main/install.sh | bash -s -- --listen 0.0.0.0:7070

set -euo pipefail

# Wrap everything in a function so a truncated `curl | bash` stream never executes partial commands.
install_yoke() {
  local REPO="${YOKE_REPO:-tchoi2/yoke}"
  local VERSION="${YOKE_VERSION:-latest}"
  local INSTALL_DIR="${YOKE_INSTALL_DIR:-$HOME/.local/bin}"
  local LISTEN_ADDR="${YOKE_LISTEN:-}"
  local FROM_SOURCE=0
  local START_SERVICE=1
  local MODIFY_PATH=1
  local DRY_RUN=0
  local UNINSTALL=0
  local PURGE=0

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --repo)           REPO="$2"; shift 2 ;;
      --version)        VERSION="$2"; shift 2 ;;
      --install-dir)    INSTALL_DIR="$2"; shift 2 ;;
      --listen)         LISTEN_ADDR="$2"; shift 2 ;;
      --from-source)    FROM_SOURCE=1; shift ;;
      --no-service)     START_SERVICE=0; shift ;;
      --no-modify-path) MODIFY_PATH=0; shift ;;
      --dry-run)        DRY_RUN=1; shift ;;
      --uninstall)      UNINSTALL=1; shift ;;
      --purge)          PURGE=1; shift ;;
      -h|--help)
        cat <<'EOF'
YOKE Installer: a harness of harnesses for coding agents (single binary, Web UI, synced TUI)

Usage:
  curl -fsSL https://raw.githubusercontent.com/tchoi2/yoke/main/install.sh | bash
  curl -fsSL https://raw.githubusercontent.com/tchoi2/yoke/main/install.sh | bash -s -- [FLAGS]

Flags:
  --version <tag>     Install a specific release tag (default: latest)
  --install-dir <dir> Binary destination directory (default: ~/.local/bin)
  --listen <addr>     Web UI listen address (default: 0.0.0.0:7070)
  --from-source       Compile static binary from source instead of prebuilt release
  --repo <slug|path>  GitHub owner/repo or local source path (default: tchoi2/yoke)
  --no-service        Install binary only; do not start background daemon
  --no-modify-path    Do not append ~/.local/bin to shell profiles
  --uninstall         Stop service and remove binary (add --purge to delete data)
  --dry-run           Print planned steps without modifying the system
EOF
        return 0
        ;;
      *)
        echo "Unknown option: $1 (pass --help for usage)" >&2
        return 1
        ;;
    esac
  done

  # TTY-aware styling (respects NO_COLOR)
  local BOLD="" DIM="" ORANGE="" GREEN="" YELLOW="" RED="" RESET=""
  if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
    BOLD=$'\033[1m'
    DIM=$'\033[2m'
    ORANGE=$'\033[38;5;173m'
    GREEN=$'\033[32m'
    YELLOW=$'\033[33m'
    RED=$'\033[31m'
    RESET=$'\033[0m'
  fi

  info()  { printf "%s==>%s %s%s%s\n" "$ORANGE" "$RESET" "$BOLD" "$*" "$RESET"; }
  ok()    { printf "  %s✓%s %s\n" "$GREEN" "$RESET" "$*"; }
  warn()  { printf "  %s⚠%s %s\n" "$YELLOW" "$RESET" "$*"; }
  fail()  { printf "  %s✗ Error:%s %s\n" "$RED" "$RESET" "$*" >&2; exit 1; }

  printf "\n%s* YOKE%s: a harness of harnesses for coding agents\n\n" "$BOLD$ORANGE" "$RESET"

  # Handle --uninstall cleanly
  if [[ "$UNINSTALL" -eq 1 ]]; then
    info "Uninstalling YOKE..."
    if [[ "$DRY_RUN" -eq 1 ]]; then
      ok "[dry-run] Would run 'yoke uninstall' and remove ${INSTALL_DIR}/yoke"
      return 0
    fi
    if [[ -x "${INSTALL_DIR}/yoke" ]]; then
      if [[ "$PURGE" -eq 1 ]]; then
        "${INSTALL_DIR}/yoke" uninstall --purge || true
      else
        "${INSTALL_DIR}/yoke" uninstall || true
      fi
      rm -f "${INSTALL_DIR}/yoke"
      ok "Removed ${INSTALL_DIR}/yoke"
    else
      warn "No binary found at ${INSTALL_DIR}/yoke"
    fi
    return 0
  fi

  # 1. Detect OS & CPU architecture
  local RAW_OS RAW_ARCH OS ARCH
  RAW_OS="$(uname -s)"
  RAW_ARCH="$(uname -m)"
  case "$RAW_OS" in
    Linux*)  OS="linux" ;;
    Darwin*) OS="darwin" ;;
    *)       fail "Unsupported operating system: ${RAW_OS} (supported: Linux, macOS)" ;;
  esac
  case "$RAW_ARCH" in
    x86_64|amd64)  ARCH="amd64" ;;
    aarch64|arm64) ARCH="arm64" ;;
    *)             fail "Unsupported CPU architecture: ${RAW_ARCH} (supported: x86_64/amd64, aarch64/arm64)" ;;
  esac
  ok "Detected platform: ${BOLD}${OS}/${ARCH}${RESET}"

  if ! command -v curl >/dev/null 2>&1; then
    fail "'curl' is required to download YOKE."
  fi

  if [[ "$DRY_RUN" -eq 1 ]]; then
    info "[dry-run] Planned installation steps:"
    ok "Install static binary -> ${INSTALL_DIR}/yoke (${OS}/${ARCH}, source=${REPO})"
    [[ "$MODIFY_PATH" -eq 1 ]] && ok "Ensure ${INSTALL_DIR} is present in shell PATH (~/.bashrc / ~/.zshrc)"
    if [[ "$START_SERVICE" -eq 1 ]]; then
      ok "Scaffold ~/.config/yoke/config.toml, ~/.config/yoke/env (0600), and ~/yoke/templates/chief-of-staff"
      ok "Enable & start background daemon (systemd yoke.service on Linux / launchd on macOS)"
    fi
    return 0
  fi

  YOKE_TMP_DIR="$(mktemp -d)"
  trap '[[ -n "${YOKE_TMP_DIR:-}" ]] && rm -rf "${YOKE_TMP_DIR}"' EXIT
  local TMP_DIR="$YOKE_TMP_DIR"

  mkdir -p "$INSTALL_DIR"
  local TARGET_BIN="${INSTALL_DIR}/yoke"
  local INSTALLED_VIA=""

  # Helper: verify SHA-256 checksum on Linux or macOS
  verify_sha256() {
    local file="$1" expected="$2" actual=""
    if command -v sha256sum >/dev/null 2>&1; then
      actual="$(sha256sum "$file" | awk '{print $1}')"
    elif command -v shasum >/dev/null 2>&1; then
      actual="$(shasum -a 256 "$file" | awk '{print $1}')"
    else
      warn "Neither sha256sum nor shasum found; skipping checksum verification"
      return 0
    fi
    if [[ "$actual" != "$expected" ]]; then
      fail "SHA-256 mismatch for $(basename "$file"): expected ${expected}, got ${actual}"
    fi
  }

  # 2. Tier A: Try Prebuilt GitHub Release Tarball (with SHA-256 verification)
  if [[ "$FROM_SOURCE" -eq 0 && ! -d "$REPO" ]]; then
    local RELEASE_TAG="$VERSION"
    if [[ "$RELEASE_TAG" == "latest" ]]; then
      RELEASE_TAG="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" 2>/dev/null \
        | sed -n 's/.*"tag_name":[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1 || true)"
    fi

    if [[ -n "$RELEASE_TAG" ]]; then
      local ASSET="yoke_${OS}_${ARCH}.tar.gz"
      local BASE_URL="https://github.com/${REPO}/releases/download/${RELEASE_TAG}"
      info "Downloading prebuilt static binary (${RELEASE_TAG} ${OS}/${ARCH})..."
      if curl -fsSL "${BASE_URL}/${ASSET}" -o "${TMP_DIR}/${ASSET}" 2>/dev/null; then
        if curl -fsSL "${BASE_URL}/checksums.txt" -o "${TMP_DIR}/checksums.txt" 2>/dev/null; then
          local EXPECTED_SUM
          EXPECTED_SUM="$(grep "  ${ASSET}\$" "${TMP_DIR}/checksums.txt" | awk '{print $1}' || true)"
          if [[ -n "$EXPECTED_SUM" ]]; then
            verify_sha256 "${TMP_DIR}/${ASSET}" "$EXPECTED_SUM"
            ok "Verified SHA-256 checksum (${EXPECTED_SUM:0:12}...)"
          fi
        fi
        tar -xzf "${TMP_DIR}/${ASSET}" -C "$TMP_DIR"
        install -m 0755 "${TMP_DIR}/yoke" "${TARGET_BIN}.tmp"
        mv -f "${TARGET_BIN}.tmp" "$TARGET_BIN"
        INSTALLED_VIA="release ${RELEASE_TAG}"
      else
        warn "No prebuilt asset found for ${RELEASE_TAG} (${OS}/${ARCH}); falling back to clean source build..."
      fi
    fi
  fi

  # 3. Tier B: Zero-Sudo Static Source Build (auto-bootstraps isolated Go toolchain in TMP_DIR if missing!)
  if [[ -z "$INSTALLED_VIA" ]]; then
    info "Building static YOKE binary (CGO_ENABLED=0) from source..."
    local SRC_DIR="${TMP_DIR}/src"
    if [[ -d "$REPO" ]]; then
      mkdir -p "$SRC_DIR"
      (cd "$REPO" && tar --exclude='./bin' --exclude='./.git' -cf - .) | (cd "$SRC_DIR" && tar -xf -)
    else
      command -v git >/dev/null 2>&1 || fail "'git' is required to clone https://github.com/${REPO}.git"
      git clone --depth 1 "https://github.com/${REPO}.git" "$SRC_DIR" >/dev/null 2>&1
    fi

    # Locate Go compiler (or bootstrap official static Go SDK into TMP_DIR with zero root/sudo!)
    local GO_BIN=""
    for candidate in "$(command -v go 2>/dev/null || true)" "$HOME/.local/go/bin/go" "/usr/local/go/bin/go" "/opt/homebrew/bin/go"; do
      if [[ -n "$candidate" && -x "$candidate" ]]; then
        GO_BIN="$candidate"
        break
      fi
    done

    if [[ -z "$GO_BIN" ]]; then
      info "No local Go toolchain found — bootstrapping isolated Go SDK into temp build dir..."
      local GO_TARBALL
      GO_TARBALL="$(curl -fsSL 'https://go.dev/dl/?mode=json' \
        | tr '{' '\n' | grep -oE "go[0-9]+\.[0-9]+(\.[0-9]+)?\.${OS}-${ARCH}\.tar\.gz" | head -n 1 || true)"
      [[ -n "$GO_TARBALL" ]] || GO_TARBALL="go1.25.0.${OS}-${ARCH}.tar.gz"
      curl -fsSL "https://go.dev/dl/${GO_TARBALL}" -o "${TMP_DIR}/go.tar.gz"
      tar -xzf "${TMP_DIR}/go.tar.gz" -C "$TMP_DIR"
      GO_BIN="${TMP_DIR}/go/bin/go"
      ok "Bootstrapped temporary $( "$GO_BIN" version | awk '{print $3}' )"
    fi

    local GIT_SHA="source"
    if [[ -d "$REPO/.git" ]]; then
      GIT_SHA="$(git -C "$REPO" rev-parse --short HEAD 2>/dev/null || echo "source")"
    elif [[ -d "$SRC_DIR/.git" ]]; then
      GIT_SHA="$(git -C "$SRC_DIR" rev-parse --short HEAD 2>/dev/null || echo "source")"
    fi

    (
      cd "$SRC_DIR"
      GOTOOLCHAIN=auto CGO_ENABLED=0 "$GO_BIN" build -trimpath \
        -ldflags "-s -w -X main.commit=${GIT_SHA}" \
        -o "${TARGET_BIN}.tmp" ./cmd/yoke
    )
    chmod 0755 "${TARGET_BIN}.tmp"
    mv -f "${TARGET_BIN}.tmp" "$TARGET_BIN"
    INSTALLED_VIA="static source build (${GIT_SHA})"
  fi

  ok "Installed ${BOLD}${TARGET_BIN}${RESET} (${INSTALLED_VIA})"

  # 4. Ensure INSTALL_DIR is on PATH across bash / zsh / fish
  local PATH_UPDATED=0
  if [[ "$MODIFY_PATH" -eq 1 && ":$PATH:" != *":${INSTALL_DIR}:"* ]]; then
    local EXPORT_LINE="export PATH=\"${INSTALL_DIR}:\$PATH\""
    for rc in "$HOME/.bashrc" "$HOME/.zshrc"; do
      if [[ -f "$rc" ]] && ! grep -Fq "$INSTALL_DIR" "$rc" 2>/dev/null; then
        printf "\n# Added by YOKE installer\n%s\n" "$EXPORT_LINE" >> "$rc"
        PATH_UPDATED=1
      fi
    done
    if [[ -d "$HOME/.config/fish" ]]; then
      local FISH_CFG="$HOME/.config/fish/config.fish"
      if ! grep -Fq "$INSTALL_DIR" "$FISH_CFG" 2>/dev/null; then
        printf "\n# Added by YOKE installer\nfish_add_path -g %q\n" "$INSTALL_DIR" >> "$FISH_CFG"
        PATH_UPDATED=1
      fi
    fi
    export PATH="${INSTALL_DIR}:$PATH"
    [[ "$PATH_UPDATED" -eq 1 ]] && ok "Added ${INSTALL_DIR} to your shell PATH profile"
  fi

  # 5. Bootstrap daemon service, templates (~/yoke/templates/chief-of-staff), and Web UI
  if [[ "$START_SERVICE" -eq 1 ]]; then
    info "Configuring background daemon, templates & Web UI..."
    local INSTALL_ARGS=(install --user)
    if [[ -n "$LISTEN_ADDR" ]]; then
      INSTALL_ARGS+=(--listen "$LISTEN_ADDR")
    fi
    "$TARGET_BIN" "${INSTALL_ARGS[@]}" >/dev/null 2>&1 || true

    # Restart if yoke.service was already running so the newly installed binary takes effect immediately
    if [[ "$OS" == "linux" ]] && command -v systemctl >/dev/null 2>&1; then
      systemctl --user restart yoke.service >/dev/null 2>&1 || true
    fi

    # Ensure daemon is live (also handles Docker/WSL environments without systemd!)
    local WEB_OUT=""
    WEB_OUT="$("$TARGET_BIN" web 2>/dev/null || true)"
    ok "Materialized bot templates at ${BOLD}~/yoke/templates/chief-of-staff${RESET}"
    if [[ -n "$WEB_OUT" ]]; then
      while IFS= read -r line; do
        [[ -n "$line" ]] && ok "$line"
      done <<< "$WEB_OUT"
    fi
  fi

  # 6. Final Quickstart Banner
  printf "\n%s%s✓ YOKE is installed and ready!%s\n\n" "$BOLD" "$GREEN" "$RESET"
  printf "  %sOpen Synced TUI:%s     yoke\n" "$BOLD" "$RESET"
  printf "  %sShow Web UI URL:%s     yoke web\n" "$BOLD" "$RESET"
  printf "  %sSet Cloud API Keys:%s  yoke setup   %s(or click '🔑 Add API Keys' in Web UI)%s\n" "$BOLD" "$RESET" "$DIM" "$RESET"
  printf "  %sCreate a New Bot:%s    yoke bots create --id my-cos --dir ~/yoke/bots/my-cos\n" "$BOLD" "$RESET"
  if [[ "$PATH_UPDATED" -eq 1 ]]; then
    printf "\n  %sNote:%s Restart your shell or run: %sexport PATH=\"%s:\$PATH\"%s\n" "$YELLOW" "$RESET" "$BOLD" "$INSTALL_DIR" "$RESET"
  fi
  printf "\n"
}

install_yoke "$@"
