# TAWL — Terminal Agentic Workflow Loop

**TAWL** is a single-binary **Go** (`CGO_ENABLED=0`) agentic runtime, Claude-style Web UI, inline scrollback-preserving TUI, and multi-session control plane ("harness of harnesses").

- **Zero-Ceremony Daemon + Synced TUI/Web**: Typing `tawl` auto-installs and starts `systemd --user` `tawl.service`, serves the Light/Dark Web UI, materializes `~/tawl/templates/chief-of-staff`, and attaches an inline TUI synced in real time with the Web UI over SSE + `api.sock`.
- **SQLite-Enforced 3-Tier Append-Only State Machine**: 1 WAL SQLite DB per session (`modernc.org/sqlite`) with `BEFORE DELETE` triggers, `submissions` $\to$ `runs` $\to$ `steps`, derived `settled` archive guards, and passive crash recovery (side-effecting tools never silently replay).
- **Multi-Provider Router**: Native SSE clients for **Google Gemini** (`minimal..xhigh` thinking), **Anthropic Claude**, **OpenAI**, and **Local `vLLM` / `llama-swap`**, plus custom `[[providers]]` and `[[models]]` in `config.toml`.
- **Plain-Directory Bot Templates**: Templates live in `~/tawl/templates/<name>`. Creating a bot (`+ Add bot` in Web UI, `/add-bot` in TUI, or `tawl bots create`) copies the template into `~/tawl/bots/<slug>`, runs `git init` + initial commit, pins the session with `.tawl/session.json` schedules, and dispatches `first_message`.

## One-Command Install (Linux & macOS)

Installs `~/.local/bin/tawl`, adds it to your shell `PATH`, scaffolds `~/.config/tawl/` + `~/tawl/templates/chief-of-staff`, and enables & starts the background daemon (`systemd --user` `tawl.service` on Linux / `launchd` on macOS).

```bash
curl -fsSL https://raw.githubusercontent.com/tchoi2/tawl/main/install.sh | bash
```

Optional flags & inline key setup:

```bash
# Pass an API key upfront (saved with 0600 permissions to ~/.config/tawl/env)
GEMINI_API_KEY="AIza..." curl -fsSL https://raw.githubusercontent.com/tchoi2/tawl/main/install.sh | bash

# Customize Web UI listen address, preview with --dry-run, or uninstall
curl -fsSL https://raw.githubusercontent.com/tchoi2/tawl/main/install.sh | bash -s -- --listen 0.0.0.0:7070
curl -fsSL https://raw.githubusercontent.com/tchoi2/tawl/main/install.sh | bash -s -- --dry-run
tawl uninstall            # Stop & remove service (pass --purge to also delete session DBs)
```

> **Zero Extra Libraries Required**: If a prebuilt GitHub Release tarball isn't available yet for your platform, `install.sh` automatically compiles from source (even bootstrapping an isolated Go SDK in a temp directory if Go isn't installed — no `sudo` needed). Markdown (`marked.js`), `DOMPurify`, and `HTMX` are embedded inside the static `tawl` binary (`//go:embed`), with KaTeX + Mermaid 11 loaded automatically in the browser.

## First Commands After Install

```bash
tawl          # Open the daemon-synced Inline TUI
tawl web      # Print clickable localhost / LAN / WireGuard Web UI URLs
tawl setup    # Interactive API key wizard (or click "🔑 Add API Keys" in the Web UI)
```

## Filesystem & SQLite Layout

| Path | Purpose |
| :--- | :--- |
| `~/.local/share/tawl/sessions/<id>/session.db` | **Per-session WAL SQLite DB** (append-only `submissions`, `runs`, `steps`, `messages`, `session_config`, `blobs`) |
| `~/.local/share/tawl/daemon.db` | Global control-plane SQLite DB (`sessions_index`, `schedules`, `rate_events`, `usage_ledger`) |
| `~/.config/tawl/config.toml` | Server limits, compaction defaults (`900k` sessions/subagents), custom `[[providers]]` & `[[models]]` |
| `~/.config/tawl/env` | `0600` secret file (`GEMINI_API_KEY`, `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `LOCAL_API_KEY`) |
| `~/tawl/templates/<name>/` | Plain-directory bot templates (`chief-of-staff` materialized on boot; edit to override or add sibling dirs) |
| `~/tawl/bots/<slug>/` | Default git-initialized bot workspaces (or any custom directory passed when creating a bot) |

## CLI & Synced TUI Reference

```bash
# Bots & Templates
tawl bots templates                                                       # List templates in ~/tawl/templates/<name>
tawl bots create --id ops-cos --dir ~/tawl/bots/ops-cos --template chief-of-staff # Copy template to dir, git init + commit, send first_message

# Sessions & Orchestration
tawl sessions ls [--all] [--format table|json|jump] [--headless] # List sessions (or jump feed; --headless includes headless external sessions)
tawl create --title "Auth refactor" --worktree              # Ad-hoc / isolated git-worktree session (900k compact)
tawl sessions send <id> "Use stdlib net/http" --steer       # Delivery modes: --follow-up (default) | --steer | --message (park)
tawl sessions inspect <id> --tail 10                        # Inspect state, limits, inbox & recent messages
tawl sessions resume <id> | cancel <id> | archive <id>      # Archive requires settled state (0 open runs/steps/submissions)

# Models, Providers & Headless Modes
tawl models                                                 # Catalog models, context windows & readiness
tawl providers                                              # Provider health & base URLs
tawl -prompt "Summarize git diff" [-output-schema s.json]   # One-shot headless batch mode
tawl acp                                                    # Agent Client Protocol JSON-RPC 2.0 server over stdio
```

### Split-Pane Vim TUI Keybindings (`tawl`)
Running `tawl` opens a full split-pane terminal UI mirroring the Web UI (**Sessions Sidebar** | **Main Chat** | toggleable **Session Details**):

| Key(s) | Action |
| :--- | :--- |
| **`Ctrl+D`** / `q` / `:q` | Exit TUI cleanly (`tawl.service` & Web UI keep running) |
| **`h` / `l`** / `Tab` | Switch focus across **Sessions Sidebar** $\leftrightarrow$ **Main Chat** $\leftrightarrow$ **Details** |
| **`j` / `k`**, `J` / `K`, **`gg` / `G`** | Vim vertical move/scroll, half-page (`^F`/`^B`), jump top (`gg`) / live bottom (`G`) |
| **`i` / `a` / `Enter`** / `Esc` | Enter `INSERT` mode in composer (`Enter` sends, `Alt+Enter` newline, `Esc` returns to `NORMAL`) |
| **`n` / `w` / `B`** | `+ Add session` (`n`), `+ Add worktree` (`w`), `+ Add bot` wizard with directory (`B`) |
| **`m` / `e`** | Open Model picker (`m`) / Cycle Reasoning Effort (`e`) |
| **`s` / `P`** | `⚡ Steer` active turn (`s`, or `^S` in Insert) / `📌 Park` 0-token note (`P`, or `^P` in Insert) |
| **`d` / `[` / `z` / `?`** | Toggle right **Details** drawer (`d`), left **Sidebar** (`[`), expand tool I/O (`z`), **Help** (`?`) |
| **`p` / `u` / `r` / `x` / `/`** | Pin/unpin (`p`), mark unread (`u`), rename (`r`), archive settled (`x`), live filter (`/`) |

## Custom Providers & Bot Templates

Add any OpenAI- or Anthropic-compatible endpoint to `~/.config/tawl/config.toml`:

```toml
[[providers]]
name = "openrouter"
kind = "openai" # "openai" | "anthropic" | "gemini"
base_url = "https://openrouter.ai/api/v1"
api_key_env = "OPENROUTER_API_KEY"

[[models]]
id = "openrouter/deepseek/deepseek-r1"
provider = "openrouter"
label = "DeepSeek R1"
context_window = 163840
efforts = ["medium", "high"]
```

Create a new bot template by adding `~/tawl/templates/<my-bot>/.tawl/session.json` alongside `.tawl/SYSTEM.md` and `MEMORY.md` — it immediately appears in **`+ Add bot`** and `tawl bots templates`.

## Development & Configuration

- `just` lists dev commands. `just up` runs an isolated dev server from source, with its state in `./.dev/`. `just check` runs vet and the test suite.
- [`docs/configuration.md`](docs/configuration.md) lists every config key, environment variable and flag: socket, port, auth, providers, limits.

## Architecture

See **[DESIGN.md](DESIGN.md)** for the full architecture specification, Mermaid state/sequence diagrams, append-only SQLite invariants, admission control semaphores, and Chief-of-Staff protocol.
