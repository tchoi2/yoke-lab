# TAWL — Agentic Workflow Loop

**TAWL** is a single-binary **Go** agentic workflow runtime, inline scrollback-preserving TUI, and multi-session control plane ("harness of harnesses").

* **Single Static Binary (`CGO_ENABLED=0`)**: Typing `tawl` automatically installs & starts the persistent `systemd --user` control plane (`tawl.service`), serves the live Web UI, seeds the default `chief-of-staff` (`cos`) bot & schedules, and opens the **Daemon-Synced Inline TUI** sharing 100% of sessions and live SSE streams with the Web UI.
* **Durable Per-Session SQLite State Machine**: One WAL-mode SQLite database per session (`modernc.org/sqlite`) with singleton lease locking, atomic step checkpoints, and **passive crash recovery** (side-effecting tools never silently replay after a crash or restart).
* **Zero-Build Server-Rendered Web UI**: Go `html/template` + HTMX + SSE + KaTeX + Mermaid, safe over localhost, LAN, and WireGuard via `CrossOriginProtection`, private-subnet guards, and DNS-rebinding `Host` allowlisting.
* **Discipline-First Context Management**: 5 leaf core tools (`read`, `write`, `edit`, `bash`, `view_image`), `32 KB / 2,048-line` bounded outputs, `CLI + SKILL.md` lazy skills (zero upfront MCP schema bloat), isolated `git worktree` coding workers (`<= 2 KB` completion notices), zero-token shell gates (`check.sh`), and throwaway LLM heartbeats (`HEARTBEAT_OK`).

## Quick Start

```bash
# 1. Start systemd control plane + Web UI + open synced TUI
GEMINI_API_KEY=... tawl

# 2. Inside TUI (100% synced in real time with Web UI):
#    /sessions (/ls)       List & refresh all Web UI / daemon sessions
#    /switch <id|#> (/s)   Switch active session by ID or [number]
#    /new [title]          Create a new session (appears immediately in Web UI)
#    /worktree [title]     Create an isolated git-worktree coding session
#    /bot                  Switch to Chief-of-Staff (cos) bot
#    /steer <msg> (!<msg>) Inject mid-turn steer before next model step
#    /park <msg>           Park a 0-token note for next run
#    /web                  Print Web UI deep-link URL

# 3. Print Web UI URLs or inspect from CLI
tawl web
tawl sessions list
tawl -session cos -prompt "Park note for morning review" --message
```

## Documentation

* **[Architecture & Design Specification (`DESIGN.md`)](DESIGN.md)** — Full system architecture, Mermaid diagrams, SQLite schema, passive crash recovery state machine, scheduling & admission control, compaction, and bot templates.
