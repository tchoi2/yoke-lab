# TAWL — Agentic Workflow Loop

**TAWL** is a single-binary **Go** agentic workflow runtime, inline scrollback-preserving TUI, and multi-session control plane ("harness of harnesses").

* **Single Static Binary (`CGO_ENABLED=0`)**: Interactive inline TUI REPL, headless batch mode (`-prompt` / `-output-schema`), serverless durable shell sessions, ACP editor server, multi-session daemon (`tawl serve`), and `systemd` installer.
* **Durable Per-Session SQLite State Machine**: One WAL-mode SQLite database per session (`modernc.org/sqlite`) with singleton lease locking, atomic step checkpoints, and **passive crash recovery** (side-effecting tools never silently replay after a crash or restart).
* **Zero-Build Server-Rendered Web UI**: Go `html/template` + HTMX + SSE + KaTeX + Mermaid, safe over LAN/WireGuard via `CrossOriginProtection` and `Host` header allowlisting.
* **Discipline-First Context Management**: 5 leaf core tools (`read`, `write`, `edit`, `bash`, `view_image`), `32 KB / 2,048-line` bounded outputs, `CLI + SKILL.md` lazy skills (zero upfront MCP schema bloat), isolated `git worktree` coding workers (`<= 2 KB` completion notices), zero-token shell gates (`check.sh`), and throwaway LLM heartbeats (`HEARTBEAT_OK`).

## Documentation

* **[Architecture & Design Specification (`DESIGN.md`)](DESIGN.md)** — Full system architecture, Mermaid diagrams, SQLite schema, passive crash recovery state machine, scheduling & admission control, compaction, and bot templates.
