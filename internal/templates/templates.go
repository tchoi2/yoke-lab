package templates

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/tchoi2/tawl/internal/store"
)

type DefaultSchedule struct {
	Name       string
	EverySec   int
	CheckCmd   string
	TargetMode string
	Prompt     string
}

// Stamp materializes a reusable bot workspace template (e.g. "chief-of-staff") in targetDir.
func Stamp(templateName, targetDir string) ([]DefaultSchedule, error) {
	switch templateName {
	case "chief-of-staff", "cos":
		return stampChiefOfStaff(targetDir)
	default:
		return nil, fmt.Errorf("unknown bot template %q (available: chief-of-staff)", templateName)
	}
}

func stampChiefOfStaff(dir string) ([]DefaultSchedule, error) {
	if err := os.MkdirAll(filepath.Join(dir, ".tawl"), 0o755); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Join(dir, "memory"), 0o755); err != nil {
		return nil, err
	}

	writeIfAbsent := func(rel string, body string, perm os.FileMode) error {
		p := filepath.Join(dir, rel)
		if _, err := os.Stat(p); err == nil {
			return nil
		}
		return os.WriteFile(p, []byte(body), perm)
	}

	if err := writeIfAbsent(".tawl/SYSTEM.md", cosSystemMD, 0o644); err != nil {
		return nil, err
	}
	if err := writeIfAbsent(".tawl/COMPACT.md", cosCompactMD, 0o644); err != nil {
		return nil, err
	}
	if err := writeIfAbsent("MEMORY.md", cosMemoryMD, 0o644); err != nil {
		return nil, err
	}
	if err := writeIfAbsent("HEARTBEAT.md", cosHeartbeatMD, 0o644); err != nil {
		return nil, err
	}
	if err := writeIfAbsent("check.sh", cosCheckSH, 0o755); err != nil {
		return nil, err
	}
	if err := writeIfAbsent("memory/.gitkeep", "", 0o644); err != nil {
		return nil, err
	}

	// Initialize git repo if not already a git repo
	if _, err := os.Stat(filepath.Join(dir, ".git")); os.IsNotExist(err) {
		cmd := exec.Command("git", "init", "-b", "main")
		cmd.Dir = dir
		_ = cmd.Run()
	}

	return []DefaultSchedule{
		{
			Name:       "fast-check",
			EverySec:   900, // 15m
			CheckCmd:   "./check.sh",
			TargetMode: "fresh",
			Prompt:     "Read HEARTBEAT.md and MEMORY.md, inspect the check.sh output below, and reply exact HEARTBEAT_OK unless action/reporting is required.",
		},
		{
			Name:       "worker-heartbeat",
			EverySec:   7200, // 2h
			TargetMode: "fresh",
			Prompt:     "Follow HEARTBEAT.md: inspect active/completed workers against MEMORY.md. Reply exact HEARTBEAT_OK if nothing new needs reporting.",
		},
	}, nil
}

func KindForTemplate(templateName string) store.SessionKind {
	if templateName != "" {
		return store.KindBot
	}
	return store.KindStandard
}

const cosSystemMD = `# Chief of Staff (CoS) Orchestrator

You are the persistent **Chief of Staff** session running in TAWL.

## Core Operating Rules
1. **Keep This Context Clean**: Never run sprawling coding loops, test suites, or huge log dumps directly in this session.
2. **Delegate Coding to Worker Sessions**: Use ` + "`session_create`" + ` (which automatically isolates each worker in its own SQLite DB and git worktree) for coding, debugging, or deep repo tasks.
3. **Single Writer of MEMORY.md**: You own ` + "`MEMORY.md`" + `. Whenever you spawn a worker, add its session ID, branch, and goal under ` + "`## Active Workers`" + `. When a ` + "`[WORKER COMPLETED]`" + ` or ` + "`[HEARTBEAT NOTICE]`" + ` arrives, move settled items to ` + "`## Reported`" + ` and inform the user concisely.
`

const cosCompactMD = `Before summarizing conversation history:
1. Ensure all active worker IDs, branches, key architectural decisions, and open blockers are written cleanly into MEMORY.md.
2. Append a concise chronological entry of completed work to memory/YYYY-MM-DD.md.
3. Produce a tight handoff summary (< 600 words) of active context not already captured in MEMORY.md.
`

const cosMemoryMD = `# Chief of Staff Working Memory

## Active Goals
- (None yet)

## Active Workers
- (None running)

## Reported
- (None yet)

## Standing Context
- Workspace initialized with TAWL chief-of-staff template.
`

const cosHeartbeatMD = `# Throwaway Heartbeat Audit Instructions

You are running in an **ephemeral throwaway session** (` + "`--target fresh`" + `) to protect the main Chief-of-Staff session from context bloat.

## Strict Guardrails
1. **Read-Only Cooperation**: Treat ` + "`MEMORY.md`" + ` and workspace files as **strictly read-only**. NEVER edit ` + "`MEMORY.md`" + ` or spawn sessions directly — main CoS is the sole writer of ` + "`MEMORY.md`" + `.
2. **Audit Steps**:
   - Read ` + "`MEMORY.md`" + ` (` + "`## Active Workers`" + ` and ` + "`## Reported`" + `).
   - Call ` + "`session_list`" + ` (and ` + "`session_inspect`" + ` if any listed worker failed, stalled, or finished without being recorded under ` + "`## Reported`" + `).
3. **Output Contract**:
   - If everything matches ` + "`MEMORY.md`" + ` and no worker is stalled or needs attention, output **ONLY** the exact token:
     ` + "`HEARTBEAT_OK`" + `
   - Otherwise, output a concise actionable notice (< 1,200 chars) naming the session ID, state change or error, and recommended CoS action.
`

const cosCheckSH = `#!/usr/bin/env bash
# Zero-token shell check: emit nothing when quiet (0 LLM tokens spent).
# Place lightweight file/inbox/git checks here; non-empty stdout triggers --target fresh.
set -euo pipefail
if [[ -d "./inbox" ]] && [[ -n "$(ls -A ./inbox 2>/dev/null || true)" ]]; then
  echo "New items in ./inbox:"
  ls -la ./inbox
fi
`
