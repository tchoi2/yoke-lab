package orchestrator

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"
	"unicode"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/executor"
	"github.com/tchoi2/yoke/internal/redact"
	"github.com/tchoi2/yoke/internal/spec"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
)

const (
	// EventTypeRemoteSetupScript is the trusted event describing a sandbox setup script run.
	EventTypeRemoteSetupScript = "remote.setup_script"
	// EventTypeRemoteSnapshotPruned is the trusted event describing a snapshot retention pass.
	EventTypeRemoteSnapshotPruned = "remote.snapshot_pruned"

	setupScriptOutputTailBytes = 2048
)

// executionSpecFor returns the agent's pinned execution contract, or the zero value when
// no spec is pinned or resolvable (defaults then apply).
func (o *Orchestrator) executionSpecFor(agent store.Agent) spec.ExecutionContract {
	if resolved := o.resolveAgentPinnedSpec(agent); resolved != nil {
		return resolved.Spec.Execution
	}
	return spec.ExecutionContract{}
}

// runRemoteSetupScript runs the declared sandbox setup script inside the remote workspace.
// It returns ran=false when no script is declared. A non-zero exit, timeout, or exec error
// is returned as an error so the caller fails closed before the harness starts. The script
// is run as "sh -e -c" with stdin from /dev/null and receives no environment from the host.
func (o *Orchestrator) runRemoteSetupScript(
	ctx context.Context,
	agent store.Agent,
	ex executor.WorkspaceExecutor,
	sandboxID string,
	pol spec.SandboxPolicy,
	rehydrated bool,
) (bool, error) {
	script := strings.TrimSpace(pol.SetupScript)
	if script == "" {
		return false, nil
	}
	timeout := pol.EffectiveSetupTimeout()
	o.emitSetupScriptEvent(agent, sandboxID, "started", rehydrated, nil)

	runCtx, cancel := context.WithTimeout(ctx, timeout+10*time.Second)
	defer cancel()
	res, err := ex.Exec(runCtx, executor.ExecReq{
		// The script is an argument, never stdin, and the shell's stdin is /dev/null, so a
		// command that reads stdin cannot swallow the rest of the script.
		Argv:           []string{"sh", "-c", `exec sh -e -c "$0" </dev/null`, script},
		Cwd:            ".", // workspace root (drivers reject absolute paths)
		Timeout:        timeout,
		MaxOutputBytes: 64 * 1024,
	})
	if err != nil {
		o.emitSetupScriptEvent(agent, sandboxID, "failed", rehydrated, map[string]any{"error": sanitizeUntrusted(redact.ScrubLogSecrets(err.Error()), setupScriptOutputTailBytes), "output_untrusted": true})
		return true, fmt.Errorf("sandbox setup script for agent %q failed to run within %s: %w", agent.ID, timeout, err)
	}
	if res.ExitCode != 0 {
		tail := sanitizeUntrusted(tailString(redact.ScrubLogSecrets(strings.TrimSpace(res.Stderr+"\n"+res.Stdout)), setupScriptOutputTailBytes), setupScriptOutputTailBytes)
		o.emitSetupScriptEvent(agent, sandboxID, "failed", rehydrated, map[string]any{
			"exit_code": res.ExitCode,
			"output":    tail,
			// Sandbox-controlled text: consumers must not treat it as trusted.
			"output_untrusted": true,
		})
		return true, fmt.Errorf("sandbox setup script for agent %q exited with status %d: %s", agent.ID, res.ExitCode, tail)
	}
	o.emitSetupScriptEvent(agent, sandboxID, "completed", rehydrated, map[string]any{
		"exit_code":   0,
		"duration_ms": res.Duration.Milliseconds(),
	})
	return true, nil
}

func (o *Orchestrator) emitSetupScriptEvent(agent store.Agent, sandboxID, status string, rehydrated bool, extra map[string]any) {
	// Operators see the lifecycle on stderr even when no event sink is wired.
	fmt.Fprintf(os.Stderr, "yoke: remote setup script status=%s agent=%s sandbox=%q rehydrated=%t\n", status, agent.ID, sandboxID, rehydrated)
	if o.cfg.EventSink == nil {
		return
	}
	payload := map[string]any{
		"status":     status,
		"sandbox_id": sandboxID,
		"rehydrated": rehydrated,
	}
	for k, v := range extra {
		payload[k] = v
	}
	o.cfg.EventSink.EmitEvent(adapter.Event{
		SchemaVersion: adapter.SchemaVersionC6,
		Timestamp:     o.now(),
		Layer:         adapter.LayerWorkspace,
		Type:          EventTypeRemoteSetupScript,
		AgentID:       agent.ID,
		SessionID:     agent.ActiveSessionID,
		Harness:       agent.Harness,
		Trusted:       true,
		Payload:       payload,
	})
}

// sanitizeUntrusted strips control characters (keeping newline and tab as spaces), invalid
// UTF-8, and non-printable runes from sandbox-controlled text.
func sanitizeUntrusted(s string, max int) string {
	var b strings.Builder
	for _, r := range strings.ToValidUTF8(s, "?") {
		switch {
		case r == '\n' || r == '\t':
			b.WriteRune(' ')
		case r < 0x20 || r == 0x7f || !unicode.IsPrint(r):
			b.WriteRune('?')
		default:
			b.WriteRune(r)
		}
	}
	return tailString(b.String(), max)
}

func tailString(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	return "..." + s[len(s)-max:]
}

// buildWakeNotice composes the context notice delivered on the first turn after a sandbox
// was recreated from a workspace snapshot. The text is ASCII only.
func buildWakeNotice(snapshotIgnore []string, setupRan bool) string {
	var b strings.Builder
	b.WriteString("[environment notice] Your sandbox was recreated from your last workspace snapshot after sleeping. ")
	b.WriteString("Files inside your workspace were restored, but anything installed or changed outside the workspace may have been reset: ")
	b.WriteString("OS packages, global npm and pip installs, the rest of your home directory, and caches. ")
	if len(snapshotIgnore) > 0 {
		b.WriteString("Directories excluded from snapshots (" + strings.Join(snapshotIgnore, ", ") + ") were not restored; reinstall or rebuild them if you need them. ")
	}
	if setupRan {
		b.WriteString("The declared sandbox setup script was re-run before this turn and completed successfully.")
	} else {
		b.WriteString("No sandbox setup script is declared for this agent; re-run any setup you rely on.")
	}
	return b.String()
}

// peekWakeNotice returns the pending wake notice for lr without consuming it.
func (o *Orchestrator) peekWakeNotice(lr *liveRemoteSandbox) string {
	if lr == nil {
		return ""
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return lr.wakeNotice
}

// clearWakeNotice clears the pending notice once it has been delivered to the harness.
func (o *Orchestrator) clearWakeNotice(lr *liveRemoteSandbox, delivered string) {
	if lr == nil {
		return
	}
	o.mu.Lock()
	if lr.wakeNotice == delivered {
		lr.wakeNotice = ""
	}
	o.mu.Unlock()
}

// snapshotReferenceLister is implemented by stores that can enumerate every snapshot ID
// still referenced by durable control-plane state.
type snapshotReferenceLister interface {
	ListReferencedSnapshotIDs(agentID string) ([]string, error)
}

// pruneRemoteSnapshots applies the agent's snapshot retention policy to its remote workspace.
// It is best-effort: any failure (including a store that cannot enumerate references) leaves
// all snapshots in place and never fails the turn.
func (o *Orchestrator) pruneRemoteSnapshots(ctx context.Context, agentID string, env store.Environment) {
	if o.cfg.BundleStore == nil || strings.TrimSpace(env.WorkspaceID) == "" {
		return
	}
	lister, ok := o.cfg.Store.(snapshotReferenceLister)
	if !ok {
		return
	}
	agent, err := o.cfg.Store.GetAgent(agentID)
	if err != nil {
		return
	}
	retain := o.executionSpecFor(agent).Snapshot.EffectiveRetain()
	protect, err := lister.ListReferencedSnapshotIDs(agentID)
	if err != nil {
		return
	}
	if cur := strings.TrimSpace(env.LastSnapshotID); cur != "" {
		protect = append(protect, cur)
	}
	res, err := o.cfg.BundleStore.PruneSnapshots(ctx, workspace.PruneSnapshotsReq{
		WorkspaceID: env.WorkspaceID,
		Retain:      retain,
		Protect:     protect,
	})
	if (err != nil || len(res.Pruned) > 0) && o.cfg.EventSink != nil {
		payload := map[string]any{
			"workspace_id": env.WorkspaceID,
			"retain":       retain,
			"pruned":       res.Pruned,
			"kept":         res.Kept,
		}
		if err != nil {
			payload["error"] = err.Error()
		}
		o.cfg.EventSink.EmitEvent(adapter.Event{
			SchemaVersion: adapter.SchemaVersionC6,
			Timestamp:     o.now(),
			Layer:         adapter.LayerWorkspace,
			Type:          EventTypeRemoteSnapshotPruned,
			AgentID:       agent.ID,
			SessionID:     agent.ActiveSessionID,
			Harness:       agent.Harness,
			Trusted:       true,
			Payload:       payload,
		})
	}
}
