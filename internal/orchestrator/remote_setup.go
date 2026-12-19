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
	// EventTypeRemoteRootSandboxWarning is the trusted event emitted when a Mode B sandbox
	// reports effective UID 0 under root_policy=warn.
	EventTypeRemoteRootSandboxWarning = "remote.root_sandbox_warning"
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

// buildWakeNoticeMeta is the structured form of buildWakeNotice. A wake notice exists only
// when the sandbox was recreated from a workspace snapshot, which is the "cold" wake tier.
func buildWakeNoticeMeta(snapshotIgnore []string, setupRan bool) adapter.NoticeMeta {
	dirs := append([]string(nil), snapshotIgnore...)
	return adapter.NoticeMeta{
		Subkind:          adapter.NoticeSubkindWake,
		Tier:             adapter.NoticeTierCold,
		SnapshotRestored: true,
		SetupRan:         setupRan,
		IgnoredDirs:      dirs,
	}
}

// pendingWakeNotice is a wake notice peeked (not consumed) from a live remote sandbox.
type pendingWakeNotice struct {
	ID   string
	Text string
	Meta adapter.NoticeMeta
}

// peekWakeNotice returns the pending wake notice for lr without consuming it.
func (o *Orchestrator) peekWakeNotice(lr *liveRemoteSandbox) pendingWakeNotice {
	if lr == nil {
		return pendingWakeNotice{}
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return pendingWakeNotice{ID: lr.wakeNoticeID, Text: lr.wakeNotice, Meta: lr.wakeNoticeMeta}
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

// enforceRemoteRootPolicy applies execution.sandbox.root_policy to the effective guest UID
// the driver reported after create. The UID is produced by a binary the image controls, so
// it guards against misconfiguration, not a hostile image.
//
// Under require_non_root only a reported UID > 0 passes: a nil (unknown), negative, or zero
// UID is refused. Under warn and allow_root an unknown UID is accepted so older drivers keep
// working; a reported 0 warns (and emits an audit event) or passes silently respectively.
// A non-nil error (wrapping ErrRemoteRootPolicyViolation) means the caller must destroy the
// newly created sandbox.
func (o *Orchestrator) enforceRemoteRootPolicy(agent store.Agent, driverName, sandboxID string, uid *int, policy string) error {
	switch policy {
	case spec.RootPolicyRequireNonRoot:
		if uid != nil && *uid > 0 {
			return nil
		}
		got := "unknown (the driver did not report effective_uid or the probe failed)"
		if uid != nil {
			got = fmt.Sprintf("%d", *uid)
		}
		return fmt.Errorf("%w: sandbox %q on driver %q has effective uid %s but root_policy is %q: use an image with a non-root USER (and a writable work_dir) or set root_policy to %q",
			ErrRemoteRootPolicyViolation, sandboxID, driverName, got, policy, spec.RootPolicyAllowRoot)
	case spec.RootPolicyAllowRoot:
		return nil
	default:
		if uid == nil || *uid != 0 {
			return nil
		}
		fmt.Fprintf(os.Stderr, "yoke: WARNING: agent %s remote sandbox %s on driver %s runs as root (effective uid 0); use a non-root sandbox image or set execution.sandbox.root_policy=require_non_root to fail closed\n",
			agent.ID, sandboxID, driverName)
		if o.cfg.EventSink != nil {
			o.cfg.EventSink.EmitEvent(adapter.Event{
				SchemaVersion: adapter.SchemaVersionC6,
				Timestamp:     o.now(),
				Layer:         adapter.LayerWorkspace,
				Type:          EventTypeRemoteRootSandboxWarning,
				AgentID:       agent.ID,
				SessionID:     agent.ActiveSessionID,
				Harness:       agent.Harness,
				Trusted:       true,
				Payload: map[string]any{
					"agent_id":      agent.ID,
					"driver":        driverName,
					"sandbox_id":    sandboxID,
					"effective_uid": 0,
					"root_policy":   spec.RootPolicyWarn,
				},
			})
		}
		return nil
	}
}

// Remote setup phases attributed by remoteSetupTiming. Each mark() charges the wall time since
// the previous mark to the named phase.
const (
	timingCreate          = "create"
	timingWorkspaceUpload = "workspace_upload"
	timingHarnessInstall  = "harness_install"
	timingHarnessHome     = "harness_home"
	timingSetupScript     = "setup_script"
	timingOther           = "other"

	// EventTypeRemoteSetupTiming is the trusted event carrying the per-phase remote setup
	// wall-time breakdown (milliseconds) for one sandbox create or rehydrate.
	EventTypeRemoteSetupTiming = "remote.setup_timing"
)

var remoteSetupTimingOrder = []string{
	timingCreate, timingWorkspaceUpload, timingHarnessInstall, timingHarnessHome, timingSetupScript, timingOther,
}

// remoteSetupTiming accumulates wall-clock time per remote setup phase. Diagnostics only; it
// uses the real monotonic clock, never the orchestrator's injectable clock.
type remoteSetupTiming struct {
	start  time.Time
	last   time.Time
	phases map[string]time.Duration
}

func newRemoteSetupTiming() *remoteSetupTiming {
	now := time.Now()
	return &remoteSetupTiming{start: now, last: now, phases: map[string]time.Duration{}}
}

func (t *remoteSetupTiming) mark(phase string) {
	now := time.Now()
	t.phases[phase] += now.Sub(t.last)
	t.last = now
}

// totalMS is the sum of the per-phase millisecond values so the printed phases always add up.
func (t *remoteSetupTiming) totalMS() int64 {
	var sum int64
	for _, d := range t.phases {
		sum += d.Milliseconds()
	}
	return sum
}

// line renders the single-line breakdown, for example
// "create=5012ms workspace_upload=840ms harness_install=21003ms ... total=27011ms".
func (t *remoteSetupTiming) line() string {
	parts := make([]string, 0, len(remoteSetupTimingOrder)+1)
	for _, k := range remoteSetupTimingOrder {
		parts = append(parts, fmt.Sprintf("%s=%dms", k, t.phases[k].Milliseconds()))
	}
	parts = append(parts, fmt.Sprintf("total=%dms", t.totalMS()))
	return strings.Join(parts, " ")
}

func (o *Orchestrator) emitRemoteSetupTiming(agent store.Agent, driverName, sandboxID string, isModeB, rehydrate bool, t *remoteSetupTiming) {
	t.mark(timingOther)
	kind := "fresh"
	if rehydrate {
		kind = "rehydrate"
	}
	fmt.Fprintf(os.Stderr, "yoke: remote setup timing agent=%s harness=%s mode_b=%t kind=%s %s\n",
		agent.ID, canonicalHarnessName(agent.Harness), isModeB, kind, t.line())
	if o.cfg.EventSink == nil {
		return
	}
	payload := map[string]any{
		"agent_id":   agent.ID,
		"driver":     driverName,
		"sandbox_id": sandboxID,
		"kind":       kind,
		"mode_b":     isModeB,
		"total_ms":   t.totalMS(),
	}
	for _, k := range remoteSetupTimingOrder {
		payload[k+"_ms"] = t.phases[k].Milliseconds()
	}
	o.cfg.EventSink.EmitEvent(adapter.Event{
		SchemaVersion: adapter.SchemaVersionC6,
		Timestamp:     o.now(),
		Layer:         adapter.LayerWorkspace,
		Type:          EventTypeRemoteSetupTiming,
		AgentID:       agent.ID,
		Harness:       agent.Harness,
		Trusted:       true,
		Payload:       payload,
	})
}

// recordTurnNotices persists every control-plane notice in batch as its own agent_notices
// row (kind, sender=control_plane, structured tier/snapshot_restored/setup_ran/ignored_dirs).
// It is best-effort: a store failure never blocks the turn. wakeID keys the wake notice so a
// re-dispatched turn does not record it twice.
func (o *Orchestrator) recordTurnNotices(agentID, sessionID, taskID string, batch []adapter.InboxMessage, wakeID string) {
	for _, m := range batch {
		if !m.IsNotice() || strings.TrimSpace(m.Body) == "" {
			continue
		}
		n := store.AgentNotice{
			AgentID: agentID, Kind: m.Kind, Subkind: m.NoticeSubkind(), Sender: firstNonEmpty(m.SenderID, adapter.NoticeSenderControlPlane),
			SessionID: sessionID, TaskID: taskID, Text: m.Body,
		}
		if m.Notice != nil {
			n.Tier, n.WakePath, n.FallbackReason = m.Notice.Tier, m.Notice.WakePath, m.Notice.FallbackReason
			n.SnapshotRestored, n.SetupRan = m.Notice.SnapshotRestored, m.Notice.SetupRan
			n.IgnoredDirs = m.Notice.IgnoredDirs
		}
		switch m.Kind {
		case adapter.MessageKindEnvironmentNotice:
			n.NoticeKey = firstNonEmpty(wakeID, "wake:"+sessionID+":"+taskID)
		default:
			n.NoticeKey = m.ID
		}
		_, _, _ = o.cfg.Store.RecordAgentNotice(n, o.now())
	}
}
