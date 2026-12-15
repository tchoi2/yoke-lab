package orchestrator

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/adapter/agy"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
)

type workspaceVerifiedBaselineInspector interface {
	InspectVerifiedBaseline(ctx context.Context, workspaceID string) (privateGitDir, baseTreeOID, objectFormat string, err error)
}

func needsAgyWorkspaceConfigGate(harness string) bool {
	return canonicalHarnessName(harness) == agy.HarnessID
}

// resolveAgentVerifiedBaseline returns the Zone 1 verified private git store,
// baseline tree OID, and object format recorded when the agent's local
// workspace was materialized. It NEVER reads git objects or HEAD from the
// agent-writable workspace tree; if the Zone 1 baseline cannot be verified, it
// returns empty strings so ScanWorkspaceHarnessConfig fails closed on any hit.
func (o *Orchestrator) resolveAgentVerifiedBaseline(ctx context.Context, fence store.LeaderFence, agent store.Agent) (privateGitDir, baseTreeOID, objectFormat string) {
	if env, ok := o.ensureLocalWorkspaceAttached(ctx, fence, agent); ok && env.WorkspaceID != "" {
		wsMu := o.localWorkspaceLock(env.WorkspaceID)
		wsMu.Lock()
		defer wsMu.Unlock()
		if insp, ok := o.cfg.WorkspaceStore.(workspaceVerifiedBaselineInspector); ok {
			if priv, treeOID, objFmt, err := insp.InspectVerifiedBaseline(ctx, env.WorkspaceID); err == nil {
				return priv, treeOID, objFmt
			}
		}
	}
	return "", "", ""
}

// runPreTurnHarnessConfigGate scans the local workspace from workDir up to the
// VCS root before launching an agy turn. Returns the scan result and a typed
// *workspace.UntrustedHarnessConfigError when any untrusted extension is present.
func (o *Orchestrator) runPreTurnHarnessConfigGate(
	ctx context.Context,
	fence store.LeaderFence,
	agent store.Agent,
	workDir string,
	pol adapter.PolicyProfile,
) (workspace.HarnessConfigScanResult, error) {
	if !needsAgyWorkspaceConfigGate(agent.Harness) {
		return workspace.HarnessConfigScanResult{Allowed: true}, nil
	}
	privDir, baseTreeOID, objFmt := o.resolveAgentVerifiedBaseline(ctx, fence, agent)
	res, err := workspace.ScanWorkspaceHarnessConfig(ctx, workspace.HarnessConfigScanReq{
		WorkDir:                  workDir,
		PrivateGitDir:            privDir,
		BaseTreeOID:              baseTreeOID,
		ObjectFormat:             objFmt,
		TrustWorkspaceExtensions: pol.TrustWorkspaceExtensions,
		PlaceholderLedger:        o.cfg.PlaceholderLedger,
	})
	if err != nil {
		// Fail closed on scan error.
		return res, fmt.Errorf("%w: scan failed: %v", workspace.ErrUntrustedHarnessConfig, err)
	}
	if !res.Allowed {
		return res, res.Err(pol.TrustWorkspaceExtensions)
	}
	return res, nil
}

// runPostTurnHarnessConfigScan rescans the local workspace after an agy turn.
// If any new or modified executable harness config files were written during the
// turn, it records a durable agent event, emits a C6 event, and closes any live
// adapter worker so the next turn cleanly hits the pre-turn gate.
func (o *Orchestrator) runPostTurnHarnessConfigScan(
	ctx context.Context,
	fence store.LeaderFence,
	agent store.Agent,
	adp adapter.HarnessAdapter,
	sessionID string,
	taskID string,
	workDir string,
	pol adapter.PolicyProfile,
	preScan workspace.HarnessConfigScanResult,
	now time.Time,
) {
	if !needsAgyWorkspaceConfigGate(agent.Harness) {
		return
	}
	privDir, baseTreeOID, objFmt := o.resolveAgentVerifiedBaseline(ctx, fence, agent)
	postScan, err := workspace.ScanWorkspaceHarnessConfig(ctx, workspace.HarnessConfigScanReq{
		WorkDir:                  workDir,
		PrivateGitDir:            privDir,
		BaseTreeOID:              baseTreeOID,
		ObjectFormat:             objFmt,
		TrustWorkspaceExtensions: pol.TrustWorkspaceExtensions,
		PlaceholderLedger:        o.cfg.PlaceholderLedger,
	})
	if err != nil {
		summary := fmt.Sprintf("post-turn workspace harness config scan failed: %v", err)
		_, _ = o.cfg.Store.RecordAgentEvent(agent.ID, "harness.post_turn_scan_failed", summary, now)
		if o.cfg.EventSink != nil {
			o.cfg.EventSink.EmitEvent(adapter.Event{
				SchemaVersion: adapter.SchemaVersionC6,
				Timestamp:     now,
				Layer:         adapter.LayerHarness,
				Type:          "harness.post_turn_scan_failed",
				AgentID:       agent.ID,
				TaskID:        taskID,
				SessionID:     sessionID,
				Harness:       agent.Harness,
				Trusted:       true,
				Payload:       map[string]any{"error": err.Error(), "remote": false},
			})
		}
		return
	}

	prePaths := make(map[string]workspace.HarnessConfigHit, len(preScan.Hits))
	for _, h := range preScan.Hits {
		prePaths[h.Path] = h
	}

	var detected []string
	for _, h := range postScan.Hits {
		prev, existed := prePaths[h.Path]
		if !existed || !h.MatchesBaseCommit || prev.Kind != h.Kind || prev.MatchesBaseCommit != h.MatchesBaseCommit {
			detected = append(detected, h.Path)
		}
	}
	if len(detected) == 0 {
		return
	}

	summary := fmt.Sprintf("detected untrusted executable harness config after turn: [%s]", strings.Join(detected, ", "))
	_, _ = o.cfg.Store.RecordAgentEvent(agent.ID, workspace.EventTypeUntrustedHarnessConfigDetected, summary, now)
	if o.cfg.EventSink != nil {
		o.cfg.EventSink.EmitEvent(adapter.Event{
			SchemaVersion: adapter.SchemaVersionC6,
			Timestamp:     now,
			Layer:         adapter.LayerHarness,
			Type:          workspace.EventTypeUntrustedHarnessConfigDetected,
			AgentID:       agent.ID,
			TaskID:        taskID,
			SessionID:     sessionID,
			Harness:       agent.Harness,
			Trusted:       true,
			Payload: map[string]any{
				"paths":          detected,
				"modified_paths": postScan.ModifiedPaths,
			},
		})
	}
	if adp != nil {
		_ = adp.Sleep(ctx, agent.ID)
	}
	o.clearAwake(agent.ID)
}

func (o *Orchestrator) resolveRemoteVerifiedBaseline(ctx context.Context, workspaceID string) (privateGitDir, baseTreeOID, objectFormat string) {
	if o == nil || o.cfg.BundleStore == nil || strings.TrimSpace(workspaceID) == "" {
		return "", "", ""
	}
	if priv, treeOID, objFmt, err := o.cfg.BundleStore.InspectVerifiedBaseline(ctx, workspaceID); err == nil {
		return priv, treeOID, objFmt
	}
	return "", "", ""
}

// runPreTurnRemoteHarnessConfigGate scans a remote sandbox workspace from
// workDir up to the VCS root before launching an agy turn, comparing any
// regular-file hits strictly against Zone 1's verified baseline.
func (o *Orchestrator) runPreTurnRemoteHarnessConfigGate(
	ctx context.Context,
	agent store.Agent,
	live *liveRemoteSandbox,
	pol adapter.PolicyProfile,
) (workspace.HarnessConfigScanResult, error) {
	if !needsAgyWorkspaceConfigGate(agent.Harness) {
		return workspace.HarnessConfigScanResult{Allowed: true}, nil
	}
	if live == nil {
		return workspace.HarnessConfigScanResult{}, fmt.Errorf("remote workspace harness config scan: remote sandbox is not hydrated")
	}
	o.mu.Lock()
	remoteExec := live.exec
	workDir := strings.TrimSpace(live.remoteWorkDir)
	wsID := live.workspaceID
	o.mu.Unlock()
	if remoteExec == nil {
		return workspace.HarnessConfigScanResult{}, fmt.Errorf("remote workspace harness config scan: remote executor is nil")
	}
	if workDir == "" {
		workDir = "."
	}
	privDir, baseTreeOID, objFmt := o.resolveRemoteVerifiedBaseline(ctx, wsID)
	res, err := workspace.ScanRemoteWorkspaceHarnessConfig(ctx, workspace.RemoteHarnessConfigScanReq{
		Executor:                 remoteExec,
		WorkDir:                  workDir,
		PrivateGitDir:            privDir,
		BaseTreeOID:              baseTreeOID,
		ObjectFormat:             objFmt,
		TrustWorkspaceExtensions: pol.TrustWorkspaceExtensions,
	})
	if err != nil {
		// Fail closed for this turn without misclassifying driver/transport/context
		// infra errors as untrusted_harness_config tamper; only !res.Allowed below
		// wraps ErrUntrustedHarnessConfig.
		return res, fmt.Errorf("remote workspace harness config scan failed: %w", err)
	}
	if !res.Allowed {
		return res, res.Err(pol.TrustWorkspaceExtensions)
	}
	return res, nil
}

// runPostTurnRemoteHarnessConfigScan rescans a remote sandbox workspace after an
// agy turn and records a durable event + C6 event if any new or modified
// executable harness config files appeared during the turn.
func (o *Orchestrator) runPostTurnRemoteHarnessConfigScan(
	ctx context.Context,
	agent store.Agent,
	adp adapter.HarnessAdapter,
	live *liveRemoteSandbox,
	sessionID string,
	taskID string,
	pol adapter.PolicyProfile,
	preScan workspace.HarnessConfigScanResult,
	now time.Time,
) {
	if !needsAgyWorkspaceConfigGate(agent.Harness) || live == nil {
		return
	}
	o.mu.Lock()
	remoteExec := live.exec
	workDir := strings.TrimSpace(live.remoteWorkDir)
	wsID := live.workspaceID
	o.mu.Unlock()
	if remoteExec == nil {
		return
	}
	if workDir == "" {
		workDir = "."
	}
	privDir, baseTreeOID, objFmt := o.resolveRemoteVerifiedBaseline(ctx, wsID)
	postScan, err := workspace.ScanRemoteWorkspaceHarnessConfig(ctx, workspace.RemoteHarnessConfigScanReq{
		Executor:                 remoteExec,
		WorkDir:                  workDir,
		PrivateGitDir:            privDir,
		BaseTreeOID:              baseTreeOID,
		ObjectFormat:             objFmt,
		TrustWorkspaceExtensions: pol.TrustWorkspaceExtensions,
	})
	if err != nil {
		summary := fmt.Sprintf("post-turn remote workspace harness config scan failed: %v", err)
		_, _ = o.cfg.Store.RecordAgentEvent(agent.ID, "harness.post_turn_scan_failed", summary, now)
		if o.cfg.EventSink != nil {
			o.cfg.EventSink.EmitEvent(adapter.Event{
				SchemaVersion: adapter.SchemaVersionC6,
				Timestamp:     now,
				Layer:         adapter.LayerHarness,
				Type:          "harness.post_turn_scan_failed",
				AgentID:       agent.ID,
				TaskID:        taskID,
				SessionID:     sessionID,
				Harness:       agent.Harness,
				Trusted:       true,
				Payload:       map[string]any{"error": err.Error(), "remote": true},
			})
		}
		if adp != nil {
			_ = adp.Sleep(ctx, agent.ID)
		}
		o.clearAwake(agent.ID)
		return
	}

	prePaths := make(map[string]workspace.HarnessConfigHit, len(preScan.Hits))
	for _, h := range preScan.Hits {
		prePaths[h.Path] = h
	}

	var detected []string
	for _, h := range postScan.Hits {
		prev, existed := prePaths[h.Path]
		if !existed || !h.MatchesBaseCommit || prev.Kind != h.Kind || prev.MatchesBaseCommit != h.MatchesBaseCommit {
			detected = append(detected, h.Path)
		}
	}
	if len(detected) == 0 {
		return
	}

	summary := fmt.Sprintf("detected untrusted executable harness config after remote turn: [%s]", strings.Join(detected, ", "))
	_, _ = o.cfg.Store.RecordAgentEvent(agent.ID, workspace.EventTypeUntrustedHarnessConfigDetected, summary, now)
	if o.cfg.EventSink != nil {
		o.cfg.EventSink.EmitEvent(adapter.Event{
			SchemaVersion: adapter.SchemaVersionC6,
			Timestamp:     now,
			Layer:         adapter.LayerHarness,
			Type:          workspace.EventTypeUntrustedHarnessConfigDetected,
			AgentID:       agent.ID,
			TaskID:        taskID,
			SessionID:     sessionID,
			Harness:       agent.Harness,
			Trusted:       true,
			Payload: map[string]any{
				"paths":          detected,
				"modified_paths": postScan.ModifiedPaths,
			},
		})
	}
	if adp != nil {
		_ = adp.Sleep(ctx, agent.ID)
	}
	o.clearAwake(agent.ID)
}
