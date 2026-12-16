package orchestrator

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

// wtWaitVerifiedSnapshot waits until the agent has a verified, non-pending snapshot that
// differs from prev (any snapshot when prev is empty) and returns the environment.
func wtWaitVerifiedSnapshot(t *testing.T, orch *Orchestrator, ds *store.DaemonStore, aid, prev string, requireChange bool) store.Environment {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	var last store.Environment
	for time.Now().Before(deadline) {
		e, err := ds.GetAgentEnvironment(aid)
		last = e
		if err == nil && e.LastSnapshotID != "" && !e.SnapshotPending && !orch.HasPendingRemoteSnapshot(aid) &&
			(!requireChange || e.LastSnapshotID != prev) {
			return e
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for verified snapshot on %s (prev=%q): env=%+v", aid, prev, last)
	return last
}

func wtRemoteSandboxCount(t *testing.T, orch *Orchestrator) int {
	t.Helper()
	prov := orch.cfg.RemoteDrivers[0].Provider
	listed, err := prov.ListSandboxes(context.Background(), sandboxdriver.ListSandboxesReq{})
	if err != nil {
		t.Fatalf("ListSandboxes: %v", err)
	}
	return len(listed.Sandboxes)
}

func TestWTPreRemoveRemotePromoteLifecycle(t *testing.T) {
	ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	orch, ds, _, tmp := newTestWTOrch(t, true)
	_, wtDir := makeTestGitWorktree(t, tmp, "remote-promote", "feat/remote-promote")

	post, err := orch.WTPostCreate(ctx, WTPostCreateRequest{
		WorktreePath: wtDir, SpawnSpec: "worker", Harness: "yoke-native", Remote: true, Prompt: "initial turn",
	})
	if err != nil {
		t.Fatalf("WTPostCreate(remote): %v", err)
	}
	aid := post.Agent.Agent.ID
	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce: %v", err)
	}
	env := wtWaitVerifiedSnapshot(t, orch, ds, aid, "", false)
	if env.LastPromotedSnapshotID != "" {
		t.Fatalf("fresh agent must not have a promoted snapshot, got %q", env.LastPromotedSnapshotID)
	}
	if n := wtRemoteSandboxCount(t, orch); n != 1 {
		t.Fatalf("expected 1 live sandbox before edits, got %d", n)
	}

	execEdit := func(script string) {
		t.Helper()
		r, err := orch.ExecAgent(ctx, ExecAgentRequest{AgentID: aid, Argv: []string{"sh", "-c", script}})
		if err != nil || r.ExitCode != 0 {
			t.Fatalf("ExecAgent(%q): res=%+v err=%v", script, r, err)
		}
	}

	// 1. Unpromoted edit -> refuse, and nothing is retired.
	execEdit("printf 'one\\n' > promoted.txt")
	env = wtWaitVerifiedSnapshot(t, orch, ds, aid, env.LastSnapshotID, true)
	res, err := orch.WTPreRemove(ctx, WTPreRemoveRequest{WorktreePath: wtDir}, nil)
	if err != nil || res.Allowed || len(res.Blocking) != 1 ||
		!strings.Contains(strings.Join(res.Blocking[0].Reasons, ","), "unpromoted remote changes") || len(res.Retired) != 0 {
		t.Fatalf("expected refusal without retiring, got res=%+v err=%v", res, err)
	}
	if n := wtRemoteSandboxCount(t, orch); n != 1 {
		t.Fatalf("refusal must not destroy the sandbox, got %d", n)
	}

	// 2. Failed promote must not record last_promoted_snapshot_id.
	if _, perr := orch.PromoteAgentWorkspace(ctx, aid, PromoteWorkspaceReq{
		TargetRef: "yoke/bad..ref", Format: workspace.ExportFormatBranch,
	}); perr == nil {
		t.Fatal("expected promote to an invalid ref to fail")
	}
	if e, _ := ds.GetAgentEnvironment(aid); e.LastPromotedSnapshotID != "" {
		t.Fatalf("failed promote must not mark last_promoted_snapshot_id, got %q", e.LastPromotedSnapshotID)
	}
	res, err = orch.WTPreRemove(ctx, WTPreRemoveRequest{WorktreePath: wtDir}, nil)
	if err != nil || res.Allowed {
		t.Fatalf("still unpromoted after failed promote, got res=%+v err=%v", res, err)
	}

	// 3. Successful promote records the exported snapshot.
	pres, err := orch.PromoteAgentWorkspace(ctx, aid, PromoteWorkspaceReq{
		TargetRef: "yoke/promote-one", Format: workspace.ExportFormatBranch, CommitMessage: "promote one",
	})
	if err != nil || pres.CommitOID == "" {
		t.Fatalf("PromoteAgentWorkspace: res=%+v err=%v", pres, err)
	}
	e, _ := ds.GetAgentEnvironment(aid)
	if e.LastPromotedSnapshotID == "" || e.LastPromotedSnapshotID != pres.CandidateSnapshotID {
		t.Fatalf("expected last_promoted_snapshot_id=%q, got %q", pres.CandidateSnapshotID, e.LastPromotedSnapshotID)
	}

	// 4. Promote then a new edit turn -> refuse again.
	execEdit("printf 'two\\n' > after-promote.txt")
	env = wtWaitVerifiedSnapshot(t, orch, ds, aid, e.LastSnapshotID, true)
	res, err = orch.WTPreRemove(ctx, WTPreRemoveRequest{WorktreePath: wtDir}, nil)
	if err != nil || res.Allowed || len(res.Blocking) != 1 ||
		!strings.Contains(strings.Join(res.Blocking[0].Reasons, ","), "unpromoted remote changes (1 file(s))") {
		t.Fatalf("edit after promote must refuse, got res=%+v err=%v", res, err)
	}
	if _, err := orch.PromoteAgentWorkspace(ctx, aid, PromoteWorkspaceReq{
		TargetRef: "yoke/promote-two", Format: workspace.ExportFormatBranch, CommitMessage: "promote two",
	}); err != nil {
		t.Fatalf("second promote: %v", err)
	}

	// 5. Promote then a no-op turn (new snapshot, identical tree) -> no unpromoted changes.
	prevSnap := env.LastSnapshotID
	execEdit("true")
	env = wtWaitVerifiedSnapshot(t, orch, ds, aid, prevSnap, false)
	t.Logf("no-op turn snapshot: before=%s after=%s promoted=%s", prevSnap, env.LastSnapshotID, env.LastPromotedSnapshotID)

	// 6. Promoted + clean -> allowed AND idle bound agent retired, sandbox destroyed.
	res, err = orch.WTPreRemove(ctx, WTPreRemoveRequest{WorktreePath: wtDir}, nil)
	if err != nil || !res.Allowed || len(res.Blocking) != 0 || len(res.Retired) != 1 || res.Retired[0].AgentID != aid || res.Retired[0].WorkLost {
		t.Fatalf("expected allowed + retired, got res=%+v err=%v", res, err)
	}
	after, err := ds.GetAgentDetail(aid)
	if err != nil || after.Agent.State != store.AgentStateRetired || after.WorkLost {
		t.Fatalf("expected retired agent without work_lost, got %+v err=%v", after.Agent, err)
	}
	waitUntil(t, 30*time.Second, func() bool {
		_ = orch.ReconcileOnce(ctx)
		return wtRemoteSandboxCount(t, orch) == 0
	}, "remote sandbox destroyed after wt-pre-remove retire")
}
