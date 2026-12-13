package store

import (
	"path/filepath"
	"testing"
	"time"
)

func TestEnsureWorktreeWorkspaceAndListAgentsByWorktreePath(t *testing.T) {
	ds, err := OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()

	t0 := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	wtPath := "/tmp/example-wt-auth"

	// 1. First registration creates workspace.
	ws1, created1, err := ds.EnsureWorktreeWorkspace(wtPath, "", "feat/auth", t0)
	if err != nil {
		t.Fatalf("EnsureWorktreeWorkspace #1: %v", err)
	}
	if !created1 {
		t.Fatalf("expected created1=true")
	}
	if ws1.ID == "" || ws1.RootPath != wtPath || ws1.Name != "example-wt-auth" {
		t.Fatalf("unexpected ws1: %+v", ws1)
	}

	// 2. Second registration is idempotent and returns the same workspace ID.
	ws2, created2, err := ds.EnsureWorktreeWorkspace(wtPath, "", "feat/auth-v2", t0.Add(time.Minute))
	if err != nil {
		t.Fatalf("EnsureWorktreeWorkspace #2: %v", err)
	}
	if created2 {
		t.Fatalf("expected created2=false on second call")
	}
	if ws2.ID != ws1.ID {
		t.Fatalf("expected same workspace ID %q, got %q", ws1.ID, ws2.ID)
	}

	// 3. ResolveRef by ws:<path> finds the registered workspace.
	resolved, err := ds.ResolveRef("ws:" + wtPath)
	if err != nil {
		t.Fatalf("ResolveRef(ws:path): %v", err)
	}
	if resolved.ID != ws1.ID {
		t.Fatalf("ResolveRef ID = %q, want %q", resolved.ID, ws1.ID)
	}

	// 4. Spawn a managed agent bound to that workspace + register an external agent on same worktree.
	lease, err := ds.AcquireSessionLease("orchestrator:leader", "node-1", "headless", 10*time.Minute, t0)
	if err != nil {
		t.Fatalf("AcquireSessionLease: %v", err)
	}
	fence := LeaderFence{LeaseKey: lease.SessionKey, HolderID: lease.HolderID, FenceToken: lease.FenceToken}

	mDet, err := ds.SpawnManagedAgent(fence, SpawnManagedAgentReq{
		Agent:       Agent{ID: "agt_wt_1", Name: "wt-worker", Harness: "tawl-native"},
		WorkDir:     wtPath,
		WorkspaceID: ws1.ID,
	}, t0.Add(2*time.Minute))
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	if mDet.Mount == nil || mDet.Mount.WorkspaceID != ws1.ID {
		t.Fatalf("expected mount bound to %s, got %+v", ws1.ID, mDet.Mount)
	}

	extDet, err := ds.RegisterExternalAgent(RegisterExternalAgentReq{
		ID:           "ext_wt_1",
		Name:         "ext-wt",
		Harness:      "claude-code",
		Cwd:          wtPath,
		WorktreePath: wtPath,
	}, t0.Add(3*time.Minute))
	if err != nil {
		t.Fatalf("RegisterExternalAgent: %v", err)
	}

	// Another agent in a different directory must NOT match.
	if _, err := ds.SpawnManagedAgent(fence, SpawnManagedAgentReq{
		Agent:   Agent{ID: "agt_other", Name: "other", Harness: "tawl-native"},
		WorkDir: "/tmp/some-other-dir",
	}, t0.Add(4*time.Minute)); err != nil {
		t.Fatalf("SpawnManagedAgent(other): %v", err)
	}

	bound, err := ds.ListAgentsByWorktreePath(wtPath, false)
	if err != nil {
		t.Fatalf("ListAgentsByWorktreePath: %v", err)
	}
	if len(bound) != 2 || bound[0].Agent.ID != "agt_wt_1" || bound[1].Agent.ID != extDet.Agent.ID {
		t.Fatalf("expected [agt_wt_1, ext_wt_1], got %+v", bound)
	}

	// 5. Retiring agt_wt_1 excludes it when includeRetired=false, keeps it when includeRetired=true.
	if _, err := ds.RetireAgent("agt_wt_1", RetireRejectIfActive, t0.Add(5*time.Minute)); err != nil {
		t.Fatalf("RetireAgent: %v", err)
	}
	activeBound, err := ds.ListAgentsByWorktreePath(wtPath, false)
	if err != nil {
		t.Fatalf("ListAgentsByWorktreePath(active): %v", err)
	}
	if len(activeBound) != 1 || activeBound[0].Agent.ID != "ext_wt_1" {
		t.Fatalf("expected only [ext_wt_1], got %+v", activeBound)
	}
	allBound, err := ds.ListAgentsByWorktreePath(wtPath, true)
	if err != nil {
		t.Fatalf("ListAgentsByWorktreePath(all): %v", err)
	}
	if len(allBound) != 2 {
		t.Fatalf("expected 2 total bound agents with includeRetired=true, got %d", len(allBound))
	}
}
