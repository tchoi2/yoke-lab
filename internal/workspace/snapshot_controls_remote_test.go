package workspace_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/workspace"
)

func remoteChangedPaths(rep workspace.DiffReport) []string {
	var out []string
	for _, ch := range rep.Changes {
		out = append(out, ch.Path)
	}
	return out
}

func pathsHavePrefix(paths []string, prefixes ...string) bool {
	for _, p := range paths {
		for _, pre := range prefixes {
			if strings.HasPrefix(p, pre) {
				return true
			}
		}
	}
	return false
}

func pathsContain(paths []string, want string) bool {
	for _, p := range paths {
		if p == want {
			return true
		}
	}
	return false
}

func TestGitBundleStore_SnapshotIgnoreExcludesHeavyDirsOnRemote(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	driverBin := buildFakeDriverBinaryForWorkspace(t)
	ds, fence, nowFn := newTestFence(t, "remote:ignore")
	_ = ds

	localRepo := initLiveProofRepo(t)
	writeLiveFile(t, filepath.Join(localRepo, "target", "keep.txt"), "tracked\n", 0o644)
	runGitLive(t, localRepo, "add", "target/keep.txt")
	runGitLive(t, localRepo, "commit", "-q", "-m", "track target/keep.txt")

	_, sb, ex := startRemoteSandboxForTest(t, ctx, driverBin)
	bStore := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		Executor:        ex,
		ShadowRootDir:   t.TempDir(),
		PrivateStoreDir: t.TempDir(),
		FenceValidator:  &workspace.StoreFenceValidator{Store: ds, Now: nowFn},
	})
	t.Cleanup(func() { _ = bStore.Close(context.Background()) })

	pol := workspace.PathPolicy{RWPaths: []string{"**"}}
	mh, err := bStore.Materialize(ctx, workspace.MaterializeReq{
		EnvID:          sb.SandboxID,
		RepoPath:       localRepo,
		Policy:         pol,
		SpecHash:       "spec-ignore",
		Fence:          fence,
		SnapshotIgnore: []string{"node_modules", ".venv", "target"},
	})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}
	if len(mh.Warnings) != 1 || !strings.Contains(mh.Warnings[0], "target/keep.txt") {
		t.Fatalf("want one tracked-path warning for target, got %v", mh.Warnings)
	}

	mustExecRemote(t, ctx, ex, `mkdir -p node_modules/dep packages/web/node_modules/dep .venv/lib target/debug src
printf 'x\n' > node_modules/dep/index.js
printf 'x\n' > packages/web/node_modules/dep/index.js
printf 'x\n' > .venv/lib/site.py
printf 'bin\n' > target/debug/out.bin
printf 'edited\n' > target/keep.txt
printf 'package app\n\nconst Version = "v2"\n' > src/app.go
printf 'package app\n' > src/new.go`)

	rep, err := bStore.Diff(ctx, workspace.DiffReq{WorkspaceID: mh.WorkspaceID, Policy: pol, Fence: fence})
	if err != nil {
		t.Fatalf("Diff: %v", err)
	}
	paths := remoteChangedPaths(rep)
	if pathsHavePrefix(paths, "node_modules", "packages/web/node_modules", ".venv") {
		t.Fatalf("ignored directories leaked into remote snapshot: %v", paths)
	}
	// "target" holds a tracked file, so that entry is dropped entirely (warned above) and the
	// whole directory stays snapshotted: nothing tracked can be silently excluded.
	for _, want := range []string{"src/app.go", "src/new.go", "target/keep.txt", "target/debug/out.bin"} {
		if !pathsContain(paths, want) {
			t.Fatalf("expected %s in remote snapshot diff, got %v", want, paths)
		}
	}
}

func TestGitBundleStore_PruneSnapshotsKeepsLatestBaseProtectedAndExported(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	driverBin := buildFakeDriverBinaryForWorkspace(t)
	ds, fence, nowFn := newTestFence(t, "remote:retain")

	localRepo := initLiveProofRepo(t)
	_, sb, ex := startRemoteSandboxForTest(t, ctx, driverBin)
	bStore := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		Executor:        ex,
		ShadowRootDir:   t.TempDir(),
		PrivateStoreDir: t.TempDir(),
		FenceValidator:  &workspace.StoreFenceValidator{Store: ds, Now: nowFn},
	})
	bStore.SetPersistSnapshots(true)
	t.Cleanup(func() { _ = bStore.Close(context.Background()) })

	pol := workspace.PathPolicy{RWPaths: []string{"**"}}
	mh, err := bStore.Materialize(ctx, workspace.MaterializeReq{
		EnvID: sb.SandboxID, RepoPath: localRepo, Policy: pol, SpecHash: "spec-retain", Fence: fence,
	})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}

	var ids []string
	for i := 0; i < 6; i++ {
		mustExecRemote(t, ctx, ex, "printf '"+strings.Repeat("x", i+1)+"\\n' > src/gen.txt")
		snap, serr := bStore.Snapshot(ctx, workspace.SnapshotReq{WorkspaceID: mh.WorkspaceID, Fence: fence})
		if serr != nil {
			t.Fatalf("Snapshot %d: %v", i, serr)
		}
		ids = append(ids, snap.SnapshotID)
	}
	if _, err := bStore.ExportGit(ctx, workspace.ExportGitReq{
		WorkspaceID: mh.WorkspaceID, CandidateSnapshotID: ids[2], Format: workspace.ExportFormatPatch, Policy: pol, Fence: fence,
	}); err != nil {
		t.Fatalf("ExportGit: %v", err)
	}

	baseVerifiableBefore := bStore.HasSnapshot(mh.WorkspaceID, mh.BaseSnapshotID)
	res, err := bStore.PruneSnapshots(ctx, workspace.PruneSnapshotsReq{WorkspaceID: mh.WorkspaceID, Retain: 2, Protect: []string{ids[1]}})
	if err != nil {
		t.Fatalf("PruneSnapshots: %v", err)
	}
	if got := bStore.HasSnapshot(mh.WorkspaceID, mh.BaseSnapshotID); got != baseVerifiableBefore {
		t.Fatalf("base snapshot verifiability changed by prune: before=%v after=%v", baseVerifiableBefore, got)
	}
	if len(res.Pruned) != 2 {
		t.Fatalf("want 2 pruned (ids[0], ids[3]), got %+v", res)
	}
	for _, id := range []string{ids[1], ids[2], ids[4], ids[5]} {
		if !bStore.HasSnapshot(mh.WorkspaceID, id) {
			t.Errorf("snapshot %s (idx=%d base=%s) must be retained and verifiable: %v", id, indexOf(ids, id), mh.BaseSnapshotID, bStore.VerifySnapshot(ctx, mh.WorkspaceID, id))
		}
	}
	for _, id := range []string{ids[0], ids[3]} {
		if bStore.HasSnapshot(mh.WorkspaceID, id) {
			t.Errorf("snapshot %s must be pruned", id)
		}
	}

	// Rewind-style consumers keep working: the latest snapshot still diffs against base.
	rep, err := bStore.Diff(ctx, workspace.DiffReq{WorkspaceID: mh.WorkspaceID, CandidateSnapshotID: ids[5], Policy: pol, Fence: fence})
	if err != nil || !pathsContain(remoteChangedPaths(rep), "src/gen.txt") {
		t.Fatalf("Diff of retained latest snapshot: err=%v paths=%v", err, remoteChangedPaths(rep))
	}
}

func indexOf(xs []string, x string) int {
	for i, v := range xs {
		if v == x {
			return i
		}
	}
	return -1
}
