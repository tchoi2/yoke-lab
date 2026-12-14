package workspace_test

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/executor"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
)

func execRemoteStdout(t *testing.T, ctx context.Context, ex executor.WorkspaceExecutor, shellCmd string) string {
	t.Helper()
	resp, err := ex.Exec(ctx, executor.ExecReq{
		Argv: []string{"/bin/sh", "-c", shellCmd},
	})
	if err != nil || resp.ExitCode != 0 {
		t.Fatalf("remote exec %q failed: exit=%d err=%v stdout=%q stderr=%q",
			shellCmd, resp.ExitCode, err, resp.Stdout, resp.Stderr)
	}
	return resp.Stdout
}

// TestGitBundleStoreRehydratePreservesHistoryBranchesAndUntrackedFiles pins Item 11:
// after Snapshot -> Rehydrate into a brand-new remote sandbox, the agent's local commits,
// symbolic HEAD, and branch refs are preserved (not flattened), while untracked files
// and uncommitted modifications remain untracked/modified (NEVER silently committed into HEAD).
func TestGitBundleStoreRehydratePreservesHistoryBranchesAndUntrackedFiles(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	driverBin := buildFakeDriverBinaryForWorkspace(t)
	localRepo := initLiveProofRepo(t)

	ds, err := store.OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	curTime := time.Now().UTC()
	lease, err := ds.AcquireSessionLease("remote:item11", "worker-1", "headless", 30*time.Second, curTime)
	if err != nil {
		t.Fatalf("AcquireSessionLease: %v", err)
	}
	fence := workspace.LeaseFence{SessionKey: lease.SessionKey, HolderID: lease.HolderID, FenceToken: lease.FenceToken}

	privDir := t.TempDir()
	shadowDir := t.TempDir()

	// --- Sandbox 1: Materialize, make branches + commits + unstaged edit + untracked file, Snapshot ---
	prov1, sb1, ex1 := startRemoteSandboxForTest(t, ctx, driverBin)
	bStore1 := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		Executor:        ex1,
		ShadowRootDir:   shadowDir,
		PrivateStoreDir: privDir,
		FenceValidator:  &workspace.StoreFenceValidator{Store: ds, Now: func() time.Time { return curTime }},
	})
	bStore1.SetPersistSnapshots(true)
	t.Cleanup(func() { _ = bStore1.Close(context.Background()) })

	policy := workspace.PathPolicy{RWPaths: []string{"**"}}
	mh, err := bStore1.Materialize(ctx, workspace.MaterializeReq{
		WorkspaceID: "ws_item11",
		EnvID:       sb1.SandboxID,
		RepoPath:    localRepo,
		Policy:      policy,
		Fence:       fence,
	})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}

	mustExecRemote(t, ctx, ex1, `
git config user.name "agent"
git config user.email "agent@example.invalid"
git checkout -b feature/work
printf 'first commit\n' > src/committed1.txt
git add src/committed1.txt
git commit -m "agent commit one"
git branch side-branch
printf 'second commit\n' > src/committed2.txt
git add src/committed2.txt
git commit -m "agent commit two"
printf 'unstaged edit\n' >> src/app.go
mkdir -p scratch
printf 'never commit me\n' > scratch/untracked.txt
`)

	wantSideOID := strings.TrimSpace(execRemoteStdout(t, ctx, ex1, `git rev-parse side-branch`))
	wantHeadOID := strings.TrimSpace(execRemoteStdout(t, ctx, ex1, `git rev-parse HEAD`))
	if wantSideOID == "" || wantHeadOID == "" || wantSideOID == wantHeadOID {
		t.Fatalf("expected distinct side-branch (%q) and HEAD (%q)", wantSideOID, wantHeadOID)
	}

	snap, err := bStore1.Snapshot(ctx, workspace.SnapshotReq{
		WorkspaceID: mh.WorkspaceID,
		Fence:       fence,
	})
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if err := bStore1.VerifySnapshot(ctx, mh.WorkspaceID, snap.SnapshotID); err != nil {
		t.Fatalf("VerifySnapshot: %v", err)
	}

	// Simulate full daemon restart + fresh Sandbox 2.
	_ = bStore1.Close(ctx)
	_ = prov1.DestroySandbox(ctx, sb1.SandboxID)

	_, sb2, ex2 := startRemoteSandboxForTest(t, ctx, driverBin)
	bStore2 := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		Executor:        ex2,
		ShadowRootDir:   shadowDir,
		PrivateStoreDir: privDir,
		FenceValidator:  &workspace.StoreFenceValidator{Store: ds, Now: func() time.Time { return curTime }},
	})
	bStore2.SetPersistSnapshots(true)
	t.Cleanup(func() { _ = bStore2.Close(context.Background()) })

	if _, err := bStore2.Rehydrate(ctx, workspace.RehydrateReq{
		WorkspaceID: mh.WorkspaceID,
		EnvID:       sb2.SandboxID,
		SnapshotID:  snap.SnapshotID,
		Executor:    ex2,
		Policy:      policy,
		Fence:       fence,
	}); err != nil {
		t.Fatalf("Rehydrate into sandbox 2: %v", err)
	}

	// 1. Symbolic HEAD & commit history + local branch refs preserved!
	gotHeadRef := strings.TrimSpace(execRemoteStdout(t, ctx, ex2, `git symbolic-ref HEAD`))
	if gotHeadRef != "refs/heads/feature/work" {
		t.Fatalf("rehydrated HEAD ref = %q, want refs/heads/feature/work", gotHeadRef)
	}
	gotHeadOID := strings.TrimSpace(execRemoteStdout(t, ctx, ex2, `git rev-parse HEAD`))
	if gotHeadOID != wantHeadOID {
		t.Fatalf("rehydrated HEAD OID = %q, want %q", gotHeadOID, wantHeadOID)
	}
	gotSideOID := strings.TrimSpace(execRemoteStdout(t, ctx, ex2, `git rev-parse side-branch`))
	if gotSideOID != wantSideOID {
		t.Fatalf("rehydrated side-branch OID = %q, want %q", gotSideOID, wantSideOID)
	}
	logOut := execRemoteStdout(t, ctx, ex2, `git log -n 2 --format=%s`)
	if !strings.Contains(logOut, "agent commit two") || !strings.Contains(logOut, "agent commit one") {
		t.Fatalf("rehydrated git log missing agent commits:\n%s", logOut)
	}

	// 2. Untracked file remains UNTRACKED (??) and NOT committed into HEAD!
	statusOut := execRemoteStdout(t, ctx, ex2, `git status --porcelain -uall`)
	if !strings.Contains(statusOut, "?? scratch/untracked.txt") {
		t.Fatalf("expected scratch/untracked.txt to remain untracked (??), got git status:\n%s", statusOut)
	}
	if !strings.Contains(statusOut, " M src/app.go") {
		t.Fatalf("expected src/app.go to remain modified ( M), got git status:\n%s", statusOut)
	}
	lsTreeOut := execRemoteStdout(t, ctx, ex2, `git ls-tree -r --name-only HEAD`)
	if strings.Contains(lsTreeOut, "scratch/untracked.txt") {
		t.Fatalf("untracked file MUST NOT be silently committed into HEAD; HEAD tree:\n%s", lsTreeOut)
	}

	// 3. Exact file contents preserved byte-for-byte.
	untrackedData := execRemoteStdout(t, ctx, ex2, `cat scratch/untracked.txt`)
	if untrackedData != "never commit me\n" {
		t.Fatalf("untracked content = %q, want %q", untrackedData, "never commit me\n")
	}
	appData := execRemoteStdout(t, ctx, ex2, `cat src/app.go`)
	if !strings.Contains(appData, "unstaged edit\n") {
		t.Fatalf("modified src/app.go missing unstaged edit:\n%s", appData)
	}
}

// TestGitBundleStoreRehydrateGitlinkFallsBackToTreeOnlyWithWarning pins Bug A:
// when history rehydrate fails (e.g., HEAD contains a 160000 gitlink/nested repo entry
// removed/replaced in the working tree), Rehydrate MUST NOT wedge wake permanently; it
// falls back cleanly to verified tree-only rehydrate and records an explicit warning + C6 event.
func TestGitBundleStoreRehydrateGitlinkFallsBackToTreeOnlyWithWarning(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	driverBin := buildFakeDriverBinaryForWorkspace(t)
	localRepo := initLiveProofRepo(t)

	ds, err := store.OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	curTime := time.Now().UTC()
	lease, err := ds.AcquireSessionLease("remote:bugA", "worker-1", "headless", 30*time.Second, curTime)
	if err != nil {
		t.Fatalf("AcquireSessionLease: %v", err)
	}
	fence := workspace.LeaseFence{SessionKey: lease.SessionKey, HolderID: lease.HolderID, FenceToken: lease.FenceToken}

	privDir := t.TempDir()
	shadowDir := t.TempDir()
	sink := &liveEventSink{}

	prov1, sb1, ex1 := startRemoteSandboxForTest(t, ctx, driverBin)
	bStore1 := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		Executor:        ex1,
		ShadowRootDir:   shadowDir,
		PrivateStoreDir: privDir,
		EventSink:       sink,
		FenceValidator:  &workspace.StoreFenceValidator{Store: ds, Now: func() time.Time { return curTime }},
	})
	bStore1.SetPersistSnapshots(true)
	t.Cleanup(func() { _ = bStore1.Close(context.Background()) })

	policy := workspace.PathPolicy{RWPaths: []string{"**"}}
	mh, err := bStore1.Materialize(ctx, workspace.MaterializeReq{
		WorkspaceID: "ws_bugA_gitlink",
		EnvID:       sb1.SandboxID,
		RepoPath:    localRepo,
		Policy:      policy,
		Fence:       fence,
	})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}

	// Commit a 160000 gitlink entry in HEAD, then remove the nested repo from the working tree
	// and write a regular file so HEAD^{tree}..snapTreeOID contains a gitlink deletion.
	mustExecRemote(t, ctx, ex1, `
git config user.name "agent"
git config user.email "agent@example.invalid"
mkdir -p subrepo
(cd subrepo && git init -q && git config user.name "a" && git config user.email "a@b" && echo hi > inner.txt && git add inner.txt && git commit -q -m "sub")
git add subrepo
git commit -q -m "add gitlink subrepo"
rm -rf subrepo
printf 'kept file\n' > src/kept.txt
`)

	snap, err := bStore1.Snapshot(ctx, workspace.SnapshotReq{
		WorkspaceID: mh.WorkspaceID,
		Fence:       fence,
	})
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	_ = bStore1.Close(ctx)
	_ = prov1.DestroySandbox(ctx, sb1.SandboxID)

	// Rehydrate into Sandbox 2 -> history rehydrate hits gitlink and MUST fall back cleanly to tree-only!
	_, sb2, ex2 := startRemoteSandboxForTest(t, ctx, driverBin)
	bStore2 := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		Executor:        ex2,
		ShadowRootDir:   shadowDir,
		PrivateStoreDir: privDir,
		EventSink:       sink,
		FenceValidator:  &workspace.StoreFenceValidator{Store: ds, Now: func() time.Time { return curTime }},
	})
	bStore2.SetPersistSnapshots(true)
	t.Cleanup(func() { _ = bStore2.Close(context.Background()) })

	rehydMH, err := bStore2.Rehydrate(ctx, workspace.RehydrateReq{
		WorkspaceID: mh.WorkspaceID,
		EnvID:       sb2.SandboxID,
		SnapshotID:  snap.SnapshotID,
		Executor:    ex2,
		Policy:      policy,
		Fence:       fence,
	})
	if err != nil {
		t.Fatalf("Rehydrate with gitlink must fall back to tree-only without wedging wake: %v", err)
	}
	if len(rehydMH.Warnings) == 0 || !strings.Contains(rehydMH.Warnings[0], "fell back to tree-only rehydrate") {
		t.Fatalf("expected tree-only fallback warning on MountHandle.Warnings, got %+v", rehydMH.Warnings)
	}
	foundFallbackEv := false
	for _, ev := range sink.Events() {
		if ev.Type == "workspace.rehydrate_history_fallback" {
			foundFallbackEv = true
		}
	}
	if !foundFallbackEv {
		t.Fatalf("expected C6 workspace.rehydrate_history_fallback event, got %+v", sink.Events())
	}
	kept := execRemoteStdout(t, ctx, ex2, `cat src/kept.txt`)
	if kept != "kept file\n" {
		t.Fatalf("fallback rehydrate missing src/kept.txt, got %q", kept)
	}
}

// TestGitBundleStorePrunesHistoryBundlesToLatestTwo pins Bug B:
// taking N=5 consecutive snapshots retains history bundles (yoke-snap-*.bundle) and
// refs/yoke/snap-head/* for ONLY the latest 2 snapshots, bounding host disk usage while
// keeping both latest history rehydrate and older tree-only snapshot verification intact.
func TestGitBundleStorePrunesHistoryBundlesToLatestTwo(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	driverBin := buildFakeDriverBinaryForWorkspace(t)
	localRepo := initLiveProofRepo(t)

	ds, err := store.OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	curTime := time.Now().UTC()
	nowFn := func() time.Time { return curTime }
	lease, err := ds.AcquireSessionLease("remote:bugB", "worker-1", "headless", 10*time.Minute, curTime)
	if err != nil {
		t.Fatalf("AcquireSessionLease: %v", err)
	}
	fence := workspace.LeaseFence{SessionKey: lease.SessionKey, HolderID: lease.HolderID, FenceToken: lease.FenceToken}

	privDir := t.TempDir()
	shadowDir := t.TempDir()

	prov1, sb1, ex1 := startRemoteSandboxForTest(t, ctx, driverBin)
	bStore := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		Executor:        ex1,
		ShadowRootDir:   shadowDir,
		PrivateStoreDir: privDir,
		FenceValidator:  &workspace.StoreFenceValidator{Store: ds, Now: nowFn},
		Now:             nowFn,
	})
	bStore.SetPersistSnapshots(true)
	t.Cleanup(func() { _ = bStore.Close(context.Background()) })

	policy := workspace.PathPolicy{RWPaths: []string{"**"}}
	mh, err := bStore.Materialize(ctx, workspace.MaterializeReq{
		WorkspaceID: "ws_bugB_prune",
		EnvID:       sb1.SandboxID,
		RepoPath:    localRepo,
		Policy:      policy,
		Fence:       fence,
	})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}

	mustExecRemote(t, ctx, ex1, `
git config user.name "agent"
git config user.email "agent@example.invalid"
git checkout -b work/prune-test
`)

	var snapIDs []string
	for i := 1; i <= 5; i++ {
		curTime = curTime.Add(time.Second)
		mustExecRemote(t, ctx, ex1, fmt.Sprintf(`
printf 'turn %d\n' > src/turn_%d.txt
git add src/turn_%d.txt
git commit -q -m "commit turn %d"
`, i, i, i, i))
		snap, serr := bStore.Snapshot(ctx, workspace.SnapshotReq{
			WorkspaceID: mh.WorkspaceID,
			Fence:       fence,
		})
		if serr != nil {
			t.Fatalf("Snapshot(%d): %v", i, serr)
		}
		snapIDs = append(snapIDs, snap.SnapshotID)
	}

	// Count yoke-snap-*.bundle files in mh.PrivateGitDir -> MUST be exactly 2 (latest 2 snapshots!).
	bundles, err := filepath.Glob(filepath.Join(mh.PrivateGitDir, "yoke-snap-*.bundle"))
	if err != nil {
		t.Fatalf("glob bundles: %v", err)
	}
	if len(bundles) != 2 {
		t.Fatalf("Bug B: expected at most 2 retained history bundles after 5 turns, got %d: %v", len(bundles), bundles)
	}
	wantKeep := map[string]bool{
		"yoke-snap-" + snapIDs[3] + ".bundle": true,
		"yoke-snap-" + snapIDs[4] + ".bundle": true,
	}
	for _, b := range bundles {
		if !wantKeep[filepath.Base(b)] {
			t.Fatalf("Bug B: unexpected retained bundle %q (expected only latest 2: %v)", filepath.Base(b), wantKeep)
		}
	}

	// Count refs/yoke/snap-head/* in mh.PrivateGitDir -> MUST be exactly 2!
	cmd := exec.Command("git", "for-each-ref", "--format=%(refname)", "refs/yoke/snap-head/")
	cmd.Env = append(os.Environ(), "GIT_DIR="+mh.PrivateGitDir)
	refsOut, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("for-each-ref snap-head: %v (%s)", err, string(refsOut))
	}
	var headRefs []string
	for _, line := range strings.Split(strings.TrimSpace(string(refsOut)), "\n") {
		if l := strings.TrimSpace(line); l != "" {
			headRefs = append(headRefs, l)
		}
	}
	if len(headRefs) != 2 {
		t.Fatalf("Bug B: expected exactly 2 refs/yoke/snap-head/* refs after 5 turns, got %d: %v", len(headRefs), headRefs)
	}

	// Verify older snapshot (snapIDs[0]) still passes VerifySnapshot and latest (snapIDs[4]) rehydrates with full history!
	if err := bStore.VerifySnapshot(ctx, mh.WorkspaceID, snapIDs[0]); err != nil {
		t.Fatalf("VerifySnapshot(oldest snap) after pruning: %v", err)
	}
	_ = prov1.DestroySandbox(ctx, sb1.SandboxID)

	_, sb2, ex2 := startRemoteSandboxForTest(t, ctx, driverBin)
	if _, err := bStore.Rehydrate(ctx, workspace.RehydrateReq{
		WorkspaceID: mh.WorkspaceID,
		EnvID:       sb2.SandboxID,
		SnapshotID:  snapIDs[4],
		Executor:    ex2,
		Policy:      policy,
		Fence:       fence,
	}); err != nil {
		t.Fatalf("Rehydrate(latest snap): %v", err)
	}
	if ref := strings.TrimSpace(execRemoteStdout(t, ctx, ex2, `git symbolic-ref HEAD`)); ref != "refs/heads/work/prune-test" {
		t.Fatalf("expected latest snapshot to preserve branch refs/heads/work/prune-test, got %q", ref)
	}
}

type bundleInterceptExecutor struct {
	executor.WorkspaceExecutor
	interceptRead func(req executor.ReadReq) (executor.ReadResp, error, bool)
}

func (e *bundleInterceptExecutor) Read(ctx context.Context, req executor.ReadReq) (executor.ReadResp, error) {
	if e.interceptRead != nil && strings.HasSuffix(req.Path, ".yoke-snap.bundle") {
		if resp, err, handled := e.interceptRead(req); handled {
			return resp, err
		}
	}
	return e.WorkspaceExecutor.Read(ctx, req)
}

// TestGitBundleStoreRejectsMalformedAndOversizedHistoryBundle pins Bug C:
// host-side untrusted bundle import enforces -c transfer.fsckObjects=true -c fetch.fsckObjects=true,
// MaxBundleBytes size cap, and bounded timeout, cleanly rejecting malformed, corrupt-pack,
// and oversized bundles without crashing or polluting Zone 1's private object store.
func TestGitBundleStoreRejectsMalformedAndOversizedHistoryBundle(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	driverBin := buildFakeDriverBinaryForWorkspace(t)
	localRepo := initLiveProofRepo(t)

	ds, err := store.OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	curTime := time.Now().UTC()
	lease, err := ds.AcquireSessionLease("remote:bugC", "worker-1", "headless", 5*time.Minute, curTime)
	if err != nil {
		t.Fatalf("AcquireSessionLease: %v", err)
	}
	fence := workspace.LeaseFence{SessionKey: lease.SessionKey, HolderID: lease.HolderID, FenceToken: lease.FenceToken}

	assertNoHistoryArtifacts := func(t *testing.T, privGitDir string) {
		t.Helper()
		bundles, _ := filepath.Glob(filepath.Join(privGitDir, "yoke-snap-*.bundle"))
		if len(bundles) != 0 {
			t.Fatalf("expected 0 retained history bundles after rejection, got %v", bundles)
		}
		cmd := exec.Command("git", "for-each-ref", "--format=%(refname)", "refs/yoke/snap-head/")
		cmd.Env = append(os.Environ(), "GIT_DIR="+privGitDir)
		out, _ := cmd.CombinedOutput()
		if strings.TrimSpace(string(out)) != "" {
			t.Fatalf("expected 0 refs/yoke/snap-head/* refs after rejection, got %q", string(out))
		}
	}

	// Subtest 1: Malformed garbage bundle bytes.
	t.Run("malformed_bundle", func(t *testing.T) {
		_, sb, realEx := startRemoteSandboxForTest(t, ctx, driverBin)
		sink := &liveEventSink{}
		wrapped := &bundleInterceptExecutor{
			WorkspaceExecutor: realEx,
			interceptRead: func(_ executor.ReadReq) (executor.ReadResp, error, bool) {
				return executor.ReadResp{Data: []byte("# v2 git bundle\nnot-a-valid-oid HEAD\n\nCORRUPTPACK")}, nil, true
			},
		}
		bStore := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
			Executor:        wrapped,
			ShadowRootDir:   t.TempDir(),
			PrivateStoreDir: t.TempDir(),
			EventSink:       sink,
			FenceValidator:  &workspace.StoreFenceValidator{Store: ds, Now: func() time.Time { return curTime }},
		})
		t.Cleanup(func() { _ = bStore.Close(context.Background()) })

		mh, err := bStore.Materialize(ctx, workspace.MaterializeReq{
			WorkspaceID: "ws_bugC_malformed",
			EnvID:       sb.SandboxID,
			RepoPath:    localRepo,
			Policy:      workspace.PathPolicy{RWPaths: []string{"**"}},
			Fence:       fence,
		})
		if err != nil {
			t.Fatalf("Materialize: %v", err)
		}
		mustExecRemote(t, ctx, realEx, `git config user.name test && git config user.email test@example.com && printf 'new\n' > src/new.txt && git add src/new.txt && git commit -q -m "new commit"`)
		if _, err := bStore.Snapshot(ctx, workspace.SnapshotReq{WorkspaceID: mh.WorkspaceID, Fence: fence}); err != nil {
			t.Fatalf("Snapshot should survive malformed history bundle via tree-only: %v", err)
		}
		assertNoHistoryArtifacts(t, mh.PrivateGitDir)
		rejectedEv := false
		for _, ev := range sink.Events() {
			if ev.Type == "workspace.history_bundle_rejected" {
				rejectedEv = true
			}
		}
		if !rejectedEv {
			t.Fatalf("expected C6 workspace.history_bundle_rejected event, got %+v", sink.Events())
		}
	})

	// Subtest 2: Valid bundle header with corrupted pack payload (caught by fsckObjects=true / index-pack --strict).
	t.Run("corrupt_pack_fsck_rejected", func(t *testing.T) {
		_, sb, realEx := startRemoteSandboxForTest(t, ctx, driverBin)
		sink := &liveEventSink{}
		wrapped := &bundleInterceptExecutor{
			WorkspaceExecutor: realEx,
			interceptRead: func(req executor.ReadReq) (executor.ReadResp, error, bool) {
				realResp, rerr := realEx.Read(ctx, req)
				if rerr != nil {
					return realResp, rerr, true
				}
				corrupted := append([]byte(nil), realResp.Data...)
				if idx := bytes.Index(corrupted, []byte("PACK")); idx >= 0 && idx+16 < len(corrupted) {
					corrupted[idx+12] ^= 0xFF
					corrupted[len(corrupted)-1] ^= 0xFF
				}
				realResp.Data = corrupted
				return realResp, nil, true
			},
		}
		bStore := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
			Executor:        wrapped,
			ShadowRootDir:   t.TempDir(),
			PrivateStoreDir: t.TempDir(),
			EventSink:       sink,
			FenceValidator:  &workspace.StoreFenceValidator{Store: ds, Now: func() time.Time { return curTime }},
		})
		t.Cleanup(func() { _ = bStore.Close(context.Background()) })

		mh, err := bStore.Materialize(ctx, workspace.MaterializeReq{
			WorkspaceID: "ws_bugC_corrupt_pack",
			EnvID:       sb.SandboxID,
			RepoPath:    localRepo,
			Policy:      workspace.PathPolicy{RWPaths: []string{"**"}},
			Fence:       fence,
		})
		if err != nil {
			t.Fatalf("Materialize: %v", err)
		}
		mustExecRemote(t, ctx, realEx, `git config user.name test && git config user.email test@example.com && printf 'new\n' > src/new.txt && git add src/new.txt && git commit -q -m "new commit"`)
		if _, err := bStore.Snapshot(ctx, workspace.SnapshotReq{WorkspaceID: mh.WorkspaceID, Fence: fence}); err != nil {
			t.Fatalf("Snapshot should survive corrupt pack via tree-only: %v", err)
		}
		assertNoHistoryArtifacts(t, mh.PrivateGitDir)
		rejectedEv := false
		for _, ev := range sink.Events() {
			if ev.Type == "workspace.history_bundle_rejected" {
				rejectedEv = true
			}
		}
		if !rejectedEv {
			t.Fatalf("expected C6 workspace.history_bundle_rejected event on corrupt pack")
		}
	})

	// Subtest 3: Oversized history bundle (> MaxBundleBytes / Truncated: true).
	t.Run("oversized_bundle", func(t *testing.T) {
		_, sb, realEx := startRemoteSandboxForTest(t, ctx, driverBin)
		sink := &liveEventSink{}
		wrapped := &bundleInterceptExecutor{
			WorkspaceExecutor: realEx,
			interceptRead: func(req executor.ReadReq) (executor.ReadResp, error, bool) {
				// Return data exceeding MaxBundleBytes with Truncated=true.
				return executor.ReadResp{Data: bytes.Repeat([]byte("A"), int(req.Limit)), Truncated: true}, nil, true
			},
		}
		bStore := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
			Executor:        wrapped,
			ShadowRootDir:   t.TempDir(),
			PrivateStoreDir: t.TempDir(),
			MaxBundleBytes:  1024 * 1024,
			EventSink:       sink,
			FenceValidator:  &workspace.StoreFenceValidator{Store: ds, Now: func() time.Time { return curTime }},
		})
		t.Cleanup(func() { _ = bStore.Close(context.Background()) })

		mh, err := bStore.Materialize(ctx, workspace.MaterializeReq{
			WorkspaceID: "ws_bugC_oversized",
			EnvID:       sb.SandboxID,
			RepoPath:    localRepo,
			Policy:      workspace.PathPolicy{RWPaths: []string{"**"}},
			Fence:       fence,
		})
		if err != nil {
			t.Fatalf("Materialize: %v", err)
		}
		mustExecRemote(t, ctx, realEx, `git config user.name test && git config user.email test@example.com && printf 'new\n' > src/new.txt && git add src/new.txt && git commit -q -m "new commit"`)
		if _, err := bStore.Snapshot(ctx, workspace.SnapshotReq{WorkspaceID: mh.WorkspaceID, Fence: fence}); err != nil {
			t.Fatalf("Snapshot should survive oversized history bundle via tree-only: %v", err)
		}
		assertNoHistoryArtifacts(t, mh.PrivateGitDir)
		rejectedEv := false
		for _, ev := range sink.Events() {
			if ev.Type == "workspace.history_bundle_rejected" {
				rejectedEv = true
			}
		}
		if !rejectedEv {
			t.Fatalf("expected C6 workspace.history_bundle_rejected event on oversized bundle")
		}
	})
}

// TestGitBundleStoreH1_ConcurrentCaptureAndGCSerialized pins H1:
// concurrent Snapshot captures + pruneOldRemoteGitHistory (git gc --prune=now) on the
// same workspace are serialized by the per-workspace mutex so gc never drops unpinned
// objects from an in-flight capture and every snapshot passes VerifySnapshot under -race.
func TestGitBundleStoreH1_ConcurrentCaptureAndGCSerialized(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	driverBin := buildFakeDriverBinaryForWorkspace(t)
	localRepo := initLiveProofRepo(t)

	ds, err := store.OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	var timeMu sync.Mutex
	curTime := time.Now().UTC()
	nowFn := func() time.Time {
		timeMu.Lock()
		defer timeMu.Unlock()
		curTime = curTime.Add(10 * time.Millisecond)
		return curTime
	}
	lease, err := ds.AcquireSessionLease("remote:h1", "worker-1", "headless", 5*time.Minute, nowFn())
	if err != nil {
		t.Fatalf("AcquireSessionLease: %v", err)
	}
	fence := workspace.LeaseFence{SessionKey: lease.SessionKey, HolderID: lease.HolderID, FenceToken: lease.FenceToken}

	_, sb, ex := startRemoteSandboxForTest(t, ctx, driverBin)
	bStore := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		Executor:        ex,
		ShadowRootDir:   t.TempDir(),
		PrivateStoreDir: t.TempDir(),
		FenceValidator:  &workspace.StoreFenceValidator{Store: ds, Now: nowFn},
		Now:             nowFn,
	})
	bStore.SetPersistSnapshots(true)
	t.Cleanup(func() { _ = bStore.Close(context.Background()) })

	mh, err := bStore.Materialize(ctx, workspace.MaterializeReq{
		WorkspaceID: "ws_h1_concurrent",
		EnvID:       sb.SandboxID,
		RepoPath:    localRepo,
		Policy:      workspace.PathPolicy{RWPaths: []string{"**"}},
		Fence:       fence,
	})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}

	mustExecRemote(t, ctx, ex, `
git config user.name "agent"
git config user.email "agent@example.invalid"
printf 'concurrent payload\n' > src/concurrent.txt
git add src/concurrent.txt
git commit -q -m "concurrent base"
`)

	const workers = 6
	startCh := make(chan struct{})
	var wg sync.WaitGroup
	snapIDs := make([]string, workers)
	errs := make([]error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-startCh
			s, serr := bStore.Snapshot(ctx, workspace.SnapshotReq{
				WorkspaceID: mh.WorkspaceID,
				Fence:       fence,
			})
			snapIDs[idx] = s.SnapshotID
			errs[idx] = serr
		}(i)
	}
	close(startCh)
	wg.Wait()

	for i := 0; i < workers; i++ {
		if errs[i] != nil {
			t.Fatalf("H1: concurrent Snapshot[%d] failed: %v", i, errs[i])
		}
		if err := bStore.VerifySnapshot(ctx, mh.WorkspaceID, snapIDs[i]); err != nil {
			t.Fatalf("H1: VerifySnapshot[%d](%s) failed after concurrent gc: %v", i, snapIDs[i], err)
		}
	}

	bundles, _ := filepath.Glob(filepath.Join(mh.PrivateGitDir, "yoke-snap-*.bundle"))
	if len(bundles) > 2 {
		t.Fatalf("H1: expected <= 2 history bundles after concurrent captures, got %d: %v", len(bundles), bundles)
	}
}

// TestGitWorktreeStoreConcurrentMaterializeSameRepo pins the per-repo worktree mutex:
// concurrent Materialize + Cleanup calls targeting the same source repo must never fail
// with git's ".git/worktrees/<other>/commondir" race.
func TestGitWorktreeStoreConcurrentMaterializeSameRepo(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	localRepo := initLiveProofRepo(t)
	wsStore := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		RootDir:                 filepath.Join(t.TempDir(), "worktrees"),
		PrivateStoreDir:         filepath.Join(t.TempDir(), "private"),
		AllowUnfencedForTesting: true,
	})
	t.Cleanup(func() { _ = wsStore.Close(context.Background()) })

	policy := workspace.PathPolicy{RWPaths: []string{"**"}}
	const workers = 16
	startCh := make(chan struct{})
	var wg sync.WaitGroup
	errs := make([]error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-startCh
			wsID := fmt.Sprintf("ws_conc_%d", idx)
			if _, err := wsStore.Materialize(ctx, workspace.MaterializeReq{
				WorkspaceID: wsID,
				RepoPath:    localRepo,
				Policy:      policy,
			}); err != nil {
				errs[idx] = fmt.Errorf("materialize %s: %w", wsID, err)
				return
			}
			if err := wsStore.Cleanup(ctx, wsID); err != nil {
				errs[idx] = fmt.Errorf("cleanup %s: %w", wsID, err)
			}
		}(i)
	}
	close(startCh)
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("worker %d failed: %v", i, err)
		}
	}
}
