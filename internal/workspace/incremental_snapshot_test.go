package workspace_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tchoi2/tawl/internal/adapter"
	"github.com/tchoi2/tawl/internal/executor"
	"github.com/tchoi2/tawl/internal/sandbox/remote"
	"github.com/tchoi2/tawl/internal/store"
	"github.com/tchoi2/tawl/internal/workspace"
	"github.com/tchoi2/tawl/pkg/sandboxdriver"
)

type countingManifestExecutor struct {
	*executor.RemoteExecutor

	mu                      sync.Mutex
	manifestCalls           int
	downloadCalls           int
	downloadFileBytes       int64
	downloadReqPaths        [][]string
	readBundleCalls         int
	readBundleBytes         int64
	bundleCreateCmds        []string
	failThinBundleCmdOnce   bool
	failThinBundleTriggered bool
}

func (c *countingManifestExecutor) resetCounts() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.manifestCalls = 0
	c.downloadCalls = 0
	c.downloadFileBytes = 0
	c.downloadReqPaths = nil
	c.readBundleCalls = 0
	c.readBundleBytes = 0
	c.bundleCreateCmds = nil
}

func (c *countingManifestExecutor) Manifest(ctx context.Context, req executor.ManifestReq) (executor.ManifestResp, error) {
	c.mu.Lock()
	c.manifestCalls++
	c.mu.Unlock()
	return c.RemoteExecutor.Manifest(ctx, req)
}

func (c *countingManifestExecutor) Exec(ctx context.Context, req executor.ExecReq) (executor.ExecResp, error) {
	joined := strings.Join(req.Argv, " ")
	if strings.Contains(joined, "bundle create") {
		c.mu.Lock()
		c.bundleCreateCmds = append(c.bundleCreateCmds, joined)
		shouldFailThin := c.failThinBundleCmdOnce && !c.failThinBundleTriggered && strings.Contains(joined, " --not ")
		if shouldFailThin {
			c.failThinBundleTriggered = true
		}
		c.mu.Unlock()
		if shouldFailThin {
			// Inject a thin bundle failure so the host must cleanly fall back to a full bundle.
			return executor.ExecResp{
				ExitCode: 128,
				Stderr:   "fatal: simulated thin bundle prerequisite failure",
			}, nil
		}
	}
	return c.RemoteExecutor.Exec(ctx, req)
}

func (c *countingManifestExecutor) Read(ctx context.Context, req executor.ReadReq) (executor.ReadResp, error) {
	resp, err := c.RemoteExecutor.Read(ctx, req)
	if err == nil && strings.Contains(req.Path, ".tawl-snap.bundle") {
		c.mu.Lock()
		c.readBundleCalls++
		c.readBundleBytes += int64(len(resp.Data))
		c.mu.Unlock()
	}
	return resp, err
}

func (c *countingManifestExecutor) Download(ctx context.Context, req executor.DownloadReq) (executor.DownloadResp, error) {
	resp, err := c.RemoteExecutor.Download(ctx, req)
	c.mu.Lock()
	c.downloadCalls++
	pathsCopy := slices.Clone(req.Paths)
	c.downloadReqPaths = append(c.downloadReqPaths, pathsCopy)
	for _, ent := range resp.Entries {
		c.downloadFileBytes += int64(len(ent.Data))
	}
	c.mu.Unlock()
	return resp, err
}

func newTestFence(t *testing.T, sessionKey string) (*store.DaemonStore, workspace.LeaseFence, func() time.Time) {
	t.Helper()
	ds, err := store.OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })
	now := time.Now().UTC().Truncate(time.Second)
	lease, err := ds.AcquireSessionLease(sessionKey, "worker-1", "headless", 5*time.Minute, now)
	if err != nil {
		t.Fatalf("AcquireSessionLease: %v", err)
	}
	return ds, workspace.LeaseFence{
		SessionKey: lease.SessionKey,
		HolderID:   lease.HolderID,
		FenceToken: lease.FenceToken,
	}, func() time.Time { return now }
}

func TestGitBundleStore_IncrementalManifestAndThinHistory_SHA1AndSHA256(t *testing.T) {
	driverBin := buildFakeDriverBinaryForWorkspace(t)

	for _, format := range []string{workspace.ObjectFormatSHA1, workspace.ObjectFormatSHA256} {
		t.Run(format, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
			defer cancel()

			localRepo := initRepoWithObjectFormat(t, format)
			ds, fence, nowFn := newTestFence(t, "remote:incr:"+format)
			privDir := t.TempDir()
			shadowDir := t.TempDir()

			prov, sb, rawEx := startRemoteSandboxForTest(t, ctx, driverBin)
			if !prov.SupportsManifest() || !rawEx.SupportsManifest() {
				t.Fatalf("expected fake driver to advertise Capabilities.Manifest=true")
			}
			cex := &countingManifestExecutor{RemoteExecutor: rawEx}

			bStore := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
				Executor:        cex,
				ShadowRootDir:   shadowDir,
				PrivateStoreDir: privDir,
				FenceValidator:  &workspace.StoreFenceValidator{Store: ds, Now: nowFn},
			})
			bStore.SetPersistSnapshots(true)
			t.Cleanup(func() { _ = bStore.Close(context.Background()) })

			pol := workspace.PathPolicy{RWPaths: []string{"src/**", "README.md"}}
			mh, err := bStore.Materialize(ctx, workspace.MaterializeReq{
				WorkspaceID: "ws_incr_" + format,
				EnvID:       sb.SandboxID,
				RepoPath:    localRepo,
				Policy:      pol,
				Fence:       fence,
			})
			if err != nil {
				t.Fatalf("Materialize(%s): %v", format, err)
			}
			if mh.ObjectFormat != format {
				t.Fatalf("ObjectFormat = %q, want %q", mh.ObjectFormat, format)
			}

			// 1. Unchanged !ls: 1 fs.manifest, 0 fs.download calls, 0 file bytes, 0 history bundle bytes!
			cex.resetCounts()
			mustExecRemote(t, ctx, cex, "ls -la >/dev/null")
			snap1, err := bStore.Snapshot(ctx, workspace.SnapshotReq{
				WorkspaceID: mh.WorkspaceID,
				Fence:       fence,
			})
			if err != nil {
				t.Fatalf("Snapshot(unchanged): %v", err)
			}
			if err := bStore.VerifySnapshot(ctx, mh.WorkspaceID, snap1.SnapshotID); err != nil {
				t.Fatalf("VerifySnapshot(snap1): %v", err)
			}
			cex.mu.Lock()
			if cex.manifestCalls != 1 {
				t.Fatalf("unchanged snapshot manifestCalls = %d, want 1", cex.manifestCalls)
			}
			if cex.downloadCalls != 0 || cex.downloadFileBytes != 0 {
				t.Fatalf("unchanged snapshot downloaded %d calls / %d bytes, want 0/0", cex.downloadCalls, cex.downloadFileBytes)
			}
			if cex.readBundleCalls != 0 || cex.readBundleBytes != 0 {
				t.Fatalf("unchanged snapshot transferred history bundle (%d calls / %d bytes), want 0/0", cex.readBundleCalls, cex.readBundleBytes)
			}
			cex.mu.Unlock()

			// 2. Edit exactly 1 file: selective fs.download fetches ONLY src/app.go, 0 history bundle bytes!
			cex.resetCounts()
			mustExecRemote(t, ctx, cex, `printf 'package app\n\nfunc Version() string { return "edited-%s" }\n' "`+format+`" > src/app.go`)
			snap2, err := bStore.Snapshot(ctx, workspace.SnapshotReq{
				WorkspaceID: mh.WorkspaceID,
				Fence:       fence,
			})
			if err != nil {
				t.Fatalf("Snapshot(1-file edit): %v", err)
			}
			if err := bStore.VerifySnapshot(ctx, mh.WorkspaceID, snap2.SnapshotID); err != nil {
				t.Fatalf("VerifySnapshot(snap2): %v", err)
			}
			cex.mu.Lock()
			if cex.manifestCalls != 1 {
				t.Fatalf("1-file edit manifestCalls = %d, want 1", cex.manifestCalls)
			}
			if cex.downloadCalls != 1 {
				t.Fatalf("1-file edit downloadCalls = %d, want 1", cex.downloadCalls)
			}
			if len(cex.downloadReqPaths) != 1 || !slices.Equal(cex.downloadReqPaths[0], []string{"src/app.go"}) {
				t.Fatalf("1-file edit download paths = %v, want [[src/app.go]]", cex.downloadReqPaths)
			}
			if cex.readBundleCalls != 0 {
				t.Fatalf("1-file edit (no commit) readBundleCalls = %d, want 0", cex.readBundleCalls)
			}
			cex.mu.Unlock()

			diff2, err := bStore.Diff(ctx, workspace.DiffReq{
				WorkspaceID:         mh.WorkspaceID,
				CandidateSnapshotID: snap2.SnapshotID,
				Policy:              pol,
				Fence:               fence,
			})
			if err != nil {
				t.Fatalf("Diff(snap2): %v", err)
			}
			if len(diff2.Changes) != 1 || diff2.Changes[0].Path != "src/app.go" {
				t.Fatalf("Diff(snap2) changes = %+v, want single edit to src/app.go", diff2.Changes)
			}

			// 3. Make 1 new commit in sandbox: thin --not bundle used, rehydrate preserves commit + branch!
			cex.resetCounts()
			mustExecRemote(t, ctx, cex, `
git config user.name "agent"
git config user.email "agent@example.invalid"
git checkout -b feat/thin
git add src/app.go
git commit -q -m "thin history commit"
printf 'untracked\n' > src/extra.txt
`)
			wantHeadOID := strings.TrimSpace(execRemoteStdout(t, ctx, cex, `git rev-parse HEAD`))
			snap3, err := bStore.Snapshot(ctx, workspace.SnapshotReq{
				WorkspaceID: mh.WorkspaceID,
				Fence:       fence,
			})
			if err != nil {
				t.Fatalf("Snapshot(new commit): %v", err)
			}
			if err := bStore.VerifySnapshot(ctx, mh.WorkspaceID, snap3.SnapshotID); err != nil {
				t.Fatalf("VerifySnapshot(snap3): %v", err)
			}
			cex.mu.Lock()
			if cex.readBundleCalls != 1 || cex.readBundleBytes == 0 {
				t.Fatalf("new commit readBundleCalls=%d bytes=%d, want 1 and >0", cex.readBundleCalls, cex.readBundleBytes)
			}
			usedNot := false
			for _, cmd := range cex.bundleCreateCmds {
				if strings.Contains(cmd, " --not ") {
					usedNot = true
				}
			}
			if !usedNot {
				t.Fatalf("expected thin bundle create with --not, got commands: %v", cex.bundleCreateCmds)
			}
			// Only src/extra.txt (plus the small mutated .git/ refs/HEAD/config metadata)
			// should have been downloaded; src/app.go, README.md, and src/run.sh are already in the blob index!
			if cex.downloadCalls != 1 || len(cex.downloadReqPaths) != 1 {
				t.Fatalf("new commit download calls=%d paths=%v, want 1 selective call", cex.downloadCalls, cex.downloadReqPaths)
			}
			var gotNonGit []string
			for _, p := range cex.downloadReqPaths[0] {
				if !strings.HasPrefix(p, ".git/") {
					gotNonGit = append(gotNonGit, p)
				}
			}
			if !slices.Equal(gotNonGit, []string{"src/extra.txt"}) {
				t.Fatalf("new commit non-.git download paths = %v (all=%v), want [src/extra.txt]", gotNonGit, cex.downloadReqPaths[0])
			}
			cex.mu.Unlock()

			// Rehydrate into Sandbox 2 and confirm commit + branch + untracked file survived.
			_, sb2, ex2 := startRemoteSandboxForTest(t, ctx, driverBin)
			bStore2 := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
				Executor:        ex2,
				ShadowRootDir:   shadowDir,
				PrivateStoreDir: privDir,
				FenceValidator:  &workspace.StoreFenceValidator{Store: ds, Now: nowFn},
			})
			bStore2.SetPersistSnapshots(true)
			t.Cleanup(func() { _ = bStore2.Close(context.Background()) })

			if _, err := bStore2.Rehydrate(ctx, workspace.RehydrateReq{
				WorkspaceID: mh.WorkspaceID,
				EnvID:       sb2.SandboxID,
				SnapshotID:  snap3.SnapshotID,
				Executor:    ex2,
				Policy:      pol,
				Fence:       fence,
			}); err != nil {
				t.Fatalf("Rehydrate(%s): %v", format, err)
			}
			gotHeadOID := strings.TrimSpace(execRemoteStdout(t, ctx, ex2, `git rev-parse HEAD`))
			if gotHeadOID != wantHeadOID {
				t.Fatalf("rehydrated HEAD = %q, want %q", gotHeadOID, wantHeadOID)
			}
			gotBranch := strings.TrimSpace(execRemoteStdout(t, ctx, ex2, `git symbolic-ref HEAD`))
			if gotBranch != "refs/heads/feat/thin" {
				t.Fatalf("rehydrated branch = %q, want refs/heads/feat/thin", gotBranch)
			}
			statusOut := execRemoteStdout(t, ctx, ex2, `git status --porcelain -uall`)
			if !strings.Contains(statusOut, "?? src/extra.txt") {
				t.Fatalf("rehydrated status missing untracked src/extra.txt:\n%s", statusOut)
			}

			// 4. Tamper .git/hooks/pre-commit in Sandbox 2: fs.manifest MUST detect the .git/ mutation!
			mustExecRemote(t, ctx, ex2, `mkdir -p .git/hooks && printf '#!/bin/sh\necho pwned\n' > .git/hooks/pre-commit && chmod +x .git/hooks/pre-commit`)
			snapTamper, err := bStore2.Snapshot(ctx, workspace.SnapshotReq{
				WorkspaceID: mh.WorkspaceID,
				Fence:       fence,
			})
			if err != nil {
				t.Fatalf("Snapshot(git tamper): %v", err)
			}
			_, promoteErr := bStore2.ExportGit(ctx, workspace.ExportGitReq{
				WorkspaceID:         mh.WorkspaceID,
				CandidateSnapshotID: snapTamper.SnapshotID,
				TargetRef:           "tawl/tamper-" + format,
				Policy:              pol,
				Fence:               fence,
			})
			if !errors.Is(promoteErr, workspace.ErrPromotionRejected) {
				t.Fatalf("expected ErrPromotionRejected for .git/hooks tamper under fs.manifest, got: %v", promoteErr)
			}
		})
	}
}

func TestGitBundleStore_LegacyDriverWithoutManifestCapabilityFallsBackCleanly(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	driverBin := buildFakeDriverBinaryForWorkspace(t)
	localRepo := initRepoWithObjectFormat(t, workspace.ObjectFormatSHA256)
	ds, fence, nowFn := newTestFence(t, "remote:legacy-no-manifest")

	prov, err := remote.NewProvider(remote.Config{
		DriverBin:                     driverBin,
		DriverArgs:                    []string{"--isolation", "I3,I4", "--disable-manifest"},
		MinIsolation:                  "I4",
		KeepaliveInterval:             100 * time.Millisecond,
		AllowShortKeepaliveForTesting: true,
	})
	if err != nil {
		t.Fatalf("remote.NewProvider(--disable-manifest): %v", err)
	}
	t.Cleanup(func() { _ = prov.Close() })
	if prov.SupportsManifest() {
		t.Fatalf("expected SupportsManifest=false with --disable-manifest")
	}

	sb, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I4"})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	rawEx, err := prov.Executor(sb.SandboxID)
	if err != nil {
		t.Fatalf("Executor: %v", err)
	}
	cex := &countingManifestExecutor{RemoteExecutor: rawEx}

	bStore := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		Executor:        cex,
		ShadowRootDir:   t.TempDir(),
		PrivateStoreDir: t.TempDir(),
		FenceValidator:  &workspace.StoreFenceValidator{Store: ds, Now: nowFn},
	})
	t.Cleanup(func() { _ = bStore.Close(context.Background()) })

	mh, err := bStore.Materialize(ctx, workspace.MaterializeReq{
		WorkspaceID: "ws_legacy",
		EnvID:       sb.SandboxID,
		RepoPath:    localRepo,
		Policy:      workspace.PathPolicy{RWPaths: []string{"src/**"}},
		Fence:       fence,
	})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}

	cex.resetCounts()
	mustExecRemote(t, ctx, cex, `printf 'package app\nfunc Legacy() {}\n' > src/legacy.go`)
	snap, err := bStore.Snapshot(ctx, workspace.SnapshotReq{
		WorkspaceID: mh.WorkspaceID,
		Fence:       fence,
	})
	if err != nil {
		t.Fatalf("Snapshot(legacy driver): %v", err)
	}
	cex.mu.Lock()
	if cex.manifestCalls != 0 {
		t.Fatalf("legacy driver should not invoke Manifest, got %d calls", cex.manifestCalls)
	}
	if cex.downloadCalls == 0 {
		t.Fatalf("legacy driver must fall back to full Download")
	}
	cex.mu.Unlock()

	diff, err := bStore.Diff(ctx, workspace.DiffReq{
		WorkspaceID:         mh.WorkspaceID,
		CandidateSnapshotID: snap.SnapshotID,
		Policy:              workspace.PathPolicy{RWPaths: []string{"src/**"}},
		Fence:               fence,
	})
	if err != nil {
		t.Fatalf("Diff: %v", err)
	}
	if len(diff.Changes) != 1 || diff.Changes[0].Path != "src/legacy.go" {
		t.Fatalf("Diff changes = %+v, want [src/legacy.go]", diff.Changes)
	}
}

func TestGitBundleStore_MissingBlobInPrivateStoreTriggersSelectiveRedownload(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	driverBin := buildFakeDriverBinaryForWorkspace(t)
	localRepo := initRepoWithObjectFormat(t, workspace.ObjectFormatSHA256)
	ds, fence, nowFn := newTestFence(t, "remote:missing-blob")
	privDir := t.TempDir()

	_, sb, rawEx := startRemoteSandboxForTest(t, ctx, driverBin)
	cex := &countingManifestExecutor{RemoteExecutor: rawEx}

	bStore := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		Executor:        cex,
		ShadowRootDir:   t.TempDir(),
		PrivateStoreDir: privDir,
		FenceValidator:  &workspace.StoreFenceValidator{Store: ds, Now: nowFn},
	})
	t.Cleanup(func() { _ = bStore.Close(context.Background()) })

	mh, err := bStore.Materialize(ctx, workspace.MaterializeReq{
		WorkspaceID: "ws_missing_blob",
		EnvID:       sb.SandboxID,
		RepoPath:    localRepo,
		Policy:      workspace.PathPolicy{RWPaths: []string{"src/**"}},
		Fence:       fence,
	})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}

	// Write a new file and snapshot it so it enters the blob index as a loose blob in privateGitDir.
	mustExecRemote(t, ctx, cex, `printf 'unique-blob-for-deletion-test\n' > src/vanish.txt`)
	snap1, err := bStore.Snapshot(ctx, workspace.SnapshotReq{
		WorkspaceID: mh.WorkspaceID,
		Fence:       fence,
	})
	if err != nil {
		t.Fatalf("Snapshot(1): %v", err)
	}
	if err := bStore.VerifySnapshot(ctx, mh.WorkspaceID, snap1.SnapshotID); err != nil {
		t.Fatalf("VerifySnapshot(1): %v", err)
	}

	// Delete the loose blob for src/vanish.txt from ws.privateGitDir while keeping the blob index!
	matches, err := filepath.Glob(filepath.Join(privDir, mh.WorkspaceID+"-*"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("glob privateGitDir for %s: matches=%v err=%v", mh.WorkspaceID, matches, err)
	}
	privGitDir := matches[0]
	blobOID := strings.TrimSpace(runGitLive(t, localRepo, "--git-dir="+privGitDir, "rev-parse", snap1.TreeOID+":src/vanish.txt"))
	loosePath := filepath.Join(privGitDir, "objects", blobOID[:2], blobOID[2:])
	if err := os.Chmod(loosePath, 0o600); err != nil {
		t.Fatalf("chmod loose blob %s: %v", loosePath, err)
	}
	if err := os.Remove(loosePath); err != nil {
		t.Fatalf("remove loose blob %s: %v", loosePath, err)
	}

	// Next snapshot must notice cat-file --batch-check miss and selectively re-download ONLY src/vanish.txt!
	cex.resetCounts()
	snap2, err := bStore.Snapshot(ctx, workspace.SnapshotReq{
		WorkspaceID: mh.WorkspaceID,
		Fence:       fence,
	})
	if err != nil {
		t.Fatalf("Snapshot(2 after blob loss): %v", err)
	}
	if err := bStore.VerifySnapshot(ctx, mh.WorkspaceID, snap2.SnapshotID); err != nil {
		t.Fatalf("VerifySnapshot(2): %v", err)
	}
	cex.mu.Lock()
	if cex.downloadCalls != 1 || len(cex.downloadReqPaths) != 1 || !slices.Equal(cex.downloadReqPaths[0], []string{"src/vanish.txt"}) {
		t.Fatalf("expected selective re-download of only [src/vanish.txt], got calls=%d paths=%v", cex.downloadCalls, cex.downloadReqPaths)
	}
	cex.mu.Unlock()
}

func TestGitBundleStore_ThinBundlePrerequisiteFailureFallsBackToFullBundle(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	driverBin := buildFakeDriverBinaryForWorkspace(t)
	localRepo := initRepoWithObjectFormat(t, workspace.ObjectFormatSHA256)
	ds, fence, nowFn := newTestFence(t, "remote:thin-fallback")

	_, sb, rawEx := startRemoteSandboxForTest(t, ctx, driverBin)
	cex := &countingManifestExecutor{
		RemoteExecutor:        rawEx,
		failThinBundleCmdOnce: true,
	}

	bStore := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		Executor:        cex,
		ShadowRootDir:   t.TempDir(),
		PrivateStoreDir: t.TempDir(),
		FenceValidator:  &workspace.StoreFenceValidator{Store: ds, Now: nowFn},
	})
	bStore.SetPersistSnapshots(true)
	t.Cleanup(func() { _ = bStore.Close(context.Background()) })

	mh, err := bStore.Materialize(ctx, workspace.MaterializeReq{
		WorkspaceID: "ws_thin_fallback",
		EnvID:       sb.SandboxID,
		RepoPath:    localRepo,
		Policy:      workspace.PathPolicy{RWPaths: []string{"src/**"}},
		Fence:       fence,
	})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}

	mustExecRemote(t, ctx, cex, `
git config user.name "agent"
git config user.email "agent@example.invalid"
printf 'fallback commit\n' > src/fb.txt
git add src/fb.txt
git commit -q -m "commit requiring full fallback"
`)
	cex.resetCounts()
	snap, err := bStore.Snapshot(ctx, workspace.SnapshotReq{
		WorkspaceID: mh.WorkspaceID,
		Fence:       fence,
	})
	if err != nil {
		t.Fatalf("Snapshot should fall back to full bundle and succeed, got: %v", err)
	}
	if err := bStore.VerifySnapshot(ctx, mh.WorkspaceID, snap.SnapshotID); err != nil {
		t.Fatalf("VerifySnapshot: %v", err)
	}
	cex.mu.Lock()
	if !cex.failThinBundleTriggered {
		t.Fatalf("expected thin --not bundle command to be attempted and fail once")
	}
	if len(cex.bundleCreateCmds) < 2 {
		t.Fatalf("expected >=2 bundle create attempts (thin then full fallback), got %v", cex.bundleCreateCmds)
	}
	if strings.Contains(cex.bundleCreateCmds[len(cex.bundleCreateCmds)-1], " --not ") {
		t.Fatalf("expected final fallback bundle create without --not, got %q", cex.bundleCreateCmds[len(cex.bundleCreateCmds)-1])
	}
	cex.mu.Unlock()
}

func TestGitBundleStore_PerWorkspaceBlobIndexIsolation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	driverBin := buildFakeDriverBinaryForWorkspace(t)
	localRepo := initRepoWithObjectFormat(t, workspace.ObjectFormatSHA256)
	ds, fence, nowFn := newTestFence(t, "remote:ws-isolation")
	privDir := t.TempDir()
	shadowDir := t.TempDir()

	_, sbA, rawExA := startRemoteSandboxForTest(t, ctx, driverBin)
	_, sbB, rawExB := startRemoteSandboxForTest(t, ctx, driverBin)
	cexA := &countingManifestExecutor{RemoteExecutor: rawExA}
	cexB := &countingManifestExecutor{RemoteExecutor: rawExB}

	bStore := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ExecutorFactory: func(_ context.Context, _, envID string) (executor.WorkspaceExecutor, error) {
			switch envID {
			case sbA.SandboxID:
				return cexA, nil
			case sbB.SandboxID:
				return cexB, nil
			default:
				return nil, errors.New("unknown env " + envID)
			}
		},
		ShadowRootDir:   shadowDir,
		PrivateStoreDir: privDir,
		FenceValidator:  &workspace.StoreFenceValidator{Store: ds, Now: nowFn},
	})
	t.Cleanup(func() { _ = bStore.Close(context.Background()) })

	pol := workspace.PathPolicy{RWPaths: []string{"src/**"}}
	if _, err := bStore.Materialize(ctx, workspace.MaterializeReq{
		WorkspaceID: "ws_iso_A",
		EnvID:       sbA.SandboxID,
		RepoPath:    localRepo,
		Policy:      pol,
		Fence:       fence,
	}); err != nil {
		t.Fatalf("Materialize A: %v", err)
	}
	if _, err := bStore.Materialize(ctx, workspace.MaterializeReq{
		WorkspaceID: "ws_iso_B",
		EnvID:       sbB.SandboxID,
		RepoPath:    localRepo,
		Policy:      pol,
		Fence:       fence,
	}); err != nil {
		t.Fatalf("Materialize B: %v", err)
	}

	// Workspace A writes secret-shared-content and snapshots it into ws_iso_A's index & privateGitDir.
	mustExecRemote(t, ctx, cexA, `printf 'shared-content-between-workspaces-12345\n' > src/shared.txt`)
	if _, err := bStore.Snapshot(ctx, workspace.SnapshotReq{
		WorkspaceID: "ws_iso_A",
		Fence:       fence,
	}); err != nil {
		t.Fatalf("Snapshot A: %v", err)
	}

	// Workspace B independently writes the exact same bytes. Workspace B MUST NOT alias
	// Workspace A's blob index — it MUST download and host-hash src/shared.txt itself!
	cexB.resetCounts()
	mustExecRemote(t, ctx, cexB, `printf 'shared-content-between-workspaces-12345\n' > src/shared.txt`)
	snapB, err := bStore.Snapshot(ctx, workspace.SnapshotReq{
		WorkspaceID: "ws_iso_B",
		Fence:       fence,
	})
	if err != nil {
		t.Fatalf("Snapshot B: %v", err)
	}
	if err := bStore.VerifySnapshot(ctx, "ws_iso_B", snapB.SnapshotID); err != nil {
		t.Fatalf("VerifySnapshot B: %v", err)
	}
	cexB.mu.Lock()
	if cexB.downloadCalls != 1 || len(cexB.downloadReqPaths) != 1 || !slices.Equal(cexB.downloadReqPaths[0], []string{"src/shared.txt"}) {
		t.Fatalf("Workspace B must independently download src/shared.txt (no cross-workspace aliasing), got calls=%d paths=%v",
			cexB.downloadCalls, cexB.downloadReqPaths)
	}
	cexB.mu.Unlock()
}

type spoofThinAsFullBundleExecutor struct {
	*executor.RemoteExecutor
	spoofBundle []byte
}

func (s *spoofThinAsFullBundleExecutor) Exec(ctx context.Context, req executor.ExecReq) (executor.ExecResp, error) {
	joined := strings.Join(req.Argv, " ")
	if strings.Contains(joined, "bundle create") && strings.Contains(joined, " --not ") {
		// Force the host onto the non-thin (full) fallback path.
		return executor.ExecResp{ExitCode: 128, Stderr: "simulated thin failure"}, nil
	}
	return s.RemoteExecutor.Exec(ctx, req)
}

func (s *spoofThinAsFullBundleExecutor) Read(ctx context.Context, req executor.ReadReq) (executor.ReadResp, error) {
	if strings.Contains(req.Path, ".tawl-snap.bundle") && len(s.spoofBundle) > 0 {
		return executor.ReadResp{Data: s.spoofBundle, Size: int64(len(s.spoofBundle))}, nil
	}
	return s.RemoteExecutor.Read(ctx, req)
}

// TestGitBundleStore_S5_NonThinBundleWithPrerequisitesRejected pins S5:
// even though ws.privateGitDir is seeded with the base commit from Materialize,
// a non-thin (full) history bundle declaring a `-<oid>` prerequisite line MUST be
// rejected fail-closed so a non-self-contained bundle is never stored as a snapshot.
func TestGitBundleStore_S5_NonThinBundleWithPrerequisitesRejected(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	driverBin := buildFakeDriverBinaryForWorkspace(t)
	localRepo := initRepoWithObjectFormat(t, workspace.ObjectFormatSHA256)
	ds, fence, nowFn := newTestFence(t, "remote:s5-prereq")

	_, sb, rawEx := startRemoteSandboxForTest(t, ctx, driverBin)
	spoofEx := &spoofThinAsFullBundleExecutor{RemoteExecutor: rawEx}

	privDir := t.TempDir()
	sink := &liveEventSink{}
	bStore := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		Executor:        spoofEx,
		ShadowRootDir:   t.TempDir(),
		PrivateStoreDir: privDir,
		FenceValidator:  &workspace.StoreFenceValidator{Store: ds, Now: nowFn},
		EventSink:       sink,
	})
	bStore.SetPersistSnapshots(true)
	t.Cleanup(func() { _ = bStore.Close(context.Background()) })

	mh, err := bStore.Materialize(ctx, workspace.MaterializeReq{
		WorkspaceID: "ws_s5_prereq",
		EnvID:       sb.SandboxID,
		RepoPath:    localRepo,
		Policy:      workspace.PathPolicy{RWPaths: []string{"src/**"}},
		Fence:       fence,
	})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}

	// Create a real commit in the remote sandbox and build a thin bundle (with `-<baseOID>` prerequisite).
	baseOID := strings.TrimSpace(execRemoteStdout(t, ctx, rawEx, `git rev-parse HEAD`))
	tmpBundlePath := filepath.Join(t.TempDir(), "s5-thin.bundle")
	mustExecRemote(t, ctx, rawEx, `
git config user.name "agent"
git config user.email "agent@example.invalid"
printf 's5 commit\n' > src/s5.txt
git add src/s5.txt
git commit -q -m "s5 commit"
git bundle create `+tmpBundlePath+` HEAD --not `+baseOID+`
`)
	thinBytes, err := os.ReadFile(tmpBundlePath)
	if err != nil {
		t.Fatalf("read generated thin bundle: %v", err)
	}
	if !strings.Contains(string(thinBytes), "-"+baseOID) {
		t.Fatalf("expected generated thin bundle to contain prerequisite -%s", baseOID)
	}
	spoofEx.spoofBundle = thinBytes

	// Snapshot forces non-thin fallback, which receives spoofEx.spoofBundle (a bundle with `-<baseOID>`).
	// Even though baseOID exists in ws.privateGitDir, S5 MUST reject it fail-closed, emit
	// workspace.history_bundle_rejected naming prerequisite, and NOT store tawl-snap-<id>.bundle!
	snap, err := bStore.Snapshot(ctx, workspace.SnapshotReq{
		WorkspaceID: mh.WorkspaceID,
		Fence:       fence,
	})
	if err != nil {
		t.Fatalf("Snapshot working-tree capture should still succeed: %v", err)
	}

	rejected := false
	for _, ev := range sink.Events() {
		if ev.Type == "workspace.history_bundle_rejected" {
			errStr, _ := ev.Payload["error"].(string)
			if strings.Contains(strings.ToLower(errStr), "prerequisite") {
				rejected = true
				break
			}
		}
	}
	if !rejected {
		var evs []adapter.Event = sink.Events()
		t.Fatalf("expected workspace.history_bundle_rejected with prerequisite error, got events: %+v", evs)
	}
	matches, _ := filepath.Glob(filepath.Join(privDir, mh.WorkspaceID+"-*", "tawl-snap-"+snap.SnapshotID+".bundle"))
	if len(matches) != 0 {
		t.Fatalf("rejected non-thin prerequisite bundle MUST NOT be stored on disk, found: %v", matches)
	}
}
