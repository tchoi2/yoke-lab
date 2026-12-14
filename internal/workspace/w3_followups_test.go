package workspace

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/tchoi2/yoke/internal/executor"
	"github.com/tchoi2/yoke/internal/sandbox/remote"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
	"github.com/tchoi2/yoke/pkg/sandboxdriver/fakedriver"
)

func initW3TestRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, string(out))
		}
	}
	run("init", "-q")
	run("config", "user.name", "W3 Test")
	run("config", "user.email", "w3@example.com")
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("hello w3\n"), 0o644); err != nil {
		t.Fatalf("write README: %v", err)
	}
	run("add", "README.md")
	run("commit", "-q", "-m", "initial")
	return dir
}

func newW3InProcessProvider(t *testing.T, cfg fakedriver.Config) *remote.Provider {
	t.Helper()
	drv, err := fakedriver.New(cfg)
	if err != nil {
		t.Fatalf("fakedriver.New: %v", err)
	}
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	srv := drv.NewServer()
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- srv.Serve(context.Background(), c2sR, s2cW)
		_ = s2cW.Close()
	}()
	cli, err := sandboxdriver.NewClientFromStreams(s2cR, c2sW, sandboxdriver.ClientConfig{
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatalf("NewClientFromStreams: %v", err)
	}
	prov, err := remote.NewProviderWithClient(remote.Config{
		Name:         "w3-fake",
		MinIsolation: "I3",
	}, cli)
	if err != nil {
		t.Fatalf("NewProviderWithClient: %v", err)
	}
	if _, err := prov.Connect(context.Background()); err != nil {
		t.Fatalf("prov.Connect: %v", err)
	}
	t.Cleanup(func() {
		_ = prov.Close()
		<-srvDone
	})
	return prov
}

type recordingManifestExec struct {
	executor.WorkspaceExecutor
	mex executor.ManifestExecutor

	mu           sync.Mutex
	maxEntries   []int
	bundleCreate int
}

func (r *recordingManifestExec) SupportsManifest() bool {
	return r.mex != nil && r.mex.SupportsManifest()
}

func (r *recordingManifestExec) Manifest(ctx context.Context, req executor.ManifestReq) (executor.ManifestResp, error) {
	r.mu.Lock()
	r.maxEntries = append(r.maxEntries, req.MaxEntries)
	r.mu.Unlock()
	return r.mex.Manifest(ctx, req)
}

func (r *recordingManifestExec) Exec(ctx context.Context, req executor.ExecReq) (executor.ExecResp, error) {
	joined := strings.Join(req.Argv, " ")
	if strings.Contains(joined, "bundle create") {
		r.mu.Lock()
		r.bundleCreate++
		r.mu.Unlock()
	}
	return r.WorkspaceExecutor.Exec(ctx, req)
}

func (r *recordingManifestExec) snapshotStats() (maxEntries []int, bundleCreates int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]int(nil), r.maxEntries...), r.bundleCreate
}

// TestW3FollowUp2_ExplicitMaxEntriesOnFSManifest verifies that the host ALWAYS
// sends an explicit non-zero MaxEntries value on fs.manifest RPCs (both default
// and custom configured MaxManifestEntries).
func TestW3FollowUp2_ExplicitMaxEntriesOnFSManifest(t *testing.T) {
	ctx := context.Background()
	repo := initW3TestRepo(t)
	tmp := t.TempDir()

	for _, tc := range []struct {
		name     string
		cfgMax   int
		wantMax  int
		wsSuffix string
	}{
		{name: "default_explicit_nonzero", cfgMax: 0, wantMax: defaultMaxManifestEntries, wsSuffix: "def"},
		{name: "custom_explicit_value", cfgMax: 12345, wantMax: 12345, wsSuffix: "cust"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prov := newW3InProcessProvider(t, fakedriver.DefaultConfig())
			sb, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"})
			if err != nil {
				t.Fatalf("CreateSandbox: %v", err)
			}
			rawExec, err := prov.Executor(sb.SandboxID)
			if err != nil {
				t.Fatalf("Executor: %v", err)
			}
			rec := &recordingManifestExec{
				WorkspaceExecutor: rawExec,
				mex:               rawExec,
			}

			bs := NewGitBundleStore(GitBundleStoreConfig{
				Executor:                rec,
				ShadowRootDir:           filepath.Join(tmp, "shadows-"+tc.wsSuffix),
				PrivateStoreDir:         filepath.Join(tmp, "objects-"+tc.wsSuffix),
				AllowUnfencedForTesting: true,
				MaxManifestEntries:      tc.cfgMax,
			})
			t.Cleanup(func() { _ = bs.Close(context.Background()) })

			mh, err := bs.Materialize(ctx, MaterializeReq{
				WorkspaceID: "ws_maxentries_" + tc.wsSuffix,
				RepoPath:    repo,
				Ref:         "HEAD",
				Policy:      PathPolicy{RWPaths: []string{"**"}},
			})
			if err != nil {
				t.Fatalf("Materialize: %v", err)
			}
			if _, err := bs.Snapshot(ctx, SnapshotReq{WorkspaceID: mh.WorkspaceID}); err != nil {
				t.Fatalf("Snapshot: %v", err)
			}

			gotMax, _ := rec.snapshotStats()
			if len(gotMax) == 0 {
				t.Fatalf("expected at least one fs.manifest call")
			}
			for i, m := range gotMax {
				if m != tc.wantMax || m <= 0 {
					t.Fatalf("fs.manifest[%d].MaxEntries = %d, want explicit non-zero %d", i, m, tc.wantMax)
				}
			}
		})
	}
}

// TestW3FollowUp3_ZeroByteHistoryReachabilityCheck verifies that the zero-byte
// history fast path ONLY trusts tip OIDs reachable from THIS workspace's own
// history refs (refs/yoke/hydrate-base, refs/yoke/snap-head/*, refs/yoke/snap-refs/*),
// rejecting an unpinned loose commit object (or a commit only under an unrelated ref)
// in privateGitDir and forcing a real git bundle transfer instead.
func TestW3FollowUp3_ZeroByteHistoryReachabilityCheck(t *testing.T) {
	ctx := context.Background()
	repo := initW3TestRepo(t)
	tmp := t.TempDir()

	prov := newW3InProcessProvider(t, fakedriver.DefaultConfig())
	sb, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	rawExec, err := prov.Executor(sb.SandboxID)
	if err != nil {
		t.Fatalf("Executor: %v", err)
	}
	rec := &recordingManifestExec{
		WorkspaceExecutor: rawExec,
		mex:               rawExec,
	}

	bs := NewGitBundleStore(GitBundleStoreConfig{
		Executor:                rec,
		ShadowRootDir:           filepath.Join(tmp, "shadows"),
		PrivateStoreDir:         filepath.Join(tmp, "objects"),
		AllowUnfencedForTesting: true,
	})
	t.Cleanup(func() { _ = bs.Close(context.Background()) })

	mh, err := bs.Materialize(ctx, MaterializeReq{
		WorkspaceID: "ws_hist_reach",
		RepoPath:    repo,
		Ref:         "HEAD",
		Policy:      PathPolicy{RWPaths: []string{"**"}},
	})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}

	// 1. Baseline snapshot with no new commits MUST hit zero-byte history fast path (0 bundle create calls).
	if _, err := bs.Snapshot(ctx, SnapshotReq{WorkspaceID: mh.WorkspaceID}); err != nil {
		t.Fatalf("baseline Snapshot: %v", err)
	}
	_, bundlesAfterBaseline := rec.snapshotStats()
	if bundlesAfterBaseline != 0 {
		t.Fatalf("expected 0 remote bundle create calls on baseline zero-byte history path, got %d", bundlesAfterBaseline)
	}

	// 2. Create a new commit inside the remote sandbox.
	commitScript := `
git config user.name "Test"
git config user.email "test@example.com"
echo "unpinned-commit-content" > unpinned.txt
git add unpinned.txt
git commit -q -m "unpinned remote commit"
git rev-parse HEAD
`
	execRes, err := rawExec.Exec(ctx, executor.ExecReq{
		Cwd:  ".",
		Argv: []string{"/bin/sh", "-c", commitScript},
	})
	if err != nil || execRes.ExitCode != 0 {
		t.Fatalf("remote commit failed: err=%v exit=%d out=%s err=%s", err, execRes.ExitCode, execRes.Stdout, execRes.Stderr)
	}
	newHeadOID := strings.TrimSpace(execRes.Stdout)

	// 3. Inject that exact commit (and its tree/blob) as an UNREACHABLE object in ws.privateGitDir
	//    (pinned only under an unrelated ref refs/other-workspace/leak, NOT refs/yoke/hydrate-base|snap-head|snap-refs)
	//    so naive `cat-file --batch-check` WOULD report it present, while reachability check MUST reject it!
	ws, err := bs.inner.getWorkspace(mh.WorkspaceID)
	if err != nil {
		t.Fatalf("getWorkspace: %v", err)
	}
	// Fetch into ws.privateGitDir under an UNRELATED ref (not this workspace's history refs).
	injectPath := filepath.Join(tmp, "inject.bnd")
	rawBnd, derr := rawExec.Exec(ctx, executor.ExecReq{
		Cwd:  ".",
		Argv: []string{"/bin/sh", "-c", "git bundle create .tmp-inj.bnd HEAD"},
	})
	if derr != nil || rawBnd.ExitCode != 0 {
		t.Fatalf("create .tmp-inj.bnd: %v %s", derr, rawBnd.Stderr)
	}
	readBnd, err := rawExec.Read(ctx, executor.ReadReq{Path: ".tmp-inj.bnd", Limit: 4 * 1024 * 1024})
	if err != nil {
		t.Fatalf("read .tmp-inj.bnd: %v", err)
	}
	_, _ = rawExec.Exec(ctx, executor.ExecReq{Cwd: ".", Argv: []string{"rm", "-f", ".tmp-inj.bnd"}})
	if err := os.WriteFile(injectPath, readBnd.Data, 0o600); err != nil {
		t.Fatalf("write injectPath: %v", err)
	}
	if _, err := runGit(ctx, "", []string{"GIT_DIR=" + ws.privateGitDir}, nil, "fetch", "-q", injectPath, "HEAD:refs/other-workspace/leak"); err != nil {
		t.Fatalf("fetch into unrelated ref: %v", err)
	}

	// Sanity check: object DOES exist in ws.privateGitDir.
	present, perr := verifyObjectsExistInStore(ctx, ws.privateGitDir, []string{newHeadOID})
	if perr != nil || present[newHeadOID] != "commit" {
		t.Fatalf("sanity: expected %s to exist as commit in privateGitDir, got present=%v err=%v", newHeadOID, present, perr)
	}
	// Sanity check: reachability check MUST return false for refs/other-workspace/leak!
	if verifyHistoryTipsReachableFromWorkspaceRefs(ctx, ws.privateGitDir, ws.objectFormat, newHeadOID, nil, present) {
		t.Fatalf("verifyHistoryTipsReachableFromWorkspaceRefs falsely accepted commit %s only under refs/other-workspace/leak", newHeadOID)
	}

	// 4. Snapshot MUST NOT take the zero-byte fast path; it MUST run `git bundle create` to import the commit!
	if _, err := bs.Snapshot(ctx, SnapshotReq{WorkspaceID: mh.WorkspaceID}); err != nil {
		t.Fatalf("Snapshot after unreachable commit: %v", err)
	}
	_, bundlesAfterUnreachable := rec.snapshotStats()
	if bundlesAfterUnreachable < 1 {
		t.Fatalf("expected >= 1 remote git bundle create call when tip was only under unrelated ref, got %d", bundlesAfterUnreachable)
	}

	// 5. Subsequent unchanged snapshot (now that newHeadOID IS pinned under refs/yoke/snap-head/*)
	//    MUST hit zero-byte fast path (no additional bundle create calls!).
	if _, err := bs.Snapshot(ctx, SnapshotReq{WorkspaceID: mh.WorkspaceID}); err != nil {
		t.Fatalf("Snapshot after pinned commit: %v", err)
	}
	_, bundlesAfterPinned := rec.snapshotStats()
	if bundlesAfterPinned != bundlesAfterUnreachable {
		t.Fatalf("expected zero-byte fast path after tip pinned to workspace refs (before=%d after=%d)",
			bundlesAfterUnreachable, bundlesAfterPinned)
	}
}

type largeManifestExec struct {
	executor.WorkspaceExecutor
	mex        executor.ManifestExecutor
	extraCount int

	mu             sync.Mutex
	injectLarge    bool
	seenMaxEntries []int
	fullDownloads  int
}

func (l *largeManifestExec) SupportsManifest() bool { return true }

func (l *largeManifestExec) Manifest(ctx context.Context, req executor.ManifestReq) (executor.ManifestResp, error) {
	l.mu.Lock()
	l.seenMaxEntries = append(l.seenMaxEntries, req.MaxEntries)
	inject := l.injectLarge
	l.mu.Unlock()

	realResp, err := l.mex.Manifest(ctx, req)
	if err != nil || !inject {
		return realResp, err
	}
	// Synthesize >100k manifest entries reusing README.md's hash (so they hit the host blob cache
	// cleanly in O(N) memory without writing 105k files to disk). Respect req.MaxEntries just like
	// a real driver: if req.MaxEntries <= total, set Truncated=true!
	var readmeHash string
	var readmeSize int64
	for _, e := range realResp.Entries {
		if e.Path == "README.md" {
			readmeHash = e.SHA256
			readmeSize = e.Size
			break
		}
	}
	if readmeHash == "" {
		return realResp, nil
	}
	total := len(realResp.Entries) + l.extraCount
	if req.MaxEntries > 0 && total > req.MaxEntries {
		realResp.Truncated = true
		return realResp, nil
	}
	out := make([]executor.ManifestEntry, len(realResp.Entries), total)
	copy(out, realResp.Entries)
	for i := 0; i < l.extraCount; i++ {
		out = append(out, executor.ManifestEntry{
			Path:   fmt.Sprintf("gen/d%03d/f%06d.txt", i/1000, i),
			Kind:   "file",
			Mode:   0o644,
			Size:   readmeSize,
			SHA256: readmeHash,
		})
	}
	realResp.Entries = out
	realResp.Truncated = false
	return realResp, nil
}

func (l *largeManifestExec) Download(ctx context.Context, req executor.DownloadReq) (executor.DownloadResp, error) {
	if len(req.Paths) == 0 {
		l.mu.Lock()
		l.fullDownloads++
		l.mu.Unlock()
	}
	return l.WorkspaceExecutor.Download(ctx, req)
}

// TestW3FollowUp2_S4LargeManifestOver100kEntriesWorksIncrementally verifies S4/SF3:
// defaultMaxManifestEntries (>= 300,000, fitting within the 64 MiB JSON-RPC frame budget)
// allows a repo with >100k entries to snapshot incrementally with 0 full download fallbacks.
func TestW3FollowUp2_S4LargeManifestOver100kEntriesWorksIncrementally(t *testing.T) {
	if defaultMaxManifestEntries < 300000 {
		t.Fatalf("defaultMaxManifestEntries = %d, want >= 300000", defaultMaxManifestEntries)
	}
	ctx := context.Background()
	repo := initW3TestRepo(t)
	tmp := t.TempDir()

	prov := newW3InProcessProvider(t, fakedriver.DefaultConfig())
	sb, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	rawExec, err := prov.Executor(sb.SandboxID)
	if err != nil {
		t.Fatalf("Executor: %v", err)
	}
	lex := &largeManifestExec{
		WorkspaceExecutor: rawExec,
		mex:               rawExec,
		extraCount:        105000,
	}

	bs := NewGitBundleStore(GitBundleStoreConfig{
		Executor:                lex,
		ShadowRootDir:           filepath.Join(tmp, "shadows"),
		PrivateStoreDir:         filepath.Join(tmp, "objects"),
		AllowUnfencedForTesting: true,
	})
	t.Cleanup(func() { _ = bs.Close(context.Background()) })

	mh, err := bs.Materialize(ctx, MaterializeReq{
		WorkspaceID: "ws_s4_large_manifest",
		RepoPath:    repo,
		Ref:         "HEAD",
		Policy:      PathPolicy{RWPaths: []string{"**"}},
	})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}

	// Enable 105,000 synthetic manifest entries (all matching README.md's blob hash already
	// seeded by Materialize) and verify Snapshot succeeds incrementally with 0 full downloads!
	lex.mu.Lock()
	lex.injectLarge = true
	lex.mu.Unlock()
	if _, err := bs.Snapshot(ctx, SnapshotReq{WorkspaceID: mh.WorkspaceID}); err != nil {
		t.Fatalf("Snapshot (>100k entries): %v", err)
	}

	lex.mu.Lock()
	maxs := append([]int(nil), lex.seenMaxEntries...)
	downloads := lex.fullDownloads
	lex.mu.Unlock()

	if len(maxs) == 0 {
		t.Fatalf("expected fs.manifest call")
	}
	if maxs[0] != defaultMaxManifestEntries {
		t.Fatalf("fs.manifest MaxEntries = %d, want %d", maxs[0], defaultMaxManifestEntries)
	}
	if downloads != 0 {
		t.Fatalf("expected 0 full DownloadTar fallbacks for 105k-entry repo, got %d", downloads)
	}
}

type limitExceededManifestExec struct {
	executor.WorkspaceExecutor
	mu            sync.Mutex
	manifestCalls int
	fullDownloads int
}

func (l *limitExceededManifestExec) SupportsManifest() bool { return true }

func (l *limitExceededManifestExec) Manifest(context.Context, executor.ManifestReq) (executor.ManifestResp, error) {
	l.mu.Lock()
	l.manifestCalls++
	l.mu.Unlock()
	return executor.ManifestResp{}, sandboxdriver.ErrLimitExceeded
}

func (l *limitExceededManifestExec) Download(ctx context.Context, req executor.DownloadReq) (executor.DownloadResp, error) {
	if len(req.Paths) == 0 {
		l.mu.Lock()
		l.fullDownloads++
		l.mu.Unlock()
	}
	return l.WorkspaceExecutor.Download(ctx, req)
}

// TestW3FollowUp2_SF3ManifestFrameLimitExceededFallsBackToFullDownload verifies SF3:
// when fs.manifest exceeds the 64 MiB JSON-RPC / 48 MiB walk manifest frame budget and
// returns ErrLimitExceeded, captureRemoteTreeIncremental cleanly falls back to full
// Download instead of failing the snapshot hard.
func TestW3FollowUp2_SF3ManifestFrameLimitExceededFallsBackToFullDownload(t *testing.T) {
	ctx := context.Background()
	repo := initW3TestRepo(t)
	tmp := t.TempDir()

	prov := newW3InProcessProvider(t, fakedriver.DefaultConfig())
	sb, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	rawExec, err := prov.Executor(sb.SandboxID)
	if err != nil {
		t.Fatalf("Executor: %v", err)
	}
	lex := &limitExceededManifestExec{WorkspaceExecutor: rawExec}

	bs := NewGitBundleStore(GitBundleStoreConfig{
		Executor:                lex,
		ShadowRootDir:           filepath.Join(tmp, "shadows"),
		PrivateStoreDir:         filepath.Join(tmp, "objects"),
		AllowUnfencedForTesting: true,
	})
	t.Cleanup(func() { _ = bs.Close(context.Background()) })

	mh, err := bs.Materialize(ctx, MaterializeReq{
		WorkspaceID: "ws_sf3_limit_fallback",
		RepoPath:    repo,
		Ref:         "HEAD",
		Policy:      PathPolicy{RWPaths: []string{"**"}},
	})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}

	if res, err := rawExec.Exec(ctx, executor.ExecReq{Cwd: ".", Argv: []string{"/bin/sh", "-c", "echo fallback-ok > note.txt"}}); err != nil || res.ExitCode != 0 {
		t.Fatalf("write note.txt: err=%v exit=%d", err, res.ExitCode)
	}

	snap, err := bs.Snapshot(ctx, SnapshotReq{WorkspaceID: mh.WorkspaceID})
	if err != nil {
		t.Fatalf("Snapshot on manifest ErrLimitExceeded must fall back cleanly, got error: %v", err)
	}
	if err := bs.VerifySnapshot(ctx, mh.WorkspaceID, snap.SnapshotID); err != nil {
		t.Fatalf("VerifySnapshot: %v", err)
	}

	lex.mu.Lock()
	mCalls := lex.manifestCalls
	dCalls := lex.fullDownloads
	lex.mu.Unlock()
	if mCalls == 0 {
		t.Fatalf("expected fs.manifest to be attempted before fallback")
	}
	if dCalls == 0 {
		t.Fatalf("expected full Download fallback after manifest ErrLimitExceeded, got 0")
	}
}
