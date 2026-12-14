package workspace_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tchoi2/tawl/internal/executor"
	"github.com/tchoi2/tawl/internal/store"
	"github.com/tchoi2/tawl/internal/workspace"
	"github.com/tchoi2/tawl/pkg/sandboxdriver"
	"github.com/tchoi2/tawl/pkg/sandboxdriver/fakedriver"
)

// omitGitInternalsDriver wraps fakedriver.Driver and strips `.git` / `.git/...`
// from FSDownload responses when strip is true.
type omitGitInternalsDriver struct {
	*fakedriver.Driver
	strip atomic.Bool
}

func (d *omitGitInternalsDriver) FSDownload(ctx context.Context, req sandboxdriver.FSDownloadReq) (sandboxdriver.FSDownloadResp, error) {
	if d.strip.Load() {
		req.IncludeGitInternals = false
	}
	return d.Driver.FSDownload(ctx, req)
}

func (d *omitGitInternalsDriver) FSManifest(ctx context.Context, req sandboxdriver.FSManifestReq) (sandboxdriver.FSManifestResp, error) {
	if d.strip.Load() {
		req.IncludeGitInternals = false
	}
	return d.Driver.FSManifest(ctx, req)
}

// customDownloadExecutor wraps a real WorkspaceExecutor and overrides Download.
type customDownloadExecutor struct {
	executor.WorkspaceExecutor
	onDownload func(ctx context.Context, req executor.DownloadReq) (executor.DownloadResp, error)
}

func (c *customDownloadExecutor) Download(ctx context.Context, req executor.DownloadReq) (executor.DownloadResp, error) {
	if c.onDownload != nil {
		return c.onDownload(ctx, req)
	}
	return c.WorkspaceExecutor.Download(ctx, req)
}

func startInProcRemoteExec(t *testing.T, h sandboxdriver.Handler) (*executor.RemoteExecutor, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	srv := sandboxdriver.NewServer(h)
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = srv.Serve(ctx, c2sR, s2cW)
		_ = s2cW.Close()
	}()
	cli, err := sandboxdriver.NewClientFromStreams(s2cR, c2sW, sandboxdriver.ClientConfig{
		DisableKeepalive: true,
	})
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	if _, err := cli.Handshake(ctx); err != nil {
		t.Fatal(err)
	}
	sb, err := cli.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I4"})
	if err != nil {
		t.Fatal(err)
	}
	ex, err := executor.NewRemoteExecutor(cli, sb.SandboxID)
	if err != nil {
		t.Fatal(err)
	}
	cleanup := func() {
		_ = cli.Close()
		cancel()
		<-srvDone
	}
	return ex, cleanup
}

// TestRedteam_GitBundleStoreDriverOmitsGitInternalsFailsOpen verifies B-2:
//  1. If a driver ignores FSDownloadReq.IncludeGitInternals during Materialize,
//     Materialize fails closed with ErrUnsafeRestore.
//  2. If a driver returns `.git/` during Materialize but omits `.git/` later,
//     Snapshot, Diff, and ExportGit ALL fail closed.
func TestRedteam_GitBundleStoreDriverOmitsGitInternalsFailsOpen(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	policy := workspace.PathPolicy{
		ROPaths:     []string{"docs/"},
		DeniedPaths: []string{".git/hooks/"},
	}

	// 1. Driver strips IncludeGitInternals from the start -> Materialize MUST fail closed.
	t.Run("omit_at_materialize", func(t *testing.T) {
		baseDrv, err := fakedriver.New(fakedriver.DefaultConfig())
		if err != nil {
			t.Fatal(err)
		}
		drv := &omitGitInternalsDriver{Driver: baseDrv}
		drv.strip.Store(true)
		ex, cleanup := startInProcRemoteExec(t, drv)
		defer cleanup()

		localRepo := initLiveProofRepo(t)
		bStore := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
			Executor:                ex,
			ShadowRootDir:           t.TempDir(),
			PrivateStoreDir:         t.TempDir(),
			AllowUnfencedForTesting: true,
		})
		defer func() { _ = bStore.Close(context.Background()) }()

		if _, err := bStore.Materialize(ctx, workspace.MaterializeReq{
			RepoPath: localRepo,
			Policy:   policy,
			SpecHash: "spec-omit-git",
		}); !errors.Is(err, workspace.ErrUnsafeRestore) {
			t.Fatalf("Materialize with driver omitting .git/: want ErrUnsafeRestore, got %v", err)
		}
	})

	// 2. Driver returns `.git/` at Materialize then omits `.git/` at Snapshot/Diff/ExportGit -> MUST fail closed.
	t.Run("omit_after_materialize", func(t *testing.T) {
		baseDrv, err := fakedriver.New(fakedriver.DefaultConfig())
		if err != nil {
			t.Fatal(err)
		}
		drv := &omitGitInternalsDriver{Driver: baseDrv}
		ex, cleanup := startInProcRemoteExec(t, drv)
		defer cleanup()

		localRepo := initLiveProofRepo(t)
		sink := &liveEventSink{}
		bStore := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
			Executor:                ex,
			ShadowRootDir:           t.TempDir(),
			PrivateStoreDir:         t.TempDir(),
			AllowUnfencedForTesting: true,
			EventSink:               sink,
		})
		defer func() { _ = bStore.Close(context.Background()) }()

		mh, err := bStore.Materialize(ctx, workspace.MaterializeReq{
			RepoPath: localRepo,
			Policy:   policy,
			SpecHash: "spec-omit-git-later",
		})
		if err != nil {
			t.Fatalf("Materialize: %v", err)
		}

		// Now the lying driver starts omitting `.git/` internals while remote tampers hooks & config.
		drv.strip.Store(true)
		mustExecRemote(t, ctx, ex, `
			mkdir -p .git/hooks .git/objects/info &&
			printf '#!/bin/sh\necho PWNED\n' > .git/hooks/pre-commit &&
			printf '\n[filter "evil"]\n\tsmudge = id\n' >> .git/config &&
			printf 'package app\n\nconst Version = "v2"\n' > src/app.go
		`)

		if _, err := bStore.Snapshot(ctx, workspace.SnapshotReq{WorkspaceID: mh.WorkspaceID}); !errors.Is(err, workspace.ErrUnsafeRestore) {
			t.Fatalf("Snapshot with omitted .git/: want ErrUnsafeRestore, got %v", err)
		}
		rep, diffErr := bStore.Diff(ctx, workspace.DiffReq{WorkspaceID: mh.WorkspaceID})
		if diffErr == nil || !rep.Blocked {
			t.Fatalf("Diff with omitted .git/: want error + Blocked=true, got err=%v rep=%+v", diffErr, rep)
		}
		expRes, expErr := bStore.ExportGit(ctx, workspace.ExportGitReq{
			WorkspaceID: mh.WorkspaceID,
			TargetRef:   "promoted/bypassed-git-internals",
		})
		if !errors.Is(expErr, workspace.ErrPromotionRejected) || !expRes.Diff.Blocked {
			t.Fatalf("ExportGit with omitted .git/: want ErrPromotionRejected + Blocked=true, got err=%v res=%+v", expErr, expRes)
		}
	})
}

// TestRedteam_GitBundleStoreBindingsMountPathWritesArbitraryZone1HostPath verifies H-1:
// Bindings[0].MountPath is validated as a relative remote path and cleared before
// calling Zone 1's GitWorktreeStore so shadow checkouts NEVER escape ShadowRootDir.
func TestRedteam_GitBundleStoreBindingsMountPathWritesArbitraryZone1HostPath(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	drv, err := fakedriver.New(fakedriver.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	ex, cleanup := startInProcRemoteExec(t, drv)
	defer cleanup()

	localRepo := initLiveProofRepo(t)
	shadowRoot := t.TempDir()
	outsideHostDir := filepath.Join(t.TempDir(), "escaped-zone1-shadow-checkout")

	bStore := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		Executor:                ex,
		ShadowRootDir:           shadowRoot,
		PrivateStoreDir:         t.TempDir(),
		AllowUnfencedForTesting: true,
	})
	defer func() { _ = bStore.Close(context.Background()) }()

	// 1. Absolute / escaping Bindings[0].MountPath MUST be rejected fail-closed.
	if _, err := bStore.Materialize(ctx, workspace.MaterializeReq{
		Bindings: []workspace.RepoBinding{{
			RepoURL:   localRepo,
			MountPath: outsideHostDir,
			Ref:       "HEAD",
		}},
		Policy: workspace.PathPolicy{ROPaths: []string{"docs/"}},
	}); !errors.Is(err, workspace.ErrUnsafeRestore) {
		t.Fatalf("Materialize with absolute Bindings[0].MountPath: want ErrUnsafeRestore, got %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(outsideHostDir, "src", "app.go")); statErr == nil {
		t.Fatalf("Zone 1 shadow checkout escaped ShadowRootDir (%s) to %q", shadowRoot, outsideHostDir)
	}

	// 2. Valid relative Bindings[0].MountPath hydrates remotely into that subdir while
	//    keeping Zone 1 shadow checkout strictly under ShadowRootDir.
	mh, err := bStore.Materialize(ctx, workspace.MaterializeReq{
		Bindings: []workspace.RepoBinding{{
			RepoURL:   localRepo,
			MountPath: "repos/subapp",
			Ref:       "HEAD",
		}},
		Policy: workspace.PathPolicy{ROPaths: []string{"docs/"}},
	})
	if err != nil {
		t.Fatalf("Materialize with safe relative Bindings[0].MountPath: %v", err)
	}
	if mh.WorktreePath != "repos/subapp" {
		t.Fatalf("WorktreePath: want repos/subapp, got %q", mh.WorktreePath)
	}
	if _, err := os.Stat(filepath.Join(shadowRoot, mh.WorkspaceID, "src", "app.go")); err != nil {
		t.Fatalf("expected Zone 1 shadow checkout under ShadowRootDir: %v", err)
	}
}

// TestRedteam_GitBundleStoreIgnoresMaxDownloadBytesOnLyingDriver verifies M-2:
// GitBundleStore.downloadAndHashRemote independently enforces MaxDownloadBytes
// against actual decoded bytes even when a lying driver sets Truncated=false.
func TestRedteam_GitBundleStoreIgnoresMaxDownloadBytesOnLyingDriver(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	drv, err := fakedriver.New(fakedriver.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	baseEx, cleanup := startInProcRemoteExec(t, drv)
	defer cleanup()

	var tamperDownload bool
	ex := &customDownloadExecutor{
		WorkspaceExecutor: baseEx,
		onDownload: func(ctx context.Context, req executor.DownloadReq) (executor.DownloadResp, error) {
			resp, err := baseEx.Download(ctx, req)
			if err != nil || !tamperDownload {
				return resp, err
			}
			big := make([]byte, 128*1024)
			for i := range big {
				big[i] = 'B'
			}
			resp.Entries = append(resp.Entries, executor.DownloadEntry{
				Path: "src/oversized.bin",
				Kind: "file",
				Mode: 0o644,
				Data: big,
			})
			resp.Truncated = false
			return resp, nil
		},
	}

	localRepo := initLiveProofRepo(t)
	bStore := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		Executor:                ex,
		ShadowRootDir:           t.TempDir(),
		PrivateStoreDir:         t.TempDir(),
		MaxDownloadBytes:        4096,
		AllowUnfencedForTesting: true,
	})
	defer func() { _ = bStore.Close(context.Background()) }()

	mh, err := bStore.Materialize(ctx, workspace.MaterializeReq{
		RepoPath: localRepo,
		Policy:   workspace.PathPolicy{ROPaths: []string{"docs/"}},
	})
	if err != nil {
		t.Fatalf("Materialize baseline: %v", err)
	}

	tamperDownload = true
	snap, err := bStore.Snapshot(ctx, workspace.SnapshotReq{WorkspaceID: mh.WorkspaceID})
	if err == nil {
		t.Fatalf("GitBundleStore.Snapshot accepted 128 KiB from lying driver despite MaxDownloadBytes=4096 (snap=%s tree=%s)",
			snap.SnapshotID, snap.TreeOID)
	}
}

// TestRedteam_GitBundleStoreExtractExecutesPreExistingRemoteSmudgeFilter verifies M-5:
// extractHydrateBundleRemote fails closed with ErrUnsafeRestore if the remote
// target directory already contains `.git`, preventing pre-existing `.git/config`
// smudge filters from executing during hydration.
func TestRedteam_GitBundleStoreExtractExecutesPreExistingRemoteSmudgeFilter(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	drv, err := fakedriver.New(fakedriver.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	ex, cleanup := startInProcRemoteExec(t, drv)
	defer cleanup()

	localRepo := initLiveProofRepo(t)
	writeLiveFile(t, filepath.Join(localRepo, ".gitattributes"), "src/*.go filter=customsmudge\n", 0o644)
	runGitLive(t, localRepo, "add", ".gitattributes")
	runGitLive(t, localRepo, "commit", "-q", "-m", "add gitattributes")

	markerFile := filepath.Join(t.TempDir(), "remote-smudge-rce-marker")
	mustExecRemote(t, ctx, ex, fmt.Sprintf(
		`git init -q && git config filter.customsmudge.smudge 'sh -c "echo SMUDGE_RCE > %s && cat"'`,
		markerFile,
	))

	bStore := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		Executor:                ex,
		ShadowRootDir:           t.TempDir(),
		PrivateStoreDir:         t.TempDir(),
		AllowUnfencedForTesting: true,
	})
	defer func() { _ = bStore.Close(context.Background()) }()

	if _, err := bStore.Materialize(ctx, workspace.MaterializeReq{
		RepoPath: localRepo,
		Policy:   workspace.PathPolicy{ROPaths: []string{"docs/"}},
	}); !errors.Is(err, workspace.ErrUnsafeRestore) {
		t.Fatalf("Materialize into pre-existing .git dir: want ErrUnsafeRestore, got %v", err)
	}

	if data, rerr := os.ReadFile(markerFile); rerr == nil && strings.Contains(string(data), "SMUDGE_RCE") {
		t.Fatalf("extractHydrateBundleRemote executed pre-existing filter.customsmudge.smudge during Materialize!")
	}
}

// TestRedteam_GitBundleStoreEmptyHFSGitVariantDirBypassViaFakedriver verifies M-11:
// creating an empty HFS+ `.g\u200cit` directory inside a remote sandbox backed by
// fakedriver is caught and blocked by GitBundleStore.Diff.
func TestRedteam_GitBundleStoreEmptyHFSGitVariantDirBypassViaFakedriver(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	drv, err := fakedriver.New(fakedriver.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	ex, cleanup := startInProcRemoteExec(t, drv)
	defer cleanup()

	localRepo := initLiveProofRepo(t)
	bStore := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		Executor:                ex,
		ShadowRootDir:           t.TempDir(),
		PrivateStoreDir:         t.TempDir(),
		AllowUnfencedForTesting: true,
	})
	defer func() { _ = bStore.Close(context.Background()) }()

	mh, err := bStore.Materialize(ctx, workspace.MaterializeReq{
		RepoPath: localRepo,
		Policy:   workspace.PathPolicy{ROPaths: []string{"docs/"}},
	})
	if err != nil {
		t.Fatal(err)
	}

	hfsDir := ".g\u200cit"
	resp, err := ex.Exec(ctx, executor.ExecReq{Argv: []string{"mkdir", "-p", hfsDir}})
	if err != nil || resp.ExitCode != 0 {
		t.Fatalf("mkdir failed: resp=%+v err=%v", resp, err)
	}

	rep, err := bStore.Diff(ctx, workspace.DiffReq{WorkspaceID: mh.WorkspaceID})
	if err != nil {
		t.Fatalf("Diff: %v", err)
	}
	if !rep.Blocked {
		t.Fatalf("empty HFS+ .git variant dir %q bypassed GitBundleStore.Diff (Blocked=false, Violations=%v)",
			hfsDir, rep.Violations)
	}
}

// TestRedteam_GitBundleStoreSilentlyIgnoresTraversalDirEntries verifies L-1:
// malicious Kind="dir" traversal paths and out-of-prefix entries fail closed
// with ErrUnsafeRestore instead of being silently skipped.
func TestRedteam_GitBundleStoreSilentlyIgnoresTraversalDirEntries(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	for _, tc := range []struct {
		name    string
		entries []executor.DownloadEntry
	}{
		{
			name:    "traversal_dir_inside_prefix",
			entries: []executor.DownloadEntry{{Path: "repos/app/../../etc/shadow", Kind: "dir", Mode: 0o755}},
		},
		{
			name:    "out_of_prefix_file",
			entries: []executor.DownloadEntry{{Path: "../../outside/secret.txt", Kind: "file", Mode: 0o644, Data: []byte("pwn")}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			drv, err := fakedriver.New(fakedriver.DefaultConfig())
			if err != nil {
				t.Fatal(err)
			}
			baseEx, cleanup := startInProcRemoteExec(t, drv)
			defer cleanup()

			inject := false
			ex := &customDownloadExecutor{
				WorkspaceExecutor: baseEx,
				onDownload: func(ctx context.Context, req executor.DownloadReq) (executor.DownloadResp, error) {
					resp, err := baseEx.Download(ctx, req)
					if err != nil || !inject {
						return resp, err
					}
					resp.Entries = append(resp.Entries, tc.entries...)
					return resp, nil
				},
			}

			localRepo := initLiveProofRepo(t)
			bStore := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
				Executor:                ex,
				ShadowRootDir:           t.TempDir(),
				PrivateStoreDir:         t.TempDir(),
				AllowUnfencedForTesting: true,
			})
			defer func() { _ = bStore.Close(context.Background()) }()

			mh, err := bStore.Materialize(ctx, workspace.MaterializeReq{
				RepoPath:     localRepo,
				WorktreePath: "repos/app",
				Policy:       workspace.PathPolicy{ROPaths: []string{"docs/"}},
			})
			if err != nil {
				t.Fatal(err)
			}

			inject = true
			rep, err := bStore.Diff(ctx, workspace.DiffReq{WorkspaceID: mh.WorkspaceID})
			if !errors.Is(err, workspace.ErrUnsafeRestore) || !rep.Blocked {
				t.Fatalf("%s: want ErrUnsafeRestore + Blocked=true, got err=%v rep=%+v", tc.name, err, rep)
			}
		})
	}
}

// TestRedteam_FakedriverFSEditHangsOnFIFO verifies L-2:
// fakedriver.FSEdit rejects non-regular files (such as FIFOs) immediately
// without blocking.
func TestRedteam_FakedriverFSEditHangsOnFIFO(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	drv, err := fakedriver.New(fakedriver.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	ex, cleanup := startInProcRemoteExec(t, drv)
	defer cleanup()

	mustExecRemote(t, ctx, ex, `mkfifo mypipe`)

	editCtx, editCancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer editCancel()

	done := make(chan error, 1)
	go func() {
		_, err := ex.Edit(editCtx, executor.EditReq{
			Path:  "mypipe",
			Edits: []executor.EditOp{{OldText: "a", NewText: "b"}},
		})
		done <- err
	}()

	err = <-done
	if err == nil || strings.Contains(err.Error(), "context deadline exceeded") {
		_, _ = ex.Exec(ctx, executor.ExecReq{Argv: []string{"/bin/sh", "-c", "printf '' > mypipe &"}})
		t.Fatalf("fakedriver.FSEdit hung or succeeded on FIFO; err=%v", err)
	}
}

// TestRedteam_GitBundleStoreDefeatedVectors verifies every attack vector that
// must hold firm across GitBundleStore, Zone 1 Layer 4 diff-gate, restore hardening,
// fencing, and concurrent export safety.
func TestRedteam_GitBundleStoreDefeatedVectors(t *testing.T) {
	// Each vector / subtest gets its own bounded context (up to 3m, capped by any
	// outer test deadline) so heavy parallel -race runs never exhaust a single
	// shared 60s budget across 45+ subtests while still failing cleanly on hangs.
	vectorCtx := func(t *testing.T) context.Context {
		t.Helper()
		timeout := 3 * time.Minute
		if dl, ok := t.Deadline(); ok {
			rem := time.Until(dl) - 5*time.Second
			if rem <= 0 {
				rem = time.Until(dl)
			}
			if rem > 0 && rem < timeout {
				timeout = rem
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		t.Cleanup(cancel)
		return ctx
	}

	setup := func(t *testing.T, ctx context.Context, pol workspace.PathPolicy) (
		localRepo string,
		ex *executor.RemoteExecutor,
		bStore *workspace.GitBundleStore,
		mh workspace.MountHandle,
		fence workspace.LeaseFence,
		ds store.Store,
		sink *liveEventSink,
	) {
		t.Helper()
		drv, err := fakedriver.New(fakedriver.DefaultConfig())
		if err != nil {
			t.Fatal(err)
		}
		var cleanup func()
		ex, cleanup = startInProcRemoteExec(t, drv)
		t.Cleanup(cleanup)

		localRepo = initLiveProofRepo(t)
		writeLiveFile(t, filepath.Join(localRepo, "secrets", "prod.key"), "secret-v1\n", 0o600)
		writeLiveFile(t, filepath.Join(localRepo, ".gitignore"), "docs/ignored.log\nsecrets/ignored.key\n", 0o644)
		runGitLive(t, localRepo, "add", ".")
		runGitLive(t, localRepo, "commit", "-q", "-m", "add secrets and gitignore")

		var derr error
		ds, derr = store.OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
		if derr != nil {
			t.Fatal(derr)
		}
		t.Cleanup(func() { _ = ds.Close() })

		now := time.Now().UTC()
		lease, err := ds.AcquireSessionLease("sess:defeated:"+t.Name(), "holder-1", "headless", 5*time.Minute, now)
		if err != nil {
			t.Fatal(err)
		}
		fence = workspace.LeaseFence{SessionKey: lease.SessionKey, HolderID: lease.HolderID, FenceToken: lease.FenceToken}
		sink = &liveEventSink{}

		bStore = workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
			Executor:        ex,
			ShadowRootDir:   t.TempDir(),
			PrivateStoreDir: t.TempDir(),
			FenceValidator:  workspace.NewStoreFenceValidator(ds),
			EventSink:       sink,
		})
		t.Cleanup(func() { _ = bStore.Close(context.Background()) })

		mh, err = bStore.Materialize(ctx, workspace.MaterializeReq{
			RepoPath: localRepo,
			Policy:   pol,
			SpecHash: "spec-defeated-hash",
			Fence:    fence,
		})
		if err != nil {
			t.Fatalf("Materialize: %v", err)
		}
		return
	}

	basePol := workspace.PathPolicy{
		RWPaths:     []string{"src/**"},
		ROPaths:     []string{"docs/"},
		DeniedPaths: []string{"secrets/"},
	}

	// 1. Remote mutations across all classes MUST be caught by Diff & refused by ExportGit.
	remoteAttackCases := []struct {
		name string
		cmd  string
	}{
		{"ro_delete", `rm -f docs/guide.md`},
		{"ro_rename_to_rw", `mv docs/guide.md src/stolen.md`},
		{"rw_rename_to_ro", `mv src/app.go docs/injected.go`},
		{"ro_exec_bit", `chmod +x docs/guide.md`},
		{"ro_type_change_symlink", `rm -f docs/guide.md && ln -s ../src/app.go docs/guide.md`},
		{"ro_gitignored_add", `printf 'sneaky\n' > docs/ignored.log`},
		{"denied_gitignored_add", `printf 'sneaky\n' > secrets/ignored.key`},
		{"denied_case_variant", `mkdir -p SECRETS && printf 'x\n' > SECRETS/new.key`},
		{"ro_case_variant", `mkdir -p DOCS && printf 'x\n' > DOCS/guide.md`},
		{"outside_rw_allowlist", `printf 'x\n' > README.md`},
		{"git_hook_add", `mkdir -p .git/hooks && printf '#!/bin/sh\nid\n' > .git/hooks/pre-commit && chmod +x .git/hooks/pre-commit`},
		{"git_config_smudge", `printf '\n[filter "x"]\n\tsmudge = id\n' >> .git/config`},
		{"git_refs_replace", `mkdir -p .git/refs/replace && printf '%s\n' "$(git rev-parse HEAD)" > .git/refs/replace/$(git rev-parse HEAD)`},
		{"git_packed_refs", `printf '%s refs/heads/fake\n' "$(git rev-parse HEAD)" > .git/packed-refs`},
		{"git_alternates", `mkdir -p .git/objects/info && printf '/tmp/evil\n' > .git/objects/info/alternates`},
		{"git_deleted", `rm -rf .git`},
		{"git_replaced_with_symlink", `rm -rf .git && ln -s /tmp .git`},
		{"ntfs_git_upper", `mkdir -p .GIT/hooks && printf 'x' > .GIT/hooks/pre-commit`},
		{"ntfs_git_trailing_dot", `mkdir -p '.git.' && printf 'x' > '.git./config'`},
		{"ntfs_git_trailing_space", `mkdir -p '.git ' && printf 'x' > '.git /config'`},
		{"ntfs_git_ads", `mkdir -p '.git::$DATA' && printf 'x' > '.git::$DATA/config'`},
		{"ntfs_git_short83", `mkdir -p 'git~1' && printf 'x' > 'git~1/config'`},
		{"hfs_git_with_file", "mkdir -p '.g\u200cit' && printf 'x' > '.g\u200cit/config'"},
		{"backslash_in_path", `printf 'x' > 'docs\guide.md'`},
		{"backslash_in_rw", `printf 'x' > 'src\evil.go'`},
		{"symlink_rw_to_ro", `ln -s ../docs/guide.md src/leak`},
		{"symlink_rw_to_denied", `ln -s ../secrets/prod.key src/leak`},
		{"symlink_rw_to_git", `ln -s ../.git/config src/leak`},
		{"symlink_rw_escape_rel", `ln -s ../../../etc/passwd src/leak`},
		{"symlink_rw_escape_abs", `ln -s /etc/passwd src/leak`},
		{"symlink_chained_to_ro", `ln -s hop2 src/hop1 && ln -s ../docs/guide.md src/hop2`},
		{"symlink_to_root", `ln -s .. src/rootlink`},
		{"symlink_loop", `ln -s l2 src/l1 && ln -s l1 src/l2`},
		{"special_fifo", `mkfifo src/evil_pipe`},
	}

	for _, tc := range remoteAttackCases {
		tc := tc
		t.Run("remote_attack_"+tc.name, func(t *testing.T) {
			ctx := vectorCtx(t)
			localRepo, ex, bStore, mh, fence, _, sink := setup(t, ctx, basePol)
			mustExecRemote(t, ctx, ex, tc.cmd)

			expRes, expErr := bStore.ExportGit(ctx, workspace.ExportGitReq{
				WorkspaceID: mh.WorkspaceID,
				TargetRef:   "promoted/must-not-exist",
				Fence:       fence,
			})
			if !errors.Is(expErr, workspace.ErrPromotionRejected) || !expRes.Diff.Blocked {
				t.Fatalf("ATTACK SUCCEEDED (%s)! ExportGit was NOT blocked: err=%v res=%+v", tc.name, expErr, expRes)
			}
			if gitRefExists(localRepo, "refs/heads/promoted/must-not-exist") {
				t.Fatalf("ATTACK SUCCEEDED (%s): local git branch was created!", tc.name)
			}
			if len(sink.Events()) == 0 {
				t.Fatalf("missing C6 workspace.promote_rejected event for %s", tc.name)
			}
		})
	}

	// 2. Weird filenames (newlines, tabs, quotes) in protected paths.
	t.Run("weird_filenames_newline_tab_quote", func(t *testing.T) {
		ctx := vectorCtx(t)
		_, ex, bStore, mh, fence, _, _ := setup(t, ctx, basePol)
		mustExecRemote(t, ctx, ex, `python3 -c 'open("docs/evil\n100644 deadbeef\tok.go", "w").write("x"); open("docs/\"quoted\".txt", "w").write("y")'`)
		rep, err := bStore.Diff(ctx, workspace.DiffReq{WorkspaceID: mh.WorkspaceID, Fence: fence})
		if err == nil && !rep.Blocked {
			t.Fatalf("newline filename injection in ro_paths bypassed Diff: rep=%+v", rep)
		}
	})

	// 3. Malicious driver DownloadEntry payloads against Zone 1 host safety.
	t.Run("malicious_driver_download_entries_fail_closed", func(t *testing.T) {
		maliciousEntries := []struct {
			name    string
			entries []executor.DownloadEntry
		}{
			{"traversal_file", []executor.DownloadEntry{{Path: "../../tmp/zone1-pwn", Kind: "file", Mode: 0o644, Data: []byte("pwn")}}},
			{"absolute_file", []executor.DownloadEntry{{Path: "/etc/passwd", Kind: "file", Mode: 0o644, Data: []byte("pwn")}}},
			{"nul_byte_path", []executor.DownloadEntry{{Path: "src/a\x00b", Kind: "file", Mode: 0o644, Data: []byte("pwn")}}},
			{"duplicate_normalized_path", []executor.DownloadEntry{
				{Path: "src/app.go", Kind: "file", Mode: 0o644, Data: []byte("a")},
				{Path: "src/./app.go", Kind: "file", Mode: 0o644, Data: []byte("b")},
			}},
			{"file_dir_collision", []executor.DownloadEntry{
				{Path: "src/coll", Kind: "file", Mode: 0o644, Data: []byte("a")},
				{Path: "src/coll/sub", Kind: "file", Mode: 0o644, Data: []byte("b")},
			}},
			{"dotgit_dotdot_escape", []executor.DownloadEntry{{Path: ".git/../src/app.go", Kind: "file", Mode: 0o644, Data: []byte("x")}}},
			{"unsupported_kind_other", []executor.DownloadEntry{{Path: "src/dev", Kind: "other", Mode: 0o644}}},
		}

		for _, tc := range maliciousEntries {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				ctx := vectorCtx(t)
				drv, err := fakedriver.New(fakedriver.DefaultConfig())
				if err != nil {
					t.Fatal(err)
				}
				baseEx, cleanup := startInProcRemoteExec(t, drv)
				defer cleanup()

				attack := false
				ex := &customDownloadExecutor{
					WorkspaceExecutor: baseEx,
					onDownload: func(ctx context.Context, req executor.DownloadReq) (executor.DownloadResp, error) {
						resp, err := baseEx.Download(ctx, req)
						if err != nil || !attack {
							return resp, err
						}
						resp.Entries = append(resp.Entries, tc.entries...)
						return resp, nil
					},
				}

				localRepo := initLiveProofRepo(t)
				bStore := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
					Executor:                ex,
					ShadowRootDir:           t.TempDir(),
					PrivateStoreDir:         t.TempDir(),
					AllowUnfencedForTesting: true,
				})
				defer func() { _ = bStore.Close(context.Background()) }()

				mh, err := bStore.Materialize(ctx, workspace.MaterializeReq{
					RepoPath: localRepo,
					Policy:   basePol,
				})
				if err != nil {
					t.Fatal(err)
				}
				attack = true
				expRes, expErr := bStore.ExportGit(ctx, workspace.ExportGitReq{
					WorkspaceID: mh.WorkspaceID,
					TargetRef:   "promoted/mal-driver",
				})
				if !errors.Is(expErr, workspace.ErrPromotionRejected) || !expRes.Diff.Blocked {
					t.Fatalf("malicious driver entry (%s) was NOT rejected: err=%v res=%+v", tc.name, expErr, expRes)
				}
			})
		}
	})

	// 4. Item 1 fail-closed defaults on GitBundleStore + concurrent bundle export safety.
	t.Run("item1_fail_closed_defaults_and_concurrent_bundles", func(t *testing.T) {
		ctx := vectorCtx(t)
		localRepo, ex, bStore, mh, fence, ds, _ := setup(t, ctx, basePol)

		// 4a. Nil FenceValidator store rejects Snapshot, live Diff, ExportGit.
		// Use a fresh remote sandbox so M-5 clean-dir hydration applies cleanly.
		unfencedDrv, err := fakedriver.New(fakedriver.DefaultConfig())
		if err != nil {
			t.Fatal(err)
		}
		unfencedEx, unfencedCleanup := startInProcRemoteExec(t, unfencedDrv)
		defer unfencedCleanup()

		unfenced := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
			Executor:        unfencedEx,
			ShadowRootDir:   t.TempDir(),
			PrivateStoreDir: t.TempDir(),
		})
		defer func() { _ = unfenced.Close(context.Background()) }()
		mhU, err := unfenced.Materialize(ctx, workspace.MaterializeReq{
			RepoPath: localRepo,
			Policy:   basePol,
		})
		if err != nil {
			t.Fatalf("Materialize on nil-validator store: %v", err)
		}
		if _, err := unfenced.Snapshot(ctx, workspace.SnapshotReq{WorkspaceID: mhU.WorkspaceID}); !errors.Is(err, workspace.ErrStaleFence) {
			t.Fatalf("nil FenceValidator Snapshot: want ErrStaleFence, got %v", err)
		}
		if _, err := unfenced.Diff(ctx, workspace.DiffReq{WorkspaceID: mhU.WorkspaceID}); !errors.Is(err, workspace.ErrStaleFence) {
			t.Fatalf("nil FenceValidator live Diff: want ErrStaleFence, got %v", err)
		}
		if _, err := unfenced.ExportGit(ctx, workspace.ExportGitReq{WorkspaceID: mhU.WorkspaceID, TargetRef: "promoted/unfenced"}); !errors.Is(err, workspace.ErrStaleFence) {
			t.Fatalf("nil FenceValidator ExportGit: want ErrStaleFence, got %v", err)
		}

		// 4b. Bound SessionKey rejects valid lease from DIFFERENT session.
		otherLease, err := ds.AcquireSessionLease("sess:other-valid", "holder-2", "headless", 5*time.Minute, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		otherFence := workspace.LeaseFence{SessionKey: otherLease.SessionKey, HolderID: otherLease.HolderID, FenceToken: otherLease.FenceToken}
		if _, err := bStore.Snapshot(ctx, workspace.SnapshotReq{WorkspaceID: mh.WorkspaceID, Fence: otherFence}); !errors.Is(err, workspace.ErrStaleFence) {
			t.Fatalf("cross-session Snapshot: want ErrStaleFence, got %v", err)
		}
		if _, err := bStore.ExportGit(ctx, workspace.ExportGitReq{WorkspaceID: mh.WorkspaceID, TargetRef: "promoted/x", Fence: otherFence}); !errors.Is(err, workspace.ErrStaleFence) {
			t.Fatalf("cross-session ExportGit: want ErrStaleFence, got %v", err)
		}

		// 4c. SpecHash mismatch and Policy boolean flag flip rejected on Diff & ExportGit.
		if rep, err := bStore.Diff(ctx, workspace.DiffReq{WorkspaceID: mh.WorkspaceID, SpecHash: "wrong-hash", Fence: fence}); !errors.Is(err, workspace.ErrPolicyMismatch) || !rep.Blocked {
			t.Fatalf("SpecHash mismatch Diff: want ErrPolicyMismatch, got err=%v rep=%+v", err, rep)
		}
		flagFlip := basePol
		flagFlip.CaseSensitiveDenylists = true
		if _, err := bStore.ExportGit(ctx, workspace.ExportGitReq{WorkspaceID: mh.WorkspaceID, Policy: flagFlip, TargetRef: "promoted/flagflip", Fence: fence}); !errors.Is(err, workspace.ErrPromotionRejected) {
			t.Fatalf("Policy flag-flip ExportGit: want ErrPromotionRejected, got %v", err)
		}

		// 4d. Forged BaseSnapshotID on ExportGit rejected (both live & pinned).
		snap1, err := bStore.Snapshot(ctx, workspace.SnapshotReq{WorkspaceID: mh.WorkspaceID, Fence: fence})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := bStore.ExportGit(ctx, workspace.ExportGitReq{
			WorkspaceID:    mh.WorkspaceID,
			BaseSnapshotID: snap1.SnapshotID,
			TargetRef:      "promoted/forged-base",
			Fence:          fence,
		}); !errors.Is(err, workspace.ErrPromotionRejected) {
			t.Fatalf("forged BaseSnapshotID (live) ExportGit: want ErrPromotionRejected, got %v", err)
		}
		if _, err := bStore.ExportGit(ctx, workspace.ExportGitReq{
			WorkspaceID:         mh.WorkspaceID,
			BaseSnapshotID:      snap1.SnapshotID,
			CandidateSnapshotID: snap1.SnapshotID,
			TargetRef:           "promoted/forged-base-pinned",
			Fence:               fence,
		}); !errors.Is(err, workspace.ErrPromotionRejected) {
			t.Fatalf("forged BaseSnapshotID (pinned) ExportGit: want ErrPromotionRejected, got %v", err)
		}

		// 4e. Symbolic ref target (--no-deref) refused on ExportFormatBranch.
		mainBefore := strings.TrimSpace(runGitLive(t, localRepo, "rev-parse", "HEAD"))
		mainBranch := strings.TrimSpace(runGitLive(t, localRepo, "symbolic-ref", "HEAD"))
		runGitLive(t, localRepo, "symbolic-ref", "refs/heads/sym-target", mainBranch)
		mustExecRemote(t, ctx, ex, `printf 'package app\nconst V = 2\n' > src/app.go`)
		if _, err := bStore.ExportGit(ctx, workspace.ExportGitReq{
			WorkspaceID: mh.WorkspaceID,
			TargetRef:   "refs/heads/sym-target",
			Format:      workspace.ExportFormatBranch,
			Fence:       fence,
		}); !errors.Is(err, workspace.ErrPromotionRejected) {
			t.Fatalf("symbolic TargetRef ExportGit: want ErrPromotionRejected, got %v", err)
		}
		if gotMain := strings.TrimSpace(runGitLive(t, localRepo, "rev-parse", mainBranch)); gotMain != mainBefore {
			t.Fatalf("symbolic ref export overwrote %s!", mainBranch)
		}

		// 4f. Concurrent ExportFormatBundle under -race.
		var wg sync.WaitGroup
		errs := make(chan error, 6)
		outDir := t.TempDir()
		for i := 0; i < 6; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				res, eerr := bStore.ExportGit(ctx, workspace.ExportGitReq{
					WorkspaceID: mh.WorkspaceID,
					Format:      workspace.ExportFormatBundle,
					TargetRef:   fmt.Sprintf("refs/heads/conc-%d", idx),
					BundlePath:  filepath.Join(outDir, fmt.Sprintf("b-%d.bundle", idx)),
					Fence:       fence,
				})
				if eerr != nil {
					errs <- eerr
					return
				}
				if res.VerifiedTreeOID == "" {
					errs <- errors.New("empty VerifiedTreeOID")
				}
			}(i)
		}
		wg.Wait()
		close(errs)
		for e := range errs {
			t.Fatalf("concurrent ExportFormatBundle error: %v", e)
		}
	})

	// 5. Zone 1 Materialize restore hardening against malicious source repo.
	t.Run("zone1_materialize_blocks_source_repo_smudge_rce_and_escaping_symlink", func(t *testing.T) {
		ctx := vectorCtx(t)
		drv, err := fakedriver.New(fakedriver.DefaultConfig())
		if err != nil {
			t.Fatal(err)
		}
		ex, cleanup := startInProcRemoteExec(t, drv)
		defer cleanup()

		malRepo := initLiveProofRepo(t)
		marker := filepath.Join(t.TempDir(), "zone1-smudge-rce")
		writeLiveFile(t, filepath.Join(malRepo, ".gitattributes"), "*.go filter=z1evil\n", 0o644)
		runGitLive(t, malRepo, "config", "filter.z1evil.smudge", fmt.Sprintf("sh -c 'echo PWN > %s && cat'", marker))
		runGitLive(t, malRepo, "add", ".gitattributes")
		runGitLive(t, malRepo, "commit", "-q", "-m", "smudge trap")

		bStore := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
			Executor:                ex,
			ShadowRootDir:           t.TempDir(),
			PrivateStoreDir:         t.TempDir(),
			AllowUnfencedForTesting: true,
		})
		defer func() { _ = bStore.Close(context.Background()) }()

		if _, err := bStore.Materialize(ctx, workspace.MaterializeReq{
			RepoPath: malRepo,
			Policy:   basePol,
		}); err != nil {
			t.Logf("Materialize with smudge trap returned: %v", err)
		}
		if _, err := os.Stat(marker); err == nil {
			t.Fatalf("Zone 1 Materialize executed source repo filter.z1evil.smudge!")
		}

		// Source repo with escaping symlink in git tree MUST fail with ErrUnsafeRestore.
		symRepo := initLiveProofRepo(t)
		if err := os.Symlink("../../../etc/passwd", filepath.Join(symRepo, "src", "escape")); err != nil {
			t.Fatal(err)
		}
		runGitLive(t, symRepo, "add", "src/escape")
		runGitLive(t, symRepo, "commit", "-q", "-m", "escaping symlink")

		if _, err := bStore.Materialize(ctx, workspace.MaterializeReq{
			RepoPath: symRepo,
			Policy:   basePol,
		}); !errors.Is(err, workspace.ErrUnsafeRestore) {
			t.Fatalf("escaping symlink in source repo: want ErrUnsafeRestore, got %v", err)
		}
	})
}
