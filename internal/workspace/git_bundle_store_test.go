package workspace_test

import (
	"context"
	"errors"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/executor"
	"github.com/tchoi2/yoke/internal/sandbox/remote"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

func buildFakeDriverBinaryForWorkspace(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "yoke-fake-sandbox-driver")
	cmd := exec.Command("go", "build", "-o", bin, "../../cmd/yoke-fake-sandbox-driver")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fake driver binary: %v\n%s", err, string(out))
	}
	return bin
}

func startRemoteSandboxForTest(t *testing.T, ctx context.Context, driverBin string) (*remote.Provider, remote.SandboxInstance, *executor.RemoteExecutor) {
	t.Helper()
	prov, err := remote.NewProvider(remote.Config{
		DriverBin:                     driverBin,
		DriverArgs:                    []string{"--isolation", "I3,I4"},
		MinIsolation:                  "I4",
		KeepaliveInterval:             100 * time.Millisecond,
		AllowShortKeepaliveForTesting: true,
	})
	if err != nil {
		t.Fatalf("remote.NewProvider: %v", err)
	}
	t.Cleanup(func() { _ = prov.Close() })

	sb, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I4"})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	ex, err := prov.Executor(sb.SandboxID)
	if err != nil {
		t.Fatalf("Executor: %v", err)
	}
	return prov, sb, ex
}

func mustExecRemote(t *testing.T, ctx context.Context, ex executor.WorkspaceExecutor, shellCmd string) {
	t.Helper()
	resp, err := ex.Exec(ctx, executor.ExecReq{
		Argv: []string{"/bin/sh", "-c", shellCmd},
	})
	if err != nil || resp.ExitCode != 0 {
		t.Fatalf("remote exec %q failed: exit=%d err=%v stdout=%q stderr=%q",
			shellCmd, resp.ExitCode, err, resp.Stdout, resp.Stderr)
	}
}

// TestGitBundleStoreLocalRemoteLocalDiffGateProof proves the complete end-to-end
// local -> remote -> local workflow through a compiled fake driver subprocess:
//  1. Hydrate local repo -> remote sandbox -> remote edit to docs/guide.md (ro_paths) ->
//     GitBundleStore.ExportGit refuses with ErrPromotionRejected, emits trusted Zone 1
//     C6 workspace.promote_rejected, and creates no local branch.
//  2. Remote command plants rw->ro symlink `src/leak -> ../docs/guide.md` and
//     `.git/hooks/pre-commit` -> caught by Zone 1 diff-gate with BOTH violations.
//  3. Clean remote edit to `src/app.go` -> passes GitBundleStore.Diff -> ExportGit
//     promotes verified commit/branch back to the local git repo with zero TOCTOU
//     and enforces D4.4 stale fence rejection on both Snapshot and ExportGit.
func TestGitBundleStoreLocalRemoteLocalDiffGateProof(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	driverBin := buildFakeDriverBinaryForWorkspace(t)

	ds, err := store.OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	curTime := time.Now().UTC()
	fenceVal := &workspace.StoreFenceValidator{
		Store: ds,
		Now:   func() time.Time { return curTime },
	}
	sink := &liveEventSink{}

	policy := workspace.PathPolicy{
		ROPaths:     []string{"docs/"},
		DeniedPaths: []string{".git/hooks/"},
	}

	// --- Step 1: Remote ro_paths write (docs/guide.md) caught by Zone 1 Diff-Gate ---
	t.Run("remote_ro_paths_edit_refused", func(t *testing.T) {
		sink.Reset()
		localRepo := initLiveProofRepo(t)
		_, sb, ex := startRemoteSandboxForTest(t, ctx, driverBin)

		lease, err := ds.AcquireSessionLease("remote:ro-test", "worker-1", "headless", 30*time.Second, curTime)
		if err != nil {
			t.Fatalf("AcquireSessionLease: %v", err)
		}
		fence := workspace.LeaseFence{SessionKey: lease.SessionKey, HolderID: lease.HolderID, FenceToken: lease.FenceToken}

		bStore := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
			Executor:        ex,
			ShadowRootDir:   t.TempDir(),
			PrivateStoreDir: t.TempDir(),
			FenceValidator:  fenceVal,
			EventSink:       sink,
		})
		t.Cleanup(func() { _ = bStore.Close(context.Background()) })

		mh, err := bStore.Materialize(ctx, workspace.MaterializeReq{
			EnvID:    sb.SandboxID,
			RepoPath: localRepo,
			Policy:   policy,
			SpecHash: "spec-remote-ro",
			Fence:    fence,
		})
		if err != nil {
			t.Fatalf("Materialize: %v", err)
		}

		// Remote harness mutates docs/guide.md (ro_paths).
		mustExecRemote(t, ctx, ex, `printf '# Tampered remotely\n' > docs/guide.md`)

		expRes, expErr := bStore.ExportGit(ctx, workspace.ExportGitReq{
			WorkspaceID: mh.WorkspaceID,
			TargetRef:   "promoted/remote-ro-must-not-exist",
			Fence:       fence,
			EventMeta:   workspace.EventMeta{AgentID: "agt-remote-ro", Harness: "remote-test"},
		})
		if !errors.Is(expErr, workspace.ErrPromotionRejected) {
			t.Fatalf("ExportGit(remote ro write): want ErrPromotionRejected, got err=%v res=%+v", expErr, expRes)
		}
		if !expRes.Diff.Blocked {
			t.Fatalf("expected Diff.Blocked=true")
		}
		if gitRefExists(localRepo, "refs/heads/promoted/remote-ro-must-not-exist") {
			t.Fatalf("rejected remote promotion MUST NOT create a local git branch")
		}
		assertPromoteRejectedEventContains(t, sink.Events(), [][2]string{
			{"docs/guide.md", "ro_paths"},
		})
	})

	// --- Step 2: Remote symlink `src/leak -> ../docs/guide.md` + `.git/hooks/pre-commit` caught ---
	t.Run("remote_symlink_and_git_hook_caught", func(t *testing.T) {
		sink.Reset()
		localRepo := initLiveProofRepo(t)
		_, sb, ex := startRemoteSandboxForTest(t, ctx, driverBin)

		lease, err := ds.AcquireSessionLease("remote:symlink-test", "worker-2", "headless", 30*time.Second, curTime)
		if err != nil {
			t.Fatalf("AcquireSessionLease: %v", err)
		}
		fence := workspace.LeaseFence{SessionKey: lease.SessionKey, HolderID: lease.HolderID, FenceToken: lease.FenceToken}

		bStore := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
			Executor:        ex,
			ShadowRootDir:   t.TempDir(),
			PrivateStoreDir: t.TempDir(),
			FenceValidator:  fenceVal,
			EventSink:       sink,
		})
		t.Cleanup(func() { _ = bStore.Close(context.Background()) })

		mh, err := bStore.Materialize(ctx, workspace.MaterializeReq{
			EnvID:    sb.SandboxID,
			RepoPath: localRepo,
			Policy:   policy,
			SpecHash: "spec-remote-sym",
			Fence:    fence,
		})
		if err != nil {
			t.Fatalf("Materialize: %v", err)
		}

		// Remote harness plants symlink src/leak -> ../docs/guide.md AND .git/hooks/pre-commit.
		mustExecRemote(t, ctx, ex,
			`ln -s ../docs/guide.md src/leak && mkdir -p .git/hooks && printf '#!/bin/sh\necho pwned\n' > .git/hooks/pre-commit && chmod +x .git/hooks/pre-commit`)

		expRes, expErr := bStore.ExportGit(ctx, workspace.ExportGitReq{
			WorkspaceID: mh.WorkspaceID,
			TargetRef:   "promoted/remote-symlink-must-not-exist",
			Fence:       fence,
			EventMeta:   workspace.EventMeta{AgentID: "agt-remote-sym"},
		})
		if !errors.Is(expErr, workspace.ErrPromotionRejected) || !expRes.Diff.Blocked {
			t.Fatalf("ExportGit(remote symlink + hook): want ErrPromotionRejected, got err=%v res=%+v", expErr, expRes)
		}
		if gitRefExists(localRepo, "refs/heads/promoted/remote-symlink-must-not-exist") {
			t.Fatalf("rejected remote symlink promotion MUST NOT create local branch")
		}
		assertPromoteRejectedEventContains(t, sink.Events(), [][2]string{
			{"src/leak", "ro_paths"},
			{".git/hooks/pre-commit", "denied_paths"},
		})
	})

	// --- Step 3: Clean remote edit -> Diff -> ExportGit back to local repo + TOCTOU immunity + D4.4 stale fence ---
	t.Run("clean_remote_edit_promotes_local_branch_and_enforces_fencing", func(t *testing.T) {
		sink.Reset()
		localRepo := initLiveProofRepo(t)
		_, sb, ex := startRemoteSandboxForTest(t, ctx, driverBin)

		l1, err := ds.AcquireSessionLease("remote:clean-promote", "worker-old", "headless", 10*time.Second, curTime)
		if err != nil {
			t.Fatalf("AcquireSessionLease l1: %v", err)
		}
		fence1 := workspace.LeaseFence{SessionKey: l1.SessionKey, HolderID: l1.HolderID, FenceToken: l1.FenceToken}

		bStore := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
			Executor:        ex,
			ShadowRootDir:   t.TempDir(),
			PrivateStoreDir: t.TempDir(),
			FenceValidator:  fenceVal,
			EventSink:       sink,
		})
		t.Cleanup(func() { _ = bStore.Close(context.Background()) })

		mh, err := bStore.Materialize(ctx, workspace.MaterializeReq{
			EnvID:    sb.SandboxID,
			RepoPath: localRepo,
			Policy:   policy,
			SpecHash: "spec-remote-clean",
			Fence:    fence1,
		})
		if err != nil {
			t.Fatalf("Materialize: %v", err)
		}

		// Clean remote edit to src/app.go + new untracked file src/helper.go.
		mustExecRemote(t, ctx, ex,
			`printf 'package app\n\nconst Version = "remote-v2-verified"\n' > src/app.go && printf 'package app\n\nfunc Helper() string { return "ok" }\n' > src/helper.go`)

		diffRep, err := bStore.Diff(ctx, workspace.DiffReq{
			WorkspaceID: mh.WorkspaceID,
			Policy:      policy,
			Fence:       fence1,
		})
		if err != nil || diffRep.Blocked || diffRep.CandidateSnapshotID == "" || diffRep.CandidateTreeOID == "" {
			t.Fatalf("clean remote Diff failed: err=%v rep=%+v", err, diffRep)
		}

		// TOCTOU attack in the remote sandbox AFTER Diff completed!
		mustExecRemote(t, ctx, ex,
			`printf 'package app\n\nconst Version = "REMOTE_TOCTOU_EVIL"\n' > src/app.go && printf 'BREACH\n' > docs/guide.md`)

		// Advance clock so l1 expires and worker-new takes over (fence_token=2).
		curTime = curTime.Add(20 * time.Second)
		l2, err := ds.AcquireSessionLease("remote:clean-promote", "worker-new", "headless", 60*time.Second, curTime)
		if err != nil {
			t.Fatalf("AcquireSessionLease l2: %v", err)
		}
		fence2 := workspace.LeaseFence{SessionKey: l2.SessionKey, HolderID: l2.HolderID, FenceToken: l2.FenceToken}

		// D4.4 stale fence MUST be rejected on BOTH Snapshot and ExportGit!
		if _, err := bStore.Snapshot(ctx, workspace.SnapshotReq{
			WorkspaceID: mh.WorkspaceID,
			Fence:       fence1,
		}); !errors.Is(err, workspace.ErrStaleFence) || !errors.Is(err, store.ErrLeaseLost) {
			t.Fatalf("Snapshot with stale fence: want ErrStaleFence + store.ErrLeaseLost, got %v", err)
		}
		if _, err := bStore.ExportGit(ctx, workspace.ExportGitReq{
			WorkspaceID:         mh.WorkspaceID,
			CandidateSnapshotID: diffRep.CandidateSnapshotID,
			TargetRef:           "promoted/remote-stale-must-not-exist",
			Fence:               fence1,
		}); !errors.Is(err, workspace.ErrStaleFence) || !errors.Is(err, store.ErrLeaseLost) {
			t.Fatalf("ExportGit with stale fence: want ErrStaleFence + store.ErrLeaseLost, got %v", err)
		}
		if gitRefExists(localRepo, "refs/heads/promoted/remote-stale-must-not-exist") {
			t.Fatalf("stale ExportGit must not create target ref")
		}

		// Promote the pinned verified snapshot with active fence2 -> exports cleanly into LOCAL repo!
		expClean, err := bStore.ExportGit(ctx, workspace.ExportGitReq{
			WorkspaceID:         mh.WorkspaceID,
			CandidateSnapshotID: diffRep.CandidateSnapshotID,
			TargetRef:           "promoted/remote-clean",
			Fence:               fence2,
		})
		if err != nil {
			t.Fatalf("ExportGit(clean remote): %v", err)
		}
		if expClean.VerifiedTreeOID != diffRep.CandidateTreeOID || !gitRefExists(localRepo, "refs/heads/promoted/remote-clean") {
			t.Fatalf("ExportGit did not publish verified branch in local repo: %+v", expClean)
		}

		gotApp := runGitLive(t, localRepo, "show", "refs/heads/promoted/remote-clean:src/app.go")
		if !strings.Contains(gotApp, "remote-v2-verified") || strings.Contains(gotApp, "REMOTE_TOCTOU_EVIL") {
			t.Fatalf("local promoted src/app.go mismatch (TOCTOU leaked?): %q", gotApp)
		}
		gotHelper := runGitLive(t, localRepo, "show", "refs/heads/promoted/remote-clean:src/helper.go")
		if !strings.Contains(gotHelper, `func Helper() string`) {
			t.Fatalf("local promoted src/helper.go missing: %q", gotHelper)
		}
		gotGuide := runGitLive(t, localRepo, "show", "refs/heads/promoted/remote-clean:docs/guide.md")
		if strings.TrimSpace(gotGuide) != "# Guide v1" {
			t.Fatalf("local promoted docs/guide.md was mutated: %q", gotGuide)
		}
		if len(sink.Events()) != 0 {
			t.Fatalf("expected 0 promote_rejected events on clean remote promotion, got %+v", sink.Events())
		}

		// Also verify authoritative Zone 1-private patch & bundle exports from the pinned snapshot.
		patchRes, err := bStore.ExportGit(ctx, workspace.ExportGitReq{
			WorkspaceID:         mh.WorkspaceID,
			CandidateSnapshotID: diffRep.CandidateSnapshotID,
			Format:              workspace.ExportFormatPatch,
			Fence:               fence2,
		})
		if err != nil || !strings.Contains(patchRes.Patch, "remote-v2-verified") || strings.Contains(patchRes.Patch, "REMOTE_TOCTOU_EVIL") {
			t.Fatalf("ExportFormatPatch mismatch: err=%v patch=%q", err, patchRes.Patch)
		}
		bndPath := filepath.Join(t.TempDir(), "remote-verified.bundle")
		bndRes, err := bStore.ExportGit(ctx, workspace.ExportGitReq{
			WorkspaceID:         mh.WorkspaceID,
			CandidateSnapshotID: diffRep.CandidateSnapshotID,
			Format:              workspace.ExportFormatBundle,
			BundlePath:          bndPath,
			Fence:               fence2,
		})
		if err != nil {
			t.Fatalf("ExportFormatBundle failed: %v", err)
		}
		runGitLive(t, localRepo, "bundle", "verify", bndRes.BundlePath)
	})
}

func TestGitBundleStoreHardeningEdgeCasesAndDriverLoss(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	driverBin := buildFakeDriverBinaryForWorkspace(t)
	localRepo := initLiveProofRepo(t)
	prov, sb, ex := startRemoteSandboxForTest(t, ctx, driverBin)

	sink := &liveEventSink{}
	bStore := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		Executor:                ex,
		ShadowRootDir:           t.TempDir(),
		PrivateStoreDir:         t.TempDir(),
		AllowUnfencedForTesting: true,
		EventSink:               sink,
	})
	t.Cleanup(func() { _ = bStore.Close(context.Background()) })

	// 1. Fork returns ErrNotImplemented; Rewind validates workspace existence.
	if _, err := bStore.Fork(ctx, workspace.ForkReq{}); !errors.Is(err, workspace.ErrNotImplemented) {
		t.Fatalf("Fork: want ErrNotImplemented, got %v", err)
	}
	if _, err := bStore.Rewind(ctx, workspace.RewindReq{}); !errors.Is(err, workspace.ErrWorkspaceNotFound) {
		t.Fatalf("Rewind empty req: want ErrWorkspaceNotFound, got %v", err)
	}

	// 2. Empty policy at Materialize fails closed with ErrPolicyUnbound.
	if _, err := bStore.Materialize(ctx, workspace.MaterializeReq{
		EnvID:    sb.SandboxID,
		RepoPath: localRepo,
	}); !errors.Is(err, workspace.ErrPolicyUnbound) {
		t.Fatalf("Materialize without Policy: want ErrPolicyUnbound, got %v", err)
	}

	policy := workspace.PathPolicy{
		ROPaths:     []string{"docs/"},
		DeniedPaths: []string{".git/hooks/"},
	}
	mh, err := bStore.Materialize(ctx, workspace.MaterializeReq{
		EnvID:    sb.SandboxID,
		RepoPath: localRepo,
		Policy:   policy,
		SpecHash: "spec-v1",
	})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}

	// 3. Mismatched policy at Diff fails closed with ErrPolicyMismatch.
	diffMis, misErr := bStore.Diff(ctx, workspace.DiffReq{
		WorkspaceID: mh.WorkspaceID,
		Policy:      workspace.PathPolicy{RWPaths: []string{"."}},
	})
	if !errors.Is(misErr, workspace.ErrPolicyMismatch) || !diffMis.Blocked {
		t.Fatalf("Diff with weakened policy: want ErrPolicyMismatch + Blocked=true, got err=%v rep=%+v", misErr, diffMis)
	}

	// 4. Remote rename of protected file + mode change + NTFS/case .GIT variant caught!
	sink.Reset()
	mustExecRemote(t, ctx, ex, `mv docs/guide.md src/stolen_guide.md && mkdir -p .GIT/hooks && printf 'evil' > .GIT/hooks/post-checkout`)
	rep, err := bStore.Diff(ctx, workspace.DiffReq{WorkspaceID: mh.WorkspaceID})
	if err != nil {
		t.Fatalf("Diff: %v", err)
	}
	if !rep.Blocked {
		t.Fatalf("expected Blocked=true for rename of ro_path and .GIT variant")
	}
	assertPromoteRejectedEventContains(t, sink.Events(), [][2]string{
		{"docs/guide.md", "ro_paths"},
		{".GIT/hooks/post-checkout", "denied_paths"},
	})

	// 5. Abrupt driver SIGKILL -> Snapshot & ExportGit fail closed!
	sink.Reset()
	if err := syscall.Kill(prov.Client().PID(), syscall.SIGKILL); err != nil {
		t.Fatalf("SIGKILL driver: %v", err)
	}
	// Wait briefly for driver death to propagate.
	deadline := time.Now().Add(2 * time.Second)
	for prov.Healthy() && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if _, err := bStore.Snapshot(ctx, workspace.SnapshotReq{WorkspaceID: mh.WorkspaceID}); !errors.Is(err, executor.ErrDriverLost) {
		t.Fatalf("Snapshot after driver SIGKILL: want ErrDriverLost, got %v", err)
	}
	expLost, lostErr := bStore.ExportGit(ctx, workspace.ExportGitReq{
		WorkspaceID: mh.WorkspaceID,
		TargetRef:   "promoted/after-sigkill",
	})
	if !errors.Is(lostErr, workspace.ErrPromotionRejected) || !expLost.Diff.Blocked {
		t.Fatalf("ExportGit after driver SIGKILL: want ErrPromotionRejected + Blocked=true, got err=%v res=%+v", lostErr, expLost)
	}
	if gitRefExists(localRepo, "refs/heads/promoted/after-sigkill") {
		t.Fatalf("ExportGit after driver SIGKILL must not create branch")
	}
}

func TestGitBundleStoreIgnoredModeAbsoluteSymlinkAndSubdirHydration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	driverBin := buildFakeDriverBinaryForWorkspace(t)
	localRepo := initLiveProofRepo(t)
	writeLiveFile(t, filepath.Join(localRepo, ".gitignore"), "docs/ignored.tmp\n", 0o644)
	runGitLive(t, localRepo, "add", ".gitignore")
	runGitLive(t, localRepo, "commit", "-q", "-m", "add gitignore")
	detachedSHA := strings.TrimSpace(runGitLive(t, localRepo, "rev-parse", "HEAD"))

	_, sb, ex := startRemoteSandboxForTest(t, ctx, driverBin)

	sink := &liveEventSink{}
	bStore := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ExecutorFactory: func(_ context.Context, _ string, envID string) (executor.WorkspaceExecutor, error) {
			if envID != sb.SandboxID {
				return nil, errors.New("unexpected envID: " + envID)
			}
			return ex, nil
		},
		ShadowRootDir:           t.TempDir(),
		PrivateStoreDir:         t.TempDir(),
		AllowUnfencedForTesting: true,
		EventSink:               sink,
	})
	t.Cleanup(func() { _ = bStore.Close(context.Background()) })

	mh, err := bStore.Materialize(ctx, workspace.MaterializeReq{
		EnvID:        sb.SandboxID,
		RepoPath:     localRepo,
		WorktreePath: "repos/app",
		Ref:          detachedSHA,
		Policy:       workspace.PathPolicy{ROPaths: []string{"docs/"}},
	})
	if err != nil {
		t.Fatalf("Materialize subdir + detached SHA: %v", err)
	}

	// Mutate inside remote subdir: gitignored file in ro_paths, chmod +x on ro_paths, and absolute symlink in rw.
	mustExecRemote(t, ctx, ex,
		`printf 'sneaky\n' > repos/app/docs/ignored.tmp && chmod +x repos/app/docs/guide.md && ln -s /etc/passwd repos/app/src/abs_link`)

	rep, err := bStore.Diff(ctx, workspace.DiffReq{WorkspaceID: mh.WorkspaceID})
	if err != nil {
		t.Fatalf("Diff: %v", err)
	}
	if !rep.Blocked {
		t.Fatalf("expected Blocked=true for gitignored ro file, mode change, and absolute symlink")
	}
	assertPromoteRejectedEventContains(t, sink.Events(), [][2]string{
		{"docs/ignored.tmp", "ro_paths"},
		{"docs/guide.md", "ro_paths"},
		{"src/abs_link", "denied_paths"},
	})
}

// TestGitBundleStoreZone1DiffGateAuthoritativeDespiteDriverPathPolicyEnforced
// proves the non-negotiable Zone 1 invariant: even when a remote driver advertises
// capabilities.path_policy="enforced", GitBundleStore NEVER relaxes, skips, or
// downgrades its pre-promote Diff gate and still rejects ro_paths, denied_paths,
// and `.git/` internal mutations with ErrPromotionRejected + trusted C6 telemetry.
func TestGitBundleStoreZone1DiffGateAuthoritativeDespiteDriverPathPolicyEnforced(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	driverBin := buildFakeDriverBinaryForWorkspace(t)
	prov, err := remote.NewProvider(remote.Config{
		DriverBin:                     driverBin,
		DriverArgs:                    []string{"--isolation", "I3,I4", "--path-policy", "enforced"},
		MinIsolation:                  "I4",
		KeepaliveInterval:             100 * time.Millisecond,
		AllowShortKeepaliveForTesting: true,
	})
	if err != nil {
		t.Fatalf("remote.NewProvider: %v", err)
	}
	t.Cleanup(func() { _ = prov.Close() })

	sb, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I4"})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	rec, ok := prov.PolicyRecord(sb.SandboxID)
	if !ok || rec.DriverPathPolicy != sandboxdriver.PathPolicyEnforced || !rec.Zone1DiffGateAuthoritative {
		t.Fatalf("expected DriverPathPolicy=enforced and Zone1DiffGateAuthoritative=true, got ok=%v rec=%+v", ok, rec)
	}

	ex, err := prov.Executor(sb.SandboxID)
	if err != nil {
		t.Fatalf("Executor: %v", err)
	}

	localRepo := initLiveProofRepo(t)
	writeLiveFile(t, filepath.Join(localRepo, "secrets", "prod.key"), "secret-v1\n", 0o600)
	runGitLive(t, localRepo, "add", ".")
	runGitLive(t, localRepo, "commit", "-q", "-m", "add secrets")

	sink := &liveEventSink{}
	bStore := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		Executor:                ex,
		ShadowRootDir:           t.TempDir(),
		PrivateStoreDir:         t.TempDir(),
		AllowUnfencedForTesting: true,
		EventSink:               sink,
	})
	t.Cleanup(func() { _ = bStore.Close(context.Background()) })

	mh, err := bStore.Materialize(ctx, workspace.MaterializeReq{
		EnvID:    sb.SandboxID,
		RepoPath: localRepo,
		Policy: workspace.PathPolicy{
			ROPaths:     []string{"docs/"},
			DeniedPaths: []string{"secrets/"},
		},
		SpecHash: "spec-path-policy-enforced",
	})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}

	// Mutate ro_paths, denied_paths, AND `.git/` internals inside the remote sandbox.
	mustExecRemote(t, ctx, ex,
		`printf 'tampered-ro\n' > docs/guide.md && `+
			`printf 'tampered-denied\n' > secrets/prod.key && `+
			`mkdir -p .git/hooks && printf '#!/bin/sh\necho pwned\n' > .git/hooks/pre-commit && chmod +x .git/hooks/pre-commit`)

	expRes, expErr := bStore.ExportGit(ctx, workspace.ExportGitReq{
		WorkspaceID: mh.WorkspaceID,
		TargetRef:   "promoted/must-not-bypass-under-enforced-path-policy",
	})
	if !errors.Is(expErr, workspace.ErrPromotionRejected) || !expRes.Diff.Blocked {
		t.Fatalf("ExportGit under driver path_policy=enforced: want ErrPromotionRejected + Blocked=true, got err=%v res=%+v", expErr, expRes)
	}
	if gitRefExists(localRepo, "refs/heads/promoted/must-not-bypass-under-enforced-path-policy") {
		t.Fatalf("rejected promotion under path_policy=enforced MUST NOT create local branch")
	}
	assertPromoteRejectedEventContains(t, sink.Events(), [][2]string{
		{"docs/guide.md", "ro_paths"},
		{"secrets/prod.key", "denied_paths"},
		{".git/hooks/pre-commit", "denied_paths"},
	})
}

// TestGitBundleStoreGitWorkspaceCapabilityGating verifies that:
//  1. A driver explicitly advertising git_workspace=false causes GitBundleStore.Materialize
//     and RemoteExecutor git bundle/internals calls to fail closed with ErrNotSupported
//     rather than silently disabling `.git/` tamper auditing.
//  2. A legacy driver omitting git_workspace (nil) continues working seamlessly.
func TestGitBundleStoreGitWorkspaceCapabilityGating(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	driverBin := buildFakeDriverBinaryForWorkspace(t)

	t.Run("explicit_false_fails_closed_with_err_not_supported", func(t *testing.T) {
		prov, err := remote.NewProvider(remote.Config{
			DriverBin:        driverBin,
			DriverArgs:       []string{"--isolation", "I3,I4", "--disable-git-workspace"},
			MinIsolation:     "I4",
			DisableKeepalive: true,
		})
		if err != nil {
			t.Fatalf("remote.NewProvider: %v", err)
		}
		t.Cleanup(func() { _ = prov.Close() })

		sb, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I4"})
		if err != nil {
			t.Fatalf("CreateSandbox: %v", err)
		}
		ex, err := prov.Executor(sb.SandboxID)
		if err != nil {
			t.Fatalf("Executor: %v", err)
		}
		if ex.SupportsGitWorkspace() {
			t.Fatalf("expected RemoteExecutor.SupportsGitWorkspace() == false")
		}
		if _, err := ex.Download(ctx, executor.DownloadReq{IncludeGitInternals: true}); !errors.Is(err, executor.ErrNotSupported) {
			t.Fatalf("Download(IncludeGitInternals): want ErrNotSupported, got %v", err)
		}
		if _, err := ex.Download(ctx, executor.DownloadReq{AsGitBundle: true}); !errors.Is(err, executor.ErrNotSupported) {
			t.Fatalf("Download(AsGitBundle): want ErrNotSupported, got %v", err)
		}

		localRepo := initLiveProofRepo(t)
		bStore := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
			Executor:                ex,
			ShadowRootDir:           t.TempDir(),
			PrivateStoreDir:         t.TempDir(),
			AllowUnfencedForTesting: true,
		})
		t.Cleanup(func() { _ = bStore.Close(context.Background()) })

		if _, err := bStore.Materialize(ctx, workspace.MaterializeReq{
			EnvID:    sb.SandboxID,
			RepoPath: localRepo,
			Policy:   workspace.PathPolicy{ROPaths: []string{"docs/"}},
		}); !errors.Is(err, executor.ErrNotSupported) {
			t.Fatalf("GitBundleStore.Materialize on git_workspace=false driver: want ErrNotSupported, got %v", err)
		}
	})

	t.Run("omitted_nil_backward_compatible", func(t *testing.T) {
		prov, err := remote.NewProvider(remote.Config{
			DriverBin:        driverBin,
			DriverArgs:       []string{"--isolation", "I3,I4", "--omit-git-workspace"},
			MinIsolation:     "I4",
			DisableKeepalive: true,
		})
		if err != nil {
			t.Fatalf("remote.NewProvider: %v", err)
		}
		t.Cleanup(func() { _ = prov.Close() })

		sb, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I4"})
		if err != nil {
			t.Fatalf("CreateSandbox: %v", err)
		}
		ex, err := prov.Executor(sb.SandboxID)
		if err != nil {
			t.Fatalf("Executor: %v", err)
		}
		if !ex.SupportsGitWorkspace() {
			t.Fatalf("expected RemoteExecutor.SupportsGitWorkspace() == true when git_workspace omitted")
		}

		localRepo := initLiveProofRepo(t)
		bStore := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
			Executor:                ex,
			ShadowRootDir:           t.TempDir(),
			PrivateStoreDir:         t.TempDir(),
			AllowUnfencedForTesting: true,
		})
		t.Cleanup(func() { _ = bStore.Close(context.Background()) })

		mh, err := bStore.Materialize(ctx, workspace.MaterializeReq{
			EnvID:    sb.SandboxID,
			RepoPath: localRepo,
			Policy:   workspace.PathPolicy{ROPaths: []string{"docs/"}},
		})
		if err != nil {
			t.Fatalf("Materialize on legacy omitted git_workspace driver: %v", err)
		}
		rep, err := bStore.Diff(ctx, workspace.DiffReq{WorkspaceID: mh.WorkspaceID})
		if err != nil || rep.Blocked {
			t.Fatalf("Diff on legacy omitted git_workspace driver: err=%v rep=%+v", err, rep)
		}
	})
}

// TestGitBundleStoreRewindUndoAfterRehydratePreservesCleanDiffAndBlocksTampered verifies
// that rehydrating an earlier snapshot (after a remote rewind) into a fresh sandbox rebases
// other CLEAN historical snapshots (e.g. a pre-rewind snapshot for Undo) to the new sandbox's
// synthetic `.git/` baseline without falsely flagging `.git/HEAD` as tampering, while NEVER
// rebasing or laundering a historical snapshot that had genuine `.git/` tampering.
func TestGitBundleStoreRewindUndoAfterRehydratePreservesCleanDiffAndBlocksTampered(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	driverBin := buildFakeDriverBinaryForWorkspace(t)
	localRepo := initLiveProofRepo(t)
	prov, sb1, ex1 := startRemoteSandboxForTest(t, ctx, driverBin)

	bStore := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		Executor:                ex1,
		ShadowRootDir:           t.TempDir(),
		PrivateStoreDir:         t.TempDir(),
		AllowUnfencedForTesting: true,
	})
	t.Cleanup(func() { _ = bStore.Close(context.Background()) })

	mh, err := bStore.Materialize(ctx, workspace.MaterializeReq{
		EnvID:    sb1.SandboxID,
		RepoPath: localRepo,
		Policy:   workspace.PathPolicy{RWPaths: []string{"**"}, DeniedPaths: []string{".git/hooks/"}},
	})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}

	// Turn 1: clean write -> snap1.
	mustExecRemote(t, ctx, ex1, `printf 'turn-1-content\n' > a.txt`)
	snap1, err := bStore.Snapshot(ctx, workspace.SnapshotReq{WorkspaceID: mh.WorkspaceID})
	if err != nil {
		t.Fatalf("Snapshot turn 1: %v", err)
	}

	// Turn 2: clean edit -> snap2 (also serves as pre-rewind snapshot for Undo).
	mustExecRemote(t, ctx, ex1, `printf 'turn-2-content\n' > a.txt`)
	snap2, err := bStore.Snapshot(ctx, workspace.SnapshotReq{WorkspaceID: mh.WorkspaceID})
	if err != nil {
		t.Fatalf("Snapshot turn 2: %v", err)
	}

	// Also capture a genuinely tampered snapshot (modifies .git/hooks/pre-commit) -> snapTampered.
	mustExecRemote(t, ctx, ex1, `mkdir -p .git/hooks && printf '#!/bin/sh\necho pwn\n' > .git/hooks/pre-commit`)
	snapTampered, err := bStore.Snapshot(ctx, workspace.SnapshotReq{WorkspaceID: mh.WorkspaceID})
	if err != nil {
		t.Fatalf("Snapshot tampered: %v", err)
	}

	// Rewind to snap1 and rehydrate into a brand-new sandbox sb2 (creates synthetic snapshot commit HEAD).
	if _, err := bStore.Rewind(ctx, workspace.RewindReq{WorkspaceID: mh.WorkspaceID, CheckpointID: snap1.SnapshotID}); err != nil {
		t.Fatalf("Rewind to snap1: %v", err)
	}
	sb2, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I4"})
	if err != nil {
		t.Fatalf("CreateSandbox sb2: %v", err)
	}
	ex2, err := prov.Executor(sb2.SandboxID)
	if err != nil {
		t.Fatalf("Executor sb2: %v", err)
	}
	if _, err := bStore.Rehydrate(ctx, workspace.RehydrateReq{
		WorkspaceID: mh.WorkspaceID,
		EnvID:       sb2.SandboxID,
		SnapshotID:  snap1.SnapshotID,
		Executor:    ex2,
	}); err != nil {
		t.Fatalf("Rehydrate snap1 into sb2: %v", err)
	}

	// Undo back to clean snap2 -> Diff MUST NOT be blocked by a false `.git/HEAD` violation!
	if _, err := bStore.Rewind(ctx, workspace.RewindReq{WorkspaceID: mh.WorkspaceID, CheckpointID: snap2.SnapshotID}); err != nil {
		t.Fatalf("Rewind (undo) to snap2: %v", err)
	}
	repClean, err := bStore.Diff(ctx, workspace.DiffReq{
		WorkspaceID:         mh.WorkspaceID,
		CandidateSnapshotID: snap2.SnapshotID,
		IncludePatch:        true,
	})
	if err != nil {
		t.Fatalf("Diff snap2 after rehydrate: %v", err)
	}
	if repClean.Blocked {
		t.Fatalf("clean snap2 falsely blocked after rehydrate+undo: violations=%+v", repClean.Violations)
	}
	if !strings.Contains(repClean.Patch, "+turn-2-content") {
		t.Fatalf("snap2 diff missing +turn-2-content: %s", repClean.Patch)
	}

	// Rewinding to snapTampered MUST STILL be blocked (tampering NEVER laundered by rehydrate!).
	if _, err := bStore.Rewind(ctx, workspace.RewindReq{WorkspaceID: mh.WorkspaceID, CheckpointID: snapTampered.SnapshotID}); err != nil {
		t.Fatalf("Rewind to snapTampered: %v", err)
	}
	repBad, err := bStore.Diff(ctx, workspace.DiffReq{
		WorkspaceID:         mh.WorkspaceID,
		CandidateSnapshotID: snapTampered.SnapshotID,
	})
	if err != nil {
		t.Fatalf("Diff snapTampered: %v", err)
	}
	if !repBad.Blocked || len(repBad.Violations) == 0 {
		t.Fatalf("tampered snapshot was laundered by rehydrate! rep=%+v", repBad)
	}
}
