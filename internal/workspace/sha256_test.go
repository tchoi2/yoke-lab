package workspace_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/executor"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
)

func initRepoWithObjectFormat(t *testing.T, format string) string {
	t.Helper()
	repoDir := filepath.Join(t.TempDir(), "repo-"+format)
	if err := os.MkdirAll(filepath.Join(repoDir, "src"), 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	runGitLive(t, repoDir, "init", "-q", "--object-format="+format)
	runGitLive(t, repoDir, "checkout", "-q", "-b", "main")
	if err := os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("# test repo ("+format+")\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "src", "app.go"), []byte("package app\n\nfunc Version() string { return \""+format+"\" }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "src", "run.sh"), []byte("#!/bin/sh\necho ok\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	runGitLive(t, repoDir, "add", ".")
	runGitLive(t, repoDir, "commit", "-q", "-m", "initial "+format+" commit")
	gotFmt := strings.TrimSpace(runGitLive(t, repoDir, "rev-parse", "--show-object-format"))
	if gotFmt != format {
		t.Fatalf("expected repo object format %q, got %q", format, gotFmt)
	}
	return repoDir
}

func expectedOIDLen(format string) int {
	if format == workspace.ObjectFormatSHA256 {
		return 64
	}
	return 40
}

func TestGitWorktreeStore_SHA1AndSHA256_FullLifecycle(t *testing.T) {
	for _, format := range []string{workspace.ObjectFormatSHA1, workspace.ObjectFormatSHA256} {
		t.Run(format, func(t *testing.T) {
			ctx := context.Background()
			repoDir := initRepoWithObjectFormat(t, format)

			ds, err := store.OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
			if err != nil {
				t.Fatalf("OpenDaemonStore: %v", err)
			}
			t.Cleanup(func() { _ = ds.Close() })

			now := time.Now().UTC()
			lease, err := ds.AcquireSessionLease("wt:"+format, "worker-1", "headless", 30*time.Second, now)
			if err != nil {
				t.Fatalf("AcquireSessionLease: %v", err)
			}
			fence := workspace.LeaseFence{
				SessionKey: lease.SessionKey,
				HolderID:   lease.HolderID,
				FenceToken: lease.FenceToken,
			}

			wsStore := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
				RootDir:         t.TempDir(),
				PrivateStoreDir: t.TempDir(),
				FenceValidator:  &workspace.StoreFenceValidator{Store: ds, Now: func() time.Time { return now }},
			})
			t.Cleanup(func() { _ = wsStore.Close(context.Background()) })

			pol := workspace.PathPolicy{RWPaths: []string{"src/**", "docs/**"}}
			mh, err := wsStore.Materialize(ctx, workspace.MaterializeReq{
				WorkspaceID: "ws_local_" + format,
				RepoPath:    repoDir,
				Ref:         "HEAD",
				Policy:      pol,
				Fence:       fence,
			})
			if err != nil {
				t.Fatalf("Materialize(%s): %v", format, err)
			}
			if mh.ObjectFormat != format {
				t.Fatalf("MountHandle.ObjectFormat=%q, want %q", mh.ObjectFormat, format)
			}
			wantLen := expectedOIDLen(format)
			if len(mh.BaseTreeOID) != wantLen || len(mh.BaseCommitOID) != wantLen {
				t.Fatalf("expected %d-hex OIDs for %s, got tree=%q commit=%q", wantLen, format, mh.BaseTreeOID, mh.BaseCommitOID)
			}

			// Mutate allowed files: modify regular file, add executable file, add safe symlink.
			if err := os.WriteFile(filepath.Join(mh.WorktreePath, "src", "app.go"),
				[]byte("package app\n\nfunc Version() string { return \""+format+"-v2\" }\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join(mh.WorktreePath, "docs"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(mh.WorktreePath, "docs", "note.txt"), []byte("hello "+format+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("note.txt", filepath.Join(mh.WorktreePath, "docs", "latest.txt")); err != nil {
				t.Fatal(err)
			}

			snap, err := wsStore.Snapshot(ctx, workspace.SnapshotReq{
				WorkspaceID: mh.WorkspaceID,
				Fence:       fence,
			})
			if err != nil {
				t.Fatalf("Snapshot(%s): %v", format, err)
			}
			if snap.ObjectFormat != format {
				t.Fatalf("Snapshot.ObjectFormat=%q, want %q", snap.ObjectFormat, format)
			}
			if len(snap.TreeOID) != wantLen {
				t.Fatalf("Snapshot.TreeOID len=%d, want %d (%q)", len(snap.TreeOID), wantLen, snap.TreeOID)
			}

			diffRep, err := wsStore.Diff(ctx, workspace.DiffReq{
				WorkspaceID:         mh.WorkspaceID,
				CandidateSnapshotID: snap.SnapshotID,
				Policy:              pol,
				Fence:               fence,
			})
			if err != nil {
				t.Fatalf("Diff(%s): %v", format, err)
			}
			if diffRep.Blocked || len(diffRep.Violations) > 0 {
				t.Fatalf("unexpected diff violations: %+v", diffRep)
			}
			if len(diffRep.Changes) != 3 {
				t.Fatalf("expected 3 changes, got %+v", diffRep.Changes)
			}

			// 1. ExportFormatPatch
			patchRes, err := wsStore.ExportGit(ctx, workspace.ExportGitReq{
				WorkspaceID:         mh.WorkspaceID,
				CandidateSnapshotID: snap.SnapshotID,
				Policy:              pol,
				Format:              workspace.ExportFormatPatch,
				Fence:               fence,
			})
			if err != nil {
				t.Fatalf("ExportGit(patch, %s): %v", format, err)
			}
			if !strings.Contains(patchRes.Patch, format+"-v2") || !strings.Contains(patchRes.Patch, "docs/note.txt") {
				t.Fatalf("patch missing expected changes:\n%s", patchRes.Patch)
			}

			// 2. ExportFormatBundle
			bundlePath := filepath.Join(t.TempDir(), "export-"+format+".bundle")
			bundleRes, err := wsStore.ExportGit(ctx, workspace.ExportGitReq{
				WorkspaceID:         mh.WorkspaceID,
				CandidateSnapshotID: snap.SnapshotID,
				Policy:              pol,
				Format:              workspace.ExportFormatBundle,
				BundlePath:          bundlePath,
				TargetRef:           "refs/heads/promoted-" + format,
				Fence:               fence,
			})
			if err != nil {
				t.Fatalf("ExportGit(bundle, %s): %v", format, err)
			}
			if len(bundleRes.CommitOID) != wantLen {
				t.Fatalf("bundle CommitOID len=%d, want %d", len(bundleRes.CommitOID), wantLen)
			}
			rawBundle, err := os.ReadFile(bundlePath)
			if err != nil {
				t.Fatal(err)
			}
			if format == workspace.ObjectFormatSHA256 {
				if !bytes.HasPrefix(rawBundle, []byte("# v3 git bundle\n")) || !bytes.Contains(rawBundle[:128], []byte("@object-format=sha256")) {
					t.Fatalf("sha256 bundle missing v3/@object-format=sha256 header: %q", string(rawBundle[:min(len(rawBundle), 128)]))
				}
			}
			verifyDir := t.TempDir()
			runGitLive(t, verifyDir, "init", "--bare", "-q", "--object-format="+format)
			runGitLive(t, verifyDir, "bundle", "verify", bundlePath)

			// 3. ExportFormatBranch (back into local source repo of the same format!)
			branchRef := "refs/heads/yoke-promoted-" + format
			branchRes, err := wsStore.ExportGit(ctx, workspace.ExportGitReq{
				WorkspaceID:         mh.WorkspaceID,
				CandidateSnapshotID: snap.SnapshotID,
				Policy:              pol,
				Format:              workspace.ExportFormatBranch,
				TargetRef:           branchRef,
				CommitMessage:       "promote " + format,
				Fence:               fence,
			})
			if err != nil {
				t.Fatalf("ExportGit(branch, %s): %v", format, err)
			}
			if len(branchRes.CommitOID) != wantLen {
				t.Fatalf("branch CommitOID len=%d, want %d", len(branchRes.CommitOID), wantLen)
			}
			gotApp := runGitLive(t, repoDir, "show", branchRef+":src/app.go")
			if !strings.Contains(gotApp, format+"-v2") {
				t.Fatalf("exported branch src/app.go=%q, want %s-v2", gotApp, format)
			}
			gotNote := runGitLive(t, repoDir, "show", branchRef+":docs/note.txt")
			if gotNote != "hello "+format+"\n" {
				t.Fatalf("exported branch docs/note.txt=%q", gotNote)
			}
		})
	}
}

// rejectObjectFormatFlagExecutor wraps a WorkspaceExecutor to faithfully emulate
// an older git (< 2.29, e.g. Debian buster git 2.20): `git --version` returns fakeVersion,
// and ANY git invocation containing `--object-format` fails with exit 129.
type rejectObjectFormatFlagExecutor struct {
	executor.WorkspaceExecutor
	fakeVersion string
}

func (e *rejectObjectFormatFlagExecutor) Exec(ctx context.Context, req executor.ExecReq) (executor.ExecResp, error) {
	if len(req.Argv) >= 2 && req.Argv[0] == "git" && req.Argv[1] == "--version" {
		return executor.ExecResp{Stdout: e.fakeVersion + "\n", ExitCode: 0}, nil
	}
	if len(req.Argv) > 0 && req.Argv[0] == "git" {
		for _, a := range req.Argv[1:] {
			if strings.Contains(a, "object-format") {
				return executor.ExecResp{
					Stderr:   "error: unknown option `object-format'\n",
					ExitCode: 129,
				}, nil
			}
		}
	}
	return e.WorkspaceExecutor.Exec(ctx, req)
}

// failingGitVersionExecutor returns a non-zero exit code (e.g. 126/127/137 during container
// cold start) or transport error on `git --version`.
type failingGitVersionExecutor struct {
	executor.WorkspaceExecutor
	exitCode int
	execErr  error
}

func (e *failingGitVersionExecutor) Exec(ctx context.Context, req executor.ExecReq) (executor.ExecResp, error) {
	if len(req.Argv) >= 2 && req.Argv[0] == "git" && req.Argv[1] == "--version" {
		if e.execErr != nil {
			return executor.ExecResp{}, e.execErr
		}
		return executor.ExecResp{Stderr: "killed during cold start\n", ExitCode: e.exitCode}, nil
	}
	return e.WorkspaceExecutor.Exec(ctx, req)
}

func TestGitBundleStore_SHA1AndSHA256_FullLifecycle_HistoryAndTreeOnly(t *testing.T) {
	driverBin := buildFakeDriverBinaryForWorkspace(t)

	for _, format := range []string{workspace.ObjectFormatSHA1, workspace.ObjectFormatSHA256} {
		t.Run(format, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
			defer cancel()

			localRepo := initRepoWithObjectFormat(t, format)
			wantLen := expectedOIDLen(format)

			ds, err := store.OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
			if err != nil {
				t.Fatalf("OpenDaemonStore: %v", err)
			}
			t.Cleanup(func() { _ = ds.Close() })

			now := time.Now().UTC()
			lease, err := ds.AcquireSessionLease("bundle:"+format, "worker-1", "headless", 30*time.Second, now)
			if err != nil {
				t.Fatalf("AcquireSessionLease: %v", err)
			}
			fence := workspace.LeaseFence{
				SessionKey: lease.SessionKey,
				HolderID:   lease.HolderID,
				FenceToken: lease.FenceToken,
			}

			privDir := t.TempDir()
			shadowDir := t.TempDir()
			pol := workspace.PathPolicy{RWPaths: []string{"**"}}
			wsID := "ws_remote_" + format

			// --- Sandbox 1 (working-tree edits only, clean .git/): Materialize -> edit -> Snapshot ---
			prov1, sb1, ex1 := startRemoteSandboxForTest(t, ctx, driverBin)
			store1 := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
				Executor:        ex1,
				ShadowRootDir:   shadowDir,
				PrivateStoreDir: privDir,
				FenceValidator:  &workspace.StoreFenceValidator{Store: ds, Now: func() time.Time { return now }},
			})
			store1.SetPersistSnapshots(true)
			t.Cleanup(func() { _ = store1.Close(context.Background()) })

			mh1, err := store1.Materialize(ctx, workspace.MaterializeReq{
				WorkspaceID: wsID,
				EnvID:       sb1.SandboxID,
				RepoPath:    localRepo,
				Policy:      pol,
				Fence:       fence,
			})
			if err != nil {
				t.Fatalf("Materialize(%s): %v", format, err)
			}
			if mh1.ObjectFormat != format {
				t.Fatalf("Materialize MountHandle.ObjectFormat=%q, want %q", mh1.ObjectFormat, format)
			}
			gotRemoteFmt := strings.TrimSpace(execRemoteStdout(t, ctx, ex1, `git rev-parse --show-object-format`))
			if gotRemoteFmt != format {
				t.Fatalf("remote sandbox git object format=%q, want %q", gotRemoteFmt, format)
			}
			wantHeadOID := strings.TrimSpace(execRemoteStdout(t, ctx, ex1, `git rev-parse HEAD`))
			if len(wantHeadOID) != wantLen {
				t.Fatalf("remote HEAD OID len=%d, want %d (%q)", len(wantHeadOID), wantLen, wantHeadOID)
			}

			mustExecRemote(t, ctx, ex1, `
printf 'edited payload\n' >> src/app.go
printf 'new tracked candidate\n' > src/added.txt
printf 'untracked payload\n' > src/untracked.txt
`)

			snap1, err := store1.Snapshot(ctx, workspace.SnapshotReq{
				WorkspaceID: wsID,
				Fence:       fence,
			})
			if err != nil {
				t.Fatalf("Snapshot(%s): %v", format, err)
			}
			if snap1.ObjectFormat != format || len(snap1.TreeOID) != wantLen {
				t.Fatalf("unexpected snap1: format=%q tree=%q", snap1.ObjectFormat, snap1.TreeOID)
			}

			// Verify manifest persists object_format.
			manifestBytes, err := os.ReadFile(filepath.Join(privDir, wsID+".manifest.json"))
			if err != nil {
				t.Fatalf("read manifest: %v", err)
			}
			var mCheck struct {
				ObjectFormat string `json:"object_format"`
			}
			if err := json.Unmarshal(manifestBytes, &mCheck); err != nil || mCheck.ObjectFormat != format {
				t.Fatalf("manifest object_format=%q, want %q (err=%v)", mCheck.ObjectFormat, format, err)
			}

			// Destroy sandbox 1 and simulate fresh daemon restart (new GitBundleStore).
			_ = store1.Close(ctx)
			_ = prov1.DestroySandbox(ctx, sb1.SandboxID)
			_ = prov1.Close()

			// --- Sandbox 2: Fresh store Rehydrate WITH git history ---
			prov2, sb2, ex2 := startRemoteSandboxForTest(t, ctx, driverBin)
			defer func() {
				_ = prov2.DestroySandbox(context.Background(), sb2.SandboxID)
				_ = prov2.Close()
			}()
			store2 := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
				Executor:        ex2,
				ShadowRootDir:   shadowDir,
				PrivateStoreDir: privDir,
				FenceValidator:  &workspace.StoreFenceValidator{Store: ds, Now: func() time.Time { return now }},
			})
			store2.SetPersistSnapshots(true)
			t.Cleanup(func() { _ = store2.Close(context.Background()) })

			mh2, err := store2.Rehydrate(ctx, workspace.RehydrateReq{
				WorkspaceID: wsID,
				EnvID:       sb2.SandboxID,
				SnapshotID:  snap1.SnapshotID,
				Executor:    ex2,
				Policy:      pol,
				Fence:       fence,
			})
			if err != nil {
				t.Fatalf("Rehydrate(history, %s): %v", format, err)
			}
			if mh2.ObjectFormat != format {
				t.Fatalf("Rehydrate MountHandle.ObjectFormat=%q, want %q", mh2.ObjectFormat, format)
			}
			if len(mh2.Warnings) > 0 {
				t.Fatalf("unexpected history rehydrate warnings: %v", mh2.Warnings)
			}
			gotRehHead := strings.TrimSpace(execRemoteStdout(t, ctx, ex2, `git rev-parse HEAD`))
			if gotRehHead != wantHeadOID {
				t.Fatalf("rehydrated HEAD=%q, want %q", gotRehHead, wantHeadOID)
			}
			if gotUntracked := execRemoteStdout(t, ctx, ex2, `cat src/untracked.txt`); gotUntracked != "untracked payload\n" {
				t.Fatalf("rehydrated untracked=%q", gotUntracked)
			}

			// Diff + ExportGit (patch, bundle, branch) from rehydrated store!
			diffRep, err := store2.Diff(ctx, workspace.DiffReq{
				WorkspaceID:         wsID,
				CandidateSnapshotID: snap1.SnapshotID,
				Policy:              pol,
				Fence:               fence,
			})
			if err != nil || diffRep.Blocked || len(diffRep.Changes) != 3 {
				t.Fatalf("Diff after rehydrate(%s): blocked=%v changes=%+v violations=%+v err=%v",
					format, diffRep.Blocked, diffRep.Changes, diffRep.Violations, err)
			}

			patchRes, err := store2.ExportGit(ctx, workspace.ExportGitReq{
				WorkspaceID:         wsID,
				CandidateSnapshotID: snap1.SnapshotID,
				Policy:              pol,
				Format:              workspace.ExportFormatPatch,
				Fence:               fence,
			})
			if err != nil || !strings.Contains(patchRes.Patch, "untracked payload") {
				t.Fatalf("ExportGit(patch, %s): err=%v patch=%q", format, err, patchRes.Patch)
			}

			expBundlePath := filepath.Join(t.TempDir(), "remote-export-"+format+".bundle")
			if _, err := store2.ExportGit(ctx, workspace.ExportGitReq{
				WorkspaceID:         wsID,
				CandidateSnapshotID: snap1.SnapshotID,
				Policy:              pol,
				Format:              workspace.ExportFormatBundle,
				BundlePath:          expBundlePath,
				TargetRef:           "refs/heads/remote-bundle-" + format,
				Fence:               fence,
			}); err != nil {
				t.Fatalf("ExportGit(bundle, %s): %v", format, err)
			}

			expBranchRef := "refs/heads/remote-promoted-" + format
			if _, err := store2.ExportGit(ctx, workspace.ExportGitReq{
				WorkspaceID:         wsID,
				CandidateSnapshotID: snap1.SnapshotID,
				Policy:              pol,
				Format:              workspace.ExportFormatBranch,
				TargetRef:           expBranchRef,
				Fence:               fence,
			}); err != nil {
				t.Fatalf("ExportGit(branch, %s): %v", format, err)
			}
			if got := runGitLive(t, localRepo, "show", expBranchRef+":src/added.txt"); got != "new tracked candidate\n" {
				t.Fatalf("promoted branch src/added.txt=%q", got)
			}

			// --- Sandbox 3: Tree-only Rehydrate (remove persisted history bundle file) ---
			matches, _ := filepath.Glob(filepath.Join(mh1.PrivateGitDir, "yoke-snap-*.bundle"))
			for _, m := range matches {
				_ = os.Remove(m)
			}
			prov3, sb3, ex3 := startRemoteSandboxForTest(t, ctx, driverBin)
			defer func() {
				_ = prov3.DestroySandbox(context.Background(), sb3.SandboxID)
				_ = prov3.Close()
			}()
			store3 := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
				Executor:        ex3,
				ShadowRootDir:   shadowDir,
				PrivateStoreDir: privDir,
				FenceValidator:  &workspace.StoreFenceValidator{Store: ds, Now: func() time.Time { return now }},
			})
			store3.SetPersistSnapshots(true)
			t.Cleanup(func() { _ = store3.Close(context.Background()) })

			mh3, err := store3.Rehydrate(ctx, workspace.RehydrateReq{
				WorkspaceID: wsID,
				EnvID:       sb3.SandboxID,
				SnapshotID:  snap1.SnapshotID,
				Executor:    ex3,
				Policy:      pol,
				Fence:       fence,
			})
			if err != nil {
				t.Fatalf("Rehydrate(tree-only, %s): %v", format, err)
			}
			if mh3.ObjectFormat != format {
				t.Fatalf("tree-only MountHandle.ObjectFormat=%q, want %q", mh3.ObjectFormat, format)
			}
			if got := execRemoteStdout(t, ctx, ex3, `cat src/untracked.txt`); got != "untracked payload\n" {
				t.Fatalf("tree-only rehydrated untracked=%q", got)
			}
			if got := execRemoteStdout(t, ctx, ex3, `cat src/added.txt`); got != "new tracked candidate\n" {
				t.Fatalf("tree-only rehydrated added=%q", got)
			}

			// --- Sandbox 4 (sha256 only): Sandbox image with old git (< 2.29) falls back cleanly with warning and NO fake .git ---
			if format == workspace.ObjectFormatSHA256 {
				prov4, sb4, ex4Raw := startRemoteSandboxForTest(t, ctx, driverBin)
				defer func() {
					_ = prov4.DestroySandbox(context.Background(), sb4.SandboxID)
					_ = prov4.Close()
				}()
				ex4Old := &rejectObjectFormatFlagExecutor{WorkspaceExecutor: ex4Raw, fakeVersion: "git version 2.20.1"}
				sink := &liveEventSink{}
				store4 := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
					Executor:        ex4Old,
					ShadowRootDir:   shadowDir,
					PrivateStoreDir: privDir,
					EventSink:       sink,
					FenceValidator:  &workspace.StoreFenceValidator{Store: ds, Now: func() time.Time { return now }},
				})
				store4.SetPersistSnapshots(true)
				t.Cleanup(func() { _ = store4.Close(context.Background()) })

				mh4, err := store4.Rehydrate(ctx, workspace.RehydrateReq{
					WorkspaceID: wsID,
					EnvID:       sb4.SandboxID,
					SnapshotID:  snap1.SnapshotID,
					Executor:    ex4Old,
					Policy:      pol,
					Fence:       fence,
				})
				if err != nil {
					t.Fatalf("Rehydrate(old-sandbox-git fallback, sha256) MUST NOT wedge, got err: %v", err)
				}
				if len(mh4.Warnings) == 0 {
					t.Fatalf("expected recorded warning on old-sandbox-git fallback, got none")
				}
				foundEv := false
				for _, ev := range sink.Events() {
					if ev.Type == "workspace.rehydrate_history_fallback" {
						foundEv = true
					}
				}
				if !foundEv {
					t.Fatalf("expected workspace.rehydrate_history_fallback event on old-sandbox-git fallback")
				}
				if got := execRemoteStdout(t, ctx, ex4Raw, `cat src/untracked.txt`); got != "untracked payload\n" {
					t.Fatalf("old-sandbox-git fallback missing untracked file: %q", got)
				}
				// N1: Verify NO fake .git directory was synthesized in the old-git sandbox!
				if got := strings.TrimSpace(execRemoteStdout(t, ctx, ex4Raw, `if [ -e .git ]; then echo PRESENT; else echo ABSENT; fi`)); got != "ABSENT" {
					t.Fatalf("N1: direct tree-only fallback must NOT synthesize a fake .git dir, got %q", got)
				}
				// Subsequent Snapshot + Diff MUST still hash strictly in sha256!
				snapAfter, err := store4.Snapshot(ctx, workspace.SnapshotReq{
					WorkspaceID: wsID,
					Fence:       fence,
				})
				if err != nil {
					t.Fatalf("Snapshot after old-sandbox-git fallback: %v", err)
				}
				if snapAfter.ObjectFormat != workspace.ObjectFormatSHA256 || snapAfter.TreeOID != snap1.TreeOID {
					t.Fatalf("post-fallback snapshot format=%q tree=%q, want sha256 / %q", snapAfter.ObjectFormat, snapAfter.TreeOID, snap1.TreeOID)
				}
				diffAfter, err := store4.Diff(ctx, workspace.DiffReq{
					WorkspaceID:         wsID,
					CandidateSnapshotID: snapAfter.SnapshotID,
					Policy:              pol,
					Fence:               fence,
				})
				if err != nil || diffAfter.Blocked || len(diffAfter.Changes) != 3 {
					t.Fatalf("Diff after old-sandbox-git fallback: blocked=%v changes=%+v err=%v", diffAfter.Blocked, diffAfter.Changes, err)
				}
			}

			// --- Separate workspace: Git commits + branches + untracked preserved across Rehydrate ---
			histWsID := "ws_remote_hist_" + format
			provH1, sbH1, exH1 := startRemoteSandboxForTest(t, ctx, driverBin)
			storeH1 := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
				Executor:        exH1,
				ShadowRootDir:   shadowDir,
				PrivateStoreDir: privDir,
				FenceValidator:  &workspace.StoreFenceValidator{Store: ds, Now: func() time.Time { return now }},
			})
			storeH1.SetPersistSnapshots(true)
			t.Cleanup(func() { _ = storeH1.Close(context.Background()) })

			if _, err := storeH1.Materialize(ctx, workspace.MaterializeReq{
				WorkspaceID: histWsID,
				EnvID:       sbH1.SandboxID,
				RepoPath:    localRepo,
				Policy:      pol,
				Fence:       fence,
			}); err != nil {
				t.Fatalf("Materialize(history, %s): %v", format, err)
			}
			mustExecRemote(t, ctx, exH1, `
git config user.name "agent"
git config user.email "agent@example.invalid"
git checkout -b feature/sha-history
printf 'committed change\n' > src/committed.txt
git add src/committed.txt
git commit -m "remote commit in `+format+`"
printf 'uncommitted line\n' >> src/app.go
printf 'untracked payload\n' > src/untracked.txt
`)
			wantHistHead := strings.TrimSpace(execRemoteStdout(t, ctx, exH1, `git rev-parse HEAD`))
			snapH, err := storeH1.Snapshot(ctx, workspace.SnapshotReq{WorkspaceID: histWsID, Fence: fence})
			if err != nil {
				t.Fatalf("Snapshot(history, %s): %v", format, err)
			}
			_ = storeH1.Close(ctx)
			_ = provH1.DestroySandbox(ctx, sbH1.SandboxID)
			_ = provH1.Close()

			provH2, sbH2, exH2 := startRemoteSandboxForTest(t, ctx, driverBin)
			defer func() {
				_ = provH2.DestroySandbox(context.Background(), sbH2.SandboxID)
				_ = provH2.Close()
			}()
			storeH2 := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
				Executor:        exH2,
				ShadowRootDir:   shadowDir,
				PrivateStoreDir: privDir,
				FenceValidator:  &workspace.StoreFenceValidator{Store: ds, Now: func() time.Time { return now }},
			})
			storeH2.SetPersistSnapshots(true)
			t.Cleanup(func() { _ = storeH2.Close(context.Background()) })

			mhH2, err := storeH2.Rehydrate(ctx, workspace.RehydrateReq{
				WorkspaceID: histWsID,
				EnvID:       sbH2.SandboxID,
				SnapshotID:  snapH.SnapshotID,
				Executor:    exH2,
				Policy:      pol,
				Fence:       fence,
			})
			if err != nil {
				t.Fatalf("Rehydrate(branch+commit history, %s): %v", format, err)
			}
			if len(mhH2.Warnings) > 0 {
				t.Fatalf("unexpected history rehydrate warnings: %v", mhH2.Warnings)
			}
			if got := strings.TrimSpace(execRemoteStdout(t, ctx, exH2, `git rev-parse HEAD`)); got != wantHistHead {
				t.Fatalf("history rehydrated HEAD=%q, want %q", got, wantHistHead)
			}
			if got := strings.TrimSpace(execRemoteStdout(t, ctx, exH2, `git symbolic-ref --short HEAD`)); got != "feature/sha-history" {
				t.Fatalf("history rehydrated branch=%q, want feature/sha-history", got)
			}
			if got := execRemoteStdout(t, ctx, exH2, `cat src/untracked.txt`); got != "untracked payload\n" {
				t.Fatalf("history rehydrated untracked=%q", got)
			}
		})
	}
}

func TestObjectFormat_MismatchLegacyManifestAndVersionGuards(t *testing.T) {
	// 1. ParseGitVersion cases
	cases := []struct {
		raw   string
		maj   int
		min   int
		ok    bool
		sha25 bool
	}{
		{"git version 2.28.1", 2, 28, true, false},
		{"git version 2.29.0", 2, 29, true, true},
		{"git version 2.39.5 (Apple Git-154)", 2, 39, true, true},
		{"git version 2.56.0", 2, 56, true, true},
		{"git version 3.0.0-rc1", 3, 0, true, true},
		{"not a version", 0, 0, false, false},
	}
	for _, tc := range cases {
		maj, mn, ok := workspace.ParseGitVersion(tc.raw)
		if ok != tc.ok || maj != tc.maj || mn != tc.min {
			t.Fatalf("ParseGitVersion(%q) = (%d,%d,%v), want (%d,%d,%v)", tc.raw, maj, mn, ok, tc.maj, tc.min, tc.ok)
		}
	}

	// 2. Host git check succeeds on current host (>= 2.29)
	ctx := context.Background()
	if err := workspace.CheckHostGitSupportsFormat(ctx, workspace.ObjectFormatSHA256); err != nil {
		t.Fatalf("CheckHostGitSupportsFormat(sha256): %v", err)
	}
	if warn, err := workspace.ValidateHostGitForPersistedWorkspaces(ctx, t.TempDir()); err != nil || warn != "" {
		t.Fatalf("ValidateHostGitForPersistedWorkspaces: warn=%q err=%v", warn, err)
	}

	// 3. Missing repo returns ErrRepoNotFound; bad ref returns ErrInvalidRef.
	wsStore := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		RootDir:                 t.TempDir(),
		PrivateStoreDir:         t.TempDir(),
		AllowUnfencedForTesting: true,
	})
	t.Cleanup(func() { _ = wsStore.Close(ctx) })

	if _, err := wsStore.Materialize(ctx, workspace.MaterializeReq{
		RepoPath: filepath.Join(t.TempDir(), "does-not-exist"),
		Policy:   workspace.PathPolicy{RWPaths: []string{"**"}},
	}); !errors.Is(err, workspace.ErrRepoNotFound) {
		t.Fatalf("missing repo err=%v, want ErrRepoNotFound", err)
	}

	sha256Repo := initRepoWithObjectFormat(t, workspace.ObjectFormatSHA256)
	if _, err := wsStore.Materialize(ctx, workspace.MaterializeReq{
		RepoPath: sha256Repo,
		Ref:      "refs/heads/no-such-ref-xyz",
		Policy:   workspace.PathPolicy{RWPaths: []string{"**"}},
	}); !errors.Is(err, workspace.ErrInvalidRef) {
		t.Fatalf("bad ref err=%v, want ErrInvalidRef", err)
	}

	// 4. Manifest/store object-format mismatch returns ErrObjectFormatMismatch.
	driverBin := buildFakeDriverBinaryForWorkspace(t)
	ds, err := store.OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ds.Close() })
	now := time.Now().UTC()
	lease, err := ds.AcquireSessionLease("mismatch", "w1", "headless", 30*time.Second, now)
	if err != nil {
		t.Fatal(err)
	}
	fence := workspace.LeaseFence{SessionKey: lease.SessionKey, HolderID: lease.HolderID, FenceToken: lease.FenceToken}

	privDir := t.TempDir()
	shadowDir := t.TempDir()
	prov, sb, ex := startRemoteSandboxForTest(t, ctx, driverBin)
	defer func() {
		_ = prov.DestroySandbox(context.Background(), sb.SandboxID)
		_ = prov.Close()
	}()

	bs1 := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		Executor:        ex,
		ShadowRootDir:   shadowDir,
		PrivateStoreDir: privDir,
		FenceValidator:  &workspace.StoreFenceValidator{Store: ds, Now: func() time.Time { return now }},
	})
	bs1.SetPersistSnapshots(true)
	t.Cleanup(func() { _ = bs1.Close(context.Background()) })

	pol := workspace.PathPolicy{RWPaths: []string{"**"}}
	mh, err := bs1.Materialize(ctx, workspace.MaterializeReq{
		WorkspaceID: "ws_mismatch",
		EnvID:       sb.SandboxID,
		RepoPath:    sha256Repo,
		Policy:      pol,
		Fence:       fence,
	})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}
	snap, err := bs1.Snapshot(ctx, workspace.SnapshotReq{WorkspaceID: mh.WorkspaceID, Fence: fence})
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	_ = bs1.Close(ctx)

	// Tamper manifest object_format from sha256 -> sha1 while private store is sha256!
	mp := filepath.Join(privDir, "ws_mismatch.manifest.json")
	rawM, err := os.ReadFile(mp)
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.ReplaceAll(rawM, []byte(`"object_format": "sha256"`), []byte(`"object_format": "sha1"`))
	if err := os.WriteFile(mp, tampered, 0o600); err != nil {
		t.Fatal(err)
	}

	bs2 := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		Executor:        ex,
		ShadowRootDir:   shadowDir,
		PrivateStoreDir: privDir,
		FenceValidator:  &workspace.StoreFenceValidator{Store: ds, Now: func() time.Time { return now }},
	})
	bs2.SetPersistSnapshots(true)
	t.Cleanup(func() { _ = bs2.Close(context.Background()) })

	if verr := bs2.VerifySnapshot(ctx, "ws_mismatch", snap.SnapshotID); !errors.Is(verr, workspace.ErrObjectFormatMismatch) {
		t.Fatalf("expected ErrObjectFormatMismatch for tampered manifest format, got %v", verr)
	}

	// Restore manifest to sha256, and tamper persisted history bundle to a sha1 bundle -> ErrObjectFormatMismatch!
	if err := os.WriteFile(mp, rawM, 0o600); err != nil {
		t.Fatal(err)
	}
	sha1Repo := initRepoWithObjectFormat(t, workspace.ObjectFormatSHA1)
	sha1Bundle := filepath.Join(t.TempDir(), "sha1.bundle")
	runGitLive(t, sha1Repo, "bundle", "create", sha1Bundle, "HEAD")
	sha1BundleBytes, err := os.ReadFile(sha1Bundle)
	if err != nil {
		t.Fatal(err)
	}
	histBundles, _ := filepath.Glob(filepath.Join(mh.PrivateGitDir, "yoke-snap-*.bundle"))
	if len(histBundles) == 0 {
		t.Fatalf("expected persisted history bundle under %s", mh.PrivateGitDir)
	}
	if err := os.WriteFile(histBundles[0], sha1BundleBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	bs3 := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		Executor:        ex,
		ShadowRootDir:   shadowDir,
		PrivateStoreDir: privDir,
		FenceValidator:  &workspace.StoreFenceValidator{Store: ds, Now: func() time.Time { return now }},
	})
	bs3.SetPersistSnapshots(true)
	t.Cleanup(func() { _ = bs3.Close(context.Background()) })

	if _, rerr := bs3.PrepareRehydrate(ctx, workspace.RehydrateReq{
		WorkspaceID: "ws_mismatch",
		SnapshotID:  snap.SnapshotID,
		Policy:      pol,
		Fence:       fence,
	}); !errors.Is(rerr, workspace.ErrObjectFormatMismatch) {
		t.Fatalf("expected ErrObjectFormatMismatch when sha1 history bundle is fed to sha256 workspace, got %v", rerr)
	}

	// 5. Legacy manifest (missing object_format field) on a sha1 store loads cleanly!
	privLegacy := t.TempDir()
	provL, sbL, exL := startRemoteSandboxForTest(t, ctx, driverBin)
	defer func() {
		_ = provL.DestroySandbox(context.Background(), sbL.SandboxID)
		_ = provL.Close()
	}()
	bsL1 := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		Executor:        exL,
		ShadowRootDir:   t.TempDir(),
		PrivateStoreDir: privLegacy,
		FenceValidator:  &workspace.StoreFenceValidator{Store: ds, Now: func() time.Time { return now }},
	})
	bsL1.SetPersistSnapshots(true)
	t.Cleanup(func() { _ = bsL1.Close(context.Background()) })

	mhL, err := bsL1.Materialize(ctx, workspace.MaterializeReq{
		WorkspaceID: "ws_legacy_sha1",
		EnvID:       sbL.SandboxID,
		RepoPath:    sha1Repo,
		Policy:      pol,
		Fence:       fence,
	})
	if err != nil {
		t.Fatalf("Materialize(legacy sha1): %v", err)
	}
	snapL, err := bsL1.Snapshot(ctx, workspace.SnapshotReq{WorkspaceID: mhL.WorkspaceID, Fence: fence})
	if err != nil {
		t.Fatalf("Snapshot(legacy sha1): %v", err)
	}
	_ = bsL1.Close(ctx)

	mpL := filepath.Join(privLegacy, "ws_legacy_sha1.manifest.json")
	rawML, err := os.ReadFile(mpL)
	if err != nil {
		t.Fatal(err)
	}
	// Strip object_format fields to simulate a pre-PR manifest.
	var mMap map[string]any
	if err := json.Unmarshal(rawML, &mMap); err != nil {
		t.Fatal(err)
	}
	delete(mMap, "object_format")
	stripped, err := json.MarshalIndent(mMap, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mpL, stripped, 0o600); err != nil {
		t.Fatal(err)
	}

	bsL2 := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		Executor:        exL,
		ShadowRootDir:   t.TempDir(),
		PrivateStoreDir: privLegacy,
		FenceValidator:  &workspace.StoreFenceValidator{Store: ds, Now: func() time.Time { return now }},
	})
	bsL2.SetPersistSnapshots(true)
	t.Cleanup(func() { _ = bsL2.Close(context.Background()) })

	if err := bsL2.VerifySnapshot(ctx, "ws_legacy_sha1", snapL.SnapshotID); err != nil {
		t.Fatalf("legacy sha1 manifest without object_format MUST load cleanly, got: %v", err)
	}
}

// TestGitBundleStore_B1_OldGitRejectsObjectFormatFlag_SHA1WorksAndSHA256Handled pins B1:
// an older sandbox git (< 2.29) that exits 129 on `--object-format` MUST succeed for
// sha1 Materialize, Snapshot, Rehydrate (history), and Rehydrate (tree-only) because
// `--object-format` is omitted for sha1.
func TestGitBundleStore_B1_OldGitRejectsObjectFormatFlag_SHA1WorksAndSHA256Handled(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	driverBin := buildFakeDriverBinaryForWorkspace(t)
	sha1Repo := initRepoWithObjectFormat(t, workspace.ObjectFormatSHA1)
	sha256Repo := initRepoWithObjectFormat(t, workspace.ObjectFormatSHA256)

	ds, err := store.OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ds.Close() })
	now := time.Now().UTC()
	lease, err := ds.AcquireSessionLease("b1-oldgit", "w1", "headless", 30*time.Second, now)
	if err != nil {
		t.Fatal(err)
	}
	fence := workspace.LeaseFence{SessionKey: lease.SessionKey, HolderID: lease.HolderID, FenceToken: lease.FenceToken}
	pol := workspace.PathPolicy{RWPaths: []string{"**"}}
	privDir := t.TempDir()
	shadowDir := t.TempDir()

	// 1. SHA-1 Materialize + Snapshot on old git (rejects --object-format with exit 129).
	prov1, sb1, ex1Raw := startRemoteSandboxForTest(t, ctx, driverBin)
	defer func() {
		_ = prov1.DestroySandbox(context.Background(), sb1.SandboxID)
		_ = prov1.Close()
	}()
	ex1Old := &rejectObjectFormatFlagExecutor{WorkspaceExecutor: ex1Raw, fakeVersion: "git version 2.20.1"}
	bs1 := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		Executor:        ex1Old,
		ShadowRootDir:   shadowDir,
		PrivateStoreDir: privDir,
		FenceValidator:  &workspace.StoreFenceValidator{Store: ds, Now: func() time.Time { return now }},
	})
	bs1.SetPersistSnapshots(true)
	t.Cleanup(func() { _ = bs1.Close(context.Background()) })

	mh1, err := bs1.Materialize(ctx, workspace.MaterializeReq{
		WorkspaceID: "ws_b1_sha1",
		EnvID:       sb1.SandboxID,
		RepoPath:    sha1Repo,
		Policy:      pol,
		Fence:       fence,
	})
	if err != nil {
		t.Fatalf("B1: sha1 Materialize on git 2.20 MUST succeed without --object-format, got: %v", err)
	}
	mustExecRemote(t, ctx, ex1Raw, `printf 'edited on old git\n' > src/oldgit.txt`)
	snap1, err := bs1.Snapshot(ctx, workspace.SnapshotReq{WorkspaceID: "ws_b1_sha1", Fence: fence})
	if err != nil {
		t.Fatalf("B1: sha1 Snapshot on git 2.20: %v", err)
	}
	_ = bs1.Close(ctx)

	// 2. SHA-1 Rehydrate (history) on old git.
	prov2, sb2, ex2Raw := startRemoteSandboxForTest(t, ctx, driverBin)
	defer func() {
		_ = prov2.DestroySandbox(context.Background(), sb2.SandboxID)
		_ = prov2.Close()
	}()
	ex2Old := &rejectObjectFormatFlagExecutor{WorkspaceExecutor: ex2Raw, fakeVersion: "git version 2.20.1"}
	bs2 := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		Executor:        ex2Old,
		ShadowRootDir:   shadowDir,
		PrivateStoreDir: privDir,
		FenceValidator:  &workspace.StoreFenceValidator{Store: ds, Now: func() time.Time { return now }},
	})
	bs2.SetPersistSnapshots(true)
	t.Cleanup(func() { _ = bs2.Close(context.Background()) })

	if _, err := bs2.Rehydrate(ctx, workspace.RehydrateReq{
		WorkspaceID: "ws_b1_sha1",
		EnvID:       sb2.SandboxID,
		SnapshotID:  snap1.SnapshotID,
		Executor:    ex2Old,
		Policy:      pol,
		Fence:       fence,
	}); err != nil {
		t.Fatalf("B1: sha1 Rehydrate (history) on git 2.20 MUST succeed, got: %v", err)
	}
	if got := execRemoteStdout(t, ctx, ex2Raw, `cat src/oldgit.txt`); got != "edited on old git\n" {
		t.Fatalf("B1 history rehydrate content=%q", got)
	}
	_ = bs2.Close(ctx)

	// 3. SHA-1 Rehydrate (tree-only) on old git.
	matches, _ := filepath.Glob(filepath.Join(mh1.PrivateGitDir, "yoke-snap-*.bundle"))
	for _, m := range matches {
		_ = os.Remove(m)
	}
	prov3, sb3, ex3Raw := startRemoteSandboxForTest(t, ctx, driverBin)
	defer func() {
		_ = prov3.DestroySandbox(context.Background(), sb3.SandboxID)
		_ = prov3.Close()
	}()
	ex3Old := &rejectObjectFormatFlagExecutor{WorkspaceExecutor: ex3Raw, fakeVersion: "git version 2.20.1"}
	bs3 := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		Executor:        ex3Old,
		ShadowRootDir:   shadowDir,
		PrivateStoreDir: privDir,
		FenceValidator:  &workspace.StoreFenceValidator{Store: ds, Now: func() time.Time { return now }},
	})
	bs3.SetPersistSnapshots(true)
	t.Cleanup(func() { _ = bs3.Close(context.Background()) })

	if _, err := bs3.Rehydrate(ctx, workspace.RehydrateReq{
		WorkspaceID: "ws_b1_sha1",
		EnvID:       sb3.SandboxID,
		SnapshotID:  snap1.SnapshotID,
		Executor:    ex3Old,
		Policy:      pol,
		Fence:       fence,
	}); err != nil {
		t.Fatalf("B1: sha1 Rehydrate (tree-only) on git 2.20 MUST succeed, got: %v", err)
	}
	if got := execRemoteStdout(t, ctx, ex3Raw, `cat src/oldgit.txt`); got != "edited on old git\n" {
		t.Fatalf("B1 tree-only rehydrate content=%q", got)
	}

	// 4. SHA-256 Materialize on old git (2.20.1) returns typed ErrGitVersionUnsupported.
	prov4, sb4, ex4Raw := startRemoteSandboxForTest(t, ctx, driverBin)
	defer func() {
		_ = prov4.DestroySandbox(context.Background(), sb4.SandboxID)
		_ = prov4.Close()
	}()
	ex4Old := &rejectObjectFormatFlagExecutor{WorkspaceExecutor: ex4Raw, fakeVersion: "git version 2.20.1"}
	bs4 := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		Executor:        ex4Old,
		ShadowRootDir:   t.TempDir(),
		PrivateStoreDir: t.TempDir(),
		FenceValidator:  &workspace.StoreFenceValidator{Store: ds, Now: func() time.Time { return now }},
	})
	t.Cleanup(func() { _ = bs4.Close(context.Background()) })

	if _, err := bs4.Materialize(ctx, workspace.MaterializeReq{
		WorkspaceID: "ws_b1_sha256_old",
		EnvID:       sb4.SandboxID,
		RepoPath:    sha256Repo,
		Policy:      pol,
		Fence:       fence,
	}); !errors.Is(err, workspace.ErrGitVersionUnsupported) {
		t.Fatalf("B1: sha256 Materialize on git 2.20 MUST return ErrGitVersionUnsupported, got: %v", err)
	}
}

// TestObjectFormat_S2_S3_TransientExecErrorsStayUntyped pins S2 and S3:
//   - S3: non-zero `git --version` exit (126/127/137) or exec error MUST NOT be typed as ErrGitVersionUnsupported.
//   - S2: local git exec/spawn failures (e.g. git binary missing from PATH) MUST NOT be typed as
//     permanent ErrRepoNotFound, ErrObjectFormatMismatch, or ErrSnapshotNotFound.
func TestObjectFormat_S2_S3_TransientExecErrorsStayUntyped(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	driverBin := buildFakeDriverBinaryForWorkspace(t)
	sha256Repo := initRepoWithObjectFormat(t, workspace.ObjectFormatSHA256)

	ds, err := store.OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ds.Close() })
	now := time.Now().UTC()
	lease, err := ds.AcquireSessionLease("s2-s3", "w1", "headless", 30*time.Second, now)
	if err != nil {
		t.Fatal(err)
	}
	fence := workspace.LeaseFence{SessionKey: lease.SessionKey, HolderID: lease.HolderID, FenceToken: lease.FenceToken}
	pol := workspace.PathPolicy{RWPaths: []string{"**"}}

	// S3: Remote `git --version` exit 126/127/137 stays untyped (transient, NOT ErrGitVersionUnsupported).
	prov, sb, exRaw := startRemoteSandboxForTest(t, ctx, driverBin)
	defer func() {
		_ = prov.DestroySandbox(context.Background(), sb.SandboxID)
		_ = prov.Close()
	}()
	for _, code := range []int{126, 127, 137} {
		exFail := &failingGitVersionExecutor{WorkspaceExecutor: exRaw, exitCode: code}
		bs := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
			Executor:        exFail,
			ShadowRootDir:   t.TempDir(),
			PrivateStoreDir: t.TempDir(),
			FenceValidator:  &workspace.StoreFenceValidator{Store: ds, Now: func() time.Time { return now }},
		})
		_, merr := bs.Materialize(ctx, workspace.MaterializeReq{
			WorkspaceID: "ws_s3_exit_" + strconv.Itoa(code),
			EnvID:       sb.SandboxID,
			RepoPath:    sha256Repo,
			Policy:      pol,
			Fence:       fence,
		})
		_ = bs.Close(ctx)
		if merr == nil {
			t.Fatalf("S3: expected error on git --version exit %d, got nil", code)
		}
		if errors.Is(merr, workspace.ErrGitVersionUnsupported) {
			t.Fatalf("S3: git --version exit %d MUST stay transient (NOT ErrGitVersionUnsupported), got: %v", code, merr)
		}
	}

	// S2: Seed a valid persisted snapshot, then break PATH so local git cannot spawn ->
	// detectRepoObjectFormat and VerifySnapshot MUST return untyped transient errors, NOT permanent sentinels!
	privDir := t.TempDir()
	bsGood := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		Executor:        exRaw,
		ShadowRootDir:   t.TempDir(),
		PrivateStoreDir: privDir,
		FenceValidator:  &workspace.StoreFenceValidator{Store: ds, Now: func() time.Time { return now }},
	})
	bsGood.SetPersistSnapshots(true)
	t.Cleanup(func() { _ = bsGood.Close(context.Background()) })

	if _, err := bsGood.Materialize(ctx, workspace.MaterializeReq{
		WorkspaceID: "ws_s2_snap",
		EnvID:       sb.SandboxID,
		RepoPath:    sha256Repo,
		Policy:      pol,
		Fence:       fence,
	}); err != nil {
		t.Fatalf("S2 setup Materialize: %v", err)
	}
	snap, err := bsGood.Snapshot(ctx, workspace.SnapshotReq{WorkspaceID: "ws_s2_snap", Fence: fence})
	if err != nil {
		t.Fatalf("S2 setup Snapshot: %v", err)
	}

	// Replace PATH with an empty temp dir so `exec.Command("git", ...)` fails with exec.ErrNotFound!
	t.Setenv("PATH", t.TempDir())

	wsLocal := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		RootDir:                 t.TempDir(),
		PrivateStoreDir:         t.TempDir(),
		AllowUnfencedForTesting: true,
	})
	_, matErr := wsLocal.Materialize(ctx, workspace.MaterializeReq{
		RepoPath: sha256Repo,
		Policy:   pol,
	})
	if matErr == nil {
		t.Fatalf("S2: expected error when git binary is unavailable in PATH")
	}
	if errors.Is(matErr, workspace.ErrRepoNotFound) || errors.Is(matErr, workspace.ErrObjectFormatMismatch) || errors.Is(matErr, workspace.ErrGitVersionUnsupported) {
		t.Fatalf("S2: git exec failure MUST stay transient (untyped), got permanent sentinel: %v", matErr)
	}

	verErr := bsGood.VerifySnapshot(ctx, "ws_s2_snap", snap.SnapshotID)
	if verErr == nil {
		t.Fatalf("S2: expected error in VerifySnapshot when git binary is unavailable in PATH")
	}
	if errors.Is(verErr, workspace.ErrSnapshotNotFound) || errors.Is(verErr, workspace.ErrObjectFormatMismatch) || errors.Is(verErr, workspace.ErrGitVersionUnsupported) {
		t.Fatalf("S2: VerifySnapshot git exec failure MUST stay transient (untyped), got permanent sentinel: %v", verErr)
	}
}

// TestObjectFormat_StaticGrepGuard enforces Architect Constraint #2 and Nit N3:
// non-test Go production code must NOT contain hardcoded sha1-only assumptions:
// - crypto/sha1 outside internal/workspace/object_format.go
// - [0-9a-f]{40} regexes or hardcoded 40-char OID length comparisons (==, !=, <, >, <=, >=)
// - hardcoded --object-format=sha1
// - git init calls inside internal/workspace/ bypassing gitInitObjectFormatArgs
// - # v2 git bundle checks outside internal/workspace/object_format.go
func TestObjectFormat_StaticGrepGuard(t *testing.T) {
	repoRoot := findRepoRoot(t)

	reSHA1Import := regexp.MustCompile(`"crypto/sha1"`)
	reHex40 := regexp.MustCompile(`\[0-9a-fA-F?\]\{40\}|\[0-9a-f\]\{40\}|len\([^)]*(?:oid|OID|sha|SHA|hash|Hash|tree|Tree|commit|Commit|hex|Hex)[^)]*\)\s*(?:==|!=|<=|>=|<|>)\s*40\b`)
	reAnyLen40 := regexp.MustCompile(`len\([^)]*\)\s*(?:==|!=|<=|>=|<|>)\s*40\b`)
	reFuncHash := regexp.MustCompile(`^func\s+(?:\([^)]*\)\s*)?([A-Za-z0-9_]*)\s*\(`)
	reHardcodedSHA1Flag := regexp.MustCompile(`--object-format=sha1\b`)
	reBundleV2 := regexp.MustCompile(`# v2 git bundle`)
	reWorkspaceInit := regexp.MustCompile(`"init"\s*,`)

	scanDirs := []string{
		filepath.Join(repoRoot, "internal"),
		filepath.Join(repoRoot, "cmd"),
		filepath.Join(repoRoot, "pkg"),
	}

	var violations []string
	for _, root := range scanDirs {
		err := filepath.WalkDir(root, func(p string, d os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				return nil
			}
			if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			rel, rerr := filepath.Rel(repoRoot, p)
			if rerr != nil {
				return rerr
			}
			rel = filepath.ToSlash(rel)
			raw, rerr := os.ReadFile(p)
			if rerr != nil {
				return rerr
			}
			lines := strings.Split(string(raw), "\n")
			inHashFunc := false
			for idx, line := range lines {
				lineNo := idx + 1
				trimmed := strings.TrimSpace(line)
				if strings.HasPrefix(trimmed, "//") {
					continue
				}
				if m := reFuncHash.FindStringSubmatch(trimmed); len(m) == 2 {
					lowName := strings.ToLower(m[1])
					inHashFunc = strings.Contains(lowName, "sha") ||
						strings.Contains(lowName, "oid") ||
						strings.Contains(lowName, "hash") ||
						strings.Contains(lowName, "hex") ||
						strings.Contains(lowName, "commit")
				}
				if reSHA1Import.MatchString(line) && rel != "internal/workspace/object_format.go" {
					violations = append(violations, rel+":"+strconv.Itoa(lineNo)+": forbidden crypto/sha1 import outside object_format.go")
				}
				if reHex40.MatchString(line) || (inHashFunc && reAnyLen40.MatchString(line)) {
					violations = append(violations, rel+":"+strconv.Itoa(lineNo)+": hardcoded 40-char sha1 OID assumption: "+trimmed)
				}
				if reHardcodedSHA1Flag.MatchString(line) {
					violations = append(violations, rel+":"+strconv.Itoa(lineNo)+": hardcoded --object-format=sha1: "+trimmed)
				}
				if reBundleV2.MatchString(line) && rel != "internal/workspace/object_format.go" {
					violations = append(violations, rel+":"+strconv.Itoa(lineNo)+": hardcoded v2 git bundle check outside object_format.go: "+trimmed)
				}
				if strings.HasPrefix(rel, "internal/workspace/") && reWorkspaceInit.MatchString(line) {
					// Check this line or the next line uses gitInitObjectFormatArgs output (`initFmtArgs` / `shadowInitFmtArgs`).
					window := line
					if idx+1 < len(lines) {
						window += "\n" + lines[idx+1]
					}
					if !strings.Contains(window, "FmtArgs") && !strings.Contains(window, "--object-format=") {
						violations = append(violations, rel+":"+strconv.Itoa(lineNo)+": workspace git init without object-format handling: "+trimmed)
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", root, err)
		}
	}
	if len(violations) > 0 {
		t.Fatalf("object-format static guard violations:\n%s", strings.Join(violations, "\n"))
	}
}

func findRepoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("could not locate go.mod above %s", dir)
		}
		dir = parent
	}
}

var _ adapter.EventSink = (*liveEventSink)(nil)
