package workspace_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/workspace"
)

func initRepoWithFormat(t *testing.T, objFmt string) string {
	t.Helper()
	repo := filepath.Join(t.TempDir(), "repo-"+objFmt)
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(),
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=/dev/null",
			"GIT_AUTHOR_NAME=tester",
			"GIT_AUTHOR_EMAIL=tester@example.invalid",
			"GIT_COMMITTER_NAME=tester",
			"GIT_COMMITTER_EMAIL=tester@example.invalid",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	initArgs := []string{"init", "-b", "main"}
	if objFmt == workspace.ObjectFormatSHA256 {
		initArgs = append(initArgs, "--object-format=sha256")
	}
	runGit(initArgs...)
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("baseline\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "README.md")
	runGit("commit", "-m", "initial")
	return repo
}

func TestGitWorktreeStore_PersistAndRehydrateAcrossRestart_SHA1AndSHA256(t *testing.T) {
	ctx := context.Background()
	formats := []string{workspace.ObjectFormatSHA1}
	if err := workspace.CheckHostGitSupportsFormat(ctx, workspace.ObjectFormatSHA256); err == nil {
		formats = append(formats, workspace.ObjectFormatSHA256)
	}

	for _, objFmt := range formats {
		t.Run(objFmt, func(t *testing.T) {
			repo := initRepoWithFormat(t, objFmt)
			privDir := filepath.Join(t.TempDir(), "workspace-objects")
			policy := workspace.PathPolicy{RWPaths: []string{"**"}}
			wsID := "ws_persist_" + objFmt

			// Store 1: materialize + snapshot uncommitted file, then Close (simulating restart).
			st1 := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
				PrivateStoreDir:         privDir,
				AllowUnfencedForTesting: true,
			})
			st1.SetPersistSnapshots(true)

			mh, err := st1.Materialize(ctx, workspace.MaterializeReq{
				WorkspaceID:    wsID,
				EnvID:          "env_" + objFmt,
				RepoPath:       repo,
				WorktreePath:   repo,
				AttachExisting: true,
				Policy:         policy,
				SpecHash:       "spec_hash_1",
			})
			if err != nil {
				t.Fatalf("Materialize: %v", err)
			}
			if mh.ObjectFormat != objFmt {
				t.Fatalf("ObjectFormat=%q want %q", mh.ObjectFormat, objFmt)
			}

			// Write uncommitted edit before restart.
			if err := os.WriteFile(filepath.Join(repo, "recovered.txt"), []byte("uncommitted turn 1\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			snap1, err := st1.Snapshot(ctx, workspace.SnapshotReq{WorkspaceID: wsID})
			if err != nil {
				t.Fatalf("Snapshot 1: %v", err)
			}
			if err := st1.Close(ctx); err != nil {
				t.Fatalf("Close st1: %v", err)
			}

			// Store 2 (fresh instance against same PrivateStoreDir): MUST rehydrate lazily and serve Diff + ExportGit!
			st2 := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
				PrivateStoreDir:         privDir,
				AllowUnfencedForTesting: true,
			})
			st2.SetPersistSnapshots(true)
			defer func() { _ = st2.Close(ctx) }()

			if !st2.HasWorkspace(wsID) {
				t.Fatalf("expected HasWorkspace(%q)=true after restart", wsID)
			}
			if err := st2.VerifySnapshot(ctx, wsID, snap1.SnapshotID); err != nil {
				t.Fatalf("VerifySnapshot after restart: %v", err)
			}

			diffRep, err := st2.Diff(ctx, workspace.DiffReq{
				WorkspaceID:         wsID,
				CandidateSnapshotID: snap1.SnapshotID,
				IncludePatch:        true,
				Policy:              policy,
				SpecHash:            "spec_hash_1",
			})
			if err != nil {
				t.Fatalf("Diff after restart: %v", err)
			}
			if diffRep.Blocked || len(diffRep.Changes) != 1 || diffRep.Changes[0].Path != "recovered.txt" {
				t.Fatalf("unexpected DiffReport after restart: %+v", diffRep)
			}
			if !strings.Contains(diffRep.Patch, "+uncommitted turn 1") {
				t.Fatalf("expected patch to include uncommitted content, got:\n%s", diffRep.Patch)
			}

			// ExportGit (branch) after restart must succeed and persist exportedGitEntries.
			branchRef := "refs/heads/yoke/rehydrated-" + objFmt
			expBranch, err := st2.ExportGit(ctx, workspace.ExportGitReq{
				WorkspaceID:         wsID,
				CandidateSnapshotID: snap1.SnapshotID,
				Policy:              policy,
				SpecHash:            "spec_hash_1",
				TargetRef:           branchRef,
				Format:              workspace.ExportFormatBranch,
				CommitMessage:       "promote after restart",
			})
			if err != nil {
				t.Fatalf("ExportGit(branch) after restart: %v", err)
			}
			if expBranch.CommitOID == "" {
				t.Fatalf("expected non-empty CommitOID from ExportGit(branch)")
			}

			// ExportGit (patch + bundle) after restart must also succeed.
			expPatch, err := st2.ExportGit(ctx, workspace.ExportGitReq{
				WorkspaceID:         wsID,
				CandidateSnapshotID: snap1.SnapshotID,
				Policy:              policy,
				SpecHash:            "spec_hash_1",
				Format:              workspace.ExportFormatPatch,
			})
			if err != nil || !strings.Contains(expPatch.Patch, "+uncommitted turn 1") {
				t.Fatalf("ExportGit(patch) after restart: res=%+v err=%v", expPatch, err)
			}

			bundlePath := filepath.Join(t.TempDir(), "out.bundle")
			expBundle, err := st2.ExportGit(ctx, workspace.ExportGitReq{
				WorkspaceID:         wsID,
				CandidateSnapshotID: snap1.SnapshotID,
				Policy:              policy,
				SpecHash:            "spec_hash_1",
				TargetRef:           "refs/heads/promoted",
				Format:              workspace.ExportFormatBundle,
				BundlePath:          bundlePath,
			})
			if err != nil || expBundle.BundlePath == "" {
				t.Fatalf("ExportGit(bundle) after restart: res=%+v err=%v", expBundle, err)
			}

			// Store 3 (second restart AFTER branch export): exportedGitEntries must survive
			// so capturing a new snapshot + Diff does not falsely flag the promoted branch ref as .git tampering!
			_ = st2.Close(ctx)
			st3 := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
				PrivateStoreDir:         privDir,
				AllowUnfencedForTesting: true,
			})
			st3.SetPersistSnapshots(true)
			defer func() { _ = st3.Close(ctx) }()

			if err := os.WriteFile(filepath.Join(repo, "second.txt"), []byte("turn 2 edit\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			snap2, err := st3.Snapshot(ctx, workspace.SnapshotReq{WorkspaceID: wsID})
			if err != nil {
				t.Fatalf("Snapshot 2 after second restart: %v", err)
			}
			diff2, err := st3.Diff(ctx, workspace.DiffReq{
				WorkspaceID:         wsID,
				CandidateSnapshotID: snap2.SnapshotID,
				Policy:              policy,
				SpecHash:            "spec_hash_1",
			})
			if err != nil || diff2.Blocked || len(diff2.Changes) != 2 {
				t.Fatalf("Diff 2 after branch export + restart: rep=%+v err=%v", diff2, err)
			}

			// Cleanup after restart removes both manifest and private object store.
			if err := st3.Cleanup(ctx, wsID); err != nil {
				t.Fatalf("Cleanup after restart: %v", err)
			}
			if _, statErr := os.Stat(filepath.Join(privDir, wsID+".manifest.json")); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("expected manifest removed by Cleanup, statErr=%v", statErr)
			}
			if _, statErr := os.Stat(mh.PrivateGitDir); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("expected privateGitDir removed by Cleanup, statErr=%v", statErr)
			}
		})
	}
}

func TestGitWorktreeStore_RehydrateFailClosedOnCorruptOrMissingStore(t *testing.T) {
	ctx := context.Background()
	repo := initRepoWithFormat(t, workspace.ObjectFormatSHA1)
	privDir := filepath.Join(t.TempDir(), "workspace-objects")
	policy := workspace.PathPolicy{RWPaths: []string{"**"}}
	wsID := "ws_corrupt_test"

	st1 := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		PrivateStoreDir:         privDir,
		AllowUnfencedForTesting: true,
	})
	st1.SetPersistSnapshots(true)
	mh, err := st1.Materialize(ctx, workspace.MaterializeReq{
		WorkspaceID:    wsID,
		RepoPath:       repo,
		WorktreePath:   repo,
		AttachExisting: true,
		Policy:         policy,
	})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}
	_ = st1.Close(ctx)

	// 1. Delete PrivateGitDir -> RehydrateWorkspace MUST fail closed with ErrWorkspaceNotFound.
	if err := os.RemoveAll(mh.PrivateGitDir); err != nil {
		t.Fatal(err)
	}
	st2 := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		PrivateStoreDir:         privDir,
		AllowUnfencedForTesting: true,
	})
	st2.SetPersistSnapshots(true)
	if err := st2.RehydrateWorkspace(wsID); !errors.Is(err, workspace.ErrWorkspaceNotFound) {
		t.Fatalf("expected ErrWorkspaceNotFound when privateGitDir missing, got %v", err)
	}

	// 2. Corrupt manifest JSON -> RehydrateWorkspace MUST fail closed with ErrUnsafeRestore.
	manifestPath := filepath.Join(privDir, wsID+".manifest.json")
	if err := os.WriteFile(manifestPath, []byte("{corrupt json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := st2.RehydrateWorkspace(wsID); !errors.Is(err, workspace.ErrUnsafeRestore) {
		t.Fatalf("expected ErrUnsafeRestore for corrupt manifest, got %v", err)
	}

	// 3. Missing manifest file -> wraps both ErrWorkspaceNotFound and ErrManifestNotFound.
	if err := os.Remove(manifestPath); err != nil {
		t.Fatal(err)
	}
	err = st2.RehydrateWorkspace(wsID)
	if !errors.Is(err, workspace.ErrWorkspaceNotFound) || !errors.Is(err, workspace.ErrManifestNotFound) {
		t.Fatalf("expected ErrWorkspaceNotFound + ErrManifestNotFound when manifest absent, got %v", err)
	}
}

func TestGitWorktreeStore_MaterializeLegacyFromHEAD_PreservesUncommittedDiff(t *testing.T) {
	ctx := context.Background()
	formats := []string{workspace.ObjectFormatSHA1}
	if err := workspace.CheckHostGitSupportsFormat(ctx, workspace.ObjectFormatSHA256); err == nil {
		formats = append(formats, workspace.ObjectFormatSHA256)
	}
	for _, objFmt := range formats {
		t.Run(objFmt, func(t *testing.T) {
			repo := initRepoWithFormat(t, objFmt)
			if err := os.WriteFile(filepath.Join(repo, "legacy_edit.txt"), []byte("pre-upgrade edit\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			privDir := filepath.Join(t.TempDir(), "workspace-objects")
			policy := workspace.PathPolicy{RWPaths: []string{"**"}}
			wsID := "ws_legacy_" + objFmt

			st := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
				PrivateStoreDir:         privDir,
				AllowUnfencedForTesting: true,
			})
			st.SetPersistSnapshots(true)
			defer func() { _ = st.Close(ctx) }()

			mh, recSnap, err := st.MaterializeLegacyFromHEAD(ctx, workspace.MaterializeReq{
				WorkspaceID:    wsID,
				RepoPath:       repo,
				WorktreePath:   repo,
				AttachExisting: true,
				Policy:         policy,
			})
			if err != nil {
				t.Fatalf("MaterializeLegacyFromHEAD: %v", err)
			}
			if mh.BaseSnapshotID == "" || recSnap.SnapshotID == "" || mh.BaseSnapshotID == recSnap.SnapshotID {
				t.Fatalf("expected distinct HEAD base and recovery snapshot IDs, got base=%q rec=%q", mh.BaseSnapshotID, recSnap.SnapshotID)
			}

			diffRep, err := st.Diff(ctx, workspace.DiffReq{
				WorkspaceID:         wsID,
				CandidateSnapshotID: recSnap.SnapshotID,
				IncludePatch:        true,
				Policy:              policy,
			})
			if err != nil {
				t.Fatalf("Diff: %v", err)
			}
			if diffRep.Blocked || len(diffRep.Changes) != 1 || diffRep.Changes[0].Path != "legacy_edit.txt" {
				t.Fatalf("expected diff showing legacy_edit.txt, got %+v", diffRep)
			}
			if !strings.Contains(diffRep.Patch, "+pre-upgrade edit") {
				t.Fatalf("expected patch containing pre-upgrade edit, got:\n%s", diffRep.Patch)
			}
		})
	}
}

func runTestGit(t *testing.T, dir string, extraEnv []string, stdin []byte, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	if dir != "" {
		cmd.Dir = dir
	}
	env := append(os.Environ(),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_AUTHOR_NAME=tester",
		"GIT_AUTHOR_EMAIL=tester@example.invalid",
		"GIT_COMMITTER_NAME=tester",
		"GIT_COMMITTER_EMAIL=tester@example.invalid",
		"GIT_ALLOW_PROTOCOL=file",
		"GIT_PROTOCOL_FROM_USER=1",
	)
	env = append(env, extraEnv...)
	cmd.Env = env
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return string(out)
}

func snapshotWorktreeFingerprint(t *testing.T, repo string) string {
	t.Helper()
	var b strings.Builder
	b.WriteString(runTestGit(t, repo, nil, nil, "rev-parse", "HEAD"))
	b.WriteString(runTestGit(t, repo, nil, nil, "status", "--porcelain=v2", "--ignored", "--untracked-files=all"))
	b.WriteString(runTestGit(t, repo, nil, nil, "diff", "--cached"))
	b.WriteString(runTestGit(t, repo, nil, nil, "stash", "list"))
	_ = filepath.Walk(repo, func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || strings.Contains(p, string(filepath.Separator)+".git"+string(filepath.Separator)) {
			return nil
		}
		raw, _ := os.ReadFile(p)
		b.WriteString(p + "=" + string(raw) + "\n")
		return nil
	})
	return b.String()
}

func TestGitWorktreeStore_MaterializeLegacyFromHEAD_DoesNotMutateWorktree(t *testing.T) {
	ctx := context.Background()
	repo := initRepoWithFormat(t, workspace.ObjectFormatSHA1)
	if err := os.WriteFile(filepath.Join(repo, ".gitignore"), []byte("*.log\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, repo, nil, nil, "add", ".gitignore")
	runTestGit(t, repo, nil, nil, "commit", "-qm", "ignore")
	runTestGit(t, repo, nil, nil, "checkout", "-q", "--detach", "HEAD")
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("staged change\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, repo, nil, nil, "add", "README.md")
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("staged change\nplus unstaged\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "untracked.txt"), []byte("untracked\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "build.log"), []byte("ignored output\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	before := snapshotWorktreeFingerprint(t, repo)

	st := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		PrivateStoreDir:         filepath.Join(t.TempDir(), "objs"),
		AllowUnfencedForTesting: true,
	})
	st.SetPersistSnapshots(true)
	defer func() { _ = st.Close(ctx) }()

	pol := workspace.PathPolicy{RWPaths: []string{"**"}}
	_, rec, err := st.MaterializeLegacyFromHEAD(ctx, workspace.MaterializeReq{
		WorkspaceID:    "ws_legacy_nomut",
		RepoPath:       repo,
		WorktreePath:   repo,
		AttachExisting: true,
		Policy:         pol,
	})
	if err != nil {
		t.Fatalf("MaterializeLegacyFromHEAD: %v", err)
	}
	if after := snapshotWorktreeFingerprint(t, repo); before != after {
		t.Fatalf("legacy attach mutated worktree:\nBEFORE:\n%s\nAFTER:\n%s", before, after)
	}

	diffRep, err := st.Diff(ctx, workspace.DiffReq{
		WorkspaceID:         "ws_legacy_nomut",
		CandidateSnapshotID: rec.SnapshotID,
		IncludePatch:        true,
		Policy:              pol,
	})
	if err != nil {
		t.Fatalf("Diff: %v", err)
	}
	if diffRep.Blocked || !strings.Contains(diffRep.Patch, "plus unstaged") {
		t.Fatalf("expected unstaged edit in recovery diff, blocked=%v patch=\n%s", diffRep.Blocked, diffRep.Patch)
	}
}

func TestGitWorktreeStore_MaterializeLegacyFromHEAD_ShallowClone(t *testing.T) {
	ctx := context.Background()
	formats := []string{workspace.ObjectFormatSHA1}
	if err := workspace.CheckHostGitSupportsFormat(ctx, workspace.ObjectFormatSHA256); err == nil {
		formats = append(formats, workspace.ObjectFormatSHA256)
	}
	for _, objFmt := range formats {
		t.Run(objFmt, func(t *testing.T) {
			src := initRepoWithFormat(t, objFmt)
			for i := 0; i < 3; i++ {
				if err := os.WriteFile(filepath.Join(src, "f.txt"), []byte(strings.Repeat("x", i+1)+"\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				runTestGit(t, src, nil, nil, "add", "f.txt")
				runTestGit(t, src, nil, nil, "commit", "-qm", fmt.Sprintf("c%d", i))
			}
			dst := filepath.Join(t.TempDir(), "shallow-"+objFmt)
			runTestGit(t, t.TempDir(), nil, nil, "clone", "-q", "--depth=1", "file://"+src, dst)
			if err := os.WriteFile(filepath.Join(dst, "edit.txt"), []byte("shallow edit\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			before := snapshotWorktreeFingerprint(t, dst)

			st := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
				PrivateStoreDir:         filepath.Join(t.TempDir(), "objs"),
				AllowUnfencedForTesting: true,
			})
			st.SetPersistSnapshots(true)
			defer func() { _ = st.Close(ctx) }()

			pol := workspace.PathPolicy{RWPaths: []string{"**"}}
			_, rec, err := st.MaterializeLegacyFromHEAD(ctx, workspace.MaterializeReq{
				WorkspaceID:    "ws_shallow_" + objFmt,
				RepoPath:       dst,
				WorktreePath:   dst,
				AttachExisting: true,
				Policy:         pol,
			})
			if err != nil {
				t.Fatalf("shallow MaterializeLegacyFromHEAD(%s): %v", objFmt, err)
			}
			if snapshotWorktreeFingerprint(t, dst) != before {
				t.Fatalf("shallow worktree mutated")
			}
			diffRep, err := st.Diff(ctx, workspace.DiffReq{
				WorkspaceID:         "ws_shallow_" + objFmt,
				CandidateSnapshotID: rec.SnapshotID,
				IncludePatch:        true,
				Policy:              pol,
			})
			if err != nil || diffRep.Blocked || len(diffRep.Changes) != 1 || diffRep.Changes[0].Path != "edit.txt" {
				t.Fatalf("shallow Diff(%s): rep=%+v err=%v", objFmt, diffRep, err)
			}
		})
	}
}

func TestGitWorktreeStore_MaterializeLegacyFromHEAD_LargeHistoryBoundedByTreeSize(t *testing.T) {
	ctx := context.Background()
	formats := []string{workspace.ObjectFormatSHA1}
	if err := workspace.CheckHostGitSupportsFormat(ctx, workspace.ObjectFormatSHA256); err == nil {
		formats = append(formats, workspace.ObjectFormatSHA256)
	}
	const numCommits = 5000
	for _, objFmt := range formats {
		t.Run(objFmt, func(t *testing.T) {
			repo := initRepoWithFormat(t, objFmt)
			// Build a 5,000-commit history modifying a small file via git fast-import (tiny HEAD tree).
			branch := strings.TrimSpace(runTestGit(t, repo, nil, nil, "symbolic-ref", "HEAD"))
			var stream bytes.Buffer
			for i := 1; i <= numCommits; i++ {
				body := fmt.Sprintf("commit-value-%d\n", i)
				fmt.Fprintf(&stream, "commit %s\n", branch)
				fmt.Fprintf(&stream, "committer tester <tester@example.invalid> %d +0000\n", 1700000000+i)
				msg := fmt.Sprintf("c%d", i)
				fmt.Fprintf(&stream, "data %d\n%s\n", len(msg), msg)
				if i == 1 {
					fmt.Fprintf(&stream, "from %s^0\n", branch)
				}
				fmt.Fprintf(&stream, "M 100644 inline counter.txt\n")
				fmt.Fprintf(&stream, "data %d\n%s\n", len(body), body)
			}
			runTestGit(t, repo, nil, stream.Bytes(), "fast-import", "--quiet")
			runTestGit(t, repo, nil, nil, "reset", "--hard", "-q", "HEAD")

			if err := os.WriteFile(filepath.Join(repo, "uncommitted.txt"), []byte("after 5k commits\n"), 0o644); err != nil {
				t.Fatal(err)
			}

			st := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
				PrivateStoreDir:         filepath.Join(t.TempDir(), "objs"),
				AllowUnfencedForTesting: true,
			})
			st.SetPersistSnapshots(true)
			defer func() { _ = st.Close(ctx) }()

			pol := workspace.PathPolicy{RWPaths: []string{"**"}}
			start := time.Now()
			mh, rec, err := st.MaterializeLegacyFromHEAD(ctx, workspace.MaterializeReq{
				WorkspaceID:    "ws_5k_" + objFmt,
				RepoPath:       repo,
				WorktreePath:   repo,
				AttachExisting: true,
				Policy:         pol,
			})
			elapsed := time.Since(start)
			if err != nil {
				t.Fatalf("MaterializeLegacyFromHEAD(5k commits, %s): %v", objFmt, err)
			}
			t.Logf("MaterializeLegacyFromHEAD(%s, %d commits) took %s", objFmt, numCommits, elapsed.Round(time.Millisecond))

			// Verify private store contains ONLY HEAD^{tree} + recovery objects (NOT 5,000 commits!).
			countOut := runTestGit(t, "", []string{"GIT_DIR=" + mh.PrivateGitDir}, nil, "count-objects", "-v")
			totalObjs := 0
			for _, line := range strings.Split(countOut, "\n") {
				parts := strings.SplitN(line, ":", 2)
				if len(parts) != 2 {
					continue
				}
				k := strings.TrimSpace(parts[0])
				if k == "count" || k == "in-pack" {
					n, _ := strconv.Atoi(strings.TrimSpace(parts[1]))
					totalObjs += n
				}
			}
			t.Logf("private store object count (%s): %d (source repo has %d+ commits)", objFmt, totalObjs, numCommits)
			if totalObjs == 0 || totalObjs > 25 {
				t.Fatalf("expected private store object count bounded by HEAD tree (<=25), got %d:\n%s", totalObjs, countOut)
			}

			diffRep, err := st.Diff(ctx, workspace.DiffReq{
				WorkspaceID:         "ws_5k_" + objFmt,
				CandidateSnapshotID: rec.SnapshotID,
				IncludePatch:        true,
				Policy:              pol,
			})
			if err != nil || diffRep.Blocked || len(diffRep.Changes) != 1 || diffRep.Changes[0].Path != "uncommitted.txt" {
				t.Fatalf("Diff(5k commits, %s): rep=%+v err=%v", objFmt, diffRep, err)
			}
		})
	}
}

func TestGitWorktreeStore_MaterializeLegacyFromHEAD_UnbornHEADvsCorruptRepo(t *testing.T) {
	ctx := context.Background()
	pol := workspace.PathPolicy{RWPaths: []string{"**"}}

	t.Run("unborn_head_succeeds", func(t *testing.T) {
		repo := filepath.Join(t.TempDir(), "unborn")
		if err := os.MkdirAll(repo, 0o755); err != nil {
			t.Fatal(err)
		}
		runTestGit(t, repo, nil, nil, "init", "-q", "--object-format", workspace.ObjectFormatSHA1)
		if err := os.WriteFile(filepath.Join(repo, "draft.txt"), []byte("unborn work\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		st := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
			PrivateStoreDir:         filepath.Join(t.TempDir(), "objs"),
			AllowUnfencedForTesting: true,
		})
		st.SetPersistSnapshots(true)
		defer func() { _ = st.Close(ctx) }()

		mh, rec, err := st.MaterializeLegacyFromHEAD(ctx, workspace.MaterializeReq{
			WorkspaceID:    "ws_unborn",
			RepoPath:       repo,
			WorktreePath:   repo,
			AttachExisting: true,
			Policy:         pol,
		})
		if err != nil || mh.BaseSnapshotID == "" || rec.SnapshotID == "" {
			t.Fatalf("expected unborn HEAD attach to succeed, got mh=%+v rec=%+v err=%v", mh, rec, err)
		}
	})

	t.Run("corrupt_head_file_fails_closed", func(t *testing.T) {
		repo := initRepoWithFormat(t, workspace.ObjectFormatSHA1)
		if err := os.WriteFile(filepath.Join(repo, ".git", "HEAD"), []byte("not-a-valid-head\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		st := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
			PrivateStoreDir:         filepath.Join(t.TempDir(), "objs"),
			AllowUnfencedForTesting: true,
		})
		st.SetPersistSnapshots(true)
		defer func() { _ = st.Close(ctx) }()
		if _, _, err := st.MaterializeLegacyFromHEAD(ctx, workspace.MaterializeReq{
			WorkspaceID: "ws_corrupt_head", RepoPath: repo, WorktreePath: repo, AttachExisting: true, Policy: pol,
		}); err == nil {
			t.Fatalf("expected corrupt HEAD to fail closed")
		}
	})

	t.Run("missing_head_commit_object_fails_closed", func(t *testing.T) {
		repo := initRepoWithFormat(t, workspace.ObjectFormatSHA1)
		// Replace branch ref with a syntactically valid OID that does not exist in .git/objects.
		symRef := strings.TrimSpace(runTestGit(t, repo, nil, nil, "symbolic-ref", "HEAD"))
		headOID := strings.TrimSpace(runTestGit(t, repo, nil, nil, "rev-parse", "HEAD"))
		bogusOID := strings.Repeat("a", len(headOID))
		if bogusOID == headOID {
			bogusOID = strings.Repeat("b", len(headOID))
		}
		if err := os.WriteFile(filepath.Join(repo, ".git", filepath.FromSlash(symRef)), []byte(bogusOID+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		st := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
			PrivateStoreDir:         filepath.Join(t.TempDir(), "objs"),
			AllowUnfencedForTesting: true,
		})
		st.SetPersistSnapshots(true)
		defer func() { _ = st.Close(ctx) }()
		if _, _, err := st.MaterializeLegacyFromHEAD(ctx, workspace.MaterializeReq{
			WorkspaceID: "ws_missing_commit", RepoPath: repo, WorktreePath: repo, AttachExisting: true, Policy: pol,
		}); err == nil {
			t.Fatalf("expected missing HEAD commit object to fail closed instead of falling back to unborn")
		}
	})

	t.Run("corrupt_branch_ref_fails_closed", func(t *testing.T) {
		repo := initRepoWithFormat(t, workspace.ObjectFormatSHA1)
		symRef := strings.TrimSpace(runTestGit(t, repo, nil, nil, "symbolic-ref", "HEAD"))
		if err := os.WriteFile(filepath.Join(repo, ".git", filepath.FromSlash(symRef)), []byte("garbage-ref-bytes\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		st := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
			PrivateStoreDir:         filepath.Join(t.TempDir(), "objs"),
			AllowUnfencedForTesting: true,
		})
		st.SetPersistSnapshots(true)
		defer func() { _ = st.Close(ctx) }()
		if _, _, err := st.MaterializeLegacyFromHEAD(ctx, workspace.MaterializeReq{
			WorkspaceID: "ws_corrupt_ref", RepoPath: repo, WorktreePath: repo, AttachExisting: true, Policy: pol,
		}); err == nil {
			t.Fatalf("expected corrupt branch ref to fail closed")
		}
	})

	t.Run("missing_objects_dir_fails_closed", func(t *testing.T) {
		repo := initRepoWithFormat(t, workspace.ObjectFormatSHA1)
		if err := os.RemoveAll(filepath.Join(repo, ".git", "objects")); err != nil {
			t.Fatal(err)
		}
		st := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
			PrivateStoreDir:         filepath.Join(t.TempDir(), "objs"),
			AllowUnfencedForTesting: true,
		})
		st.SetPersistSnapshots(true)
		defer func() { _ = st.Close(ctx) }()
		if _, _, err := st.MaterializeLegacyFromHEAD(ctx, workspace.MaterializeReq{
			WorkspaceID: "ws_missing_objs", RepoPath: repo, WorktreePath: repo, AttachExisting: true, Policy: pol,
		}); err == nil {
			t.Fatalf("expected missing .git/objects to fail closed")
		}
	})
}

func TestGitWorktreeStore_MaterializeLegacyFromHEAD_RepoShapeMatrix(t *testing.T) {
	ctx := context.Background()
	pol := workspace.PathPolicy{RWPaths: []string{"**"}}

	attachAndVerify := func(t *testing.T, repo, wsID string, expectEditInDiff bool) {
		t.Helper()
		st := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
			PrivateStoreDir:         filepath.Join(t.TempDir(), "objs"),
			AllowUnfencedForTesting: true,
		})
		st.SetPersistSnapshots(true)
		defer func() { _ = st.Close(ctx) }()

		_, rec, err := st.MaterializeLegacyFromHEAD(ctx, workspace.MaterializeReq{
			WorkspaceID:    wsID,
			RepoPath:       repo,
			WorktreePath:   repo,
			AttachExisting: true,
			Policy:         pol,
		})
		if err != nil {
			t.Fatalf("MaterializeLegacyFromHEAD(%s): %v", wsID, err)
		}
		if err := st.VerifySnapshot(ctx, wsID, rec.SnapshotID); err != nil {
			t.Fatalf("VerifySnapshot(%s): %v", wsID, err)
		}
		diffRep, err := st.Diff(ctx, workspace.DiffReq{
			WorkspaceID:         wsID,
			CandidateSnapshotID: rec.SnapshotID,
			IncludePatch:        true,
			Policy:              pol,
		})
		if err != nil || diffRep.Blocked {
			t.Fatalf("Diff(%s): rep=%+v err=%v", wsID, diffRep, err)
		}
		if expectEditInDiff && !strings.Contains(diffRep.Patch, "+work") {
			t.Fatalf("expected +work in diff patch for %s, got:\n%s", wsID, diffRep.Patch)
		}
		bnd := filepath.Join(t.TempDir(), wsID+".bundle")
		if _, err := st.ExportGit(ctx, workspace.ExportGitReq{
			WorkspaceID:         wsID,
			CandidateSnapshotID: rec.SnapshotID,
			Policy:              pol,
			Format:              workspace.ExportFormatBundle,
			BundlePath:          bnd,
			CommitMessage:       "export " + wsID,
		}); err != nil {
			t.Fatalf("ExportGit(%s): %v", wsID, err)
		}
	}

	t.Run("zero_padded_filemode", func(t *testing.T) {
		repo := initRepoWithFormat(t, workspace.ObjectFormatSHA1)
		blob := strings.TrimSpace(runTestGit(t, repo, nil, []byte("hello\n"), "hash-object", "-w", "--stdin"))
		oidBytes, err := hex.DecodeString(blob)
		if err != nil {
			t.Fatal(err)
		}
		rawTree := append([]byte("0100644 old.txt\x00"), oidBytes...)
		tf := filepath.Join(t.TempDir(), "tree.raw")
		if err := os.WriteFile(tf, rawTree, 0o644); err != nil {
			t.Fatal(err)
		}
		tree := strings.TrimSpace(runTestGit(t, repo, nil, nil, "hash-object", "-t", "tree", "-w", "--literally", tf))
		commit := strings.TrimSpace(runTestGit(t, repo, nil, nil, "commit-tree", tree, "-m", "legacy-zp"))
		runTestGit(t, repo, nil, nil, "reset", "-q", "--hard", commit)
		if err := os.WriteFile(filepath.Join(repo, "edit.txt"), []byte("work\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		attachAndVerify(t, repo, "ws_mat_zp", true)
	})

	t.Run("partial_clone_missing_blobs_remote_gone", func(t *testing.T) {
		src := initRepoWithFormat(t, workspace.ObjectFormatSHA1)
		runTestGit(t, src, nil, nil, "config", "uploadpack.allowFilter", "true")
		if err := os.WriteFile(filepath.Join(src, "big.bin"), []byte(strings.Repeat("z", 5000)), 0o644); err != nil {
			t.Fatal(err)
		}
		runTestGit(t, src, nil, nil, "add", "big.bin")
		runTestGit(t, src, nil, nil, "commit", "-qm", "big")
		dst := filepath.Join(t.TempDir(), "partial")
		runTestGit(t, t.TempDir(), nil, nil, "clone", "-q", "--filter=blob:none", "--no-checkout", "file://"+src, dst)
		runTestGit(t, dst, nil, nil, "-c", "core.sparseCheckout=false", "checkout", "-q", "HEAD", "--", "README.md")
		if err := os.WriteFile(filepath.Join(dst, "edit.txt"), []byte("work\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		// Remote gone: GIT_NO_LAZY_FETCH=1 + --missing=allow-promisor must never fetch or fail!
		if err := os.RemoveAll(src); err != nil {
			t.Fatal(err)
		}
		attachAndVerify(t, dst, "ws_mat_partial_missing", false)
	})

	t.Run("partial_clone_full_checkout_remote_gone", func(t *testing.T) {
		src := initRepoWithFormat(t, workspace.ObjectFormatSHA1)
		runTestGit(t, src, nil, nil, "config", "uploadpack.allowFilter", "true")
		if err := os.WriteFile(filepath.Join(src, "old.bin"), []byte("old\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runTestGit(t, src, nil, nil, "add", "old.bin")
		runTestGit(t, src, nil, nil, "commit", "-qm", "old")
		if err := os.WriteFile(filepath.Join(src, "old.bin"), []byte("new\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runTestGit(t, src, nil, nil, "commit", "-qam", "new")
		dst := filepath.Join(t.TempDir(), "partial-full")
		runTestGit(t, t.TempDir(), nil, nil, "clone", "-q", "--filter=blob:none", "file://"+src, dst)
		if err := os.RemoveAll(src); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dst, "edit.txt"), []byte("work\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		attachAndVerify(t, dst, "ws_mat_partial_full", true)
	})

	t.Run("sha256", func(t *testing.T) {
		if err := workspace.CheckHostGitSupportsFormat(ctx, workspace.ObjectFormatSHA256); err != nil {
			t.Skip(err)
		}
		repo := initRepoWithFormat(t, workspace.ObjectFormatSHA256)
		if err := os.WriteFile(filepath.Join(repo, "edit.txt"), []byte("work\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		attachAndVerify(t, repo, "ws_mat_sha256", true)
	})

	t.Run("alternates", func(t *testing.T) {
		src := initRepoWithFormat(t, workspace.ObjectFormatSHA1)
		dst := filepath.Join(t.TempDir(), "shared")
		runTestGit(t, t.TempDir(), nil, nil, "clone", "-q", "--shared", src, dst)
		if err := os.WriteFile(filepath.Join(dst, "edit.txt"), []byte("work\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		attachAndVerify(t, dst, "ws_mat_alt", true)
	})

	t.Run("submodule_nested_git_rejected_consistently_with_materialize", func(t *testing.T) {
		sub := initRepoWithFormat(t, workspace.ObjectFormatSHA1)
		repo := initRepoWithFormat(t, workspace.ObjectFormatSHA1)
		runTestGit(t, repo, nil, nil, "-c", "protocol.file.allow=always", "submodule", "add", "-q", sub, "sub")
		runTestGit(t, repo, nil, nil, "commit", "-qm", "sub")
		if err := os.WriteFile(filepath.Join(repo, "edit.txt"), []byte("work\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		st := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
			PrivateStoreDir:         filepath.Join(t.TempDir(), "objs"),
			AllowUnfencedForTesting: true,
		})
		st.SetPersistSnapshots(true)
		defer func() { _ = st.Close(ctx) }()
		_, _, err := st.MaterializeLegacyFromHEAD(ctx, workspace.MaterializeReq{
			WorkspaceID: "ws_mat_sub", RepoPath: repo, WorktreePath: repo, AttachExisting: true, Policy: pol,
		})
		if !errors.Is(err, workspace.ErrUnsafeRestore) {
			t.Fatalf("expected ErrUnsafeRestore for nested submodule .git (matching Materialize security invariant), got %v", err)
		}
	})

	t.Run("partial_clone_sparse_reachable_remote_no_lazy_fetch", func(t *testing.T) {
		src := initRepoWithFormat(t, workspace.ObjectFormatSHA1)
		runTestGit(t, src, nil, nil, "config", "uploadpack.allowFilter", "true")
		runTestGit(t, src, nil, nil, "config", "uploadpack.allowAnySHA1InWant", "true")
		for _, sub := range []string{"in", "out"} {
			if err := os.MkdirAll(filepath.Join(src, sub), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(src, sub, "f.txt"), []byte(sub+" content\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(src, "top.txt"), []byte("top\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runTestGit(t, src, nil, nil, "add", "-A")
		runTestGit(t, src, nil, nil, "commit", "-qm", "sparse-init")

		dst := filepath.Join(t.TempDir(), "dst-sparse")
		runTestGit(t, t.TempDir(), nil, nil, "clone", "-q", "--filter=blob:none", "--sparse", "file://"+src, dst)
		runTestGit(t, dst, nil, nil, "sparse-checkout", "set", "in")
		if err := os.WriteFile(filepath.Join(dst, "in", "f.txt"), []byte("EDITED\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		beforeODB := runTestGit(t, dst, nil, nil, "count-objects", "-v")

		st := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
			PrivateStoreDir:         filepath.Join(t.TempDir(), "objs"),
			AllowUnfencedForTesting: true,
		})
		st.SetPersistSnapshots(true)
		defer func() { _ = st.Close(ctx) }()

		_, rec, err := st.MaterializeLegacyFromHEAD(ctx, workspace.MaterializeReq{
			WorkspaceID: "ws_mat_sparse", RepoPath: dst, WorktreePath: dst, AttachExisting: true, Policy: pol,
		})
		if err != nil {
			t.Fatalf("MaterializeLegacyFromHEAD(sparse): %v", err)
		}
		if afterODB := runTestGit(t, dst, nil, nil, "count-objects", "-v"); beforeODB != afterODB {
			t.Fatalf("lazy fetch mutated user ODB:\nbefore=%s\nafter=%s", beforeODB, afterODB)
		}
		if err := st.VerifySnapshot(ctx, "ws_mat_sparse", rec.SnapshotID); err != nil {
			t.Fatalf("VerifySnapshot(sparse): %v", err)
		}
		diffRep, err := st.Diff(ctx, workspace.DiffReq{
			WorkspaceID: "ws_mat_sparse", CandidateSnapshotID: rec.SnapshotID, IncludePatch: true, Policy: pol,
		})
		if err != nil || diffRep.Blocked {
			t.Fatalf("Diff(sparse): rep=%+v err=%v", diffRep, err)
		}
		for _, ch := range diffRep.Changes {
			if strings.HasPrefix(ch.Path, "out/") {
				t.Fatalf("out-of-cone path %q unexpectedly appeared in sparse diff: %+v", ch.Path, diffRep.Changes)
			}
		}
		bnd := filepath.Join(t.TempDir(), "sparse.bundle")
		if _, err := st.ExportGit(ctx, workspace.ExportGitReq{
			WorkspaceID: "ws_mat_sparse", CandidateSnapshotID: rec.SnapshotID, Policy: pol,
			Format: workspace.ExportFormatBundle, BundlePath: bnd, CommitMessage: "export sparse",
		}); err != nil {
			t.Fatalf("ExportGit(sparse): %v", err)
		}
		chk := filepath.Join(t.TempDir(), "chk-sparse")
		runTestGit(t, t.TempDir(), nil, nil, "clone", "-q", bnd, chk)
		if got := strings.TrimSpace(runTestGit(t, chk, nil, nil, "show", "HEAD:in/f.txt")); got != "EDITED" {
			t.Fatalf("expected exported bundle HEAD:in/f.txt == EDITED, got %q", got)
		}
	})
}

func TestGitWorktreeStore_OSIOErrorNeverWrappedAsErrUnsafeRestore(t *testing.T) {
	ctx := context.Background()
	pol := workspace.PathPolicy{RWPaths: []string{"**"}}

	t.Run("eacces_walk_error_not_ErrUnsafeRestore", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root ignores chmod 0000")
		}
		repo := initRepoWithFormat(t, workspace.ObjectFormatSHA1)
		locked := filepath.Join(repo, "locked")
		if err := os.MkdirAll(locked, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(locked, "secret.txt"), []byte("x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(locked, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })

		st := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
			PrivateStoreDir:         filepath.Join(t.TempDir(), "objs"),
			AllowUnfencedForTesting: true,
		})
		defer func() { _ = st.Close(ctx) }()

		_, err := st.Materialize(ctx, workspace.MaterializeReq{
			WorkspaceID: "ws_eacces", RepoPath: repo, WorktreePath: repo, AttachExisting: true, Policy: pol,
		})
		if err == nil {
			t.Fatalf("expected error on unreadable dir, got nil")
		}
		if errors.Is(err, workspace.ErrUnsafeRestore) {
			t.Fatalf("OS I/O error (EACCES) must NEVER be wrapped as ErrUnsafeRestore, got %v", err)
		}
	})

	t.Run("positive_layout_findings_still_wrap_ErrUnsafeRestore", func(t *testing.T) {
		repo := initRepoWithFormat(t, workspace.ObjectFormatSHA1)
		fifoPath := filepath.Join(repo, "tmp.pipe")
		if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
			t.Skipf("mkfifo unsupported: %v", err)
		}
		st := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
			PrivateStoreDir:         filepath.Join(t.TempDir(), "objs"),
			AllowUnfencedForTesting: true,
		})
		defer func() { _ = st.Close(ctx) }()

		_, err := st.Materialize(ctx, workspace.MaterializeReq{
			WorkspaceID: "ws_fifo", RepoPath: repo, WorktreePath: repo, AttachExisting: true, Policy: pol,
		})
		if !errors.Is(err, workspace.ErrUnsafeRestore) {
			t.Fatalf("expected FIFO special file to wrap ErrUnsafeRestore, got %v", err)
		}
	})
}

func TestGitWorktreeStore_CleanupUnmanagedIfPrivateDirMatchesAndWorktreeDev(t *testing.T) {
	ctx := context.Background()
	pol := workspace.PathPolicy{RWPaths: []string{"**"}}
	repo := initRepoWithFormat(t, workspace.ObjectFormatSHA1)
	privRoot := filepath.Join(t.TempDir(), "objs")

	st := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		PrivateStoreDir:         privRoot,
		AllowUnfencedForTesting: true,
	})
	st.SetPersistSnapshots(true)
	defer func() { _ = st.Close(ctx) }()

	// 1. Unmanaged attached workspace: WorktreeDev persisted in manifest; cleanup requires exact PrivateGitDir.
	mh, err := st.Materialize(ctx, workspace.MaterializeReq{
		WorkspaceID: "ws_unmanaged", RepoPath: repo, WorktreePath: repo, AttachExisting: true, Policy: pol,
	})
	if err != nil {
		t.Fatalf("Materialize(unmanaged): %v", err)
	}
	if dev := st.ReadManifestWorktreeDev("ws_unmanaged"); dev == 0 {
		t.Fatalf("expected non-zero WorktreeDev persisted in manifest")
	}
	if err := st.CleanupUnmanagedIfPrivateDirMatches(ctx, "ws_unmanaged", filepath.Join(privRoot, "wrong.git")); err == nil {
		t.Fatalf("expected mismatching expectedPrivateGitDir to be refused")
	}
	if _, serr := os.Stat(mh.PrivateGitDir); serr != nil {
		t.Fatalf("private store should remain intact after refused cleanup: %v", serr)
	}
	if err := st.CleanupUnmanagedIfPrivateDirMatches(ctx, "ws_unmanaged", mh.PrivateGitDir); err != nil {
		t.Fatalf("expected exact-match unmanaged cleanup to succeed, got %v", err)
	}
	if _, serr := os.Stat(mh.PrivateGitDir); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("expected private store removed after guarded cleanup, got %v", serr)
	}

	// 2. Managed worktree workspace: guarded cleanup MUST refuse even when PrivateGitDir matches!
	managedRoot := filepath.Join(t.TempDir(), "managed-wt")
	mhManaged, err := st.Materialize(ctx, workspace.MaterializeReq{
		WorkspaceID: "ws_managed", RepoPath: repo, WorktreePath: managedRoot, Ref: "HEAD", AttachExisting: false, Policy: pol,
	})
	if err != nil {
		t.Fatalf("Materialize(managed): %v", err)
	}
	if err := st.CleanupUnmanagedIfPrivateDirMatches(ctx, "ws_managed", mhManaged.PrivateGitDir); err == nil {
		t.Fatalf("expected guarded cleanup to REFUSE managed worktree workspace")
	}
	if _, serr := os.Stat(mhManaged.WorktreePath); serr != nil {
		t.Fatalf("managed worktree must remain untouched after refused cleanup: %v", serr)
	}
}

func TestGitWorktreeStore_CleanupPersistedColdRestartCorruptAndIdempotent(t *testing.T) {
	ctx := context.Background()
	pol := workspace.PathPolicy{RWPaths: []string{"**"}}
	privRoot := filepath.Join(t.TempDir(), "objs")

	repoActive := initRepoWithFormat(t, workspace.ObjectFormatSHA1)
	repoCold := initRepoWithFormat(t, workspace.ObjectFormatSHA1)
	repoCorrupt := initRepoWithFormat(t, workspace.ObjectFormatSHA1)
	repoSibling := initRepoWithFormat(t, workspace.ObjectFormatSHA1)

	st1 := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		PrivateStoreDir:         privRoot,
		AllowUnfencedForTesting: true,
	})
	st1.SetPersistSnapshots(true)

	mhActive, err := st1.Materialize(ctx, workspace.MaterializeReq{
		WorkspaceID: "ws_retire", RepoPath: repoActive, WorktreePath: repoActive, AttachExisting: true, Policy: pol,
	})
	if err != nil {
		t.Fatalf("Materialize(ws_retire): %v", err)
	}
	mhCold, err := st1.Materialize(ctx, workspace.MaterializeReq{
		WorkspaceID: "ws_cold", RepoPath: repoCold, WorktreePath: repoCold, AttachExisting: true, Policy: pol,
	})
	if err != nil {
		t.Fatalf("Materialize(ws_cold): %v", err)
	}
	mhCorrupt, err := st1.Materialize(ctx, workspace.MaterializeReq{
		WorkspaceID: "ws_corrupt", RepoPath: repoCorrupt, WorktreePath: repoCorrupt, AttachExisting: true, Policy: pol,
	})
	if err != nil {
		t.Fatalf("Materialize(ws_corrupt): %v", err)
	}
	// Sibling has prefix-similar ID "ws_retire-1" to prove orphan cleanup never collides.
	mhSibling, err := st1.Materialize(ctx, workspace.MaterializeReq{
		WorkspaceID: "ws_retire-1", RepoPath: repoSibling, WorktreePath: repoSibling, AttachExisting: true, Policy: pol,
	})
	if err != nil {
		t.Fatalf("Materialize(ws_retire-1): %v", err)
	}

	// 1. In-memory cleanup removes private object store + manifest while preserving attached worktree.
	if err := st1.Cleanup(ctx, "ws_retire"); err != nil {
		t.Fatalf("Cleanup(ws_retire): %v", err)
	}
	if _, err := os.Stat(mhActive.PrivateGitDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected ws_retire private store removed, got err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(privRoot, "ws_retire.manifest.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected ws_retire manifest removed, got err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(repoActive, "README.md")); err != nil {
		t.Fatalf("attached local worktree must be preserved on Cleanup: %v", err)
	}
	// Prefix-similar sibling MUST be completely untouched.
	if _, err := os.Stat(mhSibling.PrivateGitDir); err != nil {
		t.Fatalf("sibling private store must remain intact: %v", err)
	}
	if _, err := os.Stat(filepath.Join(privRoot, "ws_retire-1.manifest.json")); err != nil {
		t.Fatalf("sibling manifest must remain intact: %v", err)
	}

	// Simulate daemon restart: Close(st1) preserves persisted stores; st2 starts cold (empty maps).
	if err := st1.Close(ctx); err != nil {
		t.Fatalf("st1.Close: %v", err)
	}

	// Corrupt ws_corrupt's manifest JSON and leave a stray temp manifest file behind.
	if err := os.WriteFile(filepath.Join(privRoot, "ws_corrupt.manifest.json"), []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	strayTmp := filepath.Join(privRoot, "ws_corrupt.manifest.json.tmp.deadbeef")
	if err := os.WriteFile(strayTmp, []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}

	st2 := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		PrivateStoreDir:         privRoot,
		AllowUnfencedForTesting: true,
	})
	st2.SetPersistSnapshots(true)
	defer func() { _ = st2.Close(ctx) }()

	// 2. Cold store Cleanup (fresh store with zero prior calls or rehydration) removes
	//    persisted private object store + manifest.
	if err := st2.Cleanup(ctx, "ws_cold"); err != nil {
		t.Fatalf("cold Cleanup(ws_cold): %v", err)
	}
	if st2.HasWorkspace("ws_cold") {
		t.Fatalf("expected ws_cold absent after cold Cleanup")
	}
	if _, err := os.Stat(mhCold.PrivateGitDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected ws_cold private store removed on cold Cleanup, got err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(privRoot, "ws_cold.manifest.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected ws_cold manifest removed on cold Cleanup, got err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(repoCold, "README.md")); err != nil {
		t.Fatalf("attached local worktree must remain intact after cold Cleanup: %v", err)
	}

	// 3. Cold store Cleanup on corrupt manifest still removes corrupt manifest, temp file, and private store.
	if err := st2.Cleanup(ctx, "ws_corrupt"); err != nil {
		t.Fatalf("cold Cleanup(ws_corrupt): %v", err)
	}
	if _, err := os.Stat(mhCorrupt.PrivateGitDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected ws_corrupt orphan private store removed, got err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(privRoot, "ws_corrupt.manifest.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected ws_corrupt manifest removed, got err=%v", err)
	}
	if _, err := os.Stat(strayTmp); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected stray temp manifest removed, got err=%v", err)
	}

	// 4. Sibling workspace is STILL completely intact and rehydrates cleanly!
	if err := st2.RehydrateWorkspace("ws_retire-1"); err != nil {
		t.Fatalf("sibling RehydrateWorkspace failed after cleanups: %v", err)
	}
	if _, err := os.Stat(mhSibling.PrivateGitDir); err != nil {
		t.Fatalf("sibling private store missing: %v", err)
	}

	// 5. Idempotency: calling Cleanup twice or on missing/empty workspace returns nil.
	if err := st2.Cleanup(ctx, "ws_cold"); err != nil {
		t.Fatalf("second Cleanup(ws_cold) must be idempotent, got %v", err)
	}
	if err := st2.Cleanup(ctx, "ws_never_existed"); err != nil {
		t.Fatalf("Cleanup(ws_never_existed) must be idempotent, got %v", err)
	}
	if err := st2.Cleanup(ctx, ""); err != nil {
		t.Fatalf("Cleanup(empty) must return nil, got %v", err)
	}
}

func TestGitWorktreeStore_CleanupRejectsCrossWorkspaceManifestSpoofing(t *testing.T) {
	ctx := context.Background()
	pol := workspace.PathPolicy{RWPaths: []string{"**"}}
	privRoot := filepath.Join(t.TempDir(), "objs")
	repoB := initRepoWithFormat(t, workspace.ObjectFormatSHA1)

	st1 := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		PrivateStoreDir:         privRoot,
		AllowUnfencedForTesting: true,
	})
	st1.SetPersistSnapshots(true)

	mhB, err := st1.Materialize(ctx, workspace.MaterializeReq{
		WorkspaceID: "ws_B", RepoPath: repoB, WorktreePath: repoB, AttachExisting: true, Policy: pol,
	})
	if err != nil {
		t.Fatalf("Materialize(ws_B): %v", err)
	}
	if err := st1.Close(ctx); err != nil {
		t.Fatalf("st1.Close: %v", err)
	}

	// 1. Corrupt manifest for ws_X pointing private_git_dir directly at sibling ws_B's store.
	spoofCorrupt := fmt.Sprintf(`{"workspace_id":"ws_X","private_git_dir":%q}`, mhB.PrivateGitDir)
	manifestX := filepath.Join(privRoot, "ws_X.manifest.json")
	if err := os.WriteFile(manifestX, []byte(spoofCorrupt), 0o600); err != nil {
		t.Fatal(err)
	}

	// 2. Well-formed manifest for ws_Y cloned from ws_B with workspace_id swapped to ws_Y
	//    but private_git_dir still pointing at ws_B's store.
	rawB, err := os.ReadFile(filepath.Join(privRoot, "ws_B.manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	spoofValid := strings.Replace(string(rawB), `"workspace_id": "ws_B"`, `"workspace_id": "ws_Y"`, 1)
	manifestY := filepath.Join(privRoot, "ws_Y.manifest.json")
	if err := os.WriteFile(manifestY, []byte(spoofValid), 0o600); err != nil {
		t.Fatal(err)
	}

	// 3. Symlink named ws_Z-123456 pointing at ws_B's private store.
	symlinkZ := filepath.Join(privRoot, "ws_Z-123456")
	if err := os.Symlink(mhB.PrivateGitDir, symlinkZ); err != nil {
		t.Fatal(err)
	}
	manifestZ := filepath.Join(privRoot, "ws_Z.manifest.json")
	if err := os.WriteFile(manifestZ, []byte(fmt.Sprintf(`{"workspace_id":"ws_Z","private_git_dir":%q}`, symlinkZ)), 0o600); err != nil {
		t.Fatal(err)
	}

	st2 := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		PrivateStoreDir:         privRoot,
		AllowUnfencedForTesting: true,
	})
	st2.SetPersistSnapshots(true)
	defer func() { _ = st2.Close(ctx) }()

	for _, id := range []string{"ws_X", "ws_Y", "ws_Z"} {
		if err := st2.Cleanup(ctx, id); err != nil {
			t.Fatalf("Cleanup(%s): %v", id, err)
		}
		if _, serr := os.Stat(filepath.Join(privRoot, id+".manifest.json")); !errors.Is(serr, os.ErrNotExist) {
			t.Fatalf("expected spoofed manifest %s removed, stat err=%v", id, serr)
		}
	}

	// Sibling ws_B's private store and manifest MUST remain completely intact and usable!
	if _, err := os.Stat(mhB.PrivateGitDir); err != nil {
		t.Fatalf("BUG: spoofed Cleanup deleted sibling ws_B private store %q: %v", mhB.PrivateGitDir, err)
	}
	if _, err := os.Stat(filepath.Join(privRoot, "ws_B.manifest.json")); err != nil {
		t.Fatalf("sibling ws_B manifest missing: %v", err)
	}
	if err := st2.RehydrateWorkspace("ws_B"); err != nil {
		t.Fatalf("sibling ws_B RehydrateWorkspace failed after spoofed Cleanup: %v", err)
	}
	if err := st2.VerifySnapshot(ctx, "ws_B", mhB.BaseSnapshotID); err != nil {
		t.Fatalf("sibling ws_B VerifySnapshot failed after spoofed Cleanup: %v", err)
	}
}

func TestGitWorktreeStore_ConcurrentSnapshotAndCleanupNoOrphanManifest(t *testing.T) {
	ctx := context.Background()
	pol := workspace.PathPolicy{RWPaths: []string{"**"}}
	privRoot := filepath.Join(t.TempDir(), "objs")
	repo := initRepoWithFormat(t, workspace.ObjectFormatSHA1)

	st := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		PrivateStoreDir:         privRoot,
		AllowUnfencedForTesting: true,
	})
	st.SetPersistSnapshots(true)
	defer func() { _ = st.Close(ctx) }()

	for iter := 0; iter < 12; iter++ {
		wsID := fmt.Sprintf("ws_race_%d", iter)
		if err := os.WriteFile(filepath.Join(repo, "tick.txt"), []byte(fmt.Sprintf("iter-%d\n", iter)), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := st.Materialize(ctx, workspace.MaterializeReq{
			WorkspaceID: wsID, RepoPath: repo, WorktreePath: repo, AttachExisting: true, Policy: pol,
		}); err != nil {
			t.Fatalf("iter %d Materialize: %v", iter, err)
		}

		start := make(chan struct{})
		doneSnap := make(chan struct{})
		doneClean := make(chan struct{})
		go func() {
			defer close(doneSnap)
			<-start
			_, _ = st.Snapshot(ctx, workspace.SnapshotReq{WorkspaceID: wsID})
		}()
		go func() {
			defer close(doneClean)
			<-start
			_ = st.Cleanup(ctx, wsID)
		}()
		close(start)
		<-doneSnap
		<-doneClean

		if _, serr := os.Stat(filepath.Join(privRoot, wsID+".manifest.json")); !errors.Is(serr, os.ErrNotExist) {
			t.Fatalf("iter %d: BUG: orphan manifest recreated after concurrent Cleanup: stat err=%v", iter, serr)
		}
		entries, err := os.ReadDir(privRoot)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), wsID+".manifest.json") || strings.HasPrefix(e.Name(), wsID+"-") {
				t.Fatalf("iter %d: leftover private store artifact %q after concurrent Cleanup", iter, e.Name())
			}
		}
	}
}
