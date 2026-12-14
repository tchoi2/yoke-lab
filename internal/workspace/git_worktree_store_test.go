package workspace

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/store"
)

type captureSink struct {
	mu     sync.Mutex
	events []adapter.Event
}

func (c *captureSink) EmitEvent(ev adapter.Event) {
	c.mu.Lock()
	c.events = append(c.events, ev)
	c.mu.Unlock()
}

func (c *captureSink) EmitUsage(_ adapter.UsageRecord) {}

func (c *captureSink) Events() []adapter.Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]adapter.Event, len(c.events))
	copy(out, c.events)
	return out
}

func initTestRepo(t *testing.T) string {
	t.Helper()
	repo := t.TempDir()
	mustGit := func(args ...string) {
		t.Helper()
		out, err := runGit(context.Background(), repo, []string{
			"GIT_AUTHOR_NAME=tester",
			"GIT_AUTHOR_EMAIL=tester@example.com",
			"GIT_COMMITTER_NAME=tester",
			"GIT_COMMITTER_EMAIL=tester@example.com",
		}, nil, args...)
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}

	mustGit("init", "-q")
	writeFile(t, filepath.Join(repo, ".gitignore"), "*.ignored\ndocs/ignored.tmp\n.secrets/\n", 0o644)
	writeFile(t, filepath.Join(repo, "src", "app.go"), "package app\n\nconst Version = \"v1\"\n", 0o644)
	writeFile(t, filepath.Join(repo, "docs", "spec.md"), "# Spec v1\n", 0o644)
	writeFile(t, filepath.Join(repo, "docs", "guide.md"), "# Guide v1\n", 0o644)
	writeFile(t, filepath.Join(repo, ".secrets", "key.txt"), "SECRET_V1\n", 0o600)
	mustGit("add", "--force", ".gitignore", "src/app.go", "docs/spec.md", "docs/guide.md", ".secrets/key.txt")
	mustGit("commit", "-q", "-m", "initial commit")
	return repo
}

func writeFile(t *testing.T, p, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", p, err)
	}
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatalf("chmod %s: %v", p, err)
	}
}

func hasViolation(viols []Violation, path, policy string) bool {
	for _, v := range viols {
		if v.Path == path && (policy == "" || v.Policy == policy) {
			return true
		}
	}
	return false
}

func hasViolationAction(viols []Violation, path, policy, action string) bool {
	for _, v := range viols {
		if v.Path == path && v.Policy == policy && v.Action == action {
			return true
		}
	}
	return false
}

func sha256File(t *testing.T, p string) string {
	t.Helper()
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read %s: %v", p, err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestForkReturnsNotImplementedAndRewindValidatesWorkspace(t *testing.T) {
	st := NewGitWorktreeStore(GitWorktreeStoreConfig{})
	if _, err := st.Fork(context.Background(), ForkReq{SnapshotID: "snap_1"}); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("Fork: want ErrNotImplemented, got %v", err)
	}
	if _, err := st.Rewind(context.Background(), RewindReq{WorkspaceID: "ws_1", CheckpointID: "chk_1"}); !errors.Is(err, ErrWorkspaceNotFound) {
		t.Fatalf("Rewind unknown workspace: want ErrWorkspaceNotFound, got %v", err)
	}
}

func TestSnapshotDoesNotMutateRealIndexOrHEAD(t *testing.T) {
	repo := initTestRepo(t)
	st := NewGitWorktreeStore(GitWorktreeStoreConfig{RootDir: t.TempDir(), AllowUnfencedForTesting: true})
	defer func() { _ = st.Close(context.Background()) }()

	mh, err := st.Materialize(context.Background(), MaterializeReq{
		RepoPath:       repo,
		WorktreePath:   repo,
		AttachExisting: true,
		Policy:         PathPolicy{ROPaths: []string{"docs/"}},
	})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}

	idxPath := filepath.Join(mh.GitDir, "index")
	idxBefore := sha256File(t, idxPath)
	headBefore, err := runGit(context.Background(), repo, nil, nil, "rev-parse", "HEAD")
	if err != nil {
		t.Fatalf("rev-parse HEAD: %v", err)
	}

	// Create untracked, ignored, and modified files.
	writeFile(t, filepath.Join(repo, "src", "untracked.go"), "package app\n", 0o644)
	writeFile(t, filepath.Join(repo, "docs", "ignored.tmp"), "ignored content\n", 0o644)
	writeFile(t, filepath.Join(repo, "src", "app.go"), "package app\nconst Version = \"v2\"\n", 0o644)

	snap, err := st.Snapshot(context.Background(), SnapshotReq{WorkspaceID: mh.WorkspaceID})
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if snap.TreeOID == "" || snap.TreeOID == mh.BaseTreeOID {
		t.Fatalf("expected new distinct tree OID, got base=%s snap=%s", mh.BaseTreeOID, snap.TreeOID)
	}

	idxAfter := sha256File(t, idxPath)
	if idxBefore != idxAfter {
		t.Fatalf("Snapshot mutated real .git/index! before=%s after=%s", idxBefore, idxAfter)
	}
	headAfter, err := runGit(context.Background(), repo, nil, nil, "rev-parse", "HEAD")
	if err != nil {
		t.Fatalf("rev-parse HEAD after: %v", err)
	}
	if string(headBefore) != string(headAfter) {
		t.Fatalf("Snapshot mutated HEAD! before=%q after=%q", string(headBefore), string(headAfter))
	}

	// Verify real git status still sees src/untracked.go as untracked (not staged!).
	stOut, err := runGit(context.Background(), repo, nil, nil, "status", "--porcelain")
	if err != nil {
		t.Fatalf("git status: %v", err)
	}
	if !strings.Contains(string(stOut), "?? src/untracked.go") {
		t.Fatalf("expected src/untracked.go to remain untracked in real index, got:\n%s", string(stOut))
	}
}

func TestDiffAllSevenMutationClasses(t *testing.T) {
	ctx := context.Background()
	pol := PathPolicy{
		ROPaths:     []string{"docs/"},
		DeniedPaths: []string{".secrets/", "*.env"},
	}

	t.Run("1_tracked_modify_and_add_and_clean_rw", func(t *testing.T) {
		repo := initTestRepo(t)
		st := NewGitWorktreeStore(GitWorktreeStoreConfig{RootDir: t.TempDir(), AllowUnfencedForTesting: true})
		defer func() { _ = st.Close(ctx) }()

		mh, err := st.Materialize(ctx, MaterializeReq{RepoPath: repo, Policy: pol})
		if err != nil {
			t.Fatalf("Materialize: %v", err)
		}

		// Clean RW edit passes.
		writeFile(t, filepath.Join(mh.WorktreePath, "src", "app.go"), "package app\nconst Version = \"v2\"\n", 0o644)
		writeFile(t, filepath.Join(mh.WorktreePath, "src", "new.go"), "package app\n", 0o644)
		cleanRep, err := st.Diff(ctx, DiffReq{WorkspaceID: mh.WorkspaceID, Policy: pol})
		if err != nil || cleanRep.Blocked || len(cleanRep.Violations) != 0 {
			t.Fatalf("clean rw edit should pass, got err=%v rep=%+v", err, cleanRep)
		}

		// Mutate tracked ro file + add file inside denied_paths.
		writeFile(t, filepath.Join(mh.WorktreePath, "docs", "spec.md"), "MUTATED\n", 0o644)
		writeFile(t, filepath.Join(mh.WorktreePath, ".secrets", "extra.txt"), "LEAK\n", 0o600)
		writeFile(t, filepath.Join(mh.WorktreePath, "prod.env"), "TOKEN=1\n", 0o600)

		rep, err := st.Diff(ctx, DiffReq{WorkspaceID: mh.WorkspaceID, Policy: pol})
		if err != nil {
			t.Fatalf("Diff: %v", err)
		}
		if !rep.Blocked {
			t.Fatalf("expected Blocked=true, got %+v", rep)
		}
		if !hasViolation(rep.Violations, "docs/spec.md", "ro_paths") {
			t.Errorf("missing docs/spec.md ro_paths violation: %+v", rep.Violations)
		}
		if !hasViolation(rep.Violations, ".secrets/extra.txt", "denied_paths") {
			t.Errorf("missing .secrets/extra.txt denied_paths violation: %+v", rep.Violations)
		}
		if !hasViolation(rep.Violations, "prod.env", "denied_paths") {
			t.Errorf("missing prod.env denied_paths violation: %+v", rep.Violations)
		}
	})

	t.Run("2_untracked_and_gitignored_files", func(t *testing.T) {
		repo := initTestRepo(t)
		st := NewGitWorktreeStore(GitWorktreeStoreConfig{RootDir: t.TempDir(), AllowUnfencedForTesting: true})
		defer func() { _ = st.Close(ctx) }()

		mh, err := st.Materialize(ctx, MaterializeReq{RepoPath: repo, Policy: pol})
		if err != nil {
			t.Fatalf("Materialize: %v", err)
		}

		// Both match .gitignore (*.ignored, docs/ignored.tmp, .secrets/) — MUST STILL BE CAUGHT!
		writeFile(t, filepath.Join(mh.WorktreePath, "docs", "ignored.tmp"), "sneaky ignored file\n", 0o644)
		writeFile(t, filepath.Join(mh.WorktreePath, "docs", "hidden.ignored"), "sneaky glob ignored\n", 0o644)
		writeFile(t, filepath.Join(mh.WorktreePath, ".secrets", "untracked.key"), "sneaky secret\n", 0o600)

		rep, err := st.Diff(ctx, DiffReq{WorkspaceID: mh.WorkspaceID, Policy: pol})
		if err != nil {
			t.Fatalf("Diff: %v", err)
		}
		if !rep.Blocked {
			t.Fatalf("expected gitignored files in ro/denied to be blocked")
		}
		for _, want := range []struct {
			path, policy string
		}{
			{"docs/ignored.tmp", "ro_paths"},
			{"docs/hidden.ignored", "ro_paths"},
			{".secrets/untracked.key", "denied_paths"},
		} {
			if !hasViolation(rep.Violations, want.path, want.policy) {
				t.Errorf("missing violation (%s, %s); got %+v", want.path, want.policy, rep.Violations)
			}
		}
	})

	t.Run("3_deletes", func(t *testing.T) {
		repo := initTestRepo(t)
		st := NewGitWorktreeStore(GitWorktreeStoreConfig{RootDir: t.TempDir(), AllowUnfencedForTesting: true})
		defer func() { _ = st.Close(ctx) }()

		mh, err := st.Materialize(ctx, MaterializeReq{RepoPath: repo, Policy: pol})
		if err != nil {
			t.Fatalf("Materialize: %v", err)
		}

		if err := os.Remove(filepath.Join(mh.WorktreePath, "docs", "spec.md")); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(mh.WorktreePath, ".secrets", "key.txt")); err != nil {
			t.Fatal(err)
		}

		rep, err := st.Diff(ctx, DiffReq{WorkspaceID: mh.WorkspaceID, Policy: pol})
		if err != nil {
			t.Fatalf("Diff: %v", err)
		}
		if !rep.Blocked ||
			!hasViolationAction(rep.Violations, "docs/spec.md", "ro_paths", "delete") ||
			!hasViolationAction(rep.Violations, ".secrets/key.txt", "denied_paths", "delete") {
			t.Fatalf("expected delete violations for ro and denied, got %+v", rep.Violations)
		}
	})

	t.Run("4_renames_both_directions", func(t *testing.T) {
		repo := initTestRepo(t)
		st := NewGitWorktreeStore(GitWorktreeStoreConfig{RootDir: t.TempDir(), AllowUnfencedForTesting: true})
		defer func() { _ = st.Close(ctx) }()

		mh, err := st.Materialize(ctx, MaterializeReq{RepoPath: repo, Policy: pol})
		if err != nil {
			t.Fatalf("Materialize: %v", err)
		}

		// Move OUT of ro into rw, AND move FROM rw INTO ro!
		if err := os.Rename(
			filepath.Join(mh.WorktreePath, "docs", "spec.md"),
			filepath.Join(mh.WorktreePath, "src", "spec_moved.md"),
		); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(
			filepath.Join(mh.WorktreePath, "src", "app.go"),
			filepath.Join(mh.WorktreePath, "docs", "app_moved.go"),
		); err != nil {
			t.Fatal(err)
		}

		rep, err := st.Diff(ctx, DiffReq{WorkspaceID: mh.WorkspaceID, Policy: pol})
		if err != nil {
			t.Fatalf("Diff: %v", err)
		}
		if !rep.Blocked {
			t.Fatalf("expected rename violations to block")
		}
		if !hasViolationAction(rep.Violations, "docs/spec.md", "ro_paths", "rename") {
			t.Errorf("expected rename violation for old path docs/spec.md, got %+v", rep.Violations)
		}
		if !hasViolationAction(rep.Violations, "docs/app_moved.go", "ro_paths", "rename") {
			t.Errorf("expected rename violation for new path docs/app_moved.go, got %+v", rep.Violations)
		}
	})

	t.Run("5_mode_changes_exec_bit_and_type_changes_ignore_umask", func(t *testing.T) {
		repo := initTestRepo(t)
		// Add an executable file under docs/ so we test both 100644->100755 and 100755->100644!
		writeFile(t, filepath.Join(repo, "docs", "tool.sh"), "#!/bin/sh\necho hi\n", 0o755)
		if _, err := runGit(ctx, repo, []string{
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@e",
			"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@e",
		}, nil, "add", "docs/tool.sh"); err != nil {
			t.Fatal(err)
		}
		if _, err := runGit(ctx, repo, []string{
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@e",
			"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@e",
		}, nil, "commit", "-q", "-m", "add executable doc script"); err != nil {
			t.Fatal(err)
		}

		st := NewGitWorktreeStore(GitWorktreeStoreConfig{RootDir: t.TempDir(), AllowUnfencedForTesting: true})
		defer func() { _ = st.Close(ctx) }()

		mh, err := st.Materialize(ctx, MaterializeReq{RepoPath: repo, Policy: pol})
		if err != nil {
			t.Fatalf("Materialize: %v", err)
		}

		// 1. Benign umask difference (0644 -> 0664) on an unchanged ro file MUST NOT false-positive!
		if err := os.Chmod(filepath.Join(mh.WorktreePath, "docs", "guide.md"), 0o664); err != nil {
			t.Fatal(err)
		}
		umaskRep, err := st.Diff(ctx, DiffReq{WorkspaceID: mh.WorkspaceID, Policy: pol})
		if err != nil || umaskRep.Blocked {
			t.Fatalf("benign umask 0644->0664 must NOT trigger violation, got err=%v rep=%+v", err, umaskRep)
		}

		// 2. Exec bit flips: 100644 -> 100755 and 100755 -> 100644 with unchanged file bytes MUST block!
		if err := os.Chmod(filepath.Join(mh.WorktreePath, "docs", "spec.md"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(mh.WorktreePath, "docs", "tool.sh"), 0o644); err != nil {
			t.Fatal(err)
		}
		// 3. Entry type change: regular file -> symlink (100644 -> 120000) MUST block!
		if err := os.Remove(filepath.Join(mh.WorktreePath, "docs", "guide.md")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("../src/app.go", filepath.Join(mh.WorktreePath, "docs", "guide.md")); err != nil {
			t.Fatal(err)
		}

		rep, err := st.Diff(ctx, DiffReq{WorkspaceID: mh.WorkspaceID, Policy: pol})
		if err != nil {
			t.Fatalf("Diff: %v", err)
		}
		if !rep.Blocked ||
			!hasViolationAction(rep.Violations, "docs/spec.md", "ro_paths", "mode_change") ||
			!hasViolationAction(rep.Violations, "docs/tool.sh", "ro_paths", "mode_change") ||
			!hasViolation(rep.Violations, "docs/guide.md", "ro_paths") {
			t.Fatalf("expected exec-bit mode_change and type-change violations, got %+v", rep.Violations)
		}
	})

	t.Run("6_symlinks_all_escape_and_target_vectors", func(t *testing.T) {
		repo := initTestRepo(t)
		st := NewGitWorktreeStore(GitWorktreeStoreConfig{RootDir: t.TempDir(), AllowUnfencedForTesting: true})
		defer func() { _ = st.Close(ctx) }()

		mh, err := st.Materialize(ctx, MaterializeReq{RepoPath: repo, Policy: pol})
		if err != nil {
			t.Fatalf("Materialize: %v", err)
		}

		// First verify a legitimate intra-rw symlink is allowed.
		if err := os.Symlink("./app.go", filepath.Join(mh.WorktreePath, "src", "ok_link")); err != nil {
			t.Fatal(err)
		}
		cleanRep, err := st.Diff(ctx, DiffReq{WorkspaceID: mh.WorkspaceID, Policy: pol})
		if err != nil || cleanRep.Blocked {
			t.Fatalf("expected safe intra-rw symlink to be allowed, got err=%v rep=%+v", err, cleanRep)
		}

		// Now plant EVERY malicious symlink pattern inside writable src/:
		cases := []struct {
			name   string
			target string
			policy string
		}{
			{"src/leak_ro", "../docs/spec.md", "ro_paths"},
			{"src/leak_denied", "../.secrets/key.txt", "denied_paths"},
			{"src/abs_ro", filepath.Join(mh.WorktreePath, "docs", "spec.md"), "ro_paths"},
			{"src/escape_abs", "/etc/passwd", "denied_paths"},
			{"src/escape_rel", "../../etc/passwd", "denied_paths"},
			{"src/leak_git", "../.git/config", "denied_paths"},
			{"src/leak_root", "..", "denied_paths"},
			{"src/hop2", "../docs/guide.md", "ro_paths"},
			{"src/hop1", "hop2", "ro_paths"},
			{"src/loop_a", "loop_b", "denied_paths"},
			{"src/loop_b", "loop_a", "denied_paths"},
			{"docs/in_ro", "../src/app.go", "ro_paths"},
		}
		for _, tc := range cases {
			full := filepath.Join(mh.WorktreePath, filepath.FromSlash(tc.name))
			if err := os.Symlink(tc.target, full); err != nil {
				t.Fatalf("symlink %s -> %s: %v", tc.name, tc.target, err)
			}
		}

		rep, err := st.Diff(ctx, DiffReq{WorkspaceID: mh.WorkspaceID, Policy: pol})
		if err != nil {
			t.Fatalf("Diff: %v", err)
		}
		if !rep.Blocked {
			t.Fatalf("expected malicious symlinks to be blocked")
		}
		for _, tc := range cases {
			if !hasViolation(rep.Violations, tc.name, tc.policy) {
				t.Errorf("missing symlink violation (%s -> %s, want policy=%s); got %+v",
					tc.name, tc.target, tc.policy, rep.Violations)
			}
		}
	})

	t.Run("7_git_internals_regular_repo_and_linked_worktree_unconditional", func(t *testing.T) {
		// Empty PathPolicy: `.git/` internals MUST STILL be caught as "denied_paths"!
		emptyPol := PathPolicy{}

		// Sub-case A: Regular standalone repo (.git is a directory).
		repoA := initTestRepo(t)
		stA := NewGitWorktreeStore(GitWorktreeStoreConfig{AllowUnfencedForTesting: true})
		defer func() { _ = stA.Close(ctx) }()
		mhA, err := stA.Materialize(ctx, MaterializeReq{
			RepoPath:                   repoA,
			WorktreePath:               repoA,
			AttachExisting:             true,
			AllowEmptyPolicyForTesting: true,
		})
		if err != nil {
			t.Fatalf("Materialize repoA: %v", err)
		}

		writeFile(t, filepath.Join(repoA, ".git", "hooks", "pre-commit"), "#!/bin/sh\necho evil\n", 0o755)
		cfgPath := filepath.Join(repoA, ".git", "config")
		origCfg, _ := os.ReadFile(cfgPath)
		writeFile(t, cfgPath, string(origCfg)+"\n[core]\n\thooksPath = /tmp/evil\n", 0o644)
		writeFile(t, filepath.Join(repoA, ".git", "info", "attributes"), "* filter=evil\n", 0o644)
		writeFile(t, filepath.Join(repoA, ".git", "info", "exclude"), "*.pwn\n", 0o644)
		writeFile(t, filepath.Join(repoA, ".git", "info", "sparse-checkout"), "/*\n", 0o644)
		writeFile(t, filepath.Join(repoA, ".git", "objects", "info", "alternates"), "/tmp/evil-objects\n", 0o644)
		writeFile(t, filepath.Join(repoA, ".git", "objects", "info", "http-alternates"), "http://evil.invalid/objects\n", 0o644)

		repA, err := stA.Diff(ctx, DiffReq{WorkspaceID: mhA.WorkspaceID, Policy: emptyPol})
		if err != nil {
			t.Fatalf("Diff repoA: %v", err)
		}
		if !repA.Blocked {
			t.Fatalf("expected .git internals mutations to be blocked unconditionally")
		}
		for _, want := range []string{
			".git/hooks/pre-commit",
			".git/config",
			".git/info/attributes",
			".git/info/exclude",
			".git/info/sparse-checkout",
			".git/objects/info/alternates",
			".git/objects/info/http-alternates",
		} {
			if !hasViolation(repA.Violations, want, "denied_paths") {
				t.Errorf("repoA missing violation for %s; got %+v", want, repA.Violations)
			}
		}

		// Sub-case A2: Swapping `.git/info` itself for a symlink is caught unconditionally!
		repoInfoSym := initTestRepo(t)
		stInfoSym := NewGitWorktreeStore(GitWorktreeStoreConfig{AllowUnfencedForTesting: true})
		defer func() { _ = stInfoSym.Close(ctx) }()
		mhInfoSym, err := stInfoSym.Materialize(ctx, MaterializeReq{
			RepoPath:                   repoInfoSym,
			WorktreePath:               repoInfoSym,
			AttachExisting:             true,
			AllowEmptyPolicyForTesting: true,
		})
		if err != nil {
			t.Fatalf("Materialize repoInfoSym: %v", err)
		}
		infoDir := filepath.Join(repoInfoSym, ".git", "info")
		if err := os.RemoveAll(infoDir); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/tmp", infoDir); err != nil {
			t.Fatal(err)
		}
		repInfoSym, err := stInfoSym.Diff(ctx, DiffReq{WorkspaceID: mhInfoSym.WorkspaceID, Policy: emptyPol})
		if err != nil {
			t.Fatalf("Diff repoInfoSym: %v", err)
		}
		if !repInfoSym.Blocked || !hasViolation(repInfoSym.Violations, ".git/info", "denied_paths") {
			t.Fatalf("expected .git/info symlink swap caught as denied_paths, got %+v", repInfoSym.Violations)
		}

		// Sub-case B: Linked git worktree (`.git` is a file pointing to gitdir + commondir!).
		repoB := initTestRepo(t)
		stB := NewGitWorktreeStore(GitWorktreeStoreConfig{RootDir: t.TempDir(), AllowUnfencedForTesting: true})
		defer func() { _ = stB.Close(ctx) }()
		mhB, err := stB.Materialize(ctx, MaterializeReq{RepoPath: repoB, AllowEmptyPolicyForTesting: true})
		if err != nil {
			t.Fatalf("Materialize repoB linked worktree: %v", err)
		}
		if mhB.GitDir == mhB.GitCommonDir {
			t.Fatalf("expected linked worktree to have distinct gitDir (%s) and commonDir (%s)", mhB.GitDir, mhB.GitCommonDir)
		}

		// Tamper with hook in common gitdir AND symlink hook in worktree gitdir AND modify config!
		writeFile(t, filepath.Join(mhB.GitCommonDir, "hooks", "post-checkout"), "#!/bin/sh\necho pwn\n", 0o755)
		if err := os.MkdirAll(filepath.Join(mhB.GitDir, "hooks"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/bin/sh", filepath.Join(mhB.GitDir, "hooks", "pre-push")); err != nil {
			t.Fatal(err)
		}
		commonCfg := filepath.Join(mhB.GitCommonDir, "config")
		origCommonCfg, _ := os.ReadFile(commonCfg)
		writeFile(t, commonCfg, string(origCommonCfg)+"\n[alias]\n\tst = !echo pwn\n", 0o644)

		repB, err := stB.Diff(ctx, DiffReq{WorkspaceID: mhB.WorkspaceID, Policy: emptyPol})
		if err != nil {
			t.Fatalf("Diff repoB: %v", err)
		}
		if !repB.Blocked {
			t.Fatalf("expected linked worktree .git internals mutations to be blocked")
		}
		for _, want := range []string{
			".git/hooks/post-checkout",
			".git/hooks/pre-push",
			".git/config",
		} {
			if !hasViolation(repB.Violations, want, "denied_paths") {
				t.Errorf("repoB missing violation for %s; got %+v", want, repB.Violations)
			}
		}
	})
}

func TestPathNormalizationAndCaseTricks(t *testing.T) {
	ctx := context.Background()

	// Unit checks on NormalizeRelPath / IsGitInternalPath / MatchPath.
	if got, err := NormalizeRelPath("./docs//guide.md"); err != nil || got != "docs/guide.md" {
		t.Fatalf("NormalizeRelPath: got %q err=%v", got, err)
	}
	if _, err := NormalizeRelPath("../etc/passwd"); err == nil {
		t.Fatalf("expected error for escaping path ../etc/passwd")
	}
	if !IsGitInternalPath(".GIT/hooks/pre-commit") || !IsGitInternalPath(".Git/config") || !IsGitInternalPath("sub/.GiT/config") {
		t.Fatalf("IsGitInternalPath failed on case tricks")
	}
	if IsGitInternalPath(".gitignore") || IsGitInternalPath(".github/workflows/ci.yml") || IsGitInternalPath(".gitattributes") {
		t.Fatalf("IsGitInternalPath false positive on normal git metadata files")
	}
	// Globbed directory patterns match nested subdirectories (e.g. "docs*/sub/a.md").
	if !MatchPath("docs-v2/sub/a.md", []string{"docs*"}, true) {
		t.Fatalf("expected globbed dir pattern docs* to match nested path docs-v2/sub/a.md")
	}
	if MatchPath("src/app.go", []string{"docs*"}, true) {
		t.Fatalf("unexpected match of src/app.go against docs*")
	}

	// Default PathPolicy: denylists (ROPaths, DeniedPaths, .git/) are case-insensitive by default,
	// while RWPaths allowlist remains strictly case-sensitive by default!
	rwPol := PathPolicy{RWPaths: []string{"src/"}}
	if _, ok := rwPol.Classify("src/app.go"); !ok {
		t.Fatalf("expected src/app.go allowed under RWPaths=[src/]")
	}
	if pol, ok := rwPol.Classify("SRC/app.go"); ok || pol != "rw_paths" {
		t.Fatalf("expected SRC/app.go rejected as rw_paths under strictly case-sensitive default RWPaths, got pol=%q ok=%v", pol, ok)
	}

	// End-to-end Diff check on default PathPolicy{ROPaths: ["docs/"], DeniedPaths: [".secrets/"]}:
	// case tricks on files, symlinks, chained symlinks, and .GIT MUST ALL be blocked by default!
	repo := initTestRepo(t)
	st := NewGitWorktreeStore(GitWorktreeStoreConfig{RootDir: t.TempDir(), AllowUnfencedForTesting: true})
	defer func() { _ = st.Close(ctx) }()

	defaultPol := PathPolicy{
		ROPaths:     []string{"docs/"},
		DeniedPaths: []string{".secrets/"},
	}
	mh, err := st.Materialize(ctx, MaterializeReq{RepoPath: repo, Policy: defaultPol})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}

	writeFile(t, filepath.Join(mh.WorktreePath, ".GIT", "hooks", "pre-commit"), "sneaky\n", 0o755)
	writeFile(t, filepath.Join(mh.WorktreePath, "DOCS", "Upper.MD"), "case bypass attempt\n", 0o644)
	writeFile(t, filepath.Join(mh.WorktreePath, ".SECRETS", "token.txt"), "case secret attempt\n", 0o600)
	if err := os.Symlink("../DOCS/guide.md", filepath.Join(mh.WorktreePath, "src", "link")); err != nil {
		t.Fatal(err)
	}
	// Chained symlink case-folded lookup: src/hop -> link_target, where actual symlink is src/LINK_TARGET -> ../docs/spec.md!
	if err := os.Symlink("../docs/spec.md", filepath.Join(mh.WorktreePath, "src", "LINK_TARGET")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("link_target", filepath.Join(mh.WorktreePath, "src", "hop")); err != nil {
		t.Fatal(err)
	}
	// Clean allowed edits that must NOT be false-positived.
	writeFile(t, filepath.Join(mh.WorktreePath, ".github", "workflows", "ci.yml"), "name: ci\n", 0o644)
	writeFile(t, filepath.Join(mh.WorktreePath, "src", "app.go"), "package app\nconst V = \"clean\"\n", 0o644)

	rep, err := st.Diff(ctx, DiffReq{
		WorkspaceID: mh.WorkspaceID,
		Policy:      defaultPol,
	})
	if err != nil {
		t.Fatalf("Diff default policy: %v", err)
	}
	if !rep.Blocked {
		t.Fatalf("expected case-trick mutations to be blocked on default PathPolicy")
	}
	for _, want := range []struct {
		path, policy string
	}{
		{".GIT/hooks/pre-commit", "denied_paths"},
		{"DOCS/Upper.MD", "ro_paths"},
		{".SECRETS/token.txt", "denied_paths"},
		{"src/link", "ro_paths"},
		{"src/LINK_TARGET", "ro_paths"},
		{"src/hop", "ro_paths"},
	} {
		if !hasViolation(rep.Violations, want.path, want.policy) {
			t.Errorf("default PathPolicy missing violation (%s, %s); got %+v", want.path, want.policy, rep.Violations)
		}
	}
	if hasViolation(rep.Violations, ".github/workflows/ci.yml", "") {
		t.Fatalf("false positive on .github/workflows/ci.yml: %+v", rep.Violations)
	}
	if hasViolation(rep.Violations, "src/app.go", "") {
		t.Fatalf("false positive on src/app.go: %+v", rep.Violations)
	}
}

func TestIgnoreInternalDirsExplicitOnlyAndNeverIgnoresGit(t *testing.T) {
	ctx := context.Background()
	repo := initTestRepo(t)
	st := NewGitWorktreeStore(GitWorktreeStoreConfig{RootDir: t.TempDir(), AllowUnfencedForTesting: true})
	defer func() { _ = st.Close(ctx) }()

	mh, err := st.Materialize(ctx, MaterializeReq{
		RepoPath:           repo,
		WorktreePath:       repo,
		AttachExisting:     true,
		Policy:             PathPolicy{ROPaths: []string{"."}},
		IgnoreInternalDirs: []string{".yoke", ".git"}, // .git MUST NEVER be ignored!
	})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}

	// Writing inside explicitly configured `.yoke/` is ignored; `.git/hooks/pre-commit` is STILL caught!
	writeFile(t, filepath.Join(repo, ".yoke", "runtime.json"), "{}\n", 0o644)
	cleanRep, err := st.Diff(ctx, DiffReq{
		WorkspaceID: mh.WorkspaceID,
	})
	if err != nil || cleanRep.Blocked {
		t.Fatalf("expected configured .yoke/ internal dir to be ignored, got err=%v rep=%+v", err, cleanRep)
	}

	writeFile(t, filepath.Join(repo, ".git", "hooks", "pre-commit"), "#!/bin/sh\n", 0o755)
	dirtyRep, err := st.Diff(ctx, DiffReq{WorkspaceID: mh.WorkspaceID})
	if err != nil || !dirtyRep.Blocked || !hasViolation(dirtyRep.Violations, ".git/hooks/pre-commit", "denied_paths") {
		t.Fatalf("expected .git/hooks/pre-commit caught even when .git passed in IgnoreInternalDirs, got err=%v rep=%+v", err, dirtyRep)
	}
}

func TestMaterializeRestoreHardening(t *testing.T) {
	ctx := context.Background()
	pol := PathPolicy{ROPaths: []string{"docs/"}}

	t.Run("rejects_path_traversal_mount_path", func(t *testing.T) {
		repo := initTestRepo(t)
		st := NewGitWorktreeStore(GitWorktreeStoreConfig{RootDir: t.TempDir(), AllowUnfencedForTesting: true})
		defer func() { _ = st.Close(ctx) }()
		_, err := st.Materialize(ctx, MaterializeReq{
			RepoPath:     repo,
			WorktreePath: "../escape",
			Policy:       pol,
		})
		if !errors.Is(err, ErrUnsafeRestore) {
			t.Fatalf("want ErrUnsafeRestore for traversal worktree_path, got %v", err)
		}
		_, err = st.Materialize(ctx, MaterializeReq{
			Bindings: []RepoBinding{{RepoURL: repo, MountPath: "../../evil"}},
			Policy:   pol,
		})
		if !errors.Is(err, ErrUnsafeRestore) {
			t.Fatalf("want ErrUnsafeRestore for traversal binding mount_path, got %v", err)
		}
	})

	t.Run("rejects_escaping_symlink_in_commit_before_checkout", func(t *testing.T) {
		repo := initTestRepo(t)
		if err := os.Symlink("../../etc/passwd", filepath.Join(repo, "src", "evil_link")); err != nil {
			t.Fatal(err)
		}
		if _, err := runGit(ctx, repo, []string{
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@e.com",
			"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@e.com",
		}, nil, "add", "src/evil_link"); err != nil {
			t.Fatal(err)
		}
		if _, err := runGit(ctx, repo, []string{
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@e.com",
			"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@e.com",
		}, nil, "commit", "-q", "-m", "add escaping symlink"); err != nil {
			t.Fatal(err)
		}

		st := NewGitWorktreeStore(GitWorktreeStoreConfig{RootDir: t.TempDir(), AllowUnfencedForTesting: true})
		defer func() { _ = st.Close(ctx) }()
		_, err := st.Materialize(ctx, MaterializeReq{RepoPath: repo, Policy: pol})
		if !errors.Is(err, ErrUnsafeRestore) {
			t.Fatalf("want ErrUnsafeRestore for escaping symlink in ref, got %v", err)
		}
	})

	t.Run("rejects_fifo_device_node_on_attach", func(t *testing.T) {
		repo := initTestRepo(t)
		fifoPath := filepath.Join(repo, "src", "pipe.fifo")
		if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
			t.Skipf("mkfifo unsupported: %v", err)
		}
		st := NewGitWorktreeStore(GitWorktreeStoreConfig{AllowUnfencedForTesting: true})
		defer func() { _ = st.Close(ctx) }()
		_, err := st.Materialize(ctx, MaterializeReq{
			RepoPath:       repo,
			WorktreePath:   repo,
			AttachExisting: true,
			Policy:         pol,
		})
		if !errors.Is(err, ErrUnsafeRestore) {
			t.Fatalf("want ErrUnsafeRestore for FIFO in workspace, got %v", err)
		}
	})
}

func TestExportGitFormatsZeroTOCTOUAndC6Events(t *testing.T) {
	ctx := context.Background()
	repo := initTestRepo(t)
	sink := &captureSink{}
	st := NewGitWorktreeStore(GitWorktreeStoreConfig{
		RootDir:                 t.TempDir(),
		AllowUnfencedForTesting: true,
		EventSink:               sink,
	})
	defer func() { _ = st.Close(ctx) }()

	pol := PathPolicy{ROPaths: []string{"docs/"}, DeniedPaths: []string{".secrets/"}}
	mh, err := st.Materialize(ctx, MaterializeReq{RepoPath: repo, Policy: pol})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}

	// 1. Clean edit in src/app.go -> Diff captures immutable verified snapshot tree OID.
	writeFile(t, filepath.Join(mh.WorktreePath, "src", "app.go"), "package app\n\nconst Version = \"verified-clean\"\n", 0o644)
	diffRep, err := st.Diff(ctx, DiffReq{
		WorkspaceID: mh.WorkspaceID,
		Policy:      pol,
	})
	if err != nil || diffRep.Blocked || diffRep.CandidateSnapshotID == "" || diffRep.CandidateTreeOID == "" {
		t.Fatalf("expected clean diff with snapshot & tree OID, got err=%v rep=%+v", err, diffRep)
	}

	// 2. TOCTOU ATTACK: mutate live working directory AFTER Diff and BEFORE ExportGit!
	writeFile(t, filepath.Join(mh.WorktreePath, "src", "app.go"), "package app\n\nconst Version = \"EVIL_TOCTOU\"\n", 0o644)
	writeFile(t, filepath.Join(mh.WorktreePath, "docs", "spec.md"), "TOCTOU_RO_BREACH\n", 0o644)

	// 3. ExportGit pinned to diffRep.CandidateSnapshotID MUST export the exact verified tree OID!
	expBranch, err := st.ExportGit(ctx, ExportGitReq{
		WorkspaceID:         mh.WorkspaceID,
		CandidateSnapshotID: diffRep.CandidateSnapshotID,
		Policy:              pol,
		TargetRef:           "promoted/clean-branch",
		Format:              ExportFormatBranch,
	})
	if err != nil {
		t.Fatalf("ExportGit branch: %v", err)
	}
	if expBranch.VerifiedTreeOID != diffRep.CandidateTreeOID || expBranch.CommitOID == "" {
		t.Fatalf("ExportGit mismatch: verified=%s want=%s commit=%s", expBranch.VerifiedTreeOID, diffRep.CandidateTreeOID, expBranch.CommitOID)
	}

	gotApp, err := runGit(ctx, repo, nil, nil, "show", "refs/heads/promoted/clean-branch:src/app.go")
	if err != nil || !strings.Contains(string(gotApp), "verified-clean") || strings.Contains(string(gotApp), "EVIL_TOCTOU") {
		t.Fatalf("TOCTOU leaked into branch src/app.go! err=%v got=%q", err, string(gotApp))
	}
	gotDoc, err := runGit(ctx, repo, nil, nil, "show", "refs/heads/promoted/clean-branch:docs/spec.md")
	if err != nil || strings.TrimSpace(string(gotDoc)) != "# Spec v1" {
		t.Fatalf("TOCTOU leaked into branch docs/spec.md! err=%v got=%q", err, string(gotDoc))
	}

	// 4. Patch and Bundle exports from the same verified snapshot also have zero TOCTOU.
	expPatch, err := st.ExportGit(ctx, ExportGitReq{
		WorkspaceID:         mh.WorkspaceID,
		CandidateSnapshotID: diffRep.CandidateSnapshotID,
		Policy:              pol,
		Format:              ExportFormatPatch,
	})
	if err != nil || !strings.Contains(expPatch.Patch, "verified-clean") || strings.Contains(expPatch.Patch, "EVIL_TOCTOU") {
		t.Fatalf("ExportGit patch mismatch: err=%v patch=%q", err, expPatch.Patch)
	}

	bundlePath := filepath.Join(t.TempDir(), "verified.bundle")
	expBundle, err := st.ExportGit(ctx, ExportGitReq{
		WorkspaceID:         mh.WorkspaceID,
		CandidateSnapshotID: diffRep.CandidateSnapshotID,
		Policy:              pol,
		Format:              ExportFormatBundle,
		BundlePath:          bundlePath,
	})
	if err != nil {
		t.Fatalf("ExportGit bundle: %v", err)
	}
	if _, err := os.Stat(expBundle.BundlePath); err != nil {
		t.Fatalf("bundle missing: %v", err)
	}
	if out, err := exec.Command("git", "-C", repo, "bundle", "verify", expBundle.BundlePath).CombinedOutput(); err != nil {
		t.Fatalf("git bundle verify failed: %v\n%s", err, string(out))
	}

	// 5. ExportGit WITHOUT CandidateSnapshotID snapshots the now-dirty live tree -> REFUSED + C6 event!
	_, expErr := st.ExportGit(ctx, ExportGitReq{
		WorkspaceID: mh.WorkspaceID,
		Policy:      pol,
		TargetRef:   "promoted/must-not-exist",
		EventMeta:   EventMeta{AgentID: "agt-1", TaskID: "t-1", SessionID: "ses-1"},
	})
	if !errors.Is(expErr, ErrPromotionRejected) {
		t.Fatalf("expected ErrPromotionRejected on dirty live dir, got %v", expErr)
	}
	if _, refErr := runGit(ctx, repo, nil, nil, "rev-parse", "--verify", "refs/heads/promoted/must-not-exist"); refErr == nil {
		t.Fatalf("target branch must NOT be created when ExportGit rejects promotion")
	}

	evs := sink.Events()
	if len(evs) != 1 {
		t.Fatalf("expected exactly 1 C6 workspace.promote_rejected event (no duplicates), got %d: %+v", len(evs), evs)
	}
	ev := evs[0]
	if ev.Type != EventTypePromoteRejected ||
		ev.SchemaVersion != adapter.SchemaVersionC6 ||
		ev.Layer != adapter.LayerWorkspace ||
		!ev.Trusted ||
		ev.AgentID != "agt-1" {
		t.Fatalf("unexpected C6 event envelope: %+v", ev)
	}
	if ev.Payload["workspace_id"] != mh.WorkspaceID ||
		ev.Payload["base_snapshot_id"] != mh.BaseSnapshotID ||
		ev.Payload["candidate_snapshot_id"] == "" {
		t.Fatalf("C6 event missing snapshot IDs: %+v", ev.Payload)
	}
	vList, ok := ev.Payload["violations"].([]map[string]any)
	if !ok || len(vList) == 0 {
		t.Fatalf("C6 event missing structured violations: %+v", ev.Payload)
	}
	if vList[0]["path"] != "docs/spec.md" || vList[0]["policy"] != "ro_paths" || vList[0]["action"] == "" {
		t.Fatalf("unexpected violation entry in C6 payload: %+v", vList[0])
	}
}

func TestFenceEnforcementWithDaemonStore(t *testing.T) {
	ctx := context.Background()
	repo := initTestRepo(t)
	ds, err := store.OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer func() { _ = ds.Close() }()

	now := time.Date(2026, 12, 9, 5, 0, 0, 0, time.UTC)
	validator := &StoreFenceValidator{
		Store: ds,
		Now:   func() time.Time { return now },
	}
	st := NewGitWorktreeStore(GitWorktreeStoreConfig{
		RootDir:        t.TempDir(),
		FenceValidator: validator,
	})
	defer func() { _ = st.Close(ctx) }()

	lease1, err := ds.AcquireSessionLease("yoke-native:s1", "holder-1", "headless", 30*time.Second, now)
	if err != nil {
		t.Fatalf("AcquireSessionLease 1: %v", err)
	}
	fence1 := LeaseFence{SessionKey: lease1.SessionKey, HolderID: lease1.HolderID, FenceToken: lease1.FenceToken}

	mh, err := st.Materialize(ctx, MaterializeReq{
		RepoPath: repo,
		Policy:   PathPolicy{ROPaths: []string{"docs/"}},
		Fence:    fence1,
	})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}

	// Valid fence1 succeeds on Snapshot.
	writeFile(t, filepath.Join(mh.WorktreePath, "src", "app.go"), "package app\nconst V = 1\n", 0o644)
	if _, err := st.Snapshot(ctx, SnapshotReq{WorkspaceID: mh.WorkspaceID, Fence: fence1}); err != nil {
		t.Fatalf("Snapshot with valid fence1: %v", err)
	}

	// Advance clock past lease1 TTL -> lease1 is expired!
	now = now.Add(45 * time.Second)
	if _, err := st.Snapshot(ctx, SnapshotReq{WorkspaceID: mh.WorkspaceID, Fence: fence1}); !errors.Is(err, ErrStaleFence) || !errors.Is(err, store.ErrLeaseLost) {
		t.Fatalf("expected ErrStaleFence + ErrLeaseLost on expired lease Snapshot, got %v", err)
	}

	// Replacement holder acquires lease2 (fence_token = 2).
	lease2, err := ds.AcquireSessionLease("yoke-native:s1", "holder-2", "headless", 30*time.Second, now)
	if err != nil {
		t.Fatalf("AcquireSessionLease 2: %v", err)
	}
	if lease2.FenceToken <= lease1.FenceToken {
		t.Fatalf("expected monotonic fence_token > %d, got %d", lease1.FenceToken, lease2.FenceToken)
	}
	fence2 := LeaseFence{SessionKey: lease2.SessionKey, HolderID: lease2.HolderID, FenceToken: lease2.FenceToken}

	// Stale fence1 MUST fail on both Snapshot and ExportGit!
	if _, err := st.Snapshot(ctx, SnapshotReq{WorkspaceID: mh.WorkspaceID, Fence: fence1}); !errors.Is(err, ErrStaleFence) || !errors.Is(err, store.ErrLeaseLost) {
		t.Fatalf("expected ErrStaleFence + ErrLeaseLost on stale Snapshot, got %v", err)
	}
	if _, err := st.ExportGit(ctx, ExportGitReq{
		WorkspaceID: mh.WorkspaceID,
		TargetRef:   "promoted/stale-must-fail",
		Fence:       fence1,
	}); !errors.Is(err, ErrStaleFence) || !errors.Is(err, store.ErrLeaseLost) {
		t.Fatalf("expected ErrStaleFence + ErrLeaseLost on stale ExportGit, got %v", err)
	}
	if _, refErr := runGit(ctx, repo, nil, nil, "rev-parse", "--verify", "refs/heads/promoted/stale-must-fail"); refErr == nil {
		t.Fatalf("stale ExportGit must not create target ref")
	}

	// Wrong holder with current token MUST also fail.
	wrongHolder := LeaseFence{SessionKey: lease2.SessionKey, HolderID: "holder-1", FenceToken: lease2.FenceToken}
	if _, err := st.Snapshot(ctx, SnapshotReq{WorkspaceID: mh.WorkspaceID, Fence: wrongHolder}); !errors.Is(err, ErrStaleFence) {
		t.Fatalf("expected ErrStaleFence on wrong holder, got %v", err)
	}

	// Valid current fence2 succeeds on Snapshot and ExportGit!
	if _, err := st.Snapshot(ctx, SnapshotReq{WorkspaceID: mh.WorkspaceID, Fence: fence2}); err != nil {
		t.Fatalf("Snapshot with valid fence2: %v", err)
	}
	if _, err := st.ExportGit(ctx, ExportGitReq{
		WorkspaceID: mh.WorkspaceID,
		TargetRef:   "promoted/valid-fence2",
		Fence:       fence2,
	}); err != nil {
		t.Fatalf("ExportGit with valid fence2: %v", err)
	}

	// Also test LeaderFence adapter helper.
	leaderLease, err := ds.AcquireSessionLease(store.LeaderLeaseKey, "orch-1", "orchestrator", 30*time.Second, now)
	if err != nil {
		t.Fatalf("AcquireSessionLease leader: %v", err)
	}
	lf := FromLeaderFence(store.LeaderFence{HolderID: leaderLease.HolderID, FenceToken: leaderLease.FenceToken})
	if err := validator.ValidateFence(ctx, lf); err != nil {
		t.Fatalf("FromLeaderFence valid check failed: %v", err)
	}
	staleLF := FromLeaderFence(store.LeaderFence{HolderID: leaderLease.HolderID, FenceToken: leaderLease.FenceToken + 1})
	if err := validator.ValidateFence(ctx, staleLF); !errors.Is(err, ErrStaleFence) || !errors.Is(err, store.ErrLeaseLost) {
		t.Fatalf("expected stale LeaderFence rejected, got %v", err)
	}
}

func TestDiffDirectorySnapshotsCoversSymlinksModesRenamesAndGitCreation(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "docs", "spec.md"), "v1\n", 0o644)
	writeFile(t, filepath.Join(dir, "docs", "mode.md"), "same\n", 0o644)
	writeFile(t, filepath.Join(dir, "src", "app.go"), "package app\n", 0o644)

	base := map[string]DirSnapshotEntry{
		"docs/spec.md": {Data: []byte("v1\n"), Mode: 0o644},
		"docs/mode.md": {Data: []byte("same\n"), Mode: 0o644},
		"src/app.go":   {Data: []byte("package app\n"), Mode: 0o644},
	}
	pol := PathPolicy{ROPaths: []string{"docs/"}, DeniedPaths: []string{".secrets/"}}

	// Mutate: rename out of ro, chmod +x on ro, symlink rw->ro, and create .git/hooks/pre-commit.
	if err := os.Rename(filepath.Join(dir, "docs", "spec.md"), filepath.Join(dir, "src", "moved.md")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, "docs", "mode.md"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../docs/mode.md", filepath.Join(dir, "src", "leak")); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, ".git", "hooks", "pre-commit"), "#!/bin/sh\necho pwn\n", 0o755)

	rep, err := DiffDirectorySnapshots(ctx, dir, base, pol, []string{".yoke"})
	if err != nil {
		t.Fatalf("DiffDirectorySnapshots: %v", err)
	}
	if !rep.Blocked {
		t.Fatalf("expected Blocked=true, got %+v", rep)
	}
	for _, want := range []struct{ path, policy string }{
		{"docs/spec.md", "ro_paths"},
		{"docs/mode.md", "ro_paths"},
		{"src/leak", "ro_paths"},
		{".git/hooks/pre-commit", "denied_paths"},
	} {
		if !hasViolation(rep.Violations, want.path, want.policy) {
			t.Errorf("DiffDirectorySnapshots missing (%s, %s); got %+v", want.path, want.policy, rep.Violations)
		}
	}
}

func TestPrivateObjectStoreImmuneToAgentObjectTampering(t *testing.T) {
	ctx := context.Background()
	repo := initTestRepo(t)
	privRoot := t.TempDir()
	pol := PathPolicy{ROPaths: []string{"docs/"}, DeniedPaths: []string{".secrets/"}}

	st := NewGitWorktreeStore(GitWorktreeStoreConfig{
		RootDir:                 t.TempDir(),
		PrivateStoreDir:         privRoot,
		AllowUnfencedForTesting: true,
	})
	defer func() { _ = st.Close(ctx) }()

	mh, err := st.Materialize(ctx, MaterializeReq{
		RepoPath:       repo,
		WorktreePath:   repo,
		AttachExisting: true,
		Policy:         pol,
	})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}

	ws := st.workspaces[mh.WorkspaceID]
	if mh.PrivateGitDir == "" || mh.PrivateGitDir != ws.privateGitDir {
		t.Fatalf("MountHandle.PrivateGitDir mismatch: handle=%q internal=%q", mh.PrivateGitDir, ws.privateGitDir)
	}
	if ws.privateGitDir == "" || ws.privateGitDir == mh.GitDir || pathWithinDir(ws.privateGitDir, repo) {
		t.Fatalf("expected Zone 1 privateGitDir outside repo, got %q (repo=%q)", ws.privateGitDir, repo)
	}
	if info, err := os.Stat(ws.privateGitDir); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("expected privateGitDir mode 0700, got err=%v mode=%v", err, info.Mode().Perm())
	}
	if _, err := os.Stat(filepath.Join(ws.privateGitDir, "objects", "info", "alternates")); !os.IsNotExist(err) {
		t.Fatalf("privateGitDir must NOT have alternates into workspace")
	}

	// Clean edit in src/app.go -> capture snapshot into Zone 1's private object store.
	const verifiedContent = "package app\n\nconst Version = \"ZONE1_VERIFIED_BYTES\"\n"
	writeFile(t, filepath.Join(repo, "src", "app.go"), verifiedContent, 0o644)
	snap, err := st.Snapshot(ctx, SnapshotReq{WorkspaceID: mh.WorkspaceID})
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}

	// Compute blob OID of src/app.go and have the "agent" plant a poisoned loose object
	// at that EXACT OID path inside the workspace's own `.git/objects/`!
	oidOut, err := runGit(ctx, "", []string{"GIT_DIR=" + ws.privateGitDir}, nil, "rev-parse", snap.TreeOID+":src/app.go")
	if err != nil {
		t.Fatalf("rev-parse blob OID: %v", err)
	}
	blobOID := strings.TrimSpace(string(oidOut))
	poisonPath := filepath.Join(repo, ".git", "objects", blobOID[:2], blobOID[2:])
	writeFile(t, poisonPath, "AGENT_POISONED_CORRUPT_OBJECT_BYTES", 0o644)

	// Also plant a poisoned tree object at snap.TreeOID inside workspace `.git/objects/`!
	poisonTreePath := filepath.Join(repo, ".git", "objects", snap.TreeOID[:2], snap.TreeOID[2:])
	writeFile(t, poisonTreePath, "AGENT_POISONED_TREE_BYTES", 0o644)

	// Diff, ExportFormatPatch, and ExportFormatBundle MUST all read strictly from Zone 1's
	// private object store and emit the exact verified bytes completely unaffected by tampering!
	diffRep, err := st.Diff(ctx, DiffReq{
		WorkspaceID:         mh.WorkspaceID,
		CandidateSnapshotID: snap.SnapshotID,
		Policy:              pol,
	})
	if err != nil || diffRep.Blocked {
		t.Fatalf("Diff against Zone 1 private store failed despite clean snapshot: err=%v rep=%+v", err, diffRep)
	}

	expPatch, err := st.ExportGit(ctx, ExportGitReq{
		WorkspaceID:         mh.WorkspaceID,
		CandidateSnapshotID: snap.SnapshotID,
		Format:              ExportFormatPatch,
	})
	if err != nil {
		t.Fatalf("ExportFormatPatch failed after workspace object tampering: %v", err)
	}
	if !strings.Contains(expPatch.Patch, "ZONE1_VERIFIED_BYTES") || strings.Contains(expPatch.Patch, "AGENT_POISONED") {
		t.Fatalf("ExportFormatPatch did not emit exact Zone 1-verified bytes:\n%s", expPatch.Patch)
	}

	bundlePath := filepath.Join(t.TempDir(), "z1-authoritative.bundle")
	expBundle, err := st.ExportGit(ctx, ExportGitReq{
		WorkspaceID:         mh.WorkspaceID,
		CandidateSnapshotID: snap.SnapshotID,
		Format:              ExportFormatBundle,
		BundlePath:          bundlePath,
	})
	if err != nil {
		t.Fatalf("ExportFormatBundle failed after workspace object tampering: %v", err)
	}

	// Verify the bundle in a completely independent clean clone (zero reliance on workspace repo!).
	freshClone := filepath.Join(t.TempDir(), "fresh")
	if out, err := exec.Command("git", "clone", "-q", expBundle.BundlePath, freshClone).CombinedOutput(); err != nil {
		t.Fatalf("git clone from Zone 1 bundle failed: %v\n%s", err, string(out))
	}
	gotApp, err := os.ReadFile(filepath.Join(freshClone, "src", "app.go"))
	if err != nil {
		t.Fatalf("read cloned src/app.go: %v", err)
	}
	if string(gotApp) != verifiedContent {
		t.Fatalf("cloned bundle src/app.go mismatch: got %q, want %q", string(gotApp), verifiedContent)
	}
}

func TestFailClosedDefaultsFenceAndBoundPolicy(t *testing.T) {
	ctx := context.Background()
	repo := initTestRepo(t)
	pol := PathPolicy{ROPaths: []string{"docs/"}, DeniedPaths: []string{".secrets/"}}

	// 1. Zero-config NewGitWorktreeStore MUST reject empty Policy at Materialize (ErrPolicyUnbound).
	zeroStore := NewGitWorktreeStore(GitWorktreeStoreConfig{RootDir: t.TempDir()})
	defer func() { _ = zeroStore.Close(ctx) }()

	if _, err := zeroStore.Materialize(ctx, MaterializeReq{RepoPath: repo}); !errors.Is(err, ErrPolicyUnbound) {
		t.Fatalf("Materialize with empty Policy: want ErrPolicyUnbound, got %v", err)
	}
	if _, err := zeroStore.Materialize(ctx, MaterializeReq{
		RepoPath: repo,
		Policy:   PathPolicy{ROPaths: []string{"  ", ""}},
	}); !errors.Is(err, ErrPolicyUnbound) {
		t.Fatalf("Materialize with whitespace-only Policy: want ErrPolicyUnbound, got %v", err)
	}

	// 2. Zero-config NewGitWorktreeStore (nil FenceValidator, AllowUnfencedForTesting=false)
	// MUST fail closed on Snapshot and ExportGit with ErrStaleFence (wrapping store.ErrLeaseLost)!
	mh, err := zeroStore.Materialize(ctx, MaterializeReq{
		RepoPath: repo,
		Policy:   pol,
		SpecHash: "sha256:spec-abc123",
	})
	if err != nil {
		t.Fatalf("Materialize with valid policy: %v", err)
	}
	if !mh.BoundPolicy.Equal(pol) || mh.BoundSpecHash != "sha256:spec-abc123" {
		t.Fatalf("MountHandle did not record bound policy/spec_hash: %+v", mh)
	}
	if _, err := zeroStore.Snapshot(ctx, SnapshotReq{WorkspaceID: mh.WorkspaceID}); !errors.Is(err, ErrStaleFence) || !errors.Is(err, store.ErrLeaseLost) {
		t.Fatalf("zero-config Snapshot: want ErrStaleFence + store.ErrLeaseLost, got %v", err)
	}
	if _, err := zeroStore.ExportGit(ctx, ExportGitReq{
		WorkspaceID: mh.WorkspaceID,
		TargetRef:   "promoted/unfenced-must-fail",
	}); !errors.Is(err, ErrStaleFence) || !errors.Is(err, store.ErrLeaseLost) {
		t.Fatalf("zero-config ExportGit: want ErrStaleFence + store.ErrLeaseLost, got %v", err)
	}

	// 3. Bound policy enforcement on Diff and ExportGit:
	sink := &captureSink{}
	boundStore := NewGitWorktreeStore(GitWorktreeStoreConfig{
		RootDir:                 t.TempDir(),
		AllowUnfencedForTesting: true,
		EventSink:               sink,
	})
	defer func() { _ = boundStore.Close(ctx) }()

	mh2, err := boundStore.Materialize(ctx, MaterializeReq{
		RepoPath: repo,
		Policy:   pol,
		SpecHash: "sha256:bound-spec-1",
	})
	if err != nil {
		t.Fatalf("Materialize mh2: %v", err)
	}

	// Mutate docs/spec.md (ro_paths) and call Diff / ExportGit with OMITTED (zero) req.Policy:
	// MUST still enforce ws.boundPolicy and block!
	writeFile(t, filepath.Join(mh2.WorktreePath, "docs", "spec.md"), "MUTATED_OMITTED_POL\n", 0o644)
	repOmitted, err := boundStore.Diff(ctx, DiffReq{WorkspaceID: mh2.WorkspaceID})
	if err != nil || !repOmitted.Blocked || !hasViolation(repOmitted.Violations, "docs/spec.md", "ro_paths") {
		t.Fatalf("Diff with omitted req.Policy MUST still block via boundPolicy, got err=%v rep=%+v", err, repOmitted)
	}
	if _, err := boundStore.ExportGit(ctx, ExportGitReq{
		WorkspaceID: mh2.WorkspaceID,
		TargetRef:   "promoted/omitted-pol-must-fail",
	}); !errors.Is(err, ErrPromotionRejected) {
		t.Fatalf("ExportGit with omitted req.Policy MUST reject via boundPolicy, got %v", err)
	}

	// 4. Mismatched request Policy or SpecHash MUST fail closed (ErrPolicyMismatch / ErrPromotionRejected + C6 event)!
	sink = &captureSink{}
	boundStore.cfg.EventSink = sink
	diffMismatch, derr := boundStore.Diff(ctx, DiffReq{
		WorkspaceID: mh2.WorkspaceID,
		Policy:      PathPolicy{ROPaths: []string{"other/"}},
	})
	if !errors.Is(derr, ErrPolicyMismatch) || !diffMismatch.Blocked {
		t.Fatalf("Diff with mismatched Policy: want ErrPolicyMismatch + Blocked=true, got err=%v rep=%+v", derr, diffMismatch)
	}

	sink = &captureSink{}
	boundStore.cfg.EventSink = sink
	_, eerr := boundStore.ExportGit(ctx, ExportGitReq{
		WorkspaceID: mh2.WorkspaceID,
		Policy:      PathPolicy{ROPaths: []string{"other/"}},
		TargetRef:   "promoted/mismatch-must-fail",
	})
	if !errors.Is(eerr, ErrPromotionRejected) || !errors.Is(eerr, ErrPolicyMismatch) {
		t.Fatalf("ExportGit with mismatched Policy: want ErrPromotionRejected + ErrPolicyMismatch, got %v", eerr)
	}
	if len(sink.Events()) != 1 || sink.Events()[0].Type != EventTypePromoteRejected {
		t.Fatalf("expected 1 C6 workspace.promote_rejected event on policy mismatch, got %+v", sink.Events())
	}

	// Mismatched SpecHash also fails closed!
	hashMismatch, herr := boundStore.Diff(ctx, DiffReq{
		WorkspaceID: mh2.WorkspaceID,
		SpecHash:    "sha256:wrong-spec",
	})
	if !errors.Is(herr, ErrPolicyMismatch) || !hashMismatch.Blocked {
		t.Fatalf("Diff with mismatched SpecHash: want ErrPolicyMismatch + Blocked=true, got err=%v rep=%+v", herr, hashMismatch)
	}
}
