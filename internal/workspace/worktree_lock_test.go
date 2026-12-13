package workspace

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestRepoWorktreeLockCanonicalCommonDir verifies Nit A: passing a repository root,
// a nested subdirectory, a symlink to the repo, or a linked worktree of the same
// repository all resolve to the exact same mutex keyed on canonical --git-common-dir.
func TestRepoWorktreeLockCanonicalCommonDir(t *testing.T) {
	tmp := t.TempDir()
	repo := filepath.Join(tmp, "repo")
	subDir := filepath.Join(repo, "pkg", "nested")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(subDir, "file.txt"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runGit(repo, "init", "-q")
	runGit(repo, "add", ".")
	runGit(repo, "commit", "-q", "-m", "init")

	repoSymlink := filepath.Join(tmp, "repo-link")
	if err := os.Symlink(repo, repoSymlink); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	linkedWT := filepath.Join(tmp, "linked-wt")
	runGit(repo, "worktree", "add", "--detach", linkedWT, "HEAD")

	muRepo := repoWorktreeLock(repo)
	muSub := repoWorktreeLock(subDir)
	muSym := repoWorktreeLock(repoSymlink)
	muWT := repoWorktreeLock(linkedWT)

	if muRepo != muSub {
		t.Fatalf("expected repo (%s) and subdir (%s) to share exact same worktree mutex", repo, subDir)
	}
	if muRepo != muSym {
		t.Fatalf("expected repo (%s) and symlink (%s) to share exact same worktree mutex", repo, repoSymlink)
	}
	if muRepo != muWT {
		t.Fatalf("expected repo (%s) and linked worktree (%s) to share exact same worktree mutex", repo, linkedWT)
	}

	// A separate git repo gets a distinct mutex.
	otherRepo := filepath.Join(tmp, "other-repo")
	if err := os.MkdirAll(otherRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit(otherRepo, "init", "-q")
	if muOther := repoWorktreeLock(otherRepo); muOther == muRepo {
		t.Fatalf("expected distinct repositories to get distinct worktree mutexes")
	}
}
