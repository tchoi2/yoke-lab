package workspace

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func runGitWTTest(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"LC_ALL=C",
		"LANG=C",
		"GIT_AUTHOR_NAME=Test",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Test",
		"GIT_COMMITTER_EMAIL=test@example.com",
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v in %s: %v\n%s", args, dir, err, string(out))
	}
}

func TestValidateGitWorktree(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	// 1. Plain non-git directory -> rejected.
	plainDir := filepath.Join(tmp, "plain")
	if err := os.MkdirAll(plainDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateGitWorktree(ctx, plainDir); !errors.Is(err, ErrNotGitWorktree) {
		t.Fatalf("plain dir: got err=%v, want ErrNotGitWorktree", err)
	}

	// 2. Non-existent path -> rejected.
	if _, err := ValidateGitWorktree(ctx, filepath.Join(tmp, "does-not-exist")); !errors.Is(err, ErrNotGitWorktree) {
		t.Fatalf("non-existent path: got err=%v, want ErrNotGitWorktree", err)
	}

	// 3. Regular file -> rejected.
	regFile := filepath.Join(tmp, "file.txt")
	if err := os.WriteFile(regFile, []byte("hi"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateGitWorktree(ctx, regFile); !errors.Is(err, ErrNotGitWorktree) {
		t.Fatalf("regular file: got err=%v, want ErrNotGitWorktree", err)
	}

	// 4. Bare git repo -> rejected.
	bareDir := filepath.Join(tmp, "bare.git")
	if err := os.MkdirAll(bareDir, 0o755); err != nil {
		t.Fatal(err)
	}
	runGitWTTest(t, bareDir, "init", "--bare", "-q")
	if _, err := ValidateGitWorktree(ctx, bareDir); !errors.Is(err, ErrNotGitWorktree) {
		t.Fatalf("bare repo: got err=%v, want ErrNotGitWorktree", err)
	}

	// 5. Real git repo + linked worktree via `git worktree add`.
	mainRepo := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(mainRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	runGitWTTest(t, mainRepo, "init", "-q", "-b", "main")
	if err := os.WriteFile(filepath.Join(mainRepo, "README.md"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	subDir := filepath.Join(mainRepo, "sub")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	runGitWTTest(t, mainRepo, "add", ".")
	runGitWTTest(t, mainRepo, "commit", "-q", "-m", "init")

	linkedWT := filepath.Join(tmp, "wt-feat")
	runGitWTTest(t, mainRepo, "worktree", "add", "-q", "-b", "feat/demo", linkedWT)

	// Linked worktree -> accepted with IsLinked=true and branch populated.
	wtInfo, err := ValidateGitWorktree(ctx, linkedWT)
	if err != nil {
		t.Fatalf("linked worktree rejected: %v", err)
	}
	canonLinked, _ := CanonicalizeWorktreePath(linkedWT)
	if wtInfo.Path != canonLinked {
		t.Fatalf("wtInfo.Path = %q, want %q", wtInfo.Path, canonLinked)
	}
	if !wtInfo.IsLinked {
		t.Fatalf("expected IsLinked=true for git worktree add")
	}
	if wtInfo.Branch != "feat/demo" {
		t.Fatalf("wtInfo.Branch = %q, want feat/demo", wtInfo.Branch)
	}
	if wtInfo.HeadOID == "" {
		t.Fatalf("expected non-empty HeadOID")
	}

	// Symlink to linked worktree -> canonicalizes to the same path.
	symWT := filepath.Join(tmp, "wt-symlink")
	if err := os.Symlink(linkedWT, symWT); err != nil {
		t.Fatal(err)
	}
	symInfo, err := ValidateGitWorktree(ctx, symWT)
	if err != nil {
		t.Fatalf("symlink to linked worktree rejected: %v", err)
	}
	if symInfo.Path != canonLinked {
		t.Fatalf("symInfo.Path = %q, want %q", symInfo.Path, canonLinked)
	}

	// Main worktree root -> accepted with IsLinked=false.
	mainInfo, err := ValidateGitWorktree(ctx, mainRepo)
	if err != nil {
		t.Fatalf("main worktree rejected: %v", err)
	}
	if mainInfo.IsLinked {
		t.Fatalf("expected IsLinked=false for main worktree")
	}

	// Subdirectory inside a repo/worktree -> rejected (not worktree root).
	if _, err := ValidateGitWorktree(ctx, subDir); !errors.Is(err, ErrNotGitWorktree) {
		t.Fatalf("subdir: got err=%v, want ErrNotGitWorktree", err)
	}
	linkedSub := filepath.Join(linkedWT, "nested")
	if err := os.MkdirAll(linkedSub, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateGitWorktree(ctx, linkedSub); !errors.Is(err, ErrNotGitWorktree) {
		t.Fatalf("linked subdir: got err=%v, want ErrNotGitWorktree", err)
	}

	// .git directory -> rejected.
	if _, err := ValidateGitWorktree(ctx, filepath.Join(mainRepo, ".git")); !errors.Is(err, ErrNotGitWorktree) {
		t.Fatalf(".git dir: got err=%v, want ErrNotGitWorktree", err)
	}

	// Locale-proof under non-English LC_ALL/LANG.
	t.Setenv("LC_ALL", "fr_FR.UTF-8")
	t.Setenv("LANG", "fr_FR.UTF-8")
	if _, err := ValidateGitWorktree(ctx, linkedWT); err != nil {
		t.Fatalf("ValidateGitWorktree under non-English locale failed: %v", err)
	}
	if _, err := ValidateGitWorktree(ctx, plainDir); !errors.Is(err, ErrNotGitWorktree) {
		t.Fatalf("ValidateGitWorktree(plain) under non-English locale: got %v, want ErrNotGitWorktree", err)
	}
}
