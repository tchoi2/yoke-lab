package workspace

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// installLocaleEnforcingGitShim prepends a wrapper `git` binary to PATH that
// asserts LC_ALL=C and LANG=C are set on every host git invocation. If either
// is missing or non-C, it emits localized French stderr so English error
// classification would break — making the test deterministic even on CI hosts
// without French/German system locales installed.
func installLocaleEnforcingGitShim(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell git shim test is Unix-only")
	}
	realGit, err := exec.LookPath("git")
	if err != nil {
		t.Fatalf("LookPath(git): %v", err)
	}
	shimDir := t.TempDir()
	shimPath := filepath.Join(shimDir, "git")
	script := fmt.Sprintf(`#!/bin/sh
if [ "$LC_ALL" != "C" ] || [ "$LANG" != "C" ]; then
  echo "fatal: ni ceci ni aucun de ses repertoires parents n'est un depot git (LC_ALL=$LC_ALL LANG=$LANG)" >&2
  exit 128
fi
exec %q "$@"
`, realGit)
	if err := os.WriteFile(shimPath, []byte(script), 0o755); err != nil {
		t.Fatalf("write git shim: %v", err)
	}
	t.Setenv("PATH", shimDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return realGit
}

func TestHostGitErrorClassificationUnderNonEnglishLocale(t *testing.T) {
	realGit := installLocaleEnforcingGitShim(t)

	// Force a non-English locale on the Go test process itself.
	t.Setenv("LC_ALL", "fr_FR.UTF-8")
	t.Setenv("LANG", "de_DE.UTF-8")
	t.Setenv("LANGUAGE", "fr:de")
	t.Setenv("LC_MESSAGES", "fr_FR.UTF-8")

	ctx := context.Background()

	// 1. CheckHostGitVersion must succeed under non-English process locale.
	maj, min, _, err := CheckHostGitVersion(ctx)
	if err != nil || maj < 2 {
		t.Fatalf("CheckHostGitVersion under fr_FR.UTF-8: maj=%d min=%d err=%v", maj, min, err)
	}

	// 2. DetectRepoObjectFormat on a non-git directory must classify ErrRepoNotFound.
	nonGitDir := t.TempDir()
	if _, err := DetectRepoObjectFormat(ctx, nonGitDir); !errors.Is(err, ErrRepoNotFound) {
		t.Fatalf("DetectRepoObjectFormat(non-git) under non-English locale: want ErrRepoNotFound, got %v", err)
	}

	// 3. Create a real repo using realGit directly (bypassing shim with C locale)
	//    and verify GitWorktreeStore.Materialize classifies ErrInvalidRef and succeeds on HEAD.
	repoDir := t.TempDir()
	runRealGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command(realGit, append([]string{"-C", repoDir}, args...)...)
		cmd.Env = []string{
			"PATH=" + os.Getenv("PATH"),
			"LC_ALL=C",
			"LANG=C",
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=/dev/null",
		}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("real git %v: %v\n%s", args, err, out)
		}
	}
	runRealGit("init", "-q", "-b", "main")
	runRealGit("config", "user.email", "test@yoke.local")
	runRealGit("config", "user.name", "YOKE Test")
	if err := os.WriteFile(filepath.Join(repoDir, "hello.txt"), []byte("hello\n"), 0o644); err != nil {
		t.Fatalf("write hello.txt: %v", err)
	}
	runRealGit("add", "hello.txt")
	runRealGit("commit", "-q", "-m", "initial")

	// 4. WithRepoWorktreeLock (runLockKeyGit) must pin LC_ALL=C and LANG=C.
	if err := WithRepoWorktreeLock(repoDir, func() error { return nil }); err != nil {
		t.Fatalf("WithRepoWorktreeLock under non-English locale: %v", err)
	}

	// 5. GitWorktreeStore.Materialize with nonexistent ref must classify ErrInvalidRef.
	wsRoot := t.TempDir()
	wsStore := NewGitWorktreeStore(GitWorktreeStoreConfig{
		RootDir: wsRoot,
	})
	_, err = wsStore.Materialize(ctx, MaterializeReq{
		WorkspaceID: "ws_locale_badref",
		EnvID:       "env_locale_badref",
		RepoPath:    repoDir,
		Ref:         "refs/heads/does-not-exist-locale-test",
		Policy:      PathPolicy{RWPaths: []string{"**"}},
	})
	if !errors.Is(err, ErrInvalidRef) {
		t.Fatalf("Materialize(bad ref) under non-English locale: want ErrInvalidRef, got %v", err)
	}

	// 6. Verify hardenedRemoteGitEnv also pins LC_ALL=C and LANG=C.
	if hardenedRemoteGitEnv["LC_ALL"] != "C" || hardenedRemoteGitEnv["LANG"] != "C" {
		t.Fatalf("hardenedRemoteGitEnv missing C locale pins: %+v", hardenedRemoteGitEnv)
	}

	// 7. Sanity-check that our shim really rejects unpinned invocations (proving the test is not vacuous).
	badCmd := exec.Command("git", "-C", nonGitDir, "rev-parse", "--is-inside-work-tree")
	badOut, badErr := badCmd.CombinedOutput()
	if badErr == nil || !strings.Contains(string(badOut), "ni ceci ni aucun") {
		t.Fatalf("expected shim to reject unpinned git call with French stderr, got err=%v out=%q", badErr, string(badOut))
	}
}
