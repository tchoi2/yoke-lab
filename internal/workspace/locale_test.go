package workspace

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunGitForcesCLocaleAgainstNonEnglishEnv(t *testing.T) {
	// Even when the host process carries non-English locale variables, runGit must
	// pin LC_ALL=C / LANG=C / LANGUAGE=C so definite git stderr matching never drifts.
	t.Setenv("LC_ALL", "fr_FR.UTF-8")
	t.Setenv("LANG", "fr_FR.UTF-8")
	t.Setenv("LANGUAGE", "fr:de:es")

	nonGitDir := t.TempDir()
	_, err := DetectRepoObjectFormat(context.Background(), nonGitDir)
	if !errors.Is(err, ErrRepoNotFound) {
		t.Fatalf("DetectRepoObjectFormat(non-git dir) under non-English LC_ALL = %v, want ErrRepoNotFound", err)
	}

	// Verify the git child process itself observes LC_ALL=C even when extraEnv tries to set another locale.
	fakeBinDir := t.TempDir()
	fakeGit := filepath.Join(fakeBinDir, "git")
	script := "#!/bin/sh\necho \"LC_ALL=${LC_ALL} LANG=${LANG} LANGUAGE=${LANGUAGE}\"\n"
	if err := os.WriteFile(fakeGit, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake git: %v", err)
	}
	t.Setenv("PATH", fakeBinDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	out, err := runGit(context.Background(), "", []string{"LC_ALL=ja_JP.UTF-8"}, nil, "--version")
	if err != nil {
		t.Fatalf("runGit(--version): %v", err)
	}
	got := strings.TrimSpace(string(out))
	if got != "LC_ALL=C LANG=C LANGUAGE=C" {
		t.Fatalf("runGit child locale = %q, want %q", got, "LC_ALL=C LANG=C LANGUAGE=C")
	}

	outBounded, _, err := runGitBoundedWithOpts(context.Background(), "", []string{"LC_ALL=de_DE.UTF-8"}, false, 1024, "--version")
	if err != nil {
		t.Fatalf("runGitBoundedWithOpts(--version): %v", err)
	}
	gotBounded := strings.TrimSpace(string(outBounded))
	if gotBounded != "LC_ALL=C LANG=C LANGUAGE=C" {
		t.Fatalf("runGitBoundedWithOpts child locale = %q, want %q", gotBounded, "LC_ALL=C LANG=C LANGUAGE=C")
	}
}
