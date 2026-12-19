package orchestrator

import (
	"context"
	"errors"
	"testing"
)

// A cancelled or expired context kills the git subprocess; that is an execution
// failure, not evidence the directory is not a repository, and must not be
// reported as ErrGitRepoRequired (which callers treat as permanent).
func TestValidateGitRepoContextErrorIsNotMisreportedAsNotARepo(t *testing.T) {
	repo := initReviewGitRepo(t)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := validateGitRepo(ctx, repo)
	if err == nil {
		t.Fatal("validateGitRepo with cancelled ctx: want error, got nil")
	}
	if errors.Is(err, ErrGitRepoRequired) {
		t.Fatalf("cancelled ctx misreported as ErrGitRepoRequired: %v", err)
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("want context.Canceled in chain, got %v", err)
	}
}

func TestValidateGitRepoGitUnavailableIsNotMisreportedAsNotARepo(t *testing.T) {
	repo := initReviewGitRepo(t)
	t.Setenv("PATH", t.TempDir())
	err := validateGitRepo(context.Background(), repo)
	if err == nil {
		t.Fatal("want error when git cannot be executed")
	}
	if errors.Is(err, ErrGitRepoRequired) {
		t.Fatalf("exec failure misreported as ErrGitRepoRequired: %v", err)
	}
}

func TestValidateGitRepoNonRepoStillRequiresRepo(t *testing.T) {
	if err := validateGitRepo(context.Background(), t.TempDir()); !errors.Is(err, ErrGitRepoRequired) {
		t.Fatalf("non-git dir: want ErrGitRepoRequired, got %v", err)
	}
}
