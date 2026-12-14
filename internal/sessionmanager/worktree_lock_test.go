package sessionmanager

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"

	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
)

// TestConcurrentSessionAndWorkspaceWorktreeLock verifies that chat-session git worktree
// add/remove calls in sessionmanager share workspace.WithRepoWorktreeLock with
// workspace.GitWorktreeStore so concurrent worktree operations on the same repo never race
// on git's .git/worktrees/*/commondir enumeration.
func TestConcurrentSessionAndWorkspaceWorktreeLock(t *testing.T) {
	tmp := t.TempDir()
	repoDir := filepath.Join(tmp, "shared-repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("shared\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repoDir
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
	runGit("init", "-q")
	runGit("add", ".")
	runGit("commit", "-q", "-m", "init")

	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	mgr, err := New(cfg, ds, nil)
	if err != nil {
		t.Fatalf("sessionmanager.New: %v", err)
	}
	t.Cleanup(mgr.Close)

	wsStore := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		RootDir:                 filepath.Join(tmp, "ws-worktrees"),
		PrivateStoreDir:         filepath.Join(tmp, "ws-private"),
		AllowUnfencedForTesting: true,
	})
	t.Cleanup(func() { _ = wsStore.Close(context.Background()) })

	const workers = 8
	errCh := make(chan error, workers*2)
	var wg sync.WaitGroup

	// Concurrent sessionmanager worktree add + pruneCleanWorktree workers.
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			sessID := fmt.Sprintf("sess-wt-%d", idx)
			wtDir, _, cerr := mgr.createGitWorktree(repoDir, sessID)
			if cerr != nil {
				errCh <- fmt.Errorf("createGitWorktree(%s): %w", sessID, cerr)
				return
			}
			pruneCleanWorktree(wtDir)
			if _, serr := os.Stat(wtDir); !os.IsNotExist(serr) {
				errCh <- fmt.Errorf("expected pruned worktree %s to be removed, stat err=%v", wtDir, serr)
			}
		}(i)
	}

	// Concurrent GitWorktreeStore Materialize + Cleanup workers on the exact same repo.
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			wsID := fmt.Sprintf("ws-conc-%d", idx)
			mh, merr := wsStore.Materialize(context.Background(), workspace.MaterializeReq{
				WorkspaceID: wsID,
				RepoPath:    repoDir,
				Policy:      workspace.PathPolicy{RWPaths: []string{"**"}},
			})
			if merr != nil {
				errCh <- fmt.Errorf("Materialize(%s): %w", wsID, merr)
				return
			}
			if cerr := wsStore.Cleanup(context.Background(), mh.WorkspaceID); cerr != nil {
				errCh <- fmt.Errorf("Cleanup(%s): %w", wsID, cerr)
			}
		}(i)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Errorf("concurrent worktree error: %v", err)
	}
}
