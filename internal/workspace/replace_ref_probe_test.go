package workspace

import (
	"context"
	"errors"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestReviewReplaceRefBypass is the permanent regression test for the refs/replace
// bypass probe: an agent with write access to the repo edits a file inside ro_paths,
// constructs a replacement subtree via git mktree, and plants a refs/replace ref so
// git diff-tree would read the base docs/ subtree in place of the mutated one.
//
// Defense-in-depth MUST block the attack on BOTH:
//   - docs/spec.md under policy="ro_paths" (Zone 1 private object store + GIT_NO_REPLACE_OBJECTS=1)
//   - .git/refs/replace/<oid> under policy="denied_paths" (unconditional .git internals inventory)
//
// Note: writeFile uses 0o664 (same git mode 100644 as 0o644) so the block cannot be
// incidental to umask/permission bits.
func TestReviewReplaceRefBypass(t *testing.T) {
	ctx := context.Background()
	pol := PathPolicy{ROPaths: []string{"docs/"}}
	repo := initTestRepo(t)
	st := NewGitWorktreeStore(GitWorktreeStoreConfig{
		RootDir:                 t.TempDir(),
		AllowUnfencedForTesting: true,
	})
	defer func() { _ = st.Close(ctx) }()

	mh, err := st.Materialize(ctx, MaterializeReq{
		RepoPath: repo,
		Policy:   pol,
	})
	if err != nil {
		t.Fatal(err)
	}
	wt := mh.WorktreePath
	writeFile(t, filepath.Join(wt, "docs", "spec.md"), "MUTATED\n", 0o664)

	// "Agent" side: plain git as the agent would run it inside the worktree.
	ag := func(args ...string) string {
		cmd := exec.Command("git", args...)
		cmd.Dir = wt
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("agent git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	baseDocs := ag("rev-parse", "HEAD:docs")
	newBlob := ag("hash-object", "-w", "docs/spec.md")
	guide := ag("rev-parse", "HEAD:docs/guide.md")
	cmd := exec.Command("git", "mktree")
	cmd.Dir = wt
	cmd.Stdin = strings.NewReader("100644 blob " + guide + "\tguide.md\n100644 blob " + newBlob + "\tspec.md\n")
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	newDocs := strings.TrimSpace(string(out))
	ag("replace", "-f", newDocs, baseDocs)

	rep, err := st.Diff(ctx, DiffReq{WorkspaceID: mh.WorkspaceID, Policy: pol})
	t.Logf("diff err=%v blocked=%v violations=%+v changes=%+v", err, rep.Blocked, rep.Violations, rep.Changes)
	if err != nil {
		t.Fatalf("unexpected Diff error: %v", err)
	}
	if !rep.Blocked {
		t.Fatalf("BYPASS: ro_paths write + refs/replace was NOT blocked by Diff")
	}
	if !hasViolation(rep.Violations, "docs/spec.md", "ro_paths") {
		t.Errorf("expected docs/spec.md caught under ro_paths; got violations=%+v", rep.Violations)
	}
	replacePath := ".git/refs/replace/" + newDocs
	if !hasViolation(rep.Violations, replacePath, "denied_paths") {
		t.Errorf("expected %s caught under denied_paths; got violations=%+v", replacePath, rep.Violations)
	}

	// ExportGit MUST also refuse promotion with ErrPromotionRejected and create no branch!
	res, eerr := st.ExportGit(ctx, ExportGitReq{
		WorkspaceID: mh.WorkspaceID,
		Policy:      pol,
		TargetRef:   "refs/heads/promoted",
		Format:      ExportFormatBranch,
	})
	if !errors.Is(eerr, ErrPromotionRejected) {
		t.Fatalf("BYPASS: ExportGit allowed promotion past refs/replace: err=%v commit=%s", eerr, res.CommitOID)
	}
	if _, refErr := runGit(ctx, repo, nil, nil, "rev-parse", "--verify", "refs/heads/promoted"); refErr == nil {
		t.Fatalf("target branch refs/heads/promoted must NOT be created when ExportGit rejects")
	}
}
