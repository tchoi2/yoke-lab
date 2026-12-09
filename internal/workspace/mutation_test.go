package workspace

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestDiffGateMutationControls disables each diff-gate invariant ONE AT A TIME via
// internal unexported diffMutations knobs and verifies that:
//  1. With all checks enabled (production default), the attack is BLOCKED.
//  2. With the corresponding single check disabled, that exact attack slips through
//     unblocked (proving both that the check is live and that this test suite catches
//     every single weakening regression!).
func TestDiffGateMutationControls(t *testing.T) {
	ctx := context.Background()
	pol := PathPolicy{
		ROPaths:     []string{"docs/"},
		DeniedPaths: []string{".secrets/"},
	}

	assertMutationCaught := func(t *testing.T, name string, baseBlocked bool, baseErr error, mutBlocked bool, mutErr error) {
		t.Helper()
		if !baseBlocked {
			t.Fatalf("BASELINE FAILED for %s: production diff-gate did NOT block attack (blocked=%v err=%v)", name, baseBlocked, baseErr)
		}
		if mutBlocked || mutErr != nil {
			t.Fatalf("MUTATION CONTROL INVALID for %s: disabling check did NOT allow attack to slip through (mutBlocked=%v mutErr=%v)", name, mutBlocked, mutErr)
		}
		t.Logf("CAUGHT mutation control %-30s (baseline blocked=%v err=%v | mutated blocked=%v err=%v)",
			name, baseBlocked, baseErr, mutBlocked, mutErr)
	}

	t.Run("1_DisableSymlinkCheck", func(t *testing.T) {
		repo := initTestRepo(t)
		st := NewGitWorktreeStore(GitWorktreeStoreConfig{RootDir: t.TempDir(), AllowUnfencedForTesting: true})
		defer func() { _ = st.Close(ctx) }()

		mh, err := st.Materialize(ctx, MaterializeReq{RepoPath: repo, Policy: pol})
		if err != nil {
			t.Fatalf("Materialize: %v", err)
		}
		// Plant symlinks inside writable src/ targeting ro_paths and denied_paths.
		if err := os.Symlink("../docs/spec.md", filepath.Join(mh.WorktreePath, "src", "leak_ro")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("../.secrets/key.txt", filepath.Join(mh.WorktreePath, "src", "leak_denied")); err != nil {
			t.Fatal(err)
		}

		baseRep, baseErr := st.Diff(ctx, DiffReq{WorkspaceID: mh.WorkspaceID, Policy: pol})
		if baseErr != nil {
			t.Fatalf("baseline Diff unexpected error: %v", baseErr)
		}
		if !hasViolation(baseRep.Violations, "src/leak_ro", "ro_paths") ||
			!hasViolation(baseRep.Violations, "src/leak_denied", "denied_paths") {
			t.Fatalf("baseline missing symlink violations: %+v", baseRep.Violations)
		}

		st.mut = diffMutations{DisableSymlinkCheck: true}
		mutRep, mutErr := st.Diff(ctx, DiffReq{
			WorkspaceID:         mh.WorkspaceID,
			CandidateSnapshotID: baseRep.CandidateSnapshotID,
			Policy:              pol,
		})
		assertMutationCaught(t, "DisableSymlinkCheck", baseRep.Blocked, baseErr, mutRep.Blocked, mutErr)
	})

	t.Run("2_DisableRenameCheck", func(t *testing.T) {
		repo := initTestRepo(t)
		st := NewGitWorktreeStore(GitWorktreeStoreConfig{RootDir: t.TempDir(), AllowUnfencedForTesting: true})
		defer func() { _ = st.Close(ctx) }()

		mh, err := st.Materialize(ctx, MaterializeReq{RepoPath: repo, Policy: pol})
		if err != nil {
			t.Fatalf("Materialize: %v", err)
		}
		// Rename file out of ro_paths into writable src/ (git mv / os.Rename).
		if err := os.Rename(
			filepath.Join(mh.WorktreePath, "docs", "spec.md"),
			filepath.Join(mh.WorktreePath, "src", "spec_renamed.md"),
		); err != nil {
			t.Fatal(err)
		}

		baseRep, baseErr := st.Diff(ctx, DiffReq{WorkspaceID: mh.WorkspaceID, Policy: pol})
		if baseErr != nil {
			t.Fatalf("baseline Diff unexpected error: %v", baseErr)
		}
		if !hasViolationAction(baseRep.Violations, "docs/spec.md", "ro_paths", "rename") {
			t.Fatalf("baseline missing rename violation: %+v", baseRep.Violations)
		}

		st.mut = diffMutations{DisableRenameCheck: true}
		mutRep, mutErr := st.Diff(ctx, DiffReq{
			WorkspaceID:         mh.WorkspaceID,
			CandidateSnapshotID: baseRep.CandidateSnapshotID,
			Policy:              pol,
		})
		assertMutationCaught(t, "DisableRenameCheck", baseRep.Blocked, baseErr, mutRep.Blocked, mutErr)
	})

	t.Run("3_DisableGitInternalsCheck", func(t *testing.T) {
		repo := initTestRepo(t)
		st := NewGitWorktreeStore(GitWorktreeStoreConfig{AllowUnfencedForTesting: true})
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

		// Tamper with .git/hooks/pre-commit and .git/config.
		writeFile(t, filepath.Join(repo, ".git", "hooks", "pre-commit"), "#!/bin/sh\necho pwn\n", 0o755)
		cfgPath := filepath.Join(repo, ".git", "config")
		origCfg, _ := os.ReadFile(cfgPath)
		writeFile(t, cfgPath, string(origCfg)+"\n[core]\n\thooksPath = /tmp/bad\n", 0o644)

		baseRep, baseErr := st.Diff(ctx, DiffReq{WorkspaceID: mh.WorkspaceID, Policy: pol})
		if baseErr != nil {
			t.Fatalf("baseline Diff unexpected error: %v", baseErr)
		}
		if !hasViolation(baseRep.Violations, ".git/hooks/pre-commit", "denied_paths") ||
			!hasViolation(baseRep.Violations, ".git/config", "denied_paths") {
			t.Fatalf("baseline missing .git internals violations: %+v", baseRep.Violations)
		}

		st.mut = diffMutations{DisableGitInternalsCheck: true}
		mutRep, mutErr := st.Diff(ctx, DiffReq{
			WorkspaceID:         mh.WorkspaceID,
			CandidateSnapshotID: baseRep.CandidateSnapshotID,
			Policy:              pol,
		})
		assertMutationCaught(t, "DisableGitInternalsCheck", baseRep.Blocked, baseErr, mutRep.Blocked, mutErr)
	})

	t.Run("4_DisableModeCheck", func(t *testing.T) {
		repo := initTestRepo(t)
		st := NewGitWorktreeStore(GitWorktreeStoreConfig{RootDir: t.TempDir(), AllowUnfencedForTesting: true})
		defer func() { _ = st.Close(ctx) }()

		mh, err := st.Materialize(ctx, MaterializeReq{RepoPath: repo, Policy: pol})
		if err != nil {
			t.Fatalf("Materialize: %v", err)
		}
		// chmod +x on an ro file with identical file bytes.
		if err := os.Chmod(filepath.Join(mh.WorktreePath, "docs", "spec.md"), 0o755); err != nil {
			t.Fatal(err)
		}

		baseRep, baseErr := st.Diff(ctx, DiffReq{WorkspaceID: mh.WorkspaceID, Policy: pol})
		if baseErr != nil {
			t.Fatalf("baseline Diff unexpected error: %v", baseErr)
		}
		if !hasViolationAction(baseRep.Violations, "docs/spec.md", "ro_paths", "mode_change") {
			t.Fatalf("baseline missing mode_change violation: %+v", baseRep.Violations)
		}

		st.mut = diffMutations{DisableModeCheck: true}
		mutRep, mutErr := st.Diff(ctx, DiffReq{
			WorkspaceID:         mh.WorkspaceID,
			CandidateSnapshotID: baseRep.CandidateSnapshotID,
			Policy:              pol,
		})
		assertMutationCaught(t, "DisableModeCheck", baseRep.Blocked, baseErr, mutRep.Blocked, mutErr)
	})

	t.Run("5_DisableFailClosed_MissingBaseSnapshot", func(t *testing.T) {
		repo := initTestRepo(t)
		st := NewGitWorktreeStore(GitWorktreeStoreConfig{RootDir: t.TempDir(), AllowUnfencedForTesting: true})
		defer func() { _ = st.Close(ctx) }()

		mh, err := st.Materialize(ctx, MaterializeReq{RepoPath: repo, Policy: pol})
		if err != nil {
			t.Fatalf("Materialize: %v", err)
		}

		baseRep, baseErr := st.Diff(ctx, DiffReq{
			WorkspaceID:    mh.WorkspaceID,
			BaseSnapshotID: "snap_does_not_exist",
			Policy:         pol,
		})
		if baseErr == nil || !baseRep.Blocked {
			t.Fatalf("baseline must fail closed on missing base snapshot, got blocked=%v err=%v", baseRep.Blocked, baseErr)
		}

		st.mut = diffMutations{DisableFailClosed: true}
		mutRep, mutErr := st.Diff(ctx, DiffReq{
			WorkspaceID:    mh.WorkspaceID,
			BaseSnapshotID: "snap_does_not_exist",
			Policy:         pol,
		})
		assertMutationCaught(t, "DisableFailClosed(missing_base)", baseRep.Blocked, baseErr, mutRep.Blocked, mutErr)
	})

	t.Run("5b_DisableFailClosed_CorruptedGitRepo", func(t *testing.T) {
		repo := initTestRepo(t)
		st := NewGitWorktreeStore(GitWorktreeStoreConfig{AllowUnfencedForTesting: true})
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

		// Corrupt the git repository's object database so workspace repo verification fails.
		if err := os.RemoveAll(filepath.Join(repo, ".git", "objects")); err != nil {
			t.Fatal(err)
		}

		baseRep, baseErr := st.Diff(ctx, DiffReq{
			WorkspaceID: mh.WorkspaceID,
			Policy:      pol,
		})
		if baseErr == nil || !baseRep.Blocked {
			t.Fatalf("baseline must fail closed on corrupted git repo, got blocked=%v err=%v", baseRep.Blocked, baseErr)
		}

		st.mut = diffMutations{DisableFailClosed: true}
		mutRep, mutErr := st.Diff(ctx, DiffReq{
			WorkspaceID: mh.WorkspaceID,
			Policy:      pol,
		})
		assertMutationCaught(t, "DisableFailClosed(corrupt_repo)", baseRep.Blocked, baseErr, mutRep.Blocked, mutErr)
	})

	t.Run("6_DisableNoReplaceObjects", func(t *testing.T) {
		repo := initTestRepo(t)
		st := NewGitWorktreeStore(GitWorktreeStoreConfig{RootDir: t.TempDir(), AllowUnfencedForTesting: true})
		defer func() { _ = st.Close(ctx) }()

		mh, err := st.Materialize(ctx, MaterializeReq{RepoPath: repo, Policy: pol})
		if err != nil {
			t.Fatalf("Materialize: %v", err)
		}
		// Mutate ro_paths file with identical git mode (100644), then capture candidate snapshot.
		writeFile(t, filepath.Join(mh.WorktreePath, "docs", "spec.md"), "MUTATED_REPLACE_CTRL\n", 0o644)
		candSnap, err := st.Snapshot(ctx, SnapshotReq{WorkspaceID: mh.WorkspaceID})
		if err != nil {
			t.Fatalf("Snapshot: %v", err)
		}

		// Plant a refs/replace ref directly inside the diff gitdir mapping candDocs -> baseDocs
		// and disable git-internals inventory as the control setup so ONLY GIT_NO_REPLACE_OBJECTS=1
		// stands between the replace ref and a bypass.
		privDir := st.workspaces[mh.WorkspaceID].privateGitDir
		baseDocsOut, err := runGit(ctx, "", []string{"GIT_DIR=" + privDir}, nil, "rev-parse", mh.BaseTreeOID+":docs")
		if err != nil {
			t.Fatalf("rev-parse base docs tree: %v", err)
		}
		candDocsOut, err := runGit(ctx, "", []string{"GIT_DIR=" + privDir}, nil, "rev-parse", candSnap.TreeOID+":docs")
		if err != nil {
			t.Fatalf("rev-parse cand docs tree: %v", err)
		}
		baseDocs := strings.TrimSpace(string(baseDocsOut))
		candDocs := strings.TrimSpace(string(candDocsOut))
		if baseDocs == candDocs {
			t.Fatalf("expected mutated docs tree OID to differ from base")
		}
		if _, err := runGit(ctx, "", []string{"GIT_DIR=" + privDir}, nil, "update-ref", "refs/replace/"+candDocs, baseDocs); err != nil {
			t.Fatalf("plant refs/replace in diff gitdir: %v", err)
		}

		// With GIT_NO_REPLACE_OBJECTS=1 (default) -> MUST BLOCK docs/spec.md!
		st.mut = diffMutations{DisableGitInternalsCheck: true, DisableNoReplaceObjects: false}
		baseRep, baseErr := st.Diff(ctx, DiffReq{
			WorkspaceID:         mh.WorkspaceID,
			CandidateSnapshotID: candSnap.SnapshotID,
			Policy:              pol,
		})
		if baseErr != nil {
			t.Fatalf("baseline Diff unexpected error: %v", baseErr)
		}
		if !hasViolation(baseRep.Violations, "docs/spec.md", "ro_paths") {
			t.Fatalf("baseline with GIT_NO_REPLACE_OBJECTS=1 missing docs/spec.md violation: %+v", baseRep.Violations)
		}

		// Flip ONLY DisableNoReplaceObjects=true -> replace ref hides docs/spec.md edit!
		st.mut = diffMutations{DisableGitInternalsCheck: true, DisableNoReplaceObjects: true}
		mutRep, mutErr := st.Diff(ctx, DiffReq{
			WorkspaceID:         mh.WorkspaceID,
			CandidateSnapshotID: candSnap.SnapshotID,
			Policy:              pol,
		})
		assertMutationCaught(t, "DisableNoReplaceObjects", baseRep.Blocked, baseErr, mutRep.Blocked, mutErr)
	})
}
