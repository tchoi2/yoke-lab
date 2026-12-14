package workspace

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestGitWorktreeStoreRewindRoundTripAndPreservesIgnoredAndGit(t *testing.T) {
	ctx := context.Background()
	repo := initTestRepo(t)

	st := NewGitWorktreeStore(GitWorktreeStoreConfig{
		RootDir:                   t.TempDir(),
		PrivateStoreDir:           t.TempDir(),
		AllowUnfencedForTesting:   true,
		DefaultIgnoreInternalDirs: []string{".yoke"},
	})
	defer func() { _ = st.Close(ctx) }()

	mh, err := st.Materialize(ctx, MaterializeReq{
		WorkspaceID:    "ws_rewind_rt",
		RepoPath:       repo,
		WorktreePath:   repo,
		AttachExisting: true,
		Policy:         PathPolicy{RWPaths: []string{"**"}},
	})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}

	// Create an ignored internal dir file that must survive rewind untouched.
	yokeDir := filepath.Join(repo, ".yoke")
	if err := os.MkdirAll(yokeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(yokeDir, "state.txt"), []byte("keep-me\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Turn 1 state: write a.txt, executable script, and relative symlink.
	if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("turn-1-content\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "run.sh"), []byte("#!/bin/sh\necho v1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("a.txt", filepath.Join(repo, "link.txt")); err != nil {
		t.Fatal(err)
	}
	snap1, err := st.Snapshot(ctx, SnapshotReq{WorkspaceID: mh.WorkspaceID})
	if err != nil {
		t.Fatalf("Snapshot 1: %v", err)
	}
	if err := st.VerifySnapshot(ctx, mh.WorkspaceID, snap1.SnapshotID); err != nil {
		t.Fatalf("VerifySnapshot 1: %v", err)
	}

	// Turn 2 state: edit a.txt, delete run.sh, add b.txt.
	if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("turn-2-content\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(repo, "run.sh")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "b.txt"), []byte("only-in-turn-2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	snap2, err := st.Snapshot(ctx, SnapshotReq{WorkspaceID: mh.WorkspaceID})
	if err != nil {
		t.Fatalf("Snapshot 2: %v", err)
	}

	// Rewind to snap1.
	got1, err := st.Rewind(ctx, RewindReq{WorkspaceID: mh.WorkspaceID, CheckpointID: snap1.SnapshotID})
	if err != nil {
		t.Fatalf("Rewind to snap1: %v", err)
	}
	if got1.SnapshotID != snap1.SnapshotID {
		t.Fatalf("Rewind returned %q, want %q", got1.SnapshotID, snap1.SnapshotID)
	}
	if raw, err := os.ReadFile(filepath.Join(repo, "a.txt")); err != nil || string(raw) != "turn-1-content\n" {
		t.Fatalf("a.txt after rewind = %q (%v), want turn-1-content", string(raw), err)
	}
	if _, err := os.Stat(filepath.Join(repo, "b.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("b.txt should be deleted after rewind to snap1, stat err=%v", err)
	}
	if info, err := os.Stat(filepath.Join(repo, "run.sh")); err != nil || info.Mode()&0o111 == 0 {
		t.Fatalf("run.sh should be restored executable after rewind, err=%v mode=%v", err, info)
	}
	if tgt, err := os.Readlink(filepath.Join(repo, "link.txt")); err != nil || tgt != "a.txt" {
		t.Fatalf("link.txt after rewind = %q (%v), want a.txt", tgt, err)
	}
	if raw, err := os.ReadFile(filepath.Join(yokeDir, "state.txt")); err != nil || string(raw) != "keep-me\n" {
		t.Fatalf(".yoke/state.txt should be preserved across rewind: %q (%v)", string(raw), err)
	}
	if _, err := os.Stat(filepath.Join(repo, ".git")); err != nil {
		t.Fatalf(".git must be preserved across rewind: %v", err)
	}

	// Undo back to snap2.
	if _, err := st.Rewind(ctx, RewindReq{WorkspaceID: mh.WorkspaceID, CheckpointID: snap2.SnapshotID}); err != nil {
		t.Fatalf("Rewind back to snap2: %v", err)
	}
	if raw, err := os.ReadFile(filepath.Join(repo, "a.txt")); err != nil || string(raw) != "turn-2-content\n" {
		t.Fatalf("a.txt after undo = %q (%v), want turn-2-content", string(raw), err)
	}
	if raw, err := os.ReadFile(filepath.Join(repo, "b.txt")); err != nil || string(raw) != "only-in-turn-2\n" {
		t.Fatalf("b.txt after undo = %q (%v), want only-in-turn-2", string(raw), err)
	}
}

func TestGitWorktreeStoreRewindEnforcesFence(t *testing.T) {
	ctx := context.Background()
	repo := initTestRepo(t)
	validFence := LeaseFence{SessionKey: "sk-1", HolderID: "h-1", FenceToken: 5}
	st := NewGitWorktreeStore(GitWorktreeStoreConfig{
		RootDir:         t.TempDir(),
		PrivateStoreDir: t.TempDir(),
		FenceValidator: FenceValidatorFunc(func(_ context.Context, got LeaseFence) error {
			if got != validFence {
				return ErrStaleFence
			}
			return nil
		}),
	})
	defer func() { _ = st.Close(ctx) }()

	mh, err := st.Materialize(ctx, MaterializeReq{
		WorkspaceID:    "ws_rewind_fence",
		RepoPath:       repo,
		WorktreePath:   repo,
		AttachExisting: true,
		Policy:         PathPolicy{RWPaths: []string{"**"}},
		Fence:          validFence,
	})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}
	if _, err := st.Rewind(ctx, RewindReq{
		WorkspaceID:  mh.WorkspaceID,
		CheckpointID: mh.BaseSnapshotID,
		Fence:        LeaseFence{SessionKey: "sk-1", HolderID: "h-1", FenceToken: 4},
	}); !errors.Is(err, ErrStaleFence) {
		t.Fatalf("Rewind with stale fence: want ErrStaleFence, got %v", err)
	}
}

// TestGitWorktreeStoreRewindFailureLeavesCheckoutIntactAndMutantControl verifies S3 + N1:
//   - Normal code (mutant=false): an injected materialize failure leaves the user's live
//     checkout 100% intact (original files untouched), and backslash-named files are never
//     deleted during rewind cleanup (N1).
//   - Mutant control (mutant=true, wipes checkout before materializing): the same injected
//     failure wipes the live checkout, proving the S3 test catches the regression.
func TestGitWorktreeStoreRewindFailureLeavesCheckoutIntactAndMutantControl(t *testing.T) {
	ctx := context.Background()

	runCase := func(t *testing.T, mutant bool) bool {
		t.Helper()
		repo := initTestRepo(t)
		st := NewGitWorktreeStore(GitWorktreeStoreConfig{
			RootDir:                 t.TempDir(),
			PrivateStoreDir:         t.TempDir(),
			AllowUnfencedForTesting: true,
		})
		defer func() { _ = st.Close(ctx) }()

		mh, err := st.Materialize(ctx, MaterializeReq{
			WorkspaceID:    "ws_s3_mutant",
			RepoPath:       repo,
			WorktreePath:   repo,
			AttachExisting: true,
			Policy:         PathPolicy{RWPaths: []string{"**"}},
		})
		if err != nil {
			t.Fatalf("Materialize: %v", err)
		}

		if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("turn-1-safe\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		snap1, err := st.Snapshot(ctx, SnapshotReq{WorkspaceID: mh.WorkspaceID})
		if err != nil {
			t.Fatalf("Snapshot 1: %v", err)
		}

		// Turn 2 modifies a.txt and adds b.txt + sub/c.txt + a backslash file (N1).
		if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("turn-2-precious\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, "b.txt"), []byte("turn-2-extra\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(repo, "sub"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, "sub", "c.txt"), []byte("nested-precious\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		bsFile := filepath.Join(repo, `keep\backslash.txt`)
		if err := os.WriteFile(bsFile, []byte("keep-backslash\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		snap2, err := st.Snapshot(ctx, SnapshotReq{WorkspaceID: mh.WorkspaceID})
		if err != nil {
			t.Fatalf("Snapshot 2: %v", err)
		}

		// Inject materialize failure during Rewind to snap1.
		st.setRewindTestHooks(&rewindTestHooks{
			failMaterialize: func(_ string) error {
				return errors.New("injected disk full during materialize")
			},
			mutantWipeBeforeMat: mutant,
		})
		_, rerr := st.Rewind(ctx, RewindReq{
			WorkspaceID:        mh.WorkspaceID,
			CheckpointID:       snap1.SnapshotID,
			RollbackSnapshotID: snap2.SnapshotID,
		})
		if rerr == nil {
			t.Fatalf("expected injected materialize failure")
		}

		// Check whether the user's original checkout survived intact.
		rawA, errA := os.ReadFile(filepath.Join(repo, "a.txt"))
		rawB, errB := os.ReadFile(filepath.Join(repo, "b.txt"))
		rawC, errC := os.ReadFile(filepath.Join(repo, "sub", "c.txt"))
		rawBS, errBS := os.ReadFile(bsFile)
		intact := errA == nil && string(rawA) == "turn-2-precious\n" &&
			errB == nil && string(rawB) == "turn-2-extra\n" &&
			errC == nil && string(rawC) == "nested-precious\n" &&
			errBS == nil && string(rawBS) == "keep-backslash\n"

		// Also verify N1 on a normal successful rewind: backslash-named file is NOT deleted!
		if !mutant {
			st.setRewindTestHooks(nil)
			if _, err := st.Rewind(ctx, RewindReq{
				WorkspaceID:  mh.WorkspaceID,
				CheckpointID: snap1.SnapshotID,
			}); err != nil {
				t.Fatalf("normal Rewind to snap1: %v", err)
			}
			if got, err := os.ReadFile(bsFile); err != nil || string(got) != "keep-backslash\n" {
				t.Fatalf("N1: backslash file should not be wiped during rewind: got=%q err=%v", string(got), err)
			}
		}
		return intact
	}

	if !runCase(t, false) {
		t.Fatalf("S3 FAILURE: normal local rewind with injected materialize failure did NOT leave original checkout intact")
	}
	if runCase(t, true) {
		t.Fatalf("S3 MUTANT FAILURE: mutant (wipe before materialize) was NOT caught — checkout unexpectedly intact")
	}
}

// snapshotCheckoutTree captures every non-`.git` regular file, symlink, and mode in root
// for strict byte-for-byte identity checks across failed rewind attempts.
func snapshotCheckoutTree(t *testing.T, root string) map[string]string {
	t.Helper()
	out := make(map[string]string)
	err := filepath.WalkDir(root, func(full string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if full == root {
			return nil
		}
		relFS, err := filepath.Rel(root, full)
		if err != nil {
			return err
		}
		rel := filepath.ToSlash(relFS)
		if rel == ".git" || IsGitInternalPath(rel) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		info, err := os.Lstat(full)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			tgt, err := os.Readlink(full)
			if err != nil {
				return err
			}
			out[rel] = "symlink:" + tgt
			return nil
		}
		raw, err := os.ReadFile(full)
		if err != nil {
			return err
		}
		out[rel] = "file:" + info.Mode().Perm().String() + ":" + string(raw)
		return nil
	})
	if err != nil {
		t.Fatalf("snapshotCheckoutTree(%s): %v", root, err)
	}
	return out
}

func assertCheckoutByteIdentical(t *testing.T, phase string, failAt int, want, got map[string]string) bool {
	t.Helper()
	if len(want) != len(got) {
		return false
	}
	for k, v := range want {
		if got[k] != v {
			return false
		}
	}
	return true
}

// TestBARewindRenameFailureLeavesCheckoutByteIdenticalAndMutantControl verifies BA:
// Injecting a rename failure (EXDEV) at file k in {0, 1, mid, last} during BOTH the backup
// move AND the swap move MUST leave the user's real checkout 100% byte-identical with zero
// leftover `.yoke-rewind-*` directories. Mutant control (mutantCleanOnBackupErr=true) proves
// this test catches the exact regression where cleanWorktreeForRewind wiped untouched files.
func TestBARewindRenameFailureLeavesCheckoutByteIdenticalAndMutantControl(t *testing.T) {
	ctx := context.Background()

	runPhase := func(t *testing.T, phase string, failAt int, mutant bool) bool {
		t.Helper()
		repo := initTestRepo(t)
		st := NewGitWorktreeStore(GitWorktreeStoreConfig{
			RootDir:                   t.TempDir(),
			PrivateStoreDir:           t.TempDir(),
			AllowUnfencedForTesting:   true,
			DefaultIgnoreInternalDirs: []string{".yoke"},
		})
		defer func() { _ = st.Close(ctx) }()

		mh, err := st.Materialize(ctx, MaterializeReq{
			WorkspaceID:    "ws_ba",
			RepoPath:       repo,
			WorktreePath:   repo,
			AttachExisting: true,
			Policy:         PathPolicy{RWPaths: []string{"**"}},
		})
		if err != nil {
			t.Fatalf("Materialize: %v", err)
		}

		// Turn 1: multiple files so swap also exercises 0, 1, mid, last!
		if err := os.MkdirAll(filepath.Join(repo, "dir1"), 0o755); err != nil {
			t.Fatal(err)
		}
		for rel, body := range map[string]string{
			"a.txt":      "v1-a\n",
			"b.txt":      "v1-b\n",
			"c.txt":      "v1-c\n",
			"dir1/d.txt": "v1-d\n",
			"e.txt":      "v1-e\n",
		} {
			if err := os.WriteFile(filepath.Join(repo, rel), []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		snap1, err := st.Snapshot(ctx, SnapshotReq{WorkspaceID: mh.WorkspaceID})
		if err != nil {
			t.Fatalf("Snapshot 1: %v", err)
		}

		// Turn 2: precious modifications + nested files + executable + symlink + ignored dir + backslash file.
		if err := os.MkdirAll(filepath.Join(repo, ".yoke"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, ".yoke", "keep.txt"), []byte("internal\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(repo, "sub"), 0o755); err != nil {
			t.Fatal(err)
		}
		for rel, body := range map[string]string{
			"a.txt":      "precious-a\n",
			"b.txt":      "precious-b\n",
			"c.txt":      "precious-c\n",
			"sub/d.txt":  "precious-d\n",
			"sub/e.txt":  "precious-e\n",
			"unsnap.txt": "unsnapshotted-edit\n",
		} {
			if err := os.WriteFile(filepath.Join(repo, rel), []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(repo, "run.sh"), []byte("#!/bin/sh\necho precious\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("a.txt", filepath.Join(repo, "link.txt")); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, `keep\bs.txt`), []byte("keep-bs\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		snap2, err := st.Snapshot(ctx, SnapshotReq{WorkspaceID: mh.WorkspaceID})
		if err != nil {
			t.Fatalf("Snapshot 2: %v", err)
		}
		// Add an extra unsnapshotted edit after snap2 to prove rollback restores real disk bytes (not snap2).
		if err := os.WriteFile(filepath.Join(repo, "unsnap.txt"), []byte("newer-than-snap2\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		wantBefore := snapshotCheckoutTree(t, repo)

		// Compute effective fail index (supporting -1 meaning "last").
		var count int
		if phase == "backup" {
			_ = filepath.WalkDir(repo, func(full string, d fs.DirEntry, werr error) error {
				if werr != nil || full == repo {
					return werr
				}
				relFS, _ := filepath.Rel(repo, full)
				rel := filepath.ToSlash(relFS)
				if strings.Contains(rel, "\\") || rel == ".git" || IsGitInternalPath(rel) || shouldIgnoreInternalDir(rel, []string{".yoke"}) {
					if d.IsDir() {
						return filepath.SkipDir
					}
					return nil
				}
				if !d.IsDir() {
					count++
				}
				return nil
			})
		} else {
			// snap1 has README.md + .gitignore + .secrets/key.txt (from initTestRepo) + 5 turn1 files
			ents, verr := validateGitTreeFromGitDir(ctx, st.workspaces["ws_ba"].privateGitDir, snap1.TreeOID)
			if verr != nil {
				t.Fatalf("validateGitTreeFromGitDir: %v", verr)
			}
			count = len(ents)
		}
		idx := failAt
		if idx == -2 {
			idx = count / 2
		} else if idx == -1 {
			idx = count - 1
		}
		if idx < 0 || idx >= count {
			t.Fatalf("phase=%s invalid computed idx=%d for count=%d", phase, idx, count)
		}

		hooks := &rewindTestHooks{mutantCleanOnBackupErr: mutant}
		inject := func(i int, src, dst string) error {
			if i == idx {
				return &os.LinkError{Op: "rename", Old: src, New: dst, Err: syscall.EXDEV}
			}
			return nil
		}
		if phase == "backup" {
			hooks.failBackupRename = inject
		} else {
			hooks.failSwapRename = inject
		}
		st.setRewindTestHooks(hooks)

		_, rerr := st.Rewind(ctx, RewindReq{
			WorkspaceID:        mh.WorkspaceID,
			CheckpointID:       snap1.SnapshotID,
			RollbackSnapshotID: snap2.SnapshotID,
		})
		if rerr == nil {
			t.Fatalf("phase=%s failAt=%d (idx=%d): expected injected rename error", phase, failAt, idx)
		}

		gotAfter := snapshotCheckoutTree(t, repo)
		if !mutant {
			// Verify zero leftover .yoke-rewind-* dirs inside repo or parent.
			for _, dir := range []string{repo, filepath.Dir(repo)} {
				ents, _ := os.ReadDir(dir)
				for _, e := range ents {
					if strings.HasPrefix(e.Name(), rewindStageDirPrefix) || strings.HasPrefix(e.Name(), rewindBackupDirPrefix) {
						t.Fatalf("phase=%s failAt=%d: unexpected leftover temp dir %s in %s", phase, failAt, e.Name(), dir)
					}
				}
			}
		}
		return assertCheckoutByteIdentical(t, phase, idx, wantBefore, gotAfter)
	}

	// Normal mode: every k in {0, 1, mid (-2), last (-1)} during BOTH backup and swap MUST leave checkout byte-identical!
	for _, phase := range []string{"backup", "swap"} {
		for _, failAt := range []int{0, 1, -2, -1} {
			if !runPhase(t, phase, failAt, false) {
				t.Fatalf("BA FAILURE: phase=%s failAt=%d did NOT leave checkout byte-identical", phase, failAt)
			}
		}
	}
	// Mutant control: old cleanWorktreeForRewind on partial backup error MUST be caught!
	if runPhase(t, "backup", 0, true) || runPhase(t, "backup", 1, true) {
		t.Fatalf("BA MUTANT FAILURE: mutant wiping untouched checkout files on backup failure was NOT caught")
	}
}

// TestBARewindKeepsBackupDirWhenRestoreUnverifiedAndStartupRecovers verifies BA items 3 & 4:
//   - If rollback itself fails (unverified restore), `.yoke-rewind-backup-*` is KEPT on disk
//     inside the worktree and its exact path is named in the returned error.
//   - RecoverLeftoverRewindBackups restores missing files cleanly and removes the backup dir
//     once empty, while preserving colliding files without overwriting newer checkout files.
func TestBARewindKeepsBackupDirWhenRestoreUnverifiedAndStartupRecovers(t *testing.T) {
	ctx := context.Background()
	repo := initTestRepo(t)
	st := NewGitWorktreeStore(GitWorktreeStoreConfig{
		RootDir:                 t.TempDir(),
		PrivateStoreDir:         t.TempDir(),
		AllowUnfencedForTesting: true,
	})
	defer func() { _ = st.Close(ctx) }()

	mh, err := st.Materialize(ctx, MaterializeReq{
		WorkspaceID:    "ws_ba_keep",
		RepoPath:       repo,
		WorktreePath:   repo,
		AttachExisting: true,
		Policy:         PathPolicy{RWPaths: []string{"**"}},
	})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	snap1, err := st.Snapshot(ctx, SnapshotReq{WorkspaceID: mh.WorkspaceID})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("precious-v2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "b.txt"), []byte("precious-b\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Fail backup at index 2 AND fail restore at index 0 so restore is NOT verified.
	st.setRewindTestHooks(&rewindTestHooks{
		failBackupRename: func(i int, src, dst string) error {
			if i == 2 {
				return &os.LinkError{Op: "rename", Old: src, New: dst, Err: syscall.EXDEV}
			}
			return nil
		},
		failRestoreRename: func(i int, src, dst string) error {
			if i == 0 {
				return errors.New("injected restore rename failure")
			}
			return nil
		},
	})
	_, rerr := st.Rewind(ctx, RewindReq{
		WorkspaceID:  mh.WorkspaceID,
		CheckpointID: snap1.SnapshotID,
	})
	if rerr == nil {
		t.Fatalf("expected error on backup+restore failure")
	}

	// Find the kept backup dir inside repo and confirm its full path is named in rerr!
	var keptBackup string
	ents, _ := os.ReadDir(repo)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), rewindBackupDirPrefix) {
			keptBackup = filepath.Join(repo, e.Name())
		}
	}
	if keptBackup == "" {
		t.Fatalf("BA item 3 VIOLATION: expected .yoke-rewind-backup-* dir kept when restore unverified; err=%v", rerr)
	}
	if !strings.Contains(rerr.Error(), keptBackup) {
		t.Fatalf("BA item 3 VIOLATION: error must name backup dir %q, got: %v", keptBackup, rerr)
	}

	// Verify reserved temp dir is ignored by Snapshot (never captured into Zone 1!).
	st.setRewindTestHooks(nil)
	snapWithBackup, serr := st.Snapshot(ctx, SnapshotReq{WorkspaceID: mh.WorkspaceID})
	if serr != nil {
		t.Fatalf("Snapshot with leftover backup dir: %v", serr)
	}
	treeEnts, verr := validateGitTreeFromGitDir(ctx, st.workspaces["ws_ba_keep"].privateGitDir, snapWithBackup.TreeOID)
	if verr != nil {
		t.Fatalf("validateGitTreeFromGitDir: %v", verr)
	}
	for _, te := range treeEnts {
		if isReservedRewindTempPath(te.path) {
			t.Fatalf("reserved rewind temp path %q leaked into snapshot tree", te.path)
		}
	}

	// Also drop a leftover stage dir and run RecoverLeftoverRewindBackups -> brings back missing file & removes dirs!
	leftoverStage := filepath.Join(repo, rewindStageDirPrefix+"stale")
	if err := os.MkdirAll(leftoverStage, 0o755); err != nil {
		t.Fatal(err)
	}
	recs := RecoverLeftoverRewindBackups(repo)
	if len(recs) != 1 || recs[0].RestoredFiles != 1 || recs[0].SkippedFiles != 0 || !recs[0].RemovedBackup || recs[0].Err != nil {
		t.Fatalf("expected clean backup recovery, got %+v", recs)
	}
	if _, err := os.Stat(keptBackup); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected recovered empty backup dir removed, stat err=%v", err)
	}
	if _, err := os.Stat(leftoverStage); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected leftover stage dir removed, stat err=%v", err)
	}

	// Collision case: RecoverLeftoverRewindBackups must NEVER overwrite an existing file in worktree!
	collBackup := filepath.Join(repo, rewindBackupDirPrefix+"collision")
	if err := os.MkdirAll(collBackup, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(collBackup, "a.txt"), []byte("older-backup\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	recs2 := RecoverLeftoverRewindBackups(repo)
	if len(recs2) != 1 || recs2[0].SkippedFiles != 1 || recs2[0].RemovedBackup {
		t.Fatalf("expected collision preserved in backup dir, got %+v", recs2)
	}
	if raw, err := os.ReadFile(filepath.Join(repo, "a.txt")); err != nil || string(raw) != "precious-v2\n" {
		t.Fatalf("existing a.txt was overwritten on collision: got %q err=%v", string(raw), err)
	}
	if raw, err := os.ReadFile(filepath.Join(collBackup, "a.txt")); err != nil || string(raw) != "older-backup\n" {
		t.Fatalf("colliding backup file missing: got %q err=%v", string(raw), err)
	}
}

// TestR3S1UnexpectedFileDuringSwapIsPreservedNotDeleted verifies R3-S1:
// If the user creates a new file in their live checkout between swap and post-swap verify
// (causing an OID mismatch and rollback), rollback MUST NOT delete that unexpected file:
// it MUST move it into `<backupDir>/.yoke-rewind-unexpected/`, restore the original checkout
// byte-identically, keep backupDir on disk, and report its path in the error.
func TestR3S1UnexpectedFileDuringSwapIsPreservedNotDeleted(t *testing.T) {
	ctx := context.Background()
	repo := initTestRepo(t)
	st := NewGitWorktreeStore(GitWorktreeStoreConfig{
		RootDir:                 t.TempDir(),
		PrivateStoreDir:         t.TempDir(),
		AllowUnfencedForTesting: true,
	})
	defer func() { _ = st.Close(ctx) }()

	mh, err := st.Materialize(ctx, MaterializeReq{
		WorkspaceID:    "ws_r3_s1",
		RepoPath:       repo,
		WorktreePath:   repo,
		AttachExisting: true,
		Policy:         PathPolicy{RWPaths: []string{"**"}},
	})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("turn-1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	snap1, err := st.Snapshot(ctx, SnapshotReq{WorkspaceID: mh.WorkspaceID})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("turn-2-precious\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "b.txt"), []byte("turn-2-b\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	snap2, err := st.Snapshot(ctx, SnapshotReq{WorkspaceID: mh.WorkspaceID})
	if err != nil {
		t.Fatal(err)
	}

	// Inject concurrent user edits between Phase 2B swap and post-swap tree verification.
	st.setRewindTestHooks(&rewindTestHooks{
		afterSwapBeforeVerify: func(wt string) {
			_ = os.WriteFile(filepath.Join(wt, "user_concurrent.txt"), []byte("do-not-delete-me\n"), 0o644)
			_ = os.MkdirAll(filepath.Join(wt, "drafts"), 0o755)
			_ = os.WriteFile(filepath.Join(wt, "drafts", "notes.md"), []byte("nested-user-edit\n"), 0o644)
		},
	})
	_, rerr := st.Rewind(ctx, RewindReq{
		WorkspaceID:        mh.WorkspaceID,
		CheckpointID:       snap1.SnapshotID,
		RollbackSnapshotID: snap2.SnapshotID,
	})
	if rerr == nil {
		t.Fatalf("expected post-swap OID mismatch error")
	}

	// 1. Original checkout MUST be restored intact.
	if raw, err := os.ReadFile(filepath.Join(repo, "a.txt")); err != nil || string(raw) != "turn-2-precious\n" {
		t.Fatalf("a.txt after rollback = %q (%v), want turn-2-precious", string(raw), err)
	}
	if raw, err := os.ReadFile(filepath.Join(repo, "b.txt")); err != nil || string(raw) != "turn-2-b\n" {
		t.Fatalf("b.txt after rollback = %q (%v), want turn-2-b", string(raw), err)
	}

	// 2. Unexpected files MUST be preserved inside `<backupDir>/.yoke-rewind-unexpected/` and reported!
	var keptBackup string
	ents, _ := os.ReadDir(repo)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), rewindBackupDirPrefix) {
			keptBackup = filepath.Join(repo, e.Name())
		}
	}
	if keptBackup == "" {
		t.Fatalf("R3-S1 VIOLATION: backup dir was deleted instead of preserving unexpected files; err=%v", rerr)
	}
	unexpectedDir := filepath.Join(keptBackup, rewindUnexpectedSubdir)
	if !strings.Contains(rerr.Error(), unexpectedDir) {
		t.Fatalf("R3-S1 VIOLATION: error must report preserved unexpected dir %q, got: %v", unexpectedDir, rerr)
	}
	if raw, err := os.ReadFile(filepath.Join(unexpectedDir, "user_concurrent.txt")); err != nil || string(raw) != "do-not-delete-me\n" {
		t.Fatalf("R3-S1 VIOLATION: user_concurrent.txt lost: got %q err=%v", string(raw), err)
	}
	if raw, err := os.ReadFile(filepath.Join(unexpectedDir, "drafts", "notes.md")); err != nil || string(raw) != "nested-user-edit\n" {
		t.Fatalf("R3-S1 VIOLATION: drafts/notes.md lost: got %q err=%v", string(raw), err)
	}

	// 3. Startup recovery MUST leave `.yoke-rewind-unexpected` files preserved in backupDir (never deleting or misplacing them).
	recs := RecoverLeftoverRewindBackups(repo)
	if len(recs) != 1 || recs[0].RemovedBackup || recs[0].SkippedFiles != 2 {
		t.Fatalf("expected RecoverLeftoverRewindBackups to keep unexpected files preserved, got %+v", recs)
	}
	if raw, err := os.ReadFile(filepath.Join(unexpectedDir, "user_concurrent.txt")); err != nil || string(raw) != "do-not-delete-me\n" {
		t.Fatalf("unexpected file lost after startup recovery: got %q err=%v", string(raw), err)
	}
}

// TestR3N1CommittedBackupRemovedWithoutResurrectingDeletedFiles verifies N1:
// If a process crashes after verify succeeds (after `.yoke-rewind-committed` is written)
// but before deferred RemoveAll(backupDir), RecoverLeftoverRewindBackups removes the backup
// directory WITHOUT moving pre-rewind deleted files back into the rewound checkout.
func TestR3N1CommittedBackupRemovedWithoutResurrectingDeletedFiles(t *testing.T) {
	repo := initTestRepo(t)
	committedBackup := filepath.Join(repo, rewindBackupDirPrefix+"committed-crash")
	if err := os.MkdirAll(committedBackup, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(committedBackup, "deleted_by_rewind.txt"), []byte("old-file\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(committedBackup, rewindBackupCommittedMarker), []byte("committed\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	recs := RecoverLeftoverRewindBackups(repo)
	if len(recs) != 1 || !recs[0].Committed || !recs[0].RemovedBackup || recs[0].RestoredFiles != 0 || recs[0].Err != nil {
		t.Fatalf("N1 VIOLATION: expected committed backup removed without restoring files, got %+v", recs)
	}
	if _, err := os.Stat(committedBackup); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("N1: expected committed backup dir removed, stat err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(repo, "deleted_by_rewind.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("N1 VIOLATION: deleted_by_rewind.txt was resurrected into rewound checkout!")
	}
}
