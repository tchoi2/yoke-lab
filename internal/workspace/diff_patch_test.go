package workspace

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func initTestRepoWithFormat(t *testing.T, objFmt string) string {
	t.Helper()
	dir := t.TempDir()
	args := []string{"init", "-q"}
	if objFmt == ObjectFormatSHA256 {
		args = append(args, "--object-format=sha256")
	}
	args = append(args, dir)
	if out, err := exec.Command("git", args...).CombinedOutput(); err != nil {
		t.Fatalf("git init (%s): %v (%s)", objFmt, err, string(out))
	}
	for _, kv := range [][2]string{{"user.name", "Test"}, {"user.email", "test@example.com"}} {
		if out, err := exec.Command("git", "-C", dir, "config", kv[0], kv[1]).CombinedOutput(); err != nil {
			t.Fatalf("git config: %v (%s)", err, string(out))
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("line1\nline2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "asset.bin"), []byte{0x00, 0x01, 0x02, 0x03, 0xff}, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, cmdArgs := range [][]string{{"add", "."}, {"commit", "-q", "-m", "init"}} {
		if out, err := exec.Command("git", append([]string{"-C", dir}, cmdArgs...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", cmdArgs, err, string(out))
		}
	}
	return dir
}

func TestDiffIncludePatch_ReadOnlyBinaryAndTruncation(t *testing.T) {
	ctx := context.Background()
	for _, objFmt := range []string{ObjectFormatSHA1, ObjectFormatSHA256} {
		t.Run(objFmt, func(t *testing.T) {
			repoDir := initTestRepoWithFormat(t, objFmt)
			rootDir := t.TempDir()
			privDir := t.TempDir()
			wsStore := NewGitWorktreeStore(GitWorktreeStoreConfig{
				RootDir:                 rootDir,
				PrivateStoreDir:         privDir,
				AllowUnfencedForTesting: true,
			})
			defer wsStore.Close(ctx)

			pol := PathPolicy{RWPaths: []string{"**"}}
			mh, err := wsStore.Materialize(ctx, MaterializeReq{
				WorkspaceID: "ws_patch_" + objFmt,
				RepoPath:    repoDir,
				Policy:      pol,
			})
			if err != nil {
				t.Fatalf("Materialize(%s): %v", objFmt, err)
			}

			// Mutate text file, mutate binary file, and add a large text file.
			if err := os.WriteFile(filepath.Join(mh.WorktreePath, "README.md"), []byte("line1\nline2 updated\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(mh.WorktreePath, "asset.bin"), []byte{0x00, 0x01, 0x02, 0x04, 0xfe, 0x99, 0x88}, 0o644); err != nil {
				t.Fatal(err)
			}
			large := strings.Repeat("alpha-beta-gamma-delta-0123456789\n", 40)
			if err := os.WriteFile(filepath.Join(mh.WorktreePath, "big.txt"), []byte(large), 0o644); err != nil {
				t.Fatal(err)
			}

			snap, err := wsStore.Snapshot(ctx, SnapshotReq{WorkspaceID: mh.WorkspaceID})
			if err != nil {
				t.Fatalf("Snapshot: %v", err)
			}

			// Mutate worktree AFTER snapshot to prove Diff?patch=1 reads ONLY verified snapshots and never creates a new snapshot!
			if err := os.WriteFile(filepath.Join(mh.WorktreePath, "unsnapshotted.txt"), []byte("MUST_NOT_APPEAR\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			wsStore.mu.RLock()
			snapsBefore := len(wsStore.snapshots)
			wsStore.mu.RUnlock()

			// 1. Full patch (no truncation): text diff included, binary listed ONLY (never inlined), zero new snapshots.
			rep, err := wsStore.Diff(ctx, DiffReq{
				WorkspaceID:         mh.WorkspaceID,
				CandidateSnapshotID: snap.SnapshotID,
				IncludePatch:        true,
				Policy:              pol,
			})
			if err != nil {
				t.Fatalf("Diff(IncludePatch=true): %v", err)
			}
			wsStore.mu.RLock()
			snapsAfter := len(wsStore.snapshots)
			wsStore.mu.RUnlock()
			if snapsAfter != snapsBefore {
				t.Fatalf("read-only Diff(IncludePatch=true) created snapshots: before=%d after=%d", snapsBefore, snapsAfter)
			}
			if rep.PatchTruncated {
				t.Fatalf("expected PatchTruncated=false for small diff")
			}
			if !strings.Contains(rep.Patch, "+line2 updated") {
				t.Fatalf("expected text diff hunk in patch, got:\n%s", rep.Patch)
			}
			if !strings.Contains(rep.Patch, "Binary files a/asset.bin and b/asset.bin differ") {
				t.Fatalf("expected binary file listed (not inlined), got:\n%s", rep.Patch)
			}
			if strings.Contains(rep.Patch, "GIT binary patch") {
				t.Fatalf("binary patch must NEVER be inlined:\n%s", rep.Patch)
			}
			if strings.Contains(rep.Patch, "MUST_NOT_APPEAR") {
				t.Fatalf("read-only Diff leaked unsnapshotted working-tree edits:\n%s", rep.Patch)
			}

			// 2. Truncated patch at MaxPatchBytes=256 includes explicit truncation marker and PatchTruncated=true.
			repCap, err := wsStore.Diff(ctx, DiffReq{
				WorkspaceID:         mh.WorkspaceID,
				CandidateSnapshotID: snap.SnapshotID,
				IncludePatch:        true,
				MaxPatchBytes:       256,
				Policy:              pol,
			})
			if err != nil {
				t.Fatalf("Diff(MaxPatchBytes=256): %v", err)
			}
			if !repCap.PatchTruncated {
				t.Fatalf("expected PatchTruncated=true when exceeding MaxPatchBytes")
			}
			if !strings.Contains(repCap.Patch, "... [patch truncated at 256 bytes]") {
				t.Fatalf("missing truncation marker in patch:\n%s", repCap.Patch)
			}
			wsStore.mu.RLock()
			snapsAfterCap := len(wsStore.snapshots)
			wsStore.mu.RUnlock()
			if snapsAfterCap != snapsBefore {
				t.Fatalf("read-only truncated Diff created snapshots: before=%d after=%d", snapsBefore, snapsAfterCap)
			}
		})
	}
}
