package workspace

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func changedPaths(rep DiffReport) []string {
	var out []string
	for _, ch := range rep.Changes {
		out = append(out, ch.Path)
	}
	return out
}

func anyPathHasPrefix(paths []string, prefixes ...string) bool {
	for _, p := range paths {
		for _, pre := range prefixes {
			if strings.HasPrefix(p, pre) {
				return true
			}
		}
	}
	return false
}

func containsPath(paths []string, want string) bool {
	for _, p := range paths {
		if p == want {
			return true
		}
	}
	return false
}

func TestEncodeSnapshotIgnoreAndMatching(t *testing.T) {
	enc := encodeSnapshotIgnore([]string{"node_modules", " .venv ", "build/out/", "./target", "/abs", "../up", ".git", ".git/hooks", "a*b", "node_modules", ""})
	want := []string{"**/node_modules", "**/.venv", "build/out", "**/target"}
	if strings.Join(enc, ",") != strings.Join(want, ",") {
		t.Fatalf("encodeSnapshotIgnore = %v, want %v", enc, want)
	}
	cases := []struct {
		rel  string
		want bool
	}{
		{"node_modules", true},
		{"node_modules/a/b.js", true},
		{"packages/web/node_modules/x.js", true},
		{"packages/web/node_modules", true},
		{"src/node_modules_like/x.go", false},
		{"src/my_node_modules/x.go", false},
		{"build/out/a.o", true},
		{"pkg/build/out/a.o", false},
		{"build/other.o", false},
		{"src/target/x", true},
	}
	for _, tc := range cases {
		if got := shouldIgnoreInternalDir(tc.rel, enc); got != tc.want {
			t.Errorf("shouldIgnoreInternalDir(%q) = %v, want %v", tc.rel, got, tc.want)
		}
	}
	drv := driverIgnoreDirs(enc)
	if strings.Join(drv, ",") != "node_modules,.venv,build/out,target" {
		t.Fatalf("driverIgnoreDirs = %v", drv)
	}
}

func TestLocalSnapshotIgnoreExcludesHeavyDirsKeepsEdits(t *testing.T) {
	ctx := context.Background()
	repo := initTestRepo(t)
	st := NewGitWorktreeStore(GitWorktreeStoreConfig{RootDir: t.TempDir(), AllowUnfencedForTesting: true})
	defer func() { _ = st.Close(ctx) }()

	mh, err := st.Materialize(ctx, MaterializeReq{
		RepoPath:       repo,
		WorktreePath:   repo,
		AttachExisting: true,
		Policy:         PathPolicy{RWPaths: []string{"**"}},
		SnapshotIgnore: []string{"node_modules", ".venv", "target"},
	})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}
	if len(mh.Warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", mh.Warnings)
	}

	writeFile(t, filepath.Join(repo, "node_modules", "dep", "index.js"), "module.exports = 1\n", 0o644)
	writeFile(t, filepath.Join(repo, "packages", "web", "node_modules", "dep", "index.js"), "x\n", 0o644)
	writeFile(t, filepath.Join(repo, ".venv", "lib", "site.py"), "x\n", 0o644)
	writeFile(t, filepath.Join(repo, "target", "debug", "out.bin"), "bin\n", 0o644)
	writeFile(t, filepath.Join(repo, "src", "app.go"), "package app\n\nconst Version = \"v2\"\n", 0o644)
	writeFile(t, filepath.Join(repo, "src", "new.go"), "package app\n", 0o644)

	rep, err := st.Diff(ctx, DiffReq{WorkspaceID: mh.WorkspaceID, Policy: PathPolicy{RWPaths: []string{"**"}}})
	if err != nil {
		t.Fatalf("Diff: %v", err)
	}
	paths := changedPaths(rep)
	if anyPathHasPrefix(paths, "node_modules", "packages/web/node_modules", ".venv", "target") {
		t.Fatalf("ignored directories leaked into snapshot diff: %v", paths)
	}
	if !containsPath(paths, "src/app.go") || !containsPath(paths, "src/new.go") {
		t.Fatalf("regular edits missing from snapshot diff: %v", paths)
	}
}

func TestLocalSnapshotIgnoreDropsEntriesMatchingTrackedPaths(t *testing.T) {
	ctx := context.Background()
	repo := initTestRepo(t)
	writeFile(t, filepath.Join(repo, "target", "keep.txt"), "tracked\n", 0o644)
	if out, err := runGit(ctx, repo, []string{"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com"}, nil, "add", "target/keep.txt"); err != nil {
		t.Fatalf("git add: %v %s", err, out)
	}
	if out, err := runGit(ctx, repo, []string{"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com"}, nil, "commit", "-q", "-m", "track target"); err != nil {
		t.Fatalf("git commit: %v %s", err, out)
	}

	st := NewGitWorktreeStore(GitWorktreeStoreConfig{RootDir: t.TempDir(), AllowUnfencedForTesting: true})
	defer func() { _ = st.Close(ctx) }()
	mh, err := st.Materialize(ctx, MaterializeReq{
		RepoPath:       repo,
		WorktreePath:   repo,
		AttachExisting: true,
		Policy:         PathPolicy{RWPaths: []string{"**"}},
		SnapshotIgnore: []string{"target", "node_modules"},
	})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}
	if len(mh.Warnings) != 1 || !strings.Contains(mh.Warnings[0], `"target"`) || !strings.Contains(mh.Warnings[0], "target/keep.txt") {
		t.Fatalf("want one warning naming target and target/keep.txt, got %v", mh.Warnings)
	}

	writeFile(t, filepath.Join(repo, "target", "keep.txt"), "edited\n", 0o644)
	writeFile(t, filepath.Join(repo, "node_modules", "dep", "index.js"), "x\n", 0o644)
	rep, err := st.Diff(ctx, DiffReq{WorkspaceID: mh.WorkspaceID, Policy: PathPolicy{RWPaths: []string{"**"}}})
	if err != nil {
		t.Fatalf("Diff: %v", err)
	}
	paths := changedPaths(rep)
	if !containsPath(paths, "target/keep.txt") {
		t.Fatalf("tracked target/keep.txt edit must still be snapshotted, got %v", paths)
	}
	if anyPathHasPrefix(paths, "node_modules") {
		t.Fatalf("node_modules must still be ignored, got %v", paths)
	}
}

func TestLocalPruneSnapshotsRetainsLatestBaseProtectedAndExported(t *testing.T) {
	ctx := context.Background()
	repo := initTestRepo(t)
	st := NewGitWorktreeStore(GitWorktreeStoreConfig{RootDir: t.TempDir(), AllowUnfencedForTesting: true})
	defer func() { _ = st.Close(ctx) }()
	pol := PathPolicy{RWPaths: []string{"**"}}
	mh, err := st.Materialize(ctx, MaterializeReq{RepoPath: repo, WorktreePath: repo, AttachExisting: true, Policy: pol})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}

	var ids []string
	for i := 0; i < 6; i++ {
		writeFile(t, filepath.Join(repo, "src", "gen.txt"), strings.Repeat("x", i+1), 0o644)
		snap, serr := st.Snapshot(ctx, SnapshotReq{WorkspaceID: mh.WorkspaceID})
		if serr != nil {
			t.Fatalf("Snapshot %d: %v", i, serr)
		}
		ids = append(ids, snap.SnapshotID)
	}
	has := func(id string) bool {
		st.mu.RLock()
		defer st.mu.RUnlock()
		_, ok := st.snapshots[id]
		return ok
	}
	// ids[1] is externally referenced; ids[2] is exported (pinned) via a patch export.
	if _, err := st.ExportGit(ctx, ExportGitReq{
		WorkspaceID: mh.WorkspaceID, CandidateSnapshotID: ids[2], Format: ExportFormatPatch, Policy: pol,
	}); err != nil {
		t.Fatalf("ExportGit: %v", err)
	}

	if _, err := st.PruneSnapshots(ctx, PruneSnapshotsReq{WorkspaceID: mh.WorkspaceID, Retain: 0}); err == nil {
		t.Fatalf("Retain=0 must be rejected")
	}
	res, err := st.PruneSnapshots(ctx, PruneSnapshotsReq{WorkspaceID: mh.WorkspaceID, Retain: 2, Protect: []string{ids[1]}})
	if err != nil {
		t.Fatalf("PruneSnapshots: %v", err)
	}
	// Newest two (ids[4], ids[5]) kept; base kept; ids[1] protected; ids[2] exported.
	for _, id := range []string{mh.BaseSnapshotID, ids[1], ids[2], ids[4], ids[5]} {
		if !has(id) {
			t.Errorf("snapshot %s must be retained", id)
		}
	}
	for _, id := range []string{ids[0], ids[3]} {
		if has(id) {
			t.Errorf("snapshot %s must be pruned", id)
		}
	}
	if len(res.Pruned) != 2 || res.Kept != 5 {
		t.Fatalf("result = %+v, want 2 pruned and 5 kept", res)
	}
	if _, err := os.Stat(mh.PrivateGitDir); err != nil {
		t.Fatalf("private store missing: %v", err)
	}
	// Idempotent second pass.
	res2, err := st.PruneSnapshots(ctx, PruneSnapshotsReq{WorkspaceID: mh.WorkspaceID, Retain: 2, Protect: []string{ids[1]}})
	if err != nil || len(res2.Pruned) != 0 {
		t.Fatalf("second prune = %+v err=%v, want no-op", res2, err)
	}
}
