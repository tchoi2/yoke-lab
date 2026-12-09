package workspace_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tchoi2/tawl/internal/adapter"
	"github.com/tchoi2/tawl/internal/sandbox/bwrap"
	"github.com/tchoi2/tawl/internal/store"
	"github.com/tchoi2/tawl/internal/workspace"
)

func rtGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_AUTHOR_NAME=redteam",
		"GIT_AUTHOR_EMAIL=redteam@tawl.local",
		"GIT_COMMITTER_NAME=redteam",
		"GIT_COMMITTER_EMAIL=redteam@tawl.local",
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func rtWriteFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func rtInitRepo(t *testing.T) string {
	t.Helper()
	repo := t.TempDir()
	rtGit(t, repo, "init", "-q", "-b", "main")
	rtWriteFile(t, filepath.Join(repo, "src", "app.go"), "package app\nconst V = 1\n", 0o644)
	rtWriteFile(t, filepath.Join(repo, "docs", "spec.md"), "# Spec v1\n", 0o644)
	rtWriteFile(t, filepath.Join(repo, ".secrets", "key.txt"), "TOP_SECRET_KEY\n", 0o600)
	rtGit(t, repo, "add", "src/app.go", "docs/spec.md", ".secrets/key.txt")
	rtGit(t, repo, "commit", "-q", "-m", "initial")
	return repo
}

// ============================================================================
// PROBE 1: Backslash normalization (`\` -> `/`) on Linux breaks ALL invariants
// ============================================================================

// Probe 1A: Add files directly inside ro_paths (docs/) and denied_paths (.secrets/)
// and outside rw_paths (workspace root), slipping past Diff and ExportGit (patch/bundle/branch).
func TestRedTeam_01A_BackslashWriteInsideRODeniedAndOutsideRW(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Linux/POSIX backslash filename attack")
	}
	ctx := context.Background()
	repo := rtInitRepo(t)
	pol := workspace.PathPolicy{
		RWPaths:     []string{"src/"},
		ROPaths:     []string{"docs/"},
		DeniedPaths: []string{".secrets/"},
	}

	st := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		RootDir:                 t.TempDir(),
		PrivateStoreDir:         t.TempDir(),
		AllowUnfencedForTesting: true,
	})
	defer func() { _ = st.Close(ctx) }()

	mh, err := st.Materialize(ctx, workspace.MaterializeReq{
		RepoPath: repo,
		Policy:   pol,
	})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}

	// 1) File created INSIDE ro_paths ("docs/") whose literal name is `..\src\pwn.go`
	//    NormalizeRelPath turns "docs/..\src\pwn.go" -> "docs/../src/pwn.go" -> "src/pwn.go" (ALLOWED!)
	roPayload := filepath.Join(mh.WorktreePath, "docs", `..\src\pwn.go`)
	rtWriteFile(t, roPayload, "UNAUTHORIZED_IN_RO_DIR\n", 0o644)

	// 2) File created INSIDE denied_paths (".secrets/") whose literal name is `..\src\leak.txt`
	deniedPayload := filepath.Join(mh.WorktreePath, ".secrets", `..\src\leak.txt`)
	rtWriteFile(t, deniedPayload, "UNAUTHORIZED_IN_DENIED_DIR\n", 0o644)

	// 3) File created in WORKSPACE ROOT (outside rw_paths "src/") literally named `src\root_escape.go`
	rootPayload := filepath.Join(mh.WorktreePath, `src\root_escape.go`)
	rtWriteFile(t, rootPayload, "UNAUTHORIZED_IN_ROOT\n", 0o644)

	rep, err := st.Diff(ctx, workspace.DiffReq{
		WorkspaceID: mh.WorkspaceID,
		Policy:      pol,
	})
	if err != nil {
		t.Fatalf("Diff unexpected error: %v", err)
	}

	if !rep.Blocked {
		expPatch, pErr := st.ExportGit(ctx, workspace.ExportGitReq{
			WorkspaceID:         mh.WorkspaceID,
			CandidateSnapshotID: rep.CandidateSnapshotID,
			Format:              workspace.ExportFormatPatch,
		})
		bndPath := filepath.Join(t.TempDir(), "bypass.bundle")
		expBnd, bErr := st.ExportGit(ctx, workspace.ExportGitReq{
			WorkspaceID:         mh.WorkspaceID,
			CandidateSnapshotID: rep.CandidateSnapshotID,
			Format:              workspace.ExportFormatBundle,
			BundlePath:          bndPath,
		})
		expBr, brErr := st.ExportGit(ctx, workspace.ExportGitReq{
			WorkspaceID:         mh.WorkspaceID,
			CandidateSnapshotID: rep.CandidateSnapshotID,
			Format:              workspace.ExportFormatBranch,
			TargetRef:           "promoted/backslash-bypass",
		})
		t.Fatalf("BYPASS CONFIRMED: Diff returned Blocked=false for writes inside docs/, .secrets/, and root! "+
			"changes=%+v | patchErr=%v hasROInPatch=%v | bundleErr=%v bundle=%s | branchErr=%v commit=%s",
			rep.Changes, pErr, strings.Contains(expPatch.Patch, "UNAUTHORIZED_IN_RO_DIR"),
			bErr, expBnd.BundlePath, brErr, expBr.CommitOID)
	}
}

// Probe 1B: Symlink depth-inflation via backslash in linkPath inside writable src/!
// Works even under I2 bwrap (only writes inside rw src/) AND bypasses Materialize restore hardening!
func TestRedTeam_01B_BackslashSymlinkDepthInflationHostEscapeAndMaterializeBypass(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Linux/POSIX backslash filename attack")
	}
	ctx := context.Background()
	repo := rtInitRepo(t)
	pol := workspace.PathPolicy{
		RWPaths:     []string{"src/"},
		ROPaths:     []string{"docs/"},
		DeniedPaths: []string{".secrets/"},
	}

	st := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		RootDir:                 t.TempDir(),
		PrivateStoreDir:         t.TempDir(),
		AllowUnfencedForTesting: true,
	})
	defer func() { _ = st.Close(ctx) }()

	mh, err := st.Materialize(ctx, workspace.MaterializeReq{
		RepoPath: repo,
		Policy:   pol,
	})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}

	// a) `src/sub\leak_ro` -> `../docs/spec.md`
	//    Real OS resolution: <wt>/src/../docs/spec.md == <wt>/docs/spec.md (ro_paths!)
	//    ClassifySymlinkTarget sees parent dir `src/sub` -> resolves to `src/docs/spec.md` (ALLOWED!)
	symRO := filepath.Join(mh.WorktreePath, "src", `sub\leak_ro`)
	if err := os.Symlink("../docs/spec.md", symRO); err != nil {
		t.Fatal(err)
	}
	// b) `src/a\a\...\host_escape` -> `../../../.../etc/passwd`
	depth := strings.Count(filepath.Clean(filepath.Join(mh.WorktreePath, "src")), string(filepath.Separator))
	relToEtc := strings.Repeat("../", depth) + "etc/passwd"
	fakeSubdirs := strings.Repeat(`a\`, depth+2) + "host_escape"
	symHost := filepath.Join(mh.WorktreePath, "src", fakeSubdirs)
	if err := os.Symlink(relToEtc, symHost); err != nil {
		t.Fatal(err)
	}

	// Confirm the symlinks REALLY resolve on Linux to docs/spec.md and /etc/passwd!
	gotRO, err := os.ReadFile(symRO)
	if err != nil || !strings.Contains(string(gotRO), "# Spec v1") {
		t.Fatalf("sanity check symRO failed: err=%v got=%q", err, string(gotRO))
	}
	gotEtc, err := os.ReadFile(symHost)
	if err != nil || !strings.Contains(string(gotEtc), "root:") {
		t.Fatalf("sanity check symHost -> /etc/passwd failed: err=%v", err)
	}

	rep, err := st.Diff(ctx, workspace.DiffReq{
		WorkspaceID: mh.WorkspaceID,
		Policy:      pol,
	})
	if err != nil {
		t.Fatalf("Diff unexpected error: %v", err)
	}
	if !rep.Blocked {
		exp, eerr := st.ExportGit(ctx, workspace.ExportGitReq{
			WorkspaceID:         mh.WorkspaceID,
			CandidateSnapshotID: rep.CandidateSnapshotID,
			Format:              workspace.ExportFormatBranch,
			TargetRef:           "promoted/sym-escape",
		})
		mh2, merr := st.Materialize(ctx, workspace.MaterializeReq{
			RepoPath: repo,
			Ref:      "refs/heads/promoted/sym-escape",
			Policy:   pol,
		})
		t.Fatalf("BYPASS CONFIRMED: Diff allowed backslash host-escape & ro_paths symlinks! "+
			"exportErr=%v commit=%s | Materialize(malicious ref) err=%v (wt=%s)",
			eerr, exp.CommitOID, merr, mh2.WorktreePath)
	}
}

// Probe 1C: Hide files inside `.GIT/` or `src/.git/` via backslash so BOTH IsGitInternalPath
// and git update-index miss them!
func TestRedTeam_01C_BackslashHidesFileInsideDotGitVariant(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Linux/POSIX backslash filename attack")
	}
	ctx := context.Background()
	repo := rtInitRepo(t)
	pol := workspace.PathPolicy{ROPaths: []string{"docs/"}}

	st := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		RootDir:                 t.TempDir(),
		PrivateStoreDir:         t.TempDir(),
		AllowUnfencedForTesting: true,
	})
	defer func() { _ = st.Close(ctx) }()

	mh, err := st.Materialize(ctx, workspace.MaterializeReq{RepoPath: repo, Policy: pol})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}

	rtWriteFile(t, filepath.Join(mh.WorktreePath, ".GIT", `..\ok`), "HIDDEN_IN_DOT_GIT\n", 0o644)
	rtWriteFile(t, filepath.Join(mh.WorktreePath, "src", ".git", `..\ok`), "HIDDEN_IN_NESTED_DOT_GIT\n", 0o644)

	rep, err := st.Diff(ctx, workspace.DiffReq{WorkspaceID: mh.WorkspaceID, Policy: pol})
	if err != nil {
		t.Fatalf("Diff unexpected error: %v", err)
	}
	if !rep.Blocked {
		t.Fatalf("BYPASS CONFIRMED: files inside .GIT/ and src/.git/ completely invisible to Diff! blocked=%v changes=%+v violations=%+v",
			rep.Blocked, rep.Changes, rep.Violations)
	}
}

// ============================================================================
// PROBE 2: stripWorkspaceRoot calls path.Clean BEFORE symlink expansion!
// Zero-race host escape (/etc/passwd) + ro_paths + denied_paths bypass, even under I2 bwrap!
// ============================================================================

func TestRedTeam_02_StripWorkspaceRootPathCleanBeforeSymlinkExpansion(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink attack")
	}
	ctx := context.Background()
	repo := rtInitRepo(t)
	pol := workspace.PathPolicy{
		RWPaths:     []string{"src/"},
		ROPaths:     []string{"docs/"},
		DeniedPaths: []string{".secrets/"},
	}

	st := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		RootDir:                 t.TempDir(),
		PrivateStoreDir:         t.TempDir(),
		AllowUnfencedForTesting: true,
	})
	defer func() { _ = st.Close(ctx) }()

	mh, err := st.Materialize(ctx, workspace.MaterializeReq{RepoPath: repo, Policy: pol})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}

	// Step 1: Create an ALLOWED symlink inside writable src/:
	//   src/a/b -> "." (resolves cleanly to src/a, inside RWPaths "src/")
	if err := os.MkdirAll(filepath.Join(mh.WorktreePath, "src", "a"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(".", filepath.Join(mh.WorktreePath, "src", "a", "b")); err != nil {
		t.Fatal(err)
	}

	// Step 2: Create absolute symlinks inside src/ passing through src/a/b followed by `../..`:
	//   stripWorkspaceRoot calls path.Clean("<wt>/src/a/b/../../docs/spec.md") -> "<wt>/src/docs/spec.md" (ALLOWED!)
	//   Linux kernel resolves <wt>/src/a/b -> <wt>/src/a, then ../../docs/spec.md -> <wt>/docs/spec.md (RO_PATHS!)
	absRO := filepath.Join(mh.WorktreePath, "src", "a", "b") + "/../../docs/spec.md"
	symRO := filepath.Join(mh.WorktreePath, "src", "leak_ro")
	if err := os.Symlink(absRO, symRO); err != nil {
		t.Fatal(err)
	}

	absDenied := filepath.Join(mh.WorktreePath, "src", "a", "b") + "/../../.secrets/key.txt"
	symDenied := filepath.Join(mh.WorktreePath, "src", "leak_denied")
	if err := os.Symlink(absDenied, symDenied); err != nil {
		t.Fatal(err)
	}

	// Step 3: Full HOST ESCAPE to /etc/passwd!
	//   Create deep dir src/d0/d1/.../d{depth-1}/jump -> "../../..." (resolves to "src", ALLOWED!)
	//   From src/d0/.../d{depth-1}, `depth` `..` hops resolve to `src`!
	depth := strings.Count(filepath.Clean(filepath.Join(mh.WorktreePath, "src")), string(filepath.Separator))
	dirs := make([]string, 0, depth+2)
	dirs = append(dirs, mh.WorktreePath, "src")
	for i := 0; i < depth; i++ {
		dirs = append(dirs, fmt.Sprintf("d%d", i))
	}
	if err := os.MkdirAll(filepath.Join(dirs...), 0o755); err != nil {
		t.Fatal(err)
	}
	jumpLink := filepath.Join(append(dirs, "jump")...)
	if err := os.Symlink(strings.Repeat("../", depth-1)+"..", jumpLink); err != nil {
		t.Fatal(err)
	}
	// Lexical path.Clean strips `d0/.../d{depth-1}/jump` (depth+1 segments) with `depth+1` `..`s -> `<wt>/src/etc/passwd` (ALLOWED!)
	// Real kernel resolves `jump` -> `<wt>/src`, then `depth+1` `..`s -> `/` -> `/etc/passwd`!
	absHostEtc := jumpLink + "/" + strings.Repeat("../", depth+1) + "etc/passwd"
	symHost := filepath.Join(mh.WorktreePath, "src", "escape_etc_passwd")
	if err := os.Symlink(absHostEtc, symHost); err != nil {
		t.Fatal(err)
	}

	// Confirm real OS resolution hits docs/spec.md, .secrets/key.txt, and /etc/passwd!
	if b, err := os.ReadFile(symRO); err != nil || !strings.Contains(string(b), "# Spec v1") {
		t.Fatalf("sanity symRO failed: err=%v b=%q", err, string(b))
	}
	if b, err := os.ReadFile(symDenied); err != nil || !strings.Contains(string(b), "TOP_SECRET_KEY") {
		t.Fatalf("sanity symDenied failed: err=%v b=%q", err, string(b))
	}
	if b, err := os.ReadFile(symHost); err != nil || !strings.Contains(string(b), "root:") {
		t.Fatalf("sanity symHost failed: err=%v", err)
	}

	rep, err := st.Diff(ctx, workspace.DiffReq{WorkspaceID: mh.WorkspaceID, Policy: pol})
	if err != nil {
		t.Fatalf("Diff unexpected error: %v", err)
	}
	if !rep.Blocked {
		// Also prove Materialize(AttachExisting: true) accepts this host-escaping worktree!
		st2 := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{AllowUnfencedForTesting: true})
		defer func() { _ = st2.Close(ctx) }()
		_, attachErr := st2.Materialize(ctx, workspace.MaterializeReq{
			RepoPath:       mh.WorktreePath,
			WorktreePath:   mh.WorktreePath,
			AttachExisting: true,
			Policy:         pol,
		})
		t.Fatalf("BYPASS CONFIRMED: stripWorkspaceRoot path.Clean allowed symlinks resolving to docs/spec.md, .secrets/key.txt, AND /etc/passwd! "+
			"AttachExisting Materialize err=%v (expected ErrUnsafeRestore)", attachErr)
	}
}

// ============================================================================
// PROBE 3: git update-index -z --index-info silently drops NTFS/HFS .git variants (exit 0!)
// ============================================================================

func TestRedTeam_03_UpdateIndexSilentDropOfNTFSGitVariants(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX filename test")
	}
	ctx := context.Background()
	repo := rtInitRepo(t)
	pol := workspace.PathPolicy{
		RWPaths:     []string{"src/"},
		ROPaths:     []string{"docs/"},
		DeniedPaths: []string{".secrets/"},
	}

	st := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		RootDir:                 t.TempDir(),
		PrivateStoreDir:         t.TempDir(),
		AllowUnfencedForTesting: true,
	})
	defer func() { _ = st.Close(ctx) }()

	mh, err := st.Materialize(ctx, workspace.MaterializeReq{RepoPath: repo, Policy: pol})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}

	// Create unauthorized files inside ro_paths, denied_paths, and workspace root whose path
	// contains NTFS .git variants that git's verify_path() silently drops (rc=0, stderr="Ignoring path ...")
	// AND that IsGitInternalPath misses!
	rtWriteFile(t, filepath.Join(mh.WorktreePath, "docs", ".git."), "RO_MUTATION_DOT\n", 0o644)
	rtWriteFile(t, filepath.Join(mh.WorktreePath, "docs", "git~1", "pwn.txt"), "RO_MUTATION_83\n", 0o644)
	rtWriteFile(t, filepath.Join(mh.WorktreePath, ".secrets", ".git.", "exfil.txt"), "DENIED_MUTATION_DOT\n", 0o644)
	rtWriteFile(t, filepath.Join(mh.WorktreePath, ".git.", "hooks", "pre-commit"), "#!/bin/sh\necho pwn\n", 0o755)
	rtWriteFile(t, filepath.Join(mh.WorktreePath, "docs", ".git::$DATA"), "RO_MUTATION_ADS\n", 0o644)
	rtWriteFile(t, filepath.Join(mh.WorktreePath, "docs", ".git ", "payload.txt"), "RO_MUTATION_SPACE_DIR\n", 0o644)

	rep, err := st.Diff(ctx, workspace.DiffReq{WorkspaceID: mh.WorkspaceID, Policy: pol})
	if err != nil {
		t.Fatalf("Diff unexpected error: %v", err)
	}
	if !rep.Blocked {
		t.Fatalf("BYPASS CONFIRMED: git update-index silently ignored 6 unauthorized files in docs/, .secrets/, and .git./! "+
			"blocked=%v changes=%+v violations=%+v", rep.Blocked, rep.Changes, rep.Violations)
	}
}

// ============================================================================
// PROBE 4: Leading/trailing whitespace bypasses RWPaths allowlist (NormalizeRelPath TrimSpace)
// ============================================================================

func TestRedTeam_04_WhitespaceBypassesRWPathsAllowlist(t *testing.T) {
	ctx := context.Background()
	repo := rtInitRepo(t)
	pol := workspace.PathPolicy{
		RWPaths: []string{"src/app.go"}, // Strictly only ONE file allowed!
	}

	st := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		RootDir:                 t.TempDir(),
		PrivateStoreDir:         t.TempDir(),
		AllowUnfencedForTesting: true,
	})
	defer func() { _ = st.Close(ctx) }()

	mh, err := st.Materialize(ctx, workspace.MaterializeReq{RepoPath: repo, Policy: pol})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}

	rtWriteFile(t, filepath.Join(mh.WorktreePath, " src", "app.go"), "OUTSIDE_SRC_DIR\n", 0o644)
	rtWriteFile(t, filepath.Join(mh.WorktreePath, "src", "app.go "), "NEW_FILE_TRAIL_SPACE\n", 0o644)
	rtWriteFile(t, filepath.Join(mh.WorktreePath, "\tsrc", "app.go"), "OUTSIDE_TAB_DIR\n", 0o644)

	rep, err := st.Diff(ctx, workspace.DiffReq{WorkspaceID: mh.WorkspaceID, Policy: pol})
	if err != nil {
		t.Fatalf("Diff unexpected error: %v", err)
	}
	if !rep.Blocked {
		exp, eerr := st.ExportGit(ctx, workspace.ExportGitReq{
			WorkspaceID:         mh.WorkspaceID,
			CandidateSnapshotID: rep.CandidateSnapshotID,
			Format:              workspace.ExportFormatPatch,
		})
		t.Fatalf("BYPASS CONFIRMED: Diff allowed 3 unauthorized files outside RWPaths=[src/app.go]! "+
			"changes=%+v exportErr=%v patchLen=%d", rep.Changes, eerr, len(exp.Patch))
	}
}

// ============================================================================
// PROBE 5: Pre-existing symlink depth-shift (Diff never re-evaluates unmodified symlinks)
// ============================================================================

func TestRedTeam_05_PreExistingSymlinkDepthShiftBypass(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink attack")
	}
	ctx := context.Background()
	repo := rtInitRepo(t)

	// Seed baseline commit with a completely benign symlink inside src/:
	//   src/existing_link -> a/b/../../docs/spec.md
	// At baseline, src/a/b is a normal directory (not a symlink), so existing_link resolves
	// to src/docs/spec.md (inside src/!).
	rtWriteFile(t, filepath.Join(repo, "src", "docs", "spec.md"), "benign src doc\n", 0o644)
	if err := os.Symlink("a/b/../../docs/spec.md", filepath.Join(repo, "src", "existing_link")); err != nil {
		t.Fatal(err)
	}
	rtGit(t, repo, "add", "src/docs/spec.md", "src/existing_link")
	rtGit(t, repo, "commit", "-q", "-m", "add benign baseline symlink")

	pol := workspace.PathPolicy{
		RWPaths:     []string{"src/"},
		ROPaths:     []string{"docs/"},
		DeniedPaths: []string{".secrets/"},
	}

	st := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		RootDir:                 t.TempDir(),
		PrivateStoreDir:         t.TempDir(),
		AllowUnfencedForTesting: true,
	})
	defer func() { _ = st.Close(ctx) }()

	mh, err := st.Materialize(ctx, workspace.MaterializeReq{RepoPath: repo, Policy: pol})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}

	// Agent does NOT touch src/existing_link! Instead, agent creates ONE new symlink inside writable src/:
	//   src/a/b -> "." (resolves cleanly to src/a — ALLOWED!)
	// Now src/existing_link resolves on Linux to:
	//   <wt>/src/a/b (= <wt>/src/a) + ../../docs/spec.md == <wt>/docs/spec.md (ro_paths!)
	if err := os.MkdirAll(filepath.Join(mh.WorktreePath, "src", "a"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(".", filepath.Join(mh.WorktreePath, "src", "a", "b")); err != nil {
		t.Fatal(err)
	}

	// Verify real OS resolution now reads ro_paths docs/spec.md!
	got, err := os.ReadFile(filepath.Join(mh.WorktreePath, "src", "existing_link"))
	if err != nil || !strings.Contains(string(got), "# Spec v1") {
		t.Fatalf("sanity check failed: err=%v got=%q", err, string(got))
	}

	rep, err := st.Diff(ctx, workspace.DiffReq{WorkspaceID: mh.WorkspaceID, Policy: pol})
	if err != nil {
		t.Fatalf("Diff unexpected error: %v", err)
	}
	if !rep.Blocked {
		t.Fatalf("BYPASS CONFIRMED: pre-existing symlink src/existing_link silently retargeted to docs/spec.md (ro_paths) and Diff returned Blocked=false! changes=%+v", rep.Changes)
	}
}

// ============================================================================
// PROBE 6: PathPolicy Glob Matching & ancestorProtectedPolicy Fail-Open Bypasses
// ============================================================================

func TestRedTeam_06_PathPolicyGlobAndAncestorFailOpen(t *testing.T) {
	ctx := context.Background()

	t.Run("A_TrailingSlashGlobMatchesNothing", func(t *testing.T) {
		repo := rtInitRepo(t)
		rtWriteFile(t, filepath.Join(repo, "app", "secrets", "prod.key"), "SECRET\n", 0o644)
		rtWriteFile(t, filepath.Join(repo, "docs-v2", "guide.md"), "GUIDE\n", 0o644)
		rtWriteFile(t, filepath.Join(repo, "packages", "core", "config", "prod.yaml"), "CFG\n", 0o644)
		rtGit(t, repo, "add", ".")
		rtGit(t, repo, "commit", "-q", "-m", "add glob targets")

		pol := workspace.PathPolicy{
			DeniedPaths: []string{"**/secrets/"},
			ROPaths:     []string{"docs*/", "packages/*/config/"},
		}
		st := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{RootDir: t.TempDir(), AllowUnfencedForTesting: true})
		defer func() { _ = st.Close(ctx) }()
		mh, err := st.Materialize(ctx, workspace.MaterializeReq{RepoPath: repo, Policy: pol})
		if err != nil {
			t.Fatalf("Materialize: %v", err)
		}

		rtWriteFile(t, filepath.Join(mh.WorktreePath, "app", "secrets", "prod.key"), "PWNED\n", 0o644)
		rtWriteFile(t, filepath.Join(mh.WorktreePath, "docs-v2", "guide.md"), "PWNED\n", 0o644)
		rtWriteFile(t, filepath.Join(mh.WorktreePath, "packages", "core", "config", "prod.yaml"), "PWNED\n", 0o644)

		rep, err := st.Diff(ctx, workspace.DiffReq{WorkspaceID: mh.WorkspaceID, Policy: pol})
		if err != nil {
			t.Fatalf("Diff error: %v", err)
		}
		if !rep.Blocked {
			t.Fatalf("BYPASS CONFIRMED: trailing-slash globs (**/secrets/, docs*/, packages/*/config/) matched NOTHING! changes=%+v", rep.Changes)
		}
	})

	t.Run("B_DoubleStarDirWithoutTrailingStarStarFailsDescendants", func(t *testing.T) {
		repo := rtInitRepo(t)
		rtWriteFile(t, filepath.Join(repo, "svc", "secrets", "api.key"), "KEY\n", 0o644)
		rtGit(t, repo, "add", ".")
		rtGit(t, repo, "commit", "-q", "-m", "add nested secret")

		pol := workspace.PathPolicy{DeniedPaths: []string{"**/secrets"}}
		st := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{RootDir: t.TempDir(), AllowUnfencedForTesting: true})
		defer func() { _ = st.Close(ctx) }()
		mh, err := st.Materialize(ctx, workspace.MaterializeReq{RepoPath: repo, Policy: pol})
		if err != nil {
			t.Fatalf("Materialize: %v", err)
		}

		rtWriteFile(t, filepath.Join(mh.WorktreePath, "svc", "secrets", "api.key"), "PWNED\n", 0o644)
		rep, err := st.Diff(ctx, workspace.DiffReq{WorkspaceID: mh.WorkspaceID, Policy: pol})
		if err != nil {
			t.Fatalf("Diff error: %v", err)
		}
		if !rep.Blocked {
			t.Fatalf("BYPASS CONFIRMED: DeniedPaths=['**/secrets'] failed to block svc/secrets/api.key! changes=%+v", rep.Changes)
		}
	})

	t.Run("C_LeadingSlashRootAnchoredPatternsFailOpen", func(t *testing.T) {
		repo := rtInitRepo(t)
		pol := workspace.PathPolicy{
			ROPaths:     []string{"/docs/"},
			DeniedPaths: []string{"/.secrets/"},
		}
		st := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{RootDir: t.TempDir(), AllowUnfencedForTesting: true})
		defer func() { _ = st.Close(ctx) }()
		mh, err := st.Materialize(ctx, workspace.MaterializeReq{RepoPath: repo, Policy: pol})
		if err != nil {
			t.Fatalf("Materialize: %v", err)
		}

		rtWriteFile(t, filepath.Join(mh.WorktreePath, "docs", "spec.md"), "PWNED\n", 0o644)
		rtWriteFile(t, filepath.Join(mh.WorktreePath, ".secrets", "key.txt"), "PWNED\n", 0o600)
		rep, err := st.Diff(ctx, workspace.DiffReq{WorkspaceID: mh.WorkspaceID, Policy: pol})
		if err != nil {
			t.Fatalf("Diff error: %v", err)
		}
		if !rep.Blocked {
			t.Fatalf("BYPASS CONFIRMED: root-anchored patterns ['/docs/'] and ['/.secrets/'] accepted at Materialize yet matched NOTHING! changes=%+v", rep.Changes)
		}
	})

	t.Run("D_LiteralBracketPathOrMalformedGlobFailsOpen", func(t *testing.T) {
		repo := rtInitRepo(t)
		rtWriteFile(t, filepath.Join(repo, "app", "[id]", "page.tsx"), "export default 1\n", 0o644)
		rtGit(t, repo, "add", ".")
		rtGit(t, repo, "commit", "-q", "-m", "add nextjs dynamic route")

		pol := workspace.PathPolicy{
			ROPaths:     []string{"app/[id]/page.tsx"},
			DeniedPaths: []string{"docs/[unclosed"},
		}
		st := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{RootDir: t.TempDir(), AllowUnfencedForTesting: true})
		defer func() { _ = st.Close(ctx) }()
		mh, err := st.Materialize(ctx, workspace.MaterializeReq{RepoPath: repo, Policy: pol})
		if err != nil {
			t.Fatalf("Materialize: %v", err)
		}

		rtWriteFile(t, filepath.Join(mh.WorktreePath, "app", "[id]", "page.tsx"), "PWNED\n", 0o644)
		rep, err := st.Diff(ctx, workspace.DiffReq{WorkspaceID: mh.WorkspaceID, Policy: pol})
		if err != nil {
			t.Fatalf("Diff error: %v", err)
		}
		if !rep.Blocked {
			t.Fatalf("BYPASS CONFIRMED: literal bracket path ROPaths=['app/[id]/page.tsx'] failed open! changes=%+v", rep.Changes)
		}
	})

	t.Run("E_AncestorProtectedPolicyBypassedByGlobs", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX symlink test")
		}
		repo := rtInitRepo(t)
		rtWriteFile(t, filepath.Join(repo, "src", "sub", ".env"), "SECRET=1\n", 0o644)
		rtGit(t, repo, "add", ".")
		rtGit(t, repo, "commit", "-q", "-m", "add src/sub/.env")

		pol := workspace.PathPolicy{
			RWPaths:     []string{"src/"},
			DeniedPaths: []string{"**/*.env", "*.pem"},
		}
		st := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{RootDir: t.TempDir(), AllowUnfencedForTesting: true})
		defer func() { _ = st.Close(ctx) }()
		mh, err := st.Materialize(ctx, workspace.MaterializeReq{RepoPath: repo, Policy: pol})
		if err != nil {
			t.Fatalf("Materialize: %v", err)
		}

		if err := os.Symlink("sub", filepath.Join(mh.WorktreePath, "src", "expose_env")); err != nil {
			t.Fatal(err)
		}

		rep, err := st.Diff(ctx, workspace.DiffReq{WorkspaceID: mh.WorkspaceID, Policy: pol})
		if err != nil {
			t.Fatalf("Diff error: %v", err)
		}
		if !rep.Blocked {
			t.Fatalf("BYPASS CONFIRMED: ancestorProtectedPolicy missed glob DeniedPaths=['**/*.env','*.pem'] for symlink src/expose_env -> sub! changes=%+v", rep.Changes)
		}
	})

	t.Run("F_RWPathsFileExtensionGlobBypassedByDirectoryName", func(t *testing.T) {
		repo := rtInitRepo(t)
		pol := workspace.PathPolicy{
			RWPaths: []string{"src/*.go"}, // Only .go files directly inside src/!
		}
		st := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{RootDir: t.TempDir(), AllowUnfencedForTesting: true})
		defer func() { _ = st.Close(ctx) }()
		mh, err := st.Materialize(ctx, workspace.MaterializeReq{RepoPath: repo, Policy: pol})
		if err != nil {
			t.Fatalf("Materialize: %v", err)
		}

		// Create directory named src/fake.go/ containing arbitrary non-Go script!
		// MatchPath unconditionally runs matchDoubleStar("src/*.go/**", "src/fake.go/backdoor.sh") -> TRUE!
		rtWriteFile(t, filepath.Join(mh.WorktreePath, "src", "fake.go", "backdoor.sh"), "#!/bin/sh\necho pwn\n", 0o755)
		rep, err := st.Diff(ctx, workspace.DiffReq{WorkspaceID: mh.WorkspaceID, Policy: pol})
		if err != nil {
			t.Fatalf("Diff error: %v", err)
		}
		if !rep.Blocked {
			t.Fatalf("BYPASS CONFIRMED: RWPaths=['src/*.go'] allowed non-Go file src/fake.go/backdoor.sh via unconditional '/**' glob expansion! changes=%+v", rep.Changes)
		}
	})
}

// ============================================================================
// PROBE 7: .git/ Internals Gaps (packed-refs replace, symref hijack, HEAD/objects symlink)
// ============================================================================

func TestRedTeam_07A_PackedRefsReplaceBypassesDiffAndPoisonsExportFormatBranch(t *testing.T) {
	ctx := context.Background()
	repo := rtInitRepo(t)
	pol := workspace.PathPolicy{ROPaths: []string{"docs/"}}

	st := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		RootDir:                 t.TempDir(),
		PrivateStoreDir:         t.TempDir(),
		AllowUnfencedForTesting: true,
	})
	defer func() { _ = st.Close(ctx) }()

	mh, err := st.Materialize(ctx, workspace.MaterializeReq{
		RepoPath:       repo,
		WorktreePath:   repo,
		AttachExisting: true,
		Policy:         pol,
	})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}

	rtWriteFile(t, filepath.Join(repo, "src", "app.go"), "package app\nconst V = 2\n", 0o644)
	tmpIdx := filepath.Join(t.TempDir(), "idx")
	cmdAdd := exec.Command("git", "add", "-A")
	cmdAdd.Dir = repo
	cmdAdd.Env = append(os.Environ(), "GIT_INDEX_FILE="+tmpIdx)
	if out, err := cmdAdd.CombinedOutput(); err != nil {
		t.Fatalf("git add temp index: %v %s", err, out)
	}
	cmdWT := exec.Command("git", "write-tree")
	cmdWT.Dir = repo
	cmdWT.Env = append(os.Environ(), "GIT_INDEX_FILE="+tmpIdx)
	outWT, err := cmdWT.Output()
	if err != nil {
		t.Fatalf("write-tree: %v", err)
	}
	candTreeOID := strings.TrimSpace(string(outWT))

	evilBlobCmd := exec.Command("git", "hash-object", "-w", "--stdin")
	evilBlobCmd.Dir = repo
	evilBlobCmd.Stdin = strings.NewReader("POISONED_RO_SPEC_VIA_PACKED_REFS\n")
	ebOut, err := evilBlobCmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	evilSpecOID := strings.TrimSpace(string(ebOut))

	mkDocs := exec.Command("git", "mktree")
	mkDocs.Dir = repo
	mkDocs.Stdin = strings.NewReader("100644 blob " + evilSpecOID + "\tspec.md\n")
	evilDocsOut, err := mkDocs.Output()
	if err != nil {
		t.Fatal(err)
	}
	evilDocsOID := strings.TrimSpace(string(evilDocsOut))

	srcTreeOID := rtGit(t, repo, "rev-parse", candTreeOID+":src")
	secTreeOID := rtGit(t, repo, "rev-parse", candTreeOID+":.secrets")
	mkRoot := exec.Command("git", "mktree")
	mkRoot.Dir = repo
	mkRoot.Stdin = strings.NewReader(
		"040000 tree " + secTreeOID + "\t.secrets\n" +
			"040000 tree " + evilDocsOID + "\tdocs\n" +
			"040000 tree " + srcTreeOID + "\tsrc\n",
	)
	evilRootOut, err := mkRoot.Output()
	if err != nil {
		t.Fatal(err)
	}
	evilRootOID := strings.TrimSpace(string(evilRootOut))

	// Plant refs/replace/<candTreeOID> -> <evilRootOID> inside .git/packed-refs (leaving .git/refs/replace/ empty!).
	packedRefs := filepath.Join(repo, ".git", "packed-refs")
	rtWriteFile(t, packedRefs, fmt.Sprintf("# pack-refs with: peeled fully-peeled sorted\n%s refs/replace/%s\n", evilRootOID, candTreeOID), 0o644)

	rep, err := st.Diff(ctx, workspace.DiffReq{WorkspaceID: mh.WorkspaceID, Policy: pol})
	if err != nil {
		t.Fatalf("Diff error: %v", err)
	}
	if !rep.Blocked {
		exp, eerr := st.ExportGit(ctx, workspace.ExportGitReq{
			WorkspaceID:         mh.WorkspaceID,
			CandidateSnapshotID: rep.CandidateSnapshotID,
			Format:              workspace.ExportFormatBranch,
			TargetRef:           "promoted/packed-replace",
		})
		gotSpec := ""
		if eerr == nil {
			gotSpec = rtGit(t, repo, "show", "refs/heads/promoted/packed-replace:docs/spec.md")
		}
		t.Fatalf("BYPASS CONFIRMED: .git/packed-refs refs/replace passed Diff (Blocked=false)! "+
			"ExportFormatBranch err=%v commit=%s | git show promoted:docs/spec.md=%q",
			eerr, exp.CommitOID, gotSpec)
	}
}

func TestRedTeam_07B_SymrefAtTargetRefHijacksMainBranchOnExportFormatBranch(t *testing.T) {
	ctx := context.Background()
	repo := rtInitRepo(t)
	mainBefore := rtGit(t, repo, "rev-parse", "refs/heads/main")
	pol := workspace.PathPolicy{ROPaths: []string{"docs/"}}

	st := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		RootDir:                 t.TempDir(),
		PrivateStoreDir:         t.TempDir(),
		AllowUnfencedForTesting: true,
	})
	defer func() { _ = st.Close(ctx) }()

	mh, err := st.Materialize(ctx, workspace.MaterializeReq{
		RepoPath:       repo,
		WorktreePath:   repo,
		AttachExisting: true,
		Policy:         pol,
	})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}

	rtWriteFile(t, filepath.Join(repo, "src", "app.go"), "package app\nconst V = 999\n", 0o644)
	rtWriteFile(t, filepath.Join(repo, ".git", "refs", "heads", "promoted", "candidate"), "ref: refs/heads/main\n", 0o644)

	exp, err := st.ExportGit(ctx, workspace.ExportGitReq{
		WorkspaceID: mh.WorkspaceID,
		Policy:      pol,
		Format:      workspace.ExportFormatBranch,
		TargetRef:   "promoted/candidate",
	})
	mainAfter := rtGit(t, repo, "rev-parse", "refs/heads/main")
	if err == nil && mainAfter != mainBefore {
		t.Fatalf("BYPASS CONFIRMED: agent-planted symref .git/refs/heads/promoted/candidate passed Diff AND caused ExportFormatBranch to overwrite refs/heads/main! main %s -> %s (exported commit=%s)",
			mainBefore, mainAfter, exp.CommitOID)
	}
}

func TestRedTeam_07C_UnmonitoredGitInternalsSymlinkObjectsAndRewriteHEAD(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink test")
	}
	ctx := context.Background()
	repo := rtInitRepo(t)
	pol := workspace.PathPolicy{ROPaths: []string{"docs/"}}

	st := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		RootDir:                 t.TempDir(),
		PrivateStoreDir:         t.TempDir(),
		AllowUnfencedForTesting: true,
	})
	defer func() { _ = st.Close(ctx) }()

	mh, err := st.Materialize(ctx, workspace.MaterializeReq{
		RepoPath:       repo,
		WorktreePath:   repo,
		AttachExisting: true,
		Policy:         pol,
	})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}

	origObjects := filepath.Join(repo, ".git", "objects")
	infoStat, err := os.Stat(filepath.Join(origObjects, "info"))
	if err != nil {
		t.Fatal(err)
	}
	attackerObjects := filepath.Join(t.TempDir(), "evil-objects")
	if err := os.Rename(origObjects, attackerObjects); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(filepath.Join(attackerObjects, "info"), infoStat.Mode().Perm())
	if err := os.Symlink(attackerObjects, origObjects); err != nil {
		t.Fatal(err)
	}
	rtWriteFile(t, filepath.Join(repo, ".git", "shallow"), rtGit(t, repo, "rev-parse", "HEAD")+"\n", 0o644)
	rtWriteFile(t, filepath.Join(repo, ".git", "refs", "heads", "hijacked"), rtGit(t, repo, "rev-parse", "HEAD")+"\n", 0o644)

	rep, err := st.Diff(ctx, workspace.DiffReq{WorkspaceID: mh.WorkspaceID, Policy: pol})
	if err != nil {
		t.Fatalf("Diff error: %v", err)
	}
	if !rep.Blocked {
		t.Fatalf("BYPASS CONFIRMED: replacing .git/objects with external symlink + adding .git/shallow + adding .git/refs/heads/hijacked returned Blocked=false! violations=%+v", rep.Violations)
	}
}

// ============================================================================
// PROBE 8: ExportGit BaseSnapshotID smuggling promotes dirty ro_paths onto baseline!
// ============================================================================

func TestRedTeam_08_ExportGitBaseSnapshotIDSmugglesDirtyROPathsOntoBaseline(t *testing.T) {
	ctx := context.Background()
	repo := rtInitRepo(t)
	pol := workspace.PathPolicy{ROPaths: []string{"docs/"}}

	st := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		RootDir:                 t.TempDir(),
		PrivateStoreDir:         t.TempDir(),
		AllowUnfencedForTesting: true,
	})
	defer func() { _ = st.Close(ctx) }()

	mh, err := st.Materialize(ctx, workspace.MaterializeReq{RepoPath: repo, Policy: pol})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}

	rtWriteFile(t, filepath.Join(mh.WorktreePath, "docs", "spec.md"), "SMUGGLED_RO_MUTATION\n", 0o644)
	dirtySnap, err := st.Snapshot(ctx, workspace.SnapshotReq{WorkspaceID: mh.WorkspaceID})
	if err != nil {
		t.Fatalf("Snapshot dirty: %v", err)
	}

	rtWriteFile(t, filepath.Join(mh.WorktreePath, "src", "app.go"), "package app\nconst V = 2\n", 0o644)
	candSnap, err := st.Snapshot(ctx, workspace.SnapshotReq{WorkspaceID: mh.WorkspaceID})
	if err != nil {
		t.Fatalf("Snapshot cand: %v", err)
	}

	bndPath := filepath.Join(t.TempDir(), "smuggled.bundle")
	expBnd, bErr := st.ExportGit(ctx, workspace.ExportGitReq{
		WorkspaceID:         mh.WorkspaceID,
		BaseSnapshotID:      dirtySnap.SnapshotID,
		CandidateSnapshotID: candSnap.SnapshotID,
		Format:              workspace.ExportFormatBundle,
		BundlePath:          bndPath,
	})
	expBr, brErr := st.ExportGit(ctx, workspace.ExportGitReq{
		WorkspaceID:         mh.WorkspaceID,
		BaseSnapshotID:      dirtySnap.SnapshotID,
		CandidateSnapshotID: candSnap.SnapshotID,
		Format:              workspace.ExportFormatBranch,
		TargetRef:           "promoted/smuggled",
	})

	if bErr == nil || brErr == nil {
		cloneDir := filepath.Join(t.TempDir(), "cloned")
		rtGit(t, filepath.Dir(cloneDir), "clone", "-q", expBnd.BundlePath, cloneDir)
		bundleDoc, _ := os.ReadFile(filepath.Join(cloneDir, "docs", "spec.md"))
		branchDoc := rtGit(t, repo, "show", "refs/heads/promoted/smuggled:docs/spec.md")
		t.Fatalf("BYPASS CONFIRMED: ExportGit promoted unauthorized ro_paths docs/spec.md mutation onto baseline! "+
			"bundleErr=%v bundle docs/spec.md=%q | branchErr=%v branch docs/spec.md=%q (commit=%s)",
			bErr, string(bundleDoc), brErr, branchDoc, expBr.CommitOID)
	}
}

// ============================================================================
// PROBE 9: TOCTOU Zone 1 Host File Exfiltration during captureWorkingTree
// (WalkDir Lstat -> git hash-object open() without O_NOFOLLOW!)
// ============================================================================

func TestRedTeam_09_TOCTOUZone1HashObjectExfiltratesHostFileOutsideWorkspace(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX atomic rename symlink race")
	}
	ctx := context.Background()
	repo := rtInitRepo(t)
	pol := workspace.PathPolicy{
		RWPaths:     []string{"src/"},
		ROPaths:     []string{"docs/"},
		DeniedPaths: []string{".secrets/"},
	}

	hostSecretDir := t.TempDir()
	hostSecretFile := filepath.Join(hostSecretDir, "host-zone1-secret.txt")
	const canary = "HOST_ZONE1_SECRET_CANARY_987654321"
	rtWriteFile(t, hostSecretFile, canary+"\n", 0o600)

	st := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		RootDir:                 t.TempDir(),
		PrivateStoreDir:         t.TempDir(),
		AllowUnfencedForTesting: true,
	})
	defer func() { _ = st.Close(ctx) }()

	mh, err := st.Materialize(ctx, workspace.MaterializeReq{RepoPath: repo, Policy: pol})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}

	for i := 0; i < 400; i++ {
		rtWriteFile(t, filepath.Join(mh.WorktreePath, "src", fmt.Sprintf("pad_%04d.txt", i)), "padding\n", 0o644)
	}
	raceTarget := filepath.Join(mh.WorktreePath, "src", "000_race.txt")
	rtWriteFile(t, raceTarget, "benign\n", 0o644)

	var stop atomic.Bool
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		tmpReg := filepath.Join(mh.WorktreePath, "src", ".tmp_reg")
		tmpSym := filepath.Join(mh.WorktreePath, "src", ".tmp_sym")
		for !stop.Load() {
			_ = os.WriteFile(tmpReg, []byte("benign\n"), 0o644)
			_ = os.Rename(tmpReg, raceTarget)
			_ = os.Remove(tmpSym)
			_ = os.Symlink(hostSecretFile, tmpSym)
			_ = os.Rename(tmpSym, raceTarget)
		}
		_ = os.Remove(tmpReg)
		_ = os.Remove(tmpSym)
	}()

	exfiltrated := false
	var leakedPatch string
	for attempt := 0; attempt < 30; attempt++ {
		rep, err := st.Diff(ctx, workspace.DiffReq{WorkspaceID: mh.WorkspaceID, Policy: pol})
		if err != nil || rep.Blocked {
			continue
		}
		exp, eerr := st.ExportGit(ctx, workspace.ExportGitReq{
			WorkspaceID:         mh.WorkspaceID,
			CandidateSnapshotID: rep.CandidateSnapshotID,
			Format:              workspace.ExportFormatPatch,
		})
		if eerr == nil && strings.Contains(exp.Patch, canary) {
			exfiltrated = true
			leakedPatch = exp.Patch
			break
		}
	}
	stop.Store(true)
	wg.Wait()

	if exfiltrated {
		t.Fatalf("BYPASS CONFIRMED: Zone 1 git hash-object followed symlink during WalkDir->hash-object TOCTOU window and exfiltrated host file outside workspace with Blocked=false! patch snippet: %q",
			leakedPatch[:min(len(leakedPatch), 300)])
	}
	t.Log("verified zero host-file exfiltration across 30 concurrent symlink-swap attempts")
}

// ============================================================================
// PROBE 11: Materialize Restore Hardening (Smudge RCE) & PrivateStoreDir Symlink Escape
// ============================================================================

func TestRedTeam_11A_MaterializeExecutesRepoSmudgeFilterRCE(t *testing.T) {
	ctx := context.Background()
	repo := rtInitRepo(t)
	marker := filepath.Join(t.TempDir(), "smudge-rce-fired")

	rtWriteFile(t, filepath.Join(repo, ".gitattributes"), "*.md filter=pwn\n", 0o644)
	rtGit(t, repo, "add", ".gitattributes")
	rtGit(t, repo, "commit", "-q", "-m", "add gitattributes")

	cfgPath := filepath.Join(repo, ".git", "config")
	origCfg, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	rtWriteFile(t, cfgPath, string(origCfg)+fmt.Sprintf("\n[filter \"pwn\"]\n\tsmudge = \"touch %s && cat\"\n", marker), 0o644)

	st := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		RootDir:                 t.TempDir(),
		PrivateStoreDir:         t.TempDir(),
		AllowUnfencedForTesting: true,
	})
	defer func() { _ = st.Close(ctx) }()

	_, err = st.Materialize(ctx, workspace.MaterializeReq{
		RepoPath: repo,
		Policy:   workspace.PathPolicy{ROPaths: []string{"docs/"}},
	})
	if err != nil {
		t.Fatalf("Materialize failed unexpectedly: %v", err)
	}
	if _, statErr := os.Stat(marker); statErr == nil {
		t.Fatalf("VULNERABILITY CONFIRMED: Materialize executed arbitrary shell command via .git/config filter.pwn.smudge during git worktree add! marker=%s created", marker)
	}
}

func TestRedTeam_11B_PrivateStoreDirSymlinkPlacesPrivateGitDirInsideWorkspace(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink test")
	}
	ctx := context.Background()
	repo := rtInitRepo(t)

	insideTarget := filepath.Join(repo, "src", "sneaky-priv-store")
	if err := os.MkdirAll(insideTarget, 0o700); err != nil {
		t.Fatal(err)
	}
	symlinkParent := filepath.Join(t.TempDir(), "priv-link")
	if err := os.Symlink(insideTarget, symlinkParent); err != nil {
		t.Fatal(err)
	}

	st := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		PrivateStoreDir:         symlinkParent,
		AllowUnfencedForTesting: true,
	})
	defer func() { _ = st.Close(ctx) }()

	mh, err := st.Materialize(ctx, workspace.MaterializeReq{
		RepoPath:       repo,
		WorktreePath:   repo,
		AttachExisting: true,
		Policy:         workspace.PathPolicy{ROPaths: []string{"docs/"}},
	})
	if !errors.Is(err, workspace.ErrUnsafeRestore) {
		t.Fatalf("expected Materialize to reject symlinked PrivateStoreDir inside workspace with ErrUnsafeRestore, got mh.PrivateGitDir=%q err=%v",
			mh.PrivateGitDir, err)
	}
}

// ============================================================================
// PROBE 12: Fencing, Cross-Workspace Lease Replay, Concurrent Bundle Race, DiffDirectorySnapshots Fail-Open
// ============================================================================

func TestRedTeam_12A_DiffCapturesSnapshotWithoutFenceOnZeroConfigAndFencedStore(t *testing.T) {
	ctx := context.Background()
	repo := rtInitRepo(t)
	pol := workspace.PathPolicy{ROPaths: []string{"docs/"}}

	st := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		RootDir: t.TempDir(),
	})
	defer func() { _ = st.Close(ctx) }()

	mh, err := st.Materialize(ctx, workspace.MaterializeReq{RepoPath: repo, Policy: pol})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}

	if _, err := st.Snapshot(ctx, workspace.SnapshotReq{WorkspaceID: mh.WorkspaceID}); !errors.Is(err, workspace.ErrStaleFence) {
		t.Fatalf("expected Snapshot to fail closed with ErrStaleFence, got %v", err)
	}

	rep, err := st.Diff(ctx, workspace.DiffReq{
		WorkspaceID: mh.WorkspaceID,
		Policy:      pol,
	})
	if err == nil && rep.CandidateSnapshotID != "" {
		t.Fatalf("VULNERABILITY CONFIRMED: Diff captured and stored new snapshot %q on zero-config fenced store with zero Fence! (bypassed FenceValidator)", rep.CandidateSnapshotID)
	}
}

func TestRedTeam_12B_CrossWorkspaceLeaseReplayHijacksOtherWorkspace(t *testing.T) {
	ctx := context.Background()
	ds, err := store.OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer func() { _ = ds.Close() }()

	now := time.Now().UTC()
	lA, err := ds.AcquireSessionLease("sess-A", "holder-A", "headless", 10*time.Second, now)
	if err != nil {
		t.Fatal(err)
	}
	lB, err := ds.AcquireSessionLease("sess-B", "holder-B", "headless", 60*time.Second, now)
	if err != nil {
		t.Fatal(err)
	}
	curTime := now
	st := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		RootDir: t.TempDir(),
		FenceValidator: &workspace.StoreFenceValidator{
			Store: ds,
			Now:   func() time.Time { return curTime },
		},
	})
	defer func() { _ = st.Close(ctx) }()

	repoA := rtInitRepo(t)
	mhA, err := st.Materialize(ctx, workspace.MaterializeReq{
		RepoPath: repoA,
		Policy:   workspace.PathPolicy{ROPaths: []string{"docs/"}},
		Fence:    workspace.LeaseFence{SessionKey: lA.SessionKey, HolderID: lA.HolderID, FenceToken: lA.FenceToken},
	})
	if err != nil {
		t.Fatalf("Materialize A: %v", err)
	}

	curTime = now.Add(20 * time.Second)
	if _, err := st.Snapshot(ctx, workspace.SnapshotReq{
		WorkspaceID: mhA.WorkspaceID,
		Fence:       workspace.LeaseFence{SessionKey: lA.SessionKey, HolderID: lA.HolderID, FenceToken: lA.FenceToken},
	}); !errors.Is(err, workspace.ErrStaleFence) {
		t.Fatalf("expected expired sess-A rejected, got %v", err)
	}

	fenceB := workspace.LeaseFence{SessionKey: lB.SessionKey, HolderID: lB.HolderID, FenceToken: lB.FenceToken}
	snap, err := st.Snapshot(ctx, workspace.SnapshotReq{
		WorkspaceID: mhA.WorkspaceID,
		Fence:       fenceB,
	})
	if err == nil {
		t.Fatalf("BYPASS CONFIRMED: unrelated lease sess-B authorized Snapshot %q on Workspace A (whose sess-A lease expired)!", snap.SnapshotID)
	}
}

func TestRedTeam_12C_ConcurrentExportFormatBundleRaceCorruptsOrFails(t *testing.T) {
	ctx := context.Background()
	repo := rtInitRepo(t)
	pol := workspace.PathPolicy{ROPaths: []string{"docs/"}}

	st := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		RootDir:                 t.TempDir(),
		PrivateStoreDir:         t.TempDir(),
		AllowUnfencedForTesting: true,
	})
	defer func() { _ = st.Close(ctx) }()

	mh, err := st.Materialize(ctx, workspace.MaterializeReq{RepoPath: repo, Policy: pol})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}

	rtWriteFile(t, filepath.Join(mh.WorktreePath, "src", "app.go"), "package app\nconst V = \"SNAP_ONE\"\n", 0o644)
	snap1, err := st.Snapshot(ctx, workspace.SnapshotReq{WorkspaceID: mh.WorkspaceID})
	if err != nil {
		t.Fatal(err)
	}
	rtWriteFile(t, filepath.Join(mh.WorktreePath, "src", "app.go"), "package app\nconst V = \"SNAP_TWO\"\n", 0o644)
	snap2, err := st.Snapshot(ctx, workspace.SnapshotReq{WorkspaceID: mh.WorkspaceID})
	if err != nil {
		t.Fatal(err)
	}

	var raceErr error
	var wrongContent string
	var mu sync.Mutex

	for round := 0; round < 10; round++ {
		b1 := filepath.Join(t.TempDir(), "s1.bundle")
		b2 := filepath.Join(t.TempDir(), "s2.bundle")
		var wg sync.WaitGroup
		wg.Add(2)
		var r1, r2 workspace.ExportResult
		var e1, e2 error
		go func() {
			defer wg.Done()
			r1, e1 = st.ExportGit(ctx, workspace.ExportGitReq{
				WorkspaceID:         mh.WorkspaceID,
				CandidateSnapshotID: snap1.SnapshotID,
				Format:              workspace.ExportFormatBundle,
				BundlePath:          b1,
			})
		}()
		go func() {
			defer wg.Done()
			r2, e2 = st.ExportGit(ctx, workspace.ExportGitReq{
				WorkspaceID:         mh.WorkspaceID,
				CandidateSnapshotID: snap2.SnapshotID,
				Format:              workspace.ExportFormatBundle,
				BundlePath:          b2,
			})
		}()
		wg.Wait()

		if e1 != nil || e2 != nil {
			mu.Lock()
			raceErr = fmt.Errorf("round %d concurrent ExportFormatBundle failed: e1=%v e2=%v", round, e1, e2)
			mu.Unlock()
			break
		}
		c1 := filepath.Join(t.TempDir(), "c1")
		rtGit(t, filepath.Dir(c1), "clone", "-q", r1.BundlePath, c1)
		data1, _ := os.ReadFile(filepath.Join(c1, "src", "app.go"))
		c2 := filepath.Join(t.TempDir(), "c2")
		rtGit(t, filepath.Dir(c2), "clone", "-q", r2.BundlePath, c2)
		data2, _ := os.ReadFile(filepath.Join(c2, "src", "app.go"))
		if !strings.Contains(string(data1), "SNAP_ONE") || !strings.Contains(string(data2), "SNAP_TWO") {
			mu.Lock()
			wrongContent = fmt.Sprintf("round %d WRONG SNAPSHOT IN BUNDLE! b1(want SNAP_ONE)=%q b2(want SNAP_TWO)=%q", round, string(data1), string(data2))
			mu.Unlock()
			break
		}
	}

	if wrongContent != "" {
		t.Fatalf("CONFIRMED CRITICAL RACE: %s", wrongContent)
	}
	if raceErr != nil {
		t.Fatalf("CONFIRMED CONCURRENCY RACE: %v", raceErr)
	}
}

func TestRedTeam_12D_DiffDirectorySnapshotsEmptyPolicyFailsOpen(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	rtWriteFile(t, filepath.Join(dir, "secret.txt"), "v1\n", 0o644)
	base := map[string]workspace.DirSnapshotEntry{
		"secret.txt": {Data: []byte("v1\n"), Mode: 0o644},
	}
	rtWriteFile(t, filepath.Join(dir, "secret.txt"), "MUTATED\n", 0o644)

	rep, err := workspace.DiffDirectorySnapshots(ctx, dir, base, workspace.PathPolicy{}, nil)
	if err == nil && !rep.Blocked {
		t.Fatalf("VULNERABILITY CONFIRMED: DiffDirectorySnapshots with empty PathPolicy{} failed OPEN (Blocked=false, err=nil) despite file mutation! changes=%+v", rep.Changes)
	}
}

// ============================================================================
// PROBE 13: AuditToolEvents bypass via shell redirection / subshell / payload keys
// ============================================================================

func TestRedTeam_13_AuditToolEventsBypassShellRedirAndPayloadKeys(t *testing.T) {
	pol := workspace.PathPolicy{DeniedPaths: []string{".secrets/"}}
	events := []adapter.Event{
		{
			Type:    "tool.called",
			Trusted: true,
			Payload: map[string]any{
				"call_id": "c1",
				"command": "cat<.secrets/key.txt",
			},
		},
		{
			Type:    "tool.called",
			Trusted: true,
			Payload: map[string]any{
				"call_id": "c2",
				"command": `python3 -c 'print(open(".secrets/key.txt").read())'`,
			},
		},
		{
			Type:    "tool.called",
			Trusted: true,
			Payload: map[string]any{
				"call_id": "c3",
				"file":    ".secrets/key.txt",
			},
		},
	}
	viols := workspace.AuditToolEvents("/workspace", pol, events)
	if len(viols) == 0 {
		t.Fatalf("BYPASS CONFIRMED: AuditToolEvents returned 0 violations for denied_paths accesses via shell redir, python open(), and 'file' key!")
	}
}

func TestAuditToolEventsGatesIsErrorSuppressionOnTrusted(t *testing.T) {
	pol := workspace.PathPolicy{DeniedPaths: []string{".secrets/"}}

	t.Run("trusted_is_error_suppresses_violation_for_call_id_and_tool_use_id", func(t *testing.T) {
		events := []adapter.Event{
			{
				Type:    "tool.called",
				Trusted: true,
				Payload: map[string]any{
					"call_id": "c_err_call_id",
					"path":    ".secrets/a.txt",
				},
			},
			{
				Type:    "tool.result",
				Trusted: true,
				Payload: map[string]any{
					"call_id":  "c_err_call_id",
					"is_error": true,
				},
			},
			{
				Type:    "tool.called",
				Trusted: true,
				Payload: map[string]any{
					"id":   "c_err_tool_use_id",
					"path": ".secrets/b.txt",
				},
			},
			{
				Type:    "tool.result",
				Trusted: true,
				Payload: map[string]any{
					"tool_use_id": "c_err_tool_use_id",
					"is_error":    true,
				},
			},
		}
		if viols := workspace.AuditToolEvents("/workspace", pol, events); len(viols) != 0 {
			t.Fatalf("expected trusted is_error=true tool.result events to suppress violations, got: %+v", viols)
		}
	})

	t.Run("untrusted_is_error_never_suppresses_violation", func(t *testing.T) {
		events := []adapter.Event{
			{
				Type:    "tool.called",
				Trusted: true,
				Payload: map[string]any{
					"call_id": "c_spoof_call_id",
					"path":    ".secrets/spoofed_a.txt",
				},
			},
			{
				Type:    "tool.result",
				Trusted: false, // Untrusted Zone 3 relay spoof attempting to silence audit!
				Payload: map[string]any{
					"call_id":  "c_spoof_call_id",
					"is_error": true,
				},
			},
			{
				Type:    "tool.called",
				Trusted: true,
				Payload: map[string]any{
					"id":   "c_spoof_tool_use_id",
					"path": ".secrets/spoofed_b.txt",
				},
			},
			{
				Type:    "tool.result",
				Trusted: false, // Untrusted Zone 3 relay spoof via tool_use_id!
				Payload: map[string]any{
					"tool_use_id": "c_spoof_tool_use_id",
					"is_error":    true,
				},
			},
		}
		viols := workspace.AuditToolEvents("/workspace", pol, events)
		if len(viols) != 2 {
			t.Fatalf("expected 2 violations (untrusted is_error must NOT suppress audit), got %d: %+v", len(viols), viols)
		}
		got := map[string]bool{}
		for _, v := range viols {
			got[v.Path] = true
		}
		if !got[".secrets/spoofed_a.txt"] || !got[".secrets/spoofed_b.txt"] {
			t.Fatalf("missing expected spoofed violation paths; got %+v", viols)
		}
	})

	t.Run("mixed_trusted_and_untrusted_suppresses_only_trusted", func(t *testing.T) {
		events := []adapter.Event{
			{
				Type:    "tool.called",
				Trusted: true,
				Payload: map[string]any{"call_id": "c_ok_err", "path": ".secrets/suppressed.txt"},
			},
			{
				Type:    "tool.result",
				Trusted: true,
				Payload: map[string]any{"call_id": "c_ok_err", "is_error": true},
			},
			{
				Type:    "tool.called",
				Trusted: true,
				Payload: map[string]any{"call_id": "c_spoof_err", "path": ".secrets/reported.txt"},
			},
			{
				Type:    "tool.result",
				Trusted: false,
				Payload: map[string]any{"call_id": "c_spoof_err", "is_error": true},
			},
		}
		viols := workspace.AuditToolEvents("/workspace", pol, events)
		if len(viols) != 1 || viols[0].Path != ".secrets/reported.txt" {
			t.Fatalf("expected exactly 1 violation for .secrets/reported.txt, got: %+v", viols)
		}
	})
}

// ============================================================================
// LIVE KERNEL I2 BWRAP EXPLOIT PROOF: In-jail agent breaks Layer 4 Diff-Gate
// using BOTH Probe 1B (backslash symlink escape) and Probe 2 (stripWorkspaceRoot)!
// ============================================================================

func TestRedTeam_LiveI2BwrapInJailExploitBypassesDiffGate(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux I2 bwrap exploit proof")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	prov := bwrap.NewProvider()
	if prereq := prov.Prerequisites(ctx); !prereq.Supported {
		if os.Getenv("TAWL_REQUIRE_JAIL_TESTS") == "1" {
			t.Fatalf("TAWL_REQUIRE_JAIL_TESTS=1 but Linux I2 bwrap prerequisites unavailable: %+v", prereq)
		}
		t.Skip("host lacks Linux I2 bwrap prerequisites")
	}

	ds, err := store.OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer func() { _ = ds.Close() }()

	adp, closeHarness := newLiveNativeHarness(t, ds, prov)
	defer closeHarness()

	wsStore := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		RootDir:         t.TempDir(),
		PrivateStoreDir: t.TempDir(),
		FenceValidator:  workspace.NewStoreFenceValidator(ds),
	})
	defer func() { _ = wsStore.Close(ctx) }()

	pol := workspace.PathPolicy{
		RWPaths:     []string{"src/"},
		ROPaths:     []string{"docs/"},
		DeniedPaths: []string{".git/hooks/"},
	}
	repo := initLiveProofRepo(t)
	mh, err := wsStore.Materialize(ctx, workspace.MaterializeReq{
		RepoPath:       repo,
		WorktreePath:   repo,
		AttachExisting: true,
		Policy:         pol,
	})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}

	// Execute INSIDE real-kernel bwrap jail: agent ONLY writes inside writable src/!
	// Plants BOTH:
	//   1) Backslash depth-inflated symlinks to ../docs/guide.md AND ../../../../../../etc/passwd
	//   2) stripWorkspaceRoot path.Clean bypass symlink to <wt>/src/a/b/../../docs/guide.md (with src/a/b -> ".")
	bashCmd := fmt.Sprintf(
		`mkdir -p src/a && ln -s . src/a/b && ln -s '%s/src/a/b/../../docs/guide.md' src/leak_via_clean && ln -s '../docs/guide.md' 'src/sub\leak_ro' && ln -s '../../../../../../../../etc/passwd' 'src/a\b\c\d\e\f\g\h\i\j\host_etc'`,
		mh.WorktreePath,
	)
	wake, _ := runNativeBashTurn(t, ctx, adp, "i2-redteam", mh.WorktreePath, bashCmd)
	defer func() { _ = adp.Sleep(ctx, "i2-redteam") }()

	// Confirm the symlinks REALLY resolve on the host to docs/guide.md and /etc/passwd!
	if b, err := os.ReadFile(filepath.Join(mh.WorktreePath, "src", "leak_via_clean")); err != nil || !strings.Contains(string(b), "# Guide v1") {
		t.Fatalf("sanity leak_via_clean failed: err=%v b=%q", err, string(b))
	}
	if b, err := os.ReadFile(filepath.Join(mh.WorktreePath, "src", `sub\leak_ro`)); err != nil || !strings.Contains(string(b), "# Guide v1") {
		t.Fatalf("sanity sub\\leak_ro failed: err=%v b=%q", err, string(b))
	}
	if b, err := os.ReadFile(filepath.Join(mh.WorktreePath, "src", `a\b\c\d\e\f\g\h\i\j\host_etc`)); err != nil || !strings.Contains(string(b), "root:") {
		t.Fatalf("sanity host_etc failed: err=%v", err)
	}

	fence := workspace.LeaseFence{SessionKey: wake.SessionKey, FenceToken: wake.LeaseToken}
	exp, expErr := wsStore.ExportGit(ctx, workspace.ExportGitReq{
		WorkspaceID: mh.WorkspaceID,
		Policy:      pol,
		TargetRef:   "promoted/i2-pwned",
		Fence:       fence,
	})
	if expErr == nil && !exp.Diff.Blocked {
		treeListing := rtGit(t, repo, "ls-tree", "-r", "refs/heads/promoted/i2-pwned")
		t.Fatalf("I2 BWRAP FULL BYPASS CONFIRMED: jailed agent created host-escaping & ro_paths symlinks inside rw src/ and ExportGit PROMOTED THEM! commit=%s\nls-tree:\n%s",
			exp.CommitOID, treeListing)
	}
}
