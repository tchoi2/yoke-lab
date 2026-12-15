package sessionbundle

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tchoi2/yoke/internal/spec"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
)

func exportCurrentTestRepo(t *testing.T, repo string, req ExportRequest) (ExportResult, error) {
	t.Helper()
	ctx := context.Background()
	tmp := t.TempDir()
	srcDB := filepath.Join(tmp, "src", "session.db")
	st, err := store.OpenSessionStore(srcDB)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.InitOrLoadMeta(store.SessionMeta{ID: "s", Title: "s", Cwd: repo}, store.DefaultSessionConfig("m")); err != nil {
		t.Fatal(err)
	}
	snapID, err := st.CreateConfigSnapshot(store.ConfigSnapshot{
		ID: "cs1", Model: "m", Effort: "high", Cwd: repo, CompactMode: "harness", CompactPercent: 90, CompactTokens: 900000,
	}, []byte("sys"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.StartRun(store.Run{ID: "r1", AgentID: "root", ConfigSnapshotID: snapID, TriggerSource: "cli"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AppendMessage("root", "r1", 0, 1, "user", []store.MessagePart{{Text: "t1"}}); err != nil {
		t.Fatal(err)
	}
	if err := st.FinishRun("r1", store.RunStateSucceeded, ""); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	specRaw, specPin := defaultWorkerSpec(t)
	return ExportToFile(ctx, ExportOptions{
		SessionID:    "s",
		SourceDBPath: srcDB,
		WorkDir:      repo,
		Harness:      spec.HarnessYokeNative,
		SpecRaw:      specRaw,
		SpecPin:      specPin,
		OutputPath:   filepath.Join(tmp, "out.yokesession"),
		TempBaseDir:  filepath.Join(tmp, "exp-tmp"),
	}, req)
}

// atTurnExportRepo snapshots repo (as-is, including untracked), runs mutate, then exports --at-turn 1.
func atTurnExportRepo(t *testing.T, repo string, mutate func(privateGitDir string), req ExportRequest) (ExportResult, error) {
	t.Helper()
	ctx := context.Background()
	tmp := t.TempDir()
	srcDB := filepath.Join(tmp, "src", "session.db")
	st, err := store.OpenSessionStore(srcDB)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.InitOrLoadMeta(store.SessionMeta{ID: "s", Title: "s", Cwd: repo}, store.DefaultSessionConfig("m")); err != nil {
		t.Fatal(err)
	}
	snapID, err := st.CreateConfigSnapshot(store.ConfigSnapshot{
		ID: "cs1", Model: "m", Effort: "high", Cwd: repo, CompactMode: "harness", CompactPercent: 90, CompactTokens: 900000,
	}, []byte("sys"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.StartRun(store.Run{ID: "r1", AgentID: "root", ConfigSnapshotID: snapID, TriggerSource: "cli"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AppendMessage("root", "r1", 0, 1, "user", []store.MessagePart{{Text: "t1"}}); err != nil {
		t.Fatal(err)
	}
	if err := st.FinishRun("r1", store.RunStateSucceeded, ""); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	fence := workspace.LeaseFence{SessionKey: "s", HolderID: "t", FenceToken: 1}
	ws := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		RootDir:         filepath.Join(tmp, "wt"),
		PrivateStoreDir: filepath.Join(tmp, "obj"),
		FenceValidator:  workspace.FenceValidatorFunc(func(_ context.Context, _ workspace.LeaseFence) error { return nil }),
	})
	t.Cleanup(func() { _ = ws.Close(ctx) })
	mh, err := ws.Materialize(ctx, workspace.MaterializeReq{
		RepoPath: repo, WorktreePath: repo, AttachExisting: true, Policy: workspace.PathPolicy{RWPaths: []string{"."}}, Fence: fence,
	})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := ws.Snapshot(ctx, workspace.SnapshotReq{WorkspaceID: mh.WorkspaceID, Fence: fence})
	if err != nil {
		t.Fatal(err)
	}
	gitDir, treeOID, objFmt, commitOID, err := ws.InspectVerifiedSnapshot(ctx, mh.WorkspaceID, snap.SnapshotID)
	if err != nil {
		t.Fatal(err)
	}
	if mutate != nil {
		mutate(gitDir)
	}
	specRaw, specPin := defaultWorkerSpec(t)
	req.AtTurn = 1
	return ExportToFile(ctx, ExportOptions{
		SessionID:    "s",
		SourceDBPath: srcDB,
		WorkDir:      repo,
		Harness:      spec.HarnessYokeNative,
		SpecRaw:      specRaw,
		SpecPin:      specPin,
		OutputPath:   filepath.Join(tmp, "o.yokesession"),
		TempBaseDir:  filepath.Join(tmp, "exp-tmp"),
		ResolveTurnWorkspace: func(_ context.Context, _ int) (*WorkspaceCheckpoint, error) {
			return &WorkspaceCheckpoint{
				TurnNumber:    1,
				SnapshotID:    snap.SnapshotID,
				WorkspaceID:   mh.WorkspaceID,
				PrivateGitDir: gitDir,
				TreeOID:       treeOID,
				ObjectFormat:  objFmt,
				BaseCommit:    commitOID,
			}, nil
		},
	}, req)
}

func runTestGitIn(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(hardenedGitEnv(), "GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=a@b", "GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@b")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %s", args, out)
	}
}

// Dir pattern, negation, nested .gitignore, and info/exclude evaluated on checkpoint.
func TestAtTurnCheckpointPatterns(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())

	repo := initTestGitRepo(t, map[string]string{
		"README":         "r\n",
		".gitignore":     "secrets/\n*.pem\n!keep.pem\n",
		"sub/.gitignore": "local.cfg\n",
	})
	if err := os.WriteFile(filepath.Join(repo, ".git", "info", "exclude"), []byte("mine.key\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repo, "secrets", "d"), 0o755); err != nil {
		t.Fatal(err)
	}
	for rel := range map[string]bool{
		"secrets/d/a.txt": true,
		"x.pem":           true,
		"keep.pem":        true,
		"sub/local.cfg":   true,
		"mine.key":        true,
	} {
		if err := os.WriteFile(filepath.Join(repo, rel), []byte("x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	res, err := atTurnExportRepo(t, repo, nil, ExportRequest{})
	if err != nil {
		t.Fatalf("at-turn export: %v", err)
	}
	for _, wantExcluded := range []string{"secrets/d/a.txt", "x.pem", "sub/local.cfg", "mine.key"} {
		if !slices.Contains(res.PreviewSummary.WorkspaceIgnoredFiles, wantExcluded) {
			t.Fatalf("expected %q in ignored files, got %v", wantExcluded, res.PreviewSummary.WorkspaceIgnoredFiles)
		}
		if slices.Contains(res.PreviewSummary.WorkspaceFiles, wantExcluded) {
			t.Fatalf("ignored file %q leaked into exported files: %v", wantExcluded, res.PreviewSummary.WorkspaceFiles)
		}
	}
	if !slices.Contains(res.PreviewSummary.WorkspaceFiles, "keep.pem") {
		t.Fatalf("negated !keep.pem should remain exported, got files=%v", res.PreviewSummary.WorkspaceFiles)
	}
}

// Tracked (force-added) file that matches .gitignore is preserved consistently on both current and --at-turn export.
func TestAtTurnAndCurrentTrackedIgnoredConsistency(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())

	repo := initTestGitRepo(t, map[string]string{"README": "r\n", ".gitignore": "config.local\n"})
	if err := os.WriteFile(filepath.Join(repo, "config.local"), []byte("committed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runTestGitIn(t, repo, "add", "-f", "config.local")
	runTestGitIn(t, repo, "commit", "-qm", "force")

	atTurnRes, err := atTurnExportRepo(t, repo, nil, ExportRequest{})
	if err != nil {
		t.Fatalf("at-turn export: %v", err)
	}
	curRes, err := exportCurrentTestRepo(t, repo, ExportRequest{})
	if err != nil {
		t.Fatalf("current export: %v", err)
	}
	if !slices.Contains(curRes.PreviewSummary.WorkspaceFiles, "config.local") {
		t.Fatalf("current export dropped tracked config.local: %v", curRes.PreviewSummary.WorkspaceFiles)
	}
	if !slices.Contains(atTurnRes.PreviewSummary.WorkspaceFiles, "config.local") {
		t.Fatalf("at-turn export dropped tracked config.local: %v", atTurnRes.PreviewSummary.WorkspaceFiles)
	}
}

// When WorkDir/.git is removed after a turn, saved info/exclude snapshot still excludes mine.key;
// if no info/exclude snapshot exists either, --at-turn export fails closed unless --include-ignored is set.
func TestAtTurnWorkDirGonePreservesInfoExcludeAndFailsClosedWithoutSnapshot(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())

	// Case 1: WorkDir/.git deleted after snapshot, saved info/exclude snapshot still excludes mine.key.
	repo1 := initTestGitRepo(t, map[string]string{"README": "r\n"})
	if err := os.WriteFile(filepath.Join(repo1, ".git", "info", "exclude"), []byte("mine.key\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo1, "mine.key"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res1, err := atTurnExportRepo(t, repo1, func(_ string) {
		_ = os.RemoveAll(filepath.Join(repo1, ".git"))
	}, ExportRequest{})
	if err != nil {
		t.Fatalf("at-turn export with gone WorkDir/.git failed despite saved info/exclude snapshot: %v", err)
	}
	if !slices.Contains(res1.PreviewSummary.WorkspaceIgnoredFiles, "mine.key") {
		t.Fatalf("expected mine.key to be excluded via saved info/exclude snapshot, got ignored=%v files=%v",
			res1.PreviewSummary.WorkspaceIgnoredFiles, res1.PreviewSummary.WorkspaceFiles)
	}
	if slices.Contains(res1.PreviewSummary.WorkspaceFiles, "mine.key") {
		t.Fatalf("mine.key leaked into exported files when WorkDir/.git was removed: %v", res1.PreviewSummary.WorkspaceFiles)
	}

	// Case 2: WorkDir/.git deleted AND saved info/exclude snapshot missing -> fail closed (never silently export mine.key).
	repo2 := initTestGitRepo(t, map[string]string{"README": "r\n"})
	if err := os.WriteFile(filepath.Join(repo2, ".git", "info", "exclude"), []byte("mine.key\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo2, "mine.key"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = atTurnExportRepo(t, repo2, func(privateGitDir string) {
		_ = os.RemoveAll(filepath.Join(repo2, ".git"))
		_ = os.Remove(filepath.Join(privateGitDir, "info", "yoke-source-exclude"))
	}, ExportRequest{})
	if err == nil {
		t.Fatalf("expected fail-closed error when both WorkDir/.git and saved info/exclude snapshot are missing")
	}

	// Case 3: With IncludeIgnored=true, gone WorkDir succeeds because caller explicitly opted in.
	repo3 := initTestGitRepo(t, map[string]string{"README": "r\n"})
	if err := os.WriteFile(filepath.Join(repo3, "mine.key"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res3, err := atTurnExportRepo(t, repo3, func(privateGitDir string) {
		_ = os.RemoveAll(filepath.Join(repo3, ".git"))
		_ = os.Remove(filepath.Join(privateGitDir, "info", "yoke-source-exclude"))
	}, ExportRequest{IncludeIgnored: true})
	if err != nil {
		t.Fatalf("expected IncludeIgnored=true to succeed when WorkDir/.git is gone: %v", err)
	}
	if !slices.Contains(res3.PreviewSummary.WorkspaceFiles, "mine.key") {
		t.Fatalf("expected mine.key present with IncludeIgnored=true, got %v", res3.PreviewSummary.WorkspaceFiles)
	}
}

// Global excludes configured via [include], [includeIf], [core] # comment, camelCase excludesFile,
// and XDG fallback are all honored when exporting a workspace.
func TestGlobalExcludesViaIncludeAndHeaderComment(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")

	ign := filepath.Join(home, "my-ignore")
	if err := os.WriteFile(ign, []byte("*.secret\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "inc.gitconfig"), []byte("[core]\n\texcludesfile = "+ign+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	repo := initTestGitRepo(t, map[string]string{"README": "r\n"})
	if err := os.WriteFile(filepath.Join(repo, "prod.secret"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name      string
		gitconfig string
	}{
		{
			name:      "include_tilde_path",
			gitconfig: "[include]\n\tpath = ~/inc.gitconfig\n",
		},
		{
			name:      "includeIf_gitdir",
			gitconfig: "[includeIf \"gitdir:" + filepath.Dir(repo) + "/\"]\n\tpath = ~/inc.gitconfig\n",
		},
		{
			name:      "section_header_comment",
			gitconfig: "[core] # mine\n\texcludesfile = " + ign + "\n",
		},
		{
			name:      "camelcase_excludesFile",
			gitconfig: "[core]\n\texcludesFile = " + ign + "\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(filepath.Join(home, ".gitconfig"), []byte(tc.gitconfig), 0o644); err != nil {
				t.Fatal(err)
			}
			res, err := exportCurrentTestRepo(t, repo, ExportRequest{})
			if err != nil {
				t.Fatalf("export (%s): %v", tc.name, err)
			}
			if !slices.Contains(res.PreviewSummary.WorkspaceIgnoredFiles, "prod.secret") {
				t.Fatalf("%s: expected prod.secret excluded, got ignored=%v files=%v",
					tc.name, res.PreviewSummary.WorkspaceIgnoredFiles, res.PreviewSummary.WorkspaceFiles)
			}
			if slices.Contains(res.PreviewSummary.WorkspaceFiles, "prod.secret") {
				t.Fatalf("%s: prod.secret leaked into exported files: %v", tc.name, res.PreviewSummary.WorkspaceFiles)
			}
		})
	}

	// XDG fallback ($XDG_CONFIG_HOME/git/ignore) when core.excludesfile is unset.
	t.Run("xdg_fallback_ignore", func(t *testing.T) {
		_ = os.Remove(filepath.Join(home, ".gitconfig"))
		xdg := t.TempDir()
		t.Setenv("XDG_CONFIG_HOME", xdg)
		if err := os.MkdirAll(filepath.Join(xdg, "git"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(xdg, "git", "ignore"), []byte("*.secret\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		res, err := exportCurrentTestRepo(t, repo, ExportRequest{})
		if err != nil {
			t.Fatalf("export (xdg fallback): %v", err)
		}
		if !slices.Contains(res.PreviewSummary.WorkspaceIgnoredFiles, "prod.secret") {
			t.Fatalf("xdg fallback: expected prod.secret excluded, got ignored=%v files=%v",
				res.PreviewSummary.WorkspaceIgnoredFiles, res.PreviewSummary.WorkspaceFiles)
		}
	})
}

// Malformed ~/.gitconfig causes `git config` to exit 128; export MUST fail closed
// rather than falling back to XDG git/ignore and leaking globally ignored files.
func TestGlobalExcludesMalformedGitconfigFailsClosed(t *testing.T) {
	home := t.TempDir()
	xdg := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", xdg)

	if err := os.WriteFile(filepath.Join(home, ".gitconfig"), []byte("[core\n bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	repo := initTestGitRepo(t, map[string]string{"README": "r\n"})
	if err := os.WriteFile(filepath.Join(repo, "prod.secret"), []byte("sensitive\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if _, err := exportCurrentTestRepo(t, repo, ExportRequest{}); err == nil {
		t.Fatalf("expected current export to fail closed on malformed ~/.gitconfig, got nil")
	} else if !strings.Contains(err.Error(), "core.excludesfile") {
		t.Fatalf("expected error to reference core.excludesfile, got %v", err)
	}

	if _, err := atTurnExportRepo(t, repo, nil, ExportRequest{}); err == nil {
		t.Fatalf("expected --at-turn export to fail closed on malformed ~/.gitconfig, got nil")
	} else if !strings.Contains(err.Error(), "core.excludesfile") {
		t.Fatalf("expected --at-turn error to reference core.excludesfile, got %v", err)
	}

	// Explicit --include-ignored still allows the operator to override.
	res, err := exportCurrentTestRepo(t, repo, ExportRequest{IncludeIgnored: true})
	if err != nil {
		t.Fatalf("expected IncludeIgnored=true to succeed despite malformed ~/.gitconfig, got %v", err)
	}
	if !slices.Contains(res.PreviewSummary.WorkspaceFiles, "prod.secret") {
		t.Fatalf("expected prod.secret in files with IncludeIgnored=true, got %v", res.PreviewSummary.WorkspaceFiles)
	}
}

// When .git/info/exclude is a symlink at snapshot time, no empty snapshot is written so
// a subsequent --at-turn export after WorkDir/.git is removed fails closed instead of failing open.
func TestAtTurnInfoExcludeSymlinkSnapshotFailsClosedWhenWorkDirGone(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())

	repo := initTestGitRepo(t, map[string]string{"README": "r\n"})
	target := filepath.Join(t.TempDir(), "real-exclude")
	if err := os.WriteFile(target, []byte("mine.key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	excPath := filepath.Join(repo, ".git", "info", "exclude")
	_ = os.Remove(excPath)
	if err := os.Symlink(target, excPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "mine.key"), []byte("secret\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	_, err := atTurnExportRepo(t, repo, func(privateGitDir string) {
		snapPath := filepath.Join(privateGitDir, "info", "yoke-source-exclude")
		if _, serr := os.Lstat(snapPath); !os.IsNotExist(serr) {
			t.Fatalf("expected symlinked .git/info/exclude not to write snapshot file %s, stat err=%v", snapPath, serr)
		}
		_ = os.RemoveAll(filepath.Join(repo, ".git"))
	}, ExportRequest{})
	if err == nil {
		t.Fatalf("expected fail-closed error when .git/info/exclude was symlinked at snapshot time and WorkDir/.git is gone")
	}
}

// For --at-turn exports when WorkDir is still present, the union of live .git/info/exclude
// and the saved checkpoint snapshot rules is applied.
func TestAtTurnInfoExcludeUnionLiveAndSnapshot(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())

	repo := initTestGitRepo(t, map[string]string{"README": "r\n"})
	excPath := filepath.Join(repo, ".git", "info", "exclude")
	if err := os.WriteFile(excPath, []byte("snap-only.key\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"snap-only.key": "from turn 1\n",
		"live-only.key": "added later\n",
		"keep.txt":      "normal file\n",
	} {
		if err := os.WriteFile(filepath.Join(repo, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	res, err := atTurnExportRepo(t, repo, func(_ string) {
		// Replace live .git/info/exclude after checkpoint snapshot: drop snap-only.key
		// (and even negate it) while adding live-only.key.
		if werr := os.WriteFile(excPath, []byte("live-only.key\n!snap-only.key\n"), 0o644); werr != nil {
			t.Fatal(werr)
		}
	}, ExportRequest{})
	if err != nil {
		t.Fatalf("at-turn union export failed: %v", err)
	}
	for _, wantExcluded := range []string{"snap-only.key", "live-only.key"} {
		if !slices.Contains(res.PreviewSummary.WorkspaceIgnoredFiles, wantExcluded) {
			t.Fatalf("expected %q excluded by union of live+snapshot info/exclude, got ignored=%v files=%v",
				wantExcluded, res.PreviewSummary.WorkspaceIgnoredFiles, res.PreviewSummary.WorkspaceFiles)
		}
		if slices.Contains(res.PreviewSummary.WorkspaceFiles, wantExcluded) {
			t.Fatalf("%q leaked into exported files: %v", wantExcluded, res.PreviewSummary.WorkspaceFiles)
		}
	}
	if !slices.Contains(res.PreviewSummary.WorkspaceFiles, "keep.txt") {
		t.Fatalf("expected keep.txt in exported files, got %v", res.PreviewSummary.WorkspaceFiles)
	}
}

func TestExportEnforcesMaxTotalRowsCap(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	srcDB := filepath.Join(tmp, "src", "session.db")
	st, err := store.OpenSessionStore(srcDB)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.InitOrLoadMeta(store.SessionMeta{ID: "cap-sess", Title: "cap", Cwd: tmp}, store.DefaultSessionConfig("m")); err != nil {
		t.Fatal(err)
	}
	snapID, err := st.CreateConfigSnapshot(store.ConfigSnapshot{
		ID: "cs1", Model: "m", Effort: "high", Cwd: tmp, CompactMode: "harness", CompactPercent: 90, CompactTokens: 900000,
	}, []byte("sys"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.StartRun(store.Run{ID: "r1", AgentID: "root", ConfigSnapshotID: snapID, TriggerSource: "cli"}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		if _, err := st.AppendMessage("root", "r1", i, 1, "user", []store.MessagePart{{Text: "hello"}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.FinishRun("r1", store.RunStateSucceeded, ""); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	specRaw, specPin := defaultWorkerSpec(t)
	caps := DefaultCaps()
	caps.MaxTotalRows = 10

	_, err = ExportToFile(ctx, ExportOptions{
		SessionID:    "cap-sess",
		SourceDBPath: srcDB,
		WorkDir:      tmp,
		Harness:      spec.HarnessYokeNative,
		SpecRaw:      specRaw,
		SpecPin:      specPin,
		Caps:         caps,
		OutputPath:   filepath.Join(tmp, "out.yokesession"),
		TempBaseDir:  filepath.Join(tmp, "exp-tmp"),
	}, ExportRequest{NoWorkspace: true})
	if !errors.Is(err, ErrBundleCapExceeded) {
		t.Fatalf("expected ErrBundleCapExceeded when exported rows exceed MaxTotalRows, got %v", err)
	}

	// Raising MaxTotalRows above the exported row count succeeds.
	caps.MaxTotalRows = 100
	if _, err := ExportToFile(ctx, ExportOptions{
		SessionID:    "cap-sess",
		SourceDBPath: srcDB,
		WorkDir:      tmp,
		Harness:      spec.HarnessYokeNative,
		SpecRaw:      specRaw,
		SpecPin:      specPin,
		Caps:         caps,
		OutputPath:   filepath.Join(tmp, "out-ok.yokesession"),
		TempBaseDir:  filepath.Join(tmp, "exp-tmp"),
	}, ExportRequest{NoWorkspace: true}); err != nil {
		t.Fatalf("expected export within MaxTotalRows cap to succeed, got %v", err)
	}
}
