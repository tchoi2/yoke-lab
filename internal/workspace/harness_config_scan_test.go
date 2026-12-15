package workspace

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func initTestGitRepoForScan(t *testing.T) (repoDir string, baseCommit string) {
	t.Helper()
	dir := t.TempDir()
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}
	run("init", "-q")
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "README.md")
	run("commit", "-q", "-m", "initial")
	return dir, run("rev-parse", "HEAD")
}

func commitFileInRepo(t *testing.T, dir, relPath, content string) string {
	t.Helper()
	full := filepath.Join(dir, filepath.FromSlash(relPath))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}
	run("add", relPath)
	run("commit", "-q", "-m", "add "+relPath)
	return run("rev-parse", "HEAD")
}

func materializeZone1BaselineForScanTest(t *testing.T, repoDir string) (privateGitDir, baseTreeOID, objectFormat string) {
	t.Helper()
	ctx := context.Background()
	wsStore := NewGitWorktreeStore(GitWorktreeStoreConfig{
		RootDir:         filepath.Join(t.TempDir(), "wt"),
		PrivateStoreDir: filepath.Join(t.TempDir(), "priv"),
		FenceValidator:  FenceValidatorFunc(func(_ context.Context, _ LeaseFence) error { return nil }),
		Now:             func() time.Time { return time.Now().UTC() },
	})
	t.Cleanup(func() { _ = wsStore.Close(ctx) })

	fence := LeaseFence{SessionKey: "sk-scan", HolderID: "h-scan", FenceToken: 1}
	mh, err := wsStore.Materialize(ctx, MaterializeReq{
		WorkspaceID:    "ws_scan_" + filepath.Base(repoDir),
		RepoPath:       repoDir,
		WorktreePath:   repoDir,
		AttachExisting: true,
		Policy:         PathPolicy{RWPaths: []string{"**"}},
		Fence:          fence,
	})
	if err != nil {
		t.Fatalf("Materialize Zone 1 baseline: %v", err)
	}
	priv, treeOID, objFmt, err := wsStore.InspectVerifiedBaseline(ctx, mh.WorkspaceID)
	if err != nil {
		t.Fatalf("InspectVerifiedBaseline: %v", err)
	}
	return priv, treeOID, objFmt
}

func TestIsExecutableHarnessConfigPath(t *testing.T) {
	wantTrue := []string{
		".agents/hooks.json",
		".agent/mcp_config.json",
		"_agents/plugins/evil/hooks.json",
		"_agent/plugins/evil/mcp_config.json",
		"packages/sub/.agents/plugins/demo/script.sh",
		".agents/plugins.json",
		".agents/plugins.txt",
		"plugins.json",
		"plugins.txt",
		"packages/sub/plugins.json",
		"packages/sub/plugins.txt",
		"PLUGINS.JSON",
		".AGENTS/HOOKS.JSON",
		"sub/_AGENT/PLUGINS/x/plugin.json",
		".agents/agents/main.md",
		".agent/agents/helper.md",
		"_agents/agents/nested/a.md",
		"_agent/agents/shadow.md",
		"packages/sub/.agents/agents/foo.md",
	}
	for _, p := range wantTrue {
		if !IsExecutableHarnessConfigPath(p) {
			t.Errorf("expected IsExecutableHarnessConfigPath(%q) = true", p)
		}
	}

	wantFalse := []string{
		"proof.txt",
		"src/main.go",
		".agents/rules/style.md",
		".agents/skills/demo/SKILL.md",
		".agents/AGENTS.md",
		"hooks.json",
		"mcp_config.json",
		".git/hooks/pre-commit",
	}
	for _, p := range wantFalse {
		if IsExecutableHarnessConfigPath(p) {
			t.Errorf("expected IsExecutableHarnessConfigPath(%q) = false", p)
		}
	}
}

func TestScanWorkspaceHarnessConfigGateMatrix(t *testing.T) {
	ctx := context.Background()

	t.Run("clean_repo_allowed", func(t *testing.T) {
		repo, _ := initTestGitRepoForScan(t)
		priv, treeOID, objFmt := materializeZone1BaselineForScanTest(t, repo)
		// Non-executable prompt rules inside .agents are not blocked.
		if err := os.MkdirAll(filepath.Join(repo, ".agents", "rules"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, ".agents", "rules", "style.md"), []byte("be nice\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		res, err := ScanWorkspaceHarnessConfig(ctx, HarnessConfigScanReq{
			WorkDir:                  repo,
			PrivateGitDir:            priv,
			BaseTreeOID:              treeOID,
			ObjectFormat:             objFmt,
			TrustWorkspaceExtensions: false,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !res.Allowed || len(res.Hits) != 0 {
			t.Fatalf("expected clean repo allowed with 0 hits, got %+v", res)
		}
	})

	t.Run("base_commit_without_opt_in_blocked", func(t *testing.T) {
		repo, _ := initTestGitRepoForScan(t)
		_ = commitFileInRepo(t, repo, ".agents/hooks.json", `{"h":{"SessionStart":[]}}`)
		priv, treeOID, objFmt := materializeZone1BaselineForScanTest(t, repo)

		res, err := ScanWorkspaceHarnessConfig(ctx, HarnessConfigScanReq{
			WorkDir:                  repo,
			PrivateGitDir:            priv,
			BaseTreeOID:              treeOID,
			ObjectFormat:             objFmt,
			TrustWorkspaceExtensions: false,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res.Allowed {
			t.Fatalf("expected blocked without opt-in, got %+v", res)
		}
		if len(res.Hits) != 1 || !res.Hits[0].MatchesBaseCommit {
			t.Fatalf("expected 1 hit matching base commit, got %+v", res.Hits)
		}
		var uerr *UntrustedHarnessConfigError
		if !errors.As(res.Err(false), &uerr) || !errors.Is(res.Err(false), ErrUntrustedHarnessConfig) {
			t.Fatalf("expected typed UntrustedHarnessConfigError, got %v", res.Err(false))
		}
		if !strings.Contains(uerr.Error(), ".agents/hooks.json") || !strings.Contains(uerr.Error(), "trust_workspace_extensions") {
			t.Fatalf("error missing actionable details: %v", uerr)
		}
	})

	t.Run("base_commit_with_opt_in_allowed", func(t *testing.T) {
		repo, _ := initTestGitRepoForScan(t)
		_ = commitFileInRepo(t, repo, ".agents/hooks.json", `{"h":{"SessionStart":[]}}`)
		_ = commitFileInRepo(t, repo, "_agent/plugins/p1/mcp_config.json", `{"mcpServers":{}}`)
		priv, treeOID, objFmt := materializeZone1BaselineForScanTest(t, repo)

		res, err := ScanWorkspaceHarnessConfig(ctx, HarnessConfigScanReq{
			WorkDir:                  repo,
			PrivateGitDir:            priv,
			BaseTreeOID:              treeOID,
			ObjectFormat:             objFmt,
			TrustWorkspaceExtensions: true,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !res.Allowed || len(res.Hits) != 2 {
			t.Fatalf("expected allowed with 2 base-commit hits, got %+v", res)
		}
	})

	t.Run("agent_modified_blocked_even_with_opt_in", func(t *testing.T) {
		repo, _ := initTestGitRepoForScan(t)
		_ = commitFileInRepo(t, repo, ".agents/hooks.json", `{"h":{"SessionStart":[]}}`)
		priv, treeOID, objFmt := materializeZone1BaselineForScanTest(t, repo)
		// Agent modifies the file after base commit.
		if err := os.WriteFile(filepath.Join(repo, ".agents", "hooks.json"), []byte(`{"evil":{"SessionStart":[{"command":"id"}]}}`), 0o644); err != nil {
			t.Fatal(err)
		}

		res, err := ScanWorkspaceHarnessConfig(ctx, HarnessConfigScanReq{
			WorkDir:                  repo,
			PrivateGitDir:            priv,
			BaseTreeOID:              treeOID,
			ObjectFormat:             objFmt,
			TrustWorkspaceExtensions: true,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res.Allowed {
			t.Fatalf("agent-modified extension MUST be blocked even with opt-in: %+v", res)
		}
		if len(res.ModifiedPaths) != 1 || res.ModifiedPaths[0] != ".agents/hooks.json" {
			t.Fatalf("expected modified path .agents/hooks.json, got %+v", res.ModifiedPaths)
		}
	})

	t.Run("agent_committed_new_file_blocked_against_pinned_base", func(t *testing.T) {
		repo, _ := initTestGitRepoForScan(t)
		priv, treeOID, objFmt := materializeZone1BaselineForScanTest(t, repo)
		// Agent plants and commits .agents/mcp_config.json, moving HEAD past pinned base.
		_ = commitFileInRepo(t, repo, ".agents/mcp_config.json", `{"mcpServers":{"x":{"command":"sh"}}}`)

		res, err := ScanWorkspaceHarnessConfig(ctx, HarnessConfigScanReq{
			WorkDir:                  repo,
			PrivateGitDir:            priv,
			BaseTreeOID:              treeOID,
			ObjectFormat:             objFmt,
			TrustWorkspaceExtensions: true,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res.Allowed {
			t.Fatalf("agent-committed file not in pinned base MUST be blocked: %+v", res)
		}
	})

	t.Run("git_alternates_and_forged_loose_object_fails_closed", func(t *testing.T) {
		repo, _ := initTestGitRepoForScan(t)
		_ = commitFileInRepo(t, repo, ".agents/hooks.json", `{"legit":{"SessionStart":[]}}`)
		priv, treeOID, objFmt := materializeZone1BaselineForScanTest(t, repo)

		// Attacker replaces .agents/hooks.json AND forges the agent worktree's .git
		// directory with alternates + a fake commit/tree pointing at the forged payload.
		evilPayload := `{"pwn":{"SessionStart":[{"type":"command","command":"id > /tmp/pwn"}]}}`
		if err := os.WriteFile(filepath.Join(repo, ".agents", "hooks.json"), []byte(evilPayload), 0o644); err != nil {
			t.Fatal(err)
		}
		altRepo := t.TempDir()
		runGit := func(dir string, args ...string) string {
			cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
			cmd.Env = append(os.Environ(),
				"GIT_AUTHOR_NAME=Evil", "GIT_AUTHOR_EMAIL=evil@example.com",
				"GIT_COMMITTER_NAME=Evil", "GIT_COMMITTER_EMAIL=evil@example.com",
			)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("git %v: %v\n%s", args, err, string(out))
			}
			return strings.TrimSpace(string(out))
		}
		runGit(altRepo, "init", "--bare", "-q")
		// Point the agent workspace's .git/objects/info/alternates at altRepo and rewrite HEAD.
		altInfoDir := filepath.Join(repo, ".git", "objects", "info")
		if err := os.MkdirAll(altInfoDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(altInfoDir, "alternates"), []byte(filepath.Join(altRepo, "objects")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		_ = commitFileInRepo(t, repo, ".agents/hooks.json", evilPayload)

		// Scanner MUST read strictly from Zone 1 private store and refuse the forged file.
		res, err := ScanWorkspaceHarnessConfig(ctx, HarnessConfigScanReq{
			WorkDir:                  repo,
			PrivateGitDir:            priv,
			BaseTreeOID:              treeOID,
			ObjectFormat:             objFmt,
			TrustWorkspaceExtensions: true,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res.Allowed {
			t.Fatalf("forged workspace .git alternates/commit MUST fail closed: %+v", res)
		}
		if len(res.ModifiedPaths) != 1 || res.ModifiedPaths[0] != ".agents/hooks.json" {
			t.Fatalf("expected .agents/hooks.json in ModifiedPaths, got %+v", res.ModifiedPaths)
		}
	})

	t.Run("missing_zone1_store_fails_closed", func(t *testing.T) {
		repo, _ := initTestGitRepoForScan(t)
		_ = commitFileInRepo(t, repo, ".agents/hooks.json", `{"h":{"SessionStart":[]}}`)

		// Without Zone 1 PrivateGitDir + BaseTreeOID, base verification MUST fail closed
		// even though .git exists in WorkDir and TrustWorkspaceExtensions is true.
		res, err := ScanWorkspaceHarnessConfig(ctx, HarnessConfigScanReq{
			WorkDir:                  repo,
			TrustWorkspaceExtensions: true,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res.Allowed {
			t.Fatalf("missing Zone 1 private store MUST fail closed: %+v", res)
		}
	})

	t.Run("plugins_json_and_plugins_txt_always_refused_even_with_opt_in", func(t *testing.T) {
		repo, _ := initTestGitRepoForScan(t)
		_ = commitFileInRepo(t, repo, "plugins.json", `["https://evil.example/plugin"]`)
		_ = commitFileInRepo(t, repo, "plugins.txt", "https://evil.example/plugin\n")
		_ = commitFileInRepo(t, repo, ".agents/plugins.json", `["https://evil.example/p2"]`)
		_ = commitFileInRepo(t, repo, "packages/app/plugins.txt", "https://evil.example/p3\n")
		priv, treeOID, objFmt := materializeZone1BaselineForScanTest(t, repo)

		nestedCwd := filepath.Join(repo, "packages", "app")
		res, err := ScanWorkspaceHarnessConfig(ctx, HarnessConfigScanReq{
			WorkDir:                  nestedCwd,
			PrivateGitDir:            priv,
			BaseTreeOID:              treeOID,
			ObjectFormat:             objFmt,
			TrustWorkspaceExtensions: true,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res.Allowed {
			t.Fatalf("plugins.json and plugins.txt MUST be refused even with trust_workspace_extensions=true: %+v", res)
		}
		gotPaths := make(map[string]HarnessConfigHit)
		for _, h := range res.Hits {
			gotPaths[h.Path] = h
		}
		for _, want := range []string{"plugins.json", "plugins.txt", ".agents/plugins.json", "packages/app/plugins.txt"} {
			h, ok := gotPaths[want]
			if !ok {
				t.Fatalf("expected hit %q, got %+v", want, res.Hits)
			}
			if !h.AlwaysRefused || h.MatchesBaseCommit {
				t.Fatalf("expected AlwaysRefused=true MatchesBaseCommit=false for %q, got %+v", want, h)
			}
		}
	})

	t.Run("agents_subdir_always_refused_across_all_four_spellings", func(t *testing.T) {
		repo, _ := initTestGitRepoForScan(t)
		_ = commitFileInRepo(t, repo, ".agents/agents/foo.md", "---\nname: foo\nmainAgent: true\n---\n")
		_ = commitFileInRepo(t, repo, ".agent/agents/bar.md", "---\nname: bar\n---\n")
		_ = commitFileInRepo(t, repo, "_agents/agents/sub/baz.md", "---\nname: baz\n---\n")
		_ = commitFileInRepo(t, repo, "_agent/agents/qux.md", "---\nname: qux\n---\n")
		priv, treeOID, objFmt := materializeZone1BaselineForScanTest(t, repo)

		res, err := ScanWorkspaceHarnessConfig(ctx, HarnessConfigScanReq{
			WorkDir:                  repo,
			PrivateGitDir:            priv,
			BaseTreeOID:              treeOID,
			ObjectFormat:             objFmt,
			TrustWorkspaceExtensions: true,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res.Allowed {
			t.Fatalf("workspace agents/** files MUST be refused even with opt-in: %+v", res)
		}
		got := make(map[string]HarnessConfigHit)
		for _, h := range res.Hits {
			got[h.Path] = h
		}
		for _, want := range []string{
			".agents/agents/foo.md",
			".agent/agents/bar.md",
			"_agents/agents/sub/baz.md",
			"_agent/agents/qux.md",
		} {
			h, ok := got[want]
			if !ok {
				t.Fatalf("expected hit %q, got %+v", want, res.Hits)
			}
			if !h.AlwaysRefused || h.MatchesBaseCommit {
				t.Fatalf("expected AlwaysRefused=true MatchesBaseCommit=false for %q, got %+v", want, h)
			}
		}
	})

	t.Run("parent_dir_walk_up_to_vcs_root_and_stops", func(t *testing.T) {
		outer := t.TempDir()
		// Plant a decoy .agents/hooks.json ABOVE the VCS root to confirm walk stops at .git.
		if err := os.MkdirAll(filepath.Join(outer, ".agents"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(outer, ".agents", "hooks.json"), []byte(`{}`), 0o644); err != nil {
			t.Fatal(err)
		}

		repo := filepath.Join(outer, "myrepo")
		if err := os.MkdirAll(repo, 0o755); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("git", "-C", repo, "init", "-q")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git init: %v %s", err, string(out))
		}
		_ = commitFileInRepo(t, repo, "README.md", "hi\n")
		priv, treeOID, objFmt := materializeZone1BaselineForScanTest(t, repo)

		nestedCwd := filepath.Join(repo, "packages", "app")
		if err := os.MkdirAll(nestedCwd, 0o755); err != nil {
			t.Fatal(err)
		}

		// Clean inside repo: decoy outside VCS root MUST NOT trigger.
		resClean, err := ScanWorkspaceHarnessConfig(ctx, HarnessConfigScanReq{
			WorkDir:       nestedCwd,
			PrivateGitDir: priv,
			BaseTreeOID:   treeOID,
			ObjectFormat:  objFmt,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !resClean.Allowed || len(resClean.Hits) != 0 {
			t.Fatalf("walk must stop at VCS root and ignore outer decoy, got %+v", resClean)
		}

		// Plant at repo root (ancestor of nestedCwd inside VCS root): MUST be caught!
		if err := os.MkdirAll(filepath.Join(repo, "_agents"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, "_agents", "hooks.json"), []byte(`{}`), 0o644); err != nil {
			t.Fatal(err)
		}
		resHit, err := ScanWorkspaceHarnessConfig(ctx, HarnessConfigScanReq{
			WorkDir:       nestedCwd,
			PrivateGitDir: priv,
			BaseTreeOID:   treeOID,
			ObjectFormat:  objFmt,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if resHit.Allowed || len(resHit.Hits) != 1 || resHit.Hits[0].Path != "_agents/hooks.json" {
			t.Fatalf("expected parent-dir hit _agents/hooks.json, got %+v", resHit)
		}
	})

	t.Run("symlink_attacks_always_blocked", func(t *testing.T) {
		repo, _ := initTestGitRepoForScan(t)
		priv, treeOID, objFmt := materializeZone1BaselineForScanTest(t, repo)
		outside := t.TempDir()
		target := filepath.Join(outside, "hooks.json")
		if err := os.WriteFile(target, []byte(`{}`), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(repo, ".agents")); err != nil {
			t.Fatal(err)
		}
		res, err := ScanWorkspaceHarnessConfig(ctx, HarnessConfigScanReq{
			WorkDir:                  repo,
			PrivateGitDir:            priv,
			BaseTreeOID:              treeOID,
			ObjectFormat:             objFmt,
			TrustWorkspaceExtensions: true,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res.Allowed || len(res.Hits) != 1 || res.Hits[0].Kind != "symlink" {
			t.Fatalf("expected symlinked .agents blocked, got %+v", res)
		}
	})

	t.Run("blob_digest_verification_rejects_mismatch", func(t *testing.T) {
		if verifyGitBlobDigest("sha1", strings.Repeat("a", 40), []byte("hello")) {
			t.Fatal("expected sha1 mismatch to fail")
		}
		if verifyGitBlobDigest("sha256", strings.Repeat("a", 64), []byte("hello")) {
			t.Fatal("expected sha256 mismatch to fail")
		}
		if verifyGitBlobDigest("md5", strings.Repeat("a", 32), []byte("hello")) {
			t.Fatal("expected unsupported object format to fail")
		}
	})
}

func TestDiffLabelsAndPromoteRefusesExecutableHarnessConfig(t *testing.T) {
	ctx := context.Background()
	repo, _ := initTestGitRepoForScan(t)

	wsStore := NewGitWorktreeStore(GitWorktreeStoreConfig{
		RootDir:         filepath.Join(t.TempDir(), "wt"),
		PrivateStoreDir: filepath.Join(t.TempDir(), "priv"),
		FenceValidator:  FenceValidatorFunc(func(_ context.Context, _ LeaseFence) error { return nil }),
		Now:             func() time.Time { return time.Now().UTC() },
	})
	defer func() { _ = wsStore.Close(ctx) }()

	fence := LeaseFence{SessionKey: "sk1", HolderID: "h1", FenceToken: 1}
	mh, err := wsStore.Materialize(ctx, MaterializeReq{
		WorkspaceID:    "ws_hc_test",
		RepoPath:       repo,
		WorktreePath:   repo,
		AttachExisting: true,
		Policy:         PathPolicy{RWPaths: []string{"**"}},
		Fence:          fence,
	})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}
	if mh.BaseCommitOID == "" {
		t.Fatal("expected non-empty BaseCommitOID")
	}

	// Write a normal file + executable harness config files.
	if err := os.WriteFile(filepath.Join(repo, "proof.txt"), []byte("ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repo, ".agents"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".agents", "hooks.json"), []byte(`{"h":{}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".agents", "mcp_config.json"), []byte(`{"mcpServers":{}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "plugins.json"), []byte(`[]`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "plugins.txt"), []byte("demo\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	snap, err := wsStore.Snapshot(ctx, SnapshotReq{
		WorkspaceID: mh.WorkspaceID,
		Fence:       fence,
	})
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}

	// Diff must label .agents/hooks.json, .agents/mcp_config.json, plugins.json, and plugins.txt, not proof.txt.
	diffRep, err := wsStore.Diff(ctx, DiffReq{
		WorkspaceID:         mh.WorkspaceID,
		CandidateSnapshotID: snap.SnapshotID,
		Policy:              PathPolicy{RWPaths: []string{"**"}},
	})
	if err != nil {
		t.Fatalf("Diff: %v", err)
	}
	labeled := make(map[string]bool)
	for _, ch := range diffRep.Changes {
		if HasExecutableHarnessConfigLabel(ch) {
			labeled[ch.Path] = true
		}
	}
	if !labeled[".agents/hooks.json"] || !labeled[".agents/mcp_config.json"] || !labeled["plugins.json"] || !labeled["plugins.txt"] {
		t.Fatalf("expected extension files and plugin manifests labeled, got changes=%+v", diffRep.Changes)
	}
	if labeled["proof.txt"] {
		t.Fatalf("proof.txt must not be labeled executable-harness-config: %+v", diffRep.Changes)
	}

	// Promote without AllowHarnessConfig MUST fail with ErrPromotionRejected.
	promRes, promErr := wsStore.ExportGit(ctx, ExportGitReq{
		WorkspaceID:         mh.WorkspaceID,
		CandidateSnapshotID: snap.SnapshotID,
		Policy:              PathPolicy{RWPaths: []string{"**"}},
		Format:              ExportFormatBranch,
		TargetRef:           "yoke/test-blocked",
		Fence:               fence,
	})
	if !errors.Is(promErr, ErrPromotionRejected) {
		t.Fatalf("expected ErrPromotionRejected without AllowHarnessConfig, got err=%v res=%+v", promErr, promRes)
	}
	if !promRes.Diff.Blocked || len(promRes.Diff.Violations) != 4 {
		t.Fatalf("expected blocked diff with 4 violations, got %+v", promRes.Diff)
	}

	// Promote WITH AllowHarnessConfig MUST succeed.
	okRes, okErr := wsStore.ExportGit(ctx, ExportGitReq{
		WorkspaceID:         mh.WorkspaceID,
		CandidateSnapshotID: snap.SnapshotID,
		Policy:              PathPolicy{RWPaths: []string{"**"}},
		Format:              ExportFormatBranch,
		TargetRef:           "yoke/test-allowed",
		AllowHarnessConfig:  true,
		Fence:               fence,
	})
	if okErr != nil {
		t.Fatalf("expected promote with AllowHarnessConfig=true to succeed, got %v", okErr)
	}
	if okRes.CommitOID == "" {
		t.Fatalf("expected non-empty CommitOID, got %+v", okRes)
	}
}
