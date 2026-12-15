package spec

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/store"
)

func runGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(cleanGitEnv(os.Environ()),
		"GIT_AUTHOR_NAME=Test",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Test",
		"GIT_COMMITTER_EMAIL=test@example.com",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
}

func TestBuiltinPresetsAllSixValidAndDeterministic(t *testing.T) {
	idx1, err := NewIndex("")
	if err != nil {
		t.Fatalf("NewIndex: %v", err)
	}
	idx2, err := NewIndex("")
	if err != nil {
		t.Fatalf("NewIndex(2): %v", err)
	}

	want := map[string]struct {
		maySpawn bool
		minIso   string
	}{
		"coordinator": {maySpawn: true, minIso: "I0"},
		"owner":       {maySpawn: true, minIso: "I2"},
		"steward":     {maySpawn: true, minIso: "I2"},
		"worker":      {maySpawn: false, minIso: "I2"},
		"scout":       {maySpawn: false, minIso: "I0"},
		"reviewer":    {maySpawn: false, minIso: "I0"},
	}

	listed := idx1.List()
	if len(listed) != 6 {
		t.Fatalf("expected 6 built-in presets, got %d", len(listed))
	}
	for _, s := range listed {
		exp, ok := want[s.Name]
		if !ok {
			t.Fatalf("unexpected built-in spec %q", s.Name)
		}
		if len(s.Hash) != 12 {
			t.Fatalf("spec %q hash %q len != 12", s.Name, s.Hash)
		}
		if s.Ref != "spec:"+s.Name+"@"+s.Hash {
			t.Fatalf("spec %q ref=%q, want spec:%s@%s", s.Name, s.Ref, s.Name, s.Hash)
		}
		if s.Dirty {
			t.Fatalf("built-in spec %q should not be dirty", s.Name)
		}
		if s.Spec.Execution.MaySpawn != exp.maySpawn || s.Spec.Execution.MinIsolation != exp.minIso {
			t.Fatalf("preset %q execution mismatch: got may_spawn=%v min_iso=%q, want %+v",
				s.Name, s.Spec.Execution.MaySpawn, s.Spec.Execution.MinIsolation, exp)
		}
		// Deterministic hash across independent indices.
		s2, err := idx2.Resolve(s.Ref, true)
		if err != nil || s2.Hash != s.Hash {
			t.Fatalf("non-deterministic hash for %q: %v vs %v (err=%v)", s.Name, s.Hash, s2.Hash, err)
		}
		// All 4 reference forms resolve cleanly.
		for _, form := range []string{s.Ref, "spec:" + s.Name, s.Name + "@" + s.Hash, s.Name} {
			got, err := idx1.Resolve(form, false)
			if err != nil || got.Hash != s.Hash {
				t.Fatalf("Resolve(%q): got=%+v err=%v", form, got, err)
			}
		}
	}

	// Unknown name or unknown pin hash fails with ErrNotFound.
	if _, err := idx1.Resolve("spec:nonexistent", false); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for unknown name, got %v", err)
	}
	if _, err := idx1.Resolve("spec:worker@000000000000", false); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for unknown hash, got %v", err)
	}
}

func TestGitBackedIndexContentHashPinningOverrideAndDirtyDetection(t *testing.T) {
	repo := t.TempDir()
	runGit(t, repo, "init")

	customPath := filepath.Join(repo, "roles", "custom-auditor.toml")
	if err := os.MkdirAll(filepath.Dir(customPath), 0o755); err != nil {
		t.Fatal(err)
	}
	customV1 := `
[metadata]
name = "auditor"
description = "Security auditor v1"

[execution]
harnesses = ["claude-code", "opencode", "yoke-native"]
default_model = "sonnet"
min_isolation = "I0"
may_spawn = false

[execution.context_policy]
compact_at = "400k"
report_cap_bytes = 4096

[execution.workspace_policy]
ro_paths = ["."]
denied_paths = [".git/hooks/"]

[payload]
instructions = "Audit carefully."
trimmed = true
`
	if err := os.WriteFile(customPath, []byte(customV1), 0o600); err != nil {
		t.Fatal(err)
	}

	// Override built-in "worker" name alias on disk.
	workerOverridePath := filepath.Join(repo, "worker.json")
	workerOverride := `{
  "metadata": {"name": "worker", "description": "Repo custom worker"},
  "execution": {"harnesses": ["claude-code", "yoke-native"], "min_isolation": "I2", "may_spawn": false},
  "payload": {"instructions": "Repo custom worker instructions.", "trimmed": true}
}`
	if err := os.WriteFile(workerOverridePath, []byte(workerOverride), 0o600); err != nil {
		t.Fatal(err)
	}

	// Before committing, both files are untracked -> Dirty == true.
	idx, err := NewIndex(repo)
	if err != nil {
		t.Fatalf("NewIndex(untracked): %v", err)
	}
	builtinIdx, _ := NewIndex("")
	builtinWorker, _ := builtinIdx.Resolve("worker", false)

	untrackedAuditor, err := idx.Resolve("spec:auditor", false)
	if err != nil {
		t.Fatalf("Resolve(untracked local): %v", err)
	}
	if !untrackedAuditor.Dirty {
		t.Fatalf("expected untracked auditor to be dirty")
	}
	if _, err := idx.Resolve("spec:auditor", true); !errors.Is(err, ErrDirtySpecRemote) {
		t.Fatalf("expected ErrDirtySpecRemote for untracked spec on remote, got %v", err)
	}

	// Disk override replaces "worker" alias, while built-in worker hash stays pinned in index!
	diskWorker, err := idx.Resolve("worker", false)
	if err != nil || diskWorker.Spec.Metadata.Description != "Repo custom worker" {
		t.Fatalf("expected disk worker override, got %+v err=%v", diskWorker, err)
	}
	pinnedBuiltinWorker, err := idx.Resolve("spec:worker@"+builtinWorker.Hash, true)
	if err != nil || pinnedBuiltinWorker.Spec.Metadata.Description != builtinWorker.Spec.Metadata.Description {
		t.Fatalf("expected built-in pinned worker hash to stay resolvable, got %+v err=%v", pinnedBuiltinWorker, err)
	}

	// Commit files -> Dirty becomes false, hash stays identical to file content hash.
	runGit(t, repo, "add", ".")
	runGit(t, repo, "commit", "-m", "add custom specs")
	if err := idx.Reload(); err != nil {
		t.Fatalf("Reload after commit: %v", err)
	}
	committedAuditor, err := idx.Resolve("spec:auditor", true)
	if err != nil {
		t.Fatalf("Resolve(committed remote): %v", err)
	}
	if committedAuditor.Dirty {
		t.Fatalf("expected committed auditor dirty=false")
	}
	if committedAuditor.Hash != untrackedAuditor.Hash {
		t.Fatalf("content hash changed on commit! %s != %s", committedAuditor.Hash, untrackedAuditor.Hash)
	}

	// Unrelated commit in repo must NOT change auditor's content hash (D3.1).
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("unrelated"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "README.md")
	runGit(t, repo, "commit", "-m", "unrelated change")
	if err := idx.Reload(); err != nil {
		t.Fatalf("Reload after unrelated commit: %v", err)
	}
	afterUnrelated, err := idx.Resolve("spec:auditor", true)
	if err != nil || afterUnrelated.Hash != committedAuditor.Hash || afterUnrelated.Dirty {
		t.Fatalf("unrelated commit affected spec: %+v err=%v", afterUnrelated, err)
	}

	// Modify auditor without committing -> Dirty=true, new hash; old pinned hash stays clean & resolvable!
	customV2 := customV1 + "\n# local edit\n"
	if err := os.WriteFile(customPath, []byte(customV2), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := idx.Reload(); err != nil {
		t.Fatalf("Reload after dirty edit: %v", err)
	}

	dirtyAuditor, err := idx.Resolve("spec:auditor", false)
	if err != nil {
		t.Fatalf("Resolve(dirty local): %v", err)
	}
	if !dirtyAuditor.Dirty || dirtyAuditor.Hash == committedAuditor.Hash {
		t.Fatalf("expected dirty=true and new hash, got %+v (old=%s)", dirtyAuditor, committedAuditor.Hash)
	}
	if _, err := idx.Resolve("spec:auditor", true); !errors.Is(err, ErrDirtySpecRemote) {
		t.Fatalf("expected ErrDirtySpecRemote for modified spec, got %v", err)
	}
	if _, err := idx.Resolve(dirtyAuditor.Ref, true); !errors.Is(err, ErrDirtySpecRemote) {
		t.Fatalf("expected ErrDirtySpecRemote for pinned dirty spec, got %v", err)
	}

	// Sticky pin of v1 committed blob still resolves cleanly even for remote placement!
	stickyV1, err := idx.Resolve(committedAuditor.Ref, true)
	if err != nil || stickyV1.Dirty || stickyV1.Hash != committedAuditor.Hash {
		t.Fatalf("expected sticky committed pin %s to remain clean & resolvable, got %+v err=%v",
			committedAuditor.Ref, stickyV1, err)
	}

	// Untracked copy byte-identical to a built-in preset must not poison the built-in clean pin.
	builtinScout, err := builtinIdx.Resolve("scout", false)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range builtinPresets {
		if p.name == "scout" {
			if err := os.WriteFile(filepath.Join(repo, "scout-copy.toml"), []byte(p.toml), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := idx.Reload(); err != nil {
		t.Fatal(err)
	}
	scoutPin, err := idx.Resolve(builtinScout.Ref, true)
	if err != nil || scoutPin.Dirty {
		t.Fatalf("built-in pin %s should remain clean for remote placement, got %+v err=%v", builtinScout.Ref, scoutPin, err)
	}
}

func TestNonGitAndGitignoredSpecsFailClosedForRemote(t *testing.T) {
	// 1. Non-git directory: disk spec must be marked Dirty=true (allowed locally, rejected for remote).
	nonGitDir := t.TempDir()
	specDoc := `
[metadata]
name = "local-only"
description = "Spec outside any git repo"

[execution]
min_isolation = "I2"
`
	if err := os.WriteFile(filepath.Join(nonGitDir, "local-only.toml"), []byte(specDoc), 0o600); err != nil {
		t.Fatal(err)
	}
	nonGitIdx, err := NewIndex(nonGitDir)
	if err != nil {
		t.Fatalf("NewIndex(non-git): %v", err)
	}
	localSpec, err := nonGitIdx.Resolve("spec:local-only", false)
	if err != nil {
		t.Fatalf("Resolve(non-git local): %v", err)
	}
	if !localSpec.Dirty || localSpec.DirtyReason != DirtyNotInGitRepo {
		t.Fatalf("expected non-git disk spec Dirty=true reason=%q, got Dirty=%v reason=%q", DirtyNotInGitRepo, localSpec.Dirty, localSpec.DirtyReason)
	}
	if _, err := nonGitIdx.Resolve("spec:local-only", true); !errors.Is(err, ErrDirtySpecRemote) {
		t.Fatalf("expected ErrDirtySpecRemote for non-git disk spec, got %v", err)
	}

	// 2. Gitignored file inside a git repo: must also be marked Dirty=true and fail closed for remote.
	repo := t.TempDir()
	runGit(t, repo, "init")
	if err := os.WriteFile(filepath.Join(repo, ".gitignore"), []byte("ignored.toml\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", ".gitignore")
	runGit(t, repo, "commit", "-m", "add gitignore")

	ignoredDoc := `
[metadata]
name = "ignored-role"
description = "Gitignored spec file"

[execution]
min_isolation = "I2"
`
	if err := os.WriteFile(filepath.Join(repo, "ignored.toml"), []byte(ignoredDoc), 0o600); err != nil {
		t.Fatal(err)
	}

	// Also test staged-but-uncommitted file stays Dirty=true.
	stagedDoc := `
[metadata]
name = "staged-role"
description = "Staged but not yet committed"

[execution]
min_isolation = "I2"
`
	if err := os.WriteFile(filepath.Join(repo, "staged.toml"), []byte(stagedDoc), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "staged.toml")

	repoIdx, err := NewIndex(repo)
	if err != nil {
		t.Fatalf("NewIndex(repo): %v", err)
	}

	ignoredLocal, err := repoIdx.Resolve("spec:ignored-role", false)
	if err != nil {
		t.Fatalf("Resolve(gitignored local): %v", err)
	}
	if !ignoredLocal.Dirty || ignoredLocal.DirtyReason != DirtyUntracked {
		t.Fatalf("expected gitignored disk spec Dirty=true reason=%q, got Dirty=%v reason=%q", DirtyUntracked, ignoredLocal.Dirty, ignoredLocal.DirtyReason)
	}
	if _, err := repoIdx.Resolve("spec:ignored-role", true); !errors.Is(err, ErrDirtySpecRemote) {
		t.Fatalf("expected ErrDirtySpecRemote for gitignored disk spec, got %v", err)
	}

	stagedLocal, err := repoIdx.Resolve("spec:staged-role", false)
	if err != nil {
		t.Fatalf("Resolve(staged local): %v", err)
	}
	if !stagedLocal.Dirty || stagedLocal.DirtyReason != DirtyUncommitted {
		t.Fatalf("expected staged-but-uncommitted spec Dirty=true reason=%q, got Dirty=%v reason=%q", DirtyUncommitted, stagedLocal.Dirty, stagedLocal.DirtyReason)
	}
	if _, err := repoIdx.Resolve("spec:staged-role", true); !errors.Is(err, ErrDirtySpecRemote) {
		t.Fatalf("expected ErrDirtySpecRemote for staged-but-uncommitted spec, got %v", err)
	}
}

func TestDuplicateMetadataNameAcrossFilesRejected(t *testing.T) {
	dir := t.TempDir()
	pathA := filepath.Join(dir, "a.toml")
	pathB := filepath.Join(dir, "sub", "b.toml")
	if err := os.MkdirAll(filepath.Dir(pathB), 0o755); err != nil {
		t.Fatal(err)
	}
	docA := "[metadata]\nname = \"dup-role\"\ndescription = \"First\"\n"
	docB := "[metadata]\nname = \"dup-role\"\ndescription = \"Second\"\n"
	if err := os.WriteFile(pathA, []byte(docA), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pathB, []byte(docB), 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := NewIndex(dir)
	if !errors.Is(err, ErrInvalidSpec) {
		t.Fatalf("expected ErrInvalidSpec for duplicate metadata.name, got %v", err)
	}
	msg := err.Error()
	if !strings.Contains(msg, "a.toml") || !strings.Contains(msg, "b.toml") {
		t.Fatalf("expected error to name both conflicting paths, got %q", msg)
	}
}

func TestIndexConcurrentReadsAndReload(t *testing.T) {
	dir := t.TempDir()
	specPath := filepath.Join(dir, "conc.toml")
	content := `
[metadata]
name = "conc"
description = "Concurrent test spec"

[execution]
min_isolation = "I2"
`
	if err := os.WriteFile(specPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	idx, err := NewIndex(dir)
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if id%2 == 0 {
					_ = idx.Reload()
				}
				_ = idx.List()
				_, _ = idx.Resolve("spec:conc", false)
				_, _ = idx.Resolve("worker", false)
			}
		}(i)
	}
	wg.Wait()
}

func TestSpecIndexRestartDurableSpecBlobsAndAmbiguousPrefix(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "daemon.db")
	repo := filepath.Join(tmp, "specs")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "init")

	specPath := filepath.Join(repo, "auditor.toml")
	v1Doc := `
[metadata]
name = "auditor"
description = "Auditor v1"

[execution]
harnesses = ["yoke-native"]
min_isolation = "I0"
may_spawn = false

[payload]
instructions = "Audit v1 rules."
trimmed = true
`
	if err := os.WriteFile(specPath, []byte(v1Doc), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "auditor.toml")
	runGit(t, repo, "commit", "-m", "v1")

	ds1, err := store.OpenDaemonStore(dbPath)
	if err != nil {
		t.Fatalf("OpenDaemonStore #1: %v", err)
	}
	idx1, err := NewIndexWithBlobStore(repo, ds1)
	if err != nil {
		t.Fatalf("NewIndexWithBlobStore #1: %v", err)
	}
	v1, err := idx1.Resolve("spec:auditor", true)
	if err != nil {
		t.Fatalf("Resolve v1: %v", err)
	}
	if len(v1.FullHash) != 64 || v1.Dirty {
		t.Fatalf("unexpected v1 metadata: %+v", v1)
	}
	if err := ds1.Close(); err != nil {
		t.Fatal(err)
	}

	// Mutate spec on disk to v2 and commit while daemon is offline.
	v2Doc := strings.ReplaceAll(v1Doc, "Auditor v1", "Auditor v2")
	if err := os.WriteFile(specPath, []byte(v2Doc), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "auditor.toml")
	runGit(t, repo, "commit", "-m", "v2")

	// Simulate full restart: fresh DaemonStore + fresh spec.Index.
	ds2, err := store.OpenDaemonStore(dbPath)
	if err != nil {
		t.Fatalf("OpenDaemonStore #2: %v", err)
	}
	defer ds2.Close()

	idx2, err := NewIndexWithBlobStore(repo, ds2)
	if err != nil {
		t.Fatalf("NewIndexWithBlobStore #2: %v", err)
	}

	// Unpinned resolves to v2.
	cur, err := idx2.Resolve("spec:auditor", true)
	if err != nil || cur.Spec.Metadata.Description != "Auditor v2" || cur.FullHash == v1.FullHash {
		t.Fatalf("expected v2 for unpinned resolve, got %+v err=%v", cur, err)
	}

	// Pinned v1 resolves from spec_blobs by BOTH 12-hex prefix and full 64-hex canonical pin!
	for _, ref := range []string{v1.Ref, v1.CanonicalPin()} {
		gotV1, rerr := idx2.Resolve(ref, true)
		if rerr != nil {
			t.Fatalf("Resolve(%q) after restart failed: %v", ref, rerr)
		}
		if gotV1.Spec.Metadata.Description != "Auditor v1" || gotV1.FullHash != v1.FullHash || gotV1.Dirty {
			t.Fatalf("Resolve(%q) returned wrong spec: %+v", ref, gotV1)
		}
	}

	// Wrong name paired with v1's hash must fail with ErrNotFound.
	if _, err := idx2.Resolve("spec:worker@"+v1.Hash, false); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for mismatched role name, got %v", err)
	}

	// Ambiguous 12-hex prefix in spec_blobs returns ErrAmbiguousHash.
	now := time.Now().UTC()
	hA := "123456789abc" + strings.Repeat("a", 52)
	hB := "123456789abc" + strings.Repeat("b", 52)
	if err := ds2.PutSpecBlob(store.SpecBlob{Hash: hA, Name: "auditor", Raw: []byte(v1Doc), Source: SourceFile}, now); err != nil {
		t.Fatal(err)
	}
	if err := ds2.PutSpecBlob(store.SpecBlob{Hash: hB, Name: "auditor", Raw: []byte(v2Doc), Source: SourceFile}, now); err != nil {
		t.Fatal(err)
	}
	if _, err := idx2.Resolve("spec:auditor@123456789abc", false); !errors.Is(err, ErrAmbiguousHash) {
		t.Fatalf("expected ErrAmbiguousHash on colliding 12-hex prefix, got %v", err)
	}
}

func TestDirtySpecReasonsAndActionableRemoteHints(t *testing.T) {
	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)

	specBody := func(name, desc string) string {
		return "[metadata]\nname = \"" + name + "\"\ndescription = \"" + desc + "\"\n\n[execution]\nmin_isolation = \"I2\"\n"
	}

	// 1. not_in_git_repo (under $HOME -> shortened to ~ in display path and git -C command).
	nonGitDir := filepath.Join(fakeHome, ".config", "yoke", "specs")
	if err := os.MkdirAll(nonGitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	nonGitFile := filepath.Join(nonGitDir, "custom.toml")
	if err := os.WriteFile(nonGitFile, []byte(specBody("custom", "outside git")), 0o600); err != nil {
		t.Fatal(err)
	}
	nonGitIdx, err := NewIndex(nonGitDir)
	if err != nil {
		t.Fatalf("NewIndex(non-git): %v", err)
	}
	spNonGit, err := nonGitIdx.Resolve("spec:custom", false)
	if err != nil {
		t.Fatalf("Resolve(non-git local): %v", err)
	}
	if !spNonGit.Dirty || spNonGit.DirtyReason != DirtyNotInGitRepo {
		t.Fatalf("want Dirty=true reason=%q, got Dirty=%v reason=%q", DirtyNotInGitRepo, spNonGit.Dirty, spNonGit.DirtyReason)
	}
	if cloned := spNonGit.Clone(); cloned.DirtyReason != DirtyNotInGitRepo {
		t.Fatalf("Clone() dropped DirtyReason: got %q", cloned.DirtyReason)
	}
	_, err = nonGitIdx.Resolve("spec:custom", true)
	if !errors.Is(err, ErrDirtySpecRemote) {
		t.Fatalf("not_in_git_repo remote: want ErrDirtySpecRemote, got %v", err)
	}
	for _, want := range []string{
		"~/.config/yoke/specs/custom.toml",
		"is not in a git repository",
		`git -C ~/.config/yoke/specs init && git -C ~/.config/yoke/specs add custom.toml && git -C ~/.config/yoke/specs commit -m "track spec"`,
		"--spec worker",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("not_in_git_repo error missing %q:\n%s", want, err.Error())
		}
	}

	// 2. untracked (inside a git repo, not git-added; also test spaces in directory name for shell quoting).
	repoDir := filepath.Join(fakeHome, "my specs")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit(t, repoDir, "init")
	untrackedFile := filepath.Join(repoDir, "untracked.toml")
	if err := os.WriteFile(untrackedFile, []byte(specBody("untracked-role", "untracked spec")), 0o600); err != nil {
		t.Fatal(err)
	}
	repoIdx, err := NewIndex(repoDir)
	if err != nil {
		t.Fatalf("NewIndex(repo): %v", err)
	}
	spUntracked, err := repoIdx.Resolve("spec:untracked-role", false)
	if err != nil {
		t.Fatalf("Resolve(untracked local): %v", err)
	}
	if !spUntracked.Dirty || spUntracked.DirtyReason != DirtyUntracked {
		t.Fatalf("want Dirty=true reason=%q, got Dirty=%v reason=%q", DirtyUntracked, spUntracked.Dirty, spUntracked.DirtyReason)
	}
	_, err = repoIdx.Resolve("spec:untracked-role", true)
	if !errors.Is(err, ErrDirtySpecRemote) {
		t.Fatalf("untracked remote: want ErrDirtySpecRemote, got %v", err)
	}
	for _, want := range []string{
		"~/my specs/untracked.toml",
		"is untracked or gitignored in git",
		`git -C ~/'my specs' add untracked.toml && git -C ~/'my specs' commit -m "add spec"`,
		"--spec worker",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("untracked error missing %q:\n%s", want, err.Error())
		}
	}

	// Commit cleanly -> Dirty=false and DirtyReason="".
	runGit(t, repoDir, "add", "untracked.toml")
	runGit(t, repoDir, "commit", "-m", "add spec")
	if err := repoIdx.Reload(); err != nil {
		t.Fatalf("Reload(clean): %v", err)
	}
	spClean, err := repoIdx.Resolve("spec:untracked-role", true)
	if err != nil {
		t.Fatalf("Resolve(clean remote): %v", err)
	}
	if spClean.Dirty || spClean.DirtyReason != DirtyReasonNone {
		t.Fatalf("want clean spec Dirty=false reason=%q, got Dirty=%v reason=%q", DirtyReasonNone, spClean.Dirty, spClean.DirtyReason)
	}

	// 3. uncommitted (tracked in git, modified in working tree).
	if err := os.WriteFile(untrackedFile, []byte(specBody("untracked-role", "modified spec")), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := repoIdx.Reload(); err != nil {
		t.Fatalf("Reload(uncommitted): %v", err)
	}
	spUncommitted, err := repoIdx.Resolve("spec:untracked-role", false)
	if err != nil {
		t.Fatalf("Resolve(uncommitted local): %v", err)
	}
	if !spUncommitted.Dirty || spUncommitted.DirtyReason != DirtyUncommitted {
		t.Fatalf("want Dirty=true reason=%q, got Dirty=%v reason=%q", DirtyUncommitted, spUncommitted.Dirty, spUncommitted.DirtyReason)
	}
	_, err = repoIdx.Resolve("spec:untracked-role", true)
	if !errors.Is(err, ErrDirtySpecRemote) {
		t.Fatalf("uncommitted remote: want ErrDirtySpecRemote, got %v", err)
	}
	for _, want := range []string{
		"~/my specs/untracked.toml",
		"has uncommitted changes in git",
		`git -C ~/'my specs' add untracked.toml && git -C ~/'my specs' commit -m "update spec"`,
		`git -C ~/'my specs' checkout -- untracked.toml`,
		"--spec worker",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("uncommitted error missing %q:\n%s", want, err.Error())
		}
	}

	// 4. stored_pin (loaded from DB blob marked :dirty with no live disk match after restart).
	dbPath := filepath.Join(t.TempDir(), "daemon.db")
	ds, err := store.OpenDaemonStore(dbPath)
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()

	dirtyRaw := []byte(specBody("pinned-dirty", "dirty stored snapshot"))
	dirtyFullHash := FullContentHash(dirtyRaw)
	if err := ds.PutSpecBlob(store.SpecBlob{
		Hash:   dirtyFullHash,
		Name:   "pinned-dirty",
		Raw:    dirtyRaw,
		Source: SourceFile + ":dirty",
	}, time.Now().UTC()); err != nil {
		t.Fatalf("PutSpecBlob: %v", err)
	}

	pinIdx, err := NewIndexWithBlobStore("", ds)
	if err != nil {
		t.Fatalf("NewIndexWithBlobStore: %v", err)
	}
	pinRef := "spec:pinned-dirty@" + dirtyFullHash[:12]
	spStored, err := pinIdx.Resolve(pinRef, false)
	if err != nil {
		t.Fatalf("Resolve(stored_pin local): %v", err)
	}
	if !spStored.Dirty || spStored.DirtyReason != DirtyStoredPin {
		t.Fatalf("want Dirty=true reason=%q, got Dirty=%v reason=%q", DirtyStoredPin, spStored.Dirty, spStored.DirtyReason)
	}
	_, err = pinIdx.Resolve(pinRef, true)
	if !errors.Is(err, ErrDirtySpecRemote) {
		t.Fatalf("stored_pin remote: want ErrDirtySpecRemote, got %v", err)
	}
	for _, want := range []string{
		pinRef,
		"pinned to a dirty spec snapshot",
		"specs_dir",
		"yoke specs ls",
		"DIRTY=no",
		"--spec worker",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("stored_pin error missing %q:\n%s", want, err.Error())
		}
	}
}
