package sessionmanager

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/spec"
	"github.com/tchoi2/yoke/internal/store"
)

func TestManagerSpecIndexResolveAndCompile(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("YOKE_HOME", tmp)

	specsRepo := filepath.Join(tmp, "specs-repo")
	if err := os.MkdirAll(specsRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	specFile := filepath.Join(specsRepo, "deployer.toml")
	specContent := `
[metadata]
name = "deployer"
description = "Release validation agent"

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
instructions = "Validate release artifacts."
permission_mode = "plan"
trimmed = true

[payload.tools]
allow = ["read", "grep"]
deny = ["write"]
`
	if err := os.WriteFile(specFile, []byte(specContent), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"init"},
		{"config", "user.email", "test@yoke.local"},
		{"config", "user.name", "YOKE Test"},
		{"add", "deployer.toml"},
		{"commit", "-m", "add deployer spec"},
	} {
		cmd := exec.Command("git", append([]string{"-C", specsRepo}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}

	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.SpecsDir = specsRepo

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	mgr, err := New(cfg, ds, &mockProvider{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mgr.Close)

	listed, err := mgr.ListSpecs()
	if err != nil {
		t.Fatalf("ListSpecs: %v", err)
	}
	if len(listed) != 7 {
		t.Fatalf("expected 6 built-in + 1 custom spec = 7, got %d", len(listed))
	}

	// ResolveRef handles spec: addresses and returns SpecSummary.
	resWorker, err := mgr.ResolveRef("spec:worker")
	if err != nil {
		t.Fatalf("ResolveRef(spec:worker): %v", err)
	}
	if resWorker.Kind != "spec" || resWorker.Spec == nil || resWorker.Spec.Name != "worker" || resWorker.Spec.Hash == "" {
		t.Fatalf("unexpected resolved worker spec: %+v", resWorker)
	}

	resCustom, err := mgr.ResolveRef("spec:deployer")
	if err != nil {
		t.Fatalf("ResolveRef(spec:deployer): %v", err)
	}
	if resCustom.Spec == nil || resCustom.Spec.Dirty || resCustom.Canonical != "spec:deployer@"+resCustom.Spec.Hash {
		t.Fatalf("unexpected resolved custom spec: %+v", resCustom)
	}

	// Unknown spec ref maps cleanly to store.ErrNotFound.
	if _, err := mgr.ResolveRef("spec:deployer@000000000000"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected store.ErrNotFound for unknown spec hash, got %v", err)
	}

	// CompileSpec across harnesses.
	ccCompiled, err := mgr.CompileSpec(spec.CompileRequest{
		SpecRef:        resCustom.Canonical,
		Harness:        spec.HarnessClaudeCode,
		StrictSecurity: true,
		AllowAdvisory:  true,
		AgentIdle:      true,
		Overrides: spec.BoundedOverrides{
			AddAllowTools: []string{"glob"},
			AddMCPServers: []string{"release-ro"},
		},
	})
	if err != nil {
		t.Fatalf("CompileSpec(claude-code): %v", err)
	}
	if len(ccCompiled.Gaps) < 2 || len(ccCompiled.Events) < 2 {
		t.Fatalf("expected compact_at + workspace_policy gaps on claude-code, got %+v", ccCompiled.Gaps)
	}

	// Unknown harness -> spec.ErrUnknownHarness.
	if _, err := mgr.CompileSpec(spec.CompileRequest{
		SpecRef: "spec:worker",
		Harness: "nonexistent-harness",
	}); !errors.Is(err, spec.ErrUnknownHarness) {
		t.Fatalf("expected ErrUnknownHarness, got %v", err)
	}

	// Modify spec file on disk without committing -> live Reload marks dirty=true!
	if err := os.WriteFile(specFile, []byte(specContent+"\n# uncommitted edit\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dirtyLocal, err := mgr.CompileSpec(spec.CompileRequest{
		SpecRef: "spec:deployer",
		Harness: spec.HarnessYokeNative,
		Remote:  false,
	})
	if err != nil {
		t.Fatalf("CompileSpec(dirty local): %v", err)
	}
	if !dirtyLocal.Dirty || len(dirtyLocal.Warnings) == 0 {
		t.Fatalf("expected dirty=true and warning on modified spec, got %+v", dirtyLocal)
	}
	if _, err := mgr.CompileSpec(spec.CompileRequest{
		SpecRef: "spec:deployer",
		Harness: spec.HarnessYokeNative,
		Remote:  true,
	}); !errors.Is(err, spec.ErrDirtySpecRemote) {
		t.Fatalf("expected ErrDirtySpecRemote on dirty spec with Remote=true, got %v", err)
	}
}
