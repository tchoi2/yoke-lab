package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/tchoi2/tawl/internal/adapter"
	"github.com/tchoi2/tawl/internal/config"
	"github.com/tchoi2/tawl/internal/sessionmanager"
	"github.com/tchoi2/tawl/internal/spec"
	"github.com/tchoi2/tawl/internal/store"
)

func newTestSpecsServer(t *testing.T, specsDir string) (*httptest.Server, *Client, *sessionmanager.Manager) {
	t.Helper()
	tmp := t.TempDir()
	t.Setenv("TAWL_HOME", tmp)

	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.SpecsDir = specsDir
	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	mgr, err := sessionmanager.New(cfg, ds, noopProv{})
	if err != nil {
		t.Fatalf("Manager.New: %v", err)
	}
	t.Cleanup(mgr.Close)

	srv := NewServer(mgr, "")
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	return ts, NewRemoteClient(ts.URL, ""), mgr
}

func postJSONStatus(t *testing.T, url string, body any) int {
	t.Helper()
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.Post(url, "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

func TestSpecsEndpointsAndResolveSpecRef(t *testing.T) {
	specsRepo := t.TempDir()
	specPath := filepath.Join(specsRepo, "custom-reviewer.toml")
	specBody := `
[metadata]
name = "custom-reviewer"
description = "Repo-specific security reviewer"

[execution]
harnesses = ["claude-code", "opencode", "tawl-native"]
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
instructions = "Review carefully."
permission_mode = "plan"
trimmed = true

[payload.tools]
allow = ["read", "grep"]
deny = ["write", "edit"]
`
	if err := os.WriteFile(specPath, []byte(specBody), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"init"},
		{"config", "user.email", "test@tawl.local"},
		{"config", "user.name", "TAWL Test"},
		{"add", "custom-reviewer.toml"},
		{"commit", "-m", "initial custom spec"},
	} {
		cmd := exec.Command("git", append([]string{"-C", specsRepo}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}

	ts, cli, _ := newTestSpecsServer(t, specsRepo)
	ctx := context.Background()

	// 1. GET /v1/specs returns 6 built-ins + 1 custom spec.
	specs, err := cli.ListSpecs(ctx)
	if err != nil {
		t.Fatalf("ListSpecs: %v", err)
	}
	if len(specs) != 7 {
		t.Fatalf("expected 7 specs, got %d", len(specs))
	}

	// 2. GET /v1/specs/{ref...} works by bare name, spec:name, and name@hash.
	custom, err := cli.GetSpec(ctx, "custom-reviewer")
	if err != nil {
		t.Fatalf("GetSpec(custom-reviewer): %v", err)
	}
	if custom.Dirty || custom.Hash == "" {
		t.Fatalf("expected clean committed custom spec, got %+v", custom)
	}
	byPin, err := cli.GetSpec(ctx, "spec:custom-reviewer@"+custom.Hash)
	if err != nil || byPin.Hash != custom.Hash {
		t.Fatalf("GetSpec(pin): got=%+v err=%v", byPin, err)
	}

	// Unknown spec -> 404.
	resp404, err := http.Get(ts.URL + "/v1/specs/does-not-exist")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp404.Body.Close()
	if resp404.StatusCode != http.StatusNotFound {
		t.Fatalf("GET unknown spec status=%d, want 404", resp404.StatusCode)
	}

	// 3. GET /v1/resolve/spec:... returns 200 OK for built-in and pinned custom specs.
	resWorker, err := cli.ResolveRef(ctx, "spec:worker")
	if err != nil || resWorker.Kind != "spec" || resWorker.Spec == nil || resWorker.Spec.Name != "worker" {
		t.Fatalf("ResolveRef(spec:worker): %+v err=%v", resWorker, err)
	}
	resCustom, err := cli.ResolveRef(ctx, custom.Ref)
	if err != nil || resCustom.Kind != "spec" || resCustom.Spec == nil || resCustom.Spec.Hash != custom.Hash {
		t.Fatalf("ResolveRef(%s): %+v err=%v", custom.Ref, resCustom, err)
	}
	respRes404, err := http.Get(ts.URL + "/v1/resolve/spec:worker@deadbeef0000")
	if err != nil {
		t.Fatal(err)
	}
	_ = respRes404.Body.Close()
	if respRes404.StatusCode != http.StatusNotFound {
		t.Fatalf("GET unknown spec ref status=%d, want 404", respRes404.StatusCode)
	}

	// 4. POST /v1/specs/compile across harnesses + C6 policy.gap events.
	ccCompiled, err := cli.CompileSpec(ctx, spec.CompileRequest{
		SpecRef:        custom.Ref,
		Harness:        "claude-code",
		StrictSecurity: true,
		AllowAdvisory:  true,
		AgentIdle:      true,
		Overrides: spec.BoundedOverrides{
			AddAllowTools: []string{"glob"},
			AddMCPServers: []string{"audit-ro"},
		},
	})
	if err != nil {
		t.Fatalf("CompileSpec(claude-code): %v", err)
	}
	if len(ccCompiled.Gaps) != 2 || len(ccCompiled.Events) != 2 {
		t.Fatalf("expected compact_at + workspace_policy gaps/events, got gaps=%+v events=%+v", ccCompiled.Gaps, ccCompiled.Events)
	}
	for _, ev := range ccCompiled.Events {
		if ev.SchemaVersion != adapter.SchemaVersionC6 || ev.Layer != adapter.LayerHarness || ev.Type != "policy.gap" || !ev.Trusted {
			t.Fatalf("bad C6 event: %+v", ev)
		}
	}

	// 5. HTTP status codes on compile error cases.
	// Unknown spec -> 404
	if code := postJSONStatus(t, ts.URL+"/v1/specs/compile", spec.CompileRequest{
		SpecRef: "spec:nope",
		Harness: "claude-code",
	}); code != http.StatusNotFound {
		t.Fatalf("compile unknown spec status=%d, want 404", code)
	}
	// Unknown harness -> 404
	if code := postJSONStatus(t, ts.URL+"/v1/specs/compile", spec.CompileRequest{
		SpecRef: "spec:worker",
		Harness: "unknown-harness",
	}); code != http.StatusNotFound {
		t.Fatalf("compile unknown harness status=%d, want 404", code)
	}
	// Security gap under strict_security without allow_advisory -> 400
	if code := postJSONStatus(t, ts.URL+"/v1/specs/compile", spec.CompileRequest{
		SpecRef:        custom.Ref,
		Harness:        "claude-code",
		StrictSecurity: true,
		AllowAdvisory:  false,
	}); code != http.StatusBadRequest {
		t.Fatalf("compile strict security gap status=%d, want 400", code)
	}
	// Non-idle override -> 400
	if code := postJSONStatus(t, ts.URL+"/v1/specs/compile", spec.CompileRequest{
		SpecRef:   "spec:worker",
		Harness:   "opencode",
		AgentIdle: false,
		Overrides: spec.BoundedOverrides{AddAllowTools: []string{"glob"}},
	}); code != http.StatusBadRequest {
		t.Fatalf("compile non-idle override status=%d, want 400", code)
	}
	// Disallowed safety-floor override field in JSON body -> 400 (must not be silently ignored)
	if code := postJSONStatus(t, ts.URL+"/v1/specs/compile", map[string]any{
		"spec_ref":   "spec:worker",
		"harness":    "opencode",
		"agent_idle": true,
		"overrides": map[string]any{
			"min_isolation": "I0",
		},
	}); code != http.StatusBadRequest {
		t.Fatalf("compile unknown safety-floor override field status=%d, want 400", code)
	}

	// 6. Modify spec file on disk without committing -> local compile warns (200), remote compile rejects (400).
	if err := os.WriteFile(specPath, []byte(specBody+"\n# dirty edit\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dirtyLocal, err := cli.CompileSpec(ctx, spec.CompileRequest{
		SpecRef: "custom-reviewer",
		Harness: "tawl-native",
		Remote:  false,
	})
	if err != nil {
		t.Fatalf("dirty local compile failed: %v", err)
	}
	if !dirtyLocal.Dirty || len(dirtyLocal.Warnings) == 0 {
		t.Fatalf("expected dirty=true and warning, got %+v", dirtyLocal)
	}
	if code := postJSONStatus(t, ts.URL+"/v1/specs/compile", spec.CompileRequest{
		SpecRef: "custom-reviewer",
		Harness: "tawl-native",
		Remote:  true,
	}); code != http.StatusBadRequest {
		t.Fatalf("dirty remote compile status=%d, want 400", code)
	}
}
