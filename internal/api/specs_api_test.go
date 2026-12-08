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
	"strings"
	"testing"
	"time"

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

func TestSpecBlobsFullDaemonRestartResolution(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TAWL_HOME", tmp)

	specsRepo := filepath.Join(tmp, "specs-repo")
	if err := os.MkdirAll(specsRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	specPath := filepath.Join(specsRepo, "release-reviewer.toml")
	v1Body := `
[metadata]
name = "release-reviewer"
description = "Release reviewer v1"

[execution]
harnesses = ["tawl-native"]
min_isolation = "I0"
may_spawn = false

[payload]
instructions = "Check v1 artifacts."
trimmed = true
`
	if err := os.WriteFile(specPath, []byte(v1Body), 0o600); err != nil {
		t.Fatal(err)
	}
	runRepoGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", specsRepo}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runRepoGit("init")
	runRepoGit("config", "user.email", "test@tawl.local")
	runRepoGit("config", "user.name", "TAWL Test")
	runRepoGit("add", "release-reviewer.toml")
	runRepoGit("commit", "-m", "v1 spec")

	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.SpecsDir = specsRepo
	ctx := context.Background()

	// Daemon #1: open store + SessionManager + API server, resolve v1 to capture hash1.
	ds1, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatalf("OpenDaemonStore #1: %v", err)
	}
	mgr1, err := sessionmanager.New(cfg, ds1, noopProv{})
	if err != nil {
		t.Fatalf("Manager #1: %v", err)
	}
	ts1 := httptest.NewServer(NewServer(mgr1, "").Handler())
	cli1 := NewRemoteClient(ts1.URL, "")

	resV1, err := cli1.ResolveRef(ctx, "spec:release-reviewer")
	if err != nil || resV1.Spec == nil {
		t.Fatalf("Daemon #1 ResolveRef v1: got=%+v err=%v", resV1, err)
	}
	v1Ref := resV1.Canonical
	v1Hash := resV1.Spec.Hash

	// Full daemon shutdown: close API server, SessionManager, AND DaemonStore completely!
	ts1.Close()
	mgr1.Close()
	if err := ds1.Close(); err != nil {
		t.Fatalf("close ds1: %v", err)
	}

	// Mutate spec on disk to v2 and commit while daemon is offline.
	v2Body := strings.ReplaceAll(v1Body, "Release reviewer v1", "Release reviewer v2")
	if err := os.WriteFile(specPath, []byte(v2Body), 0o600); err != nil {
		t.Fatal(err)
	}
	runRepoGit("add", "release-reviewer.toml")
	runRepoGit("commit", "-m", "v2 spec")

	// Daemon #2: brand-new DaemonStore + SessionManager + API server over same daemon.db!
	ds2, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatalf("OpenDaemonStore #2: %v", err)
	}
	defer ds2.Close()
	mgr2, err := sessionmanager.New(cfg, ds2, noopProv{})
	if err != nil {
		t.Fatalf("Manager #2: %v", err)
	}
	defer mgr2.Close()
	ts2 := httptest.NewServer(NewServer(mgr2, "").Handler())
	defer ts2.Close()
	cli2 := NewRemoteClient(ts2.URL, "")

	// Unpinned spec:release-reviewer resolves to v2.
	resV2, err := cli2.ResolveRef(ctx, "spec:release-reviewer")
	if err != nil || resV2.Spec == nil || resV2.Spec.Description != "Release reviewer v2" || resV2.Spec.Hash == v1Hash {
		t.Fatalf("Daemon #2 unpinned ResolveRef: got=%+v err=%v", resV2, err)
	}

	// Pinned v1 ref MUST STILL resolve from spec_blobs after full daemon restart!
	gotV1, err := cli2.ResolveRef(ctx, v1Ref)
	if err != nil || gotV1.Spec == nil || gotV1.Spec.Description != "Release reviewer v1" || gotV1.Spec.Hash != v1Hash || gotV1.Spec.Dirty {
		t.Fatalf("Daemon #2 pinned ResolveRef(%s) after restart failed: got=%+v err=%v", v1Ref, gotV1, err)
	}
	spV1, err := cli2.GetSpec(ctx, v1Ref)
	if err != nil || spV1.Spec.Metadata.Description != "Release reviewer v1" || spV1.Hash != v1Hash {
		t.Fatalf("Daemon #2 GetSpec(%s) after restart failed: got=%+v err=%v", v1Ref, spV1, err)
	}
}

func TestSubmitRoutesThroughSingleInboxWithZeroDebounceAndIdempotency(t *testing.T) {
	ts, cli, mgr := newTestSpecsServer(t, "")
	_ = ts
	ctx := context.Background()
	ds := mgr.DaemonStore()

	// 1. Mode A session submit via POST /v1/sessions/{id}/submissions records in daemon.db inbox
	// with 0ms debounce, immediate urgency, and enforces idempotency_key.
	meta, err := cli.CreateSession(ctx, sessionmanager.CreateSessionReq{
		ID:    "ses-inbox-mode-a",
		Title: "Single Inbox Mode A",
		Kind:  store.KindStandard,
		Cwd:   t.TempDir(),
	})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	req := SubmitRequest{
		Content:        "hello via single inbox",
		DeliveryMode:   store.DeliveryFollowUp,
		Source:         "api",
		IdempotencyKey: "human-idem-1",
		DedupeKey:      "human-dk-1",
	}
	if err := cli.SubmitWithOptions(ctx, meta.ID, req); err != nil {
		t.Fatalf("SubmitWithOptions #1: %v", err)
	}
	// Repeat with identical idempotency_key -> deduplicated, no second inbox row!
	if err := cli.SubmitWithOptions(ctx, meta.ID, req); err != nil {
		t.Fatalf("SubmitWithOptions #2 (idempotent repeat): %v", err)
	}

	items, err := ds.ListAgentInbox(meta.ID, "", 10)
	if err != nil || len(items) != 1 {
		t.Fatalf("expected exactly 1 inbox item in daemon.db for Mode A submit, got %+v err=%v", items, err)
	}
	if items[0].Urgency != "immediate" || items[0].AvailableAt != items[0].CreatedAt {
		t.Fatalf("expected 0ms debounce + immediate urgency, got %+v", items[0])
	}
	if items[0].IdempotencyKey != "human-idem-1" || items[0].DedupeKey != "human-dk-1" || items[0].State != "delivered" {
		t.Fatalf("unexpected Mode A inbox item fields: %+v", items[0])
	}

	// 2. Non-Mode-A managed agent in daemon.db also accepts POST /v1/sessions/{id}/submissions
	// cleanly into daemon.db inbox (queued for orchestrator reconciler) with 0ms debounce.
	now := time.Now().UTC()
	if err := ds.UpsertManagedAgent(store.Agent{
		ID: "agt-orch-1", Name: "orch-worker", Kind: "worker", Harness: "tawl-native", State: store.AgentStateSleeping,
	}, "", t.TempDir(), now); err != nil {
		t.Fatal(err)
	}
	if err := cli.SubmitWithOptions(ctx, "agt-orch-1", SubmitRequest{
		Content:        "wake managed worker",
		DeliveryMode:   store.DeliveryFollowUp,
		Source:         "api",
		IdempotencyKey: "orch-idem-1",
		DedupeKey:      "orch-dk-1",
	}); err != nil {
		t.Fatalf("SubmitWithOptions managed agent: %v", err)
	}
	if err := cli.SubmitWithOptions(ctx, "agt-orch-1", SubmitRequest{
		Content:        "wake managed worker",
		DeliveryMode:   store.DeliveryFollowUp,
		Source:         "api",
		IdempotencyKey: "orch-idem-1",
		DedupeKey:      "orch-dk-1",
	}); err != nil {
		t.Fatalf("SubmitWithOptions managed agent repeat: %v", err)
	}

	orchItems, err := ds.ListAgentInbox("agt-orch-1", "queued", 10)
	if err != nil || len(orchItems) != 1 {
		t.Fatalf("expected 1 queued inbox item for managed agent, got %+v err=%v", orchItems, err)
	}
	if orchItems[0].Urgency != "immediate" || orchItems[0].AvailableAt != orchItems[0].CreatedAt {
		t.Fatalf("expected 0ms debounce + immediate urgency for managed agent, got %+v", orchItems[0])
	}

	// 3. Unknown delivery mode & idle steer both report effective_mode="follow_up" to callers.
	for _, tc := range []struct {
		name string
		sid  string
		mode string
		idem string
	}{
		{name: "idle_steer", sid: "ses-idle-steer-eff", mode: "steer", idem: "eff-steer-1"},
		{name: "unknown_mode", sid: "ses-unknown-mode-eff", mode: "bogus_delivery_mode", idem: "eff-unknown-1"},
	} {
		freshMeta, err := cli.CreateSession(ctx, sessionmanager.CreateSessionReq{
			ID:    tc.sid,
			Title: "Effective Mode " + tc.name,
			Kind:  store.KindStandard,
			Cwd:   t.TempDir(),
		})
		if err != nil {
			t.Fatalf("%s CreateSession: %v", tc.name, err)
		}
		body := `{"content":"check effective_mode","delivery_mode":"` + tc.mode + `","source":"api","idempotency_key":"` + tc.idem + `"}`
		httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/v1/sessions/"+freshMeta.ID+"/submissions", strings.NewReader(body))
		if err != nil {
			t.Fatalf("%s NewRequest: %v", tc.name, err)
		}
		httpReq.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(httpReq)
		if err != nil {
			t.Fatalf("%s Do: %v", tc.name, err)
		}
		var out map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			resp.Body.Close()
			t.Fatalf("%s decode: %v", tc.name, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("%s status=%d want 202 body=%v", tc.name, resp.StatusCode, out)
		}
		if out["effective_mode"] != "follow_up" {
			t.Fatalf("%s effective_mode=%v want follow_up (body=%v)", tc.name, out["effective_mode"], out)
		}
	}
}
