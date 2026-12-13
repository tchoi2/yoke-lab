package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tchoi2/tawl/internal/adapter/native"
	"github.com/tchoi2/tawl/internal/config"
	"github.com/tchoi2/tawl/internal/orchestrator"
	"github.com/tchoi2/tawl/internal/provider"
	"github.com/tchoi2/tawl/internal/sandbox/remote"
	"github.com/tchoi2/tawl/internal/sessionmanager"
	"github.com/tchoi2/tawl/internal/store"
	"github.com/tchoi2/tawl/internal/workspace"
)

// scriptedRemoteLLM drives deterministic tool calls for Mode A API tests.
type scriptedRemoteLLM struct {
	mu      sync.Mutex
	calls   map[string]int
	actions map[string][]store.MessagePart // keyed by prompt substring
}

func (s *scriptedRemoteLLM) Name() string             { return "scripted-remote-llm" }
func (s *scriptedRemoteLLM) ContextWindow(string) int { return 64000 }
func (s *scriptedRemoteLLM) Generate(_ context.Context, req provider.GenerateRequest) (provider.GenerateResult, error) {
	// Identify which prompt is active from the first user message.
	var key string
	var hasToolResp bool
	for _, m := range req.Messages {
		for _, p := range m.Parts {
			if p.FunctionResponse != nil {
				hasToolResp = true
			}
			if m.Role == "user" && p.Text != "" && key == "" {
				key = p.Text
			}
		}
	}
	if hasToolResp {
		return provider.GenerateResult{Parts: []store.MessagePart{{Text: "done"}}}, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for substr, parts := range s.actions {
		if strings.Contains(key, substr) {
			return provider.GenerateResult{Parts: parts}, nil
		}
	}
	return provider.GenerateResult{Parts: []store.MessagePart{{Text: "ok"}}}, nil
}
func (s *scriptedRemoteLLM) GenerateStream(ctx context.Context, req provider.GenerateRequest, _ provider.StreamCallbacks) (provider.GenerateResult, error) {
	return s.Generate(ctx, req)
}

func buildFakeDriverBin(t *testing.T, dir string) string {
	t.Helper()
	bin := filepath.Join(dir, "tawl-fake-sandbox-driver")
	cmd := exec.Command("go", "build", "-o", bin, "../../cmd/tawl-fake-sandbox-driver")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fake driver: %v\n%s", err, string(out))
	}
	return bin
}

func initTestGitRepo(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir repo %s: %v", dir, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("baseline\n"), 0o644); err != nil {
		t.Fatalf("write README: %v", err)
	}
	runGitAPI(t, dir, "init", "-q")
	runGitAPI(t, dir, "add", ".")
	runGitAPI(t, dir, "commit", "-q", "-m", "initial")
}

func writeCommittedSpecRepo(t *testing.T, root string, specs map[string]string) string {
	t.Helper()
	specDir := filepath.Join(root, ".tawl", "agents")
	if err := os.MkdirAll(specDir, 0o755); err != nil {
		t.Fatalf("mkdir specs: %v", err)
	}
	for filename, body := range specs {
		if err := os.WriteFile(filepath.Join(specDir, filename), []byte(body), 0o644); err != nil {
			t.Fatalf("write spec %s: %v", filename, err)
		}
	}
	runGitAPI(t, root, "init", "-q")
	runGitAPI(t, root, "add", ".")
	runGitAPI(t, root, "commit", "-q", "-m", "add specs")
	return specDir
}

func doRawHTTP(t *testing.T, method, rawURL string, body any) *http.Response {
	t.Helper()
	var rdr bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&rdr).Encode(body); err != nil {
			t.Fatalf("encode body: %v", err)
		}
	}
	req, err := http.NewRequest(method, rawURL, &rdr)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("http %s %s: %v", method, rawURL, err)
	}
	return resp
}

func TestRemoteModeAAPIStatusSpawnDiffPromoteAndErrors(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	tmp := t.TempDir()
	driverBin := buildFakeDriverBin(t, tmp)

	specDir := writeCommittedSpecRepo(t, filepath.Join(tmp, "specs-repo"), map[string]string{
		"remote-worker.toml": `api_version = "fabric.tawl/v1"
kind = "AgentSpec"

[metadata]
name = "remote-worker"

[execution]
harnesses = ["tawl-native"]
min_isolation = "I3"

[execution.workspace_policy]
rw_paths = ["**"]

[payload]
permission_mode = "bypassPermissions"
`,
		"remote-denied.toml": `api_version = "fabric.tawl/v1"
kind = "AgentSpec"

[metadata]
name = "remote-denied"

[execution]
harnesses = ["tawl-native"]
min_isolation = "I3"

[execution.workspace_policy]
rw_paths = ["**"]
denied_paths = ["secrets/**"]

[payload]
permission_mode = "bypassPermissions"
`,
		"local-worker.toml": `api_version = "fabric.tawl/v1"
kind = "AgentSpec"

[metadata]
name = "local-worker"

[execution]
harnesses = ["tawl-native"]
min_isolation = "I1"
`,
		"unsupported-harness.toml": `api_version = "fabric.tawl/v1"
kind = "AgentSpec"

[metadata]
name = "unsupported-harness"

[execution]
harnesses = ["claude-code"]
min_isolation = "I3"
`,
	})

	hostRepo := filepath.Join(tmp, "host-repo")
	initTestGitRepo(t, hostRepo)
	nonGitDir := filepath.Join(tmp, "not-a-git-repo")
	if err := os.MkdirAll(nonGitDir, 0o755); err != nil {
		t.Fatalf("mkdir nonGitDir: %v", err)
	}

	llm := &scriptedRemoteLLM{
		calls: map[string]int{},
		actions: map[string][]store.MessagePart{
			"CREATE_HELLO": {
				{FunctionCall: &store.FunctionCall{
					ID:   "fc_write_hello",
					Name: "write",
					Args: json.RawMessage(`{"path":"hello.txt","content":"hello from remote sandbox\n"}`),
				}},
			},
			"WRITE_SECRET_VIA_BASH": {
				{FunctionCall: &store.FunctionCall{
					ID:   "fc_bash_secret",
					Name: "bash",
					Args: json.RawMessage(`{"command":"mkdir -p secrets && printf 'leaked\n' > secrets/token.txt"}`),
				}},
			},
		},
	}

	t.Setenv("TAWL_HOME", tmp)
	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.SpecsDir = specDir
	cfg.Model = "test-model"

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	mgr, err := sessionmanager.New(cfg, ds, llm)
	if err != nil {
		t.Fatalf("sessionmanager.New: %v", err)
	}
	t.Cleanup(mgr.Close)

	provStrict, err := remote.NewProvider(remote.Config{
		Name:             "strict-drv",
		DriverBin:        driverBin,
		DriverArgs:       []string{"--isolation", "I3", "--no-suspend", "--path-policy", "none"},
		MinIsolation:     "I3",
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatalf("remote.NewProvider(strict): %v", err)
	}
	t.Cleanup(func() { _ = provStrict.Close() })

	provOptIn, err := remote.NewProvider(remote.Config{
		Name:             "optin-drv",
		DriverBin:        driverBin,
		DriverArgs:       []string{"--isolation", "I3", "--no-suspend", "--path-policy", "none"},
		MinIsolation:     "I3",
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatalf("remote.NewProvider(optin): %v", err)
	}
	t.Cleanup(func() { _ = provOptIn.Close() })

	natAdp, err := native.New(native.Config{
		Store:       ds,
		Provider:    llm,
		BaseConfig:  cfg,
		SessionsDir: filepath.Join(tmp, "sessions"),
	})
	if err != nil {
		t.Fatalf("native.New: %v", err)
	}
	t.Cleanup(func() { _ = natAdp.Close() })

	bs := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ShadowRootDir:   filepath.Join(tmp, "shadow"),
		PrivateStoreDir: filepath.Join(tmp, "priv"),
		FenceValidator:  workspace.NewStoreFenceValidator(ds),
	})
	bs.SetPersistSnapshots(true)
	t.Cleanup(func() { _ = bs.Close(context.Background()) })

	var failNextSnapshot atomic.Bool
	drv := orchestrator.NewLocalPlacementDriver(ds, tmp, natAdp)
	orch, err := orchestrator.New(orchestrator.Config{
		Store:               ds,
		Driver:              drv,
		BundleStore:         bs,
		SpecIndex:           mgr.SpecIndex(),
		Descriptors:         mgr.DescriptorCatalog(),
		Leader:              orchestrator.LeaderConfig{LeaseTTL: time.Minute},
		DefaultRemoteDriver: "strict-drv",
		MemoryRootDir:       filepath.Join(tmp, "mem"),
		RemoteDrivers: []orchestrator.RemoteDriverConfig{
			{Name: "strict-drv", Provider: provStrict, MinIsolation: "I3", AllowUnenforcedDeniedPaths: false},
			{Name: "optin-drv", Provider: provOptIn, MinIsolation: "I3", AllowUnenforcedDeniedPaths: true},
		},
		RemoteSnapshotHook: func(_ context.Context, _ string, _ string) error {
			if failNextSnapshot.Load() {
				return errors.New("injected snapshot failure")
			}
			return nil
		},
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	t.Cleanup(func() { orch.Stop() })

	if ok, err := orch.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
		t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
	}

	srv := NewServer(mgr, "")
	srv.SetOrchestrator(orch)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	cli := NewRemoteClient(ts.URL, "")

	// 1. GET /v1/status before any spawn reports lazy "unconnected" drivers.
	st0, err := cli.Status(ctx)
	if err != nil {
		t.Fatalf("GET /v1/status (initial): %v", err)
	}
	if len(st0.SandboxDrivers) != 2 {
		t.Fatalf("expected 2 sandbox drivers, got %+v", st0.SandboxDrivers)
	}
	for _, d := range st0.SandboxDrivers {
		if d.State != "unconnected" {
			t.Fatalf("expected initial driver %q state=unconnected, got %+v", d.Name, d)
		}
	}

	// 2. Fail-closed remote spawn errors via POST /v1/agents:
	t.Run("spawn_fail_closed_errors", func(t *testing.T) {
		// 2a. Non-git work_dir -> 400
		resp := doRawHTTP(t, http.MethodPost, ts.URL+"/v1/agents", CreateAgentRequest{
			Managed: true, SpecRef: "remote-worker", WorkDir: nonGitDir, Driver: "strict-drv",
		})
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("non-git work_dir status=%d want 400", resp.StatusCode)
		}

		// 2b. Unknown driver -> 400
		resp = doRawHTTP(t, http.MethodPost, ts.URL+"/v1/agents", CreateAgentRequest{
			Managed: true, SpecRef: "remote-worker", WorkDir: hostRepo, Driver: "missing-driver",
		})
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("unknown driver status=%d want 400", resp.StatusCode)
		}

		// 2c. Non-RemoteExecutor harness -> 400
		resp = doRawHTTP(t, http.MethodPost, ts.URL+"/v1/agents", CreateAgentRequest{
			Managed: true, SpecRef: "unsupported-harness", WorkDir: hostRepo, Driver: "strict-drv",
		})
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("unsupported remote harness status=%d want 400", resp.StatusCode)
		}

		// 2d. denied_paths without allow_unenforced_denied_paths opt-in -> 422
		resp = doRawHTTP(t, http.MethodPost, ts.URL+"/v1/agents", CreateAgentRequest{
			Managed: true, SpecRef: "remote-denied", WorkDir: hostRepo, Driver: "strict-drv",
		})
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnprocessableEntity {
			t.Fatalf("unenforced denied_paths status=%d want 422", resp.StatusCode)
		}

		// 2e. Nit B: invalid repo_ref (leading '-' option injection, '..' range, '@{0}', spaces) -> 400
		for _, badRef := range []string{"--upload-pack=sh", "-v", "foo..bar", "HEAD@{0}", "bad ref", "refs/heads/a.lock"} {
			resp = doRawHTTP(t, http.MethodPost, ts.URL+"/v1/agents", CreateAgentRequest{
				Managed: true, SpecRef: "remote-worker", WorkDir: hostRepo, Driver: "strict-drv", RepoRef: badRef,
			})
			resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("invalid repo_ref %q status=%d want 400", badRef, resp.StatusCode)
			}
		}

		// 2f. Nit B: valid repo_ref values (branch, slash ref, commit SHA) -> 201 and pinned to exact commit OID
		headOut, herr := exec.Command("git", "-C", hostRepo, "rev-parse", "HEAD").Output()
		if herr != nil {
			t.Fatalf("rev-parse HEAD: %v", herr)
		}
		headSHA := strings.TrimSpace(string(headOut))
		if err := exec.Command("git", "-C", hostRepo, "rev-parse", "--verify", "refs/heads/main").Run(); err != nil {
			if out, berr := exec.Command("git", "-C", hostRepo, "branch", "main", "HEAD").CombinedOutput(); berr != nil {
				t.Fatalf("create branch main: %v (%s)", berr, string(out))
			}
		}
		if out, berr := exec.Command("git", "-C", hostRepo, "branch", "feat/valid-ref", "HEAD").CombinedOutput(); berr != nil {
			t.Fatalf("create branch feat/valid-ref: %v (%s)", berr, string(out))
		}
		for i, goodRef := range []string{"main", "feat/valid-ref", headSHA} {
			resp = doRawHTTP(t, http.MethodPost, ts.URL+"/v1/agents", CreateAgentRequest{
				Managed: true, SpecRef: "remote-worker", WorkDir: hostRepo, Driver: "strict-drv", RepoRef: goodRef,
				RegisterExternalAgentReq: store.RegisterExternalAgentReq{ID: "agt_good_ref_" + string(rune('a'+i))},
			})
			var spawned SpawnManagedAgentResponse
			_ = json.NewDecoder(resp.Body).Decode(&spawned)
			resp.Body.Close()
			if resp.StatusCode != http.StatusCreated {
				t.Fatalf("valid repo_ref %q status=%d want 201", goodRef, resp.StatusCode)
			}
			if spawned.Environment == nil || spawned.Environment.RepoRef != headSHA {
				t.Fatalf("valid repo_ref %q should pin to commit OID %q, got %+v", goodRef, headSHA, spawned.Environment)
			}
		}
	})

	// 3. Spawn a real remote agent via POST /v1/agents with driver, egress_profile, repo_ref.
	headOut, herr := exec.Command("git", "-C", hostRepo, "rev-parse", "HEAD").Output()
	if herr != nil {
		t.Fatalf("rev-parse HEAD: %v", herr)
	}
	wantHeadOID := strings.TrimSpace(string(headOut))
	spawnResp, err := cli.SpawnManagedAgent(ctx, CreateAgentRequest{
		SpecRef:       "remote-worker",
		WorkDir:       hostRepo,
		Driver:        "strict-drv",
		EgressProfile: "restricted",
		RepoRef:       "HEAD",
		Prompt:        "CREATE_HELLO",
		RegisterExternalAgentReq: store.RegisterExternalAgentReq{
			ID:   "agt_api_remote_ok",
			Name: "Remote Worker",
		},
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent(remote): %v", err)
	}
	if spawnResp.Environment == nil || spawnResp.Environment.DriverName != "strict-drv" ||
		spawnResp.Environment.EgressProfile != "restricted" || spawnResp.Environment.RepoRef != wantHeadOID {
		t.Fatalf("unexpected remote env after spawn (want pinned repo_ref %q): %+v", wantHeadOID, spawnResp.Environment)
	}

	// GET /v1/status now reports strict-drv state="ok" while optin-drv remains "unconnected".
	st1, err := cli.Status(ctx)
	if err != nil {
		t.Fatalf("GET /v1/status (after spawn): %v", err)
	}
	byName := map[string]sessionmanager.SandboxDriverStatus{}
	for _, d := range st1.SandboxDrivers {
		byName[d.Name] = d
	}
	if byName["strict-drv"].State != "ok" || byName["optin-drv"].State != "unconnected" {
		t.Fatalf("unexpected driver states after strict-drv spawn: %+v", st1.SandboxDrivers)
	}

	// Nit C: Diff before any snapshot returns 404 Not Found; wrong HTTP methods return 405.
	resp := doRawHTTP(t, http.MethodGet, ts.URL+"/v1/agents/agt_api_remote_ok/diff", nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("diff before snapshot status=%d want 404", resp.StatusCode)
	}
	resp = doRawHTTP(t, http.MethodPost, ts.URL+"/v1/agents/agt_api_remote_ok/diff", nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST /diff status=%d want 405", resp.StatusCode)
	}
	resp = doRawHTTP(t, http.MethodGet, ts.URL+"/v1/agents/agt_api_remote_ok/promote", nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET /promote status=%d want 405", resp.StatusCode)
	}
	resp = doRawHTTP(t, http.MethodGet, ts.URL+"/v1/agents/does-not-exist/diff", nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("diff missing agent status=%d want 404", resp.StatusCode)
	}

	// Spawn a local agent to confirm diff on non-remote agent returns 400.
	if _, err := cli.SpawnManagedAgent(ctx, CreateAgentRequest{
		SpecRef: "local-worker",
		WorkDir: hostRepo,
		RegisterExternalAgentReq: store.RegisterExternalAgentReq{
			ID: "agt_api_local",
		},
	}); err != nil {
		t.Fatalf("SpawnManagedAgent(local): %v", err)
	}
	resp = doRawHTTP(t, http.MethodGet, ts.URL+"/v1/agents/agt_api_local/diff", nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("diff local agent status=%d want 400", resp.StatusCode)
	}

	// 4. Execute the remote turn and wait for verified Zone 1 snapshot.
	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce: %v", err)
	}
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		det, derr := cli.GetAgent(ctx, "agt_api_remote_ok")
		if derr == nil && det.Agent.State == store.AgentStateIdleWarm && det.Environment != nil && det.Environment.LastSnapshotID != "" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	// Verify GET /v1/agents/{id} exposes full remote environment metadata.
	det, err := cli.GetAgent(ctx, "agt_api_remote_ok")
	if err != nil {
		t.Fatalf("GetAgent(remote): %v", err)
	}
	if det.Environment == nil || det.Environment.Kind != store.EnvKindRemoteSandbox ||
		det.Environment.DriverName != "strict-drv" || det.Environment.SandboxID == "" ||
		det.Environment.RemoteRef == "" || det.Environment.WorkspaceID == "" ||
		det.Environment.LastSnapshotID == "" || det.Environment.State != "running" {
		t.Fatalf("missing remote environment metadata in GET /v1/agents/{id}: %+v", det.Environment)
	}

	// 5. GET /v1/agents/{id}/diff returns hello.txt addition and is clean (blocked=false).
	diffRep, err := cli.DiffAgentWorkspace(ctx, "agt_api_remote_ok")
	if err != nil {
		t.Fatalf("DiffAgentWorkspace: %v", err)
	}
	if diffRep.Blocked || len(diffRep.Changes) != 1 || diffRep.Changes[0].Action != "add" || diffRep.Changes[0].Path != "hello.txt" {
		t.Fatalf("unexpected diff report: %+v", diffRep)
	}

	// 6. POST /v1/agents/{id}/promote exports to host git branch and commits hello.txt!
	promRes, err := cli.PromoteAgentWorkspace(ctx, "agt_api_remote_ok", PromoteAgentRequest{
		TargetRef:     "feat/remote-hello",
		CommitMessage: "promote hello from remote sandbox",
	})
	if err != nil {
		t.Fatalf("PromoteAgentWorkspace: %v", err)
	}
	if promRes.CommitOID == "" || promRes.TargetRef != "refs/heads/feat/remote-hello" {
		t.Fatalf("unexpected promote result: %+v", promRes)
	}
	gitShow := exec.Command("git", "-C", hostRepo, "show", "refs/heads/feat/remote-hello:hello.txt")
	out, err := gitShow.CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "hello from remote sandbox" {
		t.Fatalf("expected promoted file on host branch, err=%v out=%q", err, string(out))
	}

	// 7. Layer 4 diff-gate violation test: spawn with optin-drv (allow_unenforced_denied_paths=true),
	// write secrets/token.txt via remote bash, verify GET /diff reports blocked=true and POST /promote returns 409 with violations.
	optInSpawn, err := cli.SpawnManagedAgent(ctx, CreateAgentRequest{
		SpecRef: "remote-denied",
		WorkDir: hostRepo,
		Driver:  "optin-drv",
		Prompt:  "WRITE_SECRET_VIA_BASH",
		RegisterExternalAgentReq: store.RegisterExternalAgentReq{
			ID: "agt_api_denied_viol",
		},
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent(optin-drv): %v", err)
	}
	if len(optInSpawn.CompiledPolicy.Warnings) == 0 {
		t.Fatalf("expected allow_unenforced_denied_paths warning on opt-in spawn")
	}
	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(optin): %v", err)
	}
	deadline = time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		d2, derr := cli.GetAgent(ctx, "agt_api_denied_viol")
		if derr == nil && d2.Agent.State == store.AgentStateIdleWarm && d2.Environment != nil && d2.Environment.LastSnapshotID != "" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	violDiff, err := cli.DiffAgentWorkspace(ctx, "agt_api_denied_viol")
	if err != nil {
		t.Fatalf("DiffAgentWorkspace(viol): %v", err)
	}
	if !violDiff.Blocked || len(violDiff.Violations) == 0 {
		t.Fatalf("expected blocked diff report with violations, got %+v", violDiff)
	}

	_, promErr := cli.PromoteAgentWorkspace(ctx, "agt_api_denied_viol", PromoteAgentRequest{
		Branch: "feat/should-not-exist",
	})
	var apiErr *APIError
	if !errors.As(promErr, &apiErr) || apiErr.StatusCode != http.StatusConflict ||
		apiErr.Code != "promotion_rejected" || !apiErr.Blocked || len(apiErr.Violations) == 0 {
		t.Fatalf("expected 409 APIError with structured Layer 4 violations, got err=%v (%#v)", promErr, apiErr)
	}
	if exec.Command("git", "-C", hostRepo, "rev-parse", "--verify", "refs/heads/feat/should-not-exist").Run() == nil {
		t.Fatalf("blocked promotion must not create host branch")
	}

	// 8. Terminate with snapshot failure records work_lost=true visible in BOTH GET /v1/agents/{id} and GET /v1/status!
	failNextSnapshot.Store(true)
	if err := cli.TerminateAgent(ctx, "agt_api_remote_ok"); err != nil {
		t.Fatalf("TerminateAgent: %v", err)
	}
	failNextSnapshot.Store(false)

	detLost, err := cli.GetAgent(ctx, "agt_api_remote_ok")
	if err != nil {
		t.Fatalf("GetAgent(after terminate snapshot fail): %v", err)
	}
	if !detLost.WorkLost || !strings.Contains(detLost.WorkLostSummary, "terminate_snapshot_failed") {
		t.Fatalf("expected work_lost=true with summary on GET /v1/agents/{id}, got work_lost=%v summary=%q env=%+v",
			detLost.WorkLost, detLost.WorkLostSummary, detLost.Environment)
	}

	stLost, err := cli.Status(ctx)
	if err != nil {
		t.Fatalf("Status(after work_lost): %v", err)
	}
	if stLost.WorkLostCount < 1 || len(stLost.WorkLostNotices) < 1 {
		t.Fatalf("expected work_lost_count >= 1 in GET /v1/status, got %+v", stLost)
	}
	foundLost := false
	for _, n := range stLost.WorkLostNotices {
		if n.AgentID == "agt_api_remote_ok" && n.Kind == "terminate_snapshot_failed" {
			foundLost = true
		}
	}
	if !foundLost {
		t.Fatalf("expected terminate_snapshot_failed notice for agt_api_remote_ok in /v1/status, got %+v", stLost.WorkLostNotices)
	}

	// 9. Lease lost -> POST /v1/agents/{id}/promote returns 503 Service Unavailable.
	_ = orch.Leader().Release()
	resp = doRawHTTP(t, http.MethodPost, ts.URL+"/v1/agents/agt_api_remote_ok/promote", PromoteAgentRequest{TargetRef: "feat/standby"})
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("promote when standby status=%d want 503", resp.StatusCode)
	}
}

func TestRemoteModeAAPIReapPendingStatusIncludesRetired(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	tmp := t.TempDir()
	driverBin := buildFakeDriverBin(t, tmp)
	specDir := writeCommittedSpecRepo(t, filepath.Join(tmp, "specs-repo"), map[string]string{
		"remote-worker.toml": `api_version = "fabric.tawl/v1"
kind = "AgentSpec"

[metadata]
name = "remote-worker"

[execution]
harnesses = ["tawl-native"]
min_isolation = "I3"
`,
	})
	hostRepo := filepath.Join(tmp, "host-repo")
	initTestGitRepo(t, hostRepo)

	t.Setenv("TAWL_HOME", tmp)
	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.SpecsDir = specDir
	cfg.Model = "test-model"

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	mgr, err := sessionmanager.New(cfg, ds, staticRetireLLM{})
	if err != nil {
		t.Fatalf("sessionmanager.New: %v", err)
	}
	t.Cleanup(mgr.Close)

	// Driver fails sandbox.destroy so Terminate / Retire leaves env in reap_pending!
	prov, err := remote.NewProvider(remote.Config{
		Name:             "flaky-destroy",
		DriverBin:        driverBin,
		DriverArgs:       []string{"--isolation", "I3", "--no-suspend", "--fault-destroy-error"},
		MinIsolation:     "I3",
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatalf("remote.NewProvider: %v", err)
	}
	t.Cleanup(func() { _ = prov.Close() })

	natAdp, err := native.New(native.Config{
		Store:       ds,
		Provider:    staticRetireLLM{},
		BaseConfig:  cfg,
		SessionsDir: filepath.Join(tmp, "sessions"),
	})
	if err != nil {
		t.Fatalf("native.New: %v", err)
	}
	t.Cleanup(func() { _ = natAdp.Close() })

	bs := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ShadowRootDir:   filepath.Join(tmp, "shadow"),
		PrivateStoreDir: filepath.Join(tmp, "priv"),
		FenceValidator:  workspace.NewStoreFenceValidator(ds),
	})
	bs.SetPersistSnapshots(true)
	t.Cleanup(func() { _ = bs.Close(context.Background()) })

	drv := orchestrator.NewLocalPlacementDriver(ds, tmp, natAdp)
	orch, err := orchestrator.New(orchestrator.Config{
		Store:               ds,
		Driver:              drv,
		BundleStore:         bs,
		SpecIndex:           mgr.SpecIndex(),
		Descriptors:         mgr.DescriptorCatalog(),
		DefaultRemoteDriver: "flaky-destroy",
		MemoryRootDir:       filepath.Join(tmp, "mem"),
		RemoteDrivers: []orchestrator.RemoteDriverConfig{
			{Name: "flaky-destroy", Provider: prov, MinIsolation: "I3"},
		},
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	t.Cleanup(func() { orch.Stop() })

	if ok, err := orch.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
		t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
	}

	srv := NewServer(mgr, "")
	srv.SetOrchestrator(orch)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	cli := NewRemoteClient(ts.URL, "")

	const agentID = "agt_reap_retired"
	if _, err := cli.SpawnManagedAgent(ctx, CreateAgentRequest{
		SpecRef: "remote-worker",
		WorkDir: hostRepo,
		Driver:  "flaky-destroy",
		Prompt:  "run once",
		RegisterExternalAgentReq: store.RegisterExternalAgentReq{
			ID: agentID,
		},
	}); err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce: %v", err)
	}
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		det, derr := cli.GetAgent(ctx, agentID)
		if derr == nil && det.Agent.State == store.AgentStateIdleWarm && det.Environment != nil && det.Environment.SandboxID != "" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	// Retire the agent while sandbox.destroy fails -> agent is retired, env stays reap_pending!
	retired, err := cli.RetireAgent(ctx, agentID, store.RetireRejectIfActive)
	if err != nil {
		t.Fatalf("RetireAgent: %v", err)
	}
	if retired.State != store.AgentStateRetired {
		t.Fatalf("expected retired state, got %+v", retired)
	}

	// GET /v1/agents/{id} exposes env.state="reap_pending" + sandbox_id + last_error.
	det, err := cli.GetAgent(ctx, agentID)
	if err != nil {
		t.Fatalf("GetAgent(retired): %v", err)
	}
	if det.Environment == nil || det.Environment.State != "reap_pending" || det.Environment.SandboxID == "" || det.Environment.LastError == "" {
		t.Fatalf("expected reap_pending environment on retired agent detail, got %+v", det.Environment)
	}

	// GET /v1/status surfaces the retired agent's reap_pending environment!
	st, err := cli.Status(ctx)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if len(st.ReapPendingEnvironments) != 1 {
		t.Fatalf("expected 1 reap_pending environment in /v1/status, got %+v", st.ReapPendingEnvironments)
	}
	rp := st.ReapPendingEnvironments[0]
	if rp.AgentID != agentID || rp.AgentState != string(store.AgentStateRetired) ||
		rp.DriverName != "flaky-destroy" || rp.SandboxID == "" || rp.LastError == "" {
		t.Fatalf("unexpected reap_pending summary: %+v", rp)
	}
}

func TestRemoteModeAPromoteBundleConfinementAndOExcl(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	tmp := t.TempDir()
	driverBin := buildFakeDriverBin(t, tmp)
	specDir := writeCommittedSpecRepo(t, filepath.Join(tmp, "specs-repo"), map[string]string{
		"remote-worker.toml": `api_version = "fabric.tawl/v1"
kind = "AgentSpec"

[metadata]
name = "remote-worker"

[execution]
harnesses = ["tawl-native"]
min_isolation = "I3"

[execution.workspace_policy]
rw_paths = ["**"]

[payload]
permission_mode = "bypassPermissions"
`,
	})
	hostRepo := filepath.Join(tmp, "host-repo")
	initTestGitRepo(t, hostRepo)

	llm := &scriptedRemoteLLM{
		calls: map[string]int{},
		actions: map[string][]store.MessagePart{
			"CREATE_BUNDLE_FILE": {
				{FunctionCall: &store.FunctionCall{
					ID:   "fc_write_b",
					Name: "write",
					Args: json.RawMessage(`{"path":"bundled.txt","content":"bundle payload\n"}`),
				}},
			},
		},
	}

	t.Setenv("TAWL_HOME", tmp)
	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.SpecsDir = specDir
	cfg.Model = "test-model"

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	mgr, err := sessionmanager.New(cfg, ds, llm)
	if err != nil {
		t.Fatalf("sessionmanager.New: %v", err)
	}
	t.Cleanup(mgr.Close)

	prov, err := remote.NewProvider(remote.Config{
		Name:             "bundle-drv",
		DriverBin:        driverBin,
		DriverArgs:       []string{"--isolation", "I3", "--no-suspend"},
		MinIsolation:     "I3",
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatalf("remote.NewProvider: %v", err)
	}
	t.Cleanup(func() { _ = prov.Close() })

	natAdp, err := native.New(native.Config{
		Store:       ds,
		Provider:    llm,
		BaseConfig:  cfg,
		SessionsDir: filepath.Join(tmp, "sessions"),
	})
	if err != nil {
		t.Fatalf("native.New: %v", err)
	}
	t.Cleanup(func() { _ = natAdp.Close() })

	bs := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ShadowRootDir:   filepath.Join(tmp, "shadow"),
		PrivateStoreDir: filepath.Join(tmp, "priv"),
		FenceValidator:  workspace.NewStoreFenceValidator(ds),
	})
	bs.SetPersistSnapshots(true)
	t.Cleanup(func() { _ = bs.Close(context.Background()) })

	drv := orchestrator.NewLocalPlacementDriver(ds, tmp, natAdp)
	orch, err := orchestrator.New(orchestrator.Config{
		Store:               ds,
		Driver:              drv,
		BundleStore:         bs,
		SpecIndex:           mgr.SpecIndex(),
		Descriptors:         mgr.DescriptorCatalog(),
		Leader:              orchestrator.LeaderConfig{LeaseTTL: time.Minute},
		DefaultRemoteDriver: "bundle-drv",
		MemoryRootDir:       filepath.Join(tmp, "mem"),
		RemoteDrivers:       []orchestrator.RemoteDriverConfig{{Name: "bundle-drv", Provider: prov, MinIsolation: "I3"}},
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	t.Cleanup(func() { orch.Stop() })

	if ok, err := orch.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
		t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
	}

	srv := NewServer(mgr, "")
	srv.SetOrchestrator(orch)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	cli := NewRemoteClient(ts.URL, "")

	const agentID = "agt_bundle_test"
	if _, err := cli.SpawnManagedAgent(ctx, CreateAgentRequest{
		SpecRef: "remote-worker",
		WorkDir: hostRepo,
		Driver:  "bundle-drv",
		Prompt:  "CREATE_BUNDLE_FILE",
		RegisterExternalAgentReq: store.RegisterExternalAgentReq{
			ID: agentID,
		},
	}); err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce: %v", err)
	}
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		det, derr := cli.GetAgent(ctx, agentID)
		if derr == nil && det.Agent.State == store.AgentStateIdleWarm && det.Environment != nil && det.Environment.LastSnapshotID != "" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	exportsDir := filepath.Join(cfg.DataDir, "exports")
	if err := os.MkdirAll(exportsDir, 0o700); err != nil {
		t.Fatalf("mkdir exportsDir: %v", err)
	}

	// 1. Absolute path outside <DataDir>/exports -> 400 Bad Request, file NOT created.
	outsidePath := filepath.Join(t.TempDir(), "outside.bundle")
	resp := doRawHTTP(t, http.MethodPost, ts.URL+"/v1/agents/"+agentID+"/promote", PromoteAgentRequest{
		Format:     workspace.ExportFormatBundle,
		BundlePath: outsidePath,
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("outside bundle_path status=%d want 400", resp.StatusCode)
	}
	if _, err := os.Stat(outsidePath); !os.IsNotExist(err) {
		t.Fatalf("outside file must not be created: %v", err)
	}

	// 2. '../' traversal (relative and absolute) + escaping symlink -> 400 Bad Request, file NOT created.
	escapeAbs := filepath.Join(exportsDir, "..", "escape.bundle")
	outsideSymTarget := t.TempDir()
	escapeSym := filepath.Join(exportsDir, "sym_out")
	if err := os.Symlink(outsideSymTarget, escapeSym); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	for _, badPath := range []string{
		"../escape.bundle",
		"sub/nested.bundle",
		".hidden.bundle",
		exportsDir + "/../escape.bundle",
		filepath.Join(escapeSym, "pwn.bundle"),
	} {
		resp = doRawHTTP(t, http.MethodPost, ts.URL+"/v1/agents/"+agentID+"/promote", PromoteAgentRequest{
			Format:     workspace.ExportFormatBundle,
			BundlePath: badPath,
		})
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("traversal/symlink bundle_path %q status=%d want 400", badPath, resp.StatusCode)
		}
	}
	if _, err := os.Stat(escapeAbs); !os.IsNotExist(err) {
		t.Fatalf("traversal file %q must not be created: %v", escapeAbs, err)
	}
	if _, err := os.Stat(filepath.Join(outsideSymTarget, "pwn.bundle")); !os.IsNotExist(err) {
		t.Fatalf("symlink escape file must not be created: %v", err)
	}

	// 3. Existing file inside <DataDir>/exports -> 409 Conflict (O_EXCL), original contents untouched!
	existingPath := filepath.Join(exportsDir, "existing.bundle")
	const sentinel = "DO NOT OVERWRITE THIS FILE\n"
	if err := os.WriteFile(existingPath, []byte(sentinel), 0o600); err != nil {
		t.Fatalf("write existing sentinel: %v", err)
	}
	for _, reqPath := range []string{"existing.bundle", existingPath} {
		resp = doRawHTTP(t, http.MethodPost, ts.URL+"/v1/agents/"+agentID+"/promote", PromoteAgentRequest{
			Format:     workspace.ExportFormatBundle,
			BundlePath: reqPath,
		})
		resp.Body.Close()
		if resp.StatusCode != http.StatusConflict {
			t.Fatalf("existing bundle_path %q status=%d want 409", reqPath, resp.StatusCode)
		}
		got, rerr := os.ReadFile(existingPath)
		if rerr != nil || string(got) != sentinel {
			t.Fatalf("existing file corrupted after O_EXCL rejection: err=%v got=%q", rerr, string(got))
		}
	}

	// 4a. Valid bare filename -> 200 OK inside <DataDir>/exports with valid git bundle.
	bareRes, err := cli.PromoteAgentWorkspace(ctx, agentID, PromoteAgentRequest{
		Format:     workspace.ExportFormatBundle,
		BundlePath: "named-export.bundle",
	})
	if err != nil {
		t.Fatalf("PromoteAgentWorkspace(bare bundle): %v", err)
	}
	if !pathWithinDir(bareRes.BundlePath, exportsDir) || filepath.Base(bareRes.BundlePath) != "named-export.bundle" {
		t.Fatalf("unexpected bare bundle path %q (exportsDir=%q)", bareRes.BundlePath, exportsDir)
	}
	runGitAPI(t, hostRepo, "bundle", "verify", bareRes.BundlePath)

	// 4b. Empty bundle_path -> 200 OK with auto-generated unique filename inside <DataDir>/exports.
	autoRes, err := cli.PromoteAgentWorkspace(ctx, agentID, PromoteAgentRequest{
		Format: workspace.ExportFormatBundle,
	})
	if err != nil {
		t.Fatalf("PromoteAgentWorkspace(auto bundle): %v", err)
	}
	if !pathWithinDir(autoRes.BundlePath, exportsDir) || autoRes.BundlePath == bareRes.BundlePath {
		t.Fatalf("unexpected auto bundle path %q (exportsDir=%q)", autoRes.BundlePath, exportsDir)
	}
	runGitAPI(t, hostRepo, "bundle", "verify", autoRes.BundlePath)
}

func TestRemoteModeAWorkLostSetOnTerminateAndShutdownClearedOnSnapshot(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	tmp := t.TempDir()
	driverBin := buildFakeDriverBin(t, tmp)
	specDir := writeCommittedSpecRepo(t, filepath.Join(tmp, "specs-repo"), map[string]string{
		"remote-worker.toml": `api_version = "fabric.tawl/v1"
kind = "AgentSpec"

[metadata]
name = "remote-worker"

[execution]
harnesses = ["tawl-native"]
min_isolation = "I3"

[execution.workspace_policy]
rw_paths = ["**"]

[payload]
permission_mode = "bypassPermissions"
`,
	})
	hostRepo := filepath.Join(tmp, "host-repo")
	initTestGitRepo(t, hostRepo)

	t.Setenv("TAWL_HOME", tmp)
	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.SpecsDir = specDir
	cfg.Model = "test-model"

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	mgr, err := sessionmanager.New(cfg, ds, staticRetireLLM{})
	if err != nil {
		t.Fatalf("sessionmanager.New: %v", err)
	}
	t.Cleanup(mgr.Close)

	prov, err := remote.NewProvider(remote.Config{
		Name:             "wl-drv",
		DriverBin:        driverBin,
		DriverArgs:       []string{"--isolation", "I3", "--no-suspend"},
		MinIsolation:     "I3",
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatalf("remote.NewProvider: %v", err)
	}
	t.Cleanup(func() { _ = prov.Close() })

	natAdp, err := native.New(native.Config{
		Store:       ds,
		Provider:    staticRetireLLM{},
		BaseConfig:  cfg,
		SessionsDir: filepath.Join(tmp, "sessions"),
	})
	if err != nil {
		t.Fatalf("native.New: %v", err)
	}
	t.Cleanup(func() { _ = natAdp.Close() })

	bs := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ShadowRootDir:   filepath.Join(tmp, "shadow"),
		PrivateStoreDir: filepath.Join(tmp, "priv"),
		FenceValidator:  workspace.NewStoreFenceValidator(ds),
	})
	bs.SetPersistSnapshots(true)
	t.Cleanup(func() { _ = bs.Close(context.Background()) })

	var failSnap atomic.Bool
	drv := orchestrator.NewLocalPlacementDriver(ds, tmp, natAdp)
	orch, err := orchestrator.New(orchestrator.Config{
		Store:               ds,
		Driver:              drv,
		BundleStore:         bs,
		SpecIndex:           mgr.SpecIndex(),
		Descriptors:         mgr.DescriptorCatalog(),
		Leader:              orchestrator.LeaderConfig{LeaseTTL: time.Minute},
		DefaultRemoteDriver: "wl-drv",
		MemoryRootDir:       filepath.Join(tmp, "mem"),
		RemoteDrivers:       []orchestrator.RemoteDriverConfig{{Name: "wl-drv", Provider: prov, MinIsolation: "I3"}},
		RemoteSnapshotHook: func(_ context.Context, _ string, _ string) error {
			if failSnap.Load() {
				return errors.New("injected snapshot boom")
			}
			return nil
		},
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	stopped := false
	t.Cleanup(func() {
		if !stopped {
			orch.Stop()
		}
	})

	if ok, err := orch.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
		t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
	}

	srv := NewServer(mgr, "")
	srv.SetOrchestrator(orch)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	cli := NewRemoteClient(ts.URL, "")

	const agtTerm = "agt_wl_term"
	const agtShut = "agt_wl_shut"
	for _, id := range []string{agtTerm, agtShut} {
		if _, err := cli.SpawnManagedAgent(ctx, CreateAgentRequest{
			SpecRef:                  "remote-worker",
			WorkDir:                  hostRepo,
			Driver:                   "wl-drv",
			Prompt:                   "run",
			RegisterExternalAgentReq: store.RegisterExternalAgentReq{ID: id},
		}); err != nil {
			t.Fatalf("SpawnManagedAgent(%s): %v", id, err)
		}
	}
	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce: %v", err)
	}
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		d1, e1 := cli.GetAgent(ctx, agtTerm)
		d2, e2 := cli.GetAgent(ctx, agtShut)
		if e1 == nil && e2 == nil &&
			d1.Agent.State == store.AgentStateIdleWarm && d1.Environment != nil && d1.Environment.LastSnapshotID != "" &&
			d2.Agent.State == store.AgentStateIdleWarm && d2.Environment != nil && d2.Environment.LastSnapshotID != "" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	// 1. Terminate with snapshot failure sets indexed work_lost on agtTerm.
	failSnap.Store(true)
	if err := cli.TerminateAgent(ctx, agtTerm); err != nil {
		t.Fatalf("TerminateAgent(%s): %v", agtTerm, err)
	}
	failSnap.Store(false)

	detTerm, err := cli.GetAgent(ctx, agtTerm)
	if err != nil {
		t.Fatalf("GetAgent(term): %v", err)
	}
	if !detTerm.WorkLost || detTerm.Environment == nil || !detTerm.Environment.WorkLost || detTerm.Environment.WorkLostKind != "terminate_snapshot_failed" {
		t.Fatalf("expected indexed work_lost=true kind=terminate_snapshot_failed, got detail.WorkLost=%v env=%+v", detTerm.WorkLost, detTerm.Environment)
	}
	st1, err := cli.Status(ctx)
	if err != nil {
		t.Fatalf("Status(1): %v", err)
	}
	if st1.WorkLostCount != 1 || len(st1.WorkLostNotices) != 1 || st1.WorkLostNotices[0].AgentID != agtTerm {
		t.Fatalf("expected 1 work_lost notice for %s, got %+v", agtTerm, st1.WorkLostNotices)
	}

	// 2. Next verified snapshot clears work_lost cleanly!
	fence, ok := orch.Leader().Fence()
	if !ok {
		t.Fatalf("expected active leader fence")
	}
	if err := ds.UpdateEnvironmentLastSnapshot(fence, detTerm.Environment.ID, "snap_verified_next", time.Now().UTC()); err != nil {
		t.Fatalf("UpdateEnvironmentLastSnapshot: %v", err)
	}
	detCleared, err := cli.GetAgent(ctx, agtTerm)
	if err != nil {
		t.Fatalf("GetAgent(cleared): %v", err)
	}
	if detCleared.WorkLost || detCleared.WorkLostSummary != "" || detCleared.Environment.WorkLost || detCleared.Environment.WorkLostKind != "" {
		t.Fatalf("expected work_lost cleared after verified snapshot, got detail.WorkLost=%v summary=%q env=%+v",
			detCleared.WorkLost, detCleared.WorkLostSummary, detCleared.Environment)
	}
	stCleared, err := cli.Status(ctx)
	if err != nil {
		t.Fatalf("Status(cleared): %v", err)
	}
	if stCleared.WorkLostCount != 0 || len(stCleared.WorkLostNotices) != 0 {
		t.Fatalf("expected work_lost_count=0 after verified snapshot, got count=%d notices=%+v", stCleared.WorkLostCount, stCleared.WorkLostNotices)
	}

	// 3. Orchestrator.Stop() while snapshot fails & env is degraded persists shutdown_unsnapshotted work_lost!
	envShut, err := ds.GetAgentEnvironment(agtShut)
	if err != nil {
		t.Fatalf("GetAgentEnvironment(shut): %v", err)
	}
	if err := ds.UpdateEnvironmentBindingFenced(fence, envShut.ID, envShut.SandboxID, envShut.RemoteRef, "degraded", "pre-shutdown degraded", time.Now().UTC()); err != nil {
		t.Fatalf("mark degraded: %v", err)
	}
	failSnap.Store(true)
	orch.Stop()
	stopped = true
	failSnap.Store(false)

	detShut, err := cli.GetAgent(ctx, agtShut)
	if err != nil {
		t.Fatalf("GetAgent(after Stop): %v", err)
	}
	if !detShut.WorkLost || detShut.Environment == nil || !detShut.Environment.WorkLost || detShut.Environment.WorkLostKind != "shutdown_unsnapshotted" {
		t.Fatalf("expected work_lost=true kind=shutdown_unsnapshotted after Stop(), got detail.WorkLost=%v env=%+v", detShut.WorkLost, detShut.Environment)
	}
	stShut, err := cli.Status(ctx)
	if err != nil {
		t.Fatalf("Status(after Stop): %v", err)
	}
	if stShut.WorkLostCount != 1 || len(stShut.WorkLostNotices) != 1 ||
		stShut.WorkLostNotices[0].AgentID != agtShut || stShut.WorkLostNotices[0].Kind != "shutdown_unsnapshotted" {
		t.Fatalf("expected shutdown_unsnapshotted notice in /v1/status, got count=%d notices=%+v", stShut.WorkLostCount, stShut.WorkLostNotices)
	}
	foundEnvErr := false
	for _, re := range stShut.RemoteEnvironmentErrors {
		if re.AgentID == agtShut && re.LastError != "" {
			foundEnvErr = true
			break
		}
	}
	if !foundEnvErr {
		t.Fatalf("expected remote_environment_errors in /v1/status to surface last_error for %s, got %+v", agtShut, stShut.RemoteEnvironmentErrors)
	}

	// 4. Subsequent leader re-acquire + UpdateEnvironmentLastSnapshot clears shutdown_unsnapshotted work_lost!
	newLeader := orchestrator.NewLeaderElector(ds, orchestrator.LeaderConfig{InstanceID: "new-leader", LeaseTTL: time.Minute})
	if ok, err := newLeader.TryAcquire(time.Now().UTC()); err != nil || !ok {
		t.Fatalf("newLeader.TryAcquire: ok=%v err=%v", ok, err)
	}
	newFence, ok := newLeader.Fence()
	if !ok {
		t.Fatalf("expected active fence from newLeader")
	}
	if err := ds.UpdateEnvironmentLastSnapshot(newFence, envShut.ID, "snap_recovered", time.Now().UTC()); err != nil {
		t.Fatalf("UpdateEnvironmentLastSnapshot(recovered): %v", err)
	}
	detShutCleared, err := cli.GetAgent(ctx, agtShut)
	if err != nil {
		t.Fatalf("GetAgent(shut cleared): %v", err)
	}
	if detShutCleared.WorkLost || detShutCleared.Environment.WorkLost {
		t.Fatalf("expected shutdown_unsnapshotted work_lost cleared after verified snapshot, got %+v", detShutCleared.Environment)
	}
	stFinal, err := cli.Status(ctx)
	if err != nil {
		t.Fatalf("Status(final): %v", err)
	}
	if stFinal.WorkLostCount != 0 || len(stFinal.WorkLostNotices) != 0 {
		t.Fatalf("expected 0 work_lost notices after recovery snapshot, got %+v", stFinal.WorkLostNotices)
	}
	if len(stFinal.RemoteEnvironmentErrors) != 0 {
		t.Fatalf("expected 0 remote_environment_errors after recovery snapshot cleared last_error, got %+v", stFinal.RemoteEnvironmentErrors)
	}

	// 5. S1: Exact fail-fast shape (sleeping + blocked launch_failed + env state=error + NO sandbox_id/remote_ref)
	// MUST appear in GET /v1/status RemoteEnvironmentErrors!
	ffDet, err := ds.SpawnManagedAgent(newFence, store.SpawnManagedAgentReq{
		Agent:           store.Agent{ID: "agt_api_s1_failfast", Name: "failfast", Harness: "tawl-native", State: store.AgentStateSleeping},
		WorkDir:         "/tmp/missing-repo",
		EnvironmentKind: store.EnvKindRemoteSandbox,
		DriverName:      "cloud",
		WorkspaceID:     "ws_api_s1_failfast",
		IsolationLevel:  "I3",
	}, time.Now().UTC())
	if err != nil {
		t.Fatalf("SpawnManagedAgent(S1 fail-fast): %v", err)
	}
	if err := ds.UpdateEnvironmentBindingFenced(newFence, ffDet.Environment.ID, "", "", "error", "invalid git ref: missing", time.Now().UTC()); err != nil {
		t.Fatalf("UpdateEnvironmentBindingFenced(S1): %v", err)
	}
	if err := ds.CommitTurnOutcome(newFence, store.CommitTurnOutcomeReq{
		AgentID:     "agt_api_s1_failfast",
		State:       store.AgentStateSleeping,
		Blocked:     true,
		BlockedKind: "launch_failed",
		BlockedAt:   time.Now().UTC(),
	}, time.Now().UTC()); err != nil {
		t.Fatalf("CommitTurnOutcome(S1): %v", err)
	}
	stFailFast, err := cli.Status(ctx)
	if err != nil {
		t.Fatalf("Status(S1 fail-fast): %v", err)
	}
	foundS1 := false
	for _, re := range stFailFast.RemoteEnvironmentErrors {
		if re.AgentID == "agt_api_s1_failfast" && re.EnvState == "error" && re.SandboxID == "" && re.LastError == "invalid git ref: missing" {
			foundS1 = true
			break
		}
	}
	if !foundS1 {
		t.Fatalf("S1: GET /v1/status MUST surface pre-sandbox fail-fast agent with no sandbox_id, got %+v", stFailFast.RemoteEnvironmentErrors)
	}
}
