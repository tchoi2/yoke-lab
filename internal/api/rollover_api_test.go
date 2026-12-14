package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/sessionmanager"
	"github.com/tchoi2/yoke/internal/store"
)

type apiRolloverProv struct {
	mu    sync.Mutex
	calls int
}

func (p *apiRolloverProv) ContextWindow(string) int { return 1_000_000 }
func (p *apiRolloverProv) GenerateStream(context.Context, provider.GenerateRequest, provider.StreamCallbacks) (provider.GenerateResult, error) {
	p.mu.Lock()
	p.calls++
	p.mu.Unlock()
	return provider.GenerateResult{
		Parts:        []store.MessagePart{{Text: "API rollover summary payload"}},
		InputTokens:  1200,
		OutputTokens: 200,
		CostUSD:      0.015,
	}, nil
}
func (p *apiRolloverProv) Calls() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls
}

func TestRolloverAndSessionsHTTPEndpoints(t *testing.T) {
	specsDir := t.TempDir()
	ccOnlySpec := `api_version = "fabric.yoke/v1"
kind = "AgentSpec"
[metadata]
name = "cc-locked"
[execution]
harnesses = ["claude-code"]
min_isolation = "I0"
may_spawn = false
`
	if err := os.WriteFile(filepath.Join(specsDir, "cc-locked.toml"), []byte(ccOnlySpec), 0o600); err != nil {
		t.Fatal(err)
	}

	tmp := t.TempDir()
	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.SpecsDir = specsDir

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer ds.Close()

	prov := &apiRolloverProv{}
	mgr, err := sessionmanager.New(cfg, ds, prov)
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	ccAdp := &apiFakeAdapter{harnessID: "claude-code", steer: true}
	ocAdp := &apiFakeAdapter{harnessID: "opencode", steer: false}
	_ = mgr.DescriptorCatalog().Register(ccAdp.Descriptor())
	_ = mgr.DescriptorCatalog().Register(ocAdp.Descriptor())

	drv := orchestrator.NewLocalPlacementDriver(ds, tmp, ccAdp, ocAdp)
	orch, err := orchestrator.New(orchestrator.Config{
		Store:            ds,
		Driver:           drv,
		Provider:         prov,
		SpecIndex:        mgr.SpecIndex(),
		Descriptors:      mgr.DescriptorCatalog(),
		RuntimeIsolation: "I1",
		TickInterval:     15 * time.Millisecond,
		Leader:           orchestrator.LeaderConfig{InstanceID: "api-roll", LeaseTTL: time.Hour},
	})
	if err != nil {
		t.Fatal(err)
	}
	orch.Start(context.Background())
	defer orch.Stop()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !orch.IsLeader() {
		time.Sleep(15 * time.Millisecond)
	}
	if !orch.IsLeader() {
		t.Fatal("orchestrator did not acquire leader")
	}

	srv := NewServer(mgr, "")
	srv.SetOrchestrator(orch)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	cli := NewRemoteClient(ts.URL, "")
	ctx := context.Background()

	// 1. Spawn coordinator (allows claude-code & opencode) and cc-locked (allows ONLY claude-code).
	coord, err := cli.SpawnManagedAgent(ctx, CreateAgentRequest{
		SpecRef: "coordinator",
		RegisterExternalAgentReq: store.RegisterExternalAgentReq{
			ID: "agt-api-roll", Harness: "claude-code",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cli.SpawnManagedAgent(ctx, CreateAgentRequest{
		SpecRef: "cc-locked",
		RegisterExternalAgentReq: store.RegisterExternalAgentReq{
			ID: "agt-api-locked", Harness: "claude-code",
		},
	}); err != nil {
		t.Fatal(err)
	}

	// 2. GET /v1/agents/{id}/sessions -> 200 OK with 1 initial active session; unknown agent -> 404.
	initSessions, err := cli.ListAgentSessions(ctx, "agt-api-roll", 10)
	if err != nil || len(initSessions) != 1 || initSessions[0].Status != "active" || initSessions[0].SpecPin != coord.SpecPin {
		t.Fatalf("initial ListAgentSessions: got=%+v err=%v", initSessions, err)
	}
	resp404 := doJSONReq(t, http.MethodGet, ts.URL+"/v1/agents/does-not-exist/sessions", nil)
	_ = resp404.Body.Close()
	if resp404.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown agent sessions status=%d want 404", resp404.StatusCode)
	}

	// 3. Disallowed harness rollover on cc-locked MUST return 400 Bad Request on BOTH /rollover and /wake!
	respBadRoll := doJSONReq(t, http.MethodPost, ts.URL+"/v1/agents/agt-api-locked/rollover", map[string]any{
		"target_harness": "opencode",
		"mode":           "rollover:summary",
	})
	_ = respBadRoll.Body.Close()
	if respBadRoll.StatusCode != http.StatusBadRequest {
		t.Fatalf("disallowed harness POST /rollover status=%d want 400", respBadRoll.StatusCode)
	}
	respBadWake := doJSONReq(t, http.MethodPost, ts.URL+"/v1/agents/agt-api-locked/wake", map[string]any{
		"target_harness": "opencode",
		"wake_mode":      "rollover:summary",
		"body":           "switch",
	})
	_ = respBadWake.Body.Close()
	if respBadWake.StatusCode != http.StatusBadRequest {
		t.Fatalf("disallowed harness POST /wake status=%d want 400", respBadWake.StatusCode)
	}

	// 4. Lazy POST /v1/agents/{id}/rollover -> 202 Accepted (pending_next_wake, ZERO C4 calls!).
	respLazy := doJSONReq(t, http.MethodPost, ts.URL+"/v1/agents/agt-api-roll/rollover", map[string]any{
		"mode":           "rollover:summary",
		"target_harness": "opencode",
		"reason":         "operator_switch",
	})
	if respLazy.StatusCode != http.StatusAccepted {
		t.Fatalf("POST /rollover status=%d want 202", respLazy.StatusCode)
	}
	var lazyRes orchestrator.RolloverResult
	if err := json.NewDecoder(respLazy.Body).Decode(&lazyRes); err != nil {
		t.Fatal(err)
	}
	_ = respLazy.Body.Close()
	if lazyRes.Status != "pending_next_wake" || lazyRes.TargetHarness != "opencode" || prov.Calls() != 0 {
		t.Fatalf("expected lazy pending_next_wake with 0 C4 calls, got %+v calls=%d", lazyRes, prov.Calls())
	}

	// 5. Trigger wake via POST /v1/agents/{id}/wake -> lazily executes rollover once and switches to opencode!
	if _, err := cli.WakeAgent(ctx, "agt-api-roll", orchestrator.WakeRequest{Body: "wake after lazy rollover"}); err != nil {
		t.Fatal(err)
	}
	waitDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(waitDeadline) {
		sessions, _ := cli.ListAgentSessions(ctx, "agt-api-roll", 10)
		agtCur, gerr := cli.GetAgent(ctx, "agt-api-roll")
		if len(sessions) == 2 && gerr == nil && agtCur.Agent.Harness == "opencode" && agtCur.Agent.State == store.AgentStateIdleWarm && len(agtCur.Tasks) >= 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	sessions, err := cli.ListAgentSessions(ctx, "agt-api-roll", 10)
	if err != nil || len(sessions) != 2 {
		t.Fatalf("expected 2 sessions after lazy rollover wake, got %+v err=%v", sessions, err)
	}
	if prov.Calls() != 1 {
		t.Fatalf("expected strictly 1 C4 summary call, got %d", prov.Calls())
	}
	agt, err := cli.GetAgent(ctx, "agt-api-roll")
	if err != nil || agt.Agent.Harness != "opencode" || agt.Agent.SpecPin != coord.SpecPin {
		t.Fatalf("expected agent switched to opencode under exact same spec_pin, got %+v err=%v", agt, err)
	}

	// 6. Test POST /v1/agents/{id}/wake with wake_mode="fresh" -> creates 3rd session with 0 additional C4 calls!
	if _, err := cli.WakeAgent(ctx, "agt-api-roll", orchestrator.WakeRequest{
		WakeMode: "fresh", TargetHarness: "claude-code", Body: "fresh switch back",
	}); err != nil {
		t.Fatalf("Wake(fresh -> claude-code): %v", err)
	}
	waitDeadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(waitDeadline) {
		sessions, _ := cli.ListAgentSessions(ctx, "agt-api-roll", 10)
		agtCur, gerr := cli.GetAgent(ctx, "agt-api-roll")
		if len(sessions) == 3 && gerr == nil && agtCur.Agent.Harness == "claude-code" && agtCur.Agent.State == store.AgentStateIdleWarm && len(agtCur.Tasks) >= 2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	sessions3, err := cli.ListAgentSessions(ctx, "agt-api-roll", 10)
	if err != nil || len(sessions3) != 3 {
		t.Fatalf("expected 3 sessions after fresh switch back, got %+v err=%v", sessions3, err)
	}
	if prov.Calls() != 1 {
		t.Fatalf("fresh rollover must NOT call C4 provider, got calls=%d", prov.Calls())
	}
	if _, err := cli.RolloverAgent(ctx, "agt-api-roll", orchestrator.RolloverRequest{Mode: "fresh"}); err != nil {
		t.Fatalf("client RolloverAgent: %v", err)
	}
	// Verify RolloverAgent with invalid mode fails cleanly.
	if _, err := cli.RolloverAgent(ctx, "agt-api-roll", orchestrator.RolloverRequest{Mode: "bogus"}); err == nil || !strings.Contains(err.Error(), "invalid rollover mode") {
		t.Fatalf("expected invalid rollover mode error, got %v", err)
	}
	_ = adapter.CostSourceControlPlane
}
