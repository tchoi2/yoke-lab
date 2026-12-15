package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/spec"
	"github.com/tchoi2/yoke/internal/store"
)

type pricingBudgetTestHarness struct {
	orch      *Orchestrator
	ds        *store.DaemonStore
	adp       *fakeAdapter
	sink      *budgetEventSink
	workDir   string
	modelsSrv *httptest.Server
}

type budgetEventSink struct {
	mu     sync.Mutex
	events []adapter.Event
}

func (s *budgetEventSink) EmitEvent(ev adapter.Event) {
	s.mu.Lock()
	s.events = append(s.events, ev)
	s.mu.Unlock()
}
func (s *budgetEventSink) EmitUsage(adapter.UsageRecord) {}

func newPricingBudgetHarness(t *testing.T, dailyBudget float64, allowUntracked bool) *pricingBudgetTestHarness {
	t.Helper()
	tmp := t.TempDir()
	workDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		t.Fatal(err)
	}

	modelsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/catalog/models":
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, `{
  "items": [
    {"id": "capacity-coder", "apis": [{"access": [{"costTracked": false, "billing": "capacity"}]}]},
    {"id": "truly-unknown-model"},
    {"id": "gpt-5.4"}
  ]
}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(modelsSrv.Close)

	prov := provider.NewOpenAIProvider("gw", modelsSrv.URL+"/v1", func() string { return "key" }, false)
	prov.SetModelsURL(modelsSrv.URL + "/catalog/models")

	specsDir := filepath.Join(tmp, "specs")
	if err := os.MkdirAll(specsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeSpec := func(name, model string, maySpawn bool) {
		body := fmt.Sprintf(`api_version = "fabric.yoke/v1"
kind = "AgentSpec"
[metadata]
name = %q
[execution]
harnesses = ["yoke-native"]
default_model = %q
min_isolation = "I1"
[execution.spawning]
may_spawn = %v
[payload]
instructions = "test"
permission_mode = "dontAsk"
`, name, model, maySpawn)
		if err := os.WriteFile(filepath.Join(specsDir, name+".toml"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeSpec("spec-unknown", "gw/truly-unknown-model", true)
	writeSpec("spec-capacity", "gw/capacity-coder", true)
	writeSpec("spec-tracked", "gw/gpt-5.4", true)

	idx, err := spec.NewIndex(specsDir)
	if err != nil {
		t.Fatalf("spec.NewIndex: %v", err)
	}

	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	adp := newFakeAdapter("yoke-native")
	drv := NewLocalPlacementDriver(ds, workDir, adp)
	sink := &budgetEventSink{}

	orch, err := New(Config{
		Store:              ds,
		Driver:             drv,
		Provider:           prov,
		SpecIndex:          idx,
		RuntimeIsolation:   "I1",
		DailyBudgetUSD:     dailyBudget,
		AllowUntrackedCost: allowUntracked,
		EventSink:          sink,
		Leader:             LeaderConfig{InstanceID: "orch-budget-test", LeaseTTL: time.Minute},
		TickInterval:       10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	orch.ctx = context.Background()
	if ok, err := orch.leader.TryAcquire(time.Now().UTC()); err != nil || !ok {
		t.Fatalf("acquire leader: ok=%v err=%v", ok, err)
	}
	return &pricingBudgetTestHarness{
		orch: orch, ds: ds, adp: adp, sink: sink, workDir: workDir, modelsSrv: modelsSrv,
	}
}

func (h *pricingBudgetTestHarness) runTurnSync(t *testing.T, ag store.Agent) {
	t.Helper()
	fence, ok := h.orch.leader.Fence()
	if !ok {
		t.Fatalf("missing leader fence")
	}
	if ok, _ := h.orch.wakeQueue.TryAcquire(ag.Kind, true); !ok {
		t.Fatalf("failed to acquire wake slot")
	}
	h.orch.markInFlight(ag.ID)
	h.orch.executeTurn(fence, ag)
}

func TestOrchestratorUntrackedModelBudgetEnforcement(t *testing.T) {
	ParallelTest(t)
	ctx := context.Background()

	// 1. daily_budget_usd > 0 + truly unknown model (allow_untracked_cost=false) -> refused fail-closed!
	t.Run("daily_budget_blocks_unknown_model", func(t *testing.T) {
		h := newPricingBudgetHarness(t, 5.0, false)
		_, err := h.orch.SpawnManagedAgent(ctx, SpawnRequest{
			ID: "agt-daily-blk", Name: "daily-blk", SpecRef: "spec-unknown", WorkDir: h.workDir,
		})
		if !errors.Is(err, store.ErrUntrackedModelBudgetBlocked) {
			t.Fatalf("expected ErrUntrackedModelBudgetBlocked, got %v", err)
		}
		if !strings.Contains(err.Error(), "allow_untracked_cost = true") {
			t.Fatalf("error missing opt-in guidance: %v", err)
		}
	})

	// 2. Per-agent budget_usd > 0 AND ancestor budget_usd > 0 + truly unknown model -> refused fail-closed!
	t.Run("agent_and_ancestor_budget_block_unknown_model", func(t *testing.T) {
		h := newPricingBudgetHarness(t, 0, false)
		_, err := h.orch.SpawnManagedAgent(ctx, SpawnRequest{
			ID: "agt-self-blk", Name: "self-blk", SpecRef: "spec-unknown", WorkDir: h.workDir, BudgetUSD: 2.5,
		})
		if !errors.Is(err, store.ErrUntrackedModelBudgetBlocked) {
			t.Fatalf("agent budget: expected ErrUntrackedModelBudgetBlocked, got %v", err)
		}

		if _, err := h.orch.SpawnManagedAgent(ctx, SpawnRequest{
			ID: "agt-parent", Name: "parent", SpecRef: "spec-tracked", WorkDir: h.workDir, BudgetUSD: 10.0,
		}); err != nil {
			t.Fatalf("spawn tracked parent: %v", err)
		}
		_, err = h.orch.SpawnManagedAgent(ctx, SpawnRequest{
			ID: "agt-child-blk", Name: "child-blk", ParentID: "agt-parent", SpecRef: "spec-unknown", WorkDir: h.workDir, BudgetUSD: 0,
		})
		if !errors.Is(err, store.ErrUntrackedModelBudgetBlocked) {
			t.Fatalf("ancestor budget: expected ErrUntrackedModelBudgetBlocked, got %v", err)
		}
		if !strings.Contains(err.Error(), "ancestor agt-parent") {
			t.Fatalf("expected ancestor reason in error, got %v", err)
		}
	})

	// 3. Capacity-billed model (costTracked:false / billing:"capacity") + budget configured -> ALLOWED, $0, capacity-billed!
	t.Run("capacity_billed_allowed_under_budget", func(t *testing.T) {
		h := newPricingBudgetHarness(t, 5.0, false)
		h.adp.onRun = func(_ context.Context, _ adapter.RunTaskReq, _ int) (adapter.TaskOutcome, error) {
			return adapter.TaskOutcome{
				Status: adapter.TaskCompleted,
				Report: "ok",
				UsageDelta: adapter.UsageRecord{
					Model: "gw/capacity-coder", CostUSD: 0, CostCapacityBilled: true, CostUntracked: false,
					InputTokens: 1000, OutputTokens: 200,
				},
			}, nil
		}
		res, err := h.orch.SpawnManagedAgent(ctx, SpawnRequest{
			ID: "agt-cap-ok", Name: "cap-ok", SpecRef: "spec-capacity", WorkDir: h.workDir, BudgetUSD: 1.0, Prompt: "hello",
		})
		if err != nil {
			t.Fatalf("capacity model under budget should succeed: %v", err)
		}
		h.runTurnSync(t, res.Detail.Agent)

		det, err := h.ds.GetAgentDetail("agt-cap-ok")
		if err != nil {
			t.Fatalf("GetAgentDetail: %v", err)
		}
		if det.Agent.TotalCostUSD != 0 || !det.Agent.CostCapacityBilled || det.Agent.CostUntracked {
			t.Fatalf("unexpected capacity agent cost fields: cost=%f cap=%v untracked=%v", det.Agent.TotalCostUSD, det.Agent.CostCapacityBilled, det.Agent.CostUntracked)
		}
		if capModels := h.ds.TodayCapacityBilledModels(); len(capModels) != 1 || capModels[0] != "gw/capacity-coder" {
			t.Fatalf("TodayCapacityBilledModels() = %v, want [gw/capacity-coder]", capModels)
		}
		if unkModels := h.ds.TodayUntrackedModels(); len(unkModels) != 0 {
			t.Fatalf("capacity model must NOT appear in TodayUntrackedModels(): %v", unkModels)
		}
	})

	// 4. allow_untracked_cost = true + budget + truly unknown model -> ALLOWED with per-turn warning & untracked label!
	t.Run("allow_untracked_cost_opt_in_warns_per_turn", func(t *testing.T) {
		h := newPricingBudgetHarness(t, 5.0, true)
		h.adp.onRun = func(_ context.Context, _ adapter.RunTaskReq, _ int) (adapter.TaskOutcome, error) {
			return adapter.TaskOutcome{
				Status: adapter.TaskCompleted,
				Report: "ok",
				UsageDelta: adapter.UsageRecord{
					Model: "gw/truly-unknown-model", CostUSD: 0, CostUntracked: true, CostUntrackedReason: "unknown_model",
					InputTokens: 500, OutputTokens: 100,
				},
			}, nil
		}
		res, err := h.orch.SpawnManagedAgent(ctx, SpawnRequest{
			ID: "agt-optin-ok", Name: "optin-ok", SpecRef: "spec-unknown", WorkDir: h.workDir, BudgetUSD: 1.0, Prompt: "run",
		})
		if err != nil {
			t.Fatalf("allow_untracked_cost=true should allow spawn: %v", err)
		}
		if len(res.CompiledPolicy.Warnings) == 0 {
			t.Fatalf("expected spawn warning when allow_untracked_cost=true under budget")
		}
		h.runTurnSync(t, res.Detail.Agent)

		evs, err := h.ds.ListAgentEvents("agt-optin-ok", 10)
		if err != nil {
			t.Fatalf("ListAgentEvents: %v", err)
		}
		foundWarnEvent := false
		for _, ev := range evs {
			if ev.Kind == "untracked_cost.warning" && strings.Contains(ev.Summary, "gw/truly-unknown-model") {
				foundWarnEvent = true
			}
		}
		if !foundWarnEvent {
			t.Fatalf("expected durable untracked_cost.warning agent event, got %+v", evs)
		}
		det, err := h.ds.GetAgentDetail("agt-optin-ok")
		if err != nil {
			t.Fatalf("GetAgentDetail: %v", err)
		}
		if !det.Agent.CostUntracked || det.Agent.CostCapacityBilled {
			t.Fatalf("expected CostUntracked=true, CostCapacityBilled=false, got %+v", det.Agent)
		}
	})

	// 5. No budget + truly unknown model (allow_untracked_cost=false) -> ALLOWED as untracked!
	t.Run("no_budget_allows_unknown_model_as_untracked", func(t *testing.T) {
		h := newPricingBudgetHarness(t, 0, false)
		h.adp.onRun = func(_ context.Context, _ adapter.RunTaskReq, _ int) (adapter.TaskOutcome, error) {
			return adapter.TaskOutcome{
				Status: adapter.TaskCompleted,
				Report: "ok",
				UsageDelta: adapter.UsageRecord{
					Model: "gw/truly-unknown-model", CostUSD: 0, CostUntracked: true, CostUntrackedReason: "unknown_model",
					InputTokens: 500, OutputTokens: 100,
				},
			}, nil
		}
		res, err := h.orch.SpawnManagedAgent(ctx, SpawnRequest{
			ID: "agt-nobudget-ok", Name: "nobudget-ok", SpecRef: "spec-unknown", WorkDir: h.workDir, Prompt: "run",
		})
		if err != nil {
			t.Fatalf("no budget should allow unknown model: %v", err)
		}
		h.runTurnSync(t, res.Detail.Agent)
		h.adp.mu.Lock()
		calls := h.adp.runCalls["agt-nobudget-ok"]
		h.adp.mu.Unlock()
		if calls != 1 {
			t.Fatalf("expected 1 RunTask call, got %d", calls)
		}
		if unk := h.ds.TodayUntrackedModels(); len(unk) != 1 || unk[0] != "gw/truly-unknown-model" {
			t.Fatalf("TodayUntrackedModels() = %v, want [gw/truly-unknown-model]", unk)
		}
	})

	// 6. Pre-turn gate blocks an existing agent if daily_budget_usd is later enabled before its turn runs!
	t.Run("pre_turn_gate_blocks_existing_agent_under_new_budget", func(t *testing.T) {
		h := newPricingBudgetHarness(t, 0, false)
		res, err := h.orch.SpawnManagedAgent(ctx, SpawnRequest{
			ID: "agt-later-blk", Name: "later-blk", SpecRef: "spec-unknown", WorkDir: h.workDir, Prompt: "hello",
		})
		if err != nil {
			t.Fatalf("spawn before budget enabled: %v", err)
		}
		h.orch.cfg.DailyBudgetUSD = 3.0
		h.runTurnSync(t, res.Detail.Agent)
		h.adp.mu.Lock()
		calls := h.adp.runCalls["agt-later-blk"]
		h.adp.mu.Unlock()
		if calls != 0 {
			t.Fatalf("expected 0 RunTask calls when pre-turn budget gate blocks, got %d", calls)
		}
		det, err := h.ds.GetAgentDetail("agt-later-blk")
		if err != nil {
			t.Fatalf("GetAgentDetail: %v", err)
		}
		if !det.Agent.Blocked || det.Agent.BlockedKind != "launch_failed" {
			t.Fatalf("expected fail-fast launch_failed block on pre-turn untracked block, got blocked=%v kind=%q", det.Agent.Blocked, det.Agent.BlockedKind)
		}
	})
}
