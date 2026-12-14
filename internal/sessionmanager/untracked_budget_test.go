package sessionmanager

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/store"
)

func TestSessionManagerUntrackedModelBudgetPolicy(t *testing.T) {
	modelsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/catalog/models":
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, `{
  "items": [
    {"id": "capacity-coder", "apis": [{"access": [{"costTracked": false, "billing": "capacity"}]}]},
    {"id": "truly-unknown-model"}
  ]
}`)
		case "/v1/chat/completions":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"content\":\"done\"}}]}\n\n")
			_, _ = fmt.Fprint(w, "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":1000,\"completion_tokens\":200}}\n\n")
			_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
		default:
			http.NotFound(w, r)
		}
	}))
	defer modelsSrv.Close()

	newMgr := func(t *testing.T, dailyBudget float64, allowUntracked bool) *Manager {
		t.Helper()
		tmp := t.TempDir()
		t.Setenv("YOKE_HOME", tmp)
		cfg := config.Default()
		cfg.DataDir = filepath.Join(tmp, "data")
		cfg.DailyBudgetUSD = dailyBudget
		cfg.AllowUntrackedCost = allowUntracked
		cfg.Providers = []config.ProviderConfig{
			{
				Name:      "gw",
				Kind:      "openai",
				BaseURL:   modelsSrv.URL + "/v1",
				ModelsURL: modelsSrv.URL + "/catalog/models",
				APIKey:    "test-key",
			},
		}
		ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
		if err != nil {
			t.Fatalf("OpenDaemonStore: %v", err)
		}
		t.Cleanup(func() { _ = ds.Close() })

		router := provider.NewRouter(cfg)
		mgr, err := New(cfg, ds, router)
		if err != nil {
			t.Fatalf("Manager.New: %v", err)
		}
		t.Cleanup(mgr.Close)
		return mgr
	}

	waitSettled := func(t *testing.T, mgr *Manager, id string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			det, err := mgr.InspectSessionFull(id, 10)
			if err == nil && det.Derived.IsSettled && det.Usage.TotalRuns >= 1 {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatalf("session %s did not settle in time", id)
	}

	// 1. daily_budget_usd > 0 + truly unknown model (allow_untracked_cost=false) -> refused fail-closed!
	t.Run("daily_budget_blocks_unknown_model", func(t *testing.T) {
		mgr := newMgr(t, 5.0, false)
		_, err := mgr.CreateSession(CreateSessionReq{
			ID: "sm-blk", Title: "Blocked", Kind: store.KindWorker, Cwd: t.TempDir(), Model: "gw/truly-unknown-model",
		}, false)
		if !errors.Is(err, store.ErrUntrackedModelBudgetBlocked) {
			t.Fatalf("expected ErrUntrackedModelBudgetBlocked, got %v", err)
		}
	})

	// 2. Capacity-billed model + daily_budget_usd > 0 -> allowed at $0, surfaced as capacity-billed in Status()!
	t.Run("capacity_billed_allowed_under_daily_budget", func(t *testing.T) {
		mgr := newMgr(t, 5.0, false)
		meta, err := mgr.CreateSession(CreateSessionReq{
			ID: "sm-cap", Title: "Cap", Kind: store.KindWorker, Cwd: t.TempDir(), Model: "gw/capacity-coder", InitialPrompt: "hi",
		}, false)
		if err != nil {
			t.Fatalf("capacity model under daily budget should succeed: %v", err)
		}
		waitSettled(t, mgr, meta.ID)
		st := mgr.Status()
		if !st.CostCapacityBilled || len(st.CostCapacityModels) != 1 || st.CostCapacityModels[0] != "gw/capacity-coder" {
			t.Fatalf("Status() capacity fields wrong: cap=%v models=%v", st.CostCapacityBilled, st.CostCapacityModels)
		}
		if st.CostUntracked || len(st.CostUntrackedModels) != 0 {
			t.Fatalf("capacity model must NOT set CostUntracked in Status(): %+v", st)
		}
	})

	// 3. allow_untracked_cost = true + daily_budget_usd > 0 + truly unknown model -> allowed with per-turn warning + untracked!
	t.Run("opt_in_allows_unknown_model_with_warning", func(t *testing.T) {
		mgr := newMgr(t, 5.0, true)
		meta, err := mgr.CreateSession(CreateSessionReq{
			ID: "sm-optin", Title: "OptIn", Kind: store.KindWorker, Cwd: t.TempDir(), Model: "gw/truly-unknown-model", InitialPrompt: "hi",
		}, false)
		if err != nil {
			t.Fatalf("allow_untracked_cost=true should allow create: %v", err)
		}
		waitSettled(t, mgr, meta.ID)
		st := mgr.Status()
		if !st.CostUntracked || len(st.CostUntrackedModels) != 1 || st.CostUntrackedModels[0] != "gw/truly-unknown-model" {
			t.Fatalf("Status() untracked fields wrong: untracked=%v models=%v", st.CostUntracked, st.CostUntrackedModels)
		}
		evs, err := mgr.DaemonStore().ListAgentEvents(meta.ID, 10)
		if err != nil {
			t.Fatalf("ListAgentEvents: %v", err)
		}
		found := false
		for _, ev := range evs {
			if ev.Kind == "untracked_cost.warning" {
				found = true
			}
		}
		if !found {
			t.Fatalf("expected durable untracked_cost.warning event on sessionmanager turn, got %+v", evs)
		}
	})

	// 4. No budget + truly unknown model -> allowed and surfaced as untracked!
	t.Run("no_budget_allows_unknown_model", func(t *testing.T) {
		mgr := newMgr(t, 0, false)
		meta, err := mgr.CreateSession(CreateSessionReq{
			ID: "sm-nobudget", Title: "NoBudget", Kind: store.KindStandard, Cwd: t.TempDir(), Model: "gw/truly-unknown-model", InitialPrompt: "hi",
		}, false)
		if err != nil {
			t.Fatalf("no budget should allow unknown model: %v", err)
		}
		waitSettled(t, mgr, meta.ID)
		st := mgr.Status()
		if !st.CostUntracked || st.CostCapacityBilled {
			t.Fatalf("expected CostUntracked=true, CostCapacityBilled=false, got %+v", st)
		}
	})
}
