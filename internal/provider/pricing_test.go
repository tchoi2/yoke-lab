package provider

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/tchoi2/yoke/internal/store"
)

func TestEstimateOpenAICostKnownAndUnknownModels(t *testing.T) {
	// Known priced models keep accurate non-zero estimates.
	cases := []struct {
		model    string
		wantCost float64
		wantOK   bool
	}{
		// 1M uncached input + 0 cached + 1M output
		{"gpt-5.4", 2.50 + 10.00, true},
		{"openai/gpt-5.4", 2.50 + 10.00, true},
		{"gpt-5", 1.25 + 10.00, true},
		{"gpt-4o-mini", 0.40 + 1.60, true},
		{"gpt-4.1", 2.00 + 8.00, true},
		{"o1", 15.00 + 60.00, true},
		{"o3", 2.00 + 8.00, true},
		{"o4-mini", 0.40 + 1.60, true},
		{"gpt-6.2-astra", 8.00 + 40.00, true},
		{"gpt-6.2-sol", 2.00 + 10.00, true},
		{"anthropic/claude-sonnet-4-6", 3.00 + 15.00, true},
		{"google/gemini-2.5-flash", 0.30 + 2.50, true},
		// Unknown / self-hosted models must NOT fabricate GPT-4.1 rates; they return (0.0, false).
		{"custom-self-hosted-vl", 0.0, false},
		{"qwen-72b-instruct", 0.0, false},
		{"internal-experimental-v1", 0.0, false},
	}

	for _, tc := range cases {
		cost, known := estimateOpenAICost(tc.model, 1_000_000, 0, 1_000_000)
		if known != tc.wantOK {
			t.Errorf("estimateOpenAICost(%q) known=%v, want %v (cost=%f)", tc.model, known, tc.wantOK, cost)
		}
		if math.Abs(cost-tc.wantCost) > 1e-9 {
			t.Errorf("estimateOpenAICost(%q) cost=%f, want %f", tc.model, cost, tc.wantCost)
		}
	}
}

func TestOpenAIProviderPricing_ThreeWayClassificationTrackedCapacityAndUntracked(t *testing.T) {
	modelsJSON := `{
  "items": [
    {
      "id": "openai/gpt-5.4-capacity",
      "context_window": 200000,
      "apis": [
        {
          "access": [
            {"costTracked": false, "billing": "capacity"}
          ]
        }
      ]
    },
    {
      "id": "gpt-4.1-untracked",
      "context_window": 128000,
      "costTracked": false
    },
    {
      "id": "capacity-top-level",
      "context_window": 128000,
      "billing": "capacity"
    },
    {
      "id": "gpt-5.4",
      "context_window": 400000,
      "apis": [
        {
          "access": [
            {"costTracked": true, "billing": "usage"}
          ]
        }
      ]
    },
    {
      "id": "custom-self-hosted-vl",
      "context_window": 65536
    }
  ]
}`

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/catalog/models":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(modelsJSON))
		case "/v1/chat/completions":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\n\n")
			_, _ = fmt.Fprint(w, "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":1000000,\"completion_tokens\":1000000}}\n\n")
			_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	drv := NewOpenAIProvider("gw", ts.URL+"/v1", func() string { return "test-key" }, false)
	drv.SetModelsURL(ts.URL + "/catalog/models")

	ctx := context.Background()
	specs, err := drv.DiscoverModels(ctx)
	if err != nil {
		t.Fatalf("DiscoverModels: %v", err)
	}
	byID := make(map[string]ModelSpec, len(specs))
	for _, s := range specs {
		byID[s.ID] = s
	}
	if !byID["gw/openai/gpt-5.4-capacity"].CapacityBilled || byID["gw/openai/gpt-5.4-capacity"].CostUntracked || byID["gw/openai/gpt-5.4-capacity"].Billing != "capacity" {
		t.Fatalf("expected nested apis[].access[] costTracked:false / billing:capacity -> CapacityBilled=true, CostUntracked=false: %+v", byID["gw/openai/gpt-5.4-capacity"])
	}
	if !byID["gw/gpt-4.1-untracked"].CapacityBilled || byID["gw/gpt-4.1-untracked"].CostUntracked {
		t.Fatalf("expected top-level costTracked:false -> CapacityBilled=true, CostUntracked=false: %+v", byID["gw/gpt-4.1-untracked"])
	}
	if !byID["gw/capacity-top-level"].CapacityBilled || byID["gw/capacity-top-level"].CostUntracked || byID["gw/capacity-top-level"].Billing != "capacity" {
		t.Fatalf("expected top-level billing:capacity -> CapacityBilled=true, CostUntracked=false: %+v", byID["gw/capacity-top-level"])
	}
	if byID["gw/gpt-5.4"].CapacityBilled || byID["gw/gpt-5.4"].CostUntracked {
		t.Fatalf("expected costTracked:true known model -> tracked: %+v", byID["gw/gpt-5.4"])
	}
	if byID["gw/custom-self-hosted-vl"].CapacityBilled || !byID["gw/custom-self-hosted-vl"].CostUntracked {
		t.Fatalf("expected unknown model without capacity declaration -> CostUntracked=true, CapacityBilled=false: %+v", byID["gw/custom-self-hosted-vl"])
	}

	run := func(model string) GenerateResult {
		t.Helper()
		res, err := drv.GenerateStream(ctx, GenerateRequest{
			Model:    model,
			Messages: []store.Message{{Role: "user", Parts: []store.MessagePart{{Text: "hi"}}}},
		}, StreamCallbacks{})
		if err != nil {
			t.Fatalf("GenerateStream(%s): %v", model, err)
		}
		return res
	}

	// 1. Nested costTracked:false + billing:capacity -> $0.00, PricingCapacityBilled, CostUntracked=false
	rCap := run("gw/openai/gpt-5.4-capacity")
	if rCap.CostUSD != 0 || rCap.PricingKind != PricingCapacityBilled || rCap.CostUntracked {
		t.Fatalf("capacity model: got cost=%f kind=%s untracked=%v, want 0, capacity_billed, false", rCap.CostUSD, rCap.PricingKind, rCap.CostUntracked)
	}

	// 2. Top-level costTracked:false (even with gpt-4.1 prefix!) -> $0.00, PricingCapacityBilled, CostUntracked=false
	rFalse := run("gw/gpt-4.1-untracked")
	if rFalse.CostUSD != 0 || rFalse.PricingKind != PricingCapacityBilled || rFalse.CostUntracked {
		t.Fatalf("costTracked:false model: got cost=%f kind=%s untracked=%v, want 0, capacity_billed, false", rFalse.CostUSD, rFalse.PricingKind, rFalse.CostUntracked)
	}

	// 3. Top-level billing:capacity -> $0.00, PricingCapacityBilled, CostUntracked=false
	rTopCap := run("gw/capacity-top-level")
	if rTopCap.CostUSD != 0 || rTopCap.PricingKind != PricingCapacityBilled || rTopCap.CostUntracked {
		t.Fatalf("billing:capacity model: got cost=%f kind=%s untracked=%v, want 0, capacity_billed, false", rTopCap.CostUSD, rTopCap.PricingKind, rTopCap.CostUntracked)
	}

	// 4. Unknown self-hosted model -> $0.00, PricingUntracked, CostUntracked=true (reason=unknown_model)
	rUnk := run("gw/custom-self-hosted-vl")
	if rUnk.CostUSD != 0 || rUnk.PricingKind != PricingUntracked || !rUnk.CostUntracked || rUnk.CostUntrackedReason != "unknown_model" {
		t.Fatalf("unknown model: got cost=%f kind=%s untracked=%v reason=%q, want 0, untracked, true, unknown_model", rUnk.CostUSD, rUnk.PricingKind, rUnk.CostUntracked, rUnk.CostUntrackedReason)
	}

	// 5. Known priced model with costTracked:true -> accurate non-zero cost, PricingTracked
	rKnown := run("gw/gpt-5.4")
	if math.Abs(rKnown.CostUSD-12.50) > 1e-6 || rKnown.PricingKind != PricingTracked || rKnown.CostUntracked {
		t.Fatalf("known priced model: got cost=%f kind=%s untracked=%v, want 12.50, tracked, false", rKnown.CostUSD, rKnown.PricingKind, rKnown.CostUntracked)
	}

	// 6. Lazy discovery via ClassifyModelPricing BEFORE DiscoverModels!
	lazyDrv := NewOpenAIProvider("gw", ts.URL+"/v1", func() string { return "test-key" }, false)
	lazyDrv.SetModelsURL(ts.URL + "/catalog/models")
	if kind, _ := ClassifyModelPricing(ctx, lazyDrv, "gw/gpt-4.1-untracked"); kind != PricingCapacityBilled {
		t.Fatalf("lazy ClassifyModelPricing(costTracked:false) = %s, want capacity_billed", kind)
	}
	if kind, _ := ClassifyModelPricing(ctx, lazyDrv, "gw/custom-self-hosted-vl"); kind != PricingUntracked {
		t.Fatalf("lazy ClassifyModelPricing(unknown) = %s, want untracked", kind)
	}
	if kind, _ := ClassifyModelPricing(ctx, lazyDrv, "gw/gpt-5.4"); kind != PricingTracked {
		t.Fatalf("lazy ClassifyModelPricing(gpt-5.4) = %s, want tracked", kind)
	}
}
