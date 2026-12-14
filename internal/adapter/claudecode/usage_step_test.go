package claudecode

import (
	"encoding/json"
	"math"
	"testing"
	"time"

	"github.com/tchoi2/tawl/internal/adapter"
	"github.com/tchoi2/tawl/internal/provider"
)

// TestAssistantMultiFrameUsageStepTakesMaxPerMessageID verifies S4(b): real Claude Code
// 2.1.100 stream-json can emit multiple assistant frames for the same message.id as
// output_tokens grow. The adapter tracks the MAX cost per message.id and emits only
// positive deltas so mid-turn budget tracking neither freezes on early partial output_tokens
// nor double-counts duplicate frames.
func TestAssistantMultiFrameUsageStepTakesMaxPerMessageID(t *testing.T) {
	sink := &collectingSink{}
	w := &worker{
		adapter: &Adapter{cfg: Config{Now: time.Now}},
		agentID: "agt-usage-step",
		currentTask: &activeTurn{
			taskID:    "tsk-1",
			sessionID: "ses-1",
			turnSeq:   1,
			sink:      sink,
		},
	}

	emitFrame := func(msgID string, inputTok, outputTok int64) {
		t.Helper()
		raw, err := json.Marshal(map[string]any{
			"type": "assistant",
			"message": map[string]any{
				"id":    msgID,
				"model": "claude-sonnet-4-6",
				"role":  "assistant",
				"content": []map[string]any{
					{"type": "text", "text": "partial"},
				},
				"usage": map[string]any{
					"input_tokens":  inputTok,
					"output_tokens": outputTok,
				},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		w.handleAssistant(WireFrame{Type: "assistant", Raw: raw})
	}

	// Simulate real 2.1.100 multi-frame assistant stream for msg_01 (growing output_tokens + duplicate)
	// followed by a second assistant message msg_02.
	emitFrame("msg_01", 1000, 12)
	emitFrame("msg_01", 1000, 12)  // duplicate -> must NOT double-count
	emitFrame("msg_01", 1000, 180) // grew -> emits positive delta
	emitFrame("msg_01", 1000, 950) // final -> emits positive delta
	emitFrame("msg_02", 2000, 400) // second message -> adds full cost

	events, _ := sink.snapshot()
	var sumDelta float64
	stepEvents := 0
	for _, ev := range events {
		if ev.Layer == adapter.LayerHarness && ev.Type == "usage.step" {
			stepEvents++
			if f, ok := ev.Payload["cost_usd"].(float64); ok {
				sumDelta += f
			}
		}
	}
	if stepEvents != 4 {
		t.Fatalf("expected 4 usage.step delta events (3 for msg_01 growth + 1 for msg_02), got %d", stepEvents)
	}
	wantMsg1 := provider.EstimateAnthropicCostUSD("claude-sonnet-4-6", 1000, 0, 0, 950)
	wantMsg2 := provider.EstimateAnthropicCostUSD("claude-sonnet-4-6", 2000, 0, 0, 400)
	wantTotal := wantMsg1 + wantMsg2
	if math.Abs(sumDelta-wantTotal) > 1e-9 {
		t.Fatalf("sum of usage.step deltas = %.10f, want max(msg_01)+max(msg_02) = %.10f", sumDelta, wantTotal)
	}
}
