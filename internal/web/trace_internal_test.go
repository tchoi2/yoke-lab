package web

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/tchoi2/yoke/internal/orchestrator"
)

// The event hub redacts its ring, but the Web UI must scrub on its own: these events bypass
// the hub entirely.
func TestTraceFromEventsScrubsSecretsIndependentlyOfHub(t *testing.T) {
	const a, b, c, d = "sk-ant-api03-RAWTHINK1", "sk-ant-api03-RAWARGS2", "sk-ant-api03-RAWRES3", "sk-ant-api03-RAWERR4"
	evs := []orchestrator.AgentStreamEvent{
		{Type: orchestrator.StreamEventRunStart, TaskID: "t", TurnSeq: 1},
		{Type: orchestrator.StreamEventThoughtDelta, TaskID: "t", TurnSeq: 1, Text: "thinking " + a},
		{Type: orchestrator.StreamEventToolStart, TaskID: "t", TurnSeq: 1, CallID: "c1", ToolName: "bash", ToolArgs: `{"command":"echo ` + b + ` Bearer RAWBEARERtoken1234567890"}`},
		{Type: orchestrator.StreamEventToolEnd, TaskID: "t", TurnSeq: 1, CallID: "c1", Text: "out " + c},
		{Type: orchestrator.StreamEventError, TaskID: "t", TurnSeq: 1, Text: d},
	}
	turns := traceFromEvents(evs)
	raw, _ := json.Marshal(turns)
	for _, s := range []string{a, b, c, d, "RAWBEARERtoken1234567890"} {
		if strings.Contains(string(raw), s) {
			t.Fatalf("secret %q survived trace building: %s", s, raw)
		}
	}
	if len(turns) != 1 || len(turns[0].Items) != 3 || turns[0].Items[1].Status != "ok" {
		t.Fatalf("unexpected folding: %+v", turns)
	}
}

func TestTraceFromEventsPairsByCallIDAndComputesDuration(t *testing.T) {
	evs := []orchestrator.AgentStreamEvent{
		{Type: orchestrator.StreamEventToolStart, TaskID: "t", TurnSeq: 1, CallID: "a", ToolName: "read", ToolArgs: `{"path":"x"}`, Timestamp: "2026-01-01T10:00:00.000Z"},
		{Type: orchestrator.StreamEventToolStart, TaskID: "t", TurnSeq: 1, CallID: "b", ToolName: "bash", ToolArgs: `{"command":"ls"}`, Timestamp: "2026-01-01T10:00:00.100Z"},
		{Type: orchestrator.StreamEventToolEnd, TaskID: "t", TurnSeq: 1, CallID: "b", Text: "ok", Timestamp: "2026-01-01T10:00:02.100Z"},
		{Type: orchestrator.StreamEventToolEnd, TaskID: "t", TurnSeq: 1, CallID: "a", IsError: true, Text: "boom", Timestamp: "2026-01-01T10:00:00.500Z"},
	}
	items := traceFromEvents(evs)[0].Items
	if items[0].Status != "error" || items[0].Duration != "500ms" || items[1].Status != "ok" || items[1].Duration != "2s" {
		t.Fatalf("tool cards not paired by call id: %+v", items)
	}
}
