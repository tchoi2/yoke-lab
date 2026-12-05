package compact

import (
	"testing"

	"github.com/tchoi2/tawl/internal/store"
)

func TestTurnAlignedCompactionCut(t *testing.T) {
	if !ShouldCompact(165_000, 1_048_576, 90, 160_000) {
		t.Fatal("expected ShouldCompact=true at 165k with 160k token cap")
	}
	if ShouldCompact(120_000, 1_048_576, 90, 160_000) {
		t.Fatal("expected ShouldCompact=false at 120k")
	}

	msgs := []store.Message{
		{ID: 1, TurnGroupID: 1, Role: "user"},
		{ID: 2, TurnGroupID: 1, Role: "model"},
		{ID: 3, TurnGroupID: 2, Role: "user"},
		{ID: 4, TurnGroupID: 2, Role: "model"}, // tool call
		{ID: 5, TurnGroupID: 2, Role: "user"},  // tool resp
		{ID: 6, TurnGroupID: 2, Role: "model"}, // final
		{ID: 7, TurnGroupID: 3, Role: "user"},
		{ID: 8, TurnGroupID: 3, Role: "model"},
	}
	toCompact, toKeep := SelectTurnAlignedCut(msgs, 2)
	if len(toCompact) != 2 || toCompact[0].ID != 1 || toCompact[1].ID != 2 {
		t.Fatalf("expected group 1 to compact, got %+v", toCompact)
	}
	if len(toKeep) != 6 || toKeep[0].TurnGroupID != 2 {
		t.Fatalf("expected groups 2 & 3 kept intact, got %+v", toKeep)
	}
}
