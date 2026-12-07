package tracker

import (
	"context"
	"testing"
)

func TestTrackerFactoryAndNoopDefault(t *testing.T) {
	for _, name := range []string{"", "none"} {
		tr, err := New(name)
		if err != nil {
			t.Fatalf("New(%q): %v", name, err)
		}
		if tr.Name() != "none" {
			t.Fatalf("New(%q).Name()=%q, want none", name, tr.Name())
		}
		if err := tr.OnEvent(context.Background(), DomainEvent{
			Type:    "task.completed",
			AgentID: "agt-1",
			TaskID:  "tsk-1",
		}); err != nil {
			t.Fatalf("Noop OnEvent: %v", err)
		}
	}
	if _, err := New("unsupported-connector"); err == nil {
		t.Fatal("expected error for unknown tracker connector in M1b")
	}
}
