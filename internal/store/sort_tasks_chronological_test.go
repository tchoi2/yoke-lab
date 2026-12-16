package store

import (
	"reflect"
	"testing"
)

func TestSortTasksChronological(t *testing.T) {
	// Feed tasks in newest-first order with RFC3339 vs RFC3339Nano fractional timestamps
	// and identical-timestamp tie-breaking cases.
	input := []Task{
		{
			ID:        "tsk_5",
			CreatedAt: "2026-12-16T03:00:05Z",
			Prompt:    "turn 5",
		},
		{
			ID:        "tsk_4_tie_b",
			CreatedAt: "2026-12-16T03:00:02Z",
			UpdatedAt: "2026-12-16T03:00:02.500Z",
			Prompt:    "turn 4 tie b",
		},
		{
			ID:        "tsk_3_tie_a",
			CreatedAt: "2026-12-16T03:00:02Z",
			UpdatedAt: "2026-12-16T03:00:02.500Z",
			Prompt:    "turn 3 tie a",
		},
		{
			ID:        "tsk_2_subsec",
			CreatedAt: "2026-12-16T03:00:00.1Z",
			Prompt:    "turn 2 subsec",
		},
		{
			ID:        "tsk_1_whole",
			CreatedAt: "2026-12-16T03:00:00Z",
			Prompt:    "turn 1 whole sec",
		},
	}
	orig := append([]Task(nil), input...)

	got := SortTasksChronological(input)
	if !reflect.DeepEqual(input, orig) {
		t.Fatalf("SortTasksChronological mutated input slice")
	}

	wantIDs := []string{"tsk_1_whole", "tsk_2_subsec", "tsk_3_tie_a", "tsk_4_tie_b", "tsk_5"}
	if len(got) != len(wantIDs) {
		t.Fatalf("got %d tasks, want %d", len(got), len(wantIDs))
	}
	for i, want := range wantIDs {
		if got[i].ID != want {
			t.Fatalf("index %d: got ID %q, want %q (full=%+v)", i, got[i].ID, want, got)
		}
	}

	// Verify empty non-nil slice stays non-nil and nil stays nil.
	if SortTasksChronological(nil) != nil {
		t.Fatalf("expected nil input to return nil")
	}
	if empty := SortTasksChronological([]Task{}); empty == nil || len(empty) != 0 {
		t.Fatalf("expected empty non-nil slice to stay empty non-nil, got %#v", empty)
	}
}

func TestSortAgentEventsChronological(t *testing.T) {
	input := []AgentEvent{
		{ID: 30, CreatedAt: "2026-12-16T03:00:03Z", Summary: "third"},
		{ID: 20, CreatedAt: "2026-12-16T03:00:01Z", Summary: "second-tie"},
		{ID: 10, CreatedAt: "2026-12-16T03:00:01Z", Summary: "first-tie"},
	}
	orig := append([]AgentEvent(nil), input...)

	got := SortAgentEventsChronological(input)
	if !reflect.DeepEqual(input, orig) {
		t.Fatalf("SortAgentEventsChronological mutated input slice")
	}
	wantIDs := []int64{10, 20, 30}
	for i, want := range wantIDs {
		if got[i].ID != want {
			t.Fatalf("index %d: got ID %d, want %d", i, got[i].ID, want)
		}
	}
}
