package sessionmanager

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/tchoi2/tawl/internal/config"
	"github.com/tchoi2/tawl/internal/provider"
	"github.com/tchoi2/tawl/internal/store"
	"github.com/tchoi2/tawl/internal/tracker"
)

type spyTracker struct {
	mu     sync.Mutex
	events []tracker.DomainEvent
}

func (s *spyTracker) Name() string { return "spy" }

func (s *spyTracker) OnEvent(_ context.Context, ev tracker.DomainEvent) error {
	s.mu.Lock()
	s.events = append(s.events, ev)
	s.mu.Unlock()
	return nil
}

func (s *spyTracker) snapshot() []tracker.DomainEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]tracker.DomainEvent, len(s.events))
	copy(out, s.events)
	return out
}

func TestSessionLifecycleSyncsRegistryFoundingTasksAndTrackerLink(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TAWL_HOME", tmp)

	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()

	mp := &mockProvider{
		fn: func(req provider.GenerateRequest) provider.GenerateResult {
			return provider.GenerateResult{
				Parts:        []store.MessagePart{{Text: "completed child work"}},
				InputTokens:  40,
				OutputTokens: 15,
				CostUSD:      0.002,
			}
		},
	}

	mgr, err := New(cfg, ds, mp)
	if err != nil {
		t.Fatalf("Manager.New: %v", err)
	}
	defer mgr.Close()

	spy := &spyTracker{}
	mgr.SetTracker(spy)

	// 1. Standard interactive session + chat turn must NOT create any Task row.
	parent, err := mgr.CreateSession(CreateSessionReq{
		ID:            "lead-agent",
		Title:         "Lead",
		Kind:          store.KindStandard,
		Cwd:           tmp,
		InitialPrompt: "hello lead",
	}, false)
	if err != nil {
		t.Fatalf("CreateSession(parent): %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		row, rerr := ds.GetSessionIndex(parent.ID)
		if rerr == nil && row.TotalRuns >= 1 && row.ActiveStatus == "idle" {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	parentTasks, err := mgr.ListTasks(store.TaskFilter{AgentID: parent.ID})
	if err != nil {
		t.Fatalf("ListTasks(parent): %v", err)
	}
	if len(parentTasks) != 0 {
		t.Fatalf("expected 0 tasks for standard chat turns, got %d: %+v", len(parentTasks), parentTasks)
	}

	// 2. Spawned worker session MUST create a single founding Task and close it when finished.
	child, err := mgr.CreateSession(CreateSessionReq{
		ID:              "child-worker",
		Title:           "Worker",
		Kind:            store.KindWorker,
		ParentSessionID: parent.ID,
		Cwd:             tmp,
		InitialPrompt:   "run audit",
	}, false)
	if err != nil {
		t.Fatalf("CreateSession(child): %v", err)
	}

	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		tasks, _ := mgr.ListTasks(store.TaskFilter{AgentID: child.ID})
		if len(tasks) == 1 && tasks[0].Status == store.TaskStatusCompleted {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	tree, err := mgr.GetAgentTree(parent.ID, 5)
	if err != nil {
		t.Fatalf("GetAgentTree: %v", err)
	}
	if len(tree.Children) != 1 || tree.Children[0].Agent.ID != child.ID {
		t.Fatalf("expected child %q under parent, got %+v", child.ID, tree.Children)
	}

	tasks, err := mgr.ListTasks(store.TaskFilter{AgentID: child.ID})
	if err != nil || len(tasks) != 1 || tasks[0].Status != store.TaskStatusCompleted {
		t.Fatalf("expected 1 completed founding task, got %+v err=%v", tasks, err)
	}
	if tasks[0].Prompt != "run audit" {
		t.Fatalf("expected founding task prompt from spawn brief, got %q", tasks[0].Prompt)
	}

	// Verify C6 trajectory_events in child's session.db contain agent.spawned and task.completed.
	st, err := store.OpenSessionStore(cfg.SessionDBPath(child.ID))
	if err != nil {
		t.Fatalf("OpenSessionStore(child): %v", err)
	}
	evs, err := st.ListTrajectoryEvents(string(store.LayerLifecycle), 0, 50)
	_ = st.Close()
	if err != nil {
		t.Fatalf("ListTrajectoryEvents: %v", err)
	}
	hasSpawned, hasCompleted := false, false
	for _, ev := range evs {
		if ev.SchemaVersion != store.TrajectorySchemaVersion {
			t.Fatalf("unexpected schema_version=%q", ev.SchemaVersion)
		}
		if ev.Type == "agent.spawned" {
			hasSpawned = true
		}
		if ev.Type == "task.completed" && ev.TaskID == tasks[0].ID {
			hasCompleted = true
		}
	}
	if !hasSpawned || !hasCompleted {
		t.Fatalf("missing lifecycle events (spawned=%v completed=%v): %+v", hasSpawned, hasCompleted, evs)
	}

	// Verify TrackerLink received domain events without spending tokens.
	gotTracked := spy.snapshot()
	trackedSpawned, trackedCompleted := false, false
	for _, ev := range gotTracked {
		if ev.AgentID == child.ID && ev.Type == "agent.spawned" {
			trackedSpawned = true
		}
		if ev.AgentID == child.ID && ev.Type == "task.completed" && ev.TaskID == tasks[0].ID {
			trackedCompleted = true
		}
	}
	if !trackedSpawned || !trackedCompleted {
		t.Fatalf("spy TrackerLink missing events (spawned=%v completed=%v): %+v", trackedSpawned, trackedCompleted, gotTracked)
	}

	// Tag & external link writes via Manager.
	if err := mgr.AddAgentTag(child.ID, "security/audit", ""); err != nil {
		t.Fatalf("AddAgentTag: %v", err)
	}
	lnk, err := mgr.AddExternalLink(store.ExternalLink{
		AgentID:    child.ID,
		Provider:   "github",
		EntityType: "issue",
		ExternalID: "org/repo#99",
		Relation:   "tracks",
	})
	if err != nil || lnk.ID == "" {
		t.Fatalf("AddExternalLink: %+v err=%v", lnk, err)
	}

	// Archive child -> agent becomes retired in store.
	if err := mgr.ArchiveSession(child.ID); err != nil {
		t.Fatalf("ArchiveSession(child): %v", err)
	}
	detail, err := mgr.GetAgentDetail(child.ID)
	if err != nil {
		t.Fatalf("GetAgentDetail(child): %v", err)
	}
	if detail.Agent.State != store.AgentStateRetired {
		t.Fatalf("expected archived child state=retired, got %q", detail.Agent.State)
	}
	if len(detail.Tags) != 1 || len(detail.ExternalLinks) != 1 {
		t.Fatalf("expected tag & link preserved after retire: tags=%+v links=%+v", detail.Tags, detail.ExternalLinks)
	}
}
