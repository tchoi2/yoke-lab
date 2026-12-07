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

type cancelThenSucceedProvider struct {
	mu      sync.Mutex
	calls   int
	started chan struct{}
}

func (p *cancelThenSucceedProvider) ContextWindow(string) int { return 200_000 }

func (p *cancelThenSucceedProvider) GenerateStream(ctx context.Context, _ provider.GenerateRequest, cb provider.StreamCallbacks) (provider.GenerateResult, error) {
	p.mu.Lock()
	p.calls++
	call := p.calls
	p.mu.Unlock()

	if call == 1 {
		close(p.started)
		<-ctx.Done()
		return provider.GenerateResult{}, ctx.Err()
	}
	if cb.OnTextDelta != nil {
		cb.OnTextDelta("finished after retry")
	}
	return provider.GenerateResult{
		Parts:        []store.MessagePart{{Text: "finished after retry"}},
		InputTokens:  20,
		OutputTokens: 10,
	}, nil
}

func TestFoundingTaskNonTerminalOnCancelAndNoOpTurn(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TAWL_HOME", tmp)

	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()

	prov := &cancelThenSucceedProvider{started: make(chan struct{})}
	mgr, err := New(cfg, ds, prov)
	if err != nil {
		t.Fatalf("Manager.New: %v", err)
	}
	defer mgr.Close()

	spy := &spyTracker{}
	mgr.SetTracker(spy)

	// Sub-case 1: Canceling an in-flight worker run must leave the founding task non-terminal (running),
	// so a subsequent retry can still complete it.
	w1, err := mgr.CreateSession(CreateSessionReq{
		ID:            "worker-cancel",
		Title:         "Worker Cancel",
		Kind:          store.KindWorker,
		Cwd:           tmp,
		InitialPrompt: "long task",
	}, false)
	if err != nil {
		t.Fatalf("CreateSession(w1): %v", err)
	}

	select {
	case <-prov.started:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for first turn to start")
	}

	if err := mgr.CancelRun(w1.ID); err != nil {
		t.Fatalf("CancelRun: %v", err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		row, rerr := ds.GetSessionIndex(w1.ID)
		if rerr == nil && row.ActiveStatus == "idle" {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	tasks, err := mgr.ListTasks(store.TaskFilter{AgentID: w1.ID})
	if err != nil || len(tasks) != 1 {
		t.Fatalf("ListTasks(w1): tasks=%+v err=%v", tasks, err)
	}
	if tasks[0].Status != store.TaskStatusRunning {
		t.Fatalf("after CancelRun, founding task status=%q, want %q (non-terminal)", tasks[0].Status, store.TaskStatusRunning)
	}
	for _, ev := range spy.snapshot() {
		if ev.AgentID == w1.ID && (ev.Type == "task.failed" || ev.Type == "task.completed") {
			t.Fatalf("unexpected terminal tracker event after CancelRun: %+v", ev)
		}
	}

	// Follow-up turn completes the founding task normally.
	if _, err := mgr.Submit(w1.ID, store.DeliveryFollowUp, "test", "continue task", nil); err != nil {
		t.Fatalf("Submit retry: %v", err)
	}
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		tasks, _ = mgr.ListTasks(store.TaskFilter{AgentID: w1.ID})
		if len(tasks) == 1 && tasks[0].Status == store.TaskStatusCompleted {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if tasks[0].Status != store.TaskStatusCompleted {
		t.Fatalf("expected founding task to complete on retry, got %+v", tasks[0])
	}

	// Sub-case 2: A turn where nothing ran (RunID == "", e.g. submission withdrawn before claim)
	// must NOT mark the founding task completed with an empty report.
	w2, err := mgr.CreateSession(CreateSessionReq{
		ID:    "worker-noop",
		Title: "Worker NoOp",
		Kind:  store.KindWorker,
		Cwd:   tmp,
	}, false)
	if err != nil {
		t.Fatalf("CreateSession(w2): %v", err)
	}

	withdrawn := make(chan struct{})
	mgr.testBeforeRunTurnHook = func(sid string) {
		if sid != w2.ID {
			return
		}
		subs := mgr.PendingSubmissions(w2.ID)
		for _, sub := range subs {
			_ = mgr.WithdrawSubmission(w2.ID, sub.ID)
		}
		select {
		case <-withdrawn:
		default:
			close(withdrawn)
		}
	}

	if _, err := mgr.Submit(w2.ID, store.DeliveryFollowUp, "test", "will be withdrawn", nil); err != nil {
		t.Fatalf("Submit(w2): %v", err)
	}
	select {
	case <-withdrawn:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for noop hook")
	}
	// Wait for loop iteration to finish.
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		row, rerr := ds.GetSessionIndex(w2.ID)
		if rerr == nil && row.ActiveStatus == "idle" {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	mgr.testBeforeRunTurnHook = nil

	tasks2, err := mgr.ListTasks(store.TaskFilter{AgentID: w2.ID})
	if err != nil || len(tasks2) != 1 {
		t.Fatalf("ListTasks(w2): %+v err=%v", tasks2, err)
	}
	if tasks2[0].Status == store.TaskStatusCompleted || tasks2[0].Status == store.TaskStatusFailed {
		t.Fatalf("no-op turn (RunID=='') must not mark founding task terminal, got %+v", tasks2[0])
	}
}

func TestWorkerWithoutBriefCreatesFoundingTaskOnFirstSubmission(t *testing.T) {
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
				Parts:        []store.MessagePart{{Text: "done"}},
				InputTokens:  10,
				OutputTokens: 5,
			}
		},
	}

	mgr, err := New(cfg, ds, mp)
	if err != nil {
		t.Fatalf("Manager.New: %v", err)
	}
	defer mgr.Close()

	parent, err := mgr.CreateSession(CreateSessionReq{
		ID:    "lead-nobrief",
		Title: "Lead",
		Kind:  store.KindStandard,
		Cwd:   tmp,
	}, false)
	if err != nil {
		t.Fatalf("CreateSession(parent): %v", err)
	}

	// Worker spawned WITHOUT InitialPrompt must NOT get a stuck queued founding task.
	worker, err := mgr.CreateSession(CreateSessionReq{
		ID:              "worker-nobrief",
		Title:           "Worker No Brief",
		Kind:            store.KindWorker,
		ParentSessionID: parent.ID,
		Cwd:             tmp,
	}, false)
	if err != nil {
		t.Fatalf("CreateSession(worker): %v", err)
	}

	tasks, err := mgr.ListTasks(store.TaskFilter{AgentID: worker.ID})
	if err != nil {
		t.Fatalf("ListTasks before submit: %v", err)
	}
	if len(tasks) != 0 {
		t.Fatalf("expected 0 tasks for worker created without prompt, got %d: %+v", len(tasks), tasks)
	}
	detail, err := mgr.GetAgentDetail(worker.ID)
	if err != nil {
		t.Fatalf("GetAgentDetail: %v", err)
	}
	if detail.Agent.FoundingTaskID != "" {
		t.Fatalf("expected empty founding_task_id before first submission, got %q", detail.Agent.FoundingTaskID)
	}

	// First submission creates the founding task from that submission and completes it.
	if _, err := mgr.Submit(worker.ID, store.DeliveryFollowUp, "cli", "draft release checklist", nil); err != nil {
		t.Fatalf("Submit first: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		tasks, _ = mgr.ListTasks(store.TaskFilter{AgentID: worker.ID})
		if len(tasks) == 1 && tasks[0].Status == store.TaskStatusCompleted {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if len(tasks) != 1 || tasks[0].Status != store.TaskStatusCompleted {
		t.Fatalf("expected 1 completed founding task after first submission, got %+v", tasks)
	}
	if tasks[0].Prompt != "draft release checklist" {
		t.Fatalf("founding task prompt=%q, want %q", tasks[0].Prompt, "draft release checklist")
	}

	// Subsequent submission must NOT create a second task.
	if _, err := mgr.Submit(worker.ID, store.DeliveryFollowUp, "cli", "follow up note", nil); err != nil {
		t.Fatalf("Submit second: %v", err)
	}
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		row, rerr := ds.GetSessionIndex(worker.ID)
		if rerr == nil && row.TotalRuns >= 2 && row.ActiveStatus == "idle" {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	tasksAfter, err := mgr.ListTasks(store.TaskFilter{AgentID: worker.ID})
	if err != nil || len(tasksAfter) != 1 {
		t.Fatalf("expected still 1 task after second submission, got %d: %+v err=%v", len(tasksAfter), tasksAfter, err)
	}
}
