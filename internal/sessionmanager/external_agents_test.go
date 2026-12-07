package sessionmanager

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/tchoi2/tawl/internal/config"
	"github.com/tchoi2/tawl/internal/store"
)

func TestManagerExternalAgentLifecycleSweepAndRetireEvents(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TAWL_HOME", tmp)

	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.ExternalHeartbeatTTL = "10s"

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()

	mgr, err := New(cfg, ds, &mockProvider{})
	if err != nil {
		t.Fatalf("Manager.New: %v", err)
	}
	defer mgr.Close()

	spy := &spyTracker{}
	mgr.SetTracker(spy)

	curTime := time.Date(2026, 12, 7, 15, 0, 0, 0, time.UTC)
	mgr.mu.Lock()
	mgr.nowFn = func() time.Time { return curTime }
	mgr.localHost = "devbox"
	alivePIDs := map[int]bool{1111: true, 2222: true}
	mgr.pidAlive = func(pid int) bool { return alivePIDs[pid] }
	mgr.mu.Unlock()

	// Create a managed native lead session.
	lead, err := mgr.CreateSession(CreateSessionReq{
		ID:    "lead",
		Title: "Lead",
		Kind:  store.KindStandard,
		Cwd:   tmp,
	}, false)
	if err != nil {
		t.Fatalf("CreateSession(lead): %v", err)
	}

	// Register external child under lead -> emits agent.spawned.
	ext1, err := mgr.RegisterExternalAgent(store.RegisterExternalAgentReq{
		ID:      "ext-codex",
		Name:    "Codex Child",
		Harness: "codex",
		ParentID: lead.ID,
		Host:    "devbox",
		PID:     1111,
		Cwd:     tmp,
	})
	if err != nil {
		t.Fatalf("RegisterExternalAgent(ext-codex): %v", err)
	}
	if ext1.Agent.Origin != store.AgentOriginExternal || ext1.Agent.StateSource != store.StateSourceReported {
		t.Fatalf("unexpected origin/source: %+v", ext1.Agent)
	}

	// Register external grandchild under ext-codex.
	if _, err := mgr.RegisterExternalAgent(store.RegisterExternalAgentReq{
		ID:       "ext-leaf",
		Name:     "Leaf Child",
		Harness:  "opencode",
		ParentID: "ext-codex",
		Host:     "devbox",
		PID:      2222,
	}); err != nil {
		t.Fatalf("RegisterExternalAgent(ext-leaf): %v", err)
	}

	// Verify agent.spawned emitted for external agents.
	sawSpawned := map[string]bool{}
	for _, ev := range spy.snapshot() {
		if ev.Type == "agent.spawned" {
			sawSpawned[ev.AgentID] = true
		}
	}
	if !sawSpawned["ext-codex"] || !sawSpawned["ext-leaf"] {
		t.Fatalf("expected agent.spawned events for external agents, saw %+v", sawSpawned)
	}

	// Dead local PID is detected immediately on read (GetAgentDetail / ListAgents / ListActiveExternalProcesses).
	mgr.mu.Lock()
	alivePIDs[2222] = false
	mgr.mu.Unlock()

	leafDet, err := mgr.GetAgentDetail("ext-leaf")
	if err != nil {
		t.Fatalf("GetAgentDetail(ext-leaf): %v", err)
	}
	if leafDet.Agent.State != store.AgentStateUnknown {
		t.Fatalf("dead local PID should immediately sweep to unknown, got %q", leafDet.Agent.State)
	}
	if leafDet.Process == nil || leafDet.Process.EndedAt == "" {
		t.Fatalf("expected ended_at set on swept process, got %+v", leafDet.Process)
	}

	// Active external processes list should exclude swept ext-leaf and include live ext-codex.
	procs, err := mgr.ListActiveExternalProcesses()
	if err != nil || len(procs) != 1 || procs[0].AgentID != "ext-codex" {
		t.Fatalf("ListActiveExternalProcesses: got=%+v err=%v", procs, err)
	}

	// Advance clock past heartbeat TTL (10s) -> ext-codex sweeps to unknown on ListAgents.
	mgr.mu.Lock()
	curTime = curTime.Add(15 * time.Second)
	mgr.mu.Unlock()

	listed, err := mgr.ListAgents(store.AgentFilter{Origin: store.AgentOriginExternal})
	if err != nil {
		t.Fatalf("ListAgents: %v", err)
	}
	for _, a := range listed {
		if a.State != store.AgentStateUnknown {
			t.Fatalf("expected %s to sweep to unknown after TTL, got %q", a.ID, a.State)
		}
	}

	// Reject retiring managed lead with active children when policy is reject_if_active,
	// and verify lead is NOT archived!
	if _, err := mgr.RetireAgent("lead", store.RetireRejectIfActive); !errors.Is(err, store.ErrActiveChildren) {
		t.Fatalf("expected ErrActiveChildren retiring lead, got %v", err)
	}
	leadAfterReject, err := mgr.GetAgentDetail("lead")
	if err != nil || leadAfterReject.Agent.State == store.AgentStateRetired {
		t.Fatalf("lead must remain non-retired after rejected retire: %+v err=%v", leadAfterReject.Agent, err)
	}

	// Reparent ext-leaf to lead when retiring ext-codex, then cascade retire lead.
	if _, err := mgr.RetireAgent("ext-codex", store.RetireReparentGrandparent); err != nil {
		t.Fatalf("RetireAgent(ext-codex, reparent): %v", err)
	}
	retiredLead, err := mgr.RetireAgent("lead", store.RetireCascade)
	if err != nil {
		t.Fatalf("RetireAgent(lead, cascade): %v", err)
	}
	if retiredLead.State != store.AgentStateRetired {
		t.Fatalf("expected lead retired, got %+v", retiredLead)
	}
	// Verify managed lead's session.db was also archived!
	leadRow, err := ds.GetSessionIndex("lead")
	if err != nil || !leadRow.Archived {
		t.Fatalf("expected lead session archived in sessions_index, got %+v err=%v", leadRow, err)
	}
	// Verify ext-leaf was retired by cascade and agent.retired events were emitted.
	leafFinal, err := mgr.GetAgentDetail("ext-leaf")
	if err != nil || leafFinal.Agent.State != store.AgentStateRetired {
		t.Fatalf("expected ext-leaf retired by cascade, got %+v err=%v", leafFinal.Agent, err)
	}

	sawRetired := map[string]bool{}
	for _, ev := range spy.snapshot() {
		if ev.Type == "agent.retired" {
			sawRetired[ev.AgentID] = true
		}
	}
	if !sawRetired["ext-codex"] || !sawRetired["lead"] || !sawRetired["ext-leaf"] {
		t.Fatalf("expected agent.retired events for ext-codex, lead, ext-leaf; saw %+v", sawRetired)
	}
}

func TestRetireCascadeRejectsUnsettledManagedDescendantAtomically(t *testing.T) {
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

	// Managed parent + managed running worker child.
	if _, err := mgr.CreateSession(CreateSessionReq{
		ID:    "lead-busy",
		Title: "Lead Busy",
		Kind:  store.KindStandard,
		Cwd:   tmp,
	}, false); err != nil {
		t.Fatalf("CreateSession(lead): %v", err)
	}
	if _, err := mgr.CreateSession(CreateSessionReq{
		ID:              "worker-busy",
		Title:           "Worker Busy",
		Kind:            store.KindWorker,
		ParentSessionID: "lead-busy",
		Cwd:             tmp,
		InitialPrompt:   "long running task",
	}, false); err != nil {
		t.Fatalf("CreateSession(worker): %v", err)
	}
	select {
	case <-prov.started:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for worker turn to start")
	}

	// cascade_retire on lead-busy MUST fail with ErrArchiveRequiresSettled because worker-busy is actively running,
	// and MUST NOT leave lead-busy or worker-busy marked retired in daemon.db!
	if _, err := mgr.RetireAgent("lead-busy", store.RetireCascade); !errors.Is(err, store.ErrArchiveRequiresSettled) {
		t.Fatalf("expected ErrArchiveRequiresSettled on cascade retire with running managed child, got %v", err)
	}
	leadDet, err := mgr.GetAgentDetail("lead-busy")
	if err != nil || leadDet.Agent.State == store.AgentStateRetired {
		t.Fatalf("lead-busy must remain non-retired after failed cascade, got %+v err=%v", leadDet.Agent, err)
	}
	workerDet, err := mgr.GetAgentDetail("worker-busy")
	if err != nil || workerDet.Agent.State == store.AgentStateRetired {
		t.Fatalf("worker-busy must remain non-retired after failed cascade, got %+v err=%v", workerDet.Agent, err)
	}

	// Clean up running turn before mgr.Close().
	_ = mgr.CancelRun("worker-busy")
}

func TestRetireAgentArchivesLazilyUnloadedManagedSessionDB(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TAWL_HOME", tmp)

	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.IdleCloseAfter = "1ms"

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()

	mgr, err := New(cfg, ds, &mockProvider{})
	if err != nil {
		t.Fatalf("Manager.New: %v", err)
	}
	defer mgr.Close()

	// Create a managed session, then lazily unload it via CloseIdleActors.
	if _, err := mgr.CreateSession(CreateSessionReq{
		ID:    "lazy-managed",
		Title: "Lazy Managed",
		Kind:  store.KindStandard,
		Cwd:   tmp,
	}, false); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if closed := mgr.CloseIdleActors(time.Now().Add(time.Hour)); closed != 1 {
		t.Fatalf("expected CloseIdleActors to unload 1 actor, got %d", closed)
	}
	if got := mgr.LoadedActorCount(); got != 0 {
		t.Fatalf("expected 0 loaded actors after CloseIdleActors, got %d", got)
	}

	// Retire the lazily-unloaded managed agent.
	retired, err := mgr.RetireAgent("lazy-managed", store.RetireRejectIfActive)
	if err != nil {
		t.Fatalf("RetireAgent(lazy-managed): %v", err)
	}
	if retired.State != store.AgentStateRetired || retired.RetiredAt == "" {
		t.Fatalf("expected retired agent with retired_at, got %+v", retired)
	}

	// Verify no actor was resurrected/loaded just to archive it, and retired_at was not clobbered.
	if got := mgr.LoadedActorCount(); got != 0 {
		t.Fatalf("expected 0 loaded actors after retiring unloaded session, got %d", got)
	}
	agtAfter, err := ds.GetAgent("lazy-managed")
	if err != nil || agtAfter.RetiredAt != retired.RetiredAt {
		t.Fatalf("retired_at changed after RetireAgent: returned=%q stored=%q err=%v", retired.RetiredAt, agtAfter.RetiredAt, err)
	}

	// Verify session.db itself has meta.Archived == true!
	st, err := store.OpenSessionStore(cfg.SessionDBPath("lazy-managed"))
	if err != nil {
		t.Fatalf("OpenSessionStore: %v", err)
	}
	meta, err := st.GetMeta()
	_ = st.Close()
	if err != nil {
		t.Fatalf("GetMeta: %v", err)
	}
	if !meta.Archived {
		t.Fatalf("expected session.db meta.Archived == true after RetireAgent on lazily-unloaded session, got false")
	}

	// Subsequent Submit must fail with ErrSessionArchived and not resurrect the session.
	if _, err := mgr.Submit("lazy-managed", store.DeliveryFollowUp, "test", "hi", nil); !errors.Is(err, ErrSessionArchived) {
		t.Fatalf("expected ErrSessionArchived on Submit after retire, got %v", err)
	}

	// Verify RetireAgent does NOT swallow archive errors (e.g. another holder holds the session.db lease).
	if _, err := mgr.CreateSession(CreateSessionReq{
		ID:    "leased-managed",
		Title: "Leased Managed",
		Kind:  store.KindStandard,
		Cwd:   tmp,
	}, false); err != nil {
		t.Fatalf("CreateSession(leased): %v", err)
	}
	if closed := mgr.CloseIdleActors(time.Now().Add(time.Hour)); closed != 1 {
		t.Fatalf("expected CloseIdleActors to unload leased-managed, got %d", closed)
	}
	stHeld, err := store.OpenSessionStore(cfg.SessionDBPath("leased-managed"))
	if err != nil {
		t.Fatalf("OpenSessionStore(leased): %v", err)
	}
	if err := stHeld.AcquireLease("other-holder", "cli", 30*time.Second); err != nil {
		_ = stHeld.Close()
		t.Fatalf("AcquireLease: %v", err)
	}
	_, retireErr := mgr.RetireAgent("leased-managed", store.RetireRejectIfActive)
	_ = stHeld.ReleaseLease("other-holder")
	_ = stHeld.Close()
	if !errors.Is(retireErr, store.ErrLeaseHeld) {
		t.Fatalf("expected RetireAgent to propagate ErrLeaseHeld instead of swallowing archive error, got %v", retireErr)
	}
}
