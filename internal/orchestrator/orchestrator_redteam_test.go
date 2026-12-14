package orchestrator

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/c9ingest"
	"github.com/tchoi2/yoke/internal/store"
)

// Regression test (F9): Untrusted Zone 3 C9 events (Trusted=false, Layer=harness) MUST NEVER
// mutate Zone 1's authoritative awake turnSeq or break expected_turn interrupt fencing.
func TestRedTeam_Orchestrator_UntrustedC9EventMutatesAwakeTurnSeqViaAdapterSinkRecorder(t *testing.T) {
	ds, err := store.OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	drv := NewLocalPlacementDriver(ds, t.TempDir())
	orch, err := New(Config{
		Store:  ds,
		Driver: drv,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Simulate an active awake agent at authoritative turn 1.
	orch.mu.Lock()
	orch.awake["agt-1"] = awakeHandle{
		harness:      "yoke-native",
		activeTaskID: "task-1",
		turnSeq:      1,
	}
	orch.mu.Unlock()

	sink := &turnEventSink{
		orch:      orch,
		ctx:       context.Background(),
		curFence:  func() store.LeaderFence { return store.LeaderFence{} },
		agentID:   "agt-1",
		sessionID: "ses-1",
		taskID:    "task-1",
	}

	srv := c9ingest.NewServer(c9ingest.Config{
		Recorder: c9ingest.AdapterSinkRecorder{Sink: sink},
	})
	tok, err := srv.Tokens().Issue("ws-1", "ses-1", "agt-1")
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodPost, "http://c9.local/v1/c9/sessions/ses-1/events",
		strings.NewReader(`{"events":[{"seq":1,"type":"hook.FakeTurn","turn_seq":99999}]}`))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("ingest status=%d body=%s", rec.Code, rec.Body.String())
	}

	orch.mu.Lock()
	gotTurn := orch.awake["agt-1"].turnSeq
	orch.mu.Unlock()

	if gotTurn != 1 {
		t.Fatalf("untrusted C9 event (Trusted=false) mutated orchestrator awake turnSeq from 1 -> %d", gotTurn)
	}
}

// Regression test (F14): Orchestrator lifecycle teardown (sleepIdleAgent, Terminate, RetireAgent)
// MUST invoke OnSessionEnded so C9 ingest tokens bound to the agent's session are revoked automatically.
func TestRedTeam_Orchestrator_OnSessionEndedRevokesC9TokensOnSleepTerminateAndRetire(t *testing.T) {
	tmp := t.TempDir()
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	reg := c9ingest.NewTokenRegistry()
	now := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	drv := NewLocalPlacementDriver(ds, tmp)
	orch, err := New(Config{
		Store:          ds,
		Driver:         drv,
		OnSessionEnded: func(sid string) { reg.RevokeSession(sid) },
		Now:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	lease, err := ds.AcquireSessionLease(store.LeaderLeaseKey, "orch-test", "orchestrator", time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	fence := store.LeaderFence{HolderID: lease.HolderID, FenceToken: lease.FenceToken}

	// 1. sleepIdleAgent revokes token.
	if err := ds.UpsertManagedAgent(store.Agent{
		ID:              "agt-sleep",
		Name:            "sleep",
		Kind:            "worker",
		Harness:         "yoke-native",
		State:           store.AgentStateIdleWarm,
		ActiveSessionID: "ses-sleep",
	}, "", tmp, now); err != nil {
		t.Fatal(err)
	}
	tokSleep, err := reg.Issue("ws-sleep", "ses-sleep", "agt-sleep")
	if err != nil {
		t.Fatal(err)
	}
	if err := orch.sleepIdleAgent(context.Background(), fence, "agt-sleep", now); err != nil {
		t.Fatalf("sleepIdleAgent: %v", err)
	}
	if _, active := reg.Validate(tokSleep); active {
		t.Fatal("C9 token remained active after sleepIdleAgent")
	}

	// 2. Terminate revokes token.
	if err := ds.UpsertManagedAgent(store.Agent{
		ID:              "agt-term",
		Name:            "term",
		Kind:            "worker",
		Harness:         "yoke-native",
		State:           store.AgentStateActive,
		ActiveSessionID: "ses-term",
	}, "", tmp, now); err != nil {
		t.Fatal(err)
	}
	tokTerm, err := reg.Issue("ws-term", "ses-term", "agt-term")
	if err != nil {
		t.Fatal(err)
	}
	if err := orch.Terminate(context.Background(), "agt-term"); err != nil {
		t.Fatalf("Terminate: %v", err)
	}
	if _, active := reg.Validate(tokTerm); active {
		t.Fatal("C9 token remained active after Terminate")
	}

	// 3. RetireAgent revokes token.
	if err := ds.UpsertManagedAgent(store.Agent{
		ID:              "agt-ret",
		Name:            "ret",
		Kind:            "worker",
		Harness:         "yoke-native",
		State:           store.AgentStateSleeping,
		ActiveSessionID: "ses-ret",
	}, "", tmp, now); err != nil {
		t.Fatal(err)
	}
	tokRet, err := reg.Issue("ws-ret", "ses-ret", "agt-ret")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := orch.RetireAgent(context.Background(), "agt-ret", store.RetireRejectIfActive); err != nil {
		t.Fatalf("RetireAgent: %v", err)
	}
	if _, active := reg.Validate(tokRet); active {
		t.Fatal("C9 token remained active after RetireAgent")
	}
}
