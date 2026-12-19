package store

import (
	"database/sql"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func seedLeaderAndAgent(t *testing.T, ds *DaemonStore, agentID string, now time.Time) LeaderFence {
	t.Helper()
	l, err := ds.AcquireSessionLease(LeaderLeaseKey, "orchestrator:node-1", "orchestrator", 30*time.Second, now)
	if err != nil {
		t.Fatalf("acquire leader lease: %v", err)
	}
	if err := ds.UpsertManagedAgent(Agent{
		ID:      agentID,
		Name:    agentID,
		Kind:    "worker",
		Harness: "yoke-native",
		State:   AgentStateSleeping,
	}, "", "", now); err != nil {
		t.Fatalf("UpsertManagedAgent: %v", err)
	}
	return LeaderFence{HolderID: l.HolderID, FenceToken: l.FenceToken}
}

func TestLegacySessionLeasesMigrationAndCountActiveByRole(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "legacy.db")
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	t0 := time.Date(2026, 12, 8, 1, 0, 0, 0, time.UTC)
	if _, err := rawDB.Exec(`
		CREATE TABLE session_leases (
			session_key TEXT PRIMARY KEY,
			holder_id   TEXT NOT NULL,
			mode        TEXT NOT NULL CHECK (mode IN ('headless','pty')),
			fence_token INTEGER NOT NULL DEFAULT 1,
			acquired_at TEXT NOT NULL,
			expires_at  TEXT NOT NULL
		);
		INSERT INTO session_leases (session_key, holder_id, mode, fence_token, acquired_at, expires_at)
		VALUES ('legacy-ses', 'old-holder', 'headless', 7, ?, ?);
	`, formatLeaseTime(t0), formatLeaseTime(t0.Add(time.Minute))); err != nil {
		t.Fatalf("seed legacy table: %v", err)
	}
	if err := rawDB.Close(); err != nil {
		t.Fatal(err)
	}

	// OpenDaemonStore must migrate session_leases in-place while preserving existing rows.
	ds, err := OpenDaemonStore(dbPath)
	if err != nil {
		t.Fatalf("OpenDaemonStore upgrade: %v", err)
	}
	defer ds.Close()

	legacy, err := ds.GetSessionLease("legacy-ses")
	if err != nil || legacy.HolderID != "old-holder" || legacy.FenceToken != 7 || legacy.Role != "" {
		t.Fatalf("legacy lease not preserved cleanly: got=%+v err=%v", legacy, err)
	}

	// Orchestrator mode is now accepted.
	leader, err := ds.AcquireSessionLease(LeaderLeaseKey, "orchestrator:a", "orchestrator", time.Minute, t0)
	if err != nil || leader.Mode != "orchestrator" {
		t.Fatalf("acquire orchestrator lease: got=%+v err=%v", leader, err)
	}

	// Acquire role-tagged active leases and one expired lease.
	if _, err := ds.AcquireSessionLeaseWithRole("ses-w1", "h1", "headless", "worker", time.Minute, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := ds.AcquireSessionLeaseWithRole("ses-w2", "h2", "headless", "worker", time.Minute, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := ds.AcquireSessionLeaseWithRole("ses-c1", "h3", "pty", "coordinator", time.Minute, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := ds.AcquireSessionLeaseWithRole("ses-exp", "h4", "headless", "owner", time.Second, t0); err != nil {
		t.Fatal(err)
	}

	// At t0+10s: ses-exp is expired; orchestrator lease is excluded; legacy-ses + 2 workers + 1 coordinator are active.
	counts, err := ds.CountActiveLeasesByRole(t0.Add(10 * time.Second))
	if err != nil {
		t.Fatalf("CountActiveLeasesByRole: %v", err)
	}
	if counts["worker"] != 2 || counts["coordinator"] != 1 || counts[""] != 1 || counts["owner"] != 0 {
		t.Fatalf("unexpected active lease role counts: %+v", counts)
	}
}

func TestSpecBlobsExactPrefixAndAmbiguousLookup(t *testing.T) {
	ds := openTestDaemonStore(t)
	now := time.Date(2026, 12, 8, 1, 0, 0, 0, time.UTC)

	h1 := "abcdef0123456789" + strings.Repeat("1", 48)
	h2 := "abcdef0123456789" + strings.Repeat("2", 48)
	h3 := "9999999999990000" + strings.Repeat("3", 48)

	if err := ds.PutSpecBlob(SpecBlob{Hash: h1, Name: "worker", Raw: []byte("v1"), Source: "file"}, now); err != nil {
		t.Fatalf("PutSpecBlob(h1): %v", err)
	}
	// Idempotent repeat put must succeed.
	if err := ds.PutSpecBlob(SpecBlob{Hash: h1, Name: "worker", Raw: []byte("v1"), Source: "file"}, now); err != nil {
		t.Fatalf("PutSpecBlob repeat: %v", err)
	}
	if err := ds.PutSpecBlob(SpecBlob{Hash: h2, Name: "worker", Raw: []byte("v2"), Source: "file"}, now); err != nil {
		t.Fatalf("PutSpecBlob(h2): %v", err)
	}
	if err := ds.PutSpecBlob(SpecBlob{Hash: h3, Name: "scout", Raw: []byte("v3"), Source: "builtin"}, now); err != nil {
		t.Fatalf("PutSpecBlob(h3): %v", err)
	}

	// Exact 64-hex match.
	got1, err := ds.GetSpecBlobByHash(h1)
	if err != nil || string(got1.Raw) != "v1" || got1.Hash != h1 {
		t.Fatalf("GetSpecBlobByHash(h1): got=%+v err=%v", got1, err)
	}
	// Unambiguous 12-hex prefix match.
	got3, err := ds.GetSpecBlobByHash(h3[:12])
	if err != nil || string(got3.Raw) != "v3" || got3.Hash != h3 {
		t.Fatalf("GetSpecBlobByHash(h3[:12]): got=%+v err=%v", got3, err)
	}
	// Ambiguous 12-hex prefix matching both h1 and h2 MUST return ErrAmbiguousSpecHash.
	if _, err := ds.GetSpecBlobByHash("abcdef012345"); !errors.Is(err, ErrAmbiguousSpecHash) {
		t.Fatalf("expected ErrAmbiguousSpecHash, got %v", err)
	}
	// Longer disambiguating prefix succeeds.
	got2, err := ds.GetSpecBlobByHash(h2[:17])
	if err != nil || got2.Hash != h2 {
		t.Fatalf("GetSpecBlobByHash(h2[:17]): got=%+v err=%v", got2, err)
	}
	// Too short (<12) or missing -> ErrNotFound.
	if _, err := ds.GetSpecBlobByHash("99999999999"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for <12 prefix, got %v", err)
	}
	if _, err := ds.GetSpecBlobByHash("deadbeef0000"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing hash, got %v", err)
	}
}

func TestInboxIdempotencyDebounceBatchQuorumPassiveAndDrain(t *testing.T) {
	ds := openTestDaemonStore(t)
	t0 := time.Date(2026, 12, 8, 2, 0, 0, 0, time.UTC)
	fence := seedLeaderAndAgent(t, ds, "agt-1", t0)

	// 1. Idempotency: duplicate idempotency_key returns existing row without extra timer.
	it1, err := ds.EnqueueInboxAndScheduleWake(EnqueueInboxReq{
		AgentID:        "agt-1",
		SenderID:       "human",
		Mode:           "follow_up",
		Urgency:        "immediate",
		IdempotencyKey: "idem-1",
		Body:           "hello world",
		Debounce:       0,
	}, t0)
	if err != nil {
		t.Fatalf("enqueue idem-1: %v", err)
	}
	it1Dup, err := ds.EnqueueInboxAndScheduleWake(EnqueueInboxReq{
		AgentID:        "agt-1",
		SenderID:       "human",
		Mode:           "follow_up",
		Urgency:        "immediate",
		IdempotencyKey: "idem-1",
		Body:           "different body ignored",
		Debounce:       0,
	}, t0.Add(time.Second))
	if err != nil {
		t.Fatalf("enqueue idem-1 dup: %v", err)
	}
	if it1Dup.ID != it1.ID || it1Dup.Body != "hello world" {
		t.Fatalf("idempotency failed: first=%+v dup=%+v", it1, it1Dup)
	}

	// Claim timer at t0 -> 1 immediate timer due at t0, never double-fired.
	timers, err := ds.ClaimDueTimers(fence, 10, t0)
	if err != nil || len(timers) != 1 || timers[0].Kind != "wake" {
		t.Fatalf("ClaimDueTimers(t0): timers=%+v err=%v", timers, err)
	}
	if again, err := ds.ClaimDueTimers(fence, 10, t0); err != nil || len(again) != 0 {
		t.Fatalf("ClaimDueTimers should not double-fire: got=%+v err=%v", again, err)
	}

	drained, err := ds.DrainAgentInbox(fence, "agt-1", t0)
	if err != nil || len(drained) != 1 || drained[0].ID != it1.ID || drained[0].State != "delivered" {
		t.Fatalf("DrainAgentInbox(t0): got=%+v err=%v", drained, err)
	}

	// 2. Debounce: rapid messages sharing dedupe_key coalesce and slide wake_at + available_at.
	d1, err := ds.EnqueueInboxAndScheduleWake(EnqueueInboxReq{
		AgentID:   "agt-1",
		SenderID:  "webhook",
		Mode:      "follow_up",
		Urgency:   "immediate",
		DedupeKey: "pr-42",
		Body:      "commit 1",
		Debounce:  2 * time.Second,
	}, t0.Add(10*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	d2, err := ds.EnqueueInboxAndScheduleWake(EnqueueInboxReq{
		AgentID:   "agt-1",
		SenderID:  "webhook",
		Mode:      "follow_up",
		Urgency:   "immediate",
		DedupeKey: "pr-42",
		Body:      "commit 2",
		Debounce:  2 * time.Second,
	}, t0.Add(11*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if d2.ID != d1.ID || d2.Body != "commit 2" {
		t.Fatalf("debounce did not coalesce: d1=%+v d2=%+v", d1, d2)
	}
	// At t0+12s (before slid t0+13s), neither timer nor drain should release it.
	if ts, err := ds.ClaimDueTimers(fence, 10, t0.Add(12*time.Second)); err != nil || len(ts) != 0 {
		t.Fatalf("debounce timer fired early at +12s: %+v err=%v", ts, err)
	}
	if items, err := ds.DrainAgentInbox(fence, "agt-1", t0.Add(12*time.Second)); err != nil || len(items) != 0 {
		t.Fatalf("debounce item drained early at +12s: %+v err=%v", items, err)
	}
	// At t0+13s, timer fires and single coalesced item drains.
	if ts, err := ds.ClaimDueTimers(fence, 10, t0.Add(13*time.Second)); err != nil || len(ts) != 1 {
		t.Fatalf("expected slid debounce timer at +13s: %+v err=%v", ts, err)
	}
	if items, err := ds.DrainAgentInbox(fence, "agt-1", t0.Add(13*time.Second)); err != nil || len(items) != 1 || items[0].Body != "commit 2" {
		t.Fatalf("expected coalesced item at +13s: %+v err=%v", items, err)
	}

	// 3. Batch quorum acceleration.
	tBatch := t0.Add(20 * time.Second)
	for i := 1; i <= 2; i++ {
		if _, err := ds.EnqueueInboxAndScheduleWake(EnqueueInboxReq{
			AgentID:     "agt-1",
			Mode:        "report",
			Urgency:     "batch",
			Body:        "report",
			BatchWindow: 30 * time.Second,
			BatchQuorum: 3,
		}, tBatch); err != nil {
			t.Fatal(err)
		}
	}
	if ts, err := ds.ClaimDueTimers(fence, 10, tBatch.Add(5*time.Second)); err != nil || len(ts) != 0 {
		t.Fatalf("batch timer should wait before quorum: %+v err=%v", ts, err)
	}
	// 3rd message hits quorum -> accelerates batch_flush timer to now!
	if _, err := ds.EnqueueInboxAndScheduleWake(EnqueueInboxReq{
		AgentID:     "agt-1",
		Mode:        "report",
		Urgency:     "batch",
		Body:        "report 3",
		BatchWindow: 30 * time.Second,
		BatchQuorum: 3,
	}, tBatch.Add(6*time.Second)); err != nil {
		t.Fatal(err)
	}
	if ts, err := ds.ClaimDueTimers(fence, 10, tBatch.Add(6*time.Second)); err != nil || len(ts) != 1 || ts[0].Kind != "batch_flush" {
		t.Fatalf("expected accelerated batch_flush timer on quorum: %+v err=%v", ts, err)
	}
	if items, err := ds.DrainAgentInbox(fence, "agt-1", tBatch.Add(6*time.Second)); err != nil || len(items) != 3 {
		t.Fatalf("expected 3 batched items drained: len=%d err=%v", len(items), err)
	}

	// 4. Passive urgency enqueues without creating a timer or showing in ListAgentsWithDueWork.
	tPass := t0.Add(25 * time.Second)
	if _, err := ds.EnqueueInboxAndScheduleWake(EnqueueInboxReq{
		AgentID: "agt-1",
		Mode:    "park",
		Urgency: "passive",
		Body:    "fyi note",
	}, tPass); err != nil {
		t.Fatal(err)
	}
	// Renew lease for the 1h future passive check.
	if _, err := ds.RenewSessionLease(LeaderLeaseKey, fence.HolderID, fence.FenceToken, 2*time.Hour, tPass); err != nil {
		t.Fatal(err)
	}
	if ts, err := ds.ClaimDueTimers(fence, 10, tPass.Add(time.Hour)); err != nil || len(ts) != 0 {
		t.Fatalf("passive item should not schedule timer: %+v err=%v", ts, err)
	}
	if due, err := ds.ListAgentsWithDueWork(tPass.Add(time.Hour)); err != nil || len(due) != 0 {
		t.Fatalf("passive item should not trigger ListAgentsWithDueWork: %+v err=%v", due, err)
	}
}

func TestStaleLeaderFenceRejectedAtomicallyAndRollbackPreserved(t *testing.T) {
	ds := openTestDaemonStore(t)
	t0 := time.Date(2026, 12, 8, 3, 0, 0, 0, time.UTC)

	// Leader 1 acquires lease (fence_token = 1).
	l1, err := ds.AcquireSessionLease(LeaderLeaseKey, "orchestrator:old", "orchestrator", 10*time.Second, t0)
	if err != nil {
		t.Fatal(err)
	}
	staleFence := LeaderFence{HolderID: l1.HolderID, FenceToken: l1.FenceToken}

	if err := ds.UpsertManagedAgent(Agent{
		ID:      "agt-fenced",
		Name:    "fenced",
		Kind:    "worker",
		Harness: "yoke-native",
		State:   AgentStateActive,
	}, "", "", t0); err != nil {
		t.Fatal(err)
	}
	if _, err := ds.EnqueueInboxAndScheduleWake(EnqueueInboxReq{
		AgentID: "agt-fenced",
		Mode:    "follow_up",
		Urgency: "immediate",
		Body:    "work",
	}, t0); err != nil {
		t.Fatal(err)
	}

	// Leader 1's lease expires and Leader 2 takes over (fence_token = 2).
	tTakeover := t0.Add(11 * time.Second)
	l2, err := ds.AcquireSessionLease(LeaderLeaseKey, "orchestrator:new", "orchestrator", 30*time.Second, tTakeover)
	if err != nil {
		t.Fatalf("leader 2 takeover: %v", err)
	}
	if l2.FenceToken <= l1.FenceToken {
		t.Fatalf("expected fence token to advance: l1=%d l2=%d", l1.FenceToken, l2.FenceToken)
	}
	newFence := LeaderFence{HolderID: l2.HolderID, FenceToken: l2.FenceToken}

	// Every leader-owned mutation by stale leader 1 MUST fail with ErrLeaseLost!
	if _, err := ds.ClaimDueTimers(staleFence, 10, tTakeover); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("stale ClaimDueTimers err=%v, want ErrLeaseLost", err)
	}
	if _, err := ds.DrainAgentInbox(staleFence, "agt-fenced", tTakeover); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("stale DrainAgentInbox err=%v, want ErrLeaseLost", err)
	}
	if err := ds.ScheduleWakeTimer(staleFence, "agt-fenced", "idle_sleep", "k", "{}", tTakeover.Add(time.Minute), tTakeover); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("stale ScheduleWakeTimer err=%v, want ErrLeaseLost", err)
	}
	if err := ds.CancelAgentTimers(staleFence, "agt-fenced", "", tTakeover); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("stale CancelAgentTimers err=%v, want ErrLeaseLost", err)
	}
	if err := ds.TransitionAgentState(staleFence, "agt-fenced", AgentStateSleeping, "", []OutboxItem{
		{Kind: "blocked_notice", DedupeKey: "stale-1", PayloadJSON: `{"x":1}`},
	}, tTakeover); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("stale TransitionAgentState err=%v, want ErrLeaseLost", err)
	}
	if err := ds.CommitTurnOutcome(staleFence, CommitTurnOutcomeReq{
		AgentID:           "agt-fenced",
		State:             AgentStateIdleWarm,
		IdleWarmUntil:     tTakeover.Add(time.Minute),
		DeltaCostUSD:      1.25,
		ScheduleIdleSleep: true,
		OutboxItems: []OutboxItem{
			{Kind: "parent_report", DedupeKey: "stale-rep", PayloadJSON: `{"ok":true}`},
		},
	}, tTakeover); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("stale CommitTurnOutcome err=%v, want ErrLeaseLost", err)
	}
	if _, err := ds.ClaimPendingOutbox(staleFence, 10, tTakeover); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("stale ClaimPendingOutbox err=%v, want ErrLeaseLost", err)
	}

	// Verify ZERO side effects leaked from the rejected stale writes!
	agt, err := ds.GetAgent("agt-fenced")
	if err != nil {
		t.Fatal(err)
	}
	if agt.State != AgentStateActive || agt.TotalCostUSD != 0 {
		t.Fatalf("stale write mutated agent state: %+v", agt)
	}
	outboxItems, err := ds.ClaimPendingOutbox(newFence, 10, tTakeover)
	if err != nil || len(outboxItems) != 0 {
		t.Fatalf("stale write leaked outbox items: %+v err=%v", outboxItems, err)
	}

	// Atomic rollback check: invalid outbox kind in CommitTurnOutcome must roll back agent update too!
	if err := ds.CommitTurnOutcome(newFence, CommitTurnOutcomeReq{
		AgentID:      "agt-fenced",
		State:        AgentStateIdleWarm,
		DeltaCostUSD: 9.99,
		OutboxItems:  []OutboxItem{{Kind: "bogus_kind", PayloadJSON: `{}`}},
	}, tTakeover); err == nil {
		t.Fatalf("expected error on invalid outbox kind")
	}
	agtAfterFail, _ := ds.GetAgent("agt-fenced")
	if agtAfterFail.State != AgentStateActive || agtAfterFail.TotalCostUSD != 0 {
		t.Fatalf("failed CommitTurnOutcome did not roll back atomically: %+v", agtAfterFail)
	}

	// Valid CommitTurnOutcome under newFence commits agent + task + idle_sleep timer + outbox atomically.
	idleUntil := tTakeover.Add(2 * time.Minute)
	if err := ds.CommitTurnOutcome(newFence, CommitTurnOutcomeReq{
		AgentID:           "agt-fenced",
		State:             AgentStateIdleWarm,
		IdleWarmUntil:     idleUntil,
		DeltaCostUSD:      0.42,
		ScheduleIdleSleep: true,
		Task: &Task{
			ID:          "tsk-fenced-1",
			AgentID:     "agt-fenced",
			Status:      TaskStatusCompleted,
			Outcome:     "completed",
			Report:      "done",
			CompletedAt: formatLeaseTime(tTakeover),
		},
		OutboxItems: []OutboxItem{
			{Kind: "parent_report", DedupeKey: "rep-1", PayloadJSON: `{"report":"done"}`},
			{Kind: "parent_report", DedupeKey: "rep-1", PayloadJSON: `{"report":"dup ignored"}`},
		},
	}, tTakeover); err != nil {
		t.Fatalf("valid CommitTurnOutcome: %v", err)
	}

	agtDone, _ := ds.GetAgent("agt-fenced")
	if agtDone.State != AgentStateIdleWarm || agtDone.TotalCostUSD != 0.42 || agtDone.IdleWarmUntil == "" {
		t.Fatalf("unexpected committed agent: %+v", agtDone)
	}
	tsk, err := ds.GetTask("tsk-fenced-1")
	if err != nil || tsk.Status != TaskStatusCompleted {
		t.Fatalf("unexpected committed task: %+v err=%v", tsk, err)
	}

	// Outbox retry + mark sent + stale leader rejection on MarkOutboxSent/RescheduleOutboxRetry.
	pending, err := ds.ClaimPendingOutbox(newFence, 10, tTakeover)
	if err != nil || len(pending) != 1 {
		t.Fatalf("expected 1 deduped outbox item, got %+v err=%v", pending, err)
	}
	if err := ds.RescheduleOutboxRetry(staleFence, pending[0].ID, tTakeover.Add(5*time.Second), "boom", tTakeover); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("stale RescheduleOutboxRetry err=%v, want ErrLeaseLost", err)
	}
	if err := ds.MarkOutboxSent(staleFence, pending[0].ID, tTakeover); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("stale MarkOutboxSent err=%v, want ErrLeaseLost", err)
	}
	if err := ds.RescheduleOutboxRetry(newFence, pending[0].ID, tTakeover.Add(5*time.Second), "transient", tTakeover); err != nil {
		t.Fatalf("RescheduleOutboxRetry: %v", err)
	}
	if beforeRetry, err := ds.ClaimPendingOutbox(newFence, 10, tTakeover.Add(4*time.Second)); err != nil || len(beforeRetry) != 0 {
		t.Fatalf("outbox item should wait until next_retry_at: %+v err=%v", beforeRetry, err)
	}
	atRetry, err := ds.ClaimPendingOutbox(newFence, 10, tTakeover.Add(5*time.Second))
	if err != nil || len(atRetry) != 1 || atRetry[0].Attempts != 1 || atRetry[0].LastError != "transient" {
		t.Fatalf("expected rescheduled outbox item: %+v err=%v", atRetry, err)
	}
	if err := ds.MarkOutboxSent(newFence, atRetry[0].ID, tTakeover.Add(5*time.Second)); err != nil {
		t.Fatalf("MarkOutboxSent: %v", err)
	}
	if afterSent, err := ds.ClaimPendingOutbox(newFence, 10, tTakeover.Add(10*time.Second)); err != nil || len(afterSent) != 0 {
		t.Fatalf("expected 0 pending after MarkOutboxSent, got %+v err=%v", afterSent, err)
	}
	// Expired leader lease (past 30s TTL) must also be rejected with ErrLeaseLost.
	if _, err := ds.ClaimPendingOutbox(newFence, 10, tTakeover.Add(time.Hour)); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("expected ErrLeaseLost on expired leader lease, got %v", err)
	}
}

func TestSpawnManagedAgentGuardrailsAndStaleFence(t *testing.T) {
	ds := openTestDaemonStore(t)
	t0 := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

	l, err := ds.AcquireSessionLease(LeaderLeaseKey, "orchestrator:n1", "orchestrator", time.Hour, t0)
	if err != nil {
		t.Fatal(err)
	}
	fence := LeaderFence{HolderID: l.HolderID, FenceToken: l.FenceToken}

	rootDet, err := ds.SpawnManagedAgent(fence, SpawnManagedAgentReq{
		Agent: Agent{
			ID: "root-coord", Name: "Root", Kind: "coordinator", Harness: "yoke-native",
			SpecRef: "spec:coordinator@123456789012", SpecPin: "spec:coordinator@" + strings.Repeat("a", 64),
			BudgetUSD: 25.0,
		},
		WorkDir: "/tmp/root", IsolationLevel: "I1", AccessMode: "rw",
		FoundingTask: &Task{ID: "tsk-root", Prompt: "boot"}, InitialPrompt: "start",
	}, t0)
	if err != nil {
		t.Fatalf("spawn root: %v", err)
	}
	if rootDet.Agent.Origin != AgentOriginManaged || rootDet.Agent.SpecPin != "spec:coordinator@"+strings.Repeat("a", 64) || rootDet.Agent.FoundingTaskID != "tsk-root" {
		t.Fatalf("unexpected root detail: %+v", rootDet.Agent)
	}

	// 1. Stale LeaderFence MUST fail with ErrLeaseLost without inserting child or carving parent budget.
	stale := LeaderFence{HolderID: l.HolderID, FenceToken: l.FenceToken + 99}
	if _, err := ds.SpawnManagedAgent(stale, SpawnManagedAgentReq{
		Agent:      Agent{ID: "ghost-child", BudgetUSD: 5.0},
		ParentID:   "root-coord",
		Guardrails: SpawnGuardrailLimits{ParentMaySpawn: true, CarveFromParent: true},
	}, t0); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("stale fence spawn err=%v, want ErrLeaseLost", err)
	}
	if _, err := ds.GetAgent("ghost-child"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("stale fence should not insert child, got err=%v", err)
	}
	if rootAfter, _ := ds.GetAgent("root-coord"); rootAfter.AllocatedChildBudgetUSD != 0 {
		t.Fatalf("stale fence should not carve budget, allocated=%v", rootAfter.AllocatedChildBudgetUSD)
	}

	// 2. may_spawn=false -> ErrSpawnForbidden.
	if _, err := ds.SpawnManagedAgent(fence, SpawnManagedAgentReq{
		Agent:      Agent{ID: "forbidden-child", BudgetUSD: 1.0},
		ParentID:   "root-coord",
		Guardrails: SpawnGuardrailLimits{ParentMaySpawn: false, CarveFromParent: true},
	}, t0); !errors.Is(err, ErrSpawnForbidden) {
		t.Fatalf("may_spawn=false err=%v, want ErrSpawnForbidden", err)
	}

	// 3. Depth hard ceiling <= 4 (even if caller passes MaxDepth=99!).
	parentID := "root-coord"
	for d := 1; d <= 4; d++ {
		cid := fmt.Sprintf("depth-%d", d)
		det, err := ds.SpawnManagedAgent(fence, SpawnManagedAgentReq{
			Agent:      Agent{ID: cid, BudgetUSD: 20.0 - float64(d*2)},
			ParentID:   parentID,
			Guardrails: SpawnGuardrailLimits{ParentMaySpawn: true, MaxDepth: 99, MaxSpawnsPerMin: 100, CarveFromParent: true},
		}, t0)
		if err != nil {
			t.Fatalf("spawn depth %d: %v", d, err)
		}
		if det.Agent.Depth != d {
			t.Fatalf("depth=%d want %d", det.Agent.Depth, d)
		}
		parentID = cid
	}
	if _, err := ds.SpawnManagedAgent(fence, SpawnManagedAgentReq{
		Agent:      Agent{ID: "depth-5", BudgetUSD: 1.0},
		ParentID:   "depth-4",
		Guardrails: SpawnGuardrailLimits{ParentMaySpawn: true, MaxDepth: 99, MaxSpawnsPerMin: 100, CarveFromParent: true},
	}, t0); !errors.Is(err, ErrMaxDepthExceeded) {
		t.Fatalf("depth 5 err=%v, want ErrMaxDepthExceeded", err)
	}

	// 4. Fanout active & total limits.
	if _, err := ds.SpawnManagedAgent(fence, SpawnManagedAgentReq{Agent: Agent{ID: "fan-parent", BudgetUSD: 100}}, t0); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 2; i++ {
		if _, err := ds.SpawnManagedAgent(fence, SpawnManagedAgentReq{
			Agent:      Agent{ID: fmt.Sprintf("fc-%d", i), BudgetUSD: 1},
			ParentID:   "fan-parent",
			Guardrails: SpawnGuardrailLimits{ParentMaySpawn: true, MaxFanoutActive: 2, MaxFanoutTotal: 3, MaxSpawnsPerMin: 100, CarveFromParent: true},
		}, t0); err != nil {
			t.Fatalf("fanout child %d: %v", i, err)
		}
	}
	if _, err := ds.SpawnManagedAgent(fence, SpawnManagedAgentReq{
		Agent:      Agent{ID: "fc-3-blocked", BudgetUSD: 1},
		ParentID:   "fan-parent",
		Guardrails: SpawnGuardrailLimits{ParentMaySpawn: true, MaxFanoutActive: 2, MaxFanoutTotal: 3, MaxSpawnsPerMin: 100, CarveFromParent: true},
	}, t0); !errors.Is(err, ErrFanoutExceeded) {
		t.Fatalf("active fanout err=%v, want ErrFanoutExceeded", err)
	}
	if _, err := ds.RetireAgent("fc-1", RetireRejectIfActive, t0); err != nil {
		t.Fatal(err)
	}
	// Retiring fc-1 frees an active slot so total=3 succeeds, then total=4 hits MaxFanoutTotal=3.
	if _, err := ds.SpawnManagedAgent(fence, SpawnManagedAgentReq{
		Agent:      Agent{ID: "fc-3-ok", BudgetUSD: 1},
		ParentID:   "fan-parent",
		Guardrails: SpawnGuardrailLimits{ParentMaySpawn: true, MaxFanoutActive: 2, MaxFanoutTotal: 3, MaxSpawnsPerMin: 100, CarveFromParent: true},
	}, t0); err != nil {
		t.Fatalf("fc-3-ok after retire: %v", err)
	}
	if _, err := ds.RetireAgent("fc-2", RetireRejectIfActive, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := ds.SpawnManagedAgent(fence, SpawnManagedAgentReq{
		Agent:      Agent{ID: "fc-4-total-blocked", BudgetUSD: 1},
		ParentID:   "fan-parent",
		Guardrails: SpawnGuardrailLimits{ParentMaySpawn: true, MaxFanoutActive: 2, MaxFanoutTotal: 3, MaxSpawnsPerMin: 100, CarveFromParent: true},
	}, t0); !errors.Is(err, ErrFanoutExceeded) {
		t.Fatalf("total fanout err=%v, want ErrFanoutExceeded", err)
	}

	// 5. Carved sub-budget & global daily USD breaker.
	if _, err := ds.SpawnManagedAgent(fence, SpawnManagedAgentReq{Agent: Agent{ID: "bud-parent", BudgetUSD: 10.0}}, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := ds.SpawnManagedAgent(fence, SpawnManagedAgentReq{
		Agent:      Agent{ID: "bud-c1", BudgetUSD: 6.0},
		ParentID:   "bud-parent",
		Guardrails: SpawnGuardrailLimits{ParentMaySpawn: true, MaxSpawnsPerMin: 100, CarveFromParent: true},
	}, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := ds.SpawnManagedAgent(fence, SpawnManagedAgentReq{
		Agent:      Agent{ID: "bud-c2-over", BudgetUSD: 5.0},
		ParentID:   "bud-parent",
		Guardrails: SpawnGuardrailLimits{ParentMaySpawn: true, MaxSpawnsPerMin: 100, CarveFromParent: true},
	}, t0); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("carved budget err=%v, want ErrBudgetExceeded", err)
	}
	if err := ds.RecordUsage(UsageRecord{
		Day: t0.UTC().Format("2006-01-02"), Timestamp: formatLeaseTime(t0), SessionID: "bud-parent", Kind: KindWorker, Model: "m", CostUSD: 18.0,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := ds.SpawnManagedAgent(fence, SpawnManagedAgentReq{
		Agent:      Agent{ID: "bud-daily-over", BudgetUSD: 3.0},
		ParentID:   "bud-parent",
		Guardrails: SpawnGuardrailLimits{ParentMaySpawn: true, MaxSpawnsPerMin: 100, CarveFromParent: true, DailyBudgetUSD: 20.0},
	}, t0); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("daily budget err=%v, want ErrBudgetExceeded", err)
	}

	// 6. Per-subtree 60s spawn_events rate limit.
	if _, err := ds.SpawnManagedAgent(fence, SpawnManagedAgentReq{Agent: Agent{ID: "rate-root", BudgetUSD: 50}}, t0); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 3; i++ {
		if _, err := ds.SpawnManagedAgent(fence, SpawnManagedAgentReq{
			Agent:      Agent{ID: fmt.Sprintf("rc-%d", i), BudgetUSD: 1},
			ParentID:   "rate-root",
			Guardrails: SpawnGuardrailLimits{ParentMaySpawn: true, MaxSpawnsPerMin: 3, CarveFromParent: true},
		}, t0); err != nil {
			t.Fatalf("rate child %d: %v", i, err)
		}
	}
	if _, err := ds.SpawnManagedAgent(fence, SpawnManagedAgentReq{
		Agent:      Agent{ID: "rc-4-limited", BudgetUSD: 1},
		ParentID:   "rate-root",
		Guardrails: SpawnGuardrailLimits{ParentMaySpawn: true, MaxSpawnsPerMin: 3, CarveFromParent: true},
	}, t0.Add(30*time.Second)); !errors.Is(err, ErrSpawnRateLimited) {
		t.Fatalf("rate limit err=%v, want ErrSpawnRateLimited", err)
	}
	// After 61s window slides past t0, spawn succeeds again.
	if _, err := ds.SpawnManagedAgent(fence, SpawnManagedAgentReq{
		Agent:      Agent{ID: "rc-4-ok", BudgetUSD: 1},
		ParentID:   "rate-root",
		Guardrails: SpawnGuardrailLimits{ParentMaySpawn: true, MaxSpawnsPerMin: 3, CarveFromParent: true},
	}, t0.Add(61*time.Second)); err != nil {
		t.Fatalf("rate limit after window err=%v", err)
	}
}

func TestSpawnManagedAgentConcurrentGuardrails(t *testing.T) {
	ds := openTestDaemonStore(t)
	t0 := time.Date(2026, 12, 8, 12, 30, 0, 0, time.UTC)
	l, err := ds.AcquireSessionLease(LeaderLeaseKey, "orchestrator:conc", "orchestrator", time.Hour, t0)
	if err != nil {
		t.Fatal(err)
	}
	fence := LeaderFence{HolderID: l.HolderID, FenceToken: l.FenceToken}
	if _, err := ds.SpawnManagedAgent(fence, SpawnManagedAgentReq{Agent: Agent{ID: "conc-root", BudgetUSD: 10.0}}, t0); err != nil {
		t.Fatal(err)
	}

	const N = 12
	var okCnt, budErr, rateErr atomic.Int32
	var wg sync.WaitGroup
	wg.Add(N)
	for i := 0; i < N; i++ {
		go func(idx int) {
			defer wg.Done()
			_, serr := ds.SpawnManagedAgent(fence, SpawnManagedAgentReq{
				Agent:      Agent{ID: fmt.Sprintf("conc-c-%d", idx), BudgetUSD: 3.0},
				ParentID:   "conc-root",
				Guardrails: SpawnGuardrailLimits{ParentMaySpawn: true, MaxFanoutActive: 10, MaxFanoutTotal: 30, MaxSpawnsPerMin: 4, CarveFromParent: true},
			}, t0)
			switch {
			case serr == nil:
				okCnt.Add(1)
			case errors.Is(serr, ErrBudgetExceeded):
				budErr.Add(1)
			case errors.Is(serr, ErrSpawnRateLimited):
				rateErr.Add(1)
			default:
				t.Errorf("unexpected error: %v", serr)
			}
		}(i)
	}
	wg.Wait()

	// Parent budget is $10 and each child requests $3 -> strictly 3 can ever succeed ($9 carved <= $10).
	if okCnt.Load() != 3 {
		t.Fatalf("expected strictly 3 concurrent spawns to succeed, got ok=%d budErr=%d rateErr=%d", okCnt.Load(), budErr.Load(), rateErr.Load())
	}
	parent, _ := ds.GetAgent("conc-root")
	if math.Abs(parent.AllocatedChildBudgetUSD-9.0) > 1e-6 {
		t.Fatalf("expected parent allocated_child_budget_usd=9.0, got %v", parent.AllocatedChildBudgetUSD)
	}
}

func TestRetireAgentAtomicUnspentCarvedBudgetReturn(t *testing.T) {
	ds := openTestDaemonStore(t)
	t0 := time.Date(2026, 12, 8, 13, 0, 0, 0, time.UTC)
	l, err := ds.AcquireSessionLease(LeaderLeaseKey, "orchestrator:ret", "orchestrator", time.Hour, t0)
	if err != nil {
		t.Fatal(err)
	}
	fence := LeaderFence{HolderID: l.HolderID, FenceToken: l.FenceToken}
	limits := SpawnGuardrailLimits{ParentMaySpawn: true, MaxSpawnsPerMin: 50, CarveFromParent: true}

	// 1. Direct child spends $3.25 of $10 carved -> retire returns $6.75; double-retire is idempotent.
	if _, err := ds.SpawnManagedAgent(fence, SpawnManagedAgentReq{Agent: Agent{ID: "p1", BudgetUSD: 30.0}}, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := ds.SpawnManagedAgent(fence, SpawnManagedAgentReq{Agent: Agent{ID: "c1", BudgetUSD: 10.0}, ParentID: "p1", Guardrails: limits}, t0); err != nil {
		t.Fatal(err)
	}
	if err := ds.CommitTurnOutcome(fence, CommitTurnOutcomeReq{AgentID: "c1", State: AgentStateIdleWarm, DeltaCostUSD: 3.25}, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := ds.RecordAgentBlocked(fence, RecordBlockedReq{
		AgentID: "c1", AdapterRequestID: "req-ret", Kind: "approval", Summary: "pending", MintApproval: true, BlockedTimeoutAt: t0.Add(time.Minute),
	}, t0); err != nil {
		t.Fatal(err)
	}

	if _, err := ds.RetireAgent("c1", RetireRejectIfActive, t0.Add(time.Second)); err != nil {
		t.Fatalf("retire c1: %v", err)
	}
	p1After, _ := ds.GetAgent("p1")
	if math.Abs(p1After.AllocatedChildBudgetUSD-3.25) > 1e-6 {
		t.Fatalf("expected p1 allocated=3.25 after returning $6.75 unspent, got %v", p1After.AllocatedChildBudgetUSD)
	}
	// Open approvals and blocked state must be cleared on retire.
	if open, _ := ds.HasOpenApprovals("c1", t0.Add(2*time.Second)); open {
		t.Fatal("expected retired agent approvals to be closed")
	}
	// Double-retire must NOT double-return budget.
	if _, err := ds.RetireAgent("c1", RetireRejectIfActive, t0.Add(2*time.Second)); err != nil {
		t.Fatalf("double retire c1: %v", err)
	}
	p1After2, _ := ds.GetAgent("p1")
	if math.Abs(p1After2.AllocatedChildBudgetUSD-3.25) > 1e-6 {
		t.Fatalf("double retire altered allocated budget: got %v want 3.25", p1After2.AllocatedChildBudgetUSD)
	}

	// 2. RetireCascade bottom-up: GP($100) -> P($40, spent $5) -> C($20, spent $7).
	// Total subtree spend = $12 -> GP allocated must become $12.0!
	if _, err := ds.SpawnManagedAgent(fence, SpawnManagedAgentReq{Agent: Agent{ID: "gp-cas", BudgetUSD: 100.0}}, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := ds.SpawnManagedAgent(fence, SpawnManagedAgentReq{Agent: Agent{ID: "p-cas", BudgetUSD: 40.0}, ParentID: "gp-cas", Guardrails: limits}, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := ds.SpawnManagedAgent(fence, SpawnManagedAgentReq{Agent: Agent{ID: "c-cas", BudgetUSD: 20.0}, ParentID: "p-cas", Guardrails: limits}, t0); err != nil {
		t.Fatal(err)
	}
	_ = ds.CommitTurnOutcome(fence, CommitTurnOutcomeReq{AgentID: "p-cas", State: AgentStateIdleWarm, DeltaCostUSD: 5.0}, t0)
	_ = ds.CommitTurnOutcome(fence, CommitTurnOutcomeReq{AgentID: "c-cas", State: AgentStateIdleWarm, DeltaCostUSD: 7.0}, t0)

	if _, err := ds.RetireAgent("p-cas", RetireCascade, t0.Add(time.Second)); err != nil {
		t.Fatalf("cascade retire: %v", err)
	}
	gpCas, _ := ds.GetAgent("gp-cas")
	if math.Abs(gpCas.AllocatedChildBudgetUSD-12.0) > 1e-6 {
		t.Fatalf("cascade bottom-up budget conservation mismatch: gp allocated=%v want 12.0", gpCas.AllocatedChildBudgetUSD)
	}

	// 3. RetireReparentGrandparent: GP($100) -> P($40, spent $5) -> C($20, spent $7, later spends $3 more).
	if _, err := ds.SpawnManagedAgent(fence, SpawnManagedAgentReq{Agent: Agent{ID: "gp-rep", BudgetUSD: 100.0}}, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := ds.SpawnManagedAgent(fence, SpawnManagedAgentReq{Agent: Agent{ID: "p-rep", BudgetUSD: 40.0}, ParentID: "gp-rep", Guardrails: limits}, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := ds.SpawnManagedAgent(fence, SpawnManagedAgentReq{Agent: Agent{ID: "c-rep", BudgetUSD: 20.0}, ParentID: "p-rep", Guardrails: limits}, t0); err != nil {
		t.Fatal(err)
	}
	_ = ds.CommitTurnOutcome(fence, CommitTurnOutcomeReq{AgentID: "p-rep", State: AgentStateIdleWarm, DeltaCostUSD: 5.0}, t0)
	_ = ds.CommitTurnOutcome(fence, CommitTurnOutcomeReq{AgentID: "c-rep", State: AgentStateIdleWarm, DeltaCostUSD: 7.0}, t0)

	if _, err := ds.RetireAgent("p-rep", RetireReparentGrandparent, t0.Add(time.Second)); err != nil {
		t.Fatalf("reparent retire p-rep: %v", err)
	}
	gpRep1, _ := ds.GetAgent("gp-rep")
	if math.Abs(gpRep1.AllocatedChildBudgetUSD-25.0) > 1e-6 {
		t.Fatalf("after reparent retire p-rep: gp allocated=%v want 25.0", gpRep1.AllocatedChildBudgetUSD)
	}
	// C spends $3 more (total $10) and retires -> returns $10 unspent to GP -> GP allocated = $15 ($5+$10)!
	_ = ds.CommitTurnOutcome(fence, CommitTurnOutcomeReq{AgentID: "c-rep", State: AgentStateIdleWarm, DeltaCostUSD: 3.0}, t0.Add(2*time.Second))
	if _, err := ds.RetireAgent("c-rep", RetireRejectIfActive, t0.Add(3*time.Second)); err != nil {
		t.Fatalf("retire reparented c-rep: %v", err)
	}
	gpRep2, _ := ds.GetAgent("gp-rep")
	if math.Abs(gpRep2.AllocatedChildBudgetUSD-15.0) > 1e-6 {
		t.Fatalf("after retiring reparented child: gp allocated=%v want 15.0", gpRep2.AllocatedChildBudgetUSD)
	}
}

func TestApprovalsFencedBlockedSingleUseAndCancelTask(t *testing.T) {
	ds := openTestDaemonStore(t)
	t0 := time.Date(2026, 12, 8, 14, 0, 0, 0, time.UTC)
	fence := seedLeaderAndAgent(t, ds, "agt-app", t0)
	_ = ds.UpsertManagedAgent(Agent{ID: "agt-par", Name: "par", Kind: "owner", State: AgentStateIdleWarm}, "", "", t0)

	// 1. Stale fence MUST be rejected with ErrLeaseLost.
	stale := LeaderFence{HolderID: fence.HolderID, FenceToken: fence.FenceToken + 5}
	if _, err := ds.RecordAgentBlocked(stale, RecordBlockedReq{
		AgentID: "agt-app", AdapterRequestID: "perm-1", Kind: "approval", Summary: "run bash", MintApproval: true,
	}, t0); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("stale RecordAgentBlocked err=%v, want ErrLeaseLost", err)
	}

	// 2. Valid fence mints nonce bound to (agent_id, adapter_request_id, fence_token) + parent inbox + outbox in ONE tx.
	app, err := ds.RecordAgentBlocked(fence, RecordBlockedReq{
		AgentID: "agt-app", SessionID: "ses-1", AdapterRequestID: "perm-1", Kind: "approval",
		Summary: "allow rm", TurnSeq: 3, ApprovalTTL: 10 * time.Minute, MintApproval: true,
		BlockedTimeoutAt: t0.Add(5 * time.Minute),
		ParentInboxReq:   &EnqueueInboxReq{AgentID: "agt-par", SenderID: "agt-app", Mode: "follow_up", Urgency: "immediate", Body: "fyi"},
		OutboxItems:      []OutboxItem{{Kind: "blocked_notice", DedupeKey: "bn-1", PayloadJSON: `{"kind":"approval"}`}},
	}, t0)
	if err != nil {
		t.Fatalf("RecordAgentBlocked: %v", err)
	}
	if len(app.Nonce) != 64 || app.FenceToken != fence.FenceToken || app.AdapterRequestID != "perm-1" {
		t.Fatalf("unexpected minted approval: %+v", app)
	}
	agt, _ := ds.GetAgent("agt-app")
	if !agt.Blocked || agt.BlockedKind != "approval" {
		t.Fatalf("expected agent blocked=true, got %+v", agt)
	}

	// 3. Concurrent single-use ResolveApproval: strictly 1 succeeds, rest get ErrApprovalConsumed.
	const workers = 10
	var wins, consumed atomic.Int32
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func(idx int) {
			defer wg.Done()
			_, rerr := ds.ResolveApproval(app.Nonce, "allow", fmt.Sprintf("user-%d", idx), t0.Add(time.Minute))
			switch {
			case rerr == nil:
				wins.Add(1)
			case errors.Is(rerr, ErrApprovalConsumed):
				consumed.Add(1)
			default:
				t.Errorf("unexpected resolve err: %v", rerr)
			}
		}(i)
	}
	wg.Wait()
	if wins.Load() != 1 || consumed.Load() != workers-1 {
		t.Fatalf("single-use violated: wins=%d consumed=%d", wins.Load(), consumed.Load())
	}
	agtAfter, _ := ds.GetAgent("agt-app")
	if agtAfter.Blocked {
		t.Fatal("expected agents.blocked cleared after resolving last open approval")
	}
	// blocked_timeout timer must have been canceled.
	if _, err := ds.RenewSessionLease(LeaderLeaseKey, fence.HolderID, fence.FenceToken, time.Hour, t0); err != nil {
		t.Fatal(err)
	}
	if due, err := ds.ClaimDueTimers(fence, 10, t0.Add(6*time.Minute)); err != nil {
		t.Fatal(err)
	} else {
		for _, tm := range due {
			if tm.Kind == "blocked_timeout" {
				t.Fatalf("expected blocked_timeout timer canceled on resolve, got %+v", tm)
			}
		}
	}

	// 4. Expired nonce -> ErrApprovalExpired; unknown nonce -> ErrApprovalNotFound.
	expApp, err := ds.RecordAgentBlocked(fence, RecordBlockedReq{
		AgentID: "agt-app", AdapterRequestID: "perm-exp", Kind: "approval", Summary: "exp", ApprovalTTL: time.Minute, MintApproval: true,
	}, t0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ds.ResolveApproval(expApp.Nonce, "allow", "human", t0.Add(2*time.Minute)); !errors.Is(err, ErrApprovalExpired) {
		t.Fatalf("expired approval err=%v, want ErrApprovalExpired", err)
	}
	if _, err := ds.ResolveApproval("nonexistent-nonce", "allow", "human", t0); !errors.Is(err, ErrApprovalNotFound) {
		t.Fatalf("unknown approval err=%v, want ErrApprovalNotFound", err)
	}

	// 5. ListApprovals openOnly vs all.
	openList, err := ds.ListApprovals("agt-app", true, 10)
	if err != nil || len(openList) != 1 || openList[0].Nonce != expApp.Nonce {
		t.Fatalf("ListApprovals(openOnly): got=%+v err=%v", openList, err)
	}
	allList, err := ds.ListApprovals("agt-app", false, 10)
	if err != nil || len(allList) != 2 {
		t.Fatalf("ListApprovals(all): got=%+v err=%v", allList, err)
	}

	// 6. CancelTask.
	if err := ds.UpsertTask(Task{ID: "tsk-q", AgentID: "agt-app", Status: TaskStatusQueued, Prompt: "work"}); err != nil {
		t.Fatal(err)
	}
	canceled, err := ds.CancelTask("tsk-q", t0)
	if err != nil || canceled.Status != TaskStatusCanceled || canceled.Outcome != "canceled" {
		t.Fatalf("CancelTask: got=%+v err=%v", canceled, err)
	}
	// Idempotent repeat cancel succeeds.
	if again, err := ds.CancelTask("tsk-q", t0); err != nil || again.Status != TaskStatusCanceled {
		t.Fatalf("idempotent CancelTask: got=%+v err=%v", again, err)
	}
	// Completed task cannot be canceled -> ErrConflict.
	if err := ds.UpsertTask(Task{ID: "tsk-done", AgentID: "agt-app", Status: TaskStatusCompleted, Prompt: "done"}); err != nil {
		t.Fatal(err)
	}
	if _, err := ds.CancelTask("tsk-done", t0); !errors.Is(err, ErrConflict) {
		t.Fatalf("CancelTask(completed) err=%v, want ErrConflict", err)
	}
}

func TestResolveApprovalWithMetaAndListActiveProcessPIDs(t *testing.T) {
	ds := openTestDaemonStore(t)
	t0 := time.Date(2026, 12, 8, 15, 0, 0, 0, time.UTC)
	fence := seedLeaderAndAgent(t, ds, "agt-meta", t0)

	app, err := ds.RecordAgentBlocked(fence, RecordBlockedReq{
		AgentID: "agt-meta", AdapterRequestID: "req-meta", Kind: "approval", Summary: "audit check", MintApproval: true,
	}, t0)
	if err != nil {
		t.Fatal(err)
	}
	if app.ApproverUID != -1 {
		t.Fatalf("unresolved approval ApproverUID=%d, want -1", app.ApproverUID)
	}

	resolved, err := ds.ResolveApprovalWithMeta(app.Nonce, "allow", ApprovalResolutionMeta{
		ApproverID: "unix:uid=0:pid=4242:surface=cli",
		Transport:  "unix",
		PeerUID:    0,
		PeerPID:    4242,
		Surface:    "cli",
	}, t0.Add(time.Second))
	if err != nil {
		t.Fatalf("ResolveApprovalWithMeta: %v", err)
	}
	got, err := ds.GetApproval(app.Nonce)
	if err != nil {
		t.Fatal(err)
	}
	if got.ApproverID != resolved.ApproverID || got.ApproverTransport != "unix" ||
		got.ApproverUID != 0 || got.ApproverPID != 4242 || got.ApproverSurface != "cli" {
		t.Fatalf("unexpected persisted provenance: %+v", got)
	}

	// Register external agents on local & remote hosts and verify ListActiveProcessPIDs filtering.
	if _, err := ds.RegisterExternalAgent(RegisterExternalAgentReq{
		Name: "ext-local", Harness: "claude-code", NativeSessionID: "ns-local", Host: "host-a", PID: 5555, Cwd: "/tmp",
	}, t0); err != nil {
		t.Fatal(err)
	}
	retDet, err := ds.RegisterExternalAgent(RegisterExternalAgentReq{
		Name: "ext-retired", Harness: "claude-code", NativeSessionID: "ns-ret", Host: "host-a", PID: 6666, Cwd: "/tmp",
	}, t0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ds.RetireAgent(retDet.Agent.ID, RetireRejectIfActive, t0.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := ds.RegisterExternalAgent(RegisterExternalAgentReq{
		Name: "ext-remote", Harness: "claude-code", NativeSessionID: "ns-rem", Host: "host-b", PID: 7777, Cwd: "/tmp",
	}, t0); err != nil {
		t.Fatal(err)
	}

	pids, err := ds.ListActiveProcessPIDs("host-a")
	if err != nil {
		t.Fatalf("ListActiveProcessPIDs: %v", err)
	}
	if _, ok := pids[5555]; !ok {
		t.Fatalf("expected active local PID 5555 in %v", pids)
	}
	if _, ok := pids[6666]; ok {
		t.Fatalf("retired agent PID 6666 must not appear in %v", pids)
	}
	if _, ok := pids[7777]; ok {
		t.Fatalf("remote host PID 7777 must not appear for host-a in %v", pids)
	}
}

func TestAgentSessionsTokensAndFencedIdempotentRollover(t *testing.T) {
	ds := openTestDaemonStore(t)
	t0 := time.Date(2026, 12, 8, 16, 0, 0, 0, time.UTC)
	lease, err := ds.AcquireSessionLease(LeaderLeaseKey, "orch-roll", "orchestrator", time.Hour, t0)
	if err != nil {
		t.Fatal(err)
	}
	fence := LeaderFence{HolderID: lease.HolderID, FenceToken: lease.FenceToken}
	staleFence := LeaderFence{HolderID: lease.HolderID, FenceToken: lease.FenceToken + 1}

	specPin := "spec:worker@0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	det, err := ds.SpawnManagedAgent(fence, SpawnManagedAgentReq{
		Agent: Agent{
			ID: "agt-roll-1", Name: "roll-worker", Kind: "worker",
			SpecRef: "worker", SpecPin: specPin, Harness: "claude-code", BudgetUSD: 5.0,
		},
	}, t0)
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	if det.Agent.ActiveSessionID == "" {
		t.Fatal("expected SpawnManagedAgent to mint initial ActiveSessionID")
	}
	sess1, found, err := ds.GetActiveAgentSession("agt-roll-1")
	if err != nil || !found || sess1.ID != det.Agent.ActiveSessionID || sess1.Status != "active" || sess1.SpecPin != specPin || sess1.RecordedTokens != 0 {
		t.Fatalf("initial active session mismatch: found=%v err=%v sess=%+v", found, err, sess1)
	}

	// Update native_session_id under valid fence; reject stale fence.
	if err := ds.UpdateSessionNativeRef(staleFence, sess1.ID, "nat-stale", t0); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("stale UpdateSessionNativeRef err=%v, want ErrLeaseLost", err)
	}
	if err := ds.UpdateSessionNativeRef(fence, sess1.ID, "nat-cc-1", t0.Add(time.Second)); err != nil {
		t.Fatalf("UpdateSessionNativeRef: %v", err)
	}

	// Accumulate YOKE-recorded tokens atomically via CommitTurnOutcome.
	if err := ds.CommitTurnOutcome(fence, CommitTurnOutcomeReq{
		AgentID: "agt-roll-1", State: AgentStateIdleWarm, DeltaCostUSD: 0.10, DeltaTokens: 120_000,
	}, t0.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := ds.CommitTurnOutcome(fence, CommitTurnOutcomeReq{
		AgentID: "agt-roll-1", State: AgentStateIdleWarm, DeltaCostUSD: 0.15, DeltaTokens: 90_000,
	}, t0.Add(3*time.Second)); err != nil {
		t.Fatal(err)
	}
	sess1After, found, err := ds.GetActiveAgentSession("agt-roll-1")
	if err != nil || !found || sess1After.RecordedTokens != 210_000 || sess1After.NativeSessionID != "nat-cc-1" {
		t.Fatalf("expected 210000 recorded tokens + nat-cc-1, got found=%v err=%v sess=%+v", found, err, sess1After)
	}

	// RequestAgentRollover is strictly lazy: sets pending fields without closing or creating sessions.
	if _, err := ds.RequestAgentRollover("agt-roll-1", "invalid-mode", "", "bad", t0); err == nil {
		t.Fatal("expected invalid rollover mode error")
	}
	flagged, err := ds.RequestAgentRollover("agt-roll-1", "rollover:summary", "opencode", "token_threshold", t0.Add(4*time.Second))
	if err != nil {
		t.Fatalf("RequestAgentRollover: %v", err)
	}
	if flagged.PendingRolloverMode != "rollover:summary" || flagged.PendingRolloverHarness != "opencode" || flagged.PendingRolloverReason != "token_threshold" {
		t.Fatalf("unexpected pending rollover fields: %+v", flagged)
	}
	sessionsBefore, err := ds.ListAgentSessions("agt-roll-1", 10)
	if err != nil || len(sessionsBefore) != 1 || sessionsBefore[0].Status != "active" {
		t.Fatalf("lazy RequestAgentRollover MUST NOT mutate sessions: got=%+v err=%v", sessionsBefore, err)
	}

	// Stale fence MUST be rejected on CommitAgentRollover with ErrLeaseLost.
	if _, err := ds.CommitAgentRollover(staleFence, CommitRolloverReq{
		AgentID: "agt-roll-1", OldSessionID: sess1.ID, NewSessionID: "ses-new-stale",
		TargetHarness: "opencode", Summary: "stale", SummaryCostUSD: 0.05,
	}, t0.Add(5*time.Second)); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("stale CommitAgentRollover err=%v, want ErrLeaseLost", err)
	}

	// CommitAgentRollover under valid fence: closes old session ('rolled_over', never deleted),
	// creates 1 new active session under same Agent & SpecPin, charges cost + usage_ledger, clears pending_*.
	rollNow := t0.Add(6 * time.Second)
	sess2, err := ds.CommitAgentRollover(fence, CommitRolloverReq{
		AgentID: "agt-roll-1", OldSessionID: sess1.ID, NewSessionID: "ses-roll-2",
		TargetHarness: "opencode", Summary: "concise cold summary",
		SummaryModel: "gemini-3.8-flash", SummaryInputTokens: 2000, SummaryOutputTokens: 300, SummaryCostUSD: 0.04,
	}, rollNow)
	if err != nil {
		t.Fatalf("CommitAgentRollover: %v", err)
	}
	if sess2.ID != "ses-roll-2" || sess2.Status != "active" || sess2.Harness != "opencode" ||
		sess2.SpecPin != specPin || sess2.ParentSessionID != sess1.ID || sess2.RecordedTokens != 0 {
		t.Fatalf("unexpected committed session: %+v", sess2)
	}

	// Calling CommitAgentRollover a SECOND time with the same OldSessionID MUST be strictly idempotent:
	// returns existing child session, does NOT close sess2, does NOT create a 3rd session, does NOT double-charge!
	sess2Dup, err := ds.CommitAgentRollover(fence, CommitRolloverReq{
		AgentID: "agt-roll-1", OldSessionID: sess1.ID, NewSessionID: "ses-roll-dup-3",
		TargetHarness: "opencode", Summary: "duplicate attempt",
		SummaryModel: "gemini-3.8-flash", SummaryInputTokens: 2000, SummaryOutputTokens: 300, SummaryCostUSD: 0.04,
	}, rollNow.Add(time.Second))
	if err != nil {
		t.Fatalf("duplicate CommitAgentRollover: %v", err)
	}
	if sess2Dup.ID != sess2.ID || sess2Dup.RolloverSummary != "concise cold summary" {
		t.Fatalf("idempotent CommitAgentRollover returned wrong session: got=%+v want=%+v", sess2Dup, sess2)
	}

	// Verify strictly 2 sessions exist: old is 'rolled_over' with ended_at set, new is 'active'.
	allSess, err := ds.ListAgentSessions("agt-roll-1", 10)
	if err != nil || len(allSess) != 2 {
		t.Fatalf("expected strictly 2 sessions (never deleted, never duplicated), got=%+v err=%v", allSess, err)
	}
	var sawOld, sawNew bool
	for _, s := range allSess {
		if s.ID == sess1.ID {
			sawOld = true
			if s.Status != "rolled_over" || s.EndedAt == "" || s.RecordedTokens != 210_000 {
				t.Fatalf("old session not properly rolled_over: %+v", s)
			}
		}
		if s.ID == sess2.ID {
			sawNew = true
			if s.Status != "active" || s.EndedAt != "" || s.SpecPin != specPin {
				t.Fatalf("new session state mismatch: %+v", s)
			}
		}
	}
	if !sawOld || !sawNew {
		t.Fatalf("expected both old and new sessions preserved, got %+v", allSess)
	}

	// Verify agent cost charged ONCE (0.10 + 0.15 + 0.04 = 0.29) and pending_* cleared.
	agtAfter, err := ds.GetAgent("agt-roll-1")
	if err != nil {
		t.Fatal(err)
	}
	if agtAfter.ActiveSessionID != sess2.ID || agtAfter.Harness != "opencode" || agtAfter.SpecPin != specPin ||
		agtAfter.PendingRolloverMode != "" || agtAfter.PendingRolloverHarness != "" || agtAfter.PendingRolloverReason != "" {
		t.Fatalf("agent post-rollover fields mismatch: %+v", agtAfter)
	}
	if math.Abs(agtAfter.TotalCostUSD-0.29) > 1e-6 {
		t.Fatalf("agent TotalCostUSD=%v want 0.29 (summary charged strictly once)", agtAfter.TotalCostUSD)
	}

	// Verify usage_ledger recorded strictly 1 rollover row with $0.04.
	var ledgerCount int
	var ledgerCost float64
	if err := ds.db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(cost_usd), 0) FROM usage_ledger WHERE kind = 'rollover' AND session_id = ?`, sess2.ID).
		Scan(&ledgerCount, &ledgerCost); err != nil {
		t.Fatal(err)
	}
	if ledgerCount != 1 || math.Abs(ledgerCost-0.04) > 1e-6 {
		t.Fatalf("usage_ledger rollover mismatch: count=%d cost=%v want 1, 0.04", ledgerCount, ledgerCost)
	}

	// Retiring agent closes active session ('closed') without deleting history.
	if _, err := ds.RetireAgent("agt-roll-1", RetireRejectIfActive, rollNow.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, activeFound, err := ds.GetActiveAgentSession("agt-roll-1"); err != nil || activeFound {
		t.Fatalf("expected no active session after retire, found=%v err=%v", activeFound, err)
	}
	if _, err := ds.RequestAgentRollover("agt-roll-1", "fresh", "", "retired", rollNow.Add(3*time.Second)); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict requesting rollover on retired agent, got %v", err)
	}
}

func TestUsageLedgerDayUsesUTCAndSpendUSDForDayMatchesClock(t *testing.T) {
	ds, err := OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer ds.Close()

	// 20:00 PST on 2026-12-08 is 04:00 UTC on 2026-12-09.
	pst := time.FixedZone("PST", -8*3600)
	localEvening := time.Date(2026, 12, 8, 20, 0, 0, 0, pst)
	if _, err := ds.RecordControlPlaneUsage(ControlPlaneUsageReq{
		AgentID: "agt-utc", SessionID: "ses-utc", Kind: "rollover", Model: "m", CostUSD: 0.25, DedupeKey: "utc-1",
	}, localEvening); err != nil {
		t.Fatal(err)
	}
	// Querying with either localEvening or its UTC equivalent must resolve the UTC day (2026-12-09).
	if got := ds.SpendUSDForDay(localEvening, false); math.Abs(got-0.25) > 1e-9 {
		t.Fatalf("SpendUSDForDay(localEvening) = %.4f, want 0.2500", got)
	}
	if got := ds.SpendUSDForDay(time.Date(2026, 12, 9, 0, 1, 0, 0, time.UTC), false); math.Abs(got-0.25) > 1e-9 {
		t.Fatalf("SpendUSDForDay(2026-12-09 UTC) = %.4f, want 0.2500", got)
	}
	if got := ds.SpendUSDForDay(time.Date(2026, 12, 8, 23, 59, 0, 0, time.UTC), false); got != 0 {
		t.Fatalf("SpendUSDForDay(2026-12-08 UTC) = %.4f, want 0", got)
	}

	// Default RecordUsage day and TodaySpendUSD must both use UTC and match each other.
	if err := ds.RecordUsage(UsageRecord{
		SessionID: "ses-today", Kind: KindWorker, Model: "m", CostUSD: 0.10,
	}); err != nil {
		t.Fatal(err)
	}
	if got := ds.TodaySpendUSD(true); math.Abs(got-0.10) > 1e-9 {
		t.Fatalf("TodaySpendUSD(nonInteractiveOnly=true) = %.4f, want 0.1000", got)
	}
}

func TestClaimDueTimersExcludingWakeAgents(t *testing.T) {
	ds, err := OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer ds.Close()

	t0 := time.Date(2026, 12, 15, 16, 0, 0, 0, time.UTC)
	lease, err := ds.AcquireSessionLease(LeaderLeaseKey, "orchestrator:node-1", "orchestrator", 30*time.Second, t0)
	if err != nil {
		t.Fatal(err)
	}
	fence := LeaderFence{HolderID: lease.HolderID, FenceToken: lease.FenceToken}

	for _, id := range []string{"agt-excl", "agt-other"} {
		if err := ds.UpsertManagedAgent(Agent{
			ID: id, Name: id, Kind: "worker", Harness: "claude-code", State: AgentStateIdleWarm,
		}, "", t.TempDir(), t0); err != nil {
			t.Fatal(err)
		}
	}

	dueAt := t0.Add(time.Second)
	if err := ds.ScheduleWakeTimer(fence, "agt-excl", "wake", "k-wake-excl", "{}", dueAt, t0); err != nil {
		t.Fatal(err)
	}
	if err := ds.ScheduleWakeTimer(fence, "agt-excl", "batch_flush", "k-batch-excl", "{}", dueAt, t0); err != nil {
		t.Fatal(err)
	}
	if err := ds.ScheduleWakeTimer(fence, "agt-excl", "idle_sleep", "k-idle-excl", "{}", dueAt, t0); err != nil {
		t.Fatal(err)
	}
	if err := ds.ScheduleWakeTimer(fence, "agt-other", "wake", "k-wake-other", "{}", dueAt, t0); err != nil {
		t.Fatal(err)
	}

	// While agt-excl is excluded, its wake and batch_flush timers stay unfired,
	// while its idle_sleep timer and agt-other's wake timer are claimed normally.
	claimed, err := ds.ClaimDueTimersExcludingWakeAgents(fence, 10, dueAt, []string{"agt-excl"})
	if err != nil {
		t.Fatalf("ClaimDueTimersExcludingWakeAgents: %v", err)
	}
	if len(claimed) != 2 {
		t.Fatalf("expected 2 claimed timers (idle_sleep + other wake), got %+v", claimed)
	}
	for _, tm := range claimed {
		if tm.AgentID == "agt-excl" && (tm.Kind == "wake" || tm.Kind == "batch_flush") {
			t.Fatalf("excluded agent wake timer was prematurely claimed: %+v", tm)
		}
	}

	// Once exclusion lifts, both deferred wake timers for agt-excl are claimed.
	after, err := ds.ClaimDueTimersExcludingWakeAgents(fence, 10, dueAt.Add(time.Second), nil)
	if err != nil {
		t.Fatalf("ClaimDueTimersExcludingWakeAgents(unblocked): %v", err)
	}
	if len(after) != 2 {
		t.Fatalf("expected 2 deferred timers claimed after exclusion lifted, got %+v", after)
	}
	kinds := map[string]bool{}
	for _, tm := range after {
		if tm.AgentID != "agt-excl" {
			t.Fatalf("unexpected agent %q in deferred timers", tm.AgentID)
		}
		kinds[tm.Kind] = true
	}
	if !kinds["wake"] || !kinds["batch_flush"] {
		t.Fatalf("expected wake and batch_flush timers, got %+v", after)
	}
}

func TestCountPendingWakeTimers(t *testing.T) {
	ds, err := OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer ds.Close()

	t0 := time.Date(2026, 12, 15, 16, 0, 0, 0, time.UTC)
	lease, err := ds.AcquireSessionLease(LeaderLeaseKey, "orchestrator:node-1", "orchestrator", 30*time.Second, t0)
	if err != nil {
		t.Fatal(err)
	}
	fence := LeaderFence{HolderID: lease.HolderID, FenceToken: lease.FenceToken}
	for _, id := range []string{"agt-a", "agt-b"} {
		if err := ds.UpsertManagedAgent(Agent{
			ID: id, Name: id, Kind: "worker", Harness: "claude-code", State: AgentStateSleeping,
		}, "", t.TempDir(), t0); err != nil {
			t.Fatal(err)
		}
	}

	if n, err := ds.CountPendingWakeTimers("agt-a"); err != nil || n != 0 {
		t.Fatalf("CountPendingWakeTimers before schedule = %d, %v; want 0", n, err)
	}
	due := t0.Add(time.Second)
	if err := ds.ScheduleWakeTimer(fence, "agt-a", "wake", "k1", "{}", due, t0); err != nil {
		t.Fatal(err)
	}
	if err := ds.ScheduleWakeTimer(fence, "agt-a", "idle_sleep", "k2", "{}", due, t0); err != nil {
		t.Fatal(err)
	}
	if err := ds.ScheduleWakeTimer(fence, "agt-b", "wake", "k3", "{}", due, t0); err != nil {
		t.Fatal(err)
	}
	if n, err := ds.CountPendingWakeTimers("agt-a"); err != nil || n != 2 {
		t.Fatalf("CountPendingWakeTimers(agt-a) = %d, %v; want 2", n, err)
	}
	if _, err := ds.ClaimDueTimers(fence, 10, due); err != nil {
		t.Fatal(err)
	}
	if n, err := ds.CountPendingWakeTimers("agt-a"); err != nil || n != 0 {
		t.Fatalf("CountPendingWakeTimers after claim = %d, %v; want 0 (fired timers are not pending)", n, err)
	}
}
