package store

import (
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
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
		Harness: "tawl-native",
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
		Harness: "tawl-native",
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
