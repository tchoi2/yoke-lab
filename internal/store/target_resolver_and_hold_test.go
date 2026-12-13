package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestResolveAgentTarget_PriorityAmbiguityAndExactOnly(t *testing.T) {
	ds, err := OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()

	now := time.Date(2026, 12, 13, 6, 0, 0, 0, time.UTC)
	mustUpsert := func(a Agent) {
		t.Helper()
		if err := ds.UpsertManagedAgent(a, "", "/tmp/work", now); err != nil {
			t.Fatalf("UpsertManagedAgent(%s): %v", a.ID, err)
		}
	}

	mustUpsert(Agent{ID: "agt_alpha1111", Name: "builder", Kind: "worker", Harness: "tawl-native", State: AgentStateIdleWarm, ActiveSessionID: "ses_owned_alpha"})
	mustUpsert(Agent{ID: "agt_alpha2222", Name: "reviewer", Kind: "worker", Harness: "tawl-native", State: AgentStateSleeping, ActiveSessionID: "ses_owned_beta"})
	mustUpsert(Agent{ID: "agt_unique999", Name: "dupname", Kind: "worker", Harness: "tawl-native", State: AgentStateIdleWarm})
	mustUpsert(Agent{ID: "agt_retired01", Name: "dupname", Kind: "worker", Harness: "tawl-native", State: AgentStateRetired, RetiredAt: formatLeaseTime(now)})
	mustUpsert(Agent{ID: "agt_onlyret01", Name: "old-only", Kind: "worker", Harness: "tawl-native", State: AgentStateRetired, RetiredAt: formatLeaseTime(now)})
	mustUpsert(Agent{ID: "agt_dup_live1", Name: "shared", Kind: "worker", Harness: "tawl-native", State: AgentStateIdleWarm})
	mustUpsert(Agent{ID: "agt_dup_live2", Name: "shared", Kind: "worker", Harness: "tawl-native", State: AgentStateSleeping})

	// 1. Exact ID resolves immediately (even when retired).
	got, err := ds.ResolveAgentTarget("agt_onlyret01", ResolveAgentTargetOpts{RequireExact: true})
	if err != nil || got.ID != "agt_onlyret01" {
		t.Fatalf("exact ID (retired): got=%+v err=%v", got, err)
	}

	// 2. Exact name resolves and prefers non-retired over retired duplicate.
	got, err = ds.ResolveAgentTarget("dupname", ResolveAgentTargetOpts{RequireExact: true})
	if err != nil || got.ID != "agt_unique999" {
		t.Fatalf("exact name prefers non-retired: got=%+v err=%v", got, err)
	}

	// 2b. Exact name falls back to retired when only retired exists.
	got, err = ds.ResolveAgentTarget("old-only", ResolveAgentTargetOpts{RequireExact: true})
	if err != nil || got.ID != "agt_onlyret01" {
		t.Fatalf("exact name (only retired): got=%+v err=%v", got, err)
	}

	// 2c. Ambiguous exact name returns ErrAmbiguousRef listing candidates "id (name)".
	_, err = ds.ResolveAgentTarget("shared", ResolveAgentTargetOpts{})
	if !errors.Is(err, ErrAmbiguousRef) {
		t.Fatalf("ambiguous exact name err=%v, want ErrAmbiguousRef", err)
	}
	if !strings.Contains(err.Error(), "agt_dup_live1 (shared)") || !strings.Contains(err.Error(), "agt_dup_live2 (shared)") {
		t.Fatalf("ambiguous error must list candidates id (name), got: %v", err)
	}

	// 3. Unique ID prefix resolves when RequireExact=false.
	got, err = ds.ResolveAgentTarget("agt_uniq", ResolveAgentTargetOpts{})
	if err != nil || got.ID != "agt_unique999" {
		t.Fatalf("unique ID prefix: got=%+v err=%v", got, err)
	}

	// 3b. Prefix prefers non-retired when retired agent shares prefix.
	mustUpsert(Agent{ID: "agt_pref_live", Name: "pref-live", Kind: "worker", Harness: "tawl-native", State: AgentStateSleeping})
	mustUpsert(Agent{ID: "agt_pref_ret", Name: "pref-ret", Kind: "worker", Harness: "tawl-native", State: AgentStateRetired, RetiredAt: formatLeaseTime(now)})
	got, err = ds.ResolveAgentTarget("agt_pref_", ResolveAgentTargetOpts{})
	if err != nil || got.ID != "agt_pref_live" {
		t.Fatalf("prefix prefers non-retired: got=%+v err=%v", got, err)
	}

	// 3c. Ambiguous prefix returns ErrAmbiguousRef listing candidates "id (name)".
	_, err = ds.ResolveAgentTarget("agt_alpha", ResolveAgentTargetOpts{})
	if !errors.Is(err, ErrAmbiguousRef) {
		t.Fatalf("ambiguous prefix err=%v, want ErrAmbiguousRef", err)
	}
	if !strings.Contains(err.Error(), "agt_alpha1111 (builder)") || !strings.Contains(err.Error(), "agt_alpha2222 (reviewer)") {
		t.Fatalf("ambiguous prefix error must list candidates, got: %v", err)
	}

	// 3d. SQL LIKE wildcards ('%' and '_') must be escaped, never matching arbitrary agents.
	if _, err := ds.ResolveAgentTarget("agt_%", ResolveAgentTargetOpts{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("LIKE wildcard must return ErrNotFound, got %v", err)
	}

	// 4. Owning ses_... ID resolves to owning agent when RequireExact=false.
	got, err = ds.ResolveAgentTarget("ses_owned_alpha", ResolveAgentTargetOpts{})
	if err != nil || got.ID != "agt_alpha1111" {
		t.Fatalf("owning ses_ lookup: got=%+v err=%v", got, err)
	}

	// 5. RequireExact=true rejects unique prefix, ambiguous prefix, and ses_... with ErrExactTargetRequired.
	for _, ref := range []string{"agt_uniq", "agt_alpha", "ses_owned_alpha"} {
		_, err := ds.ResolveAgentTarget(ref, ResolveAgentTargetOpts{RequireExact: true})
		if !errors.Is(err, ErrExactTargetRequired) {
			t.Fatalf("RequireExact(%q) err=%v, want ErrExactTargetRequired", ref, err)
		}
	}

	// 6. Nonexistent ref still returns ErrNotFound even when RequireExact=true.
	if _, err := ds.ResolveAgentTarget("no-such-agent", ResolveAgentTargetOpts{RequireExact: true}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("RequireExact(missing) err=%v, want ErrNotFound", err)
	}

	// 7. S1: ValidateAgentName rejects reserved ID-shaped prefixes (case-insensitive) at creation & update.
	for _, badName := range []string{"agt_3f2a", "AGT_upper", "ses_1234", "SES_cap", "tsk_99", "hld_tok"} {
		if err := ValidateAgentName(badName, "agt_other"); !errors.Is(err, ErrInvalidAgentName) {
			t.Fatalf("ValidateAgentName(%q) err=%v, want ErrInvalidAgentName", badName, err)
		}
		if _, err := ds.RegisterExternalAgent(RegisterExternalAgentReq{
			Name: badName, Harness: "claude-code",
		}, now); !errors.Is(err, ErrInvalidAgentName) {
			t.Fatalf("RegisterExternalAgent(%q) err=%v, want ErrInvalidAgentName", badName, err)
		}
	}
	// Empty name (defaults to own ID) and valid name succeed; updating to ID-shaped name fails.
	extDet, err := ds.RegisterExternalAgent(RegisterExternalAgentReq{Name: "valid-ext", Harness: "claude-code"}, now)
	if err != nil {
		t.Fatalf("RegisterExternalAgent(valid): %v", err)
	}
	badPatch := "agt_hijack"
	if _, err := ds.UpdateExternalAgent(extDet.Agent.ID, ExternalAgentPatch{Name: &badPatch}, now); !errors.Is(err, ErrInvalidAgentName) {
		t.Fatalf("UpdateExternalAgent(ID-shaped name) err=%v, want ErrInvalidAgentName", err)
	}

	// 8. S1: RequireExact=true refuses when a legacy agent's exact name collides with another agent's ID prefix or ses_ ID.
	mustUpsert(Agent{ID: "agt_victim_1234", Name: "victim", Kind: "worker", Harness: "tawl-native", State: AgentStateSleeping, ActiveSessionID: "ses_victim_001"})
	mustUpsert(Agent{ID: "agt_evil_prefix", Name: "agt_victim", Kind: "worker", Harness: "tawl-native", State: AgentStateSleeping})
	mustUpsert(Agent{ID: "agt_evil_ses", Name: "ses_victim_001", Kind: "worker", Harness: "tawl-native", State: AgentStateSleeping})
	if _, err := ds.ResolveAgentTarget("agt_victim", ResolveAgentTargetOpts{RequireExact: true}); !errors.Is(err, ErrAmbiguousRef) {
		t.Fatalf("RequireExact name/prefix collision err=%v, want ErrAmbiguousRef", err)
	}
	if _, err := ds.ResolveAgentTarget("ses_victim_001", ResolveAgentTargetOpts{RequireExact: true}); !errors.Is(err, ErrAmbiguousRef) {
		t.Fatalf("RequireExact name/session collision err=%v, want ErrAmbiguousRef", err)
	}
}

func TestAgentHoldAndEventsStoreLifecycle(t *testing.T) {
	ds, err := OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()

	t0 := time.Date(2026, 12, 13, 6, 10, 0, 0, time.UTC)
	lease, err := ds.AcquireSessionLease(LeaderLeaseKey, "leader-1", "headless", 60*time.Second, t0)
	if err != nil {
		t.Fatalf("AcquireSessionLease: %v", err)
	}
	fence := LeaderFence{LeaseKey: LeaderLeaseKey, HolderID: "leader-1", FenceToken: lease.FenceToken}

	if err := ds.UpsertManagedAgent(Agent{
		ID: "agt_cc_hold", Name: "cc-hold", Kind: "worker", Harness: "claude-code", State: AgentStateIdleWarm,
	}, "", "/tmp/cc", t0); err != nil {
		t.Fatalf("UpsertManagedAgent: %v", err)
	}

	// Acquire hold succeeds and sets state=held (persisting wrapper_start_time & pid_ns_inode).
	h, err := ds.AcquireAgentHold(fence, AgentHold{
		AgentID:          "agt_cc_hold",
		HoldID:           "hld_1",
		WrapperPID:       1001,
		WrapperStartTime: 11111,
		PIDNSInode:       "pid:[4026531836]",
		NativeSessionID:  "11111111-2222-3333-4444-555555555555",
		WorkDir:          "/tmp/cc",
		TTLSeconds:       30,
	}, t0)
	if err != nil {
		t.Fatalf("AcquireAgentHold: %v", err)
	}
	if h.HoldID != "hld_1" || h.WrapperPID != 1001 || h.WrapperStartTime != 11111 || h.PIDNSInode != "pid:[4026531836]" {
		t.Fatalf("unexpected hold: %+v", h)
	}

	// Duplicate hold fails with ErrAgentAlreadyHeld.
	if _, err := ds.AcquireAgentHold(fence, AgentHold{AgentID: "agt_cc_hold", HoldID: "hld_2"}, t0); !errors.Is(err, ErrAgentAlreadyHeld) {
		t.Fatalf("duplicate hold err=%v, want ErrAgentAlreadyHeld", err)
	}

	// B1 & Fencing Nit: Heartbeat requires hold_id, matching hold_id, and valid leader fence.
	t1 := t0.Add(5 * time.Second)
	if _, err := ds.HeartbeatAgentHold(fence, "agt_cc_hold", "", 2002, 22222, t1); !errors.Is(err, ErrHoldTokenRequired) {
		t.Fatalf("heartbeat without hold_id err=%v, want ErrHoldTokenRequired", err)
	}
	if _, err := ds.HeartbeatAgentHold(fence, "agt_cc_hold", "hld_wrong", 2002, 22222, t1); !errors.Is(err, ErrConflict) {
		t.Fatalf("heartbeat wrong hold_id err=%v, want ErrConflict", err)
	}
	staleFence := LeaderFence{LeaseKey: LeaderLeaseKey, HolderID: "stale", FenceToken: fence.FenceToken + 99}
	if _, err := ds.HeartbeatAgentHold(staleFence, "agt_cc_hold", "hld_1", 2002, 22222, t1); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("heartbeat stale fence err=%v, want ErrLeaseLost", err)
	}

	// Valid heartbeat updates child_pid, child_start_time, and heartbeat_at.
	hb, err := ds.HeartbeatAgentHold(fence, "agt_cc_hold", "hld_1", 2002, 22222, t1)
	if err != nil || hb.ChildPID != 2002 || hb.ChildStartTime != 22222 {
		t.Fatalf("HeartbeatAgentHold: hb=%+v err=%v", hb, err)
	}

	// S3: TransitionAgentState and RetireAgent MUST NOT overwrite state='held'.
	if err := ds.TransitionAgentState(fence, "agt_cc_hold", AgentStateSleeping, "", nil, t1); !errors.Is(err, ErrAgentHeld) {
		t.Fatalf("TransitionAgentState while held err=%v, want ErrAgentHeld", err)
	}
	if _, err := ds.RetireAgent("agt_cc_hold", RetireRejectIfActive, t1); !errors.Is(err, ErrAgentHeld) {
		t.Fatalf("RetireAgent while held err=%v, want ErrAgentHeld", err)
	}

	// B1: ReleaseAgentHold MUST refuse empty hold_id and mismatched hold_id.
	if _, _, err := ds.ReleaseAgentHold(fence, "agt_cc_hold", "", t1); !errors.Is(err, ErrHoldTokenRequired) {
		t.Fatalf("ReleaseAgentHold without hold_id err=%v, want ErrHoldTokenRequired", err)
	}
	if _, _, err := ds.ReleaseAgentHold(fence, "agt_cc_hold", "hld_wrong", t1); !errors.Is(err, ErrConflict) {
		t.Fatalf("ReleaseAgentHold wrong hold_id err=%v, want ErrConflict", err)
	}

	// GetAgentDetail surfaces state=held + Hold metadata.
	det, err := ds.GetAgentDetail("agt_cc_hold")
	if err != nil || det.Agent.State != AgentStateHeld || det.Hold == nil || det.Hold.ChildPID != 2002 || det.Hold.ChildStartTime != 22222 {
		t.Fatalf("GetAgentDetail while held: det=%+v err=%v", det, err)
	}

	// Enqueue an inbox item while held.
	if _, err := ds.EnqueueInboxAndScheduleWake(EnqueueInboxReq{
		AgentID: "agt_cc_hold", SenderID: "human", Mode: "follow_up", Urgency: "immediate", Body: "queued during hold",
	}, t1); err != nil {
		t.Fatalf("EnqueueInboxAndScheduleWake: %v", err)
	}

	// Release hold transitions to sleeping, records single event, and reports hasQueued=true.
	t2 := t0.Add(20 * time.Second)
	rel, hasQueued, err := ds.ReleaseAgentHold(fence, "agt_cc_hold", "hld_1", t2)
	if err != nil || !hasQueued || rel.HoldID != "hld_1" {
		t.Fatalf("ReleaseAgentHold: rel=%+v hasQueued=%v err=%v", rel, hasQueued, err)
	}
	detAfter, err := ds.GetAgentDetail("agt_cc_hold")
	if err != nil || detAfter.Agent.State != AgentStateSleeping || detAfter.Hold != nil {
		t.Fatalf("GetAgentDetail after release: det=%+v err=%v", detAfter, err)
	}
	events, err := ds.ListAgentEvents("agt_cc_hold", 10)
	if err != nil || len(events) != 1 || !strings.HasPrefix(events[0].Summary, "held by user from ") {
		t.Fatalf("expected single held-by-user event, got %+v err=%v", events, err)
	}

	// Active agent fails AcquireAgentHold with ErrAgentBusy.
	if err := ds.TransitionAgentState(fence, "agt_cc_hold", AgentStateActive, "", nil, t2); err != nil {
		t.Fatalf("TransitionAgentState(active): %v", err)
	}
	if _, err := ds.AcquireAgentHold(fence, AgentHold{AgentID: "agt_cc_hold"}, t2); !errors.Is(err, ErrAgentBusy) {
		t.Fatalf("active agent hold err=%v, want ErrAgentBusy", err)
	}
}

func TestSessionStoreReadOnlyAndRecentTrajectoryTailOver500(t *testing.T) {
	tmp := t.TempDir()

	// Missing path must fail WITHOUT creating parent dir or session.db.
	missingDir := filepath.Join(tmp, "never-created")
	missingPath := filepath.Join(missingDir, "session.db")
	if _, err := OpenSessionStoreReadOnly(missingPath); err == nil {
		t.Fatal("expected OpenSessionStoreReadOnly on missing file to fail")
	}
	if _, err := os.Stat(missingDir); !os.IsNotExist(err) {
		t.Fatalf("OpenSessionStoreReadOnly must NOT create directory, stat err=%v", err)
	}

	// Seed 525 trajectory events and verify ListRecentTrajectoryEvents returns 501..525 in ASC order.
	dbPath := filepath.Join(tmp, "s1", "session.db")
	st, err := OpenSessionStore(dbPath)
	if err != nil {
		t.Fatalf("OpenSessionStore: %v", err)
	}
	ts := time.Now().UTC().Format(time.RFC3339Nano)
	for i := 1; i <= 525; i++ {
		if _, err := st.AppendTrajectoryEvent(TrajectoryEvent{
			Timestamp:   ts,
			Layer:       TrajectoryLayer("harness"),
			Type:        "step",
			AgentID:     "agt_1",
			SessionID:   "ses_1",
			PayloadJSON: fmt.Sprintf(`{"index":%d}`, i),
		}); err != nil {
			t.Fatalf("AppendTrajectoryEvent(%d): %v", i, err)
		}
	}
	_ = st.Close()

	ro, err := OpenSessionStoreReadOnly(dbPath)
	if err != nil {
		t.Fatalf("OpenSessionStoreReadOnly: %v", err)
	}
	defer ro.Close()

	recent, err := ro.ListRecentTrajectoryEvents("", 25)
	if err != nil {
		t.Fatalf("ListRecentTrajectoryEvents: %v", err)
	}
	if len(recent) != 25 {
		t.Fatalf("len(recent)=%d, want 25", len(recent))
	}
	if recent[0].Seq != 501 || recent[24].Seq != 525 {
		t.Fatalf("expected seq 501..525, got %d..%d", recent[0].Seq, recent[24].Seq)
	}
	if !strings.Contains(recent[0].PayloadJSON, `"index":501`) || !strings.Contains(recent[24].PayloadJSON, `"index":525`) {
		t.Fatalf("unexpected payloads: first=%s last=%s", recent[0].PayloadJSON, recent[24].PayloadJSON)
	}
}
