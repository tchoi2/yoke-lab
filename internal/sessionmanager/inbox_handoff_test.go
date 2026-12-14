package sessionmanager

import (
	"errors"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/store"
)

func waitForSessionRuns(t *testing.T, ds *store.DaemonStore, sessionID string, wantRuns int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		row, err := ds.GetSessionIndex(sessionID)
		if err == nil && row.TotalRuns >= wantRuns && row.ActiveStatus == "idle" {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	row, err := ds.GetSessionIndex(sessionID)
	t.Fatalf("timed out waiting for session %s to reach %d runs (got runs=%d status=%q err=%v)", sessionID, wantRuns, row.TotalRuns, row.ActiveStatus, err)
}

func countSessionDBSubmissions(t *testing.T, dbPath string) int {
	t.Helper()
	st, err := store.OpenSessionStore(dbPath)
	if err != nil {
		t.Fatalf("OpenSessionStore(%s): %v", dbPath, err)
	}
	defer st.Close()
	cnt, err := st.CountSubmissions()
	if err != nil {
		t.Fatalf("CountSubmissions: %v", err)
	}
	return cnt
}

// TestModeAInboxHandoffCrashBeforeSessionInsert verifies that crashing AFTER recording the human
// message in daemon.db inbox and BEFORE inserting into session.db submissions never loses the
// message: on daemon restart, ReconcilePendingInbox replays it into session.db exactly once and
// marks the daemon.db inbox row delivered.
func TestModeAInboxHandoffCrashBeforeSessionInsert(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("YOKE_HOME", tmp)

	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.IdleCloseAfter = "0"

	ds1, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatalf("OpenDaemonStore #1: %v", err)
	}
	var calls atomic.Int32
	mp := &mockProvider{
		fn: func(req provider.GenerateRequest) provider.GenerateResult {
			calls.Add(1)
			return provider.GenerateResult{Parts: []store.MessagePart{{Text: "recovered"}}}
		},
	}

	mgr1, err := New(cfg, ds1, mp)
	if err != nil {
		ds1.Close()
		t.Fatalf("Manager.New #1: %v", err)
	}

	const sid = "crash-before-insert-1"
	if _, err := mgr1.CreateSession(CreateSessionReq{
		ID:    sid,
		Title: "Crash Before Insert",
		Kind:  store.KindStandard,
		Cwd:   tmp,
	}, false); err != nil {
		mgr1.Close()
		ds1.Close()
		t.Fatalf("CreateSession: %v", err)
	}

	injectedErr := errors.New("simulated crash before session.db insert")
	mgr1.testBeforeSessionInsertHook = func(sessionID string, inboxItemID int64) error {
		if sessionID == sid {
			return injectedErr
		}
		return nil
	}

	if _, err := mgr1.SubmitWithResult(sid, SubmitOptions{
		Mode:           store.DeliveryFollowUp,
		Source:         "api",
		Content:        "human message must survive crash #1",
		IdempotencyKey: "crash-1-idem",
	}); !errors.Is(err, injectedErr) {
		mgr1.Close()
		ds1.Close()
		t.Fatalf("expected injected crash error, got %v", err)
	}

	// Shut down manager & daemon store to simulate hard restart.
	mgr1.Close()
	if err := ds1.Close(); err != nil {
		t.Fatalf("ds1.Close: %v", err)
	}

	// Verify pre-restart state: 1 queued item in daemon.db, 0 submissions in session.db.
	if got := countSessionDBSubmissions(t, cfg.SessionDBPath(sid)); got != 0 {
		t.Fatalf("pre-restart session.db submissions = %d, want 0", got)
	}

	ds2, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatalf("OpenDaemonStore #2: %v", err)
	}
	defer ds2.Close()

	preItems, err := ds2.ListAgentInbox(sid, "", 10)
	if err != nil || len(preItems) != 1 || preItems[0].State != "queued" {
		t.Fatalf("pre-restart daemon.db inbox = %+v (err=%v), want 1 queued item", preItems, err)
	}

	// Restart Manager: ReconcilePendingInbox must hand the queued item to session.db once & mark delivered.
	mgr2, err := New(cfg, ds2, mp)
	if err != nil {
		t.Fatalf("Manager.New #2: %v", err)
	}
	defer mgr2.Close()

	waitForSessionRuns(t, ds2, sid, 1, 5*time.Second)

	postItems, err := ds2.ListAgentInbox(sid, "", 10)
	if err != nil || len(postItems) != 1 || postItems[0].State != "delivered" {
		t.Fatalf("post-restart daemon.db inbox = %+v (err=%v), want 1 delivered item", postItems, err)
	}

	mgr2.Close()
	if got := countSessionDBSubmissions(t, cfg.SessionDBPath(sid)); got != 1 {
		t.Fatalf("post-restart session.db submissions = %d, want exactly 1", got)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("provider calls = %d, want exactly 1", got)
	}
}

// TestModeAInboxHandoffCrashAfterSessionInsertBeforeMark verifies that crashing AFTER inserting
// into session.db submissions and BEFORE marking daemon.db inbox delivered does NOT duplicate the
// submission on restart: unique inbox_item_id absorbs the replay and daemon.db transitions to delivered.
func TestModeAInboxHandoffCrashAfterSessionInsertBeforeMark(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("YOKE_HOME", tmp)

	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.IdleCloseAfter = "0"

	ds1, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatalf("OpenDaemonStore #1: %v", err)
	}
	var calls atomic.Int32
	mp := &mockProvider{
		fn: func(req provider.GenerateRequest) provider.GenerateResult {
			calls.Add(1)
			return provider.GenerateResult{Parts: []store.MessagePart{{Text: "deduped"}}}
		},
	}

	mgr1, err := New(cfg, ds1, mp)
	if err != nil {
		ds1.Close()
		t.Fatalf("Manager.New #1: %v", err)
	}

	const sid = "crash-before-mark-1"
	if _, err := mgr1.CreateSession(CreateSessionReq{
		ID:    sid,
		Title: "Crash Before Mark",
		Kind:  store.KindStandard,
		Cwd:   tmp,
	}, false); err != nil {
		mgr1.Close()
		ds1.Close()
		t.Fatalf("CreateSession: %v", err)
	}

	injectedErr := errors.New("simulated crash after session.db insert before mark delivered")
	var capturedInboxID, capturedSubID int64
	mgr1.testBeforeMarkDeliveredHook = func(sessionID string, inboxItemID, subID int64) error {
		if sessionID == sid {
			capturedInboxID = inboxItemID
			capturedSubID = subID
			return injectedErr
		}
		return nil
	}

	if _, err := mgr1.SubmitWithResult(sid, SubmitOptions{
		Mode:           store.DeliveryFollowUp,
		Source:         "api",
		Content:        "human message must not duplicate on crash #2",
		IdempotencyKey: "crash-2-idem",
	}); !errors.Is(err, injectedErr) {
		mgr1.Close()
		ds1.Close()
		t.Fatalf("expected injected crash error, got %v", err)
	}
	if capturedInboxID <= 0 || capturedSubID <= 0 {
		mgr1.Close()
		ds1.Close()
		t.Fatalf("expected positive inbox/sub IDs before crash, got inbox=%d sub=%d", capturedInboxID, capturedSubID)
	}

	// Shut down manager & daemon store to simulate hard restart.
	mgr1.Close()
	if err := ds1.Close(); err != nil {
		t.Fatalf("ds1.Close: %v", err)
	}

	// Verify pre-restart state: 1 submission ALREADY in session.db, inbox STILL queued in daemon.db.
	if got := countSessionDBSubmissions(t, cfg.SessionDBPath(sid)); got != 1 {
		t.Fatalf("pre-restart session.db submissions = %d, want 1", got)
	}

	ds2, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatalf("OpenDaemonStore #2: %v", err)
	}
	defer ds2.Close()

	preItems, err := ds2.ListAgentInbox(sid, "", 10)
	if err != nil || len(preItems) != 1 || preItems[0].State != "queued" {
		t.Fatalf("pre-restart daemon.db inbox = %+v (err=%v), want 1 queued item", preItems, err)
	}

	// Restart Manager: recoverExistingSessions + ReconcilePendingInbox must absorb duplicate & mark delivered.
	mgr2, err := New(cfg, ds2, mp)
	if err != nil {
		t.Fatalf("Manager.New #2: %v", err)
	}
	defer mgr2.Close()

	waitForSessionRuns(t, ds2, sid, 1, 5*time.Second)

	postItems, err := ds2.ListAgentInbox(sid, "", 10)
	if err != nil || len(postItems) != 1 || postItems[0].State != "delivered" {
		t.Fatalf("post-restart daemon.db inbox = %+v (err=%v), want 1 delivered item", postItems, err)
	}

	mgr2.Close()
	if got := countSessionDBSubmissions(t, cfg.SessionDBPath(sid)); got != 1 {
		t.Fatalf("post-restart session.db submissions = %d, want strictly 1 (no duplicate)", got)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("provider calls = %d, want strictly 1 (no duplicate turn)", got)
	}
}

// TestModeAInboxNoBypassWhenAgentRowMissing verifies that a legacy/pre-existing native session.db
// lacking an agents row in daemon.db is auto-registered before inbox ingress and NEVER bypasses
// daemon.db inbox.
func TestModeAInboxNoBypassWhenAgentRowMissing(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("YOKE_HOME", tmp)

	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.IdleCloseAfter = "0"

	// Create a native session.db directly on disk without registering it in daemon.db.
	const sid = "legacy-no-agent-row"
	st, err := store.OpenSessionStore(cfg.SessionDBPath(sid))
	if err != nil {
		t.Fatalf("OpenSessionStore: %v", err)
	}
	if _, err := st.InitOrLoadMeta(store.SessionMeta{
		ID:    sid,
		Title: "Legacy Session",
		Kind:  store.KindStandard,
		Cwd:   tmp,
	}, store.DefaultSessionConfig("mock")); err != nil {
		st.Close()
		t.Fatalf("InitOrLoadMeta: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("st.Close: %v", err)
	}

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()

	if _, err := ds.GetAgent(sid); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound before submit, got %v", err)
	}

	mp := &mockProvider{
		fn: func(req provider.GenerateRequest) provider.GenerateResult {
			return provider.GenerateResult{Parts: []store.MessagePart{{Text: "ok"}}}
		},
	}
	mgr, err := New(cfg, ds, mp)
	if err != nil {
		t.Fatalf("Manager.New: %v", err)
	}
	defer mgr.Close()

	res, err := mgr.SubmitWithResult(sid, SubmitOptions{
		Mode:           store.DeliveryMode("bogus_mode"),
		Source:         "api",
		Content:        "must route through inbox",
		IdempotencyKey: "legacy-idem-1",
	})
	if err != nil {
		t.Fatalf("SubmitWithResult: %v", err)
	}
	if res.EffectiveMode != store.DeliveryFollowUp {
		t.Fatalf("EffectiveMode = %q, want %q for unknown mode", res.EffectiveMode, store.DeliveryFollowUp)
	}
	if res.InboxItemID <= 0 {
		t.Fatalf("expected positive InboxItemID, got %d", res.InboxItemID)
	}

	if _, err := ds.GetAgent(sid); err != nil {
		t.Fatalf("expected agent row auto-registered in daemon.db, got err=%v", err)
	}
	items, err := ds.ListAgentInbox(sid, "", 10)
	if err != nil || len(items) != 1 {
		t.Fatalf("expected 1 daemon.db inbox item (no bypass), got %+v err=%v", items, err)
	}
	if items[0].State != "delivered" || items[0].Mode != string(store.DeliveryFollowUp) {
		t.Fatalf("unexpected inbox item: %+v", items[0])
	}
}
