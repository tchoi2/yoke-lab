package sessionmanager

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/store"
)

// Reproduces review item 2: ArchiveSession removes the actor from m.actors
// before SetArchived(true) commits, letting a concurrent ensureActor resurrect
// a live actor on an archived session.
func TestTeardownArchiveSessionNoResurrection(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("YOKE_HOME", tmp)

	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.IdleCloseAfter = "0"

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()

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

	const id = "arch-resurrect-1"
	if _, err := mgr.CreateSession(CreateSessionReq{
		ID:    id,
		Title: "Arch Race",
		Kind:  store.KindStandard,
		Cwd:   tmp,
	}, false); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	ensureDone := make(chan error, 1)
	mgr.testAfterStopHook = func(sid string) {
		if sid != id {
			return
		}
		go func() {
			_, err := mgr.ensureActor(id)
			ensureDone <- err
		}()
		// Give the concurrent ensureActor time to race with SetArchived(true).
		time.Sleep(40 * time.Millisecond)
	}

	if err := mgr.ArchiveSession(id); err != nil {
		t.Fatalf("ArchiveSession: %v", err)
	}
	ensureErr := <-ensureDone
	if !errors.Is(ensureErr, ErrSessionArchived) {
		t.Fatalf("concurrent ensureActor during ArchiveSession returned %v, want ErrSessionArchived", ensureErr)
	}
	if got := mgr.LoadedActorCount(); got != 0 {
		t.Fatalf("resurrected live actor after ArchiveSession: LoadedActorCount=%d, want 0", got)
	}
}

// Reproduces review item 3:
// (a) SubmitTyped racing with CloseIdleActors returns a false ErrSessionArchived;
// (b) a follow-up queued right before CloseIdleActors finishes is stranded with no actor.
func TestTeardownSubmitVsCloseIdleActors(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("YOKE_HOME", tmp)

	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.IdleCloseAfter = "1ms"

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()

	mp := &mockProvider{
		fn: func(req provider.GenerateRequest) provider.GenerateResult {
			return provider.GenerateResult{Parts: []store.MessagePart{{Text: "handled"}}}
		},
	}

	mgr, err := New(cfg, ds, mp)
	if err != nil {
		t.Fatalf("Manager.New: %v", err)
	}
	defer mgr.Close()

	// (a) False ErrSessionArchived when CloseIdleActors closes the actor between ensureActor and enqueue.
	const idA = "submit-idle-a"
	if _, err := mgr.CreateSession(CreateSessionReq{
		ID:    idA,
		Title: "Submit Idle A",
		Kind:  store.KindStandard,
		Cwd:   tmp,
	}, false); err != nil {
		t.Fatalf("CreateSession(%s): %v", idA, err)
	}

	fired := false
	mgr.testAfterSubmitEnsureHook = func(sid string) {
		if sid == idA && !fired {
			fired = true
			mgr.CloseIdleActors(time.Now().Add(time.Hour))
		}
	}

	if _, err := mgr.Submit(idA, store.DeliveryFollowUp, "test", "hello", nil); err != nil {
		t.Fatalf("Submit(%s) during idle close failed: %v", idA, err)
	}
	mgr.testAfterSubmitEnsureHook = nil

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		row, rerr := ds.GetSessionIndex(idA)
		if rerr == nil && row.TotalRuns >= 1 && row.ActiveStatus == "idle" {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if row, _ := ds.GetSessionIndex(idA); row.TotalRuns < 1 {
		t.Fatalf("Submit(%s) turn did not run after reopening", idA)
	}

	// (b) Pending follow-up present right after actor loop stops must not be stranded.
	const idB = "submit-idle-b"
	if _, err := mgr.CreateSession(CreateSessionReq{
		ID:    idB,
		Title: "Submit Idle B",
		Kind:  store.KindStandard,
		Cwd:   tmp,
	}, false); err != nil {
		t.Fatalf("CreateSession(%s): %v", idB, err)
	}

	hookRan := false
	mgr.testAfterStopHook = func(sid string) {
		if sid == idB && !hookRan {
			hookRan = true
			st, oerr := store.OpenSessionStore(cfg.SessionDBPath(idB))
			if oerr == nil {
				_, _ = st.EnqueueTypedSubmission("root", store.SubKindRequest, store.DeliveryFollowUp, "test", "late follow-up", nil)
				_ = st.Close()
			}
		}
	}
	mgr.CloseIdleActors(time.Now().Add(time.Hour))
	mgr.testAfterStopHook = nil

	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		row, rerr := ds.GetSessionIndex(idB)
		if rerr == nil && row.TotalRuns >= 1 && row.ActiveStatus == "idle" {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("late follow-up on %s was stranded after CloseIdleActors (LoadedActorCount=%d)", idB, mgr.LoadedActorCount())
}

// Reproduces review item 4: CloseIdleActors calls ReleaseLease(m.holderID)
// after removing the actor from m.actors, clobbering the lease acquired by a
// concurrently reopened replacement actor using the same holderID.
func TestTeardownCloseIdleActorsNoLeaseClobber(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("YOKE_HOME", tmp)

	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.IdleCloseAfter = "1ms"

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()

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

	const id = "lease-clobber-1"
	if _, err := mgr.CreateSession(CreateSessionReq{
		ID:    id,
		Title: "Lease Race",
		Kind:  store.KindStandard,
		Cwd:   tmp,
	}, false); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	reopenDone := make(chan error, 1)
	mgr.testAfterStopHook = func(sid string) {
		if sid != id {
			return
		}
		go func() {
			_, err := mgr.ensureActor(id)
			reopenDone <- err
		}()
		// Give ensureActor time to reopen before the old actor calls ReleaseLease.
		time.Sleep(40 * time.Millisecond)
	}

	mgr.CloseIdleActors(time.Now().Add(time.Hour))
	if err := <-reopenDone; err != nil {
		t.Fatalf("concurrent ensureActor: %v", err)
	}

	mgr.mu.Lock()
	cur := mgr.actors[id]
	mgr.mu.Unlock()
	if cur == nil {
		t.Fatal("expected replacement actor to be loaded")
	}

	var active int
	var holder string
	if err := cur.store.DB().QueryRow(`SELECT active, holder_id FROM session_lease WHERE singleton_id = 1`).Scan(&active, &holder); err != nil {
		t.Fatalf("query session_lease: %v", err)
	}
	if active != 1 || holder != mgr.holderID {
		t.Fatalf("lease clobbered on replacement actor: active=%d holder=%q, want active=1 holder=%q", active, holder, mgr.holderID)
	}
}
