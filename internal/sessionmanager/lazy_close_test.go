package sessionmanager

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/tchoi2/tawl/internal/config"
	"github.com/tchoi2/tawl/internal/provider"
	"github.com/tchoi2/tawl/internal/store"
)

func countOpenFDs(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatalf("read /proc/self/fd: %v", err)
	}
	return len(entries)
}

func TestLazySessionDBCloseReleasesFDsAndReopensTransparently(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TAWL_HOME", tmp)

	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.IdleCloseAfter = "1m"

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()

	mp := &mockProvider{
		fn: func(req provider.GenerateRequest) provider.GenerateResult {
			return provider.GenerateResult{
				Parts:        []store.MessagePart{{Text: "woke up cleanly"}},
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

	var baselineFDs int
	if runtime.GOOS == "linux" {
		baselineFDs = countOpenFDs(t)
	}

	const sessionCount = 24
	for i := 0; i < sessionCount; i++ {
		_, err := mgr.CreateSession(CreateSessionReq{
			ID:    fmt.Sprintf("idle-ses-%02d", i),
			Title: fmt.Sprintf("Idle %d", i),
			Kind:  store.KindStandard,
			Cwd:   tmp,
		}, false)
		if err != nil {
			t.Fatalf("CreateSession %d: %v", i, err)
		}
	}

	if got := mgr.LoadedActorCount(); got != sessionCount {
		t.Fatalf("LoadedActorCount=%d, want %d", got, sessionCount)
	}

	// Keep one session subscribed to verify active subscribers pin the actor open.
	_, unsub, err := mgr.Subscribe("idle-ses-00")
	if err != nil {
		t.Fatalf("Subscribe(idle-ses-00): %v", err)
	}

	closed := mgr.CloseIdleActors(time.Now().Add(5 * time.Minute))
	if closed != sessionCount-1 {
		t.Fatalf("CloseIdleActors closed=%d, want %d (1 pinned by subscriber)", closed, sessionCount-1)
	}
	if got := mgr.LoadedActorCount(); got != 1 {
		t.Fatalf("LoadedActorCount=%d, want 1", got)
	}

	unsub()
	closed2 := mgr.CloseIdleActors(time.Now().Add(5 * time.Minute))
	if closed2 != 1 {
		t.Fatalf("second CloseIdleActors closed=%d, want 1", closed2)
	}
	if got := mgr.LoadedActorCount(); got != 0 {
		t.Fatalf("LoadedActorCount=%d, want 0", got)
	}

	if runtime.GOOS == "linux" {
		afterFDs := countOpenFDs(t)
		if delta := afterFDs - baselineFDs; delta > 3 {
			t.Fatalf("FD leak after closing %d idle sessions: baseline=%d after=%d (delta=%d)", sessionCount, baselineFDs, afterFDs, delta)
		}
	}

	if _, err := mgr.Submit("idle-ses-05", store.DeliveryFollowUp, "test", "hello again", nil); err != nil {
		t.Fatalf("Submit to closed idle session: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		row, err := ds.GetSessionIndex("idle-ses-05")
		if err == nil && row.TotalRuns >= 1 && row.ActiveStatus == "idle" {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("reopened session did not complete turn within 5s")
}

func TestRecoverExistingSessionsSkipsSettledIdleOnBoot(t *testing.T) {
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
			return provider.GenerateResult{Parts: []store.MessagePart{{Text: "ok"}}}
		},
	}

	mgr1, err := New(cfg, ds, mp)
	if err != nil {
		t.Fatalf("mgr1 New: %v", err)
	}
	for i := 0; i < 5; i++ {
		if _, err := mgr1.CreateSession(CreateSessionReq{
			ID:    fmt.Sprintf("boot-idle-%d", i),
			Title: "Boot Idle",
			Kind:  store.KindStandard,
			Cwd:   tmp,
		}, false); err != nil {
			t.Fatalf("CreateSession: %v", err)
		}
	}
	mgr1.Close()

	mgr2, err := New(cfg, ds, mp)
	if err != nil {
		t.Fatalf("mgr2 New: %v", err)
	}
	defer mgr2.Close()

	if got := mgr2.LoadedActorCount(); got != 0 {
		t.Fatalf("LoadedActorCount after restart=%d, want 0 for settled idle sessions", got)
	}
}

func TestRecoverExistingSessionsOpensStaleIndexWithPendingFollowUp(t *testing.T) {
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
			return provider.GenerateResult{Parts: []store.MessagePart{{Text: "recovered follow-up"}}}
		},
	}

	mgr1, err := New(cfg, ds, mp)
	if err != nil {
		t.Fatalf("mgr1 New: %v", err)
	}
	if _, err := mgr1.CreateSession(CreateSessionReq{
		ID:    "stale-idx-1",
		Title: "Stale Index",
		Kind:  store.KindStandard,
		Cwd:   tmp,
	}, false); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	mgr1.Close()

	// Simulate a crash/external enqueue where session.db has a queued follow-up
	// while daemon.db sessions_index still says is_settled=1, active_status='idle'.
	st, err := store.OpenSessionStore(cfg.SessionDBPath("stale-idx-1"))
	if err != nil {
		t.Fatalf("OpenSessionStore: %v", err)
	}
	if _, err := st.EnqueueTypedSubmission("root", store.SubKindRequest, store.DeliveryFollowUp, "test", "wake on boot", nil); err != nil {
		_ = st.Close()
		t.Fatalf("EnqueueTypedSubmission: %v", err)
	}
	_ = st.Close()

	mgr2, err := New(cfg, ds, mp)
	if err != nil {
		t.Fatalf("mgr2 New: %v", err)
	}
	defer mgr2.Close()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		row, rerr := ds.GetSessionIndex("stale-idx-1")
		if rerr == nil && row.TotalRuns >= 1 && row.ActiveStatus == "idle" {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("stale-index session with pending follow-up was skipped on boot (LoadedActorCount=%d)", mgr2.LoadedActorCount())
}
