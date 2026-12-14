package sessionmanager

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/store"
)

func TestArchiveSessionStopsActorLoopGoroutine(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("YOKE_HOME", tmp)
	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.ArchiveAfter = "720h"

	dstore, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer dstore.Close()

	mgr, err := New(cfg, dstore, nil)
	if err != nil {
		t.Fatalf("New manager: %v", err)
	}
	defer mgr.Close()

	workDir := filepath.Join(tmp, "work")
	_ = os.MkdirAll(workDir, 0o755)
	meta, err := mgr.CreateSession(CreateSessionReq{
		Title: "archive-goroutine-test",
		Kind:  store.KindStandard,
		Cwd:   workDir,
	}, false)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	act, err := mgr.ensureActor(meta.ID)
	if err != nil {
		t.Fatalf("ensureActor: %v", err)
	}
	subCh, unsub, err := mgr.Subscribe(meta.ID)
	if err != nil {
		t.Fatalf("Subscribe before archive: %v", err)
	}
	defer unsub()

	if err := mgr.ArchiveSession(meta.ID); err != nil {
		t.Fatalf("ArchiveSession: %v", err)
	}

	select {
	case <-act.doneCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("expected actor goroutine to exit on ArchiveSession")
	}

	// Open SSE subscriber channel must close cleanly on ArchiveSession
	select {
	case _, open := <-subCh:
		if open {
			t.Fatalf("expected subscriber channel to be closed on ArchiveSession")
		}
	case <-time.After(1 * time.Second):
		t.Fatalf("expected subscriber channel close notification")
	}

	// Subsequent Subscribe / Submit (e.g. SSE EventSource reconnect) must NOT resurrect a live actor!
	if _, _, err := mgr.Subscribe(meta.ID); err == nil {
		t.Fatalf("expected Subscribe on archived session to fail instead of resurrecting actor")
	}
	if _, err := mgr.Submit(meta.ID, store.DeliveryFollowUp, "test", "hello", nil); err == nil {
		t.Fatalf("expected Submit on archived session to fail")
	}
	mgr.mu.Lock()
	_, resurrected := mgr.actors[meta.ID]
	mgr.mu.Unlock()
	if resurrected {
		t.Fatalf("archived session actor was resurrected in m.actors")
	}
}
