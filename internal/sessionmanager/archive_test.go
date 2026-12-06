package sessionmanager

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tchoi2/tawl/internal/config"
	"github.com/tchoi2/tawl/internal/store"
)

func TestArchiveSessionStopsActorLoopGoroutine(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TAWL_HOME", tmp)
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

	if err := mgr.ArchiveSession(meta.ID); err != nil {
		t.Fatalf("ArchiveSession: %v", err)
	}

	select {
	case <-act.doneCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("expected actor goroutine to exit on ArchiveSession")
	}
}
