package sessionmanager

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/c9ingest"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/store"
)

// Regression test (F11): RecordUntrustedTrajectoryEvent MUST reject archived sessions
// (ErrSessionArchived) AND MUST reject non-existent session IDs without creating orphan
// SQLite DB files on disk.
func TestRedTeam_SessionManager_RecordUntrustedTrajectoryEventWritesArchivedAndNonExistentSessions(t *testing.T) {
	tmp := t.TempDir()
	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.SocketPath = filepath.Join(tmp, "api.sock")
	cfg.Normalize()

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	mgr, err := New(cfg, ds, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mgr.Close)

	if _, err := mgr.CreateSession(CreateSessionReq{
		ID:    "ses-archived",
		Title: "Archived",
		Cwd:   tmp,
	}, false); err != nil {
		t.Fatal(err)
	}
	if err := mgr.ArchiveSession("ses-archived"); err != nil {
		t.Fatalf("ArchiveSession: %v", err)
	}

	errArch := mgr.RecordUntrustedTrajectoryEvent(adapter.Event{
		SessionID: "ses-archived",
		AgentID:   "agt-1",
		Type:      "hook.AfterArchive",
	})
	if !errors.Is(errArch, ErrSessionArchived) {
		t.Fatalf("expected ErrSessionArchived for archived session, got: %v", errArch)
	}

	errGhost := mgr.RecordUntrustedTrajectoryEvent(adapter.Event{
		SessionID: "ses-does-not-exist",
		AgentID:   "agt-ghost",
		Type:      "hook.GhostDB",
	})
	_, statGhost := os.Stat(cfg.SessionDBPath("ses-does-not-exist"))

	if errGhost == nil || statGhost == nil {
		t.Fatalf("ghost session write not blocked cleanly: ghostWriteErr=%v, ghostDBCreated=%v",
			errGhost, statGhost == nil)
	}
}

// Regression test (F11 concurrency): Concurrent RecordUntrustedTrajectoryEvent calls racing
// against ArchiveSession and CloseIdleActors MUST NOT race on closed SQLite handles (-race).
func TestRedTeam_SessionManager_RecordUntrustedTrajectoryEventConcurrentArchiveAndIdleClose(t *testing.T) {
	tmp := t.TempDir()
	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.SocketPath = filepath.Join(tmp, "api.sock")
	cfg.IdleCloseAfter = "1ms"
	cfg.Normalize()

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	mgr, err := New(cfg, ds, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mgr.Close)

	if _, err := mgr.CreateSession(CreateSessionReq{
		ID:    "ses-race",
		Title: "Race",
		Cwd:   tmp,
	}, false); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					_ = mgr.RecordUntrustedTrajectoryEvent(adapter.Event{
						SessionID: "ses-race",
						AgentID:   "agt-race",
						Type:      "hook.Concurrent",
					})
				}
			}
		}()
	}

	time.Sleep(15 * time.Millisecond)
	_ = mgr.CloseIdleActors(time.Now().Add(time.Hour))
	time.Sleep(10 * time.Millisecond)
	if err := mgr.ArchiveSession("ses-race"); err != nil {
		close(stop)
		wg.Wait()
		t.Fatalf("ArchiveSession: %v", err)
	}
	close(stop)
	wg.Wait()

	if err := mgr.RecordUntrustedTrajectoryEvent(adapter.Event{
		SessionID: "ses-race",
		AgentID:   "agt-race",
		Type:      "hook.PostArchive",
	}); !errors.Is(err, ErrSessionArchived) {
		t.Fatalf("expected ErrSessionArchived after concurrent archive, got %v", err)
	}
}

// Regression test (F14): Archiving a session OR retiring an agent MUST automatically revoke
// the session's C9 ingest tokens via SetSessionTokenRevoker.
func TestRedTeam_SessionManager_ArchiveAndRetireRevokeC9Tokens(t *testing.T) {
	tmp := t.TempDir()
	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.SocketPath = filepath.Join(tmp, "api.sock")
	cfg.Normalize()

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	mgr, err := New(cfg, ds, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mgr.Close)

	reg := c9ingest.NewTokenRegistry()
	mgr.SetSessionTokenRevoker(reg.RevokeSession)

	// 1. ArchiveSession revokes the session's C9 token.
	if _, err := mgr.CreateSession(CreateSessionReq{
		ID:    "ses-rev-arch",
		Title: "Archive Revoke",
		Cwd:   tmp,
	}, false); err != nil {
		t.Fatal(err)
	}
	tokArch, err := reg.Issue("ws-arch", "ses-rev-arch", "agt-arch")
	if err != nil {
		t.Fatal(err)
	}
	if _, active := reg.Validate(tokArch); !active {
		t.Fatal("expected tokArch active before archive")
	}
	if err := mgr.ArchiveSession("ses-rev-arch"); err != nil {
		t.Fatalf("ArchiveSession: %v", err)
	}
	if _, active := reg.Validate(tokArch); active {
		t.Fatal("C9 ingest token remained active after ArchiveSession")
	}
	if !reg.IsKnownToken(tokArch) {
		t.Fatal("expected revoked token to remain remembered by IsKnownToken for 403 defense-in-depth")
	}

	// 2. RetireAgent revokes the retired agent's ActiveSessionID C9 token.
	if _, err := mgr.CreateSession(CreateSessionReq{
		ID:    "ses-rev-retire",
		Title: "Retire Revoke",
		Cwd:   tmp,
	}, false); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := ds.UpsertManagedAgent(store.Agent{
		ID:              "agt-rev-retire",
		Name:            "worker-retire",
		Kind:            "worker",
		Harness:         "yoke-native",
		State:           store.AgentStateSleeping,
		ActiveSessionID: "ses-rev-retire",
	}, "", tmp, now); err != nil {
		t.Fatal(err)
	}
	tokRetire, err := reg.Issue("ws-ret", "ses-rev-retire", "agt-rev-retire")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.RetireAgent("agt-rev-retire", store.RetireRejectIfActive); err != nil {
		t.Fatalf("RetireAgent: %v", err)
	}
	if _, active := reg.Validate(tokRetire); active {
		t.Fatal("C9 ingest token remained active after RetireAgent")
	}
}
