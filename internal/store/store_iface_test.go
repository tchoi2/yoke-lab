package store

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestDaemonStoreImplementsStoreAndKeepsPragmas(t *testing.T) {
	tmp := t.TempDir()
	ds, err := OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()

	// Compile-time & runtime interface satisfaction check.
	var s Store = ds

	if err := s.UpsertSessionIndex(SessionIndexRow{
		SessionMeta: SessionMeta{ID: "ses-iface-1", Title: "Interface Check", Kind: KindStandard, Cwd: tmp},
	}); err != nil {
		t.Fatalf("UpsertSessionIndex via Store: %v", err)
	}
	got, err := s.GetSessionIndex("ses-iface-1")
	if err != nil || got.ID != "ses-iface-1" {
		t.Fatalf("GetSessionIndex via Store: got=%+v err=%v", got, err)
	}

	var journalMode string
	if err := ds.db.QueryRow(`PRAGMA journal_mode`).Scan(&journalMode); err != nil {
		t.Fatalf("pragma journal_mode: %v", err)
	}
	if !strings.EqualFold(journalMode, "wal") {
		t.Fatalf("daemon.db journal_mode=%q, want wal", journalMode)
	}

	var syncMode int
	if err := ds.db.QueryRow(`PRAGMA synchronous`).Scan(&syncMode); err != nil {
		t.Fatalf("pragma synchronous: %v", err)
	}
	if syncMode != 1 {
		t.Fatalf("daemon.db synchronous=%d, want 1 (NORMAL, unchanged in M1b)", syncMode)
	}
}
