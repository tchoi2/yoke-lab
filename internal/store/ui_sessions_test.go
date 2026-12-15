package store

import (
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestDaemonStore_UISessionsPersistenceDeleteAllMetaAndLegacyMigration(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "daemon.db")

	// 1. Pre-seed a legacy ui_sessions table containing the redundant csrf_hash NOT NULL column
	//    to verify OpenDaemonStore safely drops it without breaking existing daemon.db files.
	rawDB, err := sql.Open("sqlite", "file:"+dbPath)
	if err != nil {
		t.Fatalf("sql.Open(legacy): %v", err)
	}
	if _, err := rawDB.Exec(`
		CREATE TABLE ui_sessions (
			token_hash          TEXT PRIMARY KEY,
			principal           TEXT NOT NULL,
			csrf_hash           TEXT NOT NULL,
			created_at          TEXT NOT NULL,
			last_seen_at        TEXT NOT NULL,
			expires_at          TEXT NOT NULL,
			absolute_expires_at TEXT NOT NULL
		);
		INSERT INTO ui_sessions (token_hash, principal, csrf_hash, created_at, last_seen_at, expires_at, absolute_expires_at)
		VALUES ('legacy_tok', 'local:uid=1000', 'legacy_csrf', '2026-12-15T08:00:00.000000000Z', '2026-12-15T08:00:00.000000000Z', '2026-12-15T20:00:00.000000000Z', '2026-12-22T08:00:00.000000000Z');
	`); err != nil {
		_ = rawDB.Close()
		t.Fatalf("seed legacy ui_sessions: %v", err)
	}
	_ = rawDB.Close()

	ds, err := OpenDaemonStore(dbPath)
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}

	// Legacy row survived migration cleanly.
	if leg, lerr := ds.GetUISession("legacy_tok"); lerr != nil || leg.Principal != "local:uid=1000" {
		t.Fatalf("expected legacy session after migration: got=%+v err=%v", leg, lerr)
	}

	now := time.Date(2026, 12, 15, 8, 0, 0, 0, time.UTC)
	sess := UISession{
		TokenHash:         "hash_tok_1",
		Principal:         "local:uid=1000",
		CreatedAt:         formatUISessionTime(now),
		LastSeenAt:        formatUISessionTime(now),
		ExpiresAt:         formatUISessionTime(now.Add(12 * time.Hour)),
		AbsoluteExpiresAt: formatUISessionTime(now.Add(7 * 24 * time.Hour)),
	}
	if err := ds.CreateUISession(sess); err != nil {
		t.Fatalf("CreateUISession: %v", err)
	}

	expiredSess := UISession{
		TokenHash:         "hash_tok_expired",
		Principal:         "local:uid=1000",
		CreatedAt:         formatUISessionTime(now.Add(-24 * time.Hour)),
		LastSeenAt:        formatUISessionTime(now.Add(-24 * time.Hour)),
		ExpiresAt:         formatUISessionTime(now.Add(-1 * time.Hour)),
		AbsoluteExpiresAt: formatUISessionTime(now.Add(6 * 24 * time.Hour)),
	}
	if err := ds.CreateUISession(expiredSess); err != nil {
		t.Fatalf("CreateUISession(expired): %v", err)
	}

	if err := ds.TouchUISession("hash_tok_1", now.Add(30*time.Minute), now.Add(12*time.Hour+30*time.Minute)); err != nil {
		t.Fatalf("TouchUISession: %v", err)
	}

	if err := ds.SetDaemonMeta("test_key", "val_1"); err != nil {
		t.Fatalf("SetDaemonMeta: %v", err)
	}
	if err := ds.SetDaemonMeta("test_key", "val_2"); err != nil {
		t.Fatalf("SetDaemonMeta(update): %v", err)
	}

	if err := ds.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Reopen DB to verify persistence across daemon restart.
	ds2, err := OpenDaemonStore(dbPath)
	if err != nil {
		t.Fatalf("OpenDaemonStore(reopen): %v", err)
	}
	defer ds2.Close()

	if v, merr := ds2.GetDaemonMeta("test_key"); merr != nil || v != "val_2" {
		t.Fatalf("GetDaemonMeta after reopen = %q, %v; want val_2", v, merr)
	}
	if _, merr := ds2.GetDaemonMeta("missing_key"); !errors.Is(merr, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing meta key, got %v", merr)
	}

	got, err := ds2.GetUISession("hash_tok_1")
	if err != nil {
		t.Fatalf("GetUISession after reopen: %v", err)
	}
	if got.Principal != "local:uid=1000" {
		t.Fatalf("unexpected persisted UISession: %+v", got)
	}
	if got.LastSeenAt != formatUISessionTime(now.Add(30*time.Minute)) {
		t.Fatalf("TouchUISession not persisted: got LastSeenAt=%q", got.LastSeenAt)
	}

	pruned, err := ds2.PruneExpiredUISessions(now)
	if err != nil {
		t.Fatalf("PruneExpiredUISessions: %v", err)
	}
	if pruned != 1 {
		t.Fatalf("PruneExpiredUISessions pruned=%d, want 1", pruned)
	}
	if _, err := ds2.GetUISession("hash_tok_expired"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for pruned session, got %v", err)
	}

	// DeleteAllUISessions clears all remaining sessions (legacy_tok + hash_tok_1).
	deleted, err := ds2.DeleteAllUISessions()
	if err != nil {
		t.Fatalf("DeleteAllUISessions: %v", err)
	}
	if deleted != 2 {
		t.Fatalf("DeleteAllUISessions deleted=%d, want 2", deleted)
	}
	if _, err := ds2.GetUISession("hash_tok_1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after DeleteAllUISessions, got %v", err)
	}
}
