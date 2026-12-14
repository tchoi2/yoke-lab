package store

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestOpenStoresEnforce0600DBAnd0700DirsFreshAndUpgrade(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file permissions test")
	}

	// 1. Fresh creation: daemon.db + session.db and WAL/SHM siblings are 0600, dirs are 0700.
	freshDataDir := filepath.Join(t.TempDir(), "yoke-fresh")
	daemonDBPath := filepath.Join(freshDataDir, "daemon.db")
	ds, err := OpenDaemonStore(daemonDBPath)
	if err != nil {
		t.Fatalf("OpenDaemonStore fresh: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	assertPerm := func(path string, want os.FileMode) {
		t.Helper()
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat %s: %v", path, err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Fatalf("%s perm = %04o, want %04o", path, got, want)
		}
	}

	assertPerm(freshDataDir, 0o700)
	assertPerm(daemonDBPath, 0o600)
	for _, suf := range []string{"-wal", "-shm"} {
		if _, err := os.Stat(daemonDBPath + suf); err == nil {
			assertPerm(daemonDBPath+suf, 0o600)
		}
	}

	freshSessDir := filepath.Join(freshDataDir, "sessions", "ses-fresh")
	sessDBPath := filepath.Join(freshSessDir, "session.db")
	ss, err := OpenSessionStore(sessDBPath)
	if err != nil {
		t.Fatalf("OpenSessionStore fresh: %v", err)
	}
	t.Cleanup(func() { _ = ss.Close() })

	assertPerm(filepath.Join(freshDataDir, "sessions"), 0o700)
	assertPerm(freshSessDir, 0o700)
	assertPerm(sessDBPath, 0o600)
	for _, suf := range []string{"-wal", "-shm"} {
		if _, err := os.Stat(sessDBPath + suf); err == nil {
			assertPerm(sessDBPath+suf, 0o600)
		}
	}

	// 2. Upgrade from an old-format data dir where dirs are 0755 and pre-existing DB/WAL/SHM are 0644.
	legacyDataDir := filepath.Join(t.TempDir(), "yoke-legacy")
	legacySessionsDir := filepath.Join(legacyDataDir, "sessions")
	legacySessDir := filepath.Join(legacySessionsDir, "ses-old")
	if err := os.MkdirAll(legacySessDir, 0o755); err != nil {
		t.Fatalf("mkdir legacy: %v", err)
	}
	legacyDaemonDB := filepath.Join(legacyDataDir, "daemon.db")
	legacySessDB := filepath.Join(legacySessDir, "session.db")

	// Seed real SQLite DBs + WAL/SHM first, then loosen permissions to simulate old 0755/0644 state.
	dsSeed, err := OpenDaemonStore(legacyDaemonDB)
	if err != nil {
		t.Fatalf("seed legacy daemon.db: %v", err)
	}
	_ = dsSeed.Close()
	ssSeed, err := OpenSessionStore(legacySessDB)
	if err != nil {
		t.Fatalf("seed legacy session.db: %v", err)
	}
	_ = ssSeed.Close()

	// Ensure -wal and -shm files exist with loose 0644 perms before upgrade open.
	for _, p := range []string{
		legacyDaemonDB, legacyDaemonDB + "-wal", legacyDaemonDB + "-shm",
		legacySessDB, legacySessDB + "-wal", legacySessDB + "-shm",
	} {
		if _, err := os.Stat(p); os.IsNotExist(err) {
			if err := os.WriteFile(p, nil, 0o644); err != nil {
				t.Fatalf("touch %s: %v", p, err)
			}
		}
		if err := os.Chmod(p, 0o644); err != nil {
			t.Fatalf("chmod 0644 %s: %v", p, err)
		}
	}
	for _, d := range []string{legacyDataDir, legacySessionsDir, legacySessDir} {
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatalf("chmod 0755 %s: %v", d, err)
		}
	}

	// Re-open both stores (upgrade path): must tighten all dirs to 0700 and all DB/WAL/SHM to 0600.
	dsUp, err := OpenDaemonStore(legacyDaemonDB)
	if err != nil {
		t.Fatalf("OpenDaemonStore upgrade: %v", err)
	}
	t.Cleanup(func() { _ = dsUp.Close() })

	ssUp, err := OpenSessionStore(legacySessDB)
	if err != nil {
		t.Fatalf("OpenSessionStore upgrade: %v", err)
	}
	t.Cleanup(func() { _ = ssUp.Close() })

	for _, d := range []string{legacyDataDir, legacySessionsDir, legacySessDir} {
		assertPerm(d, 0o700)
	}
	for _, p := range []string{
		legacyDaemonDB, legacyDaemonDB + "-wal", legacyDaemonDB + "-shm",
		legacySessDB, legacySessDB + "-wal", legacySessDB + "-shm",
	} {
		if _, err := os.Stat(p); err == nil {
			assertPerm(p, 0o600)
		}
	}

	// 3. Tighten-only invariant: NEVER widen permissions (0400 file stays 0400; 0500 dir stays 0500).
	sentinelDir := filepath.Join(t.TempDir(), "ro-sentinel-dir")
	if err := os.MkdirAll(sentinelDir, 0o700); err != nil {
		t.Fatalf("mkdir sentinelDir: %v", err)
	}
	sentinelFile := filepath.Join(sentinelDir, "readonly.db")
	if err := os.WriteFile(sentinelFile, []byte("x"), 0o400); err != nil {
		t.Fatalf("write sentinelFile: %v", err)
	}
	if err := os.Chmod(sentinelFile, 0o400); err != nil {
		t.Fatalf("chmod 0400 sentinelFile: %v", err)
	}
	if err := tightenFilePerms(sentinelFile); err != nil {
		t.Fatalf("tightenFilePerms(0400): %v", err)
	}
	assertPerm(sentinelFile, 0o400)

	// 0755 file must strip execute + group/other bits down to 0600.
	execFile := filepath.Join(sentinelDir, "exec.db")
	if err := os.WriteFile(execFile, []byte("x"), 0o755); err != nil {
		t.Fatalf("write execFile: %v", err)
	}
	if err := os.Chmod(execFile, 0o755); err != nil {
		t.Fatalf("chmod 0755 execFile: %v", err)
	}
	if err := tightenFilePerms(execFile); err != nil {
		t.Fatalf("tightenFilePerms(0755): %v", err)
	}
	assertPerm(execFile, 0o600)

	if err := os.Chmod(sentinelDir, 0o500); err != nil {
		t.Fatalf("chmod 0500 sentinelDir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(sentinelDir, 0o700) })
	if err := tightenDirPerms(sentinelDir); err != nil {
		t.Fatalf("tightenDirPerms(0500): %v", err)
	}
	assertPerm(sentinelDir, 0o500)
}
