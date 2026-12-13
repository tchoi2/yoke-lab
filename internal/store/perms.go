package store

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

func isMemoryOrURIDBPath(dbPath string) bool {
	p := strings.TrimSpace(dbPath)
	return p == "" || p == ":memory:" || strings.HasPrefix(p, "file:")
}

func shouldTightenDir(dir string) bool {
	clean := filepath.Clean(dir)
	if clean == "" || clean == "." || clean == "/" || clean == string(filepath.Separator) {
		return false
	}
	for _, skip := range []string{"/tmp", "/var/tmp", filepath.Clean(os.TempDir())} {
		if skip != "" && clean == skip {
			return false
		}
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" && clean == filepath.Clean(home) {
		return false
	}
	return true
}

// tightenDirPerms restricts an existing directory's permissions to at most 0700
// (curPerm & 0o700). It strips group/other bits without ever widening permissions.
func tightenDirPerms(dir string) error {
	clean := filepath.Clean(dir)
	if !shouldTightenDir(clean) {
		return nil
	}
	info, err := os.Lstat(clean)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if !info.IsDir() {
		return nil
	}
	cur := info.Mode().Perm()
	want := cur & 0o700
	if want == cur {
		return nil
	}
	return os.Chmod(clean, want)
}

// tightenFilePerms restricts an existing regular file's permissions to at most 0600
// (curPerm & 0o600). It strips execute and group/other bits without ever widening permissions.
func tightenFilePerms(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if !info.Mode().IsRegular() {
		return nil
	}
	cur := info.Mode().Perm()
	want := cur & 0o600
	if want == cur {
		return nil
	}
	return os.Chmod(path, want)
}

// precreatePrivateFile creates path with mode 0600 if it does not yet exist, avoiding
// any window where SQLite creates a new database file under the process umask (e.g. 0644).
func precreatePrivateFile(path string) error {
	if isMemoryOrURIDBPath(path) {
		return nil
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		return nil
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil
		}
		return err
	}
	return f.Close()
}

// tightenSQLiteFiles tightens the main SQLite database file (returning any error)
// and best-effort tightens sibling -wal and -shm files to at most 0600.
func tightenSQLiteFiles(dbPath string) error {
	if isMemoryOrURIDBPath(dbPath) {
		return nil
	}
	if err := tightenFilePerms(dbPath); err != nil {
		return err
	}
	_ = tightenFilePerms(dbPath + "-wal")
	_ = tightenFilePerms(dbPath + "-shm")
	return nil
}

func tightenDaemonDirs(dbPath string) error {
	if isMemoryOrURIDBPath(dbPath) {
		return nil
	}
	dataDir := filepath.Dir(filepath.Clean(dbPath))
	if err := tightenDirPerms(dataDir); err != nil {
		return err
	}
	_ = tightenDirPerms(filepath.Join(dataDir, "sessions"))
	return nil
}

func tightenSessionDirs(dbPath string) error {
	if isMemoryOrURIDBPath(dbPath) {
		return nil
	}
	sessionDir := filepath.Dir(filepath.Clean(dbPath))
	if err := tightenDirPerms(sessionDir); err != nil {
		return err
	}
	parent := filepath.Dir(sessionDir)
	if filepath.Base(parent) == "sessions" {
		if err := tightenDirPerms(parent); err != nil {
			return err
		}
		if err := tightenDirPerms(filepath.Dir(parent)); err != nil {
			return err
		}
	}
	return nil
}
