//go:build unix

package api

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

// ErrDataDirLocked is returned when another yoke daemon already holds the
// exclusive flock on a DataDir.
var ErrDataDirLocked = errors.New("data directory is already locked by another yoke daemon")

// DataDirLock holds an exclusive non-blocking flock on <DataDir>/.daemon.lock.
type DataDirLock struct {
	mu   sync.Mutex
	f    *os.File
	path string
}

// AcquireDataDirLock acquires an exclusive non-blocking flock on <dataDir>/.daemon.lock.
// It fails closed with ErrDataDirLocked if another live process already holds the lock.
// If dataDir is empty, it returns (nil, nil).
func AcquireDataDirLock(dataDir string) (*DataDirLock, error) {
	dataDir = strings.TrimSpace(dataDir)
	if dataDir == "" {
		return nil, nil
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create data_dir %q: %w", dataDir, err)
	}
	lockPath := filepath.Join(dataDir, ".daemon.lock")
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open daemon lock %q: %w", lockPath, err)
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			return nil, fmt.Errorf("%w: %s", ErrDataDirLocked, dataDir)
		}
		return nil, fmt.Errorf("lock daemon dir %q: %w", lockPath, err)
	}
	// Best-effort PID record for operator diagnostics.
	_ = f.Truncate(0)
	_, _ = f.Seek(0, 0)
	_, _ = fmt.Fprintf(f, "%d\n", os.Getpid())
	return &DataDirLock{f: f, path: lockPath}, nil
}

// Close releases the flock and closes the lock file descriptor.
// The lock file path itself is intentionally never unlinked to avoid flock inode races.
func (l *DataDirLock) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	f := l.f
	l.f = nil
	l.mu.Unlock()
	if f == nil {
		return nil
	}
	_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
	return f.Close()
}
