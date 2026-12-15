//go:build !unix

package api

import (
	"errors"
	"net"
	"os"
)

// ErrDataDirLocked is returned when another yoke daemon already holds the
// exclusive lock on a DataDir.
var ErrDataDirLocked = errors.New("data directory is already locked by another yoke daemon")

// DataDirLock represents an exclusive lock on a DataDir.
type DataDirLock struct{}

// AcquireDataDirLock is a no-op on non-Unix platforms.
func AcquireDataDirLock(string) (*DataDirLock, error) {
	return &DataDirLock{}, nil
}

// Close releases the DataDirLock.
func (*DataDirLock) Close() error { return nil }

type socketLock struct{}

func acquireSocketLock(string) (*socketLock, error) {
	return &socketLock{}, nil
}

func (*socketLock) Close() error { return nil }

func ensurePrivateSocketDir(dir string) error {
	return os.MkdirAll(dir, 0o700)
}

func listenUnixPrivate(sockPath string) (net.Listener, error) {
	return net.Listen("unix", sockPath)
}
