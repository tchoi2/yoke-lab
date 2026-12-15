//go:build !unix

package api

import "errors"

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
