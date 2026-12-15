//go:build !unix

package c9ingest

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
)

type socketLock struct{}

func acquireSocketLock(string) (*socketLock, error) {
	return &socketLock{}, nil
}

func (*socketLock) Close() error { return nil }

func ensurePrivateSocketDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("c9ingest: mkdir %s: %w", dir, err)
	}
	realDir, rerr := filepath.EvalSymlinks(dir)
	if rerr != nil {
		return fmt.Errorf("c9ingest: resolve socket dir %s: %w", dir, rerr)
	}
	if filepath.Clean(realDir) != dir {
		return fmt.Errorf("c9ingest: refusing symlinked ancestor directory %q (resolves to %q)", dir, realDir)
	}
	return nil
}

func listenUnixPrivate(sockPath string) (net.Listener, error) {
	return net.Listen("unix", sockPath)
}
