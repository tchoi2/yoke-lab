//go:build !unix

package wsd

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
)

func ensurePrivateHookSocketDir(dir string) error {
	if err := os.MkdirAll(filepath.Clean(dir), 0o700); err != nil {
		return fmt.Errorf("wsd mkdir hook socket dir %q: %w", dir, err)
	}
	return nil
}

func listenUnixPrivate(sockPath string) (net.Listener, error) {
	return net.Listen("unix", sockPath)
}

func validateHookFIFOPath(fifoPath string) (string, error) {
	absFIFO, err := filepath.Abs(fifoPath)
	if err != nil {
		return "", fmt.Errorf("wsd resolve hook fifo %q: %w", fifoPath, err)
	}
	absFIFO = filepath.Clean(absFIFO)
	if err := ensurePrivateHookSocketDir(filepath.Dir(absFIFO)); err != nil {
		return "", err
	}
	if fi, err := os.Lstat(absFIFO); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("wsd refusing symlink hook fifo path %q", absFIFO)
		}
		if fi.Mode()&os.ModeNamedPipe == 0 {
			return "", fmt.Errorf("wsd refusing non-fifo hook path %q", absFIFO)
		}
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("wsd stat hook fifo %q: %w", absFIFO, err)
	}
	return absFIFO, nil
}

func openValidatedHookFIFO(fifoPath string) (*os.File, error) {
	return os.OpenFile(fifoPath, os.O_RDONLY, 0)
}
