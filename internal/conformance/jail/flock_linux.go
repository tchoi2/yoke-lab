//go:build linux

package jail

import (
	"errors"
	"os"
	"syscall"
)

// isFlockHeld reports whether another open file description currently holds an
// exclusive flock(2) on path. This works across PID, user, and mount namespaces
// because the kernel releases flock automatically the instant the holding
// process exits or is killed.
func isFlockHeld(path string) bool {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if err != nil {
		return errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN)
	}
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return false
}
