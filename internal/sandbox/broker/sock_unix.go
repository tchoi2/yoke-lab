//go:build unix

package broker

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"syscall"

	"golang.org/x/sys/unix"
)

// ensurePrivateSocketDir ensures dir exists as a safe parent directory for the
// host egress broker Unix domain socket without weakening pre-existing dirs:
//   - Missing path components are created with mode 0700 (explicitly chmodded
//     so process umask never weakens them).
//   - Symlinked directories and pre-existing group/world-writable directories
//     (mode & 0022 != 0) are rejected fail-closed.
func ensurePrivateSocketDir(dir string) error {
	dir = filepath.Clean(dir)
	var missing []string
	cur := dir
	for {
		var (
			fi  os.FileInfo
			err error
		)
		if cur == dir {
			fi, err = os.Lstat(cur)
		} else {
			fi, err = os.Stat(cur)
		}
		if err == nil {
			if cur == dir && fi.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("refusing symlinked egress broker socket dir %q", dir)
			}
			if !fi.IsDir() {
				return fmt.Errorf("egress broker socket parent %q is not a directory", cur)
			}
			break
		}
		if !os.IsNotExist(err) {
			return fmt.Errorf("stat egress broker socket dir %q: %w", cur, err)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return fmt.Errorf("stat egress broker socket dir %q: %w", cur, err)
		}
		missing = append(missing, cur)
		cur = parent
	}

	for i := len(missing) - 1; i >= 0; i-- {
		target := missing[i]
		if err := os.Mkdir(target, 0o700); err != nil {
			if os.IsExist(err) {
				fi, serr := os.Lstat(target)
				if serr != nil {
					return fmt.Errorf("stat egress broker socket dir %q: %w", target, serr)
				}
				if fi.Mode()&os.ModeSymlink != 0 {
					return fmt.Errorf("refusing symlinked egress broker socket dir %q", target)
				}
				if !fi.IsDir() {
					return fmt.Errorf("egress broker socket parent %q is not a directory", target)
				}
				continue
			}
			return fmt.Errorf("mkdir egress broker socket dir %q: %w", target, err)
		}
		if err := os.Chmod(target, 0o700); err != nil {
			return fmt.Errorf("chmod 0700 egress broker socket dir %q: %w", target, err)
		}
	}

	fi, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("stat egress broker socket dir %q: %w", dir, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlinked egress broker socket dir %q", dir)
	}
	if !fi.IsDir() {
		return fmt.Errorf("egress broker socket parent %q is not a directory", dir)
	}
	if perm := fi.Mode().Perm(); perm&0o022 != 0 {
		return fmt.Errorf("refusing to bind egress broker unix socket in group/world-writable directory %q (mode %04o)", dir, perm)
	}
	return nil
}

// listenUnixPrivate binds a Unix domain socket with a pre-bind fchmod(0600)
// control hook (honored on Linux before the socket inode becomes visible in the
// directory), eliminating any umask/chmod race window.
func listenUnixPrivate(sockPath string) (net.Listener, error) {
	lc := net.ListenConfig{
		Control: func(_, _ string, c syscall.RawConn) error {
			var fchmodErr error
			if err := c.Control(func(fd uintptr) {
				if ferr := unix.Fchmod(int(fd), 0o600); ferr != nil {
					if runtime.GOOS == "linux" || (!errors.Is(ferr, unix.EINVAL) && !errors.Is(ferr, unix.EOPNOTSUPP) && !errors.Is(ferr, unix.ENOTSUP)) {
						fchmodErr = fmt.Errorf("fchmod 0600 unix socket: %w", ferr)
					}
				}
			}); err != nil {
				return err
			}
			return fchmodErr
		},
	}
	return lc.Listen(context.Background(), "unix", sockPath)
}
