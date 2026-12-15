//go:build unix

package c9ingest

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

// socketLock holds an exclusive non-blocking flock on <sock>.lock for the
// lifetime of a bound ingest Unix socket, serializing probe, stale-unlink, bind, and Close.
type socketLock struct {
	mu   sync.Mutex
	f    *os.File
	path string
	info os.FileInfo
}

func openLockFileNoFollow(lockPath string) (*os.File, error) {
	for {
		fd, err := unix.Open(lockPath, unix.O_CREAT|unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return nil, err
		}
		return os.NewFile(uintptr(fd), lockPath), nil
	}
}

func flockNonBlocking(fd int) error {
	for {
		err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		return err
	}
}

func acquireSocketLock(sockPath string) (*socketLock, error) {
	lockPath := sockPath + ".lock"
	const maxAttempts = 8
	for attempt := 0; attempt < maxAttempts; attempt++ {
		f, err := openLockFileNoFollow(lockPath)
		if err != nil {
			return nil, fmt.Errorf("c9ingest: open socket lock %q: %w", lockPath, err)
		}
		if err := flockNonBlocking(int(f.Fd())); err != nil {
			_ = f.Close()
			if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
				return nil, fmt.Errorf("c9ingest: unix socket %q is already active (socket lock held by another listener)", sockPath)
			}
			return nil, fmt.Errorf("c9ingest: lock unix socket %q: %w", lockPath, err)
		}
		fdInfo, ferr := f.Stat()
		pathInfo, perr := os.Lstat(lockPath)
		if ferr != nil || perr != nil || !os.SameFile(fdInfo, pathInfo) {
			_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
			_ = f.Close()
			continue
		}
		_ = f.Truncate(0)
		_, _ = f.Seek(0, 0)
		_, _ = fmt.Fprintf(f, "%d\n", os.Getpid())
		return &socketLock{f: f, path: lockPath, info: fdInfo}, nil
	}
	return nil, fmt.Errorf("c9ingest: unix socket %q is already active (socket lock contended during handoff)", sockPath)
}

func (l *socketLock) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	f := l.f
	path := l.path
	info := l.info
	l.f = nil
	l.mu.Unlock()
	if f == nil {
		return nil
	}
	if path != "" && info != nil {
		if curFI, err := os.Lstat(path); err == nil && os.SameFile(info, curFI) {
			_ = os.Remove(path)
		}
	}
	_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
	return f.Close()
}

// ensurePrivateSocketDir ensures dir exists without symlinked ancestors and
// without ever modifying permissions on pre-existing directories:
//   - Missing path components are created with mode 0700 (chmodded only for dirs
//     created by this call).
//   - Pre-existing group-writable or world-writable directories (mode & 0022 != 0)
//     are rejected fail-closed with an actionable error.
//   - Pre-existing non-group/world-writable directories (e.g. 0755, 0750, 0700)
//     are accepted with their permissions left untouched.
func ensurePrivateSocketDir(dir string) error {
	dir = filepath.Clean(dir)
	var missing []string
	cur := dir
	for {
		fi, err := os.Lstat(cur)
		if err == nil {
			if fi.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("c9ingest: refusing symlinked ancestor directory %q", cur)
			}
			if !fi.IsDir() {
				return fmt.Errorf("c9ingest: socket parent %q is not a directory", cur)
			}
			break
		}
		if !os.IsNotExist(err) {
			return fmt.Errorf("c9ingest: stat socket dir %s: %w", cur, err)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return fmt.Errorf("c9ingest: stat socket dir %s: %w", cur, err)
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
					return fmt.Errorf("c9ingest: stat socket dir %s: %w", target, serr)
				}
				if fi.Mode()&os.ModeSymlink != 0 {
					return fmt.Errorf("c9ingest: refusing symlinked socket dir %q", target)
				}
				if !fi.IsDir() {
					return fmt.Errorf("c9ingest: socket parent %q is not a directory", target)
				}
				continue
			}
			return fmt.Errorf("c9ingest: mkdir %s: %w", target, err)
		}
		if err := os.Chmod(target, 0o700); err != nil {
			return fmt.Errorf("c9ingest: chmod 0700 socket dir %s: %w", target, err)
		}
	}

	realDir, rerr := filepath.EvalSymlinks(dir)
	if rerr != nil {
		return fmt.Errorf("c9ingest: resolve socket dir %s: %w", dir, rerr)
	}
	if filepath.Clean(realDir) != dir {
		return fmt.Errorf("c9ingest: refusing symlinked ancestor directory %q (resolves to %q)", dir, realDir)
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("c9ingest: stat socket dir %s: %w", dir, err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("c9ingest: socket parent %q is not a directory", dir)
	}
	if perm := fi.Mode().Perm(); perm&0o022 != 0 {
		return fmt.Errorf("c9ingest: refusing to bind unix socket in group/world-writable directory %q (mode %04o): place the socket in a private 0700 directory or run chmod 0700 %q", dir, perm, dir)
	}
	return nil
}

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
