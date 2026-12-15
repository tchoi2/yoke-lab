//go:build unix

package api

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"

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
	f, err := openLockFileNoFollow(lockPath)
	if err != nil {
		return nil, fmt.Errorf("open daemon lock %q: %w", lockPath, err)
	}
	if err := flockNonBlocking(int(f.Fd())); err != nil {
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

// Enforced reports whether this DataDirLock actively holds an OS-enforced exclusive flock.
func (l *DataDirLock) Enforced() bool {
	if l == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.f != nil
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

// socketLock holds an exclusive non-blocking flock on <sock>.lock for the
// lifetime of a bound Unix socket, serializing probe, stale-unlink, bind, and Close.
type socketLock struct {
	mu   sync.Mutex
	f    *os.File
	path string
	info os.FileInfo
}

func acquireSocketLock(sockPath string) (*socketLock, error) {
	lockPath := sockPath + ".lock"
	const maxAttempts = 8
	for attempt := 0; attempt < maxAttempts; attempt++ {
		f, err := openLockFileNoFollow(lockPath)
		if err != nil {
			return nil, fmt.Errorf("open socket lock %q: %w", lockPath, err)
		}
		if err := flockNonBlocking(int(f.Fd())); err != nil {
			_ = f.Close()
			if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
				return nil, fmt.Errorf("%w: %s (another daemon holds the socket lock)", ErrSocketInUse, sockPath)
			}
			return nil, fmt.Errorf("lock unix socket %q: %w", lockPath, err)
		}
		fdInfo, ferr := f.Stat()
		pathInfo, perr := os.Lstat(lockPath)
		if ferr != nil || perr != nil || !os.SameFile(fdInfo, pathInfo) {
			// The lock file was unlinked by a closing owner before we acquired flock;
			// release this orphaned inode and retry against the live path.
			_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
			_ = f.Close()
			continue
		}
		_ = f.Truncate(0)
		_, _ = f.Seek(0, 0)
		_, _ = fmt.Fprintf(f, "%d\n", os.Getpid())
		return &socketLock{f: f, path: lockPath, info: fdInfo}, nil
	}
	return nil, fmt.Errorf("%w: %s (socket lock contended during handoff)", ErrSocketInUse, sockPath)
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
	// Unlink only our locked inode while still holding the exclusive flock so no
	// racing opener can treat an orphaned inode as authoritative.
	if path != "" && info != nil {
		if curFI, err := os.Lstat(path); err == nil && os.SameFile(info, curFI) {
			_ = os.Remove(path)
		}
	}
	_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
	return f.Close()
}

// ensurePrivateSocketDir ensures dir exists as a safe parent directory for a Unix
// domain socket without ever modifying permissions on pre-existing directories:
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
				return fmt.Errorf("refusing symlinked socket dir %q", dir)
			}
			if !fi.IsDir() {
				return fmt.Errorf("socket parent %q is not a directory", cur)
			}
			break
		}
		if !os.IsNotExist(err) {
			return fmt.Errorf("stat socket dir %q: %w", cur, err)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return fmt.Errorf("stat socket dir %q: %w", cur, err)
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
					return fmt.Errorf("stat socket dir %q: %w", target, serr)
				}
				if fi.Mode()&os.ModeSymlink != 0 {
					return fmt.Errorf("refusing symlinked socket dir %q", target)
				}
				if !fi.IsDir() {
					return fmt.Errorf("socket parent %q is not a directory", target)
				}
				continue
			}
			return fmt.Errorf("mkdir socket dir %q: %w", target, err)
		}
		if err := os.Chmod(target, 0o700); err != nil {
			return fmt.Errorf("chmod 0700 socket dir %q: %w", target, err)
		}
	}

	fi, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("stat socket dir %q: %w", dir, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlinked socket dir %q", dir)
	}
	if !fi.IsDir() {
		return fmt.Errorf("socket parent %q is not a directory", dir)
	}
	if perm := fi.Mode().Perm(); perm&0o022 != 0 {
		return fmt.Errorf("refusing to bind unix socket in group/world-writable directory %q (mode %04o): place the socket in a private 0700 directory or run chmod 0700 %q", dir, perm, dir)
	}
	return nil
}

// listenUnixPrivate binds a Unix domain socket with a pre-bind fchmod(0600)
// control hook (honored on Linux before the directory entry becomes visible),
// without mutating process-global umask.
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
