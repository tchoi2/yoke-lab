//go:build unix

package wsd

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

func ensurePrivateHookSocketDir(dir string) error {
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
				return fmt.Errorf("wsd refusing symlinked hook socket dir %q", dir)
			}
			if !fi.IsDir() {
				return fmt.Errorf("wsd hook socket parent %q is not a directory", cur)
			}
			break
		}
		if !os.IsNotExist(err) {
			return fmt.Errorf("wsd stat hook socket dir %q: %w", cur, err)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return fmt.Errorf("wsd stat hook socket dir %q: %w", cur, err)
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
					return fmt.Errorf("wsd stat hook socket dir %q: %w", target, serr)
				}
				if fi.Mode()&os.ModeSymlink != 0 {
					return fmt.Errorf("wsd refusing symlinked hook socket dir %q", target)
				}
				if !fi.IsDir() {
					return fmt.Errorf("wsd hook socket parent %q is not a directory", target)
				}
				continue
			}
			return fmt.Errorf("wsd mkdir hook socket dir %q: %w", target, err)
		}
		if err := os.Chmod(target, 0o700); err != nil {
			return fmt.Errorf("wsd chmod 0700 hook socket dir %q: %w", target, err)
		}
	}

	fi, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("wsd stat hook socket dir %q: %w", dir, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("wsd refusing symlinked hook socket dir %q", dir)
	}
	if !fi.IsDir() {
		return fmt.Errorf("wsd hook socket parent %q is not a directory", dir)
	}
	if perm := fi.Mode().Perm(); perm&0o022 != 0 {
		return fmt.Errorf("wsd refusing to bind hook socket in group/world-writable directory %q (mode %04o)", dir, perm)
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

// validateHookFIFOPath validates fifoPath's parent directory (non-symlink, non-0022,
// creating missing dirs 0700) and, if fifoPath already exists, verifies via Lstat
// that it is a non-symlink named pipe owned by the current UID with mode 0600
// (no group/other bits).
func validateHookFIFOPath(fifoPath string) (string, error) {
	absFIFO, err := filepath.Abs(fifoPath)
	if err != nil {
		return "", fmt.Errorf("wsd resolve hook fifo %q: %w", fifoPath, err)
	}
	absFIFO = filepath.Clean(absFIFO)
	if err := ensurePrivateHookSocketDir(filepath.Dir(absFIFO)); err != nil {
		return "", err
	}
	fi, err := os.Lstat(absFIFO)
	if err != nil {
		if os.IsNotExist(err) {
			return absFIFO, nil
		}
		return "", fmt.Errorf("wsd stat hook fifo %q: %w", absFIFO, err)
	}
	if err := checkFIFOFileInfo(absFIFO, fi); err != nil {
		return "", err
	}
	return absFIFO, nil
}

func checkFIFOFileInfo(fifoPath string, fi os.FileInfo) error {
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("wsd refusing symlink hook fifo path %q", fifoPath)
	}
	if fi.Mode()&os.ModeNamedPipe == 0 {
		return fmt.Errorf("wsd refusing non-fifo hook path %q", fifoPath)
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("wsd refusing group/world-accessible hook fifo %q (mode %04o; want 0600)", fifoPath, perm)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		if wantUID := uint32(os.Getuid()); st.Uid != wantUID {
			return fmt.Errorf("wsd refusing hook fifo %q owned by UID %d (want %d)", fifoPath, st.Uid, wantUID)
		}
	}
	return nil
}

// openValidatedHookFIFO opens fifoPath with O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC
// and validates the opened fd via fstat (S_IFIFO, same owner UID, mode & 0077 == 0)
// to eliminate symlink/permission TOCTOU races.
func openValidatedHookFIFO(fifoPath string) (*os.File, error) {
	if err := ensurePrivateHookSocketDir(filepath.Dir(fifoPath)); err != nil {
		return nil, err
	}
	fi, err := os.Lstat(fifoPath)
	if err != nil {
		return nil, err
	}
	if err := checkFIFOFileInfo(fifoPath, fi); err != nil {
		return nil, err
	}
	fd, err := unix.Open(fifoPath, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	if (st.Mode & unix.S_IFMT) != unix.S_IFIFO {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("wsd refusing non-fifo opened fd %q", fifoPath)
	}
	if wantUID := uint32(os.Getuid()); st.Uid != wantUID {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("wsd refusing opened hook fifo %q owned by UID %d (want %d)", fifoPath, st.Uid, wantUID)
	}
	if perm := st.Mode & 0o777; perm&0o077 != 0 {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("wsd refusing group/world-accessible opened hook fifo %q (mode %04o; want 0600)", fifoPath, perm)
	}
	return os.NewFile(uintptr(fd), fifoPath), nil
}
