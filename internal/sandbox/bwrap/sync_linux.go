//go:build linux

package bwrap

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const (
	mfdCloexec      = 0x0001
	mfdAllowSealing = 0x0002

	fAddSeals   = 1033 // F_LINUX_SPECIFIC_BASE (1024) + 9
	fSealSeal   = 0x0001
	fSealShrink = 0x0002
	fSealGrow   = 0x0004
	fSealWrite  = 0x0008
)

func sysMemfdCreate() (uintptr, error) {
	switch runtime.GOARCH {
	case "amd64":
		return 319, nil
	case "arm64":
		return 279, nil
	default:
		return 0, fmt.Errorf("memfd_create syscall number unsupported on %s", runtime.GOARCH)
	}
}

// createMemFD creates a sealed, rewound in-memory file descriptor with
// MFD_CLOEXEC|MFD_ALLOW_SEALING populated with data. Passing the returned
// *os.File via exec.Cmd.ExtraFiles duplicates it onto the requested child FD
// without O_CLOEXEC while keeping the parent FD close-on-exec.
func createMemFD(name string, data []byte) (*os.File, error) {
	sysNr, err := sysMemfdCreate()
	if err != nil {
		return nil, err
	}
	nameBytes, err := syscall.BytePtrFromString(name)
	if err != nil {
		return nil, err
	}
	fd, _, errno := syscall.Syscall(
		sysNr,
		uintptr(unsafe.Pointer(nameBytes)),
		mfdCloexec|mfdAllowSealing,
		0,
	)
	if errno != 0 {
		return nil, fmt.Errorf("memfd_create(%s): %w", name, errno)
	}
	f := os.NewFile(fd, name)
	if len(data) > 0 {
		if _, err := f.Write(data); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("memfd write(%s): %w", name, err)
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("memfd seek(%s): %w", name, err)
		}
	}
	const allSeals = fSealWrite | fSealShrink | fSealGrow | fSealSeal
	_, _, sealErrno := syscall.Syscall(syscall.SYS_FCNTL, fd, fAddSeals, allSeals)
	runtime.KeepAlive(f)
	if sealErrno != 0 {
		_ = f.Close()
		return nil, fmt.Errorf("memfd seal(%s): %w", name, sealErrno)
	}
	return f, nil
}

// syncPair coordinates pre-exec /proc read-back using an AF_UNIX socketpair
// with SO_PASSCRED so the Linux kernel translates the jailed child's PID across
// PID namespaces into the host PID namespace via SCM_CREDENTIALS.
type syncPair struct {
	hostFD int
	childF *os.File

	mu     sync.Mutex
	closed bool
}

func newSyncPair() (*syncPair, error) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("socketpair: %w", err)
	}
	if err := syscall.SetsockoptInt(fds[0], syscall.SOL_SOCKET, syscall.SO_PASSCRED, 1); err != nil {
		_ = syscall.Close(fds[0])
		_ = syscall.Close(fds[1])
		return nil, fmt.Errorf("setsockopt SO_PASSCRED: %w", err)
	}
	return &syncPair{
		hostFD: fds[0],
		childF: os.NewFile(uintptr(fds[1]), "jail-sync"),
	}, nil
}

func (sp *syncPair) closeChild() {
	sp.mu.Lock()
	f := sp.childF
	sp.childF = nil
	sp.mu.Unlock()
	if f != nil {
		_ = f.Close()
	}
}

func (sp *syncPair) closeHost() {
	sp.mu.Lock()
	defer sp.mu.Unlock()
	if !sp.closed {
		sp.closed = true
		_ = syscall.Close(sp.hostFD)
	}
}

func (sp *syncPair) waitChildPID(timeout time.Duration) (int, error) {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	deadline := time.Now().Add(timeout)
	buf := make([]byte, 16)
	oob := make([]byte, syscall.CmsgSpace(int(unsafe.Sizeof(syscall.Ucred{}))))

	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			return 0, fmt.Errorf("sync recvmsg: timed out after %v", timeout)
		}
		tv := syscall.NsecToTimeval(rem.Nanoseconds())
		if tv.Sec == 0 && tv.Usec == 0 {
			tv.Usec = 1000
		}
		_ = syscall.SetsockoptTimeval(sp.hostFD, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)

		n, oobn, _, _, err := syscall.Recvmsg(sp.hostFD, buf, oob, 0)
		if err != nil {
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			return 0, fmt.Errorf("sync recvmsg: %w", err)
		}
		if n == 0 || buf[0] != 'R' {
			return 0, fmt.Errorf("sync handshake failed (n=%d)", n)
		}
		cmsgs, err := syscall.ParseSocketControlMessage(oob[:oobn])
		if err != nil {
			return 0, fmt.Errorf("parse SCM_CREDENTIALS: %w", err)
		}
		for _, m := range cmsgs {
			if m.Header.Level == syscall.SOL_SOCKET && m.Header.Type == syscall.SCM_CREDENTIALS {
				ucred, err := syscall.ParseUnixCredentials(&m)
				if err == nil && ucred.Pid > 0 {
					return int(ucred.Pid), nil
				}
			}
		}
		return 0, errors.New("sync handshake missing SCM_CREDENTIALS host PID")
	}
}

func (sp *syncPair) release() error {
	err := writeByteEINTR(sp.hostFD, 'G')
	sp.closeHost()
	return err
}
