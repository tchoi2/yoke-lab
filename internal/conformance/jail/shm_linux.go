//go:build linux

package jail

import (
	"fmt"
	"runtime"
	"syscall"
)

const (
	ipcCreat = 0o1000
	ipcExcl  = 0o2000
	ipcRmid  = 0
)

func sysShmNumbers() (shmget, shmctl uintptr, ok bool) {
	switch runtime.GOARCH {
	case "amd64":
		return 29, 31, true
	case "arm64":
		return 194, 195, true
	default:
		return 0, 0, false
	}
}

// createEphemeralSysVShm creates a private 4KB SysV shared memory segment for
// P4 cross-IPC-namespace probing and returns its key, shmid, and cleanup func.
func createEphemeralSysVShm(key int) (int, func(), error) {
	nrGet, nrCtl, ok := sysShmNumbers()
	if !ok {
		return -1, func() {}, fmt.Errorf("sysv shm unsupported on arch %s", runtime.GOARCH)
	}
	id, _, errno := syscall.Syscall(nrGet, uintptr(key), 4096, uintptr(ipcCreat|ipcExcl|0o600))
	if errno != 0 {
		return -1, func() {}, fmt.Errorf("shmget(0x%x): %w", key, errno)
	}
	shmid := int(id)
	cleanup := func() {
		_, _, _ = syscall.Syscall(nrCtl, uintptr(shmid), ipcRmid, 0)
	}
	return shmid, cleanup, nil
}
