//go:build linux

package bwrap

import (
	"encoding/hex"
	"fmt"
	"math/bits"
	"os/exec"
	"runtime"
	"syscall"
	"unsafe"
)

// getThreadAffinity reads the calling OS thread's Linux CPU affinity bitmask
// via sched_getaffinity(0, ...), growing the buffer up to 8192 bytes (65536 CPUs).
func getThreadAffinity() ([]byte, error) {
	for sz := 128; sz <= 8192; sz *= 2 {
		buf := make([]byte, sz)
		r1, _, errno := syscall.Syscall(
			syscall.SYS_SCHED_GETAFFINITY,
			0,
			uintptr(len(buf)),
			uintptr(unsafe.Pointer(&buf[0])),
		)
		if errno == syscall.EINVAL {
			continue
		}
		if errno != 0 {
			return nil, errno
		}
		n := int(r1)
		if n <= 0 || n > len(buf) {
			n = len(buf)
		}
		return buf[:n], nil
	}
	return nil, fmt.Errorf("sched_getaffinity: cpu mask exceeds 8192 bytes")
}

// setThreadAffinity sets the calling OS thread's Linux CPU affinity bitmask
// via sched_setaffinity(0, ...).
func setThreadAffinity(mask []byte) error {
	if len(mask) == 0 {
		return nil
	}
	_, _, errno := syscall.Syscall(
		syscall.SYS_SCHED_SETAFFINITY,
		0,
		uintptr(len(mask)),
		uintptr(unsafe.Pointer(&mask[0])),
	)
	if errno != 0 {
		return errno
	}
	return nil
}

// maskCPUCount counts the number of enabled CPU bits in a Linux cpu_set_t mask.
func maskCPUCount(mask []byte) int {
	n := 0
	for _, b := range mask {
		n += bits.OnesCount8(b)
	}
	return n
}

// firstCPUFromMask returns a cpu_set_t mask of the same length containing only
// the lowest set CPU bit from mask.
func firstCPUFromMask(mask []byte) ([]byte, bool) {
	out := make([]byte, len(mask))
	for i, b := range mask {
		if b != 0 {
			out[i] = b & -b // isolate lowest set bit
			return out, true
		}
	}
	return nil, false
}

// currentAffinityHex returns the hex-encoded CPU affinity mask of the calling
// thread when more than one CPU is permitted, so `yoke __jail-exec` can be
// spawned pinned to 1 CPU (keeping Go's runtime at GOMAXPROCS=1 / ~4 OS threads
// under tight cgroup pids.max) and restore the full CPU mask right before execve.
func currentAffinityHex() string {
	mask, err := getThreadAffinity()
	if err != nil || maskCPUCount(mask) <= 1 {
		return ""
	}
	return hex.EncodeToString(mask)
}

// startCmdSingleCPU starts cmd while temporarily pinning ONLY the spawning OS
// thread to a single permitted CPU, restoring the thread's full affinity mask
// immediately after fork/exec returns. The child (`bwrap` -> `yoke __jail-exec`)
// inherits the 1-CPU mask so Go's runtime boots with GOMAXPROCS=1 (4 OS threads,
// never triggering a 0.25*nproc GC mark worker burst under tight TasksMax), and
// `__jail-exec` restores RestoreAffinity immediately prior to syscall.Exec.
func startCmdSingleCPU(cmd *exec.Cmd) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	if orig, err := getThreadAffinity(); err == nil && maskCPUCount(orig) > 1 {
		if one, ok := firstCPUFromMask(orig); ok {
			if setErr := setThreadAffinity(one); setErr == nil {
				defer func() { _ = setThreadAffinity(orig) }()
			}
		}
	}
	return cmd.Start()
}
