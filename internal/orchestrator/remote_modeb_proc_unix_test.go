//go:build unix

package orchestrator_test

import (
	"bytes"
	"os"
	"runtime"
	"strconv"
	"syscall"
	"time"
)

// killDetachedTestPID kills a detached test child PID and its process group
// (when it is a process group leader), refusing to signal PID <= 1, self,
// parent, or our own process group. On Linux, if /proc/<pid>/cmdline is
// readable and expectedCmdSubstr is non-empty, it skips killing if the PID
// appears to have been recycled by an unrelated process.
func killDetachedTestPID(pid int, expectedCmdSubstr string) {
	if pid <= 1 || pid == os.Getpid() || pid == os.Getppid() {
		return
	}
	if runtime.GOOS == "linux" && expectedCmdSubstr != "" {
		if raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline"); err == nil && len(raw) > 0 {
			if !bytes.Contains(raw, []byte(expectedCmdSubstr)) {
				return
			}
		}
	}
	if pg := syscall.Getpgrp(); pg != pid {
		_ = syscall.Kill(-pid, syscall.SIGKILL)
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
}

func detachedTestPIDGone(pid int) bool {
	if pid <= 1 {
		return true
	}
	if runtime.GOOS == "linux" {
		raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
		if err != nil {
			return true
		}
		idx := bytes.LastIndexByte(raw, ')')
		if idx >= 0 && idx+1 < len(raw) {
			fields := bytes.Fields(raw[idx+1:])
			if len(fields) > 0 && len(fields[0]) > 0 && (fields[0][0] == 'Z' || fields[0][0] == 'X') {
				return true
			}
		}
		return false
	}
	err := syscall.Kill(pid, 0)
	return err != nil && err != syscall.EPERM
}

func waitDetachedTestPIDGone(pid int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if detachedTestPIDGone(pid) {
			return true
		}
		time.Sleep(15 * time.Millisecond)
	}
	return detachedTestPIDGone(pid)
}
