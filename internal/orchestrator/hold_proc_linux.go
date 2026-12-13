//go:build linux

package orchestrator

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// parseProcStat parses Linux /proc/<pid>/stat safely by locating the LAST ')'
// (so comm values containing spaces or parentheses cannot shift field indices).
// Field 3 is state (fields[0] after ')') and field 22 is starttime (fields[19]).
func parseProcStat(data []byte) (state byte, startTime uint64, ok bool) {
	idx := bytes.LastIndexByte(data, ')')
	if idx < 0 || idx+1 >= len(data) {
		return 0, 0, false
	}
	fields := bytes.Fields(data[idx+1:])
	if len(fields) < 20 || len(fields[0]) == 0 {
		return 0, 0, false
	}
	st, err := strconv.ParseUint(string(fields[19]), 10, 64)
	if err != nil {
		return 0, 0, false
	}
	return fields[0][0], st, true
}

// ReadProcStartTime returns /proc/<pid>/stat field 22 (starttime in clock ticks)
// for a live, non-zombie process.
func ReadProcStartTime(pid int) (uint64, error) {
	if pid <= 0 {
		return 0, fmt.Errorf("invalid pid %d", pid)
	}
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0, err
	}
	state, startTime, ok := parseProcStat(b)
	if !ok {
		return 0, fmt.Errorf("failed to parse /proc/%d/stat", pid)
	}
	if state == 'Z' || state == 'X' {
		return 0, fmt.Errorf("process %d is zombie/dead (%c)", pid, state)
	}
	return startTime, nil
}

// CurrentPIDNamespace returns the kernel PID namespace identifier for the current
// process (e.g. "pid:[4026531836]"), or "" if unavailable.
func CurrentPIDNamespace() string {
	ns, err := os.Readlink("/proc/self/ns/pid")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(ns)
}

func defaultHoldProcAlive(pid int, expectedStartTime uint64) bool {
	if pid <= 0 {
		return false
	}
	if err := syscall.Kill(pid, 0); err != nil && !errors.Is(err, syscall.EPERM) {
		return false
	}
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return false
	}
	state, startTime, ok := parseProcStat(b)
	if !ok || state == 'Z' || state == 'X' {
		return false
	}
	if expectedStartTime > 0 && startTime != expectedStartTime {
		return false
	}
	return true
}

// defaultClaudeSessionProcAlive scans /proc for any live, non-zombie process whose
// command line invokes --resume <sid> or --session-id <sid> for nativeSessionID.
// This acts as a fail-safe if a wrapper is SIGKILLed between cmd.Start() and child_pid registration.
func defaultClaudeSessionProcAlive(nativeSessionID string) bool {
	sid := strings.TrimSpace(nativeSessionID)
	if sid == "" {
		return false
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return false
	}
	selfPID := os.Getpid()
	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		pid, perr := strconv.Atoi(ent.Name())
		if perr != nil || pid <= 0 || pid == selfPID {
			continue
		}
		rawCmd, cerr := os.ReadFile("/proc/" + ent.Name() + "/cmdline")
		if cerr != nil || len(rawCmd) == 0 {
			continue
		}
		if !cmdlineMatchesSession(rawCmd, sid) {
			continue
		}
		if defaultHoldProcAlive(pid, 0) {
			return true
		}
	}
	return false
}

func cmdlineMatchesSession(rawCmd []byte, sid string) bool {
	parts := bytes.Split(rawCmd, []byte{0})
	for i := 0; i < len(parts); i++ {
		arg := string(parts[i])
		if arg == "--resume" || arg == "--session-id" {
			if i+1 < len(parts) && string(parts[i+1]) == sid {
				return true
			}
		} else if arg == "--resume="+sid || arg == "--session-id="+sid {
			return true
		}
	}
	return false
}
