//go:build linux

package agentproc

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
)

const maxAncestryHops = 128

// ReadUnixPeerCred extracts Linux kernel SO_PEERCRED (UID, GID, PID) from a Unix domain socket conn
// and captures /proc/<pid>/stat starttime at accept time to pin the peer against PID reuse.
func ReadUnixPeerCred(c net.Conn) (PeerCred, bool) {
	uc, ok := c.(*net.UnixConn)
	if !ok || uc == nil {
		return PeerCred{}, false
	}
	rc, err := uc.SyscallConn()
	if err != nil {
		return PeerCred{}, false
	}
	var (
		ucred   *syscall.Ucred
		sockErr error
	)
	if err := rc.Control(func(fd uintptr) {
		ucred, sockErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil || sockErr != nil || ucred == nil {
		return PeerCred{}, false
	}
	var startTime uint64
	if _, st, serr := ReadProcStat(int(ucred.Pid)); serr == nil {
		startTime = st
	}
	return PeerCred{
		UID:       ucred.Uid,
		GID:       ucred.Gid,
		PID:       int(ucred.Pid),
		StartTime: startTime,
		Valid:     true,
	}, true
}

// ReadProcStat parses the parent PID (ppid, proc(5) field 4) and process start time
// (starttime, proc(5) field 22) of pid from /proc/<pid>/stat safely even when comm
// contains spaces or parentheses.
func ReadProcStat(pid int) (ppid int, startTime uint64, err error) {
	if pid <= 0 {
		return 0, 0, fmt.Errorf("invalid pid %d", pid)
	}
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, 0, err
	}
	s := string(raw)
	idx := strings.LastIndexByte(s, ')')
	if idx < 0 || idx+1 >= len(s) {
		return 0, 0, fmt.Errorf("malformed /proc/%d/stat", pid)
	}
	fields := strings.Fields(s[idx+1:])
	// fields[0] is state (proc(5) field 3), fields[1] is ppid (field 4),
	// fields[19] is starttime in clock ticks since boot (field 22).
	if len(fields) < 20 {
		return 0, 0, fmt.Errorf("truncated /proc/%d/stat", pid)
	}
	ppid, err = strconv.Atoi(fields[1])
	if err != nil {
		return 0, 0, fmt.Errorf("parse ppid for %d: %w", pid, err)
	}
	startTime, err = strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return 0, 0, fmt.Errorf("parse starttime for %d: %w", pid, err)
	}
	return ppid, startTime, nil
}

// ReadParentPID parses the parent PID (ppid) of pid from /proc/<pid>/stat safely even when comm
// contains spaces or parentheses.
func ReadParentPID(pid int) (int, error) {
	ppid, _, err := ReadProcStat(pid)
	return ppid, err
}

// IsAgentProcess checks whether peerPID belongs to or descends from a tracked managed/bash agent PID
// or an active DB processes-table PID (PRIMARY signal), with /proc/<pid>/environ marker inspection
// as a SECONDARY defense-in-depth signal.
//
// SECURITY (fail closed): "not an agent" is a positive finding. If peerPID is gone/unreadable,
// any ancestry hop errors before reaching root (PID <= 1), the walk hits maxAncestryHops,
// /proc/<pid>/environ is unreadable, or starttime changes (PID reuse), this fails closed as an
// unresolved agent ("", "peer_unresolvable", true).
func IsAgentProcess(peerPID int, dbAgentPIDs map[int]string) (agentID string, reason string, isAgent bool) {
	return IsAgentProcessPinned(peerPID, 0, dbAgentPIDs)
}

// IsAgentProcessPinned performs IsAgentProcess while pinning peerPID against expectedStartTime
// (captured at Unix socket accept) so a dead peer whose PID was recycled cannot resolve as human.
func IsAgentProcessPinned(peerPID int, expectedStartTime uint64, dbAgentPIDs map[int]string) (agentID string, reason string, isAgent bool) {
	if peerPID <= 0 {
		return "", "peer_unresolvable", true
	}

	known := SnapshotPIDs()
	for pid, aid := range dbAgentPIDs {
		if pid <= 0 {
			continue
		}
		if _, exists := known[pid]; !exists {
			known[pid] = strings.TrimSpace(aid)
		}
	}

	// 1. PRIMARY: Direct PID match against live tracked harness/bash PIDs and DB processes table.
	if aid, ok := known[peerPID]; ok {
		return aid, "pid_match", true
	}

	// 2. Pin peer PID before walking ancestry. A dead or recycled peer MUST fail closed.
	peerPPID, preStart, err := ReadProcStat(peerPID)
	if err != nil {
		return "", "peer_unresolvable", true
	}
	if expectedStartTime != 0 && preStart != expectedStartTime {
		return "", "peer_unresolvable", true
	}

	// 3. PRIMARY: Walk /proc/<pid>/stat ppid ancestry upward to init root (PID <= 1).
	// Any error, cycle, or hop-limit overflow before reaching PID <= 1 fails closed.
	visited := map[int]bool{peerPID: true}
	cur := peerPPID
	reachedRoot := false
	for hop := 0; hop < maxAncestryHops; hop++ {
		if cur <= 1 {
			reachedRoot = true
			break
		}
		if aid, ok := known[cur]; ok {
			return aid, "pid_ancestor", true
		}
		if visited[cur] {
			return "", "peer_unresolvable", true
		}
		visited[cur] = true
		nextPPID, _, rerr := ReadProcStat(cur)
		if rerr != nil {
			return "", "peer_unresolvable", true
		}
		cur = nextPPID
	}
	if !reachedRoot {
		return "", "peer_unresolvable", true
	}

	// 4. SECONDARY: Inspect /proc/<peerPID>/environ for harness marker env vars.
	// Unreadable environ (e.g. peer exited mid-walk) fails closed.
	aid, rsn, found, readErr := checkProcEnvironMarker(peerPID)
	if readErr != nil {
		return "", "peer_unresolvable", true
	}
	if found {
		return aid, rsn, true
	}

	// 5. Re-verify peer starttime after the walk to rule out PID recycling during inspection.
	_, postStart, err := ReadProcStat(peerPID)
	if err != nil || postStart != preStart || (expectedStartTime != 0 && postStart != expectedStartTime) {
		return "", "peer_unresolvable", true
	}

	return "", "", false
}

func checkProcEnvironMarker(pid int) (string, string, bool, error) {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", pid))
	if err != nil {
		return "", "", false, err
	}
	if len(raw) == 0 {
		return "", "", false, nil
	}
	var envProc, envToken, envAgentID string
	for _, entry := range strings.Split(string(raw), "\x00") {
		k, v, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		switch k {
		case EnvAgentProcess:
			envProc = strings.TrimSpace(v)
		case EnvAgentToken:
			envToken = strings.TrimSpace(v)
		case EnvAgentID:
			envAgentID = strings.TrimSpace(v)
		}
	}
	// SECURITY: Never trust TAWL_AGENT_ID from /proc/<pid>/environ — an agent process
	// controls its own environment. Only a verified daemon-minted token in LookupToken
	// may bind an agent ID; any other marker yields an empty/unresolved agent ID so the
	// caller fails closed on every private object.
	if envToken != "" {
		if aid, ok := LookupToken(envToken); ok {
			return aid, "proc_environ_token", true, nil
		}
		return "", "proc_environ_marker", true, nil
	}
	if (envProc != "" && envProc != "0") || envAgentID != "" {
		return "", "proc_environ_marker", true, nil
	}
	return "", "", false, nil
}
