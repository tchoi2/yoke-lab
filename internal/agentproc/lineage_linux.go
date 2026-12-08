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

// ReadUnixPeerCred extracts Linux kernel SO_PEERCRED (UID, GID, PID) from a Unix domain socket conn.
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
	return PeerCred{
		UID:   ucred.Uid,
		GID:   ucred.Gid,
		PID:   int(ucred.Pid),
		Valid: true,
	}, true
}

// ReadParentPID parses the parent PID (ppid) of pid from /proc/<pid>/stat safely even when comm
// contains spaces or parentheses.
func ReadParentPID(pid int) (int, error) {
	if pid <= 0 {
		return 0, fmt.Errorf("invalid pid %d", pid)
	}
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, err
	}
	s := string(raw)
	idx := strings.LastIndexByte(s, ')')
	if idx < 0 || idx+1 >= len(s) {
		return 0, fmt.Errorf("malformed /proc/%d/stat", pid)
	}
	fields := strings.Fields(s[idx+1:])
	// Field 0 is state char ('R','S',...), field 1 is ppid.
	if len(fields) < 2 {
		return 0, fmt.Errorf("truncated /proc/%d/stat", pid)
	}
	ppid, err := strconv.Atoi(fields[1])
	if err != nil {
		return 0, fmt.Errorf("parse ppid for %d: %w", pid, err)
	}
	return ppid, nil
}

// IsAgentProcess checks whether peerPID belongs to or descends from a tracked managed/bash agent PID
// or an active DB processes-table PID (PRIMARY signal), with /proc/<pid>/environ marker inspection
// as a SECONDARY defense-in-depth signal. A caller is never cleared merely because markers are absent.
func IsAgentProcess(peerPID int, dbAgentPIDs map[int]string) (agentID string, reason string, isAgent bool) {
	if peerPID <= 0 {
		return "", "", false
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

	// 2. PRIMARY: Walk /proc/<pid>/stat ppid ancestry upward up to maxAncestryHops.
	visited := map[int]bool{peerPID: true}
	cur := peerPID
	for hop := 0; hop < maxAncestryHops; hop++ {
		ppid, err := ReadParentPID(cur)
		if err != nil || ppid <= 1 || visited[ppid] {
			break
		}
		if aid, ok := known[ppid]; ok {
			return aid, "pid_ancestor", true
		}
		visited[ppid] = true
		cur = ppid
	}

	// 3. SECONDARY: Inspect /proc/<peerPID>/environ for harness marker env vars (catches
	// detached double-forked children that inherited env).
	if aid, rsn, ok := checkProcEnvironMarker(peerPID); ok {
		return aid, rsn, true
	}
	return "", "", false
}

func checkProcEnvironMarker(pid int) (string, string, bool) {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", pid))
	if err != nil || len(raw) == 0 {
		return "", "", false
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
	if envToken != "" {
		if aid, ok := LookupToken(envToken); ok {
			return aid, "proc_environ_token", true
		}
		return envAgentID, "proc_environ_marker", true
	}
	if envProc != "" && envProc != "0" {
		return envAgentID, "proc_environ_marker", true
	}
	return "", "", false
}
