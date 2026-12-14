//go:build darwin

package agentproc

import (
	"net"
	"os/exec"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

const maxAncestryHopsDarwin = 64

// ReadUnixPeerCred extracts OS-level peer credentials (UID, GID, PID) from a macOS Unix
// domain socket connection using LOCAL_PEERCRED and LOCAL_PEERPID.
func ReadUnixPeerCred(conn net.Conn) (PeerCred, bool) {
	uc, ok := conn.(*net.UnixConn)
	if !ok || uc == nil {
		return PeerCred{}, false
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return PeerCred{}, false
	}
	var (
		cred    PeerCred
		credOK  bool
		ctrlErr error
	)
	ctrlErr = raw.Control(func(fd uintptr) {
		xu, err := unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if err != nil {
			return
		}
		pid, perr := unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID)
		if perr != nil || pid <= 0 {
			return
		}
		var gid uint32
		if xu.Ngroups > 0 {
			gid = xu.Groups[0]
		}
		cred = PeerCred{
			UID:   xu.Uid,
			GID:   gid,
			PID:   pid,
			Valid: true,
		}
		credOK = true
	})
	if ctrlErr != nil || !credOK {
		return PeerCred{}, false
	}
	return cred, true
}

func readParentPIDDarwin(pid int) (int, error) {
	out, err := exec.Command("ps", "-o", "ppid=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(string(out)))
}

// IsAgentProcess checks direct PID membership and walks parent PID ancestry on macOS
// against in-process tracked harness/bash PIDs and DB-persisted active agent PIDs.
// Fails closed ("", "peer_unresolvable", true) whenever the peer or any ancestry hop
// cannot be resolved before reaching PID <= 1.
func IsAgentProcess(peerPID int, dbAgentPIDs map[int]string) (string, string, bool) {
	return IsAgentProcessPinned(peerPID, 0, dbAgentPIDs)
}

// IsAgentProcessPinned performs IsAgentProcess on macOS (expectedStartTime is unused on darwin).
func IsAgentProcessPinned(peerPID int, _ uint64, dbAgentPIDs map[int]string) (string, string, bool) {
	if peerPID <= 0 {
		return "", "peer_unresolvable", true
	}
	known := SnapshotPIDs()
	for pid, aid := range dbAgentPIDs {
		if pid > 0 {
			if _, exists := known[pid]; !exists {
				known[pid] = strings.TrimSpace(aid)
			}
		}
	}
	if aid, ok := known[peerPID]; ok {
		return aid, "pid_match", true
	}

	peerPPID, err := readParentPIDDarwin(peerPID)
	if err != nil {
		return "", "peer_unresolvable", true
	}

	visited := map[int]bool{peerPID: true}
	cur := peerPPID
	reachedRoot := false
	for hop := 0; hop < maxAncestryHopsDarwin; hop++ {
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
		nextPPID, rerr := readParentPIDDarwin(cur)
		if rerr != nil {
			return "", "peer_unresolvable", true
		}
		cur = nextPPID
	}
	if !reachedRoot {
		return "", "peer_unresolvable", true
	}
	return "", "", false
}
