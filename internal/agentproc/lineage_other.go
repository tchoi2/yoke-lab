//go:build !linux

package agentproc

import (
	"net"
	"strings"
)

// ReadUnixPeerCred returns (zero, false) on non-Linux hosts where Linux SO_PEERCRED / /proc
// lineage inspection is unavailable; HTTP marker headers and env stripping still apply.
func ReadUnixPeerCred(_ net.Conn) (PeerCred, bool) {
	return PeerCred{}, false
}

// IsAgentProcess checks direct PID membership on non-Linux hosts; full ppid ancestry walking
// requires Linux /proc/<pid>/stat (header and token markers still apply cross-platform).
func IsAgentProcess(peerPID int, dbAgentPIDs map[int]string) (string, string, bool) {
	if peerPID <= 0 {
		return "", "", false
	}
	if aid, ok := SnapshotPIDs()[peerPID]; ok {
		return aid, "pid_match", true
	}
	if aid, ok := dbAgentPIDs[peerPID]; ok {
		return strings.TrimSpace(aid), "pid_match", true
	}
	return "", "", false
}
