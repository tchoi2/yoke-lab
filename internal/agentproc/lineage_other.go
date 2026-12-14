//go:build !linux && !darwin

package agentproc

import (
	"net"
	"strings"
)

// ReadUnixPeerCred returns (zero, false) on non-Linux hosts where Linux SO_PEERCRED / /proc
// lineage inspection is unavailable. Because process lineage cannot be verified over Unix
// sockets without OS peer credentials, api.Server fails closed on Unix-socket approval requests
// (403 peercred_unavailable on POST /v1/approvals/{nonce} and redacted nonces on GET /v1/approvals).
// Operators on non-Linux hosts must use TCP with Authorization: Bearer for human approvals.
func ReadUnixPeerCred(_ net.Conn) (PeerCred, bool) {
	return PeerCred{}, false
}

// IsAgentProcessPinned delegates to IsAgentProcess on platforms without /proc starttime pinning.
func IsAgentProcessPinned(peerPID int, _ uint64, dbAgentPIDs map[int]string) (string, string, bool) {
	return IsAgentProcess(peerPID, dbAgentPIDs)
}

// IsAgentProcess checks direct PID membership on non-Linux/non-Darwin hosts; full ppid ancestry
// walking requires Linux /proc/<pid>/stat or macOS LOCAL_PEERPID.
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
