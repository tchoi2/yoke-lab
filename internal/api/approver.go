package api

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"

	"github.com/tchoi2/yoke/internal/agentproc"
	"github.com/tchoi2/yoke/internal/authz"
	"github.com/tchoi2/yoke/internal/store"
)

const (
	HeaderSurface      = "X-Yoke-Surface"
	HeaderAgentProcess = "X-Yoke-Agent-Process"
	HeaderAgentToken   = "X-Yoke-Agent-Token"
)

// PeerInfo captures server-observed transport and OS peer identity for an HTTP request.
type PeerInfo struct {
	Transport           string // "unix" | "tcp"
	UID                 int    // SO_PEERCRED UID on unix (-1 when unknown/TCP)
	GID                 int    // SO_PEERCRED GID on unix (-1 when unknown/TCP)
	PID                 int    // SO_PEERCRED / LOCAL_PEERPID PID on unix (0 when unknown/TCP)
	PeerStartTime       uint64 // Linux /proc/<pid>/stat starttime captured at accept (0 when unavailable)
	HasPeerCred         bool
	RemoteAddr          string
	AuthenticatedBearer bool
}

type peerInfoCtxKey struct{}

// WithPeerInfo attaches server-observed transport and OS peer metadata to ctx.
func WithPeerInfo(ctx context.Context, info PeerInfo) context.Context {
	return context.WithValue(ctx, peerInfoCtxKey{}, info)
}

// PeerInfoFromContext retrieves PeerInfo previously attached to ctx.
func PeerInfoFromContext(ctx context.Context) (PeerInfo, bool) {
	if ctx == nil {
		return PeerInfo{}, false
	}
	v, ok := ctx.Value(peerInfoCtxKey{}).(PeerInfo)
	return v, ok
}

func peerInfoForRequest(r *http.Request) PeerInfo {
	if info, ok := PeerInfoFromContext(r.Context()); ok {
		if info.Transport == "" {
			info.Transport = "tcp"
		}
		if info.Transport != "unix" || !info.HasPeerCred {
			info.UID = -1
			info.GID = -1
		}
		if info.RemoteAddr == "" {
			info.RemoteAddr = r.RemoteAddr
		}
		return info
	}
	return PeerInfo{
		Transport:  "tcp",
		UID:        -1,
		GID:        -1,
		RemoteAddr: r.RemoteAddr,
	}
}

func normalizeSurface(raw, transport string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "cli", "web", "tui":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		if transport == "unix" {
			return "cli"
		}
		return "web"
	}
}

// unixPeerCredUnavailable reports whether a Unix-socket request lacks OS SO_PEERCRED identity
// (e.g. non-Linux hosts where ReadUnixPeerCred returns false). Approval endpoints fail closed
// when this is true because Unix-socket process lineage cannot be verified.
func unixPeerCredUnavailable(peer PeerInfo) bool {
	return peer.Transport == "unix" && !peer.HasPeerCred
}

// deriveApproverMeta builds the server-derived approver identity and audit provenance
// from the connection transport, OS peer credentials, and validated surface header.
// Any approver_id sent in the HTTP request body is strictly ignored.
func deriveApproverMeta(r *http.Request) (store.ApprovalResolutionMeta, PeerInfo) {
	peer := peerInfoForRequest(r)
	surface := normalizeSurface(r.Header.Get(HeaderSurface), peer.Transport)

	meta := store.ApprovalResolutionMeta{
		Transport: peer.Transport,
		PeerUID:   -1,
		PeerPID:   0,
		Surface:   surface,
	}
	if peer.Transport == "unix" {
		if peer.HasPeerCred {
			meta.PeerUID = peer.UID
			if peer.PID > 0 {
				meta.PeerPID = peer.PID
			}
			meta.ApproverID = fmt.Sprintf("unix:uid=%d:pid=%d:surface=%s", peer.UID, meta.PeerPID, surface)
			meta.ApproverPrincipal = authz.LocalUID(peer.UID).String()
		} else {
			meta.ApproverID = fmt.Sprintf("unix:unknown_peer:surface=%s", surface)
		}
		return meta, peer
	}

	remoteHost := strings.TrimSpace(peer.RemoteAddr)
	if h, _, err := net.SplitHostPort(remoteHost); err == nil && strings.TrimSpace(h) != "" {
		remoteHost = h
	}
	if remoteHost == "" {
		remoteHost = "unknown"
	}
	meta.ApproverID = fmt.Sprintf("tcp:bearer:remote=%s:surface=%s", remoteHost, surface)
	meta.ApproverPrincipal = authz.DaemonOwner()
	return meta, peer
}

// detectAgentCaller identifies whether an incoming approval API request originates from a
// managed/external agent process or child shell.
//
// Signal hierarchy:
//  1. PRIMARY (Unix socket): SO_PEERCRED PID match + /proc/<pid>/stat ppid ancestry walk against
//     in-process tracked harness/bash PIDs and active DB `processes` rows (works even if markers are unset).
//  2. SECONDARY: /proc/<pid>/environ markers (via agentproc.IsAgentProcess) and HTTP marker/token headers
//     (catches agent-invoked CLI over TCP or non-Linux).
func (s *Server) detectAgentCaller(r *http.Request, peer PeerInfo) (agentID string, reason string, isAgent bool) {
	if peer.Transport == "unix" && peer.HasPeerCred && peer.PID > 0 {
		var dbPIDs map[int]string
		if s != nil && s.mgr != nil && s.mgr.DaemonStore() != nil {
			localHost, _ := os.Hostname()
			if pids, err := s.mgr.DaemonStore().ListActiveProcessPIDs(localHost); err == nil {
				dbPIDs = pids
			}
		}
		if aid, why, ok := agentproc.IsAgentProcessPinned(peer.PID, peer.PeerStartTime, dbPIDs); ok {
			return aid, why, true
		}
	}

	for _, rawTok := range r.Header.Values(HeaderAgentToken) {
		if tok := strings.TrimSpace(rawTok); tok != "" {
			if aid, ok := agentproc.LookupToken(tok); ok {
				return aid, "header_agent_token", true
			}
			return "", "header_agent_token", true
		}
	}
	for _, rawProc := range r.Header.Values(HeaderAgentProcess) {
		if strings.TrimSpace(rawProc) != "" {
			return "", "header_agent_process", true
		}
	}
	for _, auth := range r.Header.Values("Authorization") {
		fields := strings.Fields(strings.TrimSpace(auth))
		if len(fields) >= 2 && strings.EqualFold(fields[0], "bearer") {
			bearer := strings.TrimSpace(fields[1])
			if bearer != "" {
				if aid, matched := agentproc.LookupToken(bearer); matched {
					return aid, "bearer_agent_token", true
				}
			}
		}
	}
	return "", "", false
}
