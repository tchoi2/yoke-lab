package api

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/tchoi2/yoke/internal/authz"
	"github.com/tchoi2/yoke/internal/store"
)

func (s *Server) resolveAgentOwner(agentID string) string {
	aid := strings.TrimSpace(agentID)
	if aid == "" || s == nil || s.mgr == nil || s.mgr.DaemonStore() == nil {
		return ""
	}
	ds := s.mgr.DaemonStore()
	if agt, err := ds.GetAgent(aid); err == nil && strings.TrimSpace(agt.OwnerPrincipal) != "" {
		return strings.TrimSpace(agt.OwnerPrincipal)
	}
	if row, err := ds.GetSessionIndex(aid); err == nil && strings.TrimSpace(row.OwnerPrincipal) != "" {
		return strings.TrimSpace(row.OwnerPrincipal)
	}
	return ""
}

// deriveRequestPrincipal maps the transport, OS peer credentials, bearer auth, and
// generalized agent caller detection into one canonical server-derived Principal.
func (s *Server) deriveRequestPrincipal(r *http.Request) authz.Principal {
	peer := peerInfoForRequest(r)
	// Trusted yoke-gateway runs under its own dedicated system UID (so /proc/<pid>/environ
	// is 0400 to the gateway UID and unreadable by yoke-<user>). Kernel SO_PEERCRED proves
	// the peer is yoke-gateway itself — check it BEFORE detectAgentCaller so unreadable
	// cross-UID /proc/<pid>/environ never fails closed as an unresolved agent!
	if peer.Transport == "unix" && peer.HasPeerCred && peer.UID >= 0 {
		if gwUID := s.TrustedGatewayUID(); gwUID >= 0 && peer.UID == gwUID {
			return authz.LocalUID(os.Getuid())
		}
	}
	if agentID, reason, isAgent := s.detectAgentCaller(r, peer); isAgent {
		owner := s.resolveAgentOwner(agentID)
		if owner == "" && peer.Transport == "unix" && peer.HasPeerCred && peer.UID >= 0 &&
			(reason == "pid_match" || reason == "pid_ancestor") {
			// A kernel-verified local agent process (SO_PEERCRED + /proc ancestry)
			// whose agent key is ephemeral/unregistered acts for its OS UID owner.
			// Registered agents always use their persisted DB owner_principal above.
			owner = authz.LocalUID(peer.UID).String()
		}
		return authz.Agent(agentID, owner, reason)
	}
	if peer.Transport == "unix" && peer.HasPeerCred && peer.UID >= 0 {
		return authz.LocalUID(peer.UID)
	}
	// Single-user mode: TCP bearer and loopback/trusted TCP map to the daemon's local UID.
	return authz.LocalUID(os.Getuid())
}

func (s *Server) derivePrincipalMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := s.deriveRequestPrincipal(r)
		next.ServeHTTP(w, r.WithContext(authz.WithPrincipal(r.Context(), p)))
	})
}

// DerivePrincipalMiddleware attaches the server-derived Principal to every request context.
// Shared by both /v1/* API routes and /ui/* Web UI routes.
func (s *Server) DerivePrincipalMiddleware(next http.Handler) http.Handler {
	return s.derivePrincipalMiddleware(next)
}

func (s *Server) principalFromRequest(r *http.Request) authz.Principal {
	if r != nil {
		if p, ok := authz.PrincipalFromContext(r.Context()); ok {
			return p
		}
	}
	return s.deriveRequestPrincipal(r)
}

// PrincipalFromRequest returns the server-derived Principal attached to r (deriving it if absent).
func (s *Server) PrincipalFromRequest(r *http.Request) authz.Principal {
	return s.principalFromRequest(r)
}

// ResolveAgentID resolves raw to an authorized agent ID or writes an HTTP error response.
func (s *Server) ResolveAgentID(w http.ResponseWriter, r *http.Request, raw string, requireExact bool, verb authz.Verb) (string, bool) {
	return s.resolveAgentID(w, r, raw, requireExact, verb)
}

// ResolveSession resolves rawID to an authorized session index row or writes an HTTP error response.
func (s *Server) ResolveSession(w http.ResponseWriter, r *http.Request, rawID string, verb authz.Verb) (store.SessionIndexRow, bool) {
	return s.resolveSession(w, r, rawID, verb)
}

func agentAuthzObject(a store.Agent) authz.Object {
	return authz.Object{
		Kind:           "agent",
		ID:             a.ID,
		OwnerPrincipal: a.OwnerPrincipal,
		Visibility:     a.Visibility,
	}
}

func sessionAuthzObject(row store.SessionIndexRow) authz.Object {
	return authz.Object{
		Kind:           "session",
		ID:             row.ID,
		OwnerPrincipal: row.OwnerPrincipal,
		Visibility:     row.Visibility,
	}
}

func (s *Server) resolveAgentID(w http.ResponseWriter, r *http.Request, raw string, requireExact bool, verb authz.Verb) (string, bool) {
	agt, err := s.mgr.ResolveAgentTarget(raw, store.ResolveAgentTargetOpts{RequireExact: requireExact})
	if err != nil {
		writeStoreErr(w, err)
		return "", false
	}
	p := s.principalFromRequest(r)
	if err := authz.Can(p, verb, agentAuthzObject(agt)); err != nil {
		writeErr(w, http.StatusForbidden, err)
		return "", false
	}
	return agt.ID, true
}

// resolveSession is the canonical authorization choke point for every /v1/sessions/{id}/* route.
func (s *Server) resolveSession(w http.ResponseWriter, r *http.Request, rawID string, verb authz.Verb) (store.SessionIndexRow, bool) {
	id := strings.TrimSpace(rawID)
	if id == "" {
		writeErr(w, http.StatusNotFound, fmt.Errorf("session %q not found", rawID))
		return store.SessionIndexRow{}, false
	}
	ds := s.mgr.DaemonStore()
	if ds == nil {
		writeErr(w, http.StatusServiceUnavailable, fmt.Errorf("daemon store is not configured"))
		return store.SessionIndexRow{}, false
	}
	p := s.principalFromRequest(r)
	row, err := ds.GetSessionIndex(id)
	if err == nil {
		if aerr := authz.Can(p, verb, sessionAuthzObject(row)); aerr != nil {
			writeErr(w, http.StatusForbidden, aerr)
			return store.SessionIndexRow{}, false
		}
		return row, true
	}
	if !errors.Is(err, sql.ErrNoRows) {
		writeErr(w, http.StatusInternalServerError, err)
		return store.SessionIndexRow{}, false
	}
	// Non-Mode-A managed agents may still receive submissions via /v1/sessions/{id}/submissions.
	if agt, aerr := ds.GetAgent(id); aerr == nil {
		if cerr := authz.Can(p, verb, agentAuthzObject(agt)); cerr != nil {
			writeErr(w, http.StatusForbidden, cerr)
			return store.SessionIndexRow{}, false
		}
		return store.SessionIndexRow{
			SessionMeta: store.SessionMeta{
				ID:             agt.ID,
				OwnerPrincipal: agt.OwnerPrincipal,
				Visibility:     agt.Visibility,
			},
		}, true
	}
	writeErr(w, http.StatusNotFound, fmt.Errorf("session %q not found", rawID))
	return store.SessionIndexRow{}, false
}

func (s *Server) canReadAgentID(p authz.Principal, agentID string) bool {
	if p.IsSystem() {
		return true
	}
	if s == nil || s.mgr == nil || s.mgr.DaemonStore() == nil {
		return false
	}
	ds := s.mgr.DaemonStore()
	if agt, err := ds.GetAgent(agentID); err == nil {
		return authz.Can(p, authz.VerbRead, agentAuthzObject(agt)) == nil
	}
	if row, err := ds.GetSessionIndex(agentID); err == nil {
		return authz.Can(p, authz.VerbRead, sessionAuthzObject(row)) == nil
	}
	return false
}
