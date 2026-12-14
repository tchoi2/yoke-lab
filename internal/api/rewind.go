package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/tchoi2/tawl/internal/authz"
	"github.com/tchoi2/tawl/internal/orchestrator"
)

func (s *Server) handleAgentRewindPoints(w http.ResponseWriter, r *http.Request) {
	if s.orch == nil {
		writeErr(w, http.StatusServiceUnavailable, fmt.Errorf("orchestrator is not configured"))
		return
	}
	agentID, ok := s.resolveAgentID(w, r, r.PathValue("id"), false, authz.VerbRead)
	if !ok {
		return
	}
	limit := 50
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			if n > 200 {
				n = 200
			}
			limit = n
		}
	}
	resp, err := s.orch.ListRewindPoints(r.Context(), agentID, limit)
	if err != nil {
		writeOrchestratorErr(w, err)
		return
	}
	for i := range resp.Points {
		resp.Points[i].PromptPreview = scrubLogSecrets(resp.Points[i].PromptPreview)
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleAgentRewind(w http.ResponseWriter, r *http.Request) {
	if s.orch == nil {
		writeErr(w, http.StatusServiceUnavailable, fmt.Errorf("orchestrator is not configured"))
		return
	}
	// S6 + W10: Enforce strict Bearer auth over TCP, OS SO_PEERCRED actor derivation over
	// Unix socket, and owner-scoped authz.Can(VerbWrite).
	actor, actorPrincipal, ok := s.authorizeShellExec(w, r)
	if !ok {
		return
	}
	// Mutating/destructive operation: strictly require exact agent ID or exact agent name.
	agentID, ok := s.resolveAgentID(w, r, r.PathValue("id"), true, authz.VerbWrite)
	if !ok {
		return
	}
	var req orchestrator.RewindRequest
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
	}
	req.AgentID = agentID
	// Always derive audit actor & actor_principal strictly on the server; never trust client JSON.
	req.Actor = actor
	req.ActorPrincipal = actorPrincipal
	res, err := s.orch.RewindAgent(r.Context(), req)
	if err != nil {
		writeOrchestratorErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleAgentRewindUndo(w http.ResponseWriter, r *http.Request) {
	if s.orch == nil {
		writeErr(w, http.StatusServiceUnavailable, fmt.Errorf("orchestrator is not configured"))
		return
	}
	// S6 + W10: Enforce strict Bearer auth over TCP, OS SO_PEERCRED actor derivation over
	// Unix socket, and owner-scoped authz.Can(VerbWrite).
	actor, actorPrincipal, ok := s.authorizeShellExec(w, r)
	if !ok {
		return
	}
	// Mutating/destructive operation: strictly require exact agent ID or exact agent name.
	agentID, ok := s.resolveAgentID(w, r, r.PathValue("id"), true, authz.VerbWrite)
	if !ok {
		return
	}
	var req orchestrator.UndoRewindRequest
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
	}
	req.AgentID = agentID
	// Always derive audit actor & actor_principal strictly on the server; never trust client JSON.
	req.Actor = actor
	req.ActorPrincipal = actorPrincipal
	res, err := s.orch.UndoRewindAgent(r.Context(), req)
	if err != nil {
		writeOrchestratorErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// ListRewindPoints fetches turn boundaries and snapshot verification status for an agent.
func (c *Client) ListRewindPoints(ctx context.Context, agentID string, limit int) (orchestrator.RewindPointsResponse, error) {
	path := "/v1/agents/" + url.PathEscape(agentID) + "/rewind-points"
	if limit > 0 {
		path += "?limit=" + strconv.Itoa(limit)
	}
	var out orchestrator.RewindPointsResponse
	err := c.doJSON(ctx, http.MethodGet, path, nil, &out)
	return out, err
}

// RewindAgent rewinds an agent's workspace, conversation, or both via POST /v1/agents/{id}/rewind.
func (c *Client) RewindAgent(ctx context.Context, agentID string, req orchestrator.RewindRequest) (orchestrator.RewindResult, error) {
	var out orchestrator.RewindResult
	err := c.doJSON(ctx, http.MethodPost, "/v1/agents/"+url.PathEscape(agentID)+"/rewind", req, &out)
	return out, err
}

// UndoRewindAgent undoes the latest non-undone rewind checkpoint via POST /v1/agents/{id}/rewind/undo.
func (c *Client) UndoRewindAgent(ctx context.Context, agentID string, req orchestrator.UndoRewindRequest) (orchestrator.RewindResult, error) {
	var out orchestrator.RewindResult
	err := c.doJSON(ctx, http.MethodPost, "/v1/agents/"+url.PathEscape(agentID)+"/rewind/undo", req, &out)
	return out, err
}
