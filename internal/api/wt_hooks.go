package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/tchoi2/yoke/internal/authz"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
)

func (s *Server) handleHookWTPostCreate(w http.ResponseWriter, r *http.Request) {
	if s.orch == nil {
		writeErr(w, http.StatusServiceUnavailable, fmt.Errorf("orchestrator is not configured"))
		return
	}
	var req orchestrator.WTPostCreateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	p := s.principalFromRequest(r)
	if !p.IsSystem() && p.EffectiveOwner() == "" {
		writeErr(w, http.StatusForbidden, fmt.Errorf("%w: unresolved agent principal cannot invoke wt-post-create", authz.ErrForbidden))
		return
	}
	req.OwnerPrincipal = p.EffectiveOwner()
	req.SenderPrincipal = p.String()
	if canon, cerr := workspace.CanonicalizeWorktreePath(req.WorktreePath); cerr == nil && s.mgr != nil && s.mgr.DaemonStore() != nil {
		if existing, lerr := s.mgr.DaemonStore().ListAgentsByWorktreePath(canon, false); lerr == nil {
			for _, det := range existing {
				if aerr := authz.Can(p, authz.VerbWrite, agentAuthzObject(det.Agent)); aerr != nil {
					writeErr(w, http.StatusForbidden, aerr)
					return
				}
			}
		}
	}
	res, err := s.orch.WTPostCreate(r.Context(), req)
	if err != nil {
		writeOrchestratorErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleHookWTPreRemove(w http.ResponseWriter, r *http.Request) {
	if s.orch == nil {
		writeErr(w, http.StatusServiceUnavailable, fmt.Errorf("orchestrator is not configured"))
		return
	}
	var req orchestrator.WTPreRemoveRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	p := s.principalFromRequest(r)
	if !p.IsSystem() && p.EffectiveOwner() == "" {
		writeErr(w, http.StatusForbidden, fmt.Errorf("%w: unresolved agent principal cannot invoke wt-pre-remove", authz.ErrForbidden))
		return
	}
	verb := authz.VerbRead
	if req.ForceRetire {
		verb = authz.VerbWrite
	}
	if canon, cerr := workspace.CanonicalizeWorktreePath(req.WorktreePath); cerr == nil && s.mgr != nil && s.mgr.DaemonStore() != nil {
		if existing, lerr := s.mgr.DaemonStore().ListAgentsByWorktreePath(canon, false); lerr == nil {
			for _, det := range existing {
				if aerr := authz.Can(p, verb, agentAuthzObject(det.Agent)); aerr != nil {
					writeErr(w, http.StatusForbidden, aerr)
					return
				}
			}
		}
	}
	res, err := s.orch.WTPreRemove(r.Context(), req, func(agentID string, policy store.RetireChildPolicy) (store.Agent, error) {
		return s.mgr.RetireAgent(agentID, policy)
	})
	if err != nil {
		writeOrchestratorErr(w, err)
		return
	}
	if !res.Allowed {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":         orchestrator.FormatWTPreRemoveBlockingMessage(res),
			"code":          "wt_pre_remove_blocked",
			"blocked":       true,
			"wt_pre_remove": res,
		})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (c *Client) HookWTPostCreate(ctx context.Context, req orchestrator.WTPostCreateRequest) (orchestrator.WTPostCreateResult, error) {
	var out orchestrator.WTPostCreateResult
	err := c.doJSON(ctx, http.MethodPost, "/v1/hooks/wt/post-create", req, &out)
	return out, err
}

func (c *Client) HookWTPreRemove(ctx context.Context, req orchestrator.WTPreRemoveRequest) (orchestrator.WTPreRemoveResult, error) {
	var out orchestrator.WTPreRemoveResult
	err := c.doJSON(ctx, http.MethodPost, "/v1/hooks/wt/pre-remove", req, &out)
	if err != nil {
		var apiErr *APIError
		if errors.As(err, &apiErr) && apiErr.WTPreRemove != nil {
			return *apiErr.WTPreRemove, err
		}
	}
	return out, err
}
