package acp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/tchoi2/tawl/internal/config"
	"github.com/tchoi2/tawl/internal/engine"
	"github.com/tchoi2/tawl/internal/provider"
	"github.com/tchoi2/tawl/internal/store"
)

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcNotification struct {
	JSONRPC string `json:"jsonrpc"`
	Method  string `json:"method"`
	Params  any    `json:"params"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type acpSession struct {
	id     string
	st     *store.SessionStore
	eng    *engine.Engine
	mu     sync.Mutex
	cancel context.CancelFunc
}

// Server implements TAWL Mode 3: Agent Client Protocol (ACP) JSON-RPC 2.0 server over stdio.
type Server struct {
	cfg      config.Config
	prov     provider.Provider
	defaultCwd string
	holderID string

	outMu    sync.Mutex
	out      io.Writer
	mu       sync.Mutex
	sessions map[string]*acpSession
}

func NewServer(cfg config.Config, prov provider.Provider, defaultCwd string, out io.Writer) *Server {
	return &Server{
		cfg:        cfg,
		prov:       prov,
		defaultCwd: defaultCwd,
		holderID:   "acp_" + uuid.NewString(),
		out:        out,
		sessions:   make(map[string]*acpSession),
	}
}

func (s *Server) sendResp(id json.RawMessage, result any, rerr *rpcError) {
	s.outMu.Lock()
	defer s.outMu.Unlock()
	b, _ := json.Marshal(rpcResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result:  result,
		Error:   rerr,
	})
	_, _ = fmt.Fprintln(s.out, string(b))
}

func (s *Server) sendNotify(method string, params any) {
	s.outMu.Lock()
	defer s.outMu.Unlock()
	b, _ := json.Marshal(rpcNotification{
		JSONRPC: "2.0",
		Method:  method,
		Params:  params,
	})
	_, _ = fmt.Fprintln(s.out, string(b))
}

func (s *Server) Serve(ctx context.Context, in io.Reader) error {
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	var wg sync.WaitGroup
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			continue
		}
		wg.Add(1)
		go func(r rpcRequest) {
			defer wg.Done()
			s.dispatch(ctx, r)
		}(req)
	}
	wg.Wait()
	s.closeAll()
	return sc.Err()
}

func (s *Server) closeAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, as := range s.sessions {
		_ = as.st.ReleaseLease(s.holderID)
		_ = as.st.Close()
	}
}

func (s *Server) openOrLoad(id, cwd string) (*acpSession, error) {
	s.mu.Lock()
	if existing, ok := s.sessions[id]; ok {
		s.mu.Unlock()
		return existing, nil
	}
	s.mu.Unlock()

	if cwd == "" {
		cwd = s.defaultCwd
	}
	if cwd == "" {
		cwd, _ = os.Getwd()
	}
	cwd, _ = filepath.Abs(cwd)

	st, err := store.OpenSessionStore(s.cfg.SessionDBPath(id))
	if err != nil {
		return nil, err
	}
	if err := st.AcquireLease(s.holderID, "acp", 60*time.Second); err != nil {
		_ = st.Close()
		return nil, err
	}
	_, _ = st.RecoverInterruptedRuns()
	meta, err := st.InitOrLoadMeta(store.SessionMeta{
		ID:    id,
		Title: "ACP Session",
		Kind:  store.KindStandard,
		Cwd:   cwd,
	}, store.DefaultSessionConfig(s.cfg.Model))
	if err != nil {
		_ = st.Close()
		return nil, err
	}

	eng := engine.New(meta.ID, meta.Cwd, meta.Kind, s.cfg, st, s.prov, nil)
	eng.OnEvent = func(ev engine.Event) {
		s.sendNotify("session/update", map[string]any{
			"sessionId": meta.ID,
			"event":     ev,
		})
	}
	as := &acpSession{id: meta.ID, st: st, eng: eng}
	s.mu.Lock()
	s.sessions[meta.ID] = as
	s.mu.Unlock()
	return as, nil
}

func (s *Server) dispatch(ctx context.Context, req rpcRequest) {
	switch req.Method {
	case "initialize":
		s.sendResp(req.ID, map[string]any{
			"protocolVersion": "2025-01-01",
			"serverInfo":      map[string]string{"name": "tawl-acp", "version": "0.3.0"},
			"capabilities":    map[string]any{"streaming": true, "sessions": true},
		}, nil)

	case "session/new":
		var p struct {
			Cwd string `json:"cwd"`
		}
		_ = json.Unmarshal(req.Params, &p)
		id := "acp_" + strings.ReplaceAll(uuid.NewString()[:8], "-", "")
		as, err := s.openOrLoad(id, p.Cwd)
		if err != nil {
			s.sendResp(req.ID, nil, &rpcError{Code: -32000, Message: err.Error()})
			return
		}
		s.sendResp(req.ID, map[string]string{"sessionId": as.id}, nil)

	case "session/load":
		var p struct {
			SessionID string `json:"sessionId"`
			Cwd       string `json:"cwd"`
		}
		_ = json.Unmarshal(req.Params, &p)
		as, err := s.openOrLoad(p.SessionID, p.Cwd)
		if err != nil {
			s.sendResp(req.ID, nil, &rpcError{Code: -32000, Message: err.Error()})
			return
		}
		s.sendResp(req.ID, map[string]string{"sessionId": as.id}, nil)

	case "session/prompt":
		var p struct {
			SessionID string `json:"sessionId"`
			Prompt    string `json:"prompt"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil || p.SessionID == "" {
			s.sendResp(req.ID, nil, &rpcError{Code: -32602, Message: "sessionId and prompt required"})
			return
		}
		as, err := s.openOrLoad(p.SessionID, "")
		if err != nil {
			s.sendResp(req.ID, nil, &rpcError{Code: -32000, Message: err.Error()})
			return
		}
		runCtx, cancel := context.WithCancel(ctx)
		as.mu.Lock()
		as.cancel = cancel
		as.mu.Unlock()
		out, rerr := as.eng.RunRootTurn(runCtx, engine.TurnParams{
			TriggerSource: "acp",
			DirectPrompt:  p.Prompt,
		})
		cancel()
		as.mu.Lock()
		as.cancel = nil
		as.mu.Unlock()
		if rerr != nil {
			s.sendResp(req.ID, nil, &rpcError{Code: -32000, Message: rerr.Error()})
			return
		}
		s.sendResp(req.ID, map[string]any{
			"stopReason": "end_turn",
			"text":       out.FinalText,
			"costUsd":    out.CostUSD,
		}, nil)

	case "session/cancel":
		var p struct {
			SessionID string `json:"sessionId"`
		}
		_ = json.Unmarshal(req.Params, &p)
		s.mu.Lock()
		as, ok := s.sessions[p.SessionID]
		s.mu.Unlock()
		if ok {
			as.mu.Lock()
			if as.cancel != nil {
				as.cancel()
			}
			as.mu.Unlock()
		}
		if len(req.ID) > 0 {
			s.sendResp(req.ID, map[string]string{"status": "cancelled"}, nil)
		}

	default:
		if len(req.ID) > 0 {
			s.sendResp(req.ID, nil, &rpcError{Code: -32601, Message: "method not found: " + req.Method})
		}
	}
}
