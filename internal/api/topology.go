package api

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/tchoi2/tawl/internal/authz"
	"github.com/tchoi2/tawl/internal/discovery"
	"github.com/tchoi2/tawl/internal/store"
	"github.com/tchoi2/tawl/internal/topology"
)

const defaultTopologyCacheTTL = 2 * time.Second

// SetTmuxCollector injects a custom read-only TmuxCollector (primarily for deterministic tests).
func (s *Server) SetTmuxCollector(c topology.TmuxCollector) {
	s.topoMu.Lock()
	s.topoCollector = c
	s.topoCachedIn = nil
	s.topoMu.Unlock()
}

// SetExternalSessionDiscoverer overrides ~/.claude/sessions discovery (primarily for hermetic tests).
func (s *Server) SetExternalSessionDiscoverer(fn func() ([]discovery.ExternalSession, error)) {
	s.topoMu.Lock()
	s.topoDiscover = fn
	s.topoCachedIn = nil
	s.topoMu.Unlock()
}

// SetTopologyCacheTTL overrides the default 2s topology cache TTL.
func (s *Server) SetTopologyCacheTTL(ttl time.Duration) {
	s.topoMu.Lock()
	s.topoCacheTTL = ttl
	s.topoMu.Unlock()
}

func parseBoolQuery(q url.Values, key string, def bool) bool {
	raw := strings.ToLower(strings.TrimSpace(q.Get(key)))
	if raw == "" {
		return def
	}
	switch raw {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return def
	}
}

func (s *Server) collectTopologyInput(ctx context.Context, refresh bool) topology.BuildInput {
	s.topoMu.Lock()
	ttl := s.topoCacheTTL
	if ttl <= 0 {
		ttl = defaultTopologyCacheTTL
	}
	if !refresh && s.topoCachedIn != nil && time.Since(s.topoCachedAt) < ttl {
		cached := *s.topoCachedIn
		s.topoMu.Unlock()
		return cached
	}
	collector := s.topoCollector
	if collector == nil {
		collector = topology.ExecTmuxCollector{}
	}
	discover := s.topoDiscover
	s.topoMu.Unlock()

	host, _ := os.Hostname()

	panes, tmuxErr := collector.ListPanes(ctx)
	tmuxAvailable := tmuxErr == nil
	tmuxErrStr := ""
	if tmuxErr != nil {
		tmuxErrStr = tmuxErr.Error()
	}

	var extSessions []discovery.ExternalSession
	if discover != nil {
		extSessions, _ = discover()
	} else if home, err := os.UserHomeDir(); err == nil {
		extSessions, _ = discovery.DiscoverClaudeCode(home, nil)
	}

	var tawlSessions []store.SessionIndexRow
	var agentInputs []topology.AgentInput
	if s.mgr != nil {
		tawlSessions, _ = s.mgr.ListSessions(false)

		extProcs, _ := s.mgr.ListActiveExternalProcesses()
		extByAgent := make(map[string]store.ExternalProcessView, len(extProcs))
		for _, ep := range extProcs {
			extByAgent[ep.AgentID] = ep
		}

		agents, _ := s.mgr.ListAgents(store.AgentFilter{IncludeRetired: false})
		agentInputs = make([]topology.AgentInput, 0, len(agents))
		for _, a := range agents {
			ai := topology.AgentInput{Agent: a}
			if det, err := s.mgr.GetAgentDetail(a.ID); err == nil {
				if det.Process != nil && det.Process.EndedAt == "" {
					p := *det.Process
					ai.Process = &p
				}
				for _, e := range det.Edges {
					if e.FromAgentID == a.ID && e.EdgeType == store.EdgeReportsTo && e.ValidTo == "" {
						ai.ParentID = e.ToAgentID
						break
					}
				}
				if det.Session != nil {
					ai.WorkDir = det.Session.Cwd
					ai.WorktreeBranch = det.Session.WorktreeBranch
				}
			}
			if ep, ok := extByAgent[a.ID]; ok {
				if ai.WorkDir == "" {
					ai.WorkDir = ep.Cwd
				}
				if ai.WorktreeBranch == "" {
					ai.WorktreeBranch = ep.WorktreeBranch
				}
				if ai.Process == nil {
					ai.Process = &store.Process{
						AgentID:         ep.AgentID,
						Harness:         ep.Harness,
						NativeSessionID: ep.NativeSessionID,
						Host:            ep.Host,
						PID:             ep.PID,
						TmuxTarget:      ep.TmuxTarget,
						StartedAt:       ep.StartedAt,
						LastSeenAt:      ep.LastSeenAt,
					}
				}
			}
			if ai.WorkDir == "" {
				if wd, err := s.mgr.DaemonStore().GetAgentWorkDir(a.ID); err == nil {
					ai.WorkDir = wd
				}
			}
			agentInputs = append(agentInputs, ai)
		}
	}

	raw := topology.BuildInput{
		Now:              time.Now().UTC(),
		Host:             host,
		TmuxAvailable:    tmuxAvailable,
		TmuxError:        tmuxErrStr,
		Panes:            panes,
		ExternalSessions: extSessions,
		Agents:           agentInputs,
		TawlSessions:     tawlSessions,
		GitResolver:      topology.NewGitResolver(),
	}

	s.topoMu.Lock()
	s.topoCachedIn = &raw
	s.topoCachedAt = time.Now()
	s.topoMu.Unlock()

	return raw
}

func (s *Server) handleGetTopology(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	inferred := parseBoolQuery(q, "inferred", true)
	shells := parseBoolQuery(q, "shells", true)
	refresh := parseBoolQuery(q, "refresh", false)

	p := s.principalFromRequest(r)
	in := s.collectTopologyInput(r.Context(), refresh)
	// Filter cached topology inputs per caller principal so private objects of another owner never leak.
	if len(in.Agents) > 0 {
		filteredAgents := make([]topology.AgentInput, 0, len(in.Agents))
		for _, ai := range in.Agents {
			if authz.Can(p, authz.VerbRead, agentAuthzObject(ai.Agent)) == nil {
				filteredAgents = append(filteredAgents, ai)
			}
		}
		in.Agents = filteredAgents
	}
	if len(in.TawlSessions) > 0 {
		filteredSessions := make([]store.SessionIndexRow, 0, len(in.TawlSessions))
		for _, row := range in.TawlSessions {
			if authz.Can(p, authz.VerbRead, sessionAuthzObject(row)) == nil {
				filteredSessions = append(filteredSessions, row)
			}
		}
		in.TawlSessions = filteredSessions
	}
	in.Options = topology.BuildOptions{
		IncludeInferred: inferred,
		IncludeShells:   shells,
	}
	snap := topology.Build(in)
	writeJSON(w, http.StatusOK, snap)
}

// GetTopology fetches the current topology snapshot over api.sock or HTTP.
func (c *Client) GetTopology(ctx context.Context, inferred, shells, refresh bool) (topology.Snapshot, error) {
	params := url.Values{}
	if !inferred {
		params.Set("inferred", "false")
	}
	if !shells {
		params.Set("shells", "false")
	}
	if refresh {
		params.Set("refresh", "1")
	}
	path := "/v1/topology"
	if enc := params.Encode(); enc != "" {
		path += "?" + enc
	}
	var snap topology.Snapshot
	err := c.doJSON(ctx, http.MethodGet, path, nil, &snap)
	return snap, err
}
