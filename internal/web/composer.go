package web

import (
	"fmt"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/redact"
)

// WebExecMaxDisplayBytes bounds the stdout and stderr display payload returned by
// POST /ui/agents/{id}/exec to keep ephemeral shell cards compact and responsive.
const WebExecMaxDisplayBytes = 16 * 1024

// WebExecResponse is the redacted, display-bounded JSON payload returned to the
// Web UI composer for !<cmd> remote sandbox exec calls. It is strictly ephemeral
// (never persisted to the transcript and never sent to the model).
type WebExecResponse struct {
	AgentID           string `json:"agent_id"`
	Command           string `json:"command"`
	ExitCode          int    `json:"exit_code"`
	Stdout            string `json:"stdout"`
	Stderr            string `json:"stderr"`
	DurationMS        int64  `json:"duration_ms"`
	StdoutBytes       int    `json:"stdout_bytes"`
	StderrBytes       int    `json:"stderr_bytes"`
	Truncated         bool   `json:"truncated"`
	StdoutTruncated   bool   `json:"stdout_truncated,omitempty"`
	StderrTruncated   bool   `json:"stderr_truncated,omitempty"`
	DisplayMaxBytes   int    `json:"display_max_bytes"`
	SnapshotID        string `json:"snapshot_id,omitempty"`
	ActiveTurnWarning string `json:"active_turn_warning,omitempty"`
	Ephemeral         bool   `json:"ephemeral"`
	ModelTokens       int    `json:"model_tokens"`
}

// scrubAndCapWebExecField scrubs secrets with redact.ScrubLogSecrets BEFORE applying
// the UTF-8 rune-safe display byte cap so secrets straddling the truncation boundary
// are still redacted.
func scrubAndCapWebExecField(s string, maxBytes int) (string, bool) {
	scrubbed := redact.ScrubLogSecrets(s)
	if maxBytes <= 0 || len(scrubbed) <= maxBytes {
		return scrubbed, false
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(scrubbed[cut]) {
		cut--
	}
	return scrubbed[:cut] + fmt.Sprintf("\n... [output truncated at %d bytes]", maxBytes), true
}

func formatWebExecResponse(cmd string, res orchestrator.ExecAgentResult) WebExecResponse {
	stdout, stdoutCut := scrubAndCapWebExecField(res.Stdout, WebExecMaxDisplayBytes)
	stderr, stderrCut := scrubAndCapWebExecField(res.Stderr, WebExecMaxDisplayBytes)
	cmdDisplay := redact.ScrubLogSecrets(strings.TrimSpace(cmd))
	warning := redact.ScrubLogSecrets(res.ActiveTurnWarning)
	return WebExecResponse{
		AgentID:           res.AgentID,
		Command:           cmdDisplay,
		ExitCode:          res.ExitCode,
		Stdout:            stdout,
		Stderr:            stderr,
		DurationMS:        res.DurationMS,
		StdoutBytes:       res.StdoutBytes,
		StderrBytes:       res.StderrBytes,
		Truncated:         res.Truncated || stdoutCut || stderrCut,
		StdoutTruncated:   stdoutCut,
		StderrTruncated:   stderrCut,
		DisplayMaxBytes:   WebExecMaxDisplayBytes,
		SnapshotID:        res.SnapshotID,
		ActiveTurnWarning: warning,
		Ephemeral:         true,
		ModelTokens:       0,
	}
}

func (s *Server) uiCommandActor(r *http.Request) string {
	if s.isAuthenticatedBearer(r) {
		return "bearer-token"
	}
	return "web-ui"
}

func (s *Server) handleUIAgentExec(w http.ResponseWriter, r *http.Request) {
	p, ok := s.authorizeSensitiveUIHuman(w, r)
	if !ok {
		return
	}
	if s.apiSrv == nil {
		http.Error(w, "api server unavailable", http.StatusServiceUnavailable)
		return
	}
	s.apiSrv.HandleAgentExecForUI(w, r, s.uiCommandActor(r), p.String(), func(cmd string, res orchestrator.ExecAgentResult) any {
		return formatWebExecResponse(cmd, res)
	})
}

func (s *Server) handleUIAgentRewind(w http.ResponseWriter, r *http.Request) {
	p, ok := s.authorizeSensitiveUIHuman(w, r)
	if !ok {
		return
	}
	if s.apiSrv == nil {
		http.Error(w, "api server unavailable", http.StatusServiceUnavailable)
		return
	}
	s.apiSrv.HandleAgentRewindForUI(w, r, s.uiCommandActor(r), p.String())
}

func (s *Server) handleUIAgentRewindUndo(w http.ResponseWriter, r *http.Request) {
	p, ok := s.authorizeSensitiveUIHuman(w, r)
	if !ok {
		return
	}
	if s.apiSrv == nil {
		http.Error(w, "api server unavailable", http.StatusServiceUnavailable)
		return
	}
	s.apiSrv.HandleAgentRewindUndoForUI(w, r, s.uiCommandActor(r), p.String())
}
