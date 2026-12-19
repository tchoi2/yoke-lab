package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tchoi2/yoke/internal/authz"
	"github.com/tchoi2/yoke/internal/orchestrator"
)

// ShellUpgradeProtocol is the HTTP Upgrade protocol identifier negotiated on POST /v1/agents/{id}/shell.
const ShellUpgradeProtocol = "yoke-pty/v1"

const (
	maxShellFrameBytes                   = 1024 * 1024
	defaultShellOutQueueCap              = 512
	defaultShellWriteBackpressureTimeout = 5 * time.Second
)

// ShellOpenRequest configures opening an interactive daemon-proxied PTY shell on a remote agent.
type ShellOpenRequest struct {
	Argv        []string `json:"argv,omitempty"`
	Cwd         string   `json:"cwd,omitempty"`
	Cols        int      `json:"cols,omitempty"`
	Rows        int      `json:"rows,omitempty"`
	LeaseTTLSec int      `json:"lease_ttl_sec,omitempty"`
	LeaseTTLMS  int      `json:"lease_ttl_ms,omitempty"`
	Actor       string   `json:"actor,omitempty"`
}

// ShellFrame is a single NDJSON message exchanged over a hijacked yoke-pty/v1 connection.
//
// Client -> Daemon types: "stdin", "resize", "heartbeat", "close"
// Daemon -> Client types: "ready", "stdout", "warning", "heartbeat_ack", "error", "exit"
type ShellFrame struct {
	Type              string `json:"type"`
	DataB64           string `json:"data_b64,omitempty"`
	Cols              int    `json:"cols,omitempty"`
	Rows              int    `json:"rows,omitempty"`
	AgentID           string `json:"agent_id,omitempty"`
	ShellID           string `json:"shell_id,omitempty"`
	SandboxID         string `json:"sandbox_id,omitempty"`
	LeaseID           string `json:"lease_id,omitempty"`
	LeaseTTLMS        int64  `json:"lease_ttl_ms,omitempty"`
	ActiveTurnWarning string `json:"active_turn_warning,omitempty"`
	Message           string `json:"message,omitempty"`
	ExitCode          int    `json:"exit_code,omitempty"`
	Reason            string `json:"reason,omitempty"`
	SnapshotID        string `json:"snapshot_id,omitempty"`
	Error             string `json:"error,omitempty"`
}

// authorizeShellExec enforces B2 and W10 owner scoping:
//   - Over Unix socket (0600): permitted without Bearer token; audit actor is derived
//     strictly from OS SO_PEERCRED (`unix:<uid>`), never from request body/headers.
//   - Over TCP (including loopback and trusted CIDRs): requires a valid Authorization: Bearer
//     token (401 Unauthorized otherwise); audit actor is `"bearer-token"`.
//   - Target agent authorization is enforced via authz.Can (rejecting an agent: caller
//     targeting an agent with a different owner with 403 Forbidden).
func (s *Server) authorizeShellExec(w http.ResponseWriter, r *http.Request) (actor string, actorPrincipal string, ok bool) {
	peer := peerInfoForRequest(r)
	p := s.principalFromRequest(r)
	if peer.Transport == "unix" {
		if p.IsAgent() && p.EffectiveOwner() == "" {
			writeErr(w, http.StatusForbidden, fmt.Errorf("%w: unresolved agent caller cannot invoke shell/exec", authz.ErrForbidden))
			return "", "", false
		}
		if peer.HasPeerCred && peer.UID >= 0 {
			return fmt.Sprintf("unix:%d", peer.UID), p.String(), true
		}
		return "unix:unknown", p.String(), true
	}
	if !peer.AuthenticatedBearer && !s.hasValidBearerToken(r) {
		writeErr(w, http.StatusUnauthorized, fmt.Errorf("unauthorized: /exec and /shell over TCP require Authorization: Bearer"))
		return "", "", false
	}
	if p.IsAgent() && p.EffectiveOwner() == "" {
		writeErr(w, http.StatusForbidden, fmt.Errorf("%w: unresolved agent caller cannot invoke shell/exec", authz.ErrForbidden))
		return "", "", false
	}
	return "bearer-token", p.String(), true
}

func (s *Server) shellBackpressureParams() (queueCap int, wait time.Duration) {
	s.authMu.RLock()
	queueCap = s.shellOutQueueCap
	wait = s.shellBackpressureWait
	s.authMu.RUnlock()
	if queueCap <= 0 {
		queueCap = defaultShellOutQueueCap
	}
	if wait <= 0 {
		wait = defaultShellWriteBackpressureTimeout
	}
	return queueCap, wait
}

func (s *Server) handleAgentExec(w http.ResponseWriter, r *http.Request) {
	if s.orch == nil {
		writeErr(w, http.StatusServiceUnavailable, fmt.Errorf("orchestrator is not configured"))
		return
	}
	actor, actorPrincipal, ok := s.authorizeShellExec(w, r)
	if !ok {
		return
	}
	s.execAgentAuthorized(w, r, actor, actorPrincipal, nil, false)
}

// HandleAgentExecForUI exposes the managed-agent remote exec handler for same-origin
// authenticated Web UI routes (after they verify human UI session + CSRF or admin Bearer).
// It enforces the exact same requireExact ResolveAgentID(VerbWrite) check, server-derived
// audit actor, and remote-only ErrShellExecLocalUnsupported gate as POST /v1/agents/{id}/exec.
func (s *Server) HandleAgentExecForUI(
	w http.ResponseWriter,
	r *http.Request,
	actor string,
	actorPrincipal string,
	transform func(cmd string, res orchestrator.ExecAgentResult) any,
) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	if s.orch == nil {
		writeErr(w, http.StatusServiceUnavailable, fmt.Errorf("orchestrator is not configured"))
		return
	}
	s.execAgentAuthorized(w, r, actor, actorPrincipal, transform, true)
}

func (s *Server) execAgentAuthorized(
	w http.ResponseWriter,
	r *http.Request,
	actor string,
	actorPrincipal string,
	transform func(cmd string, res orchestrator.ExecAgentResult) any,
	scrubErrors bool,
) {
	// Require exact agent ID or exact agent name (never prefix or ses_ ID) and check authz.Can.
	id, ok := s.resolveAgentID(w, r, r.PathValue("id"), true, authz.VerbWrite)
	if !ok {
		return
	}
	var req orchestrator.ExecAgentRequest
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			if scrubErrors {
				writeErrScrubbed(w, http.StatusBadRequest, err)
			} else {
				writeErr(w, http.StatusBadRequest, err)
			}
			return
		}
	}
	req.AgentID = id
	// Always overwrite actor and actor_principal with server-derived peer identity (never trust client JSON).
	req.Actor = actor
	req.ActorPrincipal = actorPrincipal

	res, err := s.orch.ExecAgent(r.Context(), req)
	if err != nil {
		if scrubErrors {
			if errors.Is(err, orchestrator.ErrShellExecLocalUnsupported) {
				writeJSON(w, http.StatusBadRequest, map[string]string{
					"error": scrubLogSecrets(err.Error()),
					"code":  "shell_exec_local_unsupported",
				})
				return
			}
			writeOrchestratorErrScrubbed(w, err)
			return
		}
		writeOrchestratorErr(w, err)
		return
	}
	if transform != nil {
		writeJSON(w, http.StatusOK, transform(req.Command, res))
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleAgentShell(w http.ResponseWriter, r *http.Request) {
	if s.orch == nil {
		writeErr(w, http.StatusServiceUnavailable, fmt.Errorf("orchestrator is not configured"))
		return
	}
	actor, actorPrincipal, ok := s.authorizeShellExec(w, r)
	if !ok {
		return
	}
	// Require exact agent ID or exact agent name (never prefix or ses_ ID) and check authz.Can.
	id, ok := s.resolveAgentID(w, r, r.PathValue("id"), true, authz.VerbWrite)
	if !ok {
		return
	}
	if !strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), ShellUpgradeProtocol) {
		w.Header().Set("Upgrade", ShellUpgradeProtocol)
		writeErr(w, http.StatusUpgradeRequired, fmt.Errorf("shell endpoint requires Upgrade: %s", ShellUpgradeProtocol))
		return
	}
	var req ShellOpenRequest
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
	}

	var leaseTTL time.Duration
	if req.LeaseTTLMS > 0 {
		leaseTTL = time.Duration(req.LeaseTTLMS) * time.Millisecond
	} else if req.LeaseTTLSec > 0 {
		leaseTTL = time.Duration(req.LeaseTTLSec) * time.Second
	}

	queueCap, backpressureWait := s.shellBackpressureParams()
	outCh := make(chan ShellFrame, queueCap)
	exitCh := make(chan ShellFrame, 1)
	stopCallbacks := make(chan struct{})
	var stopCbOnce sync.Once
	closeStopCb := func() {
		stopCbOnce.Do(func() { close(stopCallbacks) })
	}

	var (
		shMu                sync.Mutex
		shellRef            *orchestrator.AgentShell
		slowClientTriggered atomic.Bool
	)

	// S4: Apply bounded backpressure instead of silently dropping PTY bytes.
	// If the client stays stalled beyond backpressureWait, close the shell with an explicit
	// reason="slow_client" exit frame so no silent byte loss can ever occur.
	enqueueFrame := func(f ShellFrame, isPTYOutput bool) {
		if slowClientTriggered.Load() {
			return
		}
		select {
		case outCh <- f:
			return
		case <-stopCallbacks:
			return
		default:
		}
		timer := time.NewTimer(backpressureWait)
		defer timer.Stop()
		select {
		case outCh <- f:
			return
		case <-stopCallbacks:
			return
		case <-timer.C:
			if !isPTYOutput {
				return
			}
			if slowClientTriggered.CompareAndSwap(false, true) {
				closeStopCb()
				shMu.Lock()
				cur := shellRef
				shMu.Unlock()
				if cur != nil {
					go func() {
						_, _, _ = cur.Close("slow_client")
					}()
				}
			}
		}
	}

	sh, err := s.orch.OpenAgentShell(r.Context(), orchestrator.OpenShellRequest{
		AgentID:        id,
		Actor:          actor,
		ActorPrincipal: actorPrincipal,
		Argv:           req.Argv,
		Cwd:            req.Cwd,
		Cols:           req.Cols,
		Rows:           req.Rows,
		LeaseTTL:       leaseTTL,
	}, orchestrator.ShellCallbacks{
		OnOutput: func(data []byte) {
			if len(data) == 0 {
				return
			}
			enqueueFrame(ShellFrame{
				Type:    "stdout",
				DataB64: base64.StdEncoding.EncodeToString(data),
			}, true)
		},
		OnWarning: func(msg string) {
			if strings.TrimSpace(msg) == "" {
				return
			}
			enqueueFrame(ShellFrame{
				Type:    "warning",
				Message: msg,
			}, false)
		},
		OnExit: func(exitCode int, reason, snapshotID string, snapErr error) {
			ef := ShellFrame{
				Type:       "exit",
				ExitCode:   exitCode,
				Reason:     reason,
				SnapshotID: snapshotID,
			}
			if reason == "slow_client" {
				ef.Error = "client too slow to consume PTY output"
			} else if snapErr != nil {
				ef.Error = scrubLogSecrets(snapErr.Error())
			}
			select {
			case exitCh <- ef:
			default:
			}
		},
	})
	if err != nil {
		closeStopCb()
		writeOrchestratorErr(w, err)
		return
	}
	shMu.Lock()
	shellRef = sh
	shMu.Unlock()
	if slowClientTriggered.Load() {
		go func() { _, _, _ = sh.Close("slow_client") }()
	}

	rc := http.NewResponseController(w)
	conn, brw, err := rc.Hijack()
	if err != nil {
		closeStopCb()
		_, _, _ = sh.Close("hijack_failed")
		writeErr(w, http.StatusInternalServerError, fmt.Errorf("hijack shell stream: %w", err))
		return
	}

	var writeMu sync.Mutex
	writeFrame := func(f ShellFrame, timeout time.Duration) error {
		b, merr := json.Marshal(f)
		if merr != nil {
			return merr
		}
		b = append(b, '\n')
		writeMu.Lock()
		defer writeMu.Unlock()
		if timeout <= 0 {
			timeout = 15 * time.Second
		}
		_ = conn.SetWriteDeadline(time.Now().Add(timeout))
		_, werr := conn.Write(b)
		return werr
	}

	// Complete HTTP 101 upgrade handshake and emit initial ready frame.
	if _, werr := brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: " + ShellUpgradeProtocol + "\r\n\r\n"); werr != nil {
		closeStopCb()
		_ = conn.Close()
		_, _, _ = sh.Close("upgrade_write_failed")
		return
	}
	if ferr := brw.Flush(); ferr != nil {
		closeStopCb()
		_ = conn.Close()
		_, _, _ = sh.Close("upgrade_flush_failed")
		return
	}
	if werr := writeFrame(ShellFrame{
		Type:              "ready",
		AgentID:           sh.AgentID,
		ShellID:           sh.ID,
		SandboxID:         sh.SandboxID,
		LeaseID:           sh.LeaseID,
		LeaseTTLMS:        sh.LeaseTTL.Milliseconds(),
		ActiveTurnWarning: sh.ActiveTurnWarning,
	}, 15*time.Second); werr != nil {
		closeStopCb()
		_ = conn.Close()
		_, _, _ = sh.Close("ready_write_failed")
		return
	}

	writeDeadline := max(backpressureWait, 2*time.Second)
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		defer func() {
			closeStopCb()
			_ = conn.Close()
		}()
		for {
			select {
			case ef := <-exitCh:
				if ef.Reason == "slow_client" {
					// Deliver explicit slow_client exit immediately instead of blocking on queued bytes.
					_ = writeFrame(ef, 2*time.Second)
					return
				}
				// Drain any buffered output frames emitted before normal/PTY exit.
				for {
					select {
					case f := <-outCh:
						if err := writeFrame(f, writeDeadline); err != nil {
							return
						}
					default:
						_ = writeFrame(ef, 5*time.Second)
						return
					}
				}
			case f := <-outCh:
				if slowClientTriggered.Load() {
					// Prioritize waiting for the slow_client exit frame rather than pushing more data.
					select {
					case ef := <-exitCh:
						_ = writeFrame(ef, 2*time.Second)
					case <-time.After(5 * time.Second):
					}
					return
				}
				if err := writeFrame(f, writeDeadline); err != nil {
					if slowClientTriggered.CompareAndSwap(false, true) {
						closeStopCb()
						go func() { _, _, _ = sh.Close("slow_client") }()
					} else {
						go func() { _, _, _ = sh.Close("client_write_error") }()
					}
					return
				}
			}
		}
	}()

	// Reader loop consumes client NDJSON frames until close, EOF/disconnect, or server close.
	sc := bufio.NewScanner(brw)
	sc.Buffer(make([]byte, 0, 64*1024), maxShellFrameBytes)
	closeReason := "client_disconnect"
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var f ShellFrame
		if uerr := json.Unmarshal(line, &f); uerr != nil {
			enqueueFrame(ShellFrame{Type: "error", Error: "invalid shell frame JSON"}, false)
			continue
		}
		switch f.Type {
		case "stdin":
			raw, derr := base64.StdEncoding.DecodeString(f.DataB64)
			if derr != nil {
				enqueueFrame(ShellFrame{Type: "error", Error: "invalid base64 stdin"}, false)
				continue
			}
			if werr := sh.Write(context.Background(), raw); werr != nil && !errors.Is(werr, orchestrator.ErrShellClosed) {
				enqueueFrame(ShellFrame{Type: "error", Error: scrubLogSecrets(werr.Error())}, false)
			}
		case "resize":
			if rerr := sh.Resize(context.Background(), f.Cols, f.Rows); rerr != nil {
				enqueueFrame(ShellFrame{Type: "error", Error: scrubLogSecrets(rerr.Error())}, false)
			}
		case "heartbeat":
			if lease, herr := sh.Heartbeat(); herr == nil {
				enqueueFrame(ShellFrame{Type: "heartbeat_ack", LeaseID: lease.LeaseID}, false)
			}
		case "close":
			closeReason = "client_close"
			goto doneReading
		default:
			enqueueFrame(ShellFrame{Type: "error", Error: fmt.Sprintf("unknown shell frame type %q", f.Type)}, false)
		}
	}

doneReading:
	_, _, _ = sh.Close(closeReason)
	<-writerDone
}

// --- Client Methods ---

// ExecAgent executes a non-interactive command inside a managed remote agent's sandbox via the daemon.
func (c *Client) ExecAgent(ctx context.Context, agentID string, req orchestrator.ExecAgentRequest) (orchestrator.ExecAgentResult, error) {
	var out orchestrator.ExecAgentResult
	err := c.doJSON(ctx, http.MethodPost, "/v1/agents/"+url.PathEscape(agentID)+"/exec", req, &out)
	return out, err
}

// ShellStream wraps an upgraded full-duplex yoke-pty/v1 NDJSON stream to the daemon.
type ShellStream struct {
	Ready ShellFrame

	rwc       io.ReadWriteCloser
	sc        *bufio.Scanner
	writeMu   sync.Mutex
	closeOnce sync.Once
}

// OpenAgentShell upgrades POST /v1/agents/{id}/shell into an interactive PTY stream through the daemon.
func (c *Client) OpenAgentShell(ctx context.Context, agentID string, reqBody ShellOpenRequest) (*ShellStream, error) {
	b, err := json.Marshal(reqBody)
	if err != nil {
		return nil, err
	}
	req, err := c.newRequest(ctx, http.MethodPost, "/v1/agents/"+url.PathEscape(agentID)+"/shell", bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", ShellUpgradeProtocol)

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("connect to %s: %w (is `yoke serve` running?)", c.Target(), err)
	}
	if resp.StatusCode >= 400 {
		defer resp.Body.Close()
		apiErr := &APIError{StatusCode: resp.StatusCode}
		_ = json.NewDecoder(resp.Body).Decode(apiErr)
		return nil, apiErr
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("expected HTTP 101 Switching Protocols for shell, got HTTP %d", resp.StatusCode)
	}
	rwc, ok := resp.Body.(io.ReadWriteCloser)
	if !ok {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("shell transport does not support full-duplex read/write")
	}

	sc := bufio.NewScanner(rwc)
	sc.Buffer(make([]byte, 0, 64*1024), maxShellFrameBytes)
	st := &ShellStream{
		rwc: rwc,
		sc:  sc,
	}
	ready, err := st.Recv()
	if err != nil {
		_ = st.Close()
		return nil, fmt.Errorf("read shell ready frame: %w", err)
	}
	if ready.Type != "ready" {
		_ = st.Close()
		return nil, fmt.Errorf("expected initial shell ready frame, got %q", ready.Type)
	}
	st.Ready = ready
	return st, nil
}

func (s *ShellStream) sendFrame(f ShellFrame) error {
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, err = s.rwc.Write(b)
	return err
}

// SendStdin sends raw terminal bytes to the remote PTY.
func (s *ShellStream) SendStdin(data []byte) error {
	if len(data) == 0 {
		return nil
	}
	return s.sendFrame(ShellFrame{
		Type:    "stdin",
		DataB64: base64.StdEncoding.EncodeToString(data),
	})
}

// SendResize requests resizing the remote PTY window.
func (s *ShellStream) SendResize(cols, rows int) error {
	return s.sendFrame(ShellFrame{
		Type: "resize",
		Cols: cols,
		Rows: rows,
	})
}

// SendHeartbeat renews the daemon-owned TTL keep-awake lease for this shell.
func (s *ShellStream) SendHeartbeat() error {
	return s.sendFrame(ShellFrame{Type: "heartbeat"})
}

// SendClose requests graceful shell teardown and snapshot capture on the daemon.
func (s *ShellStream) SendClose() error {
	return s.sendFrame(ShellFrame{Type: "close"})
}

// Recv reads the next NDJSON ShellFrame from the daemon.
func (s *ShellStream) Recv() (ShellFrame, error) {
	for s.sc.Scan() {
		line := bytes.TrimSpace(s.sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var f ShellFrame
		if err := json.Unmarshal(line, &f); err != nil {
			return ShellFrame{}, fmt.Errorf("decode shell frame: %w", err)
		}
		return f, nil
	}
	if err := s.sc.Err(); err != nil {
		return ShellFrame{}, err
	}
	return ShellFrame{}, io.EOF
}

// Close closes the underlying upgraded connection.
func (s *ShellStream) Close() error {
	var err error
	s.closeOnce.Do(func() {
		err = s.rwc.Close()
	})
	return err
}
