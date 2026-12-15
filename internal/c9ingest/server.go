package c9ingest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
)

const (
	maxTypeLen           = 128
	maxRelaySessionIDLen = 128
	maxHarnessLen        = 64
	maxRefLen            = 256
)

var errBatchTooLarge = errors.New("event batch exceeds max events")

// Config configures the Zone 1 C9 ingest-only HTTP-over-UDS server.
type Config struct {
	// SocketPath is the host path for the dedicated C9 ingest-only UDS (e.g. ingest.sock).
	// It MUST be distinct from the control-plane api.sock.
	SocketPath string

	// ControlPlaneSocketPath optionally specifies the control-plane api.sock path so
	// StartUnixSocket can reject accidental collisions fail-closed.
	ControlPlaneSocketPath string

	// Tokens holds the Zone 1 per-workspace ingest token registry. When nil, a new
	// registry is created automatically.
	Tokens *IngestTokenRegistry

	// Recorder persists or forwards Zone 1-normalized untrusted C9 events for
	// visibility ONLY. Never called with Trusted=true or non-harness layers.
	Recorder EventRecorder

	// MaxRequestBytes caps the total HTTP body size on event ingest (default 64 KiB).
	MaxRequestBytes int

	// MaxBatchEvents caps the number of events per ingest batch (default 32).
	MaxBatchEvents int

	// MaxEventBytes caps the serialized size of any single event item (default 16 KiB).
	MaxEventBytes int

	// RateLimitPerSec configures the per-token event rate when Tokens is auto-created.
	RateLimitPerSec float64

	// RateLimitBurst configures the per-token burst size when Tokens is auto-created.
	RateLimitBurst int

	// TokenTTL configures the token lifetime when Tokens is auto-created (default 24h).
	TokenTTL time.Duration

	// Now optionally overrides the server clock for deterministic timestamps in tests.
	Now func() time.Time
}

// Server serves the dedicated Zone 1 C9 ingest-only HTTP-over-UDS endpoint.
// Every route outside the strict C9 ingest allowlist returns 403 Forbidden.
type Server struct {
	cfg    Config
	tokens *IngestTokenRegistry
	nowFn  func() time.Time

	mu            sync.Mutex
	httpSrv       *http.Server
	listener      net.Listener
	boundSockPath string
	boundSockInfo os.FileInfo
	sockLock      *socketLock

	accepted             atomic.Int64
	deduplicated         atomic.Int64
	keepalives           atomic.Int64
	malformedDropped     atomic.Int64
	oversizedDropped     atomic.Int64
	rateLimited          atomic.Int64
	forbiddenRejected    atomic.Int64
	unauthorizedRejected atomic.Int64
}

// NewServer constructs a Zone 1 C9 ingest-only Server.
func NewServer(cfg Config) *Server {
	if cfg.MaxRequestBytes <= 0 {
		cfg.MaxRequestBytes = DefaultMaxRequestBytes
	}
	if cfg.MaxBatchEvents <= 0 {
		cfg.MaxBatchEvents = DefaultMaxBatchEvents
	}
	if cfg.MaxEventBytes <= 0 {
		cfg.MaxEventBytes = DefaultMaxEventBytes
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	tokens := cfg.Tokens
	if tokens == nil {
		tokens = NewTokenRegistry(
			WithRateLimit(cfg.RateLimitPerSec, cfg.RateLimitBurst),
			WithTokenTTL(cfg.TokenTTL),
			WithRegistryClock(nowFn),
		)
	}
	s := &Server{
		cfg:    cfg,
		tokens: tokens,
		nowFn:  nowFn,
	}
	s.httpSrv = &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    8 * 1024,
	}
	return s
}

// Tokens returns the server's per-workspace IngestTokenRegistry.
func (s *Server) Tokens() *IngestTokenRegistry {
	return s.tokens
}

// SocketPath returns the configured UDS path for this ingest server.
func (s *Server) SocketPath() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfg.SocketPath
}

// Handler returns the http.Handler serving strictly C9 ingest routes.
func (s *Server) Handler() http.Handler {
	return s
}

// Stats returns a snapshot of atomic ingest/security counters.
func (s *Server) Stats() Stats {
	return Stats{
		Accepted:             s.accepted.Load(),
		Deduplicated:         s.deduplicated.Load(),
		Keepalives:           s.keepalives.Load(),
		MalformedDropped:     s.malformedDropped.Load(),
		OversizedDropped:     s.oversizedDropped.Load(),
		RateLimited:          s.rateLimited.Load(),
		ForbiddenRejected:    s.forbiddenRejected.Load(),
		UnauthorizedRejected: s.unauthorizedRejected.Load(),
	}
}

// StartUnixSocket binds and starts the dedicated ingest-only Unix domain socket
// (mode 0600 inside a 0700 directory). It fails closed if SocketPath is empty,
// traverses a symlinked ancestor directory, is a symlink, or collides with api.sock
// or ControlPlaneSocketPath (by canonical path or inode identity) BEFORE removing
// any existing socket file.
func (s *Server) StartUnixSocket() error {
	s.mu.Lock()
	rawCfgPath := s.cfg.SocketPath
	rawCPPath := s.cfg.ControlPlaneSocketPath
	s.mu.Unlock()

	if strings.ContainsAny(rawCfgPath, "\x00\r\n") {
		return fmt.Errorf("c9ingest: socket path contains control characters")
	}
	rawSock := strings.TrimSpace(rawCfgPath)
	if rawSock == "" {
		return fmt.Errorf("c9ingest: socket path is required")
	}
	absSock, err := filepath.Abs(rawSock)
	if err != nil {
		return fmt.Errorf("c9ingest: resolve socket path: %w", err)
	}
	absSock = filepath.Clean(absSock)
	if strings.EqualFold(filepath.Base(absSock), "api.sock") {
		return fmt.Errorf("c9ingest: ingest socket %q must not be named api.sock", absSock)
	}

	dir := filepath.Dir(absSock)
	if err := ensurePrivateSocketDir(dir); err != nil {
		return err
	}

	// Reject obvious control-plane path collisions before touching any lock or socket file.
	checkCPCollision := func(existingFI os.FileInfo) error {
		cp := strings.TrimSpace(rawCPPath)
		if cp == "" {
			return nil
		}
		absCP, cerr := filepath.Abs(cp)
		if cerr != nil {
			return nil
		}
		absCP = filepath.Clean(absCP)
		cpCanonical := absCP
		if rp, err := filepath.EvalSymlinks(absCP); err == nil && rp != "" {
			cpCanonical = filepath.Clean(rp)
		} else if rd, err := filepath.EvalSymlinks(filepath.Dir(absCP)); err == nil && rd != "" {
			cpCanonical = filepath.Join(filepath.Clean(rd), filepath.Base(absCP))
		}
		if absSock == absCP || absSock == cpCanonical {
			return fmt.Errorf("c9ingest: ingest socket %q must be separate from control-plane socket %q", absSock, cp)
		}
		if existingFI != nil {
			if cpFI, serr := os.Stat(absCP); serr == nil && os.SameFile(existingFI, cpFI) {
				return fmt.Errorf("c9ingest: ingest socket %q shares inode with control-plane socket %q", absSock, cp)
			}
			if cpFI, serr := os.Lstat(absCP); serr == nil && os.SameFile(existingFI, cpFI) {
				return fmt.Errorf("c9ingest: ingest socket %q shares inode with control-plane socket %q", absSock, cp)
			}
		}
		return nil
	}
	if err := checkCPCollision(nil); err != nil {
		return err
	}

	sockLock, err := acquireSocketLock(absSock)
	if err != nil {
		return err
	}
	releaseLockOnErr := func() {
		if sockLock != nil {
			_ = sockLock.Close()
			sockLock = nil
		}
	}

	existingFI, lerr := os.Lstat(absSock)
	if lerr == nil {
		if existingFI.Mode()&os.ModeSymlink != 0 {
			releaseLockOnErr()
			return fmt.Errorf("c9ingest: refusing symlink socket path %q", absSock)
		}
		if existingFI.Mode()&os.ModeSocket == 0 {
			releaseLockOnErr()
			return fmt.Errorf("c9ingest: refusing to overwrite non-socket path %q", absSock)
		}
		if err := checkCPCollision(existingFI); err != nil {
			releaseLockOnErr()
			return err
		}
		conn, dialErr := net.DialTimeout("unix", absSock, 500*time.Millisecond)
		if dialErr == nil {
			_ = conn.Close()
			releaseLockOnErr()
			return fmt.Errorf("c9ingest: unix socket %q is already active (another listener is running)", absSock)
		}
		if !errors.Is(dialErr, syscall.ECONNREFUSED) && !errors.Is(dialErr, syscall.ENOENT) && !os.IsNotExist(dialErr) {
			releaseLockOnErr()
			return fmt.Errorf("c9ingest: probe existing socket %q: %w", absSock, dialErr)
		}
		if err := os.Remove(absSock); err != nil && !os.IsNotExist(err) {
			releaseLockOnErr()
			return fmt.Errorf("c9ingest: remove stale socket %q: %w", absSock, err)
		}
	} else if !os.IsNotExist(lerr) {
		releaseLockOnErr()
		return fmt.Errorf("c9ingest: stat socket %q: %w", absSock, lerr)
	}

	ln, err := listenUnixPrivate(absSock)
	if err != nil {
		releaseLockOnErr()
		return fmt.Errorf("c9ingest: listen unix %s: %w", absSock, err)
	}
	if ul, ok := ln.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}
	if err := os.Chmod(absSock, 0o600); err != nil {
		_ = os.Remove(absSock)
		_ = ln.Close()
		releaseLockOnErr()
		return fmt.Errorf("c9ingest: chmod 0600 %s: %w", absSock, err)
	}
	boundFI, statErr := os.Lstat(absSock)
	if statErr != nil {
		_ = os.Remove(absSock)
		_ = ln.Close()
		releaseLockOnErr()
		return fmt.Errorf("c9ingest: stat bound socket %s: %w", absSock, statErr)
	}

	s.mu.Lock()
	s.cfg.SocketPath = absSock
	s.listener = ln
	s.boundSockPath = absSock
	s.boundSockInfo = boundFI
	s.sockLock = sockLock
	s.mu.Unlock()

	go func() {
		_ = s.httpSrv.Serve(ln)
	}()
	return nil
}

func isInstSocketDirName(base string) bool {
	if !strings.HasPrefix(base, "inst-") || len(base) != len("inst-")+12 {
		return false
	}
	for _, r := range base[len("inst-"):] {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return false
		}
	}
	return true
}

func removeEmptyInstDir(sockPath string) {
	dir := filepath.Dir(sockPath)
	if isInstSocketDirName(filepath.Base(dir)) {
		_ = os.Remove(dir)
	}
}

// Close shuts down the ingest UDS listener and removes the socket file only if
// its on-disk inode still matches the socket bound by this server.
func (s *Server) Close() error {
	s.mu.Lock()
	srv := s.httpSrv
	ln := s.listener
	boundPath := s.boundSockPath
	boundFI := s.boundSockInfo
	sockLock := s.sockLock
	s.listener = nil
	s.boundSockPath = ""
	s.boundSockInfo = nil
	s.sockLock = nil
	s.mu.Unlock()

	// Check inode identity and unlink while still listening and holding sockLock so
	// no racing listener can replace the path before Remove runs.
	if boundPath != "" && boundFI != nil {
		if curFI, err := os.Lstat(boundPath); err == nil && curFI.Mode()&os.ModeSocket != 0 && os.SameFile(boundFI, curFI) {
			_ = os.Remove(boundPath)
		}
	}
	var firstErr error
	if srv != nil {
		if err := srv.Close(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			firstErr = err
		}
	}
	if ln != nil {
		_ = ln.Close()
	}
	if sockLock != nil {
		_ = sockLock.Close()
	}
	if boundPath != "" {
		removeEmptyInstDir(boundPath)
	}
	return firstErr
}

// ServeHTTP strictly routes ONLY C9 ingest endpoints and returns 403 Forbidden for
// every other route or HTTP method (including all control-plane and approval paths).
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	defer func() {
		if rec := recover(); rec != nil {
			s.malformedDropped.Add(1)
			writeJSON(w, http.StatusInternalServerError, IngestBatchResponse{
				OK:    false,
				Error: "internal ingest handler error",
				Code:  "internal_error",
			})
		}
	}()

	routeKind, pathSessionID, ok := matchC9Route(r)
	if !ok {
		s.forbiddenRejected.Add(1)
		writeJSON(w, http.StatusForbidden, IngestBatchResponse{
			OK:    false,
			Error: "route forbidden on C9 ingest endpoint",
			Code:  "c9_ingest_only",
		})
		return
	}

	entry, authed := s.authenticate(w, r, pathSessionID)
	if !authed {
		return
	}

	// Enforce per-token rate limit BEFORE reading/parsing any request body or serving
	// /health so malformed, oversized, or health-flood requests cannot bypass throttling.
	now := s.nowFn().UTC()
	if entry.isRevokedOrExpired(now) {
		s.forbiddenRejected.Add(1)
		writeJSON(w, http.StatusForbidden, IngestBatchResponse{
			OK:    false,
			Error: "C9 ingest token is revoked or expired",
			Code:  "forbidden",
		})
		return
	}
	if !entry.allow(1, now) {
		s.rateLimited.Add(1)
		w.Header().Set("Retry-After", "1")
		writeJSON(w, http.StatusTooManyRequests, IngestBatchResponse{
			OK:        false,
			Error:     "per-session C9 ingest rate limit exceeded",
			Code:      "rate_limited",
			SessionID: entry.binding.SessionID,
		})
		return
	}

	switch routeKind {
	case routeEvents:
		s.handleEvents(w, r, entry)
	case routeKeepalive:
		s.handleKeepalive(w, r, entry)
	case routeHealth:
		writeJSON(w, http.StatusOK, HealthResponse{
			OK:        true,
			SessionID: entry.binding.SessionID,
		})
	default:
		s.forbiddenRejected.Add(1)
		writeJSON(w, http.StatusForbidden, IngestBatchResponse{
			OK:    false,
			Error: "route forbidden on C9 ingest endpoint",
			Code:  "c9_ingest_only",
		})
	}
}

type c9RouteKind int

const (
	routeUnknown c9RouteKind = iota
	routeEvents
	routeKeepalive
	routeHealth
)

func matchC9Route(r *http.Request) (c9RouteKind, string, bool) {
	if r == nil || r.URL == nil {
		return routeUnknown, "", false
	}
	rawPath := r.URL.Path
	if strings.Contains(rawPath, "//") || strings.Contains(rawPath, "..") || strings.ContainsAny(rawPath, "\\\x00") {
		return routeUnknown, "", false
	}
	if esc := r.URL.RawPath; esc != "" {
		low := strings.ToLower(esc)
		if strings.Contains(low, "%2f") || strings.Contains(low, "%5c") || strings.Contains(low, "%00") || strings.Contains(low, "..") {
			return routeUnknown, "", false
		}
	}

	switch {
	case r.Method == http.MethodGet && rawPath == "/v1/c9/health":
		return routeHealth, "", true
	case r.Method == http.MethodPost && rawPath == "/v1/c9/keepalive":
		return routeKeepalive, "", true
	case r.Method == http.MethodPost && strings.HasPrefix(rawPath, "/v1/c9/sessions/"):
		rest := strings.TrimPrefix(rawPath, "/v1/c9/sessions/")
		parts := strings.Split(rest, "/")
		if len(parts) != 2 {
			return routeUnknown, "", false
		}
		sid := strings.TrimSpace(parts[0])
		if sid == "" || sid == "." || sid == ".." {
			return routeUnknown, "", false
		}
		switch parts[1] {
		case "events":
			return routeEvents, sid, true
		case "keepalive":
			return routeKeepalive, sid, true
		}
	}
	return routeUnknown, "", false
}

func (s *Server) authenticate(w http.ResponseWriter, r *http.Request, pathSessionID string) (*tokenEntry, bool) {
	authVals := r.Header.Values("Authorization")
	if len(authVals) != 1 {
		s.unauthorizedRejected.Add(1)
		writeJSON(w, http.StatusUnauthorized, IngestBatchResponse{
			OK:    false,
			Error: "missing or malformed Authorization bearer token",
			Code:  "unauthorized",
		})
		return nil, false
	}
	fields := strings.Fields(strings.TrimSpace(authVals[0]))
	if len(fields) != 2 || !strings.EqualFold(fields[0], "bearer") || strings.TrimSpace(fields[1]) == "" {
		s.unauthorizedRejected.Add(1)
		writeJSON(w, http.StatusUnauthorized, IngestBatchResponse{
			OK:    false,
			Error: "missing or malformed Authorization bearer token",
			Code:  "unauthorized",
		})
		return nil, false
	}
	rawTok := strings.TrimSpace(fields[1])

	entry, ok := s.tokens.lookupEntry(rawTok)
	if !ok {
		s.forbiddenRejected.Add(1)
		writeJSON(w, http.StatusForbidden, IngestBatchResponse{
			OK:    false,
			Error: "invalid, expired, or revoked C9 ingest token",
			Code:  "forbidden",
		})
		return nil, false
	}

	if pathSessionID != "" && pathSessionID != entry.binding.SessionID {
		s.forbiddenRejected.Add(1)
		writeJSON(w, http.StatusForbidden, IngestBatchResponse{
			OK:    false,
			Error: "ingest token is not bound to target session",
			Code:  "session_scope_mismatch",
		})
		return nil, false
	}
	return entry, true
}

type validatedEvent struct {
	seq       int64
	timestamp time.Time
	evType    string
	taskID    string
	turnSeq   int
	harness   string
	nativeRef string
	payload   map[string]any
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request, entry *tokenEntry) {
	r.Body = http.MaxBytesReader(w, r.Body, int64(s.cfg.MaxRequestBytes))
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			s.oversizedDropped.Add(1)
			writeJSON(w, http.StatusRequestEntityTooLarge, IngestBatchResponse{
				OK:               false,
				Error:            fmt.Sprintf("request body exceeds %d byte cap", s.cfg.MaxRequestBytes),
				Code:             "payload_too_large",
				SessionID:        entry.binding.SessionID,
				OversizedDropped: 1,
			})
			return
		}
		s.malformedDropped.Add(1)
		writeJSON(w, http.StatusBadRequest, IngestBatchResponse{
			OK:               false,
			Error:            "failed to read request body",
			Code:             "malformed_body",
			SessionID:        entry.binding.SessionID,
			MalformedDropped: 1,
		})
		return
	}

	// Re-check revocation/expiry immediately after reading the body (closes slow-body TOCTOU).
	if entry.isRevokedOrExpired(s.nowFn().UTC()) {
		s.forbiddenRejected.Add(1)
		writeJSON(w, http.StatusForbidden, IngestBatchResponse{
			OK:    false,
			Error: "C9 ingest token was revoked or expired",
			Code:  "forbidden",
		})
		return
	}

	relaySessionID, rawEvents, err := decodeIngestBatchBounded(body, s.cfg.MaxBatchEvents)
	if errors.Is(err, errBatchTooLarge) {
		s.oversizedDropped.Add(1)
		writeJSON(w, http.StatusRequestEntityTooLarge, IngestBatchResponse{
			OK:               false,
			Error:            fmt.Sprintf("batch exceeds max %d events", s.cfg.MaxBatchEvents),
			Code:             "batch_too_large",
			SessionID:        entry.binding.SessionID,
			OversizedDropped: 1,
		})
		return
	}
	if err != nil {
		s.malformedDropped.Add(1)
		writeJSON(w, http.StatusBadRequest, IngestBatchResponse{
			OK:               false,
			Error:            "malformed JSON ingest batch",
			Code:             "malformed_json",
			SessionID:        entry.binding.SessionID,
			MalformedDropped: 1,
		})
		return
	}

	relaySessionID = strings.TrimSpace(relaySessionID)
	if relaySessionID == "" {
		relaySessionID = "default"
	}
	if len(relaySessionID) > maxRelaySessionIDLen || hasControlChars(relaySessionID) {
		s.malformedDropped.Add(1)
		writeJSON(w, http.StatusBadRequest, IngestBatchResponse{
			OK:               false,
			Error:            "invalid relay_session_id",
			Code:             "malformed_field",
			SessionID:        entry.binding.SessionID,
			MalformedDropped: 1,
		})
		return
	}

	now := s.nowFn().UTC()
	valid := make([]validatedEvent, 0, len(rawEvents))
	batchMalformed := 0
	batchOversized := 0

	for _, rawItem := range rawEvents {
		trimmed := bytes.TrimSpace(rawItem)
		if len(trimmed) == 0 {
			batchMalformed++
			continue
		}
		if len(trimmed) > s.cfg.MaxEventBytes {
			batchOversized++
			continue
		}

		// Inspect raw JSON keys first to catch duplicate / case-variant spoofing keys
		// (e.g. "session_id":"ses-victim","Session_ID":"") before json.Unmarshal resolves them.
		spoofCode, dupKey, keyErr := inspectWireEventKeys(trimmed, entry.binding.SessionID, entry.binding.AgentID)
		if spoofCode != "" {
			s.forbiddenRejected.Add(1)
			writeJSON(w, http.StatusForbidden, IngestBatchResponse{
				OK:             false,
				Error:          "event identity does not match token binding",
				Code:           spoofCode,
				SessionID:      entry.binding.SessionID,
				RelaySessionID: relaySessionID,
				AckSeq:         entry.ackSeq(relaySessionID),
			})
			return
		}
		if keyErr != nil || dupKey {
			batchMalformed++
			continue
		}

		var we WireEvent
		if err := json.Unmarshal(trimmed, &we); err != nil {
			batchMalformed++
			continue
		}

		// Reject cross-session or cross-agent identity spoofing immediately with 403.
		if sid := strings.TrimSpace(we.SessionID); sid != "" && sid != entry.binding.SessionID {
			s.forbiddenRejected.Add(1)
			writeJSON(w, http.StatusForbidden, IngestBatchResponse{
				OK:             false,
				Error:          "event session_id does not match token binding",
				Code:           "session_scope_mismatch",
				SessionID:      entry.binding.SessionID,
				RelaySessionID: relaySessionID,
				AckSeq:         entry.ackSeq(relaySessionID),
			})
			return
		}
		if aid := strings.TrimSpace(we.AgentID); aid != "" && aid != entry.binding.AgentID {
			s.forbiddenRejected.Add(1)
			writeJSON(w, http.StatusForbidden, IngestBatchResponse{
				OK:             false,
				Error:          "event agent_id does not match token binding",
				Code:           "agent_scope_mismatch",
				SessionID:      entry.binding.SessionID,
				RelaySessionID: relaySessionID,
				AckSeq:         entry.ackSeq(relaySessionID),
			})
			return
		}

		evType := strings.TrimSpace(we.Type)
		if we.Seq <= 0 || we.Seq >= math.MaxInt64 || we.TurnSeq < 0 || evType == "" || len(evType) > maxTypeLen || hasControlChars(evType) || strings.ContainsAny(evType, " \t") {
			batchMalformed++
			continue
		}

		ts := now
		if rawTS := strings.TrimSpace(we.Timestamp); rawTS != "" {
			parsed, perr := time.Parse(time.RFC3339Nano, rawTS)
			if perr != nil {
				batchMalformed++
				continue
			}
			ts = parsed.UTC()
		}

		var payloadMap map[string]any
		if rawPayload := bytes.TrimSpace(we.Payload); len(rawPayload) > 0 && !bytes.Equal(rawPayload, []byte("null")) {
			if rawPayload[0] != '{' {
				batchMalformed++
				continue
			}
			if err := json.Unmarshal(rawPayload, &payloadMap); err != nil {
				batchMalformed++
				continue
			}
		}

		harness := strings.TrimSpace(we.Harness)
		if harness == "" {
			harness = "wsd"
		}
		if len(harness) > maxHarnessLen || hasControlChars(harness) {
			batchMalformed++
			continue
		}
		taskID := strings.TrimSpace(we.TaskID)
		nativeRef := strings.TrimSpace(we.NativeRef)
		if len(taskID) > maxRefLen || hasControlChars(taskID) || len(nativeRef) > maxRefLen || hasControlChars(nativeRef) {
			batchMalformed++
			continue
		}

		valid = append(valid, validatedEvent{
			seq:       we.Seq,
			timestamp: ts,
			evType:    evType,
			taskID:    taskID,
			turnSeq:   we.TurnSeq,
			harness:   harness,
			nativeRef: nativeRef,
			payload:   payloadMap,
		})
	}

	if batchMalformed > 0 {
		s.malformedDropped.Add(int64(batchMalformed))
	}
	if batchOversized > 0 {
		s.oversizedDropped.Add(int64(batchOversized))
	}

	if len(rawEvents) > 0 && len(valid) == 0 {
		if batchOversized > 0 && batchMalformed == 0 {
			writeJSON(w, http.StatusRequestEntityTooLarge, IngestBatchResponse{
				OK:               false,
				Error:            fmt.Sprintf("event payload exceeds %d byte cap", s.cfg.MaxEventBytes),
				Code:             "event_too_large",
				SessionID:        entry.binding.SessionID,
				RelaySessionID:   relaySessionID,
				AckSeq:           entry.ackSeq(relaySessionID),
				OversizedDropped: batchOversized,
			})
			return
		}
		writeJSON(w, http.StatusBadRequest, IngestBatchResponse{
			OK:               false,
			Error:            "all events in batch were malformed or oversized",
			Code:             "malformed_events",
			SessionID:        entry.binding.SessionID,
			RelaySessionID:   relaySessionID,
			AckSeq:           entry.ackSeq(relaySessionID),
			MalformedDropped: batchMalformed,
			OversizedDropped: batchOversized,
		})
		return
	}

	// ServeHTTP already charged cost=1 pre-parse; charge remaining (len(valid)-1) tokens
	// for multi-event batches before recording.
	if extraCost := len(valid) - 1; extraCost > 0 {
		if !entry.allow(extraCost, now) {
			s.rateLimited.Add(int64(extraCost))
			w.Header().Set("Retry-After", "1")
			writeJSON(w, http.StatusTooManyRequests, IngestBatchResponse{
				OK:               false,
				Error:            "per-session C9 ingest rate limit exceeded",
				Code:             "rate_limited",
				SessionID:        entry.binding.SessionID,
				RelaySessionID:   relaySessionID,
				AckSeq:           entry.ackSeq(relaySessionID),
				MalformedDropped: batchMalformed,
				OversizedDropped: batchOversized,
			})
			return
		}
	}

	accepted := 0
	deduped := 0
	entry.ingestMu.Lock()
	defer entry.ingestMu.Unlock()

	// Final atomic revocation/expiry check inside ingestMu immediately prior to recording.
	if entry.isRevokedOrExpired(s.nowFn().UTC()) {
		s.forbiddenRejected.Add(1)
		writeJSON(w, http.StatusForbidden, IngestBatchResponse{
			OK:             false,
			Error:          "C9 ingest token was revoked or expired",
			Code:           "forbidden",
			SessionID:      entry.binding.SessionID,
			RelaySessionID: relaySessionID,
		})
		return
	}

	if !entry.hasOrReserveRelay(relaySessionID) {
		s.rateLimited.Add(1)
		w.Header().Set("Retry-After", "1")
		writeJSON(w, http.StatusTooManyRequests, IngestBatchResponse{
			OK:             false,
			Error:          "too many distinct relay_session_id values for token",
			Code:           "relay_sessions_exhausted",
			SessionID:      entry.binding.SessionID,
			RelaySessionID: relaySessionID,
		})
		return
	}

	lastAck := entry.ackSeq(relaySessionID)

	for _, item := range valid {
		if entry.isRevokedOrExpired(s.nowFn().UTC()) {
			s.forbiddenRejected.Add(1)
			writeJSON(w, http.StatusForbidden, IngestBatchResponse{
				OK:             false,
				Error:          "C9 ingest token was revoked or expired",
				Code:           "forbidden",
				SessionID:      entry.binding.SessionID,
				RelaySessionID: relaySessionID,
				AckSeq:         lastAck,
				Accepted:       accepted,
			})
			return
		}
		if item.seq <= lastAck {
			deduped++
			s.deduplicated.Add(1)
			continue
		}

		// NON-NEGOTIABLE ZONE 1 INVARIANT:
		// Always stamp Trusted=false, Layer=LayerHarness, and authoritative SessionID/AgentID
		// from the validated token binding. Never trust claims from Zone 3.
		ev := adapter.Event{
			SchemaVersion: adapter.SchemaVersionC6,
			Timestamp:     item.timestamp,
			Layer:         adapter.LayerHarness,
			Type:          item.evType,
			AgentID:       entry.binding.AgentID,
			TaskID:        item.taskID,
			SessionID:     entry.binding.SessionID,
			TurnSeq:       item.turnSeq,
			Harness:       item.harness,
			NativeRef:     item.nativeRef,
			Trusted:       false,
			Payload:       item.payload,
		}

		if s.cfg.Recorder != nil {
			if err := s.cfg.Recorder.RecordC9Event(r.Context(), ev); err != nil {
				writeJSON(w, http.StatusServiceUnavailable, IngestBatchResponse{
					OK:               false,
					Error:            "trajectory sink temporarily unavailable",
					Code:             "sink_error",
					SessionID:        entry.binding.SessionID,
					RelaySessionID:   relaySessionID,
					AckSeq:           lastAck,
					Accepted:         accepted,
					Deduplicated:     deduped,
					MalformedDropped: batchMalformed,
					OversizedDropped: batchOversized,
				})
				return
			}
		}

		lastAck = item.seq
		entry.setAckSeq(relaySessionID, lastAck)
		accepted++
		s.accepted.Add(1)
	}

	writeJSON(w, http.StatusOK, IngestBatchResponse{
		OK:               true,
		SessionID:        entry.binding.SessionID,
		RelaySessionID:   relaySessionID,
		AckSeq:           entry.ackSeq(relaySessionID),
		Accepted:         accepted,
		Deduplicated:     deduped,
		MalformedDropped: batchMalformed,
		OversizedDropped: batchOversized,
	})
}

func (s *Server) handleKeepalive(w http.ResponseWriter, r *http.Request, entry *tokenEntry) {
	r.Body = http.MaxBytesReader(w, r.Body, DefaultMaxKeepaliveBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			s.oversizedDropped.Add(1)
			writeJSON(w, http.StatusRequestEntityTooLarge, IngestBatchResponse{
				OK:               false,
				Error:            "keepalive body too large",
				Code:             "payload_too_large",
				SessionID:        entry.binding.SessionID,
				OversizedDropped: 1,
			})
			return
		}
		s.malformedDropped.Add(1)
		writeJSON(w, http.StatusBadRequest, IngestBatchResponse{
			OK:               false,
			Error:            "failed to read keepalive body",
			Code:             "malformed_body",
			SessionID:        entry.binding.SessionID,
			MalformedDropped: 1,
		})
		return
	}

	var req KeepaliveRequest
	if len(bytes.TrimSpace(body)) > 0 {
		if err := decodeStrictJSON(body, &req); err != nil {
			s.malformedDropped.Add(1)
			writeJSON(w, http.StatusBadRequest, IngestBatchResponse{
				OK:               false,
				Error:            "malformed keepalive JSON",
				Code:             "malformed_json",
				SessionID:        entry.binding.SessionID,
				MalformedDropped: 1,
			})
			return
		}
	}

	relaySessionID := strings.TrimSpace(req.RelaySessionID)
	if relaySessionID == "" {
		relaySessionID = "default"
	}
	if len(relaySessionID) > maxRelaySessionIDLen || hasControlChars(relaySessionID) {
		s.malformedDropped.Add(1)
		writeJSON(w, http.StatusBadRequest, IngestBatchResponse{
			OK:               false,
			Error:            "invalid relay_session_id",
			Code:             "malformed_field",
			SessionID:        entry.binding.SessionID,
			MalformedDropped: 1,
		})
		return
	}

	now := s.nowFn().UTC()
	if entry.isRevokedOrExpired(now) {
		s.forbiddenRejected.Add(1)
		writeJSON(w, http.StatusForbidden, IngestBatchResponse{
			OK:             false,
			Error:          "C9 ingest token was revoked or expired",
			Code:           "forbidden",
			SessionID:      entry.binding.SessionID,
			RelaySessionID: relaySessionID,
		})
		return
	}

	entry.recordKeepalive(now)
	s.keepalives.Add(1)
	writeJSON(w, http.StatusOK, KeepaliveResponse{
		OK:             true,
		SessionID:      entry.binding.SessionID,
		RelaySessionID: relaySessionID,
		AckSeq:         entry.ackSeq(relaySessionID),
		ServerTime:     now.Format(time.RFC3339Nano),
	})
}

// decodeIngestBatchBounded streams the top-level JSON object and "events" array so
// oversized arrays (e.g. 25,000 tiny elements inside 64 KiB) abort immediately at
// maxBatchEvents+1 without allocating unbounded slices.
func decodeIngestBatchBounded(body []byte, maxBatchEvents int) (string, []json.RawMessage, error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return "", nil, errors.New("empty JSON body")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	tok, err := dec.Token()
	if err != nil {
		return "", nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return "", nil, errors.New("expected JSON object")
	}

	var (
		relaySessionID string
		events         []json.RawMessage
		seen           = make(map[string]bool)
	)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return "", nil, err
		}
		key, ok := keyTok.(string)
		if !ok {
			return "", nil, errors.New("expected string object key")
		}
		low := strings.ToLower(key)
		if seen[low] {
			return "", nil, fmt.Errorf("duplicate top-level key %q", key)
		}
		seen[low] = true

		switch low {
		case "relay_session_id":
			if err := dec.Decode(&relaySessionID); err != nil {
				return "", nil, err
			}
		case "events":
			arrTok, err := dec.Token()
			if err != nil {
				return "", nil, err
			}
			if arrTok == nil {
				continue
			}
			ad, ok := arrTok.(json.Delim)
			if !ok || ad != '[' {
				return "", nil, errors.New("events must be a JSON array")
			}
			events = make([]json.RawMessage, 0, min(maxBatchEvents, 16))
			for dec.More() {
				if len(events) >= maxBatchEvents {
					return "", nil, errBatchTooLarge
				}
				var item json.RawMessage
				if err := dec.Decode(&item); err != nil {
					return "", nil, err
				}
				events = append(events, item)
			}
			endArr, err := dec.Token()
			if err != nil {
				return "", nil, err
			}
			if endD, ok := endArr.(json.Delim); !ok || endD != ']' {
				return "", nil, errors.New("unterminated events array")
			}
		default:
			var discard json.RawMessage
			if err := dec.Decode(&discard); err != nil {
				return "", nil, err
			}
		}
	}

	endObj, err := dec.Token()
	if err != nil {
		return "", nil, err
	}
	if endD, ok := endObj.(json.Delim); !ok || endD != '}' {
		return "", nil, errors.New("unterminated JSON object")
	}
	if _, err := dec.Token(); err != io.EOF {
		return "", nil, errors.New("trailing JSON data")
	}
	return relaySessionID, events, nil
}

// inspectWireEventKeys scans top-level JSON keys of a WireEvent object to detect:
//  1. ANY key matching "session_id" or "agent_id" (case-insensitively) carrying a
//     non-empty value differing from the token binding (returning spoofCode for 403),
//  2. ANY duplicate or case-variant key (returning dupKey=true so Go's last-key-wins
//     case-insensitive unmarshaling can never hide spoofing or ambiguous fields).
func inspectWireEventKeys(raw []byte, expectedSessionID, expectedAgentID string) (spoofCode string, dupKey bool, err error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return "", false, err
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return "", false, errors.New("event must be a JSON object")
	}

	seen := make(map[string]bool)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return "", false, err
		}
		key, ok := keyTok.(string)
		if !ok {
			return "", false, errors.New("expected string key")
		}
		low := strings.ToLower(key)
		if seen[low] {
			dupKey = true
		}
		seen[low] = true

		switch low {
		case "session_id":
			var val json.RawMessage
			if err := dec.Decode(&val); err != nil {
				return "", dupKey, err
			}
			var s string
			if err := json.Unmarshal(val, &s); err == nil {
				if trimmed := strings.TrimSpace(s); trimmed != "" && trimmed != expectedSessionID {
					return "session_scope_mismatch", dupKey, nil
				}
			}
		case "agent_id":
			var val json.RawMessage
			if err := dec.Decode(&val); err != nil {
				return "", dupKey, err
			}
			var s string
			if err := json.Unmarshal(val, &s); err == nil {
				if trimmed := strings.TrimSpace(s); trimmed != "" && trimmed != expectedAgentID {
					return "agent_scope_mismatch", dupKey, nil
				}
			}
		default:
			var discard json.RawMessage
			if err := dec.Decode(&discard); err != nil {
				return "", dupKey, err
			}
		}
	}

	endObj, err := dec.Token()
	if err != nil {
		return "", dupKey, err
	}
	if endD, ok := endObj.(json.Delim); !ok || endD != '}' {
		return "", dupKey, errors.New("unterminated event object")
	}
	if _, err := dec.Token(); err != io.EOF {
		return "", dupKey, errors.New("trailing event data")
	}
	return "", dupKey, nil
}

func decodeStrictJSON(body []byte, dst any) error {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return errors.New("empty JSON body")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("trailing JSON data")
	}
	return nil
}

func hasControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
