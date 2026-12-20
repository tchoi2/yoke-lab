package api

import (
	"bufio"
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/adapter/agy"
	"github.com/tchoi2/yoke/internal/agentproc"
	"github.com/tchoi2/yoke/internal/authz"
	"github.com/tchoi2/yoke/internal/c9ingest"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/discovery"
	"github.com/tchoi2/yoke/internal/engine"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/redact"
	"github.com/tchoi2/yoke/internal/sessionbundle"
	"github.com/tchoi2/yoke/internal/sessionmanager"
	"github.com/tchoi2/yoke/internal/spec"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/templates"
	"github.com/tchoi2/yoke/internal/topology"
	"github.com/tchoi2/yoke/internal/workspace"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

// ErrSocketInUse is returned when another live listener is already bound to
// the configured Unix domain socket path.
var ErrSocketInUse = errors.New("unix socket is already active")

type Server struct {
	mgr      *sessionmanager.Manager
	orch     *orchestrator.Orchestrator
	sockPath string
	httpSrv  *http.Server

	sockMu              sync.Mutex
	listener            net.Listener
	boundSockPath       string
	boundSockInfo       os.FileInfo
	sockLock            *socketLock
	dataDirLock         *DataDirLock
	externalDataDirLock bool
	exportLifecycleDone bool

	topoMu        sync.Mutex
	topoCollector topology.TmuxCollector
	topoDiscover  func() ([]discovery.ExternalSession, error)
	topoCacheTTL  time.Duration
	topoCachedAt  time.Time
	topoCachedIn  *topology.BuildInput

	ingestCheckMu    sync.RWMutex
	ingestTokenCheck func(string) bool

	authMu                sync.RWMutex
	authToken             string
	trustedGatewayUID     int
	shellBackpressureWait time.Duration
	shellOutQueueCap      int
	webLoginMinter        WebLoginNonceMinter
	webSessionRevoker     WebSessionRevoker

	exportMu          sync.RWMutex
	exportStaging     *sessionbundle.StagingStore
	exportEnvFilePath string
	exportVersion     string
	exportCaps        sessionbundle.BundleCaps
	ingestTokenLister func() []string
}

// WebLoginNonce is a single-use, short-lived (60s) login nonce minted over an authenticated
// human channel (local Unix socket with OS peer credentials or Bearer-authenticated TCP)
// for `yoke web` -> `GET /ui/login?nonce=<nonce>`.
type WebLoginNonce struct {
	Nonce     string `json:"nonce"`
	ExpiresAt string `json:"expires_at"`
	TTLSec    int    `json:"ttl_sec"`
	LoginPath string `json:"login_path"`
}

// WebLoginNonceMinter mints a single-use Web UI login nonce bound to ownerPrincipal.
type WebLoginNonceMinter func(ownerPrincipal string) (WebLoginNonce, error)

// WebLogoutAllResponse reports how many active Web UI sessions were revoked.
type WebLogoutAllResponse struct {
	Revoked int64 `json:"revoked"`
}

// WebSessionRevoker revokes all active Web UI browser sessions server-side.
type WebSessionRevoker func() (int64, error)

// SetWebLoginNonceMinter registers the Web UI login nonce minter (wired by web.NewServer).
func (s *Server) SetWebLoginNonceMinter(fn WebLoginNonceMinter) {
	s.authMu.Lock()
	s.webLoginMinter = fn
	s.authMu.Unlock()
}

// SetWebSessionRevoker registers the Web UI session-wide revoker (wired by web.NewServer).
func (s *Server) SetWebSessionRevoker(fn WebSessionRevoker) {
	s.authMu.Lock()
	s.webSessionRevoker = fn
	s.authMu.Unlock()
}

// NewServer constructs a control-plane API Server bound to mgr and sockPath.
// Acquisition of the exclusive DataDir flock, socket flock, and startup export/import
// lifecycle (.tmp sweep + staging sweeper goroutine) is deferred lazily until
// StartUnixSocket succeeds so constructing a Server never leaks goroutines or
// mutates DataDir before the listener is live.
func NewServer(mgr *sessionmanager.Manager, sockPath string) *Server {
	gwUID := -1
	if mgr != nil && mgr.Config().AILab.Enabled && mgr.Config().AILab.TrustedGatewayUID >= 0 {
		gwUID = mgr.Config().AILab.TrustedGatewayUID
	}
	s := &Server{mgr: mgr, sockPath: sockPath, trustedGatewayUID: gwUID}
	s.httpSrv = &http.Server{Handler: s.Handler()}
	return s
}

// SetTrustedGatewayUID configures a Linux UID (e.g. `yoke-gateway`) trusted over
// SO_PEERCRED on this daemon's Unix socket (chmod 0660) and mapped to the daemon's UID.
func (s *Server) SetTrustedGatewayUID(uid int) {
	s.authMu.Lock()
	s.trustedGatewayUID = uid
	s.authMu.Unlock()
}

func (s *Server) TrustedGatewayUID() int {
	s.authMu.RLock()
	uid := s.trustedGatewayUID
	s.authMu.RUnlock()
	return uid
}

// SetUnixHandler overrides the root http.Handler served on the Unix socket (e.g. with
// web.Server.UnixHandler(), which mounts /v1/*, /ui/*, /static/*, and /).
func (s *Server) SetUnixHandler(h http.Handler) {
	if s.httpSrv != nil && h != nil {
		s.httpSrv.Handler = h
	}
}

// SetDataDirLockHeld notifies Server that its caller (such as `yoke serve`)
// already holds the exclusive DataDir flock for this process lifetime so
// StartUnixSocket skips re-acquiring <DataDir>/.daemon.lock.
func (s *Server) SetDataDirLockHeld(held bool) {
	s.sockMu.Lock()
	s.externalDataDirLock = held
	s.sockMu.Unlock()
}

func (s *Server) SetOrchestrator(o *orchestrator.Orchestrator) {
	s.orch = o
}

func (s *Server) Orchestrator() *orchestrator.Orchestrator {
	return s.orch
}

// SetAuthToken configures the Bearer auth token required on sensitive TCP routes
// such as /v1/agents/{id}/exec and /v1/agents/{id}/shell (defense in depth alongside web.Server).
func (s *Server) SetAuthToken(token string) {
	s.authMu.Lock()
	s.authToken = strings.TrimSpace(token)
	s.authMu.Unlock()
}

// SetShellBackpressureConfig overrides the PTY output queue capacity and backpressure
// wait timeout (intended for tests; zero values keep production defaults).
func (s *Server) SetShellBackpressureConfig(queueCap int, wait time.Duration) {
	s.authMu.Lock()
	s.shellOutQueueCap = queueCap
	s.shellBackpressureWait = wait
	s.authMu.Unlock()
}

// AuthToken returns the configured Bearer auth token (trimmed), or "" if unset.
func (s *Server) AuthToken() string {
	s.authMu.RLock()
	tok := s.authToken
	s.authMu.RUnlock()
	return tok
}

func (s *Server) hasConfiguredAuthToken() bool {
	return s.AuthToken() != ""
}

func (s *Server) hasValidBearerToken(r *http.Request) bool {
	tok := s.AuthToken()
	if tok == "" || r == nil {
		return false
	}
	for _, auth := range r.Header.Values("Authorization") {
		fields := strings.Fields(strings.TrimSpace(auth))
		if len(fields) == 2 && strings.EqualFold(fields[0], "bearer") {
			if subtle.ConstantTimeCompare([]byte(fields[1]), []byte(tok)) == 1 {
				return true
			}
		}
	}
	return false
}

// SetIngestTokenChecker registers a Zone 1 C9 ingest token predicate so any request
// presenting a per-workspace C9 ingest token to control-plane routes is rejected with 403.
func (s *Server) SetIngestTokenChecker(fn func(string) bool) {
	s.ingestCheckMu.Lock()
	s.ingestTokenCheck = fn
	s.ingestCheckMu.Unlock()
}

// IsIngestTokenRequest reports whether r carries a Zone 3 C9 ingest token in any
// Authorization header (case-insensitive scheme/whitespace), X-Yoke-Wsd-Token header,
// token query parameter, or yoke_auth cookie.
func (s *Server) IsIngestTokenRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	s.ingestCheckMu.RLock()
	check := s.ingestTokenCheck
	s.ingestCheckMu.RUnlock()
	return c9ingest.RequestHasIngestToken(r, check)
}

func (s *Server) rejectIngestTokens(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.IsIngestTokenRequest(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error": "c9 ingest token is not permitted on control-plane API",
				"code":  "c9_ingest_token_forbidden",
			})
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Route describes an HTTP route registered on Server.Handler().
type Route struct {
	Method          string
	Pattern         string
	StrictTCPBearer bool
}

type routeEntry struct {
	method          string
	pattern         string
	handler         http.HandlerFunc
	strictTCPBearer bool
}

func (s *Server) routeTable() []routeEntry {
	return []routeEntry{
		{http.MethodGet, "/v1/status", s.handleStatus, false},
		{http.MethodGet, "/v1/sandboxes/orphans", s.handleOrphanSandboxes, false},
		{http.MethodGet, "/v1/models", s.handleModels, false},
		{http.MethodGet, "/v1/templates", s.handleTemplates, false},
		{http.MethodGet, "/v1/providers", s.handleProviders, false},
		{http.MethodPost, "/v1/providers/keys", s.handleSaveProviderKeys, true},
		{http.MethodPost, "/v1/web/login-nonce", s.handleMintWebLoginNonce, true},
		{http.MethodPost, "/v1/web/logout-all", s.handleWebLogoutAll, true},
		{http.MethodGet, "/v1/sessions", s.handleListSessions, false},
		{http.MethodGet, "/v1/external-sessions", s.handleListExternalSessions, false},
		{http.MethodGet, "/v1/external-agents", s.handleListExternalAgents, false},
		{http.MethodGet, "/v1/topology", s.handleGetTopology, false},
		{http.MethodPost, "/v1/sessions", s.handleCreateSession, false},
		{http.MethodPost, "/v1/sessions/import", s.handleImportSession, true},
		{http.MethodPost, "/v1/sessions/exports/{staging_id}/confirm", s.handleConfirmExportSession, true},
		{http.MethodGet, "/v1/sessions/{id}", s.handleInspectSession, false},
		{http.MethodPost, "/v1/sessions/{id}/export", s.handleExportSession, true},
		{http.MethodPatch, "/v1/sessions/{id}", s.handlePatchSessionMeta, false},
		{http.MethodPatch, "/v1/sessions/{id}/config", s.handlePatchSessionConfig, false},
		{http.MethodPost, "/v1/sessions/{id}/submissions", s.handleSubmit, false},
		{http.MethodPost, "/v1/sessions/{id}/submissions/{subID}/steer", s.handleSteerSubmission, false},
		{http.MethodPost, "/v1/sessions/{id}/submissions/{subID}/withdraw", s.handleWithdrawSubmission, false},
		{http.MethodPost, "/v1/sessions/{id}/resume", s.handleResume, false},
		{http.MethodPost, "/v1/sessions/{id}/cancel", s.handleCancel, false},
		{http.MethodPost, "/v1/sessions/{id}/compact", s.handleCompact, false},
		{http.MethodPost, "/v1/sessions/{id}/archive", s.handleArchive, false},
		{http.MethodPost, "/v1/sessions/{id}/attachments", s.handleUploadAttachment, false},
		{http.MethodPost, "/v1/sessions/{id}/attachments/{sha}/ingest", s.handleIngestAttachment, false},
		{http.MethodGet, "/v1/sessions/{id}/events", s.handleEventsSSE, false},
		{http.MethodGet, "/v1/ailab/tree", s.handleAILabTree, false},
		{http.MethodGet, "/v1/ailab/policy", s.handleAILabPolicy, false},
		{http.MethodGet, "/v1/schedules", s.handleListSchedules, true},
		{http.MethodPost, "/v1/schedules", s.handleAddSchedule, true},
		{http.MethodDelete, "/v1/schedules/{id}", s.handleDeleteSchedule, true},
		{http.MethodGet, "/v1/agents", s.handleListAgents, false},
		{http.MethodPost, "/v1/agents", s.handleRegisterAgent, false},
		{http.MethodGet, "/v1/agents/{id}", s.handleGetAgent, false},
		{http.MethodPatch, "/v1/agents/{id}", s.handleUpdateExternalAgent, false},
		{http.MethodPost, "/v1/agents/{id}/inbox", s.handleAgentInbox, false},
		{http.MethodPost, "/v1/agents/{id}/steer", s.handleAgentSteer, false},
		{http.MethodPost, "/v1/agents/{id}/wake", s.handleAgentWake, false},
		{http.MethodPost, "/v1/agents/{id}/rollover", s.handleAgentRollover, false},
		{http.MethodGet, "/v1/agents/{id}/sessions", s.handleListAgentSessions, false},
		{http.MethodGet, "/v1/agents/{id}/logs", s.handleAgentLogs, false},
		{http.MethodGet, "/v1/agents/{id}/events", s.handleAgentEventsSSE, false},
		{http.MethodPost, "/v1/agents/{id}/prewarm", s.handleAgentPrewarm, false},
		{http.MethodPost, "/v1/agents/{id}/keepalive", s.handleAgentKeepAlive, false},
		{http.MethodDelete, "/v1/agents/{id}/keepalive", s.handleAgentKeepAliveRelease, false},
		{http.MethodPost, "/v1/agents/{id}/interrupt", s.handleAgentInterrupt, false},
		{http.MethodPost, "/v1/agents/{id}/terminate", s.handleAgentTerminate, false},
		{http.MethodPost, "/v1/agents/{id}/exec", s.handleAgentExec, true},
		{http.MethodPost, "/v1/agents/{id}/shell", s.handleAgentShell, true},
		{http.MethodPost, "/v1/agents/{id}/retire", s.handleRetireAgent, false},
		{http.MethodGet, "/v1/agents/{id}/diff", s.handleDiffAgentWorkspace, false},
		{http.MethodPost, "/v1/agents/{id}/promote", s.handlePromoteAgentWorkspace, false},
		{http.MethodGet, "/v1/agents/{id}/rewind-points", s.handleAgentRewindPoints, false},
		{http.MethodPost, "/v1/agents/{id}/rewind", s.handleAgentRewind, true},
		{http.MethodPost, "/v1/agents/{id}/rewind/undo", s.handleAgentRewindUndo, true},
		{http.MethodPost, "/v1/agents/{id}/hold", s.handleAcquireAgentHold, false},
		{http.MethodPost, "/v1/agents/{id}/hold/heartbeat", s.handleHeartbeatAgentHold, false},
		{http.MethodDelete, "/v1/agents/{id}/hold", s.handleReleaseAgentHold, false},
		{http.MethodPost, "/v1/agents/{id}/hold/release", s.handleReleaseAgentHold, false},
		{http.MethodGet, "/v1/agents/{id}/tree", s.handleGetAgentTree, false},
		{http.MethodPost, "/v1/agents/{id}/tags", s.handleAddAgentTag, false},
		{http.MethodDelete, "/v1/agents/{id}/tags/{tag...}", s.handleRemoveAgentTag, false},
		{http.MethodPost, "/v1/agents/{id}/links", s.handleAddExternalLink, false},
		{http.MethodDelete, "/v1/agents/{id}/links/{linkID}", s.handleRemoveExternalLink, false},
		{http.MethodGet, "/v1/tasks", s.handleListTasks, false},
		{http.MethodPost, "/v1/tasks/{id}/cancel", s.handleCancelTask, false},
		{http.MethodGet, "/v1/approvals", s.handleListApprovals, true},
		{http.MethodPost, "/v1/approvals/{nonce}", s.handleResolveApproval, true},
		{http.MethodGet, "/v1/specs", s.handleListSpecs, false},
		{http.MethodPost, "/v1/specs/compile", s.handleCompileSpec, false},
		{http.MethodGet, "/v1/specs/{ref...}", s.handleGetSpec, false},
		{http.MethodGet, "/v1/resolve/{ref...}", s.handleResolveRef, false},
		{http.MethodPost, "/v1/hooks/wt/post-create", s.handleHookWTPostCreate, false},
		{http.MethodPost, "/v1/hooks/wt/pre-remove", s.handleHookWTPreRemove, false},
	}
}

// RegisteredRoutes returns the method, path pattern, and strict TCP Bearer flag
// of every route registered on Handler().
func (s *Server) RegisteredRoutes() []Route {
	entries := s.routeTable()
	out := make([]Route, len(entries))
	for i, e := range entries {
		out[i] = Route{Method: e.method, Pattern: e.pattern, StrictTCPBearer: e.strictTCPBearer}
	}
	return out
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	for _, e := range s.routeTable() {
		pat := e.method + " " + e.pattern
		next := e.handler
		if e.strictTCPBearer {
			mux.HandleFunc(pat, func(w http.ResponseWriter, r *http.Request) {
				peer, hasPeer := PeerInfoFromContext(r.Context())
				if (hasPeer && peer.Transport == "tcp") || (!hasPeer && s.hasConfiguredAuthToken()) {
					if !peer.AuthenticatedBearer && !s.hasValidBearerToken(r) {
						writeErr(w, http.StatusUnauthorized, fmt.Errorf("unauthorized: sensitive control-plane routes over TCP require Authorization: Bearer"))
						return
					}
				}
				next(w, r)
			})
		} else {
			mux.HandleFunc(pat, next)
		}
	}
	return s.rejectIngestTokens(s.derivePrincipalMiddleware(mux))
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

func prepareUnixSocketPath(sockPath string) error {
	fi, err := os.Lstat(sockPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("stat unix socket %s: %w", sockPath, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlink at unix socket path %s", sockPath)
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("refusing to overwrite non-socket file at %s", sockPath)
	}
	conn, dialErr := net.DialTimeout("unix", sockPath, 500*time.Millisecond)
	if dialErr == nil {
		_ = conn.Close()
		return fmt.Errorf("%w: %s (another daemon is already listening)", ErrSocketInUse, sockPath)
	}
	if !errors.Is(dialErr, syscall.ECONNREFUSED) && !errors.Is(dialErr, syscall.ENOENT) && !os.IsNotExist(dialErr) {
		return fmt.Errorf("probe existing unix socket %s: %w", sockPath, dialErr)
	}
	if err := os.Remove(sockPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove stale unix socket %s: %w", sockPath, err)
	}
	return nil
}

func (s *Server) StartUnixSocket() error {
	s.sockMu.Lock()
	defer s.sockMu.Unlock()

	if strings.TrimSpace(s.sockPath) == "" {
		return fmt.Errorf("unix socket path is required")
	}

	var dataDir string
	acquiredDataLockHere := false
	if s.mgr != nil {
		dataDir = strings.TrimSpace(s.mgr.Config().DataDir)
		if dataDir != "" && !s.externalDataDirLock && s.dataDirLock == nil {
			lock, err := AcquireDataDirLock(dataDir)
			if err != nil {
				return err
			}
			s.dataDirLock = lock
			acquiredDataLockHere = true
		}
	}
	var sockLock *socketLock
	releaseLocksOnErr := func() {
		if sockLock != nil {
			_ = sockLock.Close()
			sockLock = nil
		}
		if acquiredDataLockHere && s.dataDirLock != nil {
			_ = s.dataDirLock.Close()
			s.dataDirLock = nil
		}
	}

	if err := ensurePrivateSocketDir(filepath.Dir(s.sockPath)); err != nil {
		releaseLocksOnErr()
		return err
	}
	var err error
	sockLock, err = acquireSocketLock(s.sockPath)
	if err != nil {
		releaseLocksOnErr()
		return err
	}
	if err := prepareUnixSocketPath(s.sockPath); err != nil {
		releaseLocksOnErr()
		return err
	}
	ln, err := listenUnixPrivate(s.sockPath)
	if err != nil {
		releaseLocksOnErr()
		return fmt.Errorf("listen unix %s: %w", s.sockPath, err)
	}
	if ul, ok := ln.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}
	sockMode := os.FileMode(0o600)
	if s.TrustedGatewayUID() >= 0 {
		sockMode = 0o660
	}
	if err := os.Chmod(s.sockPath, sockMode); err != nil {
		_ = os.Remove(s.sockPath)
		_ = ln.Close()
		releaseLocksOnErr()
		return err
	}
	boundFI, err := os.Lstat(s.sockPath)
	if err != nil {
		_ = os.Remove(s.sockPath)
		_ = ln.Close()
		releaseLocksOnErr()
		return fmt.Errorf("stat bound unix socket %s: %w", s.sockPath, err)
	}
	s.httpSrv.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		info := PeerInfo{
			Transport: "unix",
			UID:       -1,
			GID:       -1,
		}
		if cred, ok := agentproc.ReadUnixPeerCred(c); ok && cred.Valid {
			info.UID = int(cred.UID)
			info.GID = int(cred.GID)
			info.PID = cred.PID
			info.PeerStartTime = cred.StartTime
			info.HasPeerCred = true
		}
		return WithPeerInfo(ctx, info)
	}
	s.listener = ln
	s.boundSockPath = s.sockPath
	s.boundSockInfo = boundFI
	s.sockLock = sockLock
	if s.mgr != nil && dataDir != "" && !s.exportLifecycleDone {
		s.exportLifecycleDone = true
		s.runExportImportLifecycle()
	}
	go func() {
		_ = s.httpSrv.Serve(ln)
	}()
	return nil
}

func (s *Server) Close() error {
	s.sockMu.Lock()
	ln := s.listener
	boundPath := s.boundSockPath
	boundFI := s.boundSockInfo
	sockLock := s.sockLock
	lock := s.dataDirLock
	s.listener = nil
	s.boundSockPath = ""
	s.boundSockInfo = nil
	s.sockLock = nil
	s.dataDirLock = nil
	s.sockMu.Unlock()

	s.exportMu.Lock()
	staging := s.exportStaging
	s.exportMu.Unlock()
	if staging != nil {
		staging.Stop()
	}

	// Verify inode identity and unlink the socket while still listening and holding
	// sockLock so no racing daemon can observe ECONNREFUSED and swap the socket path
	// between Close and Remove.
	if boundPath != "" && boundFI != nil {
		if curFI, err := os.Lstat(boundPath); err == nil && curFI.Mode()&os.ModeSocket != 0 && os.SameFile(boundFI, curFI) {
			_ = os.Remove(boundPath)
		}
	}
	if s.httpSrv != nil {
		_ = s.httpSrv.Close()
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
	if lock != nil {
		_ = lock.Close()
	}
	return nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, map[string]string{"error": err.Error()})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	p := s.principalFromRequest(r)
	st := s.mgr.Status()
	if s.orch != nil {
		st.LocalIsolation = s.orch.RuntimeIsolation()
		drivers := s.orch.DriverStatuses()
		if len(drivers) > 0 {
			st.SandboxDrivers = make([]sessionmanager.SandboxDriverStatus, 0, len(drivers))
			for _, d := range drivers {
				st.SandboxDrivers = append(st.SandboxDrivers, sessionmanager.SandboxDriverStatus{
					Name:         d.Name,
					State:        d.State,
					MinIsolation: d.MinIsolation,
					MaxIsolation: d.MaxIsolation,
					Error:        scrubLogSecrets(d.Error),
					Capabilities: d.Capabilities,
				})
			}
		}
		if ss := s.orch.SleepStatus(); ss != nil {
			placements := make([]sessionmanager.SleepPlacementStatus, 0, len(ss.Placements))
			for _, pl := range ss.Placements {
				placements = append(placements, sessionmanager.SleepPlacementStatus{
					PlacementKey:       pl.PlacementKey,
					HotCount:           pl.HotCount,
					HotHeldMemoryBytes: pl.HotHeldMemoryBytes,
					HotCapBytes:        pl.HotCapBytes,
				})
			}
			tiers := make([]string, len(ss.TiersEnabled))
			copy(tiers, ss.TiersEnabled)
			st.Sleep = &sessionmanager.SleepStatus{
				TiersEnabled: tiers,
				WakePaths: sessionmanager.SleepWakePathCounts{
					HotWake:           ss.WakePaths.HotWake,
					WarmWake:          ss.WakePaths.WarmWake,
					ColdWake:          ss.WakePaths.ColdWake,
					RehydrateFallback: ss.WakePaths.RehydrateFallback,
					UncleanRecovered:  ss.WakePaths.UncleanRecovered,
				},
				Placements: placements,
			}
		}
	}
	// While the local I2 jail is unverified/unavailable the orchestrator still advertises
	// I2 placement (launches are refused fail-closed); report the real state instead of a
	// misleading plain "I2".
	if iso := st.SandboxIsolation; iso != nil && iso.FailClosed {
		st.LocalIsolation = iso.Summary
	}
	if ds := s.mgr.DaemonStore(); ds != nil {
		if agents, aerr := ds.ListAgents(store.AgentFilter{IncludeRetired: false}); aerr == nil {
			i1Count := 0
			for _, agt := range agents {
				if authz.Can(p, authz.VerbRead, agentAuthzObject(agt)) != nil {
					continue
				}
				det, derr := ds.GetAgentDetail(agt.ID)
				if derr != nil {
					continue
				}
				if det.Environment != nil && det.Environment.Kind == store.EnvKindRemoteSandbox {
					continue
				}
				iso := "I1"
				if det.Mount != nil && strings.TrimSpace(det.Mount.IsolationLevel) != "" {
					iso = strings.ToUpper(strings.TrimSpace(det.Mount.IsolationLevel))
				}
				if iso == "I0" || iso == "I1" {
					i1Count++
				}
			}
			st.I1AgentCount = i1Count
		}
		if rows, err := ds.ListRemoteAgentsForReconcile(); err == nil {
			for _, row := range rows {
				if row.Environment.State != "reap_pending" {
					continue
				}
				if authz.Can(p, authz.VerbRead, agentAuthzObject(row.Agent)) != nil {
					continue
				}
				st.ReapPendingEnvironments = append(st.ReapPendingEnvironments, sessionmanager.ReapPendingEnvironment{
					AgentID:    row.Agent.ID,
					AgentState: string(row.Agent.State),
					EnvID:      row.Environment.ID,
					DriverName: row.Environment.DriverName,
					SandboxID:  row.Environment.SandboxID,
					RemoteRef:  row.Environment.RemoteRef,
					LastError:  scrubLogSecrets(row.Environment.LastError),
					UpdatedAt:  row.Environment.UpdatedAt,
				})
			}
		}
		if errRows, err := ds.ListRemoteEnvironmentsWithErrors(); err == nil {
			for _, row := range errRows {
				if authz.Can(p, authz.VerbRead, agentAuthzObject(row.Agent)) != nil {
					continue
				}
				degradedSince := ""
				if row.Environment.State == "degraded" {
					if s.orch != nil {
						if dsAt := s.orch.RemoteSnapshotDegradedSince(row.Agent.ID); !dsAt.IsZero() {
							degradedSince = dsAt.UTC().Format(time.RFC3339Nano)
						}
					}
					if degradedSince == "" {
						degradedSince = row.Environment.UpdatedAt
					}
				}
				var autoRetry *store.AgentAutoRetry
				if s.orch != nil && row.Agent.Blocked && row.Agent.BlockedKind == "launch_failed" &&
					row.Agent.State != store.AgentStateRetired && row.Agent.State != store.AgentStateHeld {
					autoRetry = s.orch.AgentAutoRetryStatus(row.Agent.ID)
				}
				st.RemoteEnvironmentErrors = append(st.RemoteEnvironmentErrors, sessionmanager.RemoteEnvironmentError{
					AgentID:       row.Agent.ID,
					AgentName:     row.Agent.Name,
					AgentState:    string(row.Agent.State),
					EnvID:         row.Environment.ID,
					EnvState:      row.Environment.State,
					DegradedSince: degradedSince,
					DriverName:    row.Environment.DriverName,
					SandboxID:     row.Environment.SandboxID,
					LastError:     scrubLogSecrets(row.Environment.LastError),
					UpdatedAt:     row.Environment.UpdatedAt,
					AutoRetry:     autoRetry,
				})
			}
		}
		if notices, err := ds.ListWorkLostNotices("", 50); err == nil && len(notices) > 0 {
			filtered := make([]store.WorkLostNotice, 0, len(notices))
			for _, n := range notices {
				if !s.canReadAgentID(p, n.AgentID) {
					continue
				}
				n.Error = scrubLogSecrets(n.Error)
				filtered = append(filtered, n)
			}
			if len(filtered) > 0 {
				st.WorkLostCount = len(filtered)
				st.WorkLostNotices = filtered
			}
		}
		if holds, err := ds.ListAgentHolds(); err == nil && len(holds) > 0 {
			st.HeldAgents = make([]sessionmanager.HeldAgentStatus, 0, len(holds))
			for _, h := range holds {
				name := ""
				state := string(store.AgentStateHeld)
				if agt, aerr := ds.GetAgent(h.AgentID); aerr == nil {
					if authz.Can(p, authz.VerbRead, agentAuthzObject(agt)) != nil {
						continue
					}
					name = agt.Name
					if agt.State != "" {
						state = string(agt.State)
					}
				} else if !p.IsSystem() {
					continue
				}
				st.HeldAgents = append(st.HeldAgents, sessionmanager.HeldAgentStatus{
					AgentID:     h.AgentID,
					AgentName:   name,
					State:       state,
					WrapperPID:  h.WrapperPID,
					ChildPID:    h.ChildPID,
					HeldAt:      h.HeldAt,
					HeartbeatAt: h.HeartbeatAt,
					TTLSeconds:  h.TTLSeconds,
				})
			}
		}
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleOrphanSandboxes(w http.ResponseWriter, r *http.Request) {
	p := s.principalFromRequest(r)
	if authz.Can(p, authz.VerbRead, authz.Object{
		Kind:           "sandboxes",
		OwnerPrincipal: authz.DaemonOwner(),
		Visibility:     authz.VisibilityPrivate,
	}) != nil {
		writeJSON(w, http.StatusOK, orchestrator.OrphanScanReport{
			Orphans: []orchestrator.OrphanSandbox{},
		})
		return
	}
	if s.orch == nil {
		writeJSON(w, http.StatusOK, orchestrator.OrphanScanReport{
			Orphans: []orchestrator.OrphanSandbox{},
		})
		return
	}
	rep, err := s.orch.InspectOrphanSandboxes(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, fmt.Errorf("inspect orphan sandboxes: %s", scrubLogSecrets(err.Error())))
		return
	}
	for i := range rep.Errors {
		rep.Errors[i].Error = scrubLogSecrets(rep.Errors[i].Error)
	}
	for i := range rep.Orphans {
		rep.Orphans[i].Reason = scrubLogSecrets(rep.Orphans[i].Reason)
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleModels(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.mgr.CatalogModels())
}

func (s *Server) handleTemplates(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.mgr.ListTemplates())
}

func (s *Server) handleProviders(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.mgr.ProviderStatuses())
}

type SaveProviderKeysRequest struct {
	GeminiAPIKey    string `json:"gemini_api_key,omitempty"`
	AnthropicAPIKey string `json:"anthropic_api_key,omitempty"`
	OpenAIAPIKey    string `json:"openai_api_key,omitempty"`
	LocalAPIKey     string `json:"local_api_key,omitempty"`
	SkipVerify      bool   `json:"skip_verify,omitempty"`
}

type SaveProviderKeysResponse struct {
	Providers []provider.ProviderStatus `json:"providers"`
	Models    []provider.ModelSpec      `json:"models"`
	Verified  []string                  `json:"verified,omitempty"`
}

// HandleSaveProviderKeys exposes the provider-key verification and save handler for
// same-origin authenticated Web UI routes (after they verify human UI session + CSRF).
func (s *Server) HandleSaveProviderKeys(w http.ResponseWriter, r *http.Request) {
	s.handleSaveProviderKeys(w, r)
}

func (s *Server) handleMintWebLoginNonce(w http.ResponseWriter, r *http.Request) {
	peer := peerInfoForRequest(r)
	if peer.Transport == "unix" {
		if unixPeerCredUnavailable(peer) {
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error": "forbidden: Unix socket peer credentials unavailable on this host; use TCP with Authorization: Bearer",
				"code":  "peercred_unavailable",
			})
			return
		}
	} else {
		if !peer.AuthenticatedBearer && !s.hasValidBearerToken(r) {
			writeErr(w, http.StatusUnauthorized, fmt.Errorf("unauthorized: minting a web login nonce over TCP requires Authorization: Bearer"))
			return
		}
	}
	p := s.principalFromRequest(r)
	if p.IsAgent() {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error": "forbidden: agent callers cannot mint Web UI login nonces",
			"code":  "agent_forbidden",
		})
		return
	}
	owner := p.EffectiveOwner()
	if owner == "" {
		writeErr(w, http.StatusForbidden, fmt.Errorf("%w: cannot determine human owner principal", authz.ErrForbidden))
		return
	}
	s.authMu.RLock()
	minter := s.webLoginMinter
	s.authMu.RUnlock()
	if minter == nil {
		writeErr(w, http.StatusServiceUnavailable, fmt.Errorf("web UI login nonce minter is not configured"))
		return
	}
	res, err := minter(owner)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleWebLogoutAll(w http.ResponseWriter, r *http.Request) {
	peer := peerInfoForRequest(r)
	if peer.Transport != "unix" {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error": "forbidden: revoking all Web UI sessions is only permitted over the local Unix socket",
			"code":  "unix_socket_required",
		})
		return
	}
	if unixPeerCredUnavailable(peer) {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error": "forbidden: Unix socket peer credentials unavailable on this host",
			"code":  "peercred_unavailable",
		})
		return
	}
	p := s.principalFromRequest(r)
	if p.IsAgent() {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error": "forbidden: agent callers cannot revoke Web UI sessions",
			"code":  "agent_forbidden",
		})
		return
	}
	if !p.IsSystem() && p.EffectiveOwner() != authz.DaemonOwner() {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error": "forbidden: only the daemon owner UID may revoke all Web UI sessions",
			"code":  "owner_required",
		})
		return
	}
	s.authMu.RLock()
	revoker := s.webSessionRevoker
	s.authMu.RUnlock()
	if revoker == nil {
		writeErr(w, http.StatusServiceUnavailable, fmt.Errorf("web UI session revoker is not configured"))
		return
	}
	revoked, err := revoker()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, WebLogoutAllResponse{Revoked: revoked})
}

func (s *Server) handleSaveProviderKeys(w http.ResponseWriter, r *http.Request) {
	peer := peerInfoForRequest(r)
	if unixPeerCredUnavailable(peer) {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error": "forbidden: Unix socket peer credentials unavailable on this host; use TCP with Authorization: Bearer or run 'yoke web'",
			"code":  "peercred_unavailable",
		})
		return
	}
	if p := s.principalFromRequest(r); p.IsAgent() {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error": "forbidden: agent callers cannot modify provider keys",
			"code":  "agent_forbidden",
		})
		return
	}
	var req SaveProviderKeysRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	cfg, _ := config.Load("")
	updates := map[string]string{}
	var verified []string

	checkAndQueue := func(envKey, kind, base, authHeader, val string) error {
		val = strings.TrimSpace(val)
		if val == "" {
			return nil
		}
		if !req.SkipVerify && val != "__CLEAR__" {
			if err := provider.VerifyAPIKey(r.Context(), kind, base, val, authHeader); err != nil {
				return err
			}
			verified = append(verified, kind)
		}
		updates[envKey] = val
		return nil
	}

	if err := checkAndQueue("GEMINI_API_KEY", "gemini", cfg.GeminiBase, cfg.GeminiAuth, req.GeminiAPIKey); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if err := checkAndQueue("ANTHROPIC_API_KEY", "anthropic", cfg.AnthropicBase, "", req.AnthropicAPIKey); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if err := checkAndQueue("OPENAI_API_KEY", "openai", cfg.OpenAIBase, "", req.OpenAIAPIKey); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if strings.TrimSpace(req.LocalAPIKey) != "" {
		updates["LOCAL_API_KEY"] = strings.TrimSpace(req.LocalAPIKey)
	}

	if err := config.SaveEnvSecrets(updates); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, SaveProviderKeysResponse{
		Providers: s.mgr.ProviderStatuses(),
		Models:    s.mgr.CatalogModels(),
		Verified:  verified,
	})
}

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request) {
	p := s.principalFromRequest(r)
	incArch := r.URL.Query().Get("archived") == "1" || r.URL.Query().Get("archived") == "true"
	rows, err := s.mgr.ListSessions(incArch)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	visible := make([]store.SessionIndexRow, 0, len(rows))
	for _, row := range rows {
		if authz.Can(p, authz.VerbRead, sessionAuthzObject(row)) == nil {
			visible = append(visible, row)
		}
	}
	writeJSON(w, http.StatusOK, visible)
}

func (s *Server) handleListExternalSessions(w http.ResponseWriter, r *http.Request) {
	p := s.principalFromRequest(r)
	if authz.Can(p, authz.VerbRead, authz.Object{
		Kind:           "external_sessions",
		OwnerPrincipal: authz.DaemonOwner(),
		Visibility:     authz.VisibilityPrivate,
	}) != nil {
		writeJSON(w, http.StatusOK, []discovery.ExternalSession{})
		return
	}
	home, err := os.UserHomeDir()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	rows, err := discovery.DiscoverClaudeCode(home, nil)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, rows)
}

func (s *Server) handleCreateSession(w http.ResponseWriter, r *http.Request) {
	p := s.principalFromRequest(r)
	if !p.IsSystem() && p.EffectiveOwner() == "" {
		writeErr(w, http.StatusForbidden, fmt.Errorf("%w: unresolved agent principal cannot create sessions", authz.ErrForbidden))
		return
	}
	var req sessionmanager.CreateSessionReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if parentID := strings.TrimSpace(req.ParentSessionID); parentID != "" {
		if _, ok := s.resolveSession(w, r, parentID, authz.VerbWrite); !ok {
			return
		}
	}
	req.OwnerPrincipal = p.EffectiveOwner()
	req.SenderPrincipal = p.String()
	meta, err := s.mgr.CreateSession(req, false)
	if err != nil {
		if errors.Is(err, store.ErrPolicyViolation) {
			writeErr(w, http.StatusForbidden, err)
			return
		}
		if errors.Is(err, sessionmanager.ErrSessionExists) {
			writeErr(w, http.StatusConflict, err)
			return
		}
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusCreated, meta)
}

type InspectResponse struct {
	Session          store.SessionIndexRow     `json:"session"`
	SessionDBPath    string                    `json:"session_db_path,omitempty"`
	Config           store.SessionConfig       `json:"config"`
	Derived          store.DerivedSessionState `json:"derived"`
	Usage            store.SessionUsage        `json:"usage"`
	Inbox            store.SessionInbox        `json:"inbox"`
	Schedules        []store.Schedule          `json:"schedules"`
	Messages         []store.Message           `json:"messages"`
	ActiveSteps      []store.ActiveToolStep    `json:"active_steps,omitempty"`
	ActiveRunStart   string                    `json:"active_run_start,omitempty"`
	FailedRuns       map[string]string         `json:"failed_runs,omitempty"`
	Pending          []store.Submission        `json:"pending,omitempty"`
	Models           []provider.ModelSpec      `json:"models,omitempty"`
	Providers        []provider.ProviderStatus `json:"providers,omitempty"`
	ContextWindow    int                       `json:"context_window,omitempty"`
	EffectiveCompact int                       `json:"effective_compact,omitempty"`
}

func (s *Server) handleInspectSession(w http.ResponseWriter, r *http.Request) {
	row, ok := s.resolveSession(w, r, r.PathValue("id"), authz.VerbRead)
	if !ok {
		return
	}
	id := row.ID
	tail := 50
	if t, err := strconv.Atoi(r.URL.Query().Get("tail")); err == nil && t > 0 {
		tail = t
	}
	d, err := s.mgr.InspectSessionFull(id, tail)
	if err != nil {
		writeErr(w, http.StatusNotFound, err)
		return
	}
	writeJSON(w, http.StatusOK, redactInspectResponseForAPI(InspectResponse{
		Session:          d.Session,
		SessionDBPath:    d.SessionDBPath,
		Config:           d.Config,
		Derived:          d.Derived,
		Usage:            d.Usage,
		Inbox:            d.Inbox,
		Schedules:        d.Schedules,
		Messages:         d.Messages,
		ActiveSteps:      d.ActiveSteps,
		ActiveRunStart:   d.ActiveRunStart,
		FailedRuns:       d.FailedRuns,
		Pending:          d.Inbox.Queued,
		Models:           d.Models,
		Providers:        d.Providers,
		ContextWindow:    d.ContextWindow,
		EffectiveCompact: d.EffectiveCompact,
	}))
}

func (s *Server) handlePatchSessionMeta(w http.ResponseWriter, r *http.Request) {
	sesRow, ok := s.resolveSession(w, r, r.PathValue("id"), authz.VerbWrite)
	if !ok {
		return
	}
	id := sesRow.ID
	var patch sessionmanager.SessionMetaPatch
	if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	row, err := s.mgr.UpdateSessionMeta(id, patch)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, row)
}

func (s *Server) handlePatchSessionConfig(w http.ResponseWriter, r *http.Request) {
	sesRow, ok := s.resolveSession(w, r, r.PathValue("id"), authz.VerbWrite)
	if !ok {
		return
	}
	id := sesRow.ID
	var patch sessionmanager.SessionConfigPatch
	if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	cfg, err := s.mgr.UpdateSessionConfig(id, patch)
	if err != nil {
		if errors.Is(err, store.ErrPolicyViolation) {
			writeErr(w, http.StatusForbidden, err)
			return
		}
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, cfg)
}

type SubmitRequest struct {
	Content        string             `json:"content"`
	DeliveryMode   store.DeliveryMode `json:"delivery_mode"`
	Source         string             `json:"source,omitempty"`
	Model          string             `json:"model,omitempty"`
	Effort         string             `json:"effort,omitempty"`
	IdempotencyKey string             `json:"idempotency_key,omitempty"`
	DedupeKey      string             `json:"dedupe_key,omitempty"`
}

func (s *Server) handleSubmit(w http.ResponseWriter, r *http.Request) {
	sesRow, ok := s.resolveSession(w, r, r.PathValue("id"), authz.VerbWrite)
	if !ok {
		return
	}
	id := sesRow.ID
	p := s.principalFromRequest(r)
	var req SubmitRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if strings.TrimSpace(req.Content) == "" {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("content must not be empty"))
		return
	}
	if req.Model != "" || req.Effort != "" {
		var patch sessionmanager.SessionConfigPatch
		if req.Model != "" {
			patch.Model = &req.Model
		}
		if req.Effort != "" {
			patch.Effort = &req.Effort
		}
		if _, uerr := s.mgr.UpdateSessionConfig(id, patch); uerr != nil {
			if errors.Is(uerr, store.ErrPolicyViolation) {
				writeErr(w, http.StatusForbidden, uerr)
				return
			}
			writeErr(w, http.StatusBadRequest, uerr)
			return
		}
	}
	src := req.Source
	if src == "" {
		src = "api"
	}
	res, err := s.mgr.SubmitWithResult(id, sessionmanager.SubmitOptions{
		Mode:            req.DeliveryMode,
		Source:          src,
		SenderPrincipal: p.String(),
		Content:         req.Content,
		IdempotencyKey:  req.IdempotencyKey,
		DedupeKey:       req.DedupeKey,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"status":         "accepted",
		"mode":           string(req.DeliveryMode),
		"effective_mode": string(res.EffectiveMode),
		"submission_id":  res.SubmissionID,
		"inbox_item_id":  res.InboxItemID,
	})
}

func (s *Server) handleSteerSubmission(w http.ResponseWriter, r *http.Request) {
	sesRow, ok := s.resolveSession(w, r, r.PathValue("id"), authz.VerbWrite)
	if !ok {
		return
	}
	id := sesRow.ID
	subID, err := strconv.ParseInt(r.PathValue("subID"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if err := s.mgr.PromoteSubmissionToSteer(id, subID); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "steered"})
}

func (s *Server) handleWithdrawSubmission(w http.ResponseWriter, r *http.Request) {
	sesRow, ok := s.resolveSession(w, r, r.PathValue("id"), authz.VerbWrite)
	if !ok {
		return
	}
	id := sesRow.ID
	subID, err := strconv.ParseInt(r.PathValue("subID"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if err := s.mgr.WithdrawSubmission(id, subID); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "withdrawn"})
}

func (s *Server) handleResume(w http.ResponseWriter, r *http.Request) {
	sesRow, ok := s.resolveSession(w, r, r.PathValue("id"), authz.VerbWrite)
	if !ok {
		return
	}
	id := sesRow.ID
	if err := s.mgr.ResumeSession(id); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "resumed"})
}

func (s *Server) handleCancel(w http.ResponseWriter, r *http.Request) {
	sesRow, ok := s.resolveSession(w, r, r.PathValue("id"), authz.VerbWrite)
	if !ok {
		return
	}
	id := sesRow.ID
	if err := s.mgr.CancelRun(id); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "cancelled"})
}

func (s *Server) handleCompact(w http.ResponseWriter, r *http.Request) {
	sesRow, ok := s.resolveSession(w, r, r.PathValue("id"), authz.VerbWrite)
	if !ok {
		return
	}
	id := sesRow.ID
	var req struct {
		Mode string `json:"mode"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	if err := s.mgr.CompactSession(r.Context(), id, req.Mode); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "compacted"})
}

func (s *Server) handleArchive(w http.ResponseWriter, r *http.Request) {
	sesRow, ok := s.resolveSession(w, r, r.PathValue("id"), authz.VerbWrite)
	if !ok {
		return
	}
	id := sesRow.ID
	if err := s.mgr.ArchiveSession(id); err != nil {
		writeErr(w, http.StatusConflict, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "archived"})
}

func (s *Server) handleEventsSSE(w http.ResponseWriter, r *http.Request) {
	sesRow, ok := s.resolveSession(w, r, r.PathValue("id"), authz.VerbRead)
	if !ok {
		return
	}
	id := sesRow.ID
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	ch, unsub, err := s.mgr.Subscribe(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, err)
		return
	}
	defer unsub()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w, ": connected to %s\n\n", id)
	flusher.Flush()

	for {
		select {
		case <-r.Context().Done():
			return
		case ev, open := <-ch:
			if !open {
				return
			}
			b, _ := json.Marshal(redactEngineEventForAPI(ev))
			_, _ = fmt.Fprintf(w, "event: yoke\ndata: %s\n\n", string(b))
			flusher.Flush()
		}
	}
}

func (s *Server) handleListSchedules(w http.ResponseWriter, r *http.Request) {
	p := s.principalFromRequest(r)
	sid := r.URL.Query().Get("session_id")
	list, err := s.mgr.DaemonStore().ListSchedules(sid)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	visible := make([]store.Schedule, 0, len(list))
	for _, sc := range list {
		if authz.Can(p, authz.VerbRead, authz.Object{
			Kind:           "schedule",
			ID:             sc.ID,
			OwnerPrincipal: sc.OwnerPrincipal,
			Visibility:     authz.VisibilityPrivate,
		}) == nil {
			visible = append(visible, sc)
		}
	}
	writeJSON(w, http.StatusOK, visible)
}

func (s *Server) handleAddSchedule(w http.ResponseWriter, r *http.Request) {
	peer := peerInfoForRequest(r)
	if unixPeerCredUnavailable(peer) {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error": "forbidden: Unix socket peer credentials unavailable on this host; use TCP with Authorization: Bearer or run 'yoke web'",
			"code":  "peercred_unavailable",
		})
		return
	}
	p := s.principalFromRequest(r)
	if p.IsAgent() {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error": "forbidden: agent callers cannot create schedules",
			"code":  "agent_forbidden",
		})
		return
	}
	var sc store.Schedule
	if err := json.NewDecoder(r.Body).Decode(&sc); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if sc.SessionID == "" || sc.Name == "" {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("session_id and name are required"))
		return
	}
	sesRow, ok := s.resolveSession(w, r, sc.SessionID, authz.VerbWrite)
	if !ok {
		return
	}
	sc.SessionID = sesRow.ID
	// Owner is always server-derived (never client-supplied).
	sc.OwnerPrincipal = p.EffectiveOwner()
	if sc.ID == "" {
		sc.ID = "sch_" + strings.ReplaceAll(uuid.NewString()[:8], "-", "")
	}
	sc.Enabled = true
	if err := s.mgr.DaemonStore().AddSchedule(sc); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusCreated, sc)
}

func (s *Server) handleDeleteSchedule(w http.ResponseWriter, r *http.Request) {
	peer := peerInfoForRequest(r)
	if unixPeerCredUnavailable(peer) {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error": "forbidden: Unix socket peer credentials unavailable on this host; use TCP with Authorization: Bearer or run 'yoke web'",
			"code":  "peercred_unavailable",
		})
		return
	}
	p := s.principalFromRequest(r)
	if p.IsAgent() {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error": "forbidden: agent callers cannot delete schedules",
			"code":  "agent_forbidden",
		})
		return
	}
	id := r.PathValue("id")
	if sc, err := s.mgr.DaemonStore().GetSchedule(id); err == nil {
		if aerr := authz.Can(p, authz.VerbWrite, authz.Object{
			Kind:           "schedule",
			ID:             sc.ID,
			OwnerPrincipal: sc.OwnerPrincipal,
			Visibility:     authz.VisibilityPrivate,
		}); aerr != nil {
			writeErr(w, http.StatusForbidden, aerr)
			return
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	if err := s.mgr.DaemonStore().DeleteSchedule(id); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func writeStoreErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, authz.ErrForbidden), errors.Is(err, store.ErrApprovalForbidden):
		writeErr(w, http.StatusForbidden, err)
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusNotFound, err)
	case errors.Is(err, store.ErrExactTargetRequired),
		errors.Is(err, store.ErrInvalidAgentName),
		errors.Is(err, store.ErrHoldTokenRequired):
		writeErr(w, http.StatusBadRequest, err)
	case errors.Is(err, store.ErrAmbiguousRef),
		errors.Is(err, store.ErrConflict),
		errors.Is(err, store.ErrAgentBusy),
		errors.Is(err, store.ErrAgentAlreadyHeld),
		errors.Is(err, store.ErrAgentHeld),
		errors.Is(err, store.ErrActiveChildren),
		errors.Is(err, store.ErrArchiveRequiresSettled):
		writeErr(w, http.StatusConflict, err)
	case errors.Is(err, store.ErrManagedAgent):
		writeErr(w, http.StatusBadRequest, err)
	case errors.Is(err, store.ErrUntrackedModelBudgetBlocked):
		writeErr(w, http.StatusUnprocessableEntity, err)
	default:
		writeErr(w, http.StatusBadRequest, err)
	}
}

func writeErrScrubbed(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, map[string]string{"error": scrubLogSecrets(err.Error())})
}

func writeOrchestratorErr(w http.ResponseWriter, err error) {
	writeOrchestratorErrWithScrub(w, err, false)
}

func writeOrchestratorErrScrubbed(w http.ResponseWriter, err error) {
	writeOrchestratorErrWithScrub(w, err, true)
}

func writeOrchestratorErrWithScrub(w http.ResponseWriter, err error, scrub bool) {
	emit := writeErr
	if scrub {
		emit = writeErrScrubbed
	}
	switch {
	case errors.Is(err, store.ErrLeaseLost):
		emit(w, http.StatusServiceUnavailable, err)
	case errors.Is(err, authz.ErrForbidden),
		errors.Is(err, store.ErrSpawnForbidden),
		errors.Is(err, store.ErrApprovalForbidden):
		emit(w, http.StatusForbidden, err)
	case errors.Is(err, store.ErrMaxDepthExceeded),
		errors.Is(err, store.ErrFanoutExceeded),
		errors.Is(err, store.ErrBudgetExceeded),
		errors.Is(err, store.ErrUntrackedModelBudgetBlocked),
		errors.Is(err, orchestrator.ErrUnenforcedDeniedPaths),
		errors.Is(err, agy.ErrAgyVersionUnsupported):
		emit(w, http.StatusUnprocessableEntity, err)
	case errors.Is(err, store.ErrSpawnRateLimited):
		emit(w, http.StatusTooManyRequests, err)
	case errors.Is(err, store.ErrApprovalNotFound),
		errors.Is(err, store.ErrNotFound),
		errors.Is(err, spec.ErrNotFound),
		errors.Is(err, spec.ErrUnknownHarness):
		emit(w, http.StatusNotFound, err)
	case errors.Is(err, store.ErrApprovalConsumed),
		errors.Is(err, store.ErrActiveChildren),
		errors.Is(err, store.ErrArchiveRequiresSettled),
		errors.Is(err, store.ErrConflict),
		errors.Is(err, store.ErrAgentBusy),
		errors.Is(err, store.ErrAgentAlreadyHeld),
		errors.Is(err, store.ErrAgentHeld),
		errors.Is(err, store.ErrAmbiguousRef),
		errors.Is(err, spec.ErrAmbiguousHash),
		errors.Is(err, adapter.ErrNotAwake),
		errors.Is(err, orchestrator.ErrTurnMismatch),
		errors.Is(err, orchestrator.ErrRemoteReapPending),
		errors.Is(err, orchestrator.ErrSnapshotDegraded),
		errors.Is(err, orchestrator.ErrUnsnapshottedWork),
		errors.Is(err, orchestrator.ErrMaxShellsExceeded),
		errors.Is(err, orchestrator.ErrShellCancelled),
		errors.Is(err, orchestrator.ErrRewindActive),
		errors.Is(err, orchestrator.ErrRewindNoVerifiedSnap),
		errors.Is(err, orchestrator.ErrRewindNothingToUndo),
		errors.Is(err, orchestrator.ErrRewindSnapshotRequired),
		errors.Is(err, workspace.ErrSnapshotNotFound),
		errors.Is(err, workspace.ErrWorkspaceNotFound),
		errors.Is(err, workspace.ErrPromotionRejected),
		errors.Is(err, workspace.ErrBundleExists):
		emit(w, http.StatusConflict, err)
	case errors.Is(err, store.ErrExactTargetRequired),
		errors.Is(err, store.ErrInvalidAgentName),
		errors.Is(err, store.ErrHoldTokenRequired):
		emit(w, http.StatusBadRequest, err)
	case errors.Is(err, store.ErrApprovalExpired):
		emit(w, http.StatusGone, err)
	case errors.Is(err, orchestrator.ErrGitRepoRequired),
		errors.Is(err, workspace.ErrNotGitWorktree),
		errors.Is(err, orchestrator.ErrInvalidRepoRef),
		errors.Is(err, orchestrator.ErrRemoteDriverNotFound),
		errors.Is(err, orchestrator.ErrHoldUnsupported),
		errors.Is(err, orchestrator.ErrShellExecLocalUnsupported),
		errors.Is(err, orchestrator.ErrInvalidShellDimensions),
		errors.Is(err, orchestrator.ErrInvalidExecRequest),
		errors.Is(err, orchestrator.ErrRewindNoTarget),
		errors.Is(err, orchestrator.ErrRewindInvalidTarget),
		errors.Is(err, orchestrator.ErrRewindInvalidMode),
		errors.Is(err, sandboxdriver.ErrInvalidParams),
		errors.Is(err, sandboxdriver.ErrPathViolation):
		emit(w, http.StatusBadRequest, err)
	case errors.Is(err, sandboxdriver.ErrNotSupported),
		errors.Is(err, adapter.ErrUnsupportedCapability):
		emit(w, http.StatusNotImplemented, err)
	case errors.Is(err, sandboxdriver.ErrTimeout),
		errors.Is(err, context.DeadlineExceeded):
		emit(w, http.StatusGatewayTimeout, err)
	case errors.Is(err, orchestrator.ErrRemoteModeBEgressProfileRequired),
		errors.Is(err, orchestrator.ErrUnpinnedHarnessInstall),
		errors.Is(err, orchestrator.ErrHarnessVersionMismatch):
		emit(w, http.StatusBadRequest, err)
	case errors.Is(err, spec.ErrDirtySpecRemote),
		errors.Is(err, spec.ErrOverrideRequiresIdle),
		errors.Is(err, spec.ErrOverrideWeakensPolicy),
		errors.Is(err, spec.ErrSecurityPolicyGap),
		errors.Is(err, spec.ErrInsufficientIsolation),
		errors.Is(err, spec.ErrHarnessNotAllowed),
		errors.Is(err, spec.ErrUnsupportedRemoteHarness),
		errors.Is(err, spec.ErrInvalidSpec),
		errors.Is(err, spec.ErrExtendsUnsupported):
		writeSpecErrWithScrub(w, err, scrub)
	default:
		emit(w, http.StatusBadRequest, err)
	}
}

type AddTagRequest struct {
	Tag       string `json:"tag"`
	ContextMD string `json:"context_md,omitempty"`
}

type CreateAgentRequest struct {
	Managed        bool     `json:"managed,omitempty"`
	Origin         string   `json:"origin,omitempty"`
	SpecRef        string   `json:"spec_ref,omitempty"`
	WorkDir        string   `json:"work_dir,omitempty"`
	BudgetUSD      float64  `json:"budget_usd,omitempty"`
	Prompt         string   `json:"prompt,omitempty"`
	SenderID       string   `json:"sender_id,omitempty"`
	IdempotencyKey string   `json:"idempotency_key,omitempty"`
	IsolationLevel string   `json:"isolation_level,omitempty"`
	AccessMode     string   `json:"access_mode,omitempty"`
	RWPaths        []string `json:"rw_paths,omitempty"`
	ROPaths        []string `json:"ro_paths,omitempty"`
	DeniedPaths    []string `json:"denied_paths,omitempty"`
	StrictSecurity bool     `json:"strict_security,omitempty"`
	AllowAdvisory  bool     `json:"allow_advisory,omitempty"`
	Remote         bool     `json:"remote,omitempty"`
	Driver         string   `json:"driver,omitempty"`
	EgressProfile  string   `json:"egress_profile,omitempty"`
	RepoRef        string   `json:"repo_ref,omitempty"`
	store.RegisterExternalAgentReq
}

type PromoteAgentRequest struct {
	TargetRef          string                 `json:"target_ref,omitempty"`
	Branch             string                 `json:"branch,omitempty"`
	Format             workspace.ExportFormat `json:"format,omitempty"`
	BundlePath         string                 `json:"bundle_path,omitempty"`
	CommitMessage      string                 `json:"commit_message,omitempty"`
	AuthorName         string                 `json:"author_name,omitempty"`
	AuthorEmail        string                 `json:"author_email,omitempty"`
	AllowHarnessConfig bool                   `json:"allow_harness_config,omitempty"`
}

type PromoteErrorResponse struct {
	Error      string                `json:"error"`
	Code       string                `json:"code,omitempty"`
	Blocked    bool                  `json:"blocked"`
	Violations []workspace.Violation `json:"violations,omitempty"`
	Diff       *workspace.DiffReport `json:"diff,omitempty"`
}

// APIError is returned by Client when the server responds with HTTP >= 400.
// Its Error() returns the server error string verbatim while preserving structured
// fields (such as Layer 4 promote violations) for callers using errors.As.
type APIError struct {
	StatusCode  int                             `json:"-"`
	Message     string                          `json:"error"`
	Code        string                          `json:"code,omitempty"`
	Blocked     bool                            `json:"blocked,omitempty"`
	Violations  []workspace.Violation           `json:"violations,omitempty"`
	Diff        *workspace.DiffReport           `json:"diff,omitempty"`
	WTPreRemove *orchestrator.WTPreRemoveResult `json:"wt_pre_remove,omitempty"`
}

func (e *APIError) Error() string {
	if e != nil && e.Message != "" {
		return e.Message
	}
	if e != nil && e.StatusCode > 0 {
		return fmt.Sprintf("HTTP %d", e.StatusCode)
	}
	return "api error"
}

type SpawnManagedAgentResponse struct {
	store.AgentDetail
	SpecPin             string              `json:"spec_pin,omitempty"`
	CompiledPolicy      spec.CompiledPolicy `json:"compiled_policy"`
	FoundingTaskID      string              `json:"founding_task_id,omitempty"`
	DirtyCheckoutNotice string              `json:"dirty_checkout_notice,omitempty"`
}

type AgentLogMessage struct {
	ID        int64  `json:"id"`
	Role      string `json:"role"`
	Text      string `json:"text"`
	CreatedAt string `json:"created_at,omitempty"`
}

type AgentLogsResponse struct {
	AgentID          string                           `json:"agent_id"`
	Name             string                           `json:"name,omitempty"`
	State            store.AgentState                 `json:"state"`
	LifecyclePhase   orchestrator.AgentLifecyclePhase `json:"lifecycle_phase,omitempty"`
	Harness          string                           `json:"harness"`
	ActiveSessionID  string                           `json:"active_session_id,omitempty"`
	StreamEpoch      string                           `json:"stream_epoch,omitempty"`
	LastStreamSeq    int64                            `json:"last_stream_seq,omitempty"`
	Tasks            []store.Task                     `json:"tasks"`
	Events           []store.AgentEvent               `json:"events,omitempty"`
	Notices          []store.AgentNotice              `json:"notices,omitempty"`
	Messages         []AgentLogMessage                `json:"messages,omitempty"`
	TrajectoryEvents []store.TrajectoryEvent          `json:"trajectory_events,omitempty"`
}

type KeepAliveRequest struct {
	LeaseID    string `json:"lease_id,omitempty"`
	Owner      string `json:"owner,omitempty"`
	TTLSeconds int    `json:"ttl_seconds,omitempty"`
}

type SteerAgentRequest struct {
	SenderID       string `json:"sender_id,omitempty"`
	Body           string `json:"body"`
	Content        string `json:"content,omitempty"`
	IdempotencyKey string `json:"idempotency_key,omitempty"`
	CreateTask     bool   `json:"create_task,omitempty"`
}

type InterruptAgentRequest struct {
	ExpectedTurn int `json:"expected_turn,omitempty"`
}

type ResolveApprovalRequest struct {
	Decision  string `json:"decision"`
	Text      string `json:"text,omitempty"`
	ReplyText string `json:"reply_text,omitempty"`
}

type HeartbeatAgentHoldRequest struct {
	HoldID         string `json:"hold_id"`
	ChildPID       int    `json:"child_pid,omitempty"`
	ChildStartTime uint64 `json:"child_start_time,omitempty"`
}

type ReleaseAgentHoldRequest struct {
	HoldID string `json:"hold_id,omitempty"`
	Force  bool   `json:"force,omitempty"`
}

type RetireAgentRequest struct {
	ChildPolicy          store.RetireChildPolicy `json:"child_policy,omitempty"`
	DiscardUnsnapshotted bool                    `json:"discard_unsnapshotted,omitempty"`
}

func (s *Server) handleListExternalAgents(w http.ResponseWriter, r *http.Request) {
	p := s.principalFromRequest(r)
	views, err := s.mgr.ListActiveExternalProcesses()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	visible := make([]store.ExternalProcessView, 0, len(views))
	for _, v := range views {
		if s.canReadAgentID(p, v.AgentID) {
			visible = append(visible, v)
		}
	}
	writeJSON(w, http.StatusOK, visible)
}

func (s *Server) handleRegisterAgent(w http.ResponseWriter, r *http.Request) {
	p := s.principalFromRequest(r)
	if !p.IsSystem() && p.EffectiveOwner() == "" {
		writeErr(w, http.StatusForbidden, fmt.Errorf("%w: unresolved agent principal cannot spawn or register agents", authz.ErrForbidden))
		return
	}
	var req CreateAgentRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if parentID := strings.TrimSpace(req.ParentID); parentID != "" {
		resolvedParent, ok := s.resolveAgentID(w, r, parentID, false, authz.VerbWrite)
		if !ok {
			return
		}
		req.ParentID = resolvedParent
	}
	origin := strings.ToLower(strings.TrimSpace(req.Origin))
	if req.Managed || origin == store.AgentOriginManaged {
		if strings.TrimSpace(req.SpecRef) == "" && !req.Remote && strings.TrimSpace(req.Driver) == "" {
			writeErr(w, http.StatusBadRequest, fmt.Errorf("spec_ref is required for managed agent spawn"))
			return
		}
		if s.orch == nil {
			writeErr(w, http.StatusServiceUnavailable, fmt.Errorf("orchestrator is not configured"))
			return
		}
		workDir := strings.TrimSpace(req.WorkDir)
		if workDir == "" {
			workDir = strings.TrimSpace(req.Cwd)
		}
		res, err := s.orch.SpawnManagedAgent(r.Context(), orchestrator.SpawnRequest{
			ID:              req.ID,
			Name:            req.Name,
			Kind:            req.Kind,
			SpecRef:         req.SpecRef,
			Harness:         req.Harness,
			ParentID:        req.ParentID,
			Charter:         req.Charter,
			WorkDir:         workDir,
			WorktreePath:    strings.TrimSpace(req.WorktreePath),
			BudgetUSD:       req.BudgetUSD,
			Prompt:          req.Prompt,
			SenderID:        req.SenderID,
			SenderPrincipal: p.String(),
			OwnerPrincipal:  p.EffectiveOwner(),
			Visibility:      req.Visibility,
			IdempotencyKey:  req.IdempotencyKey,
			IsolationLevel:  req.IsolationLevel,
			AccessMode:      req.AccessMode,
			RWPaths:         req.RWPaths,
			ROPaths:         req.ROPaths,
			DeniedPaths:     req.DeniedPaths,
			StrictSecurity:  req.StrictSecurity,
			AllowAdvisory:   req.AllowAdvisory,
			Remote:          req.Remote,
			DriverName:      req.Driver,
			EgressProfile:   req.EgressProfile,
			RepoRef:         req.RepoRef,
		})
		if err != nil {
			writeOrchestratorErr(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, SpawnManagedAgentResponse{
			AgentDetail:         res.Detail,
			SpecPin:             res.SpecPin,
			CompiledPolicy:      res.CompiledPolicy,
			FoundingTaskID:      res.FoundingTaskID,
			DirtyCheckoutNotice: res.DirtyCheckoutNotice,
		})
		return
	}
	if origin != "" && origin != store.AgentOriginExternal {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("invalid origin %q (expected external|managed)", req.Origin))
		return
	}
	extReq := req.RegisterExternalAgentReq
	extReq.OwnerPrincipal = p.EffectiveOwner()
	detail, err := s.mgr.RegisterExternalAgent(extReq)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, detail)
}

func (s *Server) handleUpdateExternalAgent(w http.ResponseWriter, r *http.Request) {
	id, ok := s.resolveAgentID(w, r, r.PathValue("id"), false, authz.VerbWrite)
	if !ok {
		return
	}
	var patch store.ExternalAgentPatch
	if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	detail, err := s.mgr.UpdateExternalAgent(id, patch)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

func (s *Server) handleAgentInbox(w http.ResponseWriter, r *http.Request) {
	if s.orch == nil {
		writeErr(w, http.StatusServiceUnavailable, fmt.Errorf("orchestrator is not configured"))
		return
	}
	id, ok := s.resolveAgentID(w, r, r.PathValue("id"), false, authz.VerbWrite)
	if !ok {
		return
	}
	var req orchestrator.InboxDeliverRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	req.AgentID = id
	// Always derive sender_principal from the server-verified caller principal (body sender_id is display-only).
	req.SenderPrincipal = s.principalFromRequest(r).String()
	res, err := s.orch.DeliverInbox(r.Context(), req)
	if err != nil {
		writeOrchestratorErr(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, res)
}

func (s *Server) handleAgentSteer(w http.ResponseWriter, r *http.Request) {
	if s.orch == nil {
		writeErr(w, http.StatusServiceUnavailable, fmt.Errorf("orchestrator is not configured"))
		return
	}
	id, ok := s.resolveAgentID(w, r, r.PathValue("id"), false, authz.VerbWrite)
	if !ok {
		return
	}
	var req SteerAgentRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	body := req.Body
	if strings.TrimSpace(body) == "" {
		body = req.Content
	}
	res, err := s.orch.DeliverInbox(r.Context(), orchestrator.InboxDeliverRequest{
		AgentID:         id,
		SenderID:        req.SenderID,
		SenderPrincipal: s.principalFromRequest(r).String(),
		Mode:            "steer",
		Urgency:         "immediate",
		Body:            body,
		IdempotencyKey:  req.IdempotencyKey,
		CreateTask:      req.CreateTask,
	})
	if err != nil {
		writeOrchestratorErr(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, res)
}

func (s *Server) handleAgentWake(w http.ResponseWriter, r *http.Request) {
	if s.orch == nil {
		writeErr(w, http.StatusServiceUnavailable, fmt.Errorf("orchestrator is not configured"))
		return
	}
	id, ok := s.resolveAgentID(w, r, r.PathValue("id"), false, authz.VerbWrite)
	if !ok {
		return
	}
	var req orchestrator.WakeRequest
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
	}
	if req.SkipSnapshot && !req.ForceRecover {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("skip_snapshot requires force_recover=true"))
		return
	}
	p := s.principalFromRequest(r)
	if (req.ForceRecover || req.SkipSnapshot) && p.IsAgent() {
		writeErr(w, http.StatusForbidden, fmt.Errorf("%w: agent principals cannot invoke force_recover or skip_snapshot", authz.ErrForbidden))
		return
	}
	if strings.EqualFold(strings.TrimSpace(req.WakeMode), "fresh") && p.IsAgent() {
		writeErr(w, http.StatusForbidden, fmt.Errorf("%w: agent principals may not invoke wake --mode fresh", authz.ErrForbidden))
		return
	}
	req.AgentID = id
	req.SenderPrincipal = p.String()
	res, err := s.orch.Wake(r.Context(), req)
	if err != nil {
		writeOrchestratorErr(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, res)
}

func (s *Server) handleAgentRollover(w http.ResponseWriter, r *http.Request) {
	if s.orch == nil {
		writeErr(w, http.StatusServiceUnavailable, fmt.Errorf("orchestrator is not configured"))
		return
	}
	id, ok := s.resolveAgentID(w, r, r.PathValue("id"), false, authz.VerbWrite)
	if !ok {
		return
	}
	var req orchestrator.RolloverRequest
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
	}
	p := s.principalFromRequest(r)
	if strings.EqualFold(strings.TrimSpace(req.Mode), "fresh") && p.IsAgent() {
		writeErr(w, http.StatusForbidden, fmt.Errorf("%w: agent principals may not invoke rollover mode=fresh", authz.ErrForbidden))
		return
	}
	req.AgentID = id
	req.SenderPrincipal = p.String()
	res, err := s.orch.RequestRollover(r.Context(), req)
	if err != nil {
		writeOrchestratorErr(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, res)
}

func (s *Server) handleListAgentSessions(w http.ResponseWriter, r *http.Request) {
	id, ok := s.resolveAgentID(w, r, r.PathValue("id"), false, authz.VerbRead)
	if !ok {
		return
	}
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = n
		}
	}
	list, err := s.mgr.DaemonStore().ListAgentSessions(id, limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	if list == nil {
		list = []store.AgentSession{}
	}
	writeJSON(w, http.StatusOK, list)
}

// ScrubLogSecrets redacts tokens, API keys, PEM private keys, sensitive env assignments,
// hold IDs, and host workspace bundle/DB paths using the canonical API log redactor.
func ScrubLogSecrets(s string) string {
	return redact.ScrubLogSecrets(s)
}

// AgentEventHistory returns the bounded in-memory normalized event history for agentID (nil
// without an orchestrator). Callers must still scrub text before rendering.
func (s *Server) AgentEventHistory(agentID string) []orchestrator.AgentStreamEvent {
	if s.orch == nil {
		return nil
	}
	return s.orch.AgentEventHistory(agentID)
}

// RedactAgentNotices returns notices oldest-first with secrets scrubbed from every text field.
func RedactAgentNotices(in []store.AgentNotice) []store.AgentNotice {
	out := make([]store.AgentNotice, 0, len(in))
	for i := len(in) - 1; i >= 0; i-- {
		n := in[i]
		n.Text = scrubLogSecrets(n.Text)
		dirs := make([]string, len(n.IgnoredDirs))
		for j, d := range n.IgnoredDirs {
			dirs[j] = scrubLogSecrets(d)
		}
		n.IgnoredDirs = dirs
		out = append(out, n)
	}
	return out
}

func scrubLogSecrets(s string) string {
	return redact.ScrubLogSecrets(s)
}

func isSensitiveLogKey(k string) bool {
	return redact.IsSensitiveKey(k)
}

func redactAgentStreamEvent(ev orchestrator.AgentStreamEvent) orchestrator.AgentStreamEvent {
	return orchestrator.RedactAgentStreamEvent(ev)
}

func redactLogValue(v any) any {
	return redact.RedactValue(v)
}

func redactPayloadJSON(raw string) string {
	return redact.RedactPayloadJSON(raw)
}

func formatLogMessageText(parts []store.MessagePart) string {
	var segs []string
	for _, p := range parts {
		if p.Thought {
			continue
		}
		if t := strings.TrimSpace(p.Text); t != "" {
			segs = append(segs, t)
		}
		if p.FunctionCall != nil {
			segs = append(segs, fmt.Sprintf("[tool_call: %s]", p.FunctionCall.Name))
		}
		if p.FunctionResponse != nil {
			segs = append(segs, fmt.Sprintf("[tool_result: %s]", p.FunctionResponse.Name))
		}
	}
	text := strings.Join(segs, "\n")
	if len(text) > 2048 {
		text = text[:2048] + "... [truncated]"
	}
	return text
}

func (s *Server) handleAgentLogs(w http.ResponseWriter, r *http.Request) {
	id, ok := s.resolveAgentID(w, r, r.PathValue("id"), false, authz.VerbRead)
	if !ok {
		return
	}
	tail := 25
	if raw := strings.TrimSpace(r.URL.Query().Get("tail")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			if n > 200 {
				n = 200
			}
			tail = n
		}
	}
	agt, err := s.mgr.DaemonStore().GetAgent(id)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	tasks, err := s.mgr.DaemonStore().ListTasks(store.TaskFilter{AgentID: id, Limit: tail})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	if tasks == nil {
		tasks = []store.Task{}
	} else {
		tasks = store.SortTasksChronological(tasks)
		for i := range tasks {
			tasks[i].Prompt = scrubLogSecrets(tasks[i].Prompt)
			tasks[i].Report = scrubLogSecrets(tasks[i].Report)
		}
	}
	events, err := s.mgr.DaemonStore().ListAgentEvents(id, tail)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	events = store.SortAgentEventsChronological(events)
	for i := range events {
		events[i].Summary = scrubLogSecrets(events[i].Summary)
	}
	notices, nerr := s.mgr.DaemonStore().ListAgentNotices(id, tail)
	if nerr != nil {
		notices = nil
	}
	notices = RedactAgentNotices(notices)
	// M1: fetch recent transcript/trajectory strictly by tail count (never compare SSE hub seq against session.db seq).
	rawMsgs, rawTraj, _ := s.mgr.ReadAgentSessionTranscript(id, tail)
	msgs := make([]AgentLogMessage, 0, len(rawMsgs))
	for _, m := range rawMsgs {
		raw := formatLogMessageText(m.Parts)
		if m.Role == "user" {
			// Control-plane notices are reported via Notices, never inside a user message.
			raw = adapter.StripNoticeBlocks(raw)
		}
		txt := scrubLogSecrets(raw)
		if txt == "" {
			continue
		}
		msgs = append(msgs, AgentLogMessage{
			ID:        m.ID,
			Role:      m.Role,
			Text:      txt,
			CreatedAt: m.CreatedAt,
		})
	}
	traj := make([]store.TrajectoryEvent, 0, len(rawTraj))
	for _, ev := range rawTraj {
		ev.PayloadJSON = redactPayloadJSON(ev.PayloadJSON)
		traj = append(traj, ev)
	}
	var (
		streamEpoch   string
		lastStreamSeq int64
		phase         orchestrator.AgentLifecyclePhase
	)
	if s.orch != nil {
		streamEpoch = s.orch.StreamEpoch()
		lastStreamSeq = s.orch.LastAgentEventSeq(id)
		phase = s.orch.CurrentLifecyclePhase(id)
	} else if det, derr := s.mgr.GetAgentDetail(id); derr == nil {
		phase = orchestrator.DeriveLifecyclePhaseFromDetail(det)
	}
	writeJSON(w, http.StatusOK, AgentLogsResponse{
		AgentID:          agt.ID,
		Name:             agt.Name,
		State:            agt.State,
		LifecyclePhase:   phase,
		Harness:          agt.Harness,
		ActiveSessionID:  agt.ActiveSessionID,
		StreamEpoch:      streamEpoch,
		LastStreamSeq:    lastStreamSeq,
		Tasks:            tasks,
		Events:           events,
		Notices:          notices,
		Messages:         msgs,
		TrajectoryEvents: traj,
	})
}

var sseWriteTimeout = 15 * time.Second

func formatSSECursorID(epoch string, seq int64) string {
	if seq <= 0 {
		return ""
	}
	if strings.TrimSpace(epoch) != "" {
		return fmt.Sprintf("%s:%d", strings.TrimSpace(epoch), seq)
	}
	return strconv.FormatInt(seq, 10)
}

func parseSSECursorString(raw string) (epoch string, seq int64) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", 0
	}
	if ep, numStr, ok := strings.Cut(s, ":"); ok {
		if n, err := strconv.ParseInt(strings.TrimSpace(numStr), 10, 64); err == nil && n >= 0 {
			return strings.TrimSpace(ep), n
		}
		return strings.TrimSpace(ep), 0
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil && n > 0 {
		return "", n
	}
	return "", 0
}

func parseAgentSSECursor(r *http.Request) (epoch string, afterSeq int64) {
	q := r.URL.Query()
	epoch = strings.TrimSpace(q.Get("epoch"))
	if rawAfter := strings.TrimSpace(q.Get("after_seq")); rawAfter != "" {
		ep, seq := parseSSECursorString(rawAfter)
		if epoch == "" && ep != "" {
			epoch = ep
		}
		afterSeq = seq
		return epoch, afterSeq
	}
	if rawID := strings.TrimSpace(r.Header.Get("Last-Event-ID")); rawID != "" {
		ep, seq := parseSSECursorString(rawID)
		if epoch == "" && ep != "" {
			epoch = ep
		}
		afterSeq = seq
	}
	return epoch, afterSeq
}

func (s *Server) handleAgentEventsSSE(w http.ResponseWriter, r *http.Request) {
	if s.orch == nil {
		writeErr(w, http.StatusServiceUnavailable, fmt.Errorf("orchestrator is not configured"))
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	id, ok := s.resolveAgentID(w, r, r.PathValue("id"), false, authz.VerbRead)
	if !ok {
		return
	}
	detail, err := s.mgr.GetAgentDetail(id)
	if err != nil {
		writeStoreErr(w, err)
		return
	}

	reqEpoch, afterSeq := parseAgentSSECursor(r)
	ch, unsub := s.orch.SubscribeAgentEventsWithCursor(id, reqEpoch, afterSeq, 0)
	defer unsub()

	rc := http.NewResponseController(w)
	writeWithDeadline := func(payload string) error {
		if sseWriteTimeout > 0 {
			_ = rc.SetWriteDeadline(time.Now().Add(sseWriteTimeout))
		}
		if _, werr := io.WriteString(w, payload); werr != nil {
			return werr
		}
		flusher.Flush()
		return nil
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)

	// M3: Send the initial lifecycle snapshot WITHOUT an id: line and with seq=0 so clients
	// NEVER advance their replay cursor ahead of buffered replay events.
	initPhase := s.orch.CurrentLifecyclePhase(id)
	agentState := detail.Agent.State
	isRetired := initPhase == orchestrator.PhaseRetired || agentState == store.AgentStateRetired || s.orch.IsAgentEventDeleted(id)
	if isRetired {
		initPhase = orchestrator.PhaseRetired
		agentState = store.AgentStateRetired
	}
	envState := ""
	snapID := ""
	if detail.Environment != nil {
		envState = detail.Environment.State
		snapID = detail.Environment.LastSnapshotID
	}
	initEv := redactAgentStreamEvent(orchestrator.AgentStreamEvent{
		Epoch:      s.orch.StreamEpoch(),
		Seq:        0,
		Type:       orchestrator.StreamEventLifecycle,
		AgentID:    id,
		SessionID:  detail.Agent.ActiveSessionID,
		TurnSeq:    s.orch.CurrentTurnSeq(id),
		Phase:      initPhase,
		AgentState: agentState,
		EnvState:   envState,
		SnapshotID: snapID,
		Timestamp:  time.Now().UTC().Format(time.RFC3339Nano),
	})
	var initFrame strings.Builder
	fmt.Fprintf(&initFrame, ": connected to %s\n\n", id)
	if b, merr := json.Marshal(initEv); merr == nil {
		fmt.Fprintf(&initFrame, "event: agent\ndata: %s\n\n", string(b))
	}
	if err := writeWithDeadline(initFrame.String()); err != nil {
		return
	}
	if isRetired {
		// Agent is already retired/deleted: terminal phase=retired lifecycle frame has been
		// delivered so close the SSE response cleanly (clients close EventSource without retrying).
		return
	}

	// Events arriving from the orchestrator event hub are already redacted once at publish
	// time and assigned unique monotonic seqs, so every SSE frame always carries its id: cursor.
	emitEvent := func(outEv orchestrator.AgentStreamEvent) error {
		b, merr := json.Marshal(outEv)
		if merr != nil {
			return nil
		}
		var frame string
		if curID := formatSSECursorID(outEv.Epoch, outEv.Seq); curID != "" {
			frame = fmt.Sprintf("id: %s\nevent: agent\ndata: %s\n\n", curID, string(b))
		} else {
			frame = fmt.Sprintf("event: agent\ndata: %s\n\n", string(b))
		}
		return writeWithDeadline(frame)
	}

	keepalive := time.NewTicker(20 * time.Second)
	defer keepalive.Stop()
	sentRetired := false

	for {
		select {
		case <-r.Context().Done():
			return
		case <-keepalive.C:
			if werr := writeWithDeadline(": keepalive\n\n"); werr != nil {
				return
			}
		case ev, open := <-ch:
			if !open {
				if !sentRetired && (s.orch.CurrentLifecyclePhase(id) == orchestrator.PhaseRetired || s.orch.IsAgentEventDeleted(id)) {
					_ = emitEvent(redactAgentStreamEvent(orchestrator.AgentStreamEvent{
						Epoch:      s.orch.StreamEpoch(),
						Seq:        0,
						Type:       orchestrator.StreamEventLifecycle,
						AgentID:    id,
						SessionID:  detail.Agent.ActiveSessionID,
						Phase:      orchestrator.PhaseRetired,
						AgentState: store.AgentStateRetired,
						EnvState:   "retired",
						Timestamp:  time.Now().UTC().Format(time.RFC3339Nano),
					}))
				}
				return
			}
			if ev.Type == orchestrator.StreamEventLifecycle && ev.Phase == orchestrator.PhaseRetired {
				sentRetired = true
			}
			if werr := emitEvent(ev); werr != nil {
				return
			}
		}
	}
}

func (s *Server) handleAgentPrewarm(w http.ResponseWriter, r *http.Request) {
	if s.orch == nil {
		writeErr(w, http.StatusServiceUnavailable, fmt.Errorf("orchestrator is not configured"))
		return
	}
	id, ok := s.resolveAgentID(w, r, r.PathValue("id"), false, authz.VerbWrite)
	if !ok {
		return
	}
	res, err := s.orch.PrewarmRemoteAgent(r.Context(), id)
	if err != nil {
		writeOrchestratorErr(w, err)
		return
	}
	code := http.StatusAccepted
	if res.Status == "ready" || res.Status == "active" {
		code = http.StatusOK
	}
	writeJSON(w, code, res)
}

func (s *Server) handleAgentKeepAlive(w http.ResponseWriter, r *http.Request) {
	if s.orch == nil {
		writeErr(w, http.StatusServiceUnavailable, fmt.Errorf("orchestrator is not configured"))
		return
	}
	id, ok := s.resolveAgentID(w, r, r.PathValue("id"), false, authz.VerbWrite)
	if !ok {
		return
	}
	var req KeepAliveRequest
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
	}
	lease, err := s.orch.AcquireOrRenewKeepAlive(id, req.LeaseID, req.Owner, req.TTLSeconds)
	if err != nil {
		writeOrchestratorErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, lease)
}

func (s *Server) handleAgentKeepAliveRelease(w http.ResponseWriter, r *http.Request) {
	if s.orch == nil {
		writeErr(w, http.StatusServiceUnavailable, fmt.Errorf("orchestrator is not configured"))
		return
	}
	id, ok := s.resolveAgentID(w, r, r.PathValue("id"), false, authz.VerbWrite)
	if !ok {
		return
	}
	var req KeepAliveRequest
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
	}
	leaseID := strings.TrimSpace(req.LeaseID)
	if leaseID == "" {
		leaseID = strings.TrimSpace(r.URL.Query().Get("lease_id"))
	}
	if leaseID == "" {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("lease_id is required"))
		return
	}
	released := s.orch.ReleaseKeepAlive(id, leaseID)
	writeJSON(w, http.StatusOK, map[string]any{
		"agent_id": id,
		"lease_id": leaseID,
		"released": released,
	})
}

func (s *Server) handleAgentInterrupt(w http.ResponseWriter, r *http.Request) {
	if s.orch == nil {
		writeErr(w, http.StatusServiceUnavailable, fmt.Errorf("orchestrator is not configured"))
		return
	}
	id, ok := s.resolveAgentID(w, r, r.PathValue("id"), true, authz.VerbWrite)
	if !ok {
		return
	}
	var req InterruptAgentRequest
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
	}
	if req.ExpectedTurn < 0 {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("expected_turn must be >= 0"))
		return
	}
	if err := s.orch.Interrupt(r.Context(), id, req.ExpectedTurn); err != nil {
		writeOrchestratorErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "interrupted", "agent_id": id})
}

func (s *Server) handleAgentTerminate(w http.ResponseWriter, r *http.Request) {
	if s.orch == nil {
		writeErr(w, http.StatusServiceUnavailable, fmt.Errorf("orchestrator is not configured"))
		return
	}
	id, ok := s.resolveAgentID(w, r, r.PathValue("id"), true, authz.VerbWrite)
	if !ok {
		return
	}
	if err := s.orch.Terminate(r.Context(), id); err != nil {
		writeOrchestratorErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "terminated", "agent_id": id})
}

func (s *Server) handleCancelTask(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if t, gerr := s.mgr.DaemonStore().GetTask(id); gerr == nil {
		if agt, aerr := s.mgr.DaemonStore().GetAgent(t.AgentID); aerr == nil {
			if cerr := authz.Can(s.principalFromRequest(r), authz.VerbWrite, agentAuthzObject(agt)); cerr != nil {
				writeErr(w, http.StatusForbidden, cerr)
				return
			}
		}
	}
	var task store.Task
	var err error
	if s.orch != nil {
		task, err = s.orch.CancelTask(r.Context(), id)
	} else {
		task, err = s.mgr.DaemonStore().CancelTask(id, time.Now().UTC())
	}
	if err != nil {
		writeOrchestratorErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, task)
}

func (s *Server) handleListApprovals(w http.ResponseWriter, r *http.Request) {
	p := s.principalFromRequest(r)
	q := r.URL.Query()
	openOnly := !(q.Get("all") == "1" || q.Get("all") == "true")
	limit := 100
	if raw := q.Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = n
		}
	}
	list, err := s.mgr.DaemonStore().ListApprovals(q.Get("agent_id"), openOnly, limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	visible := make([]store.Approval, 0, len(list))
	for _, app := range list {
		vis := authz.VisibilityPrivate
		if agt, aerr := s.mgr.DaemonStore().GetAgent(app.AgentID); aerr == nil {
			vis = agt.Visibility
		}
		if authz.Can(p, authz.VerbRead, authz.Object{
			Kind:           "approval",
			ID:             app.Nonce,
			OwnerPrincipal: app.OwnerPrincipal,
			Visibility:     vis,
		}) == nil {
			visible = append(visible, app)
		}
	}
	peer := peerInfoForRequest(r)
	if p.IsAgent() || unixPeerCredUnavailable(peer) {
		for i := range visible {
			visible[i].Nonce = ""
			visible[i].AdapterRequestID = ""
		}
	}
	writeJSON(w, http.StatusOK, visible)
}

func (s *Server) handleResolveApproval(w http.ResponseWriter, r *http.Request) {
	meta, peer := deriveApproverMeta(r)
	if unixPeerCredUnavailable(peer) {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error": "peercred_unavailable: unix socket approvals require OS SO_PEERCRED (use TCP with Authorization: Bearer on non-Linux hosts)",
			"code":  "peercred_unavailable",
		})
		return
	}
	p := s.principalFromRequest(r)
	if p.IsAgent() {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error":    "approver_is_agent",
			"code":     "approver_is_agent",
			"agent_id": p.ID,
			"reason":   p.Reason,
		})
		return
	}
	meta.ApproverPrincipal = p.String()
	var req ResolveApprovalRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	text := req.Text
	if strings.TrimSpace(text) == "" {
		text = req.ReplyText
	}
	nonce := r.PathValue("nonce")
	var app store.Approval
	var err error
	if s.orch != nil {
		app, err = s.orch.ResolveApprovalWithMeta(r.Context(), nonce, req.Decision, meta, text)
	} else {
		now := time.Now().UTC()
		app, err = s.mgr.DaemonStore().ResolveApprovalWithMeta(nonce, req.Decision, meta, now)
		if err == nil {
			body := fmt.Sprintf("[APPROVAL RESOLVED: %s | decision=%s | nonce=%s]", app.Kind, app.Decision, app.Nonce)
			if strings.TrimSpace(text) != "" {
				body += " " + strings.TrimSpace(text)
			}
			_, _ = s.mgr.DaemonStore().EnqueueInboxAndScheduleWake(store.EnqueueInboxReq{
				AgentID: app.AgentID, SenderID: app.ApproverID, SenderPrincipal: app.ApproverPrincipal, Mode: "follow_up", Urgency: "immediate",
				IdempotencyKey: "approval:" + app.Nonce, Body: body,
			}, now)
		}
	}
	if err != nil {
		writeOrchestratorErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, app)
}

func (s *Server) handleRetireAgent(w http.ResponseWriter, r *http.Request) {
	id, ok := s.resolveAgentID(w, r, r.PathValue("id"), true, authz.VerbWrite)
	if !ok {
		return
	}
	var req RetireAgentRequest
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
	}
	var (
		agt store.Agent
		err error
	)
	if s.orch != nil {
		agt, err = s.orch.RetireAgentWithOptions(r.Context(), id, req.ChildPolicy, orchestrator.RetireOptions{
			DiscardUnsnapshotted: req.DiscardUnsnapshotted,
		}, func(policy store.RetireChildPolicy) (store.Agent, error) {
			return s.mgr.RetireAgent(id, policy)
		})
		if err != nil {
			writeOrchestratorErr(w, err)
			return
		}
	} else {
		agt, err = s.mgr.RetireAgent(id, req.ChildPolicy)
		if err != nil {
			writeStoreErr(w, err)
			return
		}
	}
	writeJSON(w, http.StatusOK, agt)
}

func (s *Server) handleDiffAgentWorkspace(w http.ResponseWriter, r *http.Request) {
	if s.orch == nil {
		writeErr(w, http.StatusServiceUnavailable, fmt.Errorf("orchestrator is not configured"))
		return
	}
	id, ok := s.resolveAgentID(w, r, r.PathValue("id"), false, authz.VerbRead)
	if !ok {
		return
	}
	q := r.URL.Query()
	rawPatch := strings.ToLower(strings.TrimSpace(q.Get("patch")))
	includePatch := rawPatch == "1" || rawPatch == "true" || rawPatch == "yes"
	maxPatchBytes := 0
	if rawMax := strings.TrimSpace(q.Get("max_patch_bytes")); rawMax != "" {
		if n, err := strconv.Atoi(rawMax); err == nil && n > 0 {
			if n > workspace.DefaultMaxPatchBytes {
				n = workspace.DefaultMaxPatchBytes
			}
			maxPatchBytes = n
		}
	}
	rep, err := s.orch.DiffAgentWorkspaceWithOptions(r.Context(), id, orchestrator.DiffWorkspaceOptions{
		IncludePatch:  includePatch,
		MaxPatchBytes: maxPatchBytes,
	})
	if err != nil {
		if errors.Is(err, workspace.ErrSnapshotNotFound) || errors.Is(err, workspace.ErrWorkspaceNotFound) {
			writeErr(w, http.StatusNotFound, err)
			return
		}
		writeOrchestratorErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func sanitizeBundleAgentComponent(s string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(s) {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	out := strings.TrimLeft(b.String(), ".")
	if out == "" {
		return "agent"
	}
	return out
}

func pathWithinDir(candidate, dir string) bool {
	rel, err := filepath.Rel(filepath.Clean(dir), filepath.Clean(candidate))
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

// resolveConfinedBundlePath confines promote format=bundle output strictly inside
// <dataDir>/exports:
//   - empty requested path -> auto-generated unique file under <exportsDir>
//   - bare filename (no separators, no '..', no leading '.') -> <exportsDir>/<name>
//   - absolute path -> cleaned and symlink-checked parent must stay strictly inside <exportsDir>
func resolveConfinedBundlePath(dataDir, agentID, requested string) (string, error) {
	if strings.TrimSpace(dataDir) == "" {
		return "", fmt.Errorf("bundle export directory is not configured")
	}
	exportsDir := filepath.Join(strings.TrimSpace(dataDir), "exports")
	if err := os.MkdirAll(exportsDir, 0o700); err != nil {
		return "", fmt.Errorf("prepare exports dir: %w", err)
	}
	absExports, err := filepath.Abs(exportsDir)
	if err != nil {
		return "", fmt.Errorf("resolve exports dir: %w", err)
	}
	canonExports := filepath.Clean(absExports)
	if resolved, rerr := filepath.EvalSymlinks(canonExports); rerr == nil {
		canonExports = filepath.Clean(resolved)
	}

	raw := strings.TrimSpace(requested)
	if strings.ContainsRune(raw, 0) {
		return "", fmt.Errorf("bundle_path must not contain NUL bytes")
	}

	var dest string
	if raw == "" {
		safeAgent := sanitizeBundleAgentComponent(agentID)
		suffix := strings.ReplaceAll(uuid.NewString(), "-", "")[:8]
		dest = filepath.Join(canonExports, fmt.Sprintf("%s-%s.bundle", safeAgent, suffix))
	} else if !filepath.IsAbs(raw) {
		if strings.ContainsAny(raw, "/\\") {
			return "", fmt.Errorf("relative bundle_path %q must be a bare filename inside %s", raw, canonExports)
		}
		if raw == "." || raw == ".." || strings.HasPrefix(raw, ".") {
			return "", fmt.Errorf("bundle_path %q must not be '.'/'..' or start with '.'", raw)
		}
		dest = filepath.Join(canonExports, raw)
	} else {
		// Reject any explicit '..' traversal segment before cleaning.
		for _, seg := range strings.FieldsFunc(raw, func(r rune) bool { return r == '/' || r == '\\' }) {
			if seg == ".." {
				return "", fmt.Errorf("bundle_path %q must not contain '..' traversal", raw)
			}
		}
		cleaned := filepath.Clean(raw)
		if cleaned == canonExports || cleaned == filepath.Clean(absExports) {
			return "", fmt.Errorf("bundle_path %q must name a file inside %s", raw, canonExports)
		}
		base := filepath.Base(cleaned)
		if base == "" || base == "." || base == ".." || strings.HasPrefix(base, ".") {
			return "", fmt.Errorf("invalid bundle filename %q", base)
		}

		// Verify the deepest existing parent resolves strictly inside canonExports,
		// and rebuild dest under canonExports so symlinked parents cannot escape.
		parent := filepath.Dir(cleaned)
		relTail := []string{base}
		cur := parent
		var resolvedAncestor string
		for {
			if resolved, rerr := filepath.EvalSymlinks(cur); rerr == nil {
				resolvedAncestor = filepath.Clean(resolved)
				break
			}
			nextParent := filepath.Dir(cur)
			if nextParent == cur {
				return "", fmt.Errorf("bundle_path %q resolves outside %s", raw, canonExports)
			}
			relTail = append([]string{filepath.Base(cur)}, relTail...)
			cur = nextParent
		}
		if !pathWithinDir(resolvedAncestor, canonExports) {
			return "", fmt.Errorf("bundle_path %q must reside within %s", raw, canonExports)
		}
		parts := append([]string{resolvedAncestor}, relTail...)
		dest = filepath.Clean(filepath.Join(parts...))
		if !pathWithinDir(dest, canonExports) || dest == canonExports {
			return "", fmt.Errorf("bundle_path %q must reside within %s", raw, canonExports)
		}
	}

	// Refuse symlink or directory at target path; regular existing files are left
	// for ExportGit's O_EXCL open to reject with ErrBundleExists (409 Conflict).
	if info, lerr := os.Lstat(dest); lerr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("bundle_path %q must not be a symlink", raw)
		}
		if info.IsDir() {
			return "", fmt.Errorf("bundle_path %q is a directory", raw)
		}
	} else if !os.IsNotExist(lerr) {
		return "", fmt.Errorf("inspect bundle_path %q: %w", dest, lerr)
	}
	return dest, nil
}

func (s *Server) handlePromoteAgentWorkspace(w http.ResponseWriter, r *http.Request) {
	if s.orch == nil {
		writeErr(w, http.StatusServiceUnavailable, fmt.Errorf("orchestrator is not configured"))
		return
	}
	agentID, ok := s.resolveAgentID(w, r, r.PathValue("id"), true, authz.VerbWrite)
	if !ok {
		return
	}
	var req PromoteAgentRequest
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
	}
	targetRef := strings.TrimSpace(req.TargetRef)
	if targetRef == "" {
		targetRef = strings.TrimSpace(req.Branch)
	}
	bundlePath := ""
	if req.Format == workspace.ExportFormatBundle {
		confined, berr := resolveConfinedBundlePath(s.mgr.DataDir(), agentID, req.BundlePath)
		if berr != nil {
			writeErr(w, http.StatusBadRequest, berr)
			return
		}
		bundlePath = confined
	}
	res, err := s.orch.PromoteAgentWorkspace(r.Context(), agentID, orchestrator.PromoteWorkspaceReq{
		TargetRef:          targetRef,
		Format:             req.Format,
		BundlePath:         bundlePath,
		CommitMessage:      req.CommitMessage,
		AuthorName:         req.AuthorName,
		AuthorEmail:        req.AuthorEmail,
		AllowHarnessConfig: req.AllowHarnessConfig,
	})
	if err != nil {
		if errors.Is(err, workspace.ErrPromotionRejected) {
			diffCopy := res.Diff
			writeJSON(w, http.StatusConflict, PromoteErrorResponse{
				Error:      err.Error(),
				Code:       "promotion_rejected",
				Blocked:    true,
				Violations: res.Diff.Violations,
				Diff:       &diffCopy,
			})
			return
		}
		writeOrchestratorErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleAcquireAgentHold(w http.ResponseWriter, r *http.Request) {
	if s.orch == nil {
		writeErr(w, http.StatusServiceUnavailable, fmt.Errorf("orchestrator is not configured"))
		return
	}
	id, ok := s.resolveAgentID(w, r, r.PathValue("id"), true, authz.VerbWrite)
	if !ok {
		return
	}
	var req orchestrator.AcquireHoldRequest
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
	}
	req.AgentID = id
	ctx := r.Context()
	if _, ok := authz.PrincipalFromContext(ctx); !ok {
		ctx = authz.WithPrincipal(ctx, s.principalFromRequest(r))
	}
	res, err := s.orch.AcquireAgentHold(ctx, req)
	if err != nil {
		writeOrchestratorErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleHeartbeatAgentHold(w http.ResponseWriter, r *http.Request) {
	if s.orch == nil {
		writeErr(w, http.StatusServiceUnavailable, fmt.Errorf("orchestrator is not configured"))
		return
	}
	id, ok := s.resolveAgentID(w, r, r.PathValue("id"), true, authz.VerbWrite)
	if !ok {
		return
	}
	var req HeartbeatAgentHoldRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	res, err := s.orch.HeartbeatAgentHold(r.Context(), id, req.HoldID, req.ChildPID, req.ChildStartTime)
	if err != nil {
		writeOrchestratorErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleReleaseAgentHold(w http.ResponseWriter, r *http.Request) {
	if s.orch == nil {
		writeErr(w, http.StatusServiceUnavailable, fmt.Errorf("orchestrator is not configured"))
		return
	}
	id, ok := s.resolveAgentID(w, r, r.PathValue("id"), true, authz.VerbWrite)
	if !ok {
		return
	}
	var req ReleaseAgentHoldRequest
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
	}
	holdID := strings.TrimSpace(req.HoldID)
	if holdID == "" {
		holdID = strings.TrimSpace(r.URL.Query().Get("hold_id"))
	}
	force := req.Force
	if !force {
		rawForce := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("force")))
		force = rawForce == "1" || rawForce == "true"
	}
	res, err := s.orch.ReleaseAgentHold(r.Context(), id, holdID, force)
	if err != nil {
		writeOrchestratorErr(w, err)
		return
	}
	res.HoldID = ""
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleListAgents(w http.ResponseWriter, r *http.Request) {
	p := s.principalFromRequest(r)
	q := r.URL.Query()
	includeRetired := q.Get("include_retired") == "1" || q.Get("include_retired") == "true" || q.Get("all") == "1"
	wantDetails := q.Get("details") == "1" || q.Get("details") == "true"
	rawAgents, err := s.mgr.ListAgents(store.AgentFilter{
		State:          q.Get("state"),
		Tag:            q.Get("tag"),
		Origin:         q.Get("origin"),
		Harness:        q.Get("harness"),
		IncludeRetired: includeRetired,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	agents := make([]store.Agent, 0, len(rawAgents))
	for _, a := range rawAgents {
		if authz.Can(p, authz.VerbRead, agentAuthzObject(a)) == nil {
			agents = append(agents, a)
		}
	}
	if wantDetails {
		details := make([]store.AgentDetail, 0, len(agents))
		for _, a := range agents {
			if det, derr := s.mgr.GetAgentDetail(a.ID); derr == nil {
				if s.orch != nil {
					det.CurrentTurnSeq = s.orch.CurrentTurnSeq(det.Agent.ID)
					if det.Agent.Blocked && det.Agent.BlockedKind == "launch_failed" &&
						det.Agent.State != store.AgentStateRetired && det.Agent.State != store.AgentStateHeld {
						det.AutoRetry = s.orch.AgentAutoRetryStatus(det.Agent.ID)
					}
				}
				details = append(details, redactAgentDetailForAPI(det))
			} else {
				details = append(details, redactAgentDetailForAPI(store.AgentDetail{Agent: a}))
			}
		}
		writeJSON(w, http.StatusOK, details)
		return
	}
	ds := s.mgr.DaemonStore()
	for i := range agents {
		agents[i].BlockedPayloadJSON = redactPayloadJSON(agents[i].BlockedPayloadJSON)
		if ds != nil {
			if env, eerr := ds.GetAgentEnvironment(agents[i].ID); eerr == nil {
				projected := redactEnvironmentForAPI(env)
				agents[i].Environment = &projected
			}
		}
	}
	writeJSON(w, http.StatusOK, agents)
}

func redactSubmissionsForAPI(subs []store.Submission) []store.Submission {
	if len(subs) == 0 {
		return subs
	}
	out := make([]store.Submission, len(subs))
	for i, sub := range subs {
		sub.Content = scrubLogSecrets(sub.Content)
		sub.ResponseSummary = scrubLogSecrets(sub.ResponseSummary)
		out[i] = sub
	}
	return out
}

func redactMessagePartForAPI(p store.MessagePart) store.MessagePart {
	p.Text = scrubLogSecrets(p.Text)
	if p.FunctionCall != nil {
		fc := *p.FunctionCall
		if len(fc.Args) > 0 {
			fc.Args = json.RawMessage(redactPayloadJSON(string(fc.Args)))
		}
		p.FunctionCall = &fc
	}
	if p.FunctionResponse != nil {
		fr := *p.FunctionResponse
		if fr.Response != nil {
			if m, ok := redactLogValue(fr.Response).(map[string]any); ok {
				fr.Response = m
			}
		}
		p.FunctionResponse = &fr
	}
	return p
}

func redactInspectResponseForAPI(resp InspectResponse) InspectResponse {
	if len(resp.Messages) > 0 {
		msgs := make([]store.Message, len(resp.Messages))
		for i, m := range resp.Messages {
			if len(m.Parts) > 0 {
				parts := make([]store.MessagePart, len(m.Parts))
				for j, p := range m.Parts {
					parts[j] = redactMessagePartForAPI(p)
				}
				m.Parts = parts
			}
			msgs[i] = m
		}
		resp.Messages = msgs
	}
	if len(resp.ActiveSteps) > 0 {
		steps := make([]store.ActiveToolStep, len(resp.ActiveSteps))
		for i, st := range resp.ActiveSteps {
			st.ArgsJSON = redactPayloadJSON(st.ArgsJSON)
			st.OutputText = scrubLogSecrets(st.OutputText)
			steps[i] = st
		}
		resp.ActiveSteps = steps
	}
	if len(resp.FailedRuns) > 0 {
		fr := make(map[string]string, len(resp.FailedRuns))
		for k, v := range resp.FailedRuns {
			fr[k] = scrubLogSecrets(v)
		}
		resp.FailedRuns = fr
	}
	resp.Inbox.Queued = redactSubmissionsForAPI(resp.Inbox.Queued)
	resp.Inbox.AnsweredRequests = redactSubmissionsForAPI(resp.Inbox.AnsweredRequests)
	resp.Inbox.DeliveredMessages = redactSubmissionsForAPI(resp.Inbox.DeliveredMessages)
	resp.Pending = resp.Inbox.Queued
	return resp
}

func redactEngineEventForAPI(ev engine.Event) engine.Event {
	ev.Text = scrubLogSecrets(ev.Text)
	if ev.ToolArgs != "" {
		ev.ToolArgs = redactPayloadJSON(ev.ToolArgs)
	}
	ev.Source = scrubLogSecrets(ev.Source)
	return ev
}

func redactAgentTreeForAPI(node *store.AgentTreeNode) *store.AgentTreeNode {
	if node == nil {
		return nil
	}
	cp := *node
	cp.Agent.BlockedPayloadJSON = redactPayloadJSON(cp.Agent.BlockedPayloadJSON)
	if len(node.Children) > 0 {
		cp.Children = make([]*store.AgentTreeNode, len(node.Children))
		for i, ch := range node.Children {
			cp.Children[i] = redactAgentTreeForAPI(ch)
		}
	}
	return &cp
}

func redactResolvedRefForAPI(res store.ResolvedRef) store.ResolvedRef {
	if res.Agent != nil {
		a := *res.Agent
		a.BlockedPayloadJSON = redactPayloadJSON(a.BlockedPayloadJSON)
		res.Agent = &a
	}
	return res
}

func redactEnvironmentForAPI(env store.Environment) store.Environment {
	env.LastError = scrubLogSecrets(env.LastError)
	env.WorkLostSummary = scrubLogSecrets(env.WorkLostSummary)
	env.Demotion = env.ActiveDemotion()
	if env.Demotion != nil {
		env.Demotion.Reason = scrubLogSecrets(env.Demotion.Reason)
	} else {
		env.DemotionState = ""
		env.DemotionTargetTier = ""
		env.DemotionStartedAt = ""
		env.DemotionGenerationID = ""
		env.DemotionInProgressReason = ""
	}
	return env
}

func redactAgentDetailForAPI(d store.AgentDetail) store.AgentDetail {
	d.Agent.BlockedPayloadJSON = redactPayloadJSON(d.Agent.BlockedPayloadJSON)
	d.Agent.Environment = nil
	d.WorkLostSummary = scrubLogSecrets(d.WorkLostSummary)
	if d.Hold != nil {
		h := *d.Hold
		h.HoldID = ""
		d.Hold = &h
	}
	if d.Environment != nil {
		env := redactEnvironmentForAPI(*d.Environment)
		d.Environment = &env
	}
	if len(d.Tasks) > 0 {
		scrubbed := make([]store.Task, len(d.Tasks))
		for i, tk := range d.Tasks {
			tk.Prompt = scrubLogSecrets(tk.Prompt)
			tk.Report = scrubLogSecrets(tk.Report)
			scrubbed[i] = tk
		}
		d.Tasks = scrubbed
	}
	return d
}

func (s *Server) handleGetAgent(w http.ResponseWriter, r *http.Request) {
	id, ok := s.resolveAgentID(w, r, r.PathValue("id"), false, authz.VerbRead)
	if !ok {
		return
	}
	detail, err := s.mgr.GetAgentDetail(id)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	if s.orch != nil {
		detail.CurrentTurnSeq = s.orch.CurrentTurnSeq(detail.Agent.ID)
		if detail.Agent.Blocked && detail.Agent.BlockedKind == "launch_failed" &&
			detail.Agent.State != store.AgentStateRetired && detail.Agent.State != store.AgentStateHeld {
			detail.AutoRetry = s.orch.AgentAutoRetryStatus(detail.Agent.ID)
		}
		if detail.Environment != nil && detail.Environment.State == "degraded" {
			if dsAt := s.orch.RemoteSnapshotDegradedSince(detail.Agent.ID); !dsAt.IsZero() {
				detail.Environment.DegradedSince = dsAt.UTC().Format(time.RFC3339Nano)
			} else if detail.Environment.DegradedSince == "" {
				detail.Environment.DegradedSince = detail.Environment.UpdatedAt
			}
		}
	}
	writeJSON(w, http.StatusOK, redactAgentDetailForAPI(detail))
}

func (s *Server) handleGetAgentTree(w http.ResponseWriter, r *http.Request) {
	id, ok := s.resolveAgentID(w, r, r.PathValue("id"), false, authz.VerbRead)
	if !ok {
		return
	}
	depth := 10
	if raw := r.URL.Query().Get("depth"); raw != "" {
		if d, err := strconv.Atoi(raw); err == nil && d > 0 {
			depth = d
		}
	}
	tree, err := s.mgr.GetAgentTree(id, depth)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, redactAgentTreeForAPI(tree))
}

func (s *Server) handleListTasks(w http.ResponseWriter, r *http.Request) {
	p := s.principalFromRequest(r)
	q := r.URL.Query()
	limit := 100
	if raw := q.Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = n
		}
	}
	rawTasks, err := s.mgr.ListTasks(store.TaskFilter{
		AgentID: q.Get("agent_id"),
		Status:  q.Get("status"),
		Limit:   limit,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	tasks := make([]store.Task, 0, len(rawTasks))
	for _, tk := range rawTasks {
		if !s.canReadAgentID(p, tk.AgentID) {
			continue
		}
		tk.Prompt = scrubLogSecrets(tk.Prompt)
		tk.Report = scrubLogSecrets(tk.Report)
		tasks = append(tasks, tk)
	}
	writeJSON(w, http.StatusOK, tasks)
}

func (s *Server) handleResolveRef(w http.ResponseWriter, r *http.Request) {
	p := s.principalFromRequest(r)
	ref := r.PathValue("ref")
	res, err := s.mgr.ResolveRef(ref)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	switch res.Kind {
	case "agent":
		if res.Agent != nil {
			if cerr := authz.Can(p, authz.VerbRead, agentAuthzObject(*res.Agent)); cerr != nil {
				writeErr(w, http.StatusForbidden, cerr)
				return
			}
		}
	case "session":
		if res.Session != nil {
			if cerr := authz.Can(p, authz.VerbRead, sessionAuthzObject(*res.Session)); cerr != nil {
				writeErr(w, http.StatusForbidden, cerr)
				return
			}
		}
	case "task":
		if res.Task != nil && !s.canReadAgentID(p, res.Task.AgentID) {
			writeErr(w, http.StatusForbidden, fmt.Errorf("%w: principal %s cannot read task %q", authz.ErrForbidden, p.String(), res.Task.ID))
			return
		}
	case "workspace":
		if res.Workspace != nil {
			if cerr := authz.Can(p, authz.VerbRead, authz.Object{
				Kind:           "workspace",
				ID:             res.Workspace.ID,
				OwnerPrincipal: res.Workspace.OwnerPrincipal,
				Visibility:     authz.VisibilityPrivate,
			}); cerr != nil {
				writeErr(w, http.StatusForbidden, cerr)
				return
			}
		}
	case "link":
		if res.Agent != nil {
			if cerr := authz.Can(p, authz.VerbRead, agentAuthzObject(*res.Agent)); cerr != nil {
				writeErr(w, http.StatusForbidden, cerr)
				return
			}
		}
		if len(res.Matches) > 0 {
			filtered := make([]store.ExternalLinkMatch, 0, len(res.Matches))
			for _, m := range res.Matches {
				if m.Agent != nil && authz.Can(p, authz.VerbRead, agentAuthzObject(*m.Agent)) != nil {
					continue
				}
				filtered = append(filtered, m)
			}
			if len(filtered) == 0 {
				writeErr(w, http.StatusForbidden, fmt.Errorf("%w: principal %s cannot read link %q", authz.ErrForbidden, p.String(), ref))
				return
			}
			res.Matches = filtered
		}
	}
	if len(res.Agents) > 0 {
		filtered := make([]store.AgentSummary, 0, len(res.Agents))
		for _, a := range res.Agents {
			if s.canReadAgentID(p, a.ID) {
				filtered = append(filtered, a)
			}
		}
		res.Agents = filtered
	}
	writeJSON(w, http.StatusOK, redactResolvedRefForAPI(res))
}

func writeSpecErr(w http.ResponseWriter, err error) {
	writeSpecErrWithScrub(w, err, false)
}

func writeSpecErrWithScrub(w http.ResponseWriter, err error, scrub bool) {
	emit := writeErr
	if scrub {
		emit = writeErrScrubbed
	}
	switch {
	case errors.Is(err, spec.ErrNotFound), errors.Is(err, spec.ErrUnknownHarness):
		emit(w, http.StatusNotFound, err)
	case errors.Is(err, spec.ErrAmbiguousHash):
		emit(w, http.StatusConflict, err)
	case errors.Is(err, orchestrator.ErrRemoteModeBEgressProfileRequired),
		errors.Is(err, orchestrator.ErrUnpinnedHarnessInstall),
		errors.Is(err, orchestrator.ErrHarnessVersionMismatch):
		emit(w, http.StatusBadRequest, err)
	case errors.Is(err, spec.ErrDirtySpecRemote),
		errors.Is(err, spec.ErrOverrideRequiresIdle),
		errors.Is(err, spec.ErrOverrideWeakensPolicy),
		errors.Is(err, spec.ErrSecurityPolicyGap),
		errors.Is(err, spec.ErrInsufficientIsolation),
		errors.Is(err, spec.ErrHarnessNotAllowed),
		errors.Is(err, spec.ErrUnsupportedRemoteHarness),
		errors.Is(err, spec.ErrInvalidSpec),
		errors.Is(err, spec.ErrExtendsUnsupported):
		emit(w, http.StatusBadRequest, err)
	default:
		emit(w, http.StatusInternalServerError, err)
	}
}

func (s *Server) handleListSpecs(w http.ResponseWriter, r *http.Request) {
	specs, err := s.mgr.ListSpecs()
	if err != nil {
		writeSpecErr(w, err)
		return
	}
	if specs == nil {
		specs = []spec.IndexedSpec{}
	}
	writeJSON(w, http.StatusOK, specs)
}

func (s *Server) handleGetSpec(w http.ResponseWriter, r *http.Request) {
	ref := r.PathValue("ref")
	sp, err := s.mgr.GetSpec(ref)
	if err != nil {
		writeSpecErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, sp)
}

func (s *Server) handleCompileSpec(w http.ResponseWriter, r *http.Request) {
	var req spec.CompileRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	compiled, err := s.mgr.CompileSpec(req)
	if err != nil {
		writeSpecErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, compiled)
}

func (s *Server) handleAddAgentTag(w http.ResponseWriter, r *http.Request) {
	id, ok := s.resolveAgentID(w, r, r.PathValue("id"), false, authz.VerbWrite)
	if !ok {
		return
	}
	var req AddTagRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if err := s.mgr.AddAgentTag(id, req.Tag, req.ContextMD); err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleRemoveAgentTag(w http.ResponseWriter, r *http.Request) {
	id, ok := s.resolveAgentID(w, r, r.PathValue("id"), false, authz.VerbWrite)
	if !ok {
		return
	}
	if err := s.mgr.RemoveAgentTag(id, r.PathValue("tag")); err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleAddExternalLink(w http.ResponseWriter, r *http.Request) {
	id, ok := s.resolveAgentID(w, r, r.PathValue("id"), false, authz.VerbWrite)
	if !ok {
		return
	}
	var req store.ExternalLink
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	req.AgentID = id
	created, err := s.mgr.AddExternalLink(req)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleRemoveExternalLink(w http.ResponseWriter, r *http.Request) {
	id, ok := s.resolveAgentID(w, r, r.PathValue("id"), false, authz.VerbWrite)
	if !ok {
		return
	}
	if err := s.mgr.RemoveExternalLink(id, r.PathValue("linkID")); err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// --- Typed Go Client over api.sock or remote HTTP(S) ---

type Client struct {
	sockPath string
	base     string // "http://yoke.sock" for unix, else remote base URL
	token    string
	surface  string
	http     *http.Client
}

func NewClient(sockPath string) *Client {
	return &Client{
		sockPath: sockPath,
		base:     "http://yoke.sock",
		surface:  "cli",
		http: &http.Client{
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(ctx, "unix", sockPath)
				},
			},
		},
	}
}

func NewRemoteClient(baseURL, token string) *Client {
	return &Client{
		base:    strings.TrimRight(baseURL, "/"),
		token:   token,
		surface: "cli",
		http:    &http.Client{},
	}
}

func (c *Client) SetSurface(surface string) {
	c.surface = strings.ToLower(strings.TrimSpace(surface))
}

func (c *Client) Target() string {
	if c.sockPath != "" {
		return "unix:" + c.sockPath
	}
	return c.base
}

func (c *Client) newRequest(ctx context.Context, method, path string, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return nil, err
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	surface := c.surface
	if surface == "" {
		surface = "cli"
	}
	req.Header.Set(HeaderSurface, surface)
	if os.Getenv(agentproc.EnvAgentProcess) != "" || os.Getenv(agentproc.EnvAgentToken) != "" {
		req.Header.Set(HeaderAgentProcess, "1")
		if tok := os.Getenv(agentproc.EnvAgentToken); tok != "" {
			req.Header.Set(HeaderAgentToken, tok)
		}
	}
	return req, nil
}

func (c *Client) decodeAPIError(resp *http.Response) error {
	apiErr := &APIError{StatusCode: resp.StatusCode}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8*1024))
	trimmed := strings.TrimSpace(string(raw))
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, apiErr)
		if apiErr.Message == "" {
			apiErr.Message = trimmed
		}
	}
	if c.sockPath == "" && resp.StatusCode == http.StatusUnauthorized {
		hint := "configure a Bearer token via YOKE_AUTH_TOKEN, YOKE_AUTH_TOKEN_FILE, or auth_token in ~/.config/yoke/config.toml (or omit --server to use the local Unix socket)"
		if apiErr.Message == "" {
			apiErr.Message = fmt.Sprintf("authentication required for TCP server %s: %s", c.base, hint)
		} else if !strings.Contains(apiErr.Message, "YOKE_AUTH_TOKEN") {
			apiErr.Message = fmt.Sprintf("%s (%s)", apiErr.Message, hint)
		}
	}
	return apiErr
}

func (c *Client) doJSON(ctx context.Context, method, path string, reqBody any, respOut any) error {
	var body io.Reader
	if reqBody != nil {
		b, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := c.newRequest(ctx, method, path, body)
	if err != nil {
		return err
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("connect to %s: %w (is `yoke serve` running?)", c.Target(), err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return c.decodeAPIError(resp)
	}
	if respOut != nil {
		return json.NewDecoder(resp.Body).Decode(respOut)
	}
	return nil
}

func (c *Client) ListModels(ctx context.Context) ([]provider.ModelSpec, error) {
	var out []provider.ModelSpec
	err := c.doJSON(ctx, http.MethodGet, "/v1/models", nil, &out)
	return out, err
}

func (c *Client) ListTemplates(ctx context.Context) ([]templates.TemplateInfo, error) {
	var out []templates.TemplateInfo
	err := c.doJSON(ctx, http.MethodGet, "/v1/templates", nil, &out)
	return out, err
}

func (c *Client) ListProviders(ctx context.Context) ([]provider.ProviderStatus, error) {
	var out []provider.ProviderStatus
	err := c.doJSON(ctx, http.MethodGet, "/v1/providers", nil, &out)
	return out, err
}

func (c *Client) SaveProviderKeys(ctx context.Context, req SaveProviderKeysRequest) (SaveProviderKeysResponse, error) {
	var out SaveProviderKeysResponse
	err := c.doJSON(ctx, http.MethodPost, "/v1/providers/keys", req, &out)
	return out, err
}

func (c *Client) Status(ctx context.Context) (sessionmanager.ManagerStatus, error) {
	var st sessionmanager.ManagerStatus
	err := c.doJSON(ctx, http.MethodGet, "/v1/status", nil, &st)
	return st, err
}

func (c *Client) ListOrphanSandboxes(ctx context.Context) (orchestrator.OrphanScanReport, error) {
	var rep orchestrator.OrphanScanReport
	err := c.doJSON(ctx, http.MethodGet, "/v1/sandboxes/orphans", nil, &rep)
	return rep, err
}

func (c *Client) ListSessions(ctx context.Context, includeArchived bool) ([]store.SessionIndexRow, error) {
	var out []store.SessionIndexRow
	q := "/v1/sessions"
	if includeArchived {
		q += "?archived=1"
	}
	err := c.doJSON(ctx, http.MethodGet, q, nil, &out)
	return out, err
}

func (c *Client) ListExternalSessions(ctx context.Context) ([]discovery.ExternalSession, error) {
	var out []discovery.ExternalSession
	err := c.doJSON(ctx, http.MethodGet, "/v1/external-sessions", nil, &out)
	return out, err
}

func (c *Client) CreateSession(ctx context.Context, req sessionmanager.CreateSessionReq) (store.SessionMeta, error) {
	var meta store.SessionMeta
	err := c.doJSON(ctx, http.MethodPost, "/v1/sessions", req, &meta)
	return meta, err
}

func (c *Client) InspectSession(ctx context.Context, id string, tail int) (InspectResponse, error) {
	var out InspectResponse
	err := c.doJSON(ctx, http.MethodGet, fmt.Sprintf("/v1/sessions/%s?tail=%d", url.PathEscape(id), tail), nil, &out)
	return out, err
}

func (c *Client) PatchSessionMeta(ctx context.Context, id string, patch sessionmanager.SessionMetaPatch) (store.SessionIndexRow, error) {
	var out store.SessionIndexRow
	err := c.doJSON(ctx, http.MethodPatch, "/v1/sessions/"+url.PathEscape(id), patch, &out)
	return out, err
}

func (c *Client) PatchSessionConfig(ctx context.Context, id string, patch sessionmanager.SessionConfigPatch) (store.SessionConfig, error) {
	var out store.SessionConfig
	err := c.doJSON(ctx, http.MethodPatch, "/v1/sessions/"+url.PathEscape(id)+"/config", patch, &out)
	return out, err
}

func (c *Client) Submit(ctx context.Context, id string, mode store.DeliveryMode, source, content string) error {
	return c.SubmitWithOptions(ctx, id, SubmitRequest{
		Content:      content,
		DeliveryMode: mode,
		Source:       source,
	})
}

func (c *Client) SubmitWithOptions(ctx context.Context, id string, req SubmitRequest) error {
	return c.doJSON(ctx, http.MethodPost, fmt.Sprintf("/v1/sessions/%s/submissions", url.PathEscape(id)), req, nil)
}

func (c *Client) PromoteSteer(ctx context.Context, id string, subID int64) error {
	return c.doJSON(ctx, http.MethodPost, fmt.Sprintf("/v1/sessions/%s/submissions/%d/steer", url.PathEscape(id), subID), nil, nil)
}

func (c *Client) WithdrawSubmission(ctx context.Context, id string, subID int64) error {
	return c.doJSON(ctx, http.MethodPost, fmt.Sprintf("/v1/sessions/%s/submissions/%d/withdraw", url.PathEscape(id), subID), nil, nil)
}

func (c *Client) Resume(ctx context.Context, id string) error {
	return c.doJSON(ctx, http.MethodPost, fmt.Sprintf("/v1/sessions/%s/resume", url.PathEscape(id)), nil, nil)
}

func (c *Client) Cancel(ctx context.Context, id string) error {
	return c.doJSON(ctx, http.MethodPost, fmt.Sprintf("/v1/sessions/%s/cancel", url.PathEscape(id)), nil, nil)
}

func (c *Client) Compact(ctx context.Context, id, mode string) error {
	return c.doJSON(ctx, http.MethodPost, fmt.Sprintf("/v1/sessions/%s/compact", url.PathEscape(id)), map[string]string{"mode": mode}, nil)
}

func (c *Client) Archive(ctx context.Context, id string) error {
	return c.doJSON(ctx, http.MethodPost, fmt.Sprintf("/v1/sessions/%s/archive", url.PathEscape(id)), nil, nil)
}

func (c *Client) ListSchedules(ctx context.Context, sessionID string) ([]store.Schedule, error) {
	var out []store.Schedule
	q := "/v1/schedules"
	if sessionID != "" {
		q += "?session_id=" + url.QueryEscape(sessionID)
	}
	err := c.doJSON(ctx, http.MethodGet, q, nil, &out)
	return out, err
}

func (c *Client) AddSchedule(ctx context.Context, sc store.Schedule) (store.Schedule, error) {
	var out store.Schedule
	err := c.doJSON(ctx, http.MethodPost, "/v1/schedules", sc, &out)
	return out, err
}

func (c *Client) DeleteSchedule(ctx context.Context, id string) error {
	return c.doJSON(ctx, http.MethodDelete, "/v1/schedules/"+url.PathEscape(id), nil, nil)
}

func (c *Client) MintWebLoginNonce(ctx context.Context) (WebLoginNonce, error) {
	var out WebLoginNonce
	err := c.doJSON(ctx, http.MethodPost, "/v1/web/login-nonce", nil, &out)
	return out, err
}

func (c *Client) RevokeAllWebSessions(ctx context.Context) (WebLogoutAllResponse, error) {
	var out WebLogoutAllResponse
	err := c.doJSON(ctx, http.MethodPost, "/v1/web/logout-all", nil, &out)
	return out, err
}

func (c *Client) StreamEvents(ctx context.Context, sessionID string, onEvent func(engine.Event)) error {
	return c.StreamEventsReady(ctx, sessionID, nil, onEvent)
}

func (c *Client) StreamEventsReady(ctx context.Context, sessionID string, onReady func(), onEvent func(engine.Event)) error {
	req, err := c.newRequest(ctx, http.MethodGet, fmt.Sprintf("/v1/sessions/%s/events", url.PathEscape(sessionID)), nil)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		if c.sockPath == "" && resp.StatusCode == http.StatusUnauthorized {
			return c.decodeAPIError(resp)
		}
		return fmt.Errorf("SSE HTTP %d", resp.StatusCode)
	}
	if onReady != nil {
		onReady()
	}
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		raw := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		var ev engine.Event
		if json.Unmarshal([]byte(raw), &ev) == nil {
			onEvent(ev)
		}
	}
	return sc.Err()
}

func escapePathSegments(s string) string {
	parts := strings.Split(s, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return strings.Join(parts, "/")
}

func (c *Client) ListAgents(ctx context.Context, f store.AgentFilter) ([]store.Agent, error) {
	params := url.Values{}
	if f.State != "" {
		params.Set("state", f.State)
	}
	if f.Tag != "" {
		params.Set("tag", f.Tag)
	}
	if f.Origin != "" {
		params.Set("origin", f.Origin)
	}
	if f.Harness != "" {
		params.Set("harness", f.Harness)
	}
	if f.IncludeRetired {
		params.Set("include_retired", "1")
	}
	path := "/v1/agents"
	if enc := params.Encode(); enc != "" {
		path += "?" + enc
	}
	var out []store.Agent
	err := c.doJSON(ctx, http.MethodGet, path, nil, &out)
	return out, err
}

func (c *Client) RegisterAgent(ctx context.Context, req store.RegisterExternalAgentReq) (store.AgentDetail, error) {
	var out store.AgentDetail
	err := c.doJSON(ctx, http.MethodPost, "/v1/agents", req, &out)
	return out, err
}

func (c *Client) UpdateAgent(ctx context.Context, id string, patch store.ExternalAgentPatch) (store.AgentDetail, error) {
	var out store.AgentDetail
	err := c.doJSON(ctx, http.MethodPatch, "/v1/agents/"+url.PathEscape(id), patch, &out)
	return out, err
}

func (c *Client) RetireAgent(ctx context.Context, id string, childPolicy store.RetireChildPolicy) (store.Agent, error) {
	return c.RetireAgentWithOptions(ctx, id, childPolicy, false)
}

func (c *Client) RetireAgentWithOptions(ctx context.Context, id string, childPolicy store.RetireChildPolicy, discardUnsnapshotted bool) (store.Agent, error) {
	var out store.Agent
	err := c.doJSON(ctx, http.MethodPost, "/v1/agents/"+url.PathEscape(id)+"/retire", RetireAgentRequest{
		ChildPolicy:          childPolicy,
		DiscardUnsnapshotted: discardUnsnapshotted,
	}, &out)
	return out, err
}

func (c *Client) ListActiveExternalProcesses(ctx context.Context) ([]store.ExternalProcessView, error) {
	var out []store.ExternalProcessView
	err := c.doJSON(ctx, http.MethodGet, "/v1/external-agents", nil, &out)
	return out, err
}

func (c *Client) GetAgent(ctx context.Context, id string) (store.AgentDetail, error) {
	var out store.AgentDetail
	err := c.doJSON(ctx, http.MethodGet, "/v1/agents/"+url.PathEscape(id), nil, &out)
	return out, err
}

func (c *Client) GetAgentTree(ctx context.Context, id string, depth int) (*store.AgentTreeNode, error) {
	path := fmt.Sprintf("/v1/agents/%s/tree", url.PathEscape(id))
	if depth > 0 {
		path += fmt.Sprintf("?depth=%d", depth)
	}
	var out store.AgentTreeNode
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) ListTasks(ctx context.Context, f store.TaskFilter) ([]store.Task, error) {
	params := url.Values{}
	if f.AgentID != "" {
		params.Set("agent_id", f.AgentID)
	}
	if f.Status != "" {
		params.Set("status", f.Status)
	}
	if f.Limit > 0 {
		params.Set("limit", strconv.Itoa(f.Limit))
	}
	path := "/v1/tasks"
	if enc := params.Encode(); enc != "" {
		path += "?" + enc
	}
	var out []store.Task
	err := c.doJSON(ctx, http.MethodGet, path, nil, &out)
	return out, err
}

func (c *Client) ResolveRef(ctx context.Context, ref string) (store.ResolvedRef, error) {
	var out store.ResolvedRef
	err := c.doJSON(ctx, http.MethodGet, "/v1/resolve/"+escapePathSegments(ref), nil, &out)
	return out, err
}

func (c *Client) ListSpecs(ctx context.Context) ([]spec.IndexedSpec, error) {
	var out []spec.IndexedSpec
	err := c.doJSON(ctx, http.MethodGet, "/v1/specs", nil, &out)
	return out, err
}

func (c *Client) GetSpec(ctx context.Context, ref string) (spec.IndexedSpec, error) {
	var out spec.IndexedSpec
	err := c.doJSON(ctx, http.MethodGet, "/v1/specs/"+escapePathSegments(ref), nil, &out)
	return out, err
}

func (c *Client) CompileSpec(ctx context.Context, req spec.CompileRequest) (spec.CompiledPolicy, error) {
	var out spec.CompiledPolicy
	err := c.doJSON(ctx, http.MethodPost, "/v1/specs/compile", req, &out)
	return out, err
}

func (c *Client) AddAgentTag(ctx context.Context, agentID, tag, contextMD string) error {
	return c.doJSON(ctx, http.MethodPost, "/v1/agents/"+url.PathEscape(agentID)+"/tags", AddTagRequest{
		Tag:       tag,
		ContextMD: contextMD,
	}, nil)
}

func (c *Client) RemoveAgentTag(ctx context.Context, agentID, tag string) error {
	return c.doJSON(ctx, http.MethodDelete, "/v1/agents/"+url.PathEscape(agentID)+"/tags/"+escapePathSegments(tag), nil, nil)
}

func (c *Client) AddExternalLink(ctx context.Context, agentID string, link store.ExternalLink) (store.ExternalLink, error) {
	var out store.ExternalLink
	err := c.doJSON(ctx, http.MethodPost, "/v1/agents/"+url.PathEscape(agentID)+"/links", link, &out)
	return out, err
}

func (c *Client) RemoveExternalLink(ctx context.Context, agentID, linkID string) error {
	return c.doJSON(ctx, http.MethodDelete, fmt.Sprintf("/v1/agents/%s/links/%s", url.PathEscape(agentID), url.PathEscape(linkID)), nil, nil)
}

func (c *Client) SpawnManagedAgent(ctx context.Context, req CreateAgentRequest) (SpawnManagedAgentResponse, error) {
	req.Managed = true
	var out SpawnManagedAgentResponse
	err := c.doJSON(ctx, http.MethodPost, "/v1/agents", req, &out)
	return out, err
}

func (c *Client) DiffAgentWorkspace(ctx context.Context, agentID string) (workspace.DiffReport, error) {
	return c.DiffAgentWorkspaceWithOptions(ctx, agentID, false)
}

func (c *Client) DiffAgentWorkspaceWithOptions(ctx context.Context, agentID string, includePatch bool) (workspace.DiffReport, error) {
	path := "/v1/agents/" + url.PathEscape(agentID) + "/diff"
	if includePatch {
		path += "?patch=1"
	}
	var out workspace.DiffReport
	err := c.doJSON(ctx, http.MethodGet, path, nil, &out)
	return out, err
}

func (c *Client) PromoteAgentWorkspace(ctx context.Context, agentID string, req PromoteAgentRequest) (workspace.ExportResult, error) {
	var out workspace.ExportResult
	err := c.doJSON(ctx, http.MethodPost, "/v1/agents/"+url.PathEscape(agentID)+"/promote", req, &out)
	return out, err
}

func (c *Client) AcquireAgentHold(ctx context.Context, agentID string, req orchestrator.AcquireHoldRequest) (orchestrator.AcquireHoldResult, error) {
	var out orchestrator.AcquireHoldResult
	err := c.doJSON(ctx, http.MethodPost, "/v1/agents/"+url.PathEscape(agentID)+"/hold", req, &out)
	return out, err
}

func (c *Client) HeartbeatAgentHold(ctx context.Context, agentID, holdID string, childPID int, childStartTime uint64) (store.AgentHold, error) {
	var out store.AgentHold
	err := c.doJSON(ctx, http.MethodPost, "/v1/agents/"+url.PathEscape(agentID)+"/hold/heartbeat", HeartbeatAgentHoldRequest{
		HoldID:         holdID,
		ChildPID:       childPID,
		ChildStartTime: childStartTime,
	}, &out)
	return out, err
}

func (c *Client) ReleaseAgentHold(ctx context.Context, agentID, holdID string) (store.AgentHold, error) {
	var out store.AgentHold
	err := c.doJSON(ctx, http.MethodDelete, "/v1/agents/"+url.PathEscape(agentID)+"/hold", ReleaseAgentHoldRequest{
		HoldID: holdID,
	}, &out)
	return out, err
}

func (c *Client) ForceReleaseAgentHold(ctx context.Context, agentID string) (store.AgentHold, error) {
	var out store.AgentHold
	err := c.doJSON(ctx, http.MethodDelete, "/v1/agents/"+url.PathEscape(agentID)+"/hold", ReleaseAgentHoldRequest{
		Force: true,
	}, &out)
	return out, err
}

func (c *Client) DeliverAgentInbox(ctx context.Context, agentID string, req orchestrator.InboxDeliverRequest) (orchestrator.InboxDeliverResult, error) {
	var out orchestrator.InboxDeliverResult
	err := c.doJSON(ctx, http.MethodPost, "/v1/agents/"+url.PathEscape(agentID)+"/inbox", req, &out)
	return out, err
}

func (c *Client) SteerAgent(ctx context.Context, agentID, senderID, body, idempotencyKey string) (orchestrator.InboxDeliverResult, error) {
	return c.SteerAgentWithRequest(ctx, agentID, SteerAgentRequest{
		SenderID:       senderID,
		Body:           body,
		IdempotencyKey: idempotencyKey,
	})
}

func (c *Client) SteerAgentWithRequest(ctx context.Context, agentID string, req SteerAgentRequest) (orchestrator.InboxDeliverResult, error) {
	var out orchestrator.InboxDeliverResult
	err := c.doJSON(ctx, http.MethodPost, "/v1/agents/"+url.PathEscape(agentID)+"/steer", req, &out)
	return out, err
}

func (c *Client) WakeAgent(ctx context.Context, agentID string, req orchestrator.WakeRequest) (orchestrator.WakeResult, error) {
	var out orchestrator.WakeResult
	err := c.doJSON(ctx, http.MethodPost, "/v1/agents/"+url.PathEscape(agentID)+"/wake", req, &out)
	return out, err
}

func (c *Client) RolloverAgent(ctx context.Context, agentID string, req orchestrator.RolloverRequest) (orchestrator.RolloverResult, error) {
	var out orchestrator.RolloverResult
	err := c.doJSON(ctx, http.MethodPost, "/v1/agents/"+url.PathEscape(agentID)+"/rollover", req, &out)
	return out, err
}

func (c *Client) ListAgentSessions(ctx context.Context, agentID string, limit int) ([]store.AgentSession, error) {
	path := "/v1/agents/" + url.PathEscape(agentID) + "/sessions"
	if limit > 0 {
		path += "?limit=" + strconv.Itoa(limit)
	}
	var out []store.AgentSession
	err := c.doJSON(ctx, http.MethodGet, path, nil, &out)
	return out, err
}

func (c *Client) GetAgentLogs(ctx context.Context, agentID string, tail int) (AgentLogsResponse, error) {
	path := "/v1/agents/" + url.PathEscape(agentID) + "/logs"
	if tail > 0 {
		path += "?tail=" + strconv.Itoa(tail)
	}
	var out AgentLogsResponse
	err := c.doJSON(ctx, http.MethodGet, path, nil, &out)
	return out, err
}

func (c *Client) ListManagedAgentDetails(ctx context.Context, includeRetired bool) ([]store.AgentDetail, error) {
	params := url.Values{}
	params.Set("origin", store.AgentOriginManaged)
	params.Set("details", "1")
	if includeRetired {
		params.Set("include_retired", "1")
	}
	var out []store.AgentDetail
	err := c.doJSON(ctx, http.MethodGet, "/v1/agents?"+params.Encode(), nil, &out)
	return out, err
}

func (c *Client) PrewarmAgent(ctx context.Context, agentID string) (orchestrator.PrewarmResult, error) {
	var out orchestrator.PrewarmResult
	err := c.doJSON(ctx, http.MethodPost, "/v1/agents/"+url.PathEscape(agentID)+"/prewarm", nil, &out)
	return out, err
}

func (c *Client) HeartbeatAgentKeepAlive(ctx context.Context, agentID string, req KeepAliveRequest) (orchestrator.KeepAliveLease, error) {
	var out orchestrator.KeepAliveLease
	err := c.doJSON(ctx, http.MethodPost, "/v1/agents/"+url.PathEscape(agentID)+"/keepalive", req, &out)
	return out, err
}

func (c *Client) ReleaseAgentKeepAlive(ctx context.Context, agentID, leaseID string) error {
	return c.doJSON(ctx, http.MethodDelete, "/v1/agents/"+url.PathEscape(agentID)+"/keepalive", KeepAliveRequest{
		LeaseID: leaseID,
	}, nil)
}

func (c *Client) StreamAgentEvents(ctx context.Context, agentID string, afterSeq int64, onReady func(), onEvent func(orchestrator.AgentStreamEvent)) error {
	return c.StreamAgentEventsWithCursor(ctx, agentID, "", afterSeq, onReady, onEvent)
}

func (c *Client) StreamAgentEventsWithCursor(ctx context.Context, agentID, epoch string, afterSeq int64, onReady func(), onEvent func(orchestrator.AgentStreamEvent)) error {
	params := url.Values{}
	if strings.TrimSpace(epoch) != "" {
		params.Set("epoch", strings.TrimSpace(epoch))
	}
	if afterSeq > 0 {
		params.Set("after_seq", strconv.FormatInt(afterSeq, 10))
	}
	path := fmt.Sprintf("/v1/agents/%s/events", url.PathEscape(agentID))
	if enc := params.Encode(); enc != "" {
		path += "?" + enc
	}
	req, err := c.newRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return err
	}
	if curID := formatSSECursorID(epoch, afterSeq); curID != "" {
		req.Header.Set("Last-Event-ID", curID)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("connect to %s: %w (is `yoke serve` running?)", c.Target(), err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return c.decodeAPIError(resp)
	}
	if onReady != nil {
		onReady()
	}
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		raw := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		var ev orchestrator.AgentStreamEvent
		if json.Unmarshal([]byte(raw), &ev) == nil {
			onEvent(ev)
		}
	}
	return sc.Err()
}

func (c *Client) InterruptAgent(ctx context.Context, agentID string, expectedTurn int) error {
	return c.doJSON(ctx, http.MethodPost, "/v1/agents/"+url.PathEscape(agentID)+"/interrupt", InterruptAgentRequest{
		ExpectedTurn: expectedTurn,
	}, nil)
}

func (c *Client) TerminateAgent(ctx context.Context, agentID string) error {
	return c.doJSON(ctx, http.MethodPost, "/v1/agents/"+url.PathEscape(agentID)+"/terminate", nil, nil)
}

func (c *Client) CancelTask(ctx context.Context, taskID string) (store.Task, error) {
	var out store.Task
	err := c.doJSON(ctx, http.MethodPost, "/v1/tasks/"+url.PathEscape(taskID)+"/cancel", nil, &out)
	return out, err
}

func (c *Client) ListApprovals(ctx context.Context, agentID string, includeResolved bool) ([]store.Approval, error) {
	params := url.Values{}
	if strings.TrimSpace(agentID) != "" {
		params.Set("agent_id", strings.TrimSpace(agentID))
	}
	if includeResolved {
		params.Set("all", "1")
	}
	path := "/v1/approvals"
	if enc := params.Encode(); enc != "" {
		path += "?" + enc
	}
	var out []store.Approval
	err := c.doJSON(ctx, http.MethodGet, path, nil, &out)
	return out, err
}

func (c *Client) ResolveApproval(ctx context.Context, nonce string, req ResolveApprovalRequest) (store.Approval, error) {
	var out store.Approval
	err := c.doJSON(ctx, http.MethodPost, "/v1/approvals/"+url.PathEscape(nonce), req, &out)
	return out, err
}
