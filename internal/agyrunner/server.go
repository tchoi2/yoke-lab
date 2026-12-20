// Package agyrunner implements the unprivileged per-user Unix-socket daemon
// (`agy-runner@<user>.service`) that executes pinned headless `agy` CLI turns,
// enforces SO_PEERCRED caller isolation, host-wide `/agy/lease` concurrency,
// background AI Ultra quota reserve floors (default 15% 5h / 7.5% weekly),
// flock-serialized OAuth refresh, and stateless empty-sandbox Gate-3 Airlock turns.
package agyrunner

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

type ctxKey int

const peerUIDKey ctxKey = 1

var (
	authCodeRE = regexp.MustCompile(`^[A-Za-z0-9/_-]{10,512}$`)
	authURLRE  = regexp.MustCompile(`https://accounts\.google\.com/\S+`)
)

// Config configures a single per-user agy-runner daemon.
type Config struct {
	Owner             string
	SocketPath        string
	AgyBin            string
	DataDir           string
	WorkDir           string
	AllowedWorkRoots  []string
	TrustedYokeUID    int // uid of yoke-<user>; -1 disables
	TrustedAirlockUID int // uid of mrdelfin (lab-tools); -1 disables
	TrustedGatewayUID int // uid of yoke-gateway; -1 disables (read-only usage + OAuth login)
	LeaseBaseURL      string
	LeaseKey          string
	Reserve5h         float64 // default 0.15
	ReserveWeekly     float64 // default 0.075
	UsageCacheTTL     time.Duration
}

// UsageBucket mirrors `agy usage --json` command.data.groups[].buckets[].
type UsageBucket struct {
	ID                string  `json:"id"`
	Name              string  `json:"name"`
	Description       string  `json:"description,omitempty"`
	Window            string  `json:"window"` // "5h" | "weekly"
	RemainingFraction float64 `json:"remaining_fraction"`
	ResetTime         string  `json:"reset_time,omitempty"`
}

// UsageGroup mirrors `agy usage --json` command.data.groups[].
type UsageGroup struct {
	Name        string        `json:"name"`
	Description string        `json:"description,omitempty"`
	Buckets     []UsageBucket `json:"buckets"`
}

// UsageSnapshot is returned by `GET /usage`.
type UsageSnapshot struct {
	Status        string       `json:"status"`
	Owner         string       `json:"owner"`
	FetchedAt     string       `json:"fetched_at"`
	Reserve5h     float64      `json:"reserve_5h"`
	ReserveWeekly float64      `json:"reserve_weekly"`
	Groups        []UsageGroup `json:"groups"`
}

// TurnRequest is sent to `POST /turn` (by yoke-<user>) or `POST /airlock-turn` (by mrdelfin lab-tools).
type TurnRequest struct {
	Prompt         string `json:"prompt"`
	Model          string `json:"model,omitempty"`
	Effort         string `json:"effort,omitempty"`
	ConversationID string `json:"conversation_id,omitempty"`
	WorkDir        string `json:"work_dir,omitempty"`
	Background     bool   `json:"background,omitempty"`
	Priority       int    `json:"priority,omitempty"`
	TimeoutSec     int    `json:"timeout_sec,omitempty"`
}

type pendingLogin struct {
	nonce     string
	cmd       *exec.Cmd
	stdin     io.WriteCloser
	cancel    context.CancelFunc
	expiresAt time.Time
	done      chan error
}

// Server serves the per-user Unix socket API.
type Server struct {
	cfg Config

	usageMu       sync.Mutex
	cachedUsage   *UsageSnapshot
	cachedUsageAt time.Time

	loginMu   sync.Mutex
	curLogin  *pendingLogin
	httpLease *http.Client
}

// NewServer constructs a hardened Server from Config.
func NewServer(cfg Config) *Server {
	if cfg.Reserve5h <= 0 {
		cfg.Reserve5h = 0.15
	}
	if cfg.ReserveWeekly <= 0 {
		cfg.ReserveWeekly = 0.075
	}
	if cfg.UsageCacheTTL <= 0 {
		cfg.UsageCacheTTL = 60 * time.Second
	}
	if cfg.AgyBin == "" {
		cfg.AgyBin = "/opt/yoke-lab/bin/agy-1.6.1"
	}
	if len(cfg.AllowedWorkRoots) == 0 && cfg.WorkDir != "" {
		cfg.AllowedWorkRoots = []string{cfg.WorkDir}
	}
	return &Server{
		cfg:       cfg,
		httpLease: &http.Client{Timeout: 45 * time.Second},
	}
}

// Handler returns the HTTP handler enforcing SO_PEERCRED on every route.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", s.requireAnyTrusted(s.handleHealth))
	mux.HandleFunc("GET /usage", s.requireAnyTrusted(s.handleUsage))
	mux.HandleFunc("GET /auth/status", s.requireYokeOrGateway(s.handleAuthStatus))
	mux.HandleFunc("POST /auth/login/start", s.requireYokeOrGateway(s.handleLoginStart))
	mux.HandleFunc("POST /auth/login/complete", s.requireYokeOrGateway(s.handleLoginComplete))
	mux.HandleFunc("POST /login/start", s.requireYokeOrGateway(s.handleLoginStart))
	mux.HandleFunc("POST /login/complete", s.requireYokeOrGateway(s.handleLoginComplete))
	mux.HandleFunc("POST /turn", s.requireYokeOnly(s.handleTurn))
	mux.HandleFunc("POST /airlock-turn", s.requireAuthorized(s.handleAirlockTurn))
	return mux
}

// Serve binds the Unix socket and serves until ctx is cancelled.
func (s *Server) Serve(ctx context.Context) error {
	if err := os.MkdirAll(filepath.Dir(s.cfg.SocketPath), 0o711); err != nil {
		return fmt.Errorf("mkdir socket dir: %w", err)
	}
	_ = os.Remove(s.cfg.SocketPath)
	ln, err := net.Listen("unix", s.cfg.SocketPath)
	if err != nil {
		return fmt.Errorf("listen unix %s: %w", s.cfg.SocketPath, err)
	}
	if err := os.Chmod(s.cfg.SocketPath, 0o600); err != nil {
		_ = ln.Close()
		return fmt.Errorf("chmod socket: %w", err)
	}

	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if uid, ok := peerUID(c); ok {
				return context.WithValue(ctx, peerUIDKey, uid)
			}
			return ctx
		},
	}
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()
	err = srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func peerUID(c net.Conn) (int, bool) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return -1, false
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return -1, false
	}
	var uid int = -1
	var cerr error
	_ = raw.Control(func(fd uintptr) {
		ucred, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		if err != nil {
			cerr = err
			return
		}
		uid = int(ucred.Uid)
	})
	if cerr != nil || uid < 0 {
		return -1, false
	}
	return uid, true
}

func callerUID(r *http.Request) (int, bool) {
	v := r.Context().Value(peerUIDKey)
	uid, ok := v.(int)
	return uid, ok
}

func (s *Server) isYokePeer(uid int) bool {
	return s.cfg.TrustedYokeUID >= 0 && uid == s.cfg.TrustedYokeUID
}

func (s *Server) isAirlockPeer(uid int) bool {
	return s.cfg.TrustedAirlockUID >= 0 && uid == s.cfg.TrustedAirlockUID
}

func (s *Server) isGatewayPeer(uid int) bool {
	return s.cfg.TrustedGatewayUID >= 0 && uid == s.cfg.TrustedGatewayUID
}

func (s *Server) requireAnyTrusted(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		uid, ok := callerUID(r)
		if !ok || (!s.isYokePeer(uid) && !s.isAirlockPeer(uid) && !s.isGatewayPeer(uid)) {
			writeJSON(w, http.StatusForbidden, map[string]any{"status": "forbidden", "error": "unauthorized SO_PEERCRED uid"})
			return
		}
		next(w, r)
	}
}

func (s *Server) requireYokeOrGateway(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		uid, ok := callerUID(r)
		if !ok || (!s.isYokePeer(uid) && !s.isGatewayPeer(uid)) {
			writeJSON(w, http.StatusForbidden, map[string]any{"status": "forbidden", "error": "route restricted to owning yoke-<user> or yoke-gateway uid"})
			return
		}
		next(w, r)
	}
}

func (s *Server) requireAuthorized(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		uid, ok := callerUID(r)
		if !ok || (!s.isYokePeer(uid) && !s.isAirlockPeer(uid)) {
			writeJSON(w, http.StatusForbidden, map[string]any{"status": "forbidden", "error": "unauthorized SO_PEERCRED uid"})
			return
		}
		next(w, r)
	}
}

func (s *Server) requireYokeOnly(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		uid, ok := callerUID(r)
		if !ok || !s.isYokePeer(uid) {
			writeJSON(w, http.StatusForbidden, map[string]any{"status": "forbidden", "error": "route restricted to owning yoke-<user> uid"})
			return
		}
		next(w, r)
	}
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":         "ok",
		"owner":          s.cfg.Owner,
		"agy_bin":        s.cfg.AgyBin,
		"reserve_5h":     s.cfg.Reserve5h,
		"reserve_weekly": s.cfg.ReserveWeekly,
	})
}

func (s *Server) baseAgyEnv() []string {
	env := []string{
		"AGY_CLI_DISABLE_AUTO_UPDATE=true",
		"PATH=/usr/local/bin:/usr/bin:/bin",
	}
	if home := os.Getenv("HOME"); home != "" {
		env = append(env, "HOME="+home)
	}
	return env
}

// withOAuthLock serializes OAuth credential read/refresh inside this user's own UID.
func (s *Server) withOAuthLock(fn func() error) error {
	if s.cfg.DataDir == "" {
		return fn()
	}
	if err := os.MkdirAll(s.cfg.DataDir, 0o700); err != nil {
		return err
	}
	lockPath := filepath.Join(s.cfg.DataDir, "oauth.lock")
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return fn()
}

func (s *Server) fetchUsage(ctx context.Context, force bool) (*UsageSnapshot, error) {
	s.usageMu.Lock()
	if !force && s.cachedUsage != nil && time.Since(s.cachedUsageAt) < s.cfg.UsageCacheTTL {
		snap := *s.cachedUsage
		s.usageMu.Unlock()
		return &snap, nil
	}
	s.usageMu.Unlock()

	runCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, s.cfg.AgyBin, "usage", "--no-server", "--json")
	cmd.Env = s.baseAgyEnv()
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("agy usage failed: %w", err)
	}

	var raw struct {
		Status  string `json:"status"`
		Command struct {
			Data struct {
				Groups []UsageGroup `json:"groups"`
			} `json:"data"`
		} `json:"command"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(out), &raw); err != nil {
		return nil, fmt.Errorf("parse agy usage json: %w", err)
	}
	snap := &UsageSnapshot{
		Status:        "ok",
		Owner:         s.cfg.Owner,
		FetchedAt:     time.Now().UTC().Format(time.RFC3339),
		Reserve5h:     s.cfg.Reserve5h,
		ReserveWeekly: s.cfg.ReserveWeekly,
		Groups:        raw.Command.Data.Groups,
	}
	s.usageMu.Lock()
	s.cachedUsage = snap
	s.cachedUsageAt = time.Now()
	s.usageMu.Unlock()
	return snap, nil
}

func (s *Server) invalidateUsageCache() {
	s.usageMu.Lock()
	s.cachedUsage = nil
	s.cachedUsageAt = time.Time{}
	s.usageMu.Unlock()
}

func modelBucketGroupName(model string) string {
	m := strings.ToLower(strings.TrimSpace(model))
	if strings.Contains(m, "claude") || strings.Contains(m, "gpt") || strings.Contains(m, "openai") || strings.Contains(m, "o3") || strings.Contains(m, "o4") {
		return "claude"
	}
	return "gemini"
}

// CheckBackgroundQuotaFloor returns (allowed, detail) against the configured 5h/weekly reserve floors.
func (s *Server) CheckBackgroundQuotaFloor(snap *UsageSnapshot, model string) (bool, map[string]any) {
	if snap == nil || len(snap.Groups) == 0 {
		return true, nil
	}
	want := modelBucketGroupName(model)
	for _, g := range snap.Groups {
		gLow := strings.ToLower(g.Name)
		matched := (want == "gemini" && strings.Contains(gLow, "gemini")) ||
			(want == "claude" && (strings.Contains(gLow, "claude") || strings.Contains(gLow, "gpt")))
		if !matched {
			continue
		}
		var rem5h, remWk float64 = 1.0, 1.0
		var reset5h, resetWk string
		for _, b := range g.Buckets {
			switch strings.ToLower(b.Window) {
			case "5h":
				rem5h = b.RemainingFraction
				reset5h = b.ResetTime
			case "weekly":
				remWk = b.RemainingFraction
				resetWk = b.ResetTime
			}
		}
		if rem5h < s.cfg.Reserve5h || remWk < s.cfg.ReserveWeekly {
			return false, map[string]any{
				"status":           "quota_reserve_floor",
				"group":            g.Name,
				"remaining_5h":     rem5h,
				"remaining_weekly": remWk,
				"reserve_5h":       s.cfg.Reserve5h,
				"reserve_weekly":   s.cfg.ReserveWeekly,
				"reset_5h":         reset5h,
				"reset_weekly":     resetWk,
				"error": fmt.Sprintf(
					"Background agy turn deferred: %s quota below reserve floor (5h=%.1f%% < %.1f%% or weekly=%.1f%% < %.1f%%); use local/* R9700 or wait for reset.",
					g.Name, rem5h*100, s.cfg.Reserve5h*100, remWk*100, s.cfg.ReserveWeekly*100,
				),
			}
		}
	}
	return true, nil
}

func (s *Server) handleUsage(w http.ResponseWriter, r *http.Request) {
	force := r.URL.Query().Get("refresh") == "1"
	snap, err := s.fetchUsage(r.Context(), force)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"status": "error", "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	runCtx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, s.cfg.AgyBin, "login", "--status")
	cmd.Env = s.baseAgyEnv()
	out, err := cmd.CombinedOutput()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":    "ok",
		"owner":     s.cfg.Owner,
		"signed_in": err == nil,
		"detail":    strings.TrimSpace(string(out)),
	})
}

func (s *Server) handleLoginStart(w http.ResponseWriter, _ *http.Request) {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	if s.curLogin != nil {
		s.curLogin.cancel()
		s.curLogin = nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	cmd := exec.CommandContext(ctx, s.cfg.AgyBin, "login", "--no-browser")
	cmd.Env = s.baseAgyEnv()
	stdin, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		writeJSON(w, http.StatusInternalServerError, map[string]any{"status": "error", "error": err.Error()})
		return
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		writeJSON(w, http.StatusInternalServerError, map[string]any{"status": "error", "error": err.Error()})
		return
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		cancel()
		writeJSON(w, http.StatusInternalServerError, map[string]any{"status": "error", "error": err.Error()})
		return
	}

	// Read until we capture the Google OAuth sign-in URL (up to 10s).
	urlCh := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			line := sc.Text()
			if m := authURLRE.FindString(line); m != "" {
				select {
				case urlCh <- m:
				default:
				}
			}
		}
	}()

	doneCh := make(chan error, 1)
	go func() {
		doneCh <- cmd.Wait()
	}()

	var authURL string
	select {
	case authURL = <-urlCh:
	case <-time.After(10 * time.Second):
		cancel()
		writeJSON(w, http.StatusGatewayTimeout, map[string]any{"status": "error", "error": "timed out waiting for agy login --no-browser URL"})
		return
	}

	rawNonce := make([]byte, 16)
	_, _ = rand.Read(rawNonce)
	nonce := hex.EncodeToString(rawNonce)
	s.curLogin = &pendingLogin{
		nonce:     nonce,
		cmd:       cmd,
		stdin:     stdin,
		cancel:    cancel,
		expiresAt: time.Now().Add(180 * time.Second),
		done:      doneCh,
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":      "ok",
		"login_nonce": nonce,
		"auth_url":    authURL,
		"ttl_sec":     180,
	})
}

func (s *Server) handleLoginComplete(w http.ResponseWriter, r *http.Request) {
	var body struct {
		LoginNonce string `json:"login_nonce"`
		Code       string `json:"code"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"status": "error", "error": "invalid json"})
		return
	}
	code := strings.TrimSpace(body.Code)
	if !authCodeRE.MatchString(code) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"status": "error", "error": "invalid authorization code format"})
		return
	}

	s.loginMu.Lock()
	pl := s.curLogin
	if pl == nil || time.Now().After(pl.expiresAt) || subtle.ConstantTimeCompare([]byte(pl.nonce), []byte(body.LoginNonce)) != 1 {
		s.loginMu.Unlock()
		writeJSON(w, http.StatusForbidden, map[string]any{"status": "error", "error": "invalid or expired login_nonce"})
		return
	}
	s.curLogin = nil
	s.loginMu.Unlock()
	defer pl.cancel()

	var waitErr error
	_ = s.withOAuthLock(func() error {
		_, _ = io.WriteString(pl.stdin, code+"\n")
		_ = pl.stdin.Close()
		select {
		case waitErr = <-pl.done:
		case <-time.After(25 * time.Second):
			pl.cancel()
			waitErr = errors.New("agy login timed out after submitting code")
		}
		return nil
	})
	if waitErr != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"status": "error", "error": waitErr.Error()})
		return
	}
	s.invalidateUsageCache()
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "owner": s.cfg.Owner, "signed_in": true})
}

func (s *Server) acquireHostLease(ctx context.Context, priority int) (string, error) {
	if s.cfg.LeaseBaseURL == "" {
		return "", nil
	}
	payload, _ := json.Marshal(map[string]any{
		"owner":     s.cfg.Owner,
		"priority":  priority,
		"timeout_s": 30,
		"ttl_s":     1800,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(s.cfg.LeaseBaseURL, "/")+"/agy/lease/acquire", bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if s.cfg.LeaseKey != "" {
		req.Header.Set("X-Agy-Lease-Key", s.cfg.LeaseKey)
	}
	resp, err := s.httpLease.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("host /agy/lease/acquire returned HTTP %d", resp.StatusCode)
	}
	var out struct {
		LeaseID string `json:"lease_id"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return out.LeaseID, nil
}

func (s *Server) releaseHostLease(leaseID string) {
	if leaseID == "" || s.cfg.LeaseBaseURL == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	payload, _ := json.Marshal(map[string]any{"lease_id": leaseID})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(s.cfg.LeaseBaseURL, "/")+"/agy/lease/release", bytes.NewReader(payload))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if s.cfg.LeaseKey != "" {
		req.Header.Set("X-Agy-Lease-Key", s.cfg.LeaseKey)
	}
	if resp, err := s.httpLease.Do(req); err == nil {
		_ = resp.Body.Close()
	}
}

func (s *Server) validateWorkDir(raw string) (string, error) {
	wd := strings.TrimSpace(raw)
	if wd == "" {
		wd = s.cfg.WorkDir
	}
	if wd == "" || !filepath.IsAbs(wd) {
		return "", errors.New("work_dir must be an absolute path inside allowed roots")
	}
	clean := filepath.Clean(wd)
	for _, root := range s.cfg.AllowedWorkRoots {
		rc := filepath.Clean(root)
		if clean == rc || strings.HasPrefix(clean, rc+string(filepath.Separator)) {
			return clean, nil
		}
	}
	return "", fmt.Errorf("work_dir %q is outside allowed roots", wd)
}

func (s *Server) handleTurn(w http.ResponseWriter, r *http.Request) {
	var req TurnRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"status": "error", "error": "invalid json"})
		return
	}
	if strings.TrimSpace(req.Prompt) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"status": "error", "error": "prompt is required"})
		return
	}
	wd, err := s.validateWorkDir(req.WorkDir)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"status": "error", "error": err.Error()})
		return
	}

	// Background / cron / sub-agent turns enforce the configurable 15% 5h / 7.5% weekly reserve floor.
	if req.Background {
		if snap, err := s.fetchUsage(r.Context(), false); err == nil {
			if ok, detail := s.CheckBackgroundQuotaFloor(snap, req.Model); !ok {
				writeJSON(w, http.StatusTooManyRequests, detail)
				return
			}
		}
	}

	s.streamAgyTurn(w, r, req, wd, false)
}

// handleAirlockTurn ALWAYS enforces stateless empty-sandbox mode (used by lab-tools Gate-3 oracle).
func (s *Server) handleAirlockTurn(w http.ResponseWriter, r *http.Request) {
	var req TurnRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 256<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"status": "error", "error": "invalid json"})
		return
	}
	if strings.TrimSpace(req.Prompt) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"status": "error", "error": "prompt is required"})
		return
	}
	// Strip any conversation_id or work_dir — Airlock turns are ALWAYS stateless in a fresh 0700 empty temp dir!
	req.ConversationID = ""
	req.WorkDir = ""
	req.Background = false

	tmpDir, err := os.MkdirTemp("", "airlock-agy-*")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"status": "error", "error": err.Error()})
		return
	}
	_ = os.Chmod(tmpDir, 0o700)
	defer os.RemoveAll(tmpDir)

	s.streamAgyTurn(w, r, req, tmpDir, true)
}

func (s *Server) streamAgyTurn(w http.ResponseWriter, r *http.Request, req TurnRequest, workDir string, airlockSandbox bool) {
	leaseID, err := s.acquireHostLease(r.Context(), req.Priority)
	if err != nil {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"status": "busy", "error": err.Error()})
		return
	}
	defer s.releaseHostLease(leaseID)

	timeout := time.Duration(req.TimeoutSec) * time.Second
	if timeout <= 0 || timeout > 30*time.Minute {
		timeout = 20 * time.Minute
	}
	runCtx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()

	args := []string{"--no-server", "--output-format", "stream-json"}
	if airlockSandbox {
		args = append(args, "--sandbox", "--disable-slash-commands")
	} else if strings.TrimSpace(req.ConversationID) != "" {
		args = append(args, "--conversation", strings.TrimSpace(req.ConversationID))
	}
	if strings.TrimSpace(req.Model) != "" {
		args = append(args, "--model", strings.TrimSpace(req.Model))
	}
	if strings.TrimSpace(req.Effort) != "" {
		args = append(args, "--effort", strings.TrimSpace(req.Effort))
	}
	args = append(args, "-p", req.Prompt)

	cmd := exec.CommandContext(runCtx, s.cfg.AgyBin, args...)
	cmd.Dir = workDir
	cmd.Env = s.baseAgyEnv()

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"status": "error", "error": err.Error()})
		return
	}
	var stderrBuf bytes.Buffer
	cmd.Stderr = &stderrBuf

	if err := cmd.Start(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"status": "error", "error": err.Error()})
		return
	}

	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	flusher, _ := w.(http.Flusher)

	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		_, _ = w.Write(sc.Bytes())
		_, _ = w.Write([]byte("\n"))
		if flusher != nil {
			flusher.Flush()
		}
	}
	waitErr := cmd.Wait()
	s.invalidateUsageCache()
	if waitErr != nil {
		errLine, _ := json.Marshal(map[string]any{
			"event":  "runner_error",
			"error":  waitErr.Error(),
			"stderr": strings.TrimSpace(stderrBuf.String()),
		})
		_, _ = w.Write(append(errLine, '\n'))
		if flusher != nil {
			flusher.Flush()
		}
	}
}
