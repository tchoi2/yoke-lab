package c9ingest

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	tokenEntropyBytes        = 32
	maxRelaySessionsPerToken = 256
	maxRevokedHashesTracked  = 4096
)

// TokenBinding binds a Zone 3 C9 ingest token strictly to a single workspace, session, and agent.
type TokenBinding struct {
	WorkspaceID string    `json:"workspace_id"`
	SessionID   string    `json:"session_id"`
	AgentID     string    `json:"agent_id"`
	IssuedAt    time.Time `json:"issued_at"`
	ExpiresAt   time.Time `json:"expires_at,omitempty"`
}

// HasIngestTokenPrefix reports whether raw carries the reserved Zone 3 C9 ingest token prefix.
func HasIngestTokenPrefix(raw string) bool {
	return strings.HasPrefix(strings.TrimSpace(raw), TokenPrefix)
}

// RequestHasIngestToken inspects ALL Authorization headers (case-insensitively across
// whitespace/tab delimiters and bare tokens), ALL X-Yoke-Wsd-Token headers, ALL "token"
// query parameters, and ALL "yoke_auth" cookies to determine whether r carries a Zone 3
// C9 ingest token. Control-plane servers call this to fail closed with 403 Forbidden.
func RequestHasIngestToken(r *http.Request, check func(string) bool) bool {
	if r == nil {
		return false
	}
	match := func(raw string) bool {
		tok := strings.TrimSpace(raw)
		if tok == "" {
			return false
		}
		if HasIngestTokenPrefix(tok) {
			return true
		}
		return check != nil && check(tok)
	}

	for _, hdr := range r.Header.Values("Authorization") {
		trimmed := strings.TrimSpace(hdr)
		if trimmed == "" {
			continue
		}
		if match(trimmed) || strings.Contains(trimmed, TokenPrefix) {
			return true
		}
		fields := strings.Fields(trimmed)
		for _, f := range fields {
			if match(f) {
				return true
			}
		}
		if len(fields) >= 2 && strings.EqualFold(fields[0], "bearer") {
			rest := strings.TrimSpace(trimmed[len(fields[0]):])
			if match(rest) {
				return true
			}
		}
	}

	for _, v := range r.Header.Values("X-Yoke-Wsd-Token") {
		if match(v) || strings.Contains(v, TokenPrefix) {
			return true
		}
		for _, f := range strings.Fields(v) {
			if match(f) {
				return true
			}
		}
	}

	if r.URL != nil {
		for _, v := range r.URL.Query()["token"] {
			if match(v) {
				return true
			}
		}
	}

	for _, c := range r.Cookies() {
		if c.Name == "yoke_auth" && match(c.Value) {
			return true
		}
	}
	return false
}

type tokenBucket struct {
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
}

func newTokenBucket(rate float64, burst int, now time.Time) tokenBucket {
	if rate <= 0 {
		rate = DefaultRateLimitPerSec
	}
	if burst <= 0 {
		burst = DefaultRateLimitBurst
	}
	return tokenBucket{
		rate:   rate,
		burst:  float64(burst),
		tokens: float64(burst),
		last:   now,
	}
}

func (b *tokenBucket) allow(cost int, now time.Time) bool {
	if cost <= 0 {
		cost = 1
	}
	if now.After(b.last) {
		elapsed := now.Sub(b.last).Seconds()
		b.tokens += elapsed * b.rate
		if b.tokens > b.burst {
			b.tokens = b.burst
		}
		b.last = now
	}
	need := float64(cost)
	if b.tokens < need {
		return false
	}
	b.tokens -= need
	return true
}

type tokenEntry struct {
	token   string
	binding TokenBinding

	revoked       atomic.Bool
	ingestMu      sync.Mutex
	mu            sync.Mutex
	limiter       tokenBucket
	ackSeqByRelay map[string]int64
	lastKeepalive time.Time
}

func (e *tokenEntry) isRevokedOrExpired(now time.Time) bool {
	if e == nil || e.revoked.Load() {
		return true
	}
	if !e.binding.ExpiresAt.IsZero() && !now.Before(e.binding.ExpiresAt) {
		return true
	}
	return false
}

func (e *tokenEntry) allow(cost int, now time.Time) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.limiter.allow(cost, now)
}

func (e *tokenEntry) ackSeq(relaySessionID string) int64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.ackSeqByRelay[relaySessionID]
}

// hasOrReserveRelay ensures relaySessionID has a tracked high-water slot without
// ever evicting an active relay_session_id's ack_seq (preventing replay attacks).
func (e *tokenEntry) hasOrReserveRelay(relaySessionID string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, exists := e.ackSeqByRelay[relaySessionID]; exists {
		return true
	}
	if len(e.ackSeqByRelay) >= maxRelaySessionsPerToken {
		return false
	}
	e.ackSeqByRelay[relaySessionID] = 0
	return true
}

func (e *tokenEntry) setAckSeq(relaySessionID string, seq int64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, exists := e.ackSeqByRelay[relaySessionID]; !exists {
		if len(e.ackSeqByRelay) >= maxRelaySessionsPerToken {
			return
		}
	}
	if seq > e.ackSeqByRelay[relaySessionID] {
		e.ackSeqByRelay[relaySessionID] = seq
	}
}

func (e *tokenEntry) recordKeepalive(now time.Time) {
	e.mu.Lock()
	e.lastKeepalive = now
	e.mu.Unlock()
}

func (e *tokenEntry) lastKeepaliveTime() time.Time {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.lastKeepalive
}

// RegistryOption configures an IngestTokenRegistry.
type RegistryOption func(*IngestTokenRegistry)

// WithRateLimit configures the per-token ingest rate limit (events/sec) and burst.
func WithRateLimit(ratePerSec float64, burst int) RegistryOption {
	return func(r *IngestTokenRegistry) {
		if ratePerSec > 0 {
			r.rateLimit = ratePerSec
		}
		if burst > 0 {
			r.rateBurst = burst
		}
	}
}

// WithRegistryClock overrides the clock used for issuance timestamps and rate limiting.
func WithRegistryClock(now func() time.Time) RegistryOption {
	return func(r *IngestTokenRegistry) {
		if now != nil {
			r.nowFn = now
		}
	}
}

// WithTokenTTL configures the lifetime of newly issued C9 ingest tokens (default 24h).
func WithTokenTTL(ttl time.Duration) RegistryOption {
	return func(r *IngestTokenRegistry) {
		if ttl > 0 {
			r.tokenTTL = ttl
		}
	}
}

// IngestTokenRegistry issues, validates (in constant time), and revokes per-workspace
// Zone 3 C9 ingest tokens bound strictly to one (workspace_id, session_id, agent_id).
type IngestTokenRegistry struct {
	rateLimit float64
	rateBurst int
	tokenTTL  time.Duration
	nowFn     func() time.Time

	mu             sync.RWMutex
	entries        []*tokenEntry
	revokedHashes  map[[32]byte]struct{}
	revokedHistory [][32]byte
}

// NewTokenRegistry constructs an empty IngestTokenRegistry.
func NewTokenRegistry(opts ...RegistryOption) *IngestTokenRegistry {
	r := &IngestTokenRegistry{
		rateLimit:     DefaultRateLimitPerSec,
		rateBurst:     DefaultRateLimitBurst,
		tokenTTL:      DefaultTokenTTL,
		nowFn:         func() time.Time { return time.Now().UTC() },
		revokedHashes: make(map[[32]byte]struct{}),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(r)
		}
	}
	return r
}

func (r *IngestTokenRegistry) now() time.Time {
	if r != nil && r.nowFn != nil {
		return r.nowFn().UTC()
	}
	return time.Now().UTC()
}

// Issue mints a fresh 256-bit cryptographically random per-workspace ingest token
// bound strictly to (workspaceID, sessionID, agentID).
func (r *IngestTokenRegistry) Issue(workspaceID, sessionID, agentID string) (string, error) {
	wsID := strings.TrimSpace(workspaceID)
	sid := strings.TrimSpace(sessionID)
	aid := strings.TrimSpace(agentID)
	if wsID == "" || sid == "" || aid == "" {
		return "", fmt.Errorf("c9ingest: workspace_id, session_id, and agent_id are required")
	}

	var raw [tokenEntropyBytes]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("c9ingest: generate token entropy: %w", err)
	}
	tok := TokenPrefix + hex.EncodeToString(raw[:])
	now := r.now()
	var expiresAt time.Time
	if r.tokenTTL > 0 {
		expiresAt = now.Add(r.tokenTTL)
	}

	entry := &tokenEntry{
		token: tok,
		binding: TokenBinding{
			WorkspaceID: wsID,
			SessionID:   sid,
			AgentID:     aid,
			IssuedAt:    now,
			ExpiresAt:   expiresAt,
		},
		limiter:       newTokenBucket(r.rateLimit, r.rateBurst, now),
		ackSeqByRelay: make(map[string]int64),
	}

	r.mu.Lock()
	r.entries = append(r.entries, entry)
	r.mu.Unlock()
	return tok, nil
}

// Validate performs a constant-time lookup of rawToken across all active entries.
func (r *IngestTokenRegistry) Validate(rawToken string) (TokenBinding, bool) {
	entry, ok := r.lookupEntry(rawToken)
	if !ok {
		return TokenBinding{}, false
	}
	return entry.binding, true
}

func (r *IngestTokenRegistry) lookupEntry(rawToken string) (*tokenEntry, bool) {
	if r == nil {
		return nil, false
	}
	cand := []byte(strings.TrimSpace(rawToken))
	if len(cand) == 0 {
		return nil, false
	}

	r.mu.RLock()
	var matched *tokenEntry
	for _, e := range r.entries {
		if subtle.ConstantTimeCompare(cand, []byte(e.token)) == 1 {
			matched = e
		}
	}
	r.mu.RUnlock()

	if matched == nil || matched.isRevokedOrExpired(r.now()) {
		return nil, false
	}
	return matched, true
}

// Revoke removes a single active token using constant-time comparison, marks it
// revoked atomically (defeating in-flight TOCTOU), and records its hash so
// control-plane endpoints continue to identify it as a C9 ingest token.
func (r *IngestTokenRegistry) Revoke(rawToken string) bool {
	if r == nil {
		return false
	}
	cand := []byte(strings.TrimSpace(rawToken))
	if len(cand) == 0 {
		return false
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	idx := -1
	for i, e := range r.entries {
		if subtle.ConstantTimeCompare(cand, []byte(e.token)) == 1 {
			idx = i
		}
	}
	if idx < 0 {
		return false
	}
	r.entries[idx].revoked.Store(true)
	r.rememberRevokedLocked(r.entries[idx].token)
	r.entries = append(r.entries[:idx], r.entries[idx+1:]...)
	return true
}

// RevokeSession revokes all active ingest tokens bound to sessionID (e.g. on session sleep/end).
func (r *IngestTokenRegistry) RevokeSession(sessionID string) int {
	if r == nil {
		return 0
	}
	sid := strings.TrimSpace(sessionID)
	if sid == "" {
		return 0
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	kept := r.entries[:0]
	revoked := 0
	for _, e := range r.entries {
		if e.binding.SessionID == sid {
			e.revoked.Store(true)
			r.rememberRevokedLocked(e.token)
			revoked++
			continue
		}
		kept = append(kept, e)
	}
	for i := len(kept); i < len(r.entries); i++ {
		r.entries[i] = nil
	}
	r.entries = kept
	return revoked
}

// RevokeExpired prunes and revokes all tokens whose TTL has elapsed.
func (r *IngestTokenRegistry) RevokeExpired() int {
	if r == nil {
		return 0
	}
	now := r.now()

	r.mu.Lock()
	defer r.mu.Unlock()

	kept := r.entries[:0]
	expired := 0
	for _, e := range r.entries {
		if e.isRevokedOrExpired(now) {
			e.revoked.Store(true)
			r.rememberRevokedLocked(e.token)
			expired++
			continue
		}
		kept = append(kept, e)
	}
	for i := len(kept); i < len(r.entries); i++ {
		r.entries[i] = nil
	}
	r.entries = kept
	return expired
}

// LastKeepalive returns the most recent keepalive timestamp recorded for rawToken, if any.
func (r *IngestTokenRegistry) LastKeepalive(rawToken string) (time.Time, bool) {
	entry, ok := r.lookupEntry(rawToken)
	if !ok {
		return time.Time{}, false
	}
	ts := entry.lastKeepaliveTime()
	return ts, !ts.IsZero()
}

// ActiveCount returns the number of currently active ingest tokens.
func (r *IngestTokenRegistry) ActiveCount() int {
	if r == nil {
		return 0
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.entries)
}

// ActiveTokens returns a copy of all currently active raw C9 ingest token values
// for in-process secret scrubbing (never logged or persisted).
func (r *IngestTokenRegistry) ActiveTokens() []string {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if len(r.entries) == 0 {
		return nil
	}
	out := make([]string, 0, len(r.entries))
	for _, e := range r.entries {
		if e != nil && !e.revoked.Load() && e.token != "" {
			out = append(out, e.token)
		}
	}
	return out
}

// IsKnownToken reports whether rawToken is a Zone 3 C9 ingest token (active,
// recently revoked, or carrying the reserved TokenPrefix). Control-plane servers
// use this to reject any C9 token with 403 Forbidden on every control-plane route.
func (r *IngestTokenRegistry) IsKnownToken(rawToken string) bool {
	tok := strings.TrimSpace(rawToken)
	if tok == "" {
		return false
	}
	if HasIngestTokenPrefix(tok) {
		return true
	}
	if _, ok := r.lookupEntry(tok); ok {
		return true
	}
	if r == nil {
		return false
	}
	sum := sha256.Sum256([]byte(tok))
	r.mu.RLock()
	_, wasRevoked := r.revokedHashes[sum]
	r.mu.RUnlock()
	return wasRevoked
}

func (r *IngestTokenRegistry) rememberRevokedLocked(tok string) {
	sum := sha256.Sum256([]byte(tok))
	if _, exists := r.revokedHashes[sum]; exists {
		return
	}
	if len(r.revokedHistory) >= maxRevokedHashesTracked {
		evict := r.revokedHistory[0]
		r.revokedHistory = r.revokedHistory[1:]
		delete(r.revokedHashes, evict)
	}
	r.revokedHashes[sum] = struct{}{}
	r.revokedHistory = append(r.revokedHistory, sum)
}
