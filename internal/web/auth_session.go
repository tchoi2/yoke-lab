package web

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/tchoi2/yoke/internal/api"
)

const (
	// LoginNonceTTL is the lifetime of a single-use `yoke web` login nonce.
	LoginNonceTTL = 60 * time.Second
	// UISessionIdleTTL is the server-side idle expiry of a Web UI browser session.
	UISessionIdleTTL = 12 * time.Hour
	// UISessionAbsoluteTTL is the server-side hard maximum lifetime of a Web UI browser session.
	UISessionAbsoluteTTL = 7 * 24 * time.Hour

	uiSessionCookieName = "yoke_ui_session"
)

type loginNonceRecord struct {
	OwnerPrincipal string
	ExpiresAt      time.Time
}

type uiSessionRecord struct {
	ID             string
	CSRFToken      string
	OwnerPrincipal string
	CreatedAt      time.Time
	LastSeenAt     time.Time
}

type uiAuthStore struct {
	mu       sync.Mutex
	now      func() time.Time
	nonces   map[string]loginNonceRecord
	sessions map[string]*uiSessionRecord
}

func newUIAuthStore() *uiAuthStore {
	return &uiAuthStore{
		now:      time.Now,
		nonces:   make(map[string]loginNonceRecord),
		sessions: make(map[string]*uiSessionRecord),
	}
}

func randomHex32() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("crypto/rand: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

func (a *uiAuthStore) nowUTC() time.Time {
	if a != nil && a.now != nil {
		return a.now().UTC()
	}
	return time.Now().UTC()
}

func (a *uiAuthStore) pruneLocked(now time.Time) {
	for k, rec := range a.nonces {
		if now.After(rec.ExpiresAt) {
			delete(a.nonces, k)
		}
	}
	for k, sess := range a.sessions {
		if now.Sub(sess.CreatedAt) > UISessionAbsoluteTTL || now.Sub(sess.LastSeenAt) > UISessionIdleTTL {
			delete(a.sessions, k)
		}
	}
}

// MintLoginNonce generates a 32-byte single-use login nonce valid for 60 seconds.
func (a *uiAuthStore) MintLoginNonce(ownerPrincipal string) (api.WebLoginNonce, error) {
	owner := strings.TrimSpace(ownerPrincipal)
	if owner == "" {
		return api.WebLoginNonce{}, fmt.Errorf("owner principal is required")
	}
	tok, err := randomHex32()
	if err != nil {
		return api.WebLoginNonce{}, err
	}
	now := a.nowUTC()
	exp := now.Add(LoginNonceTTL)

	a.mu.Lock()
	a.pruneLocked(now)
	a.nonces[tok] = loginNonceRecord{
		OwnerPrincipal: owner,
		ExpiresAt:      exp,
	}
	a.mu.Unlock()

	return api.WebLoginNonce{
		Nonce:     tok,
		ExpiresAt: exp.Format(time.RFC3339),
		TTLSec:    int(LoginNonceTTL.Seconds()),
		LoginPath: "/ui/login?nonce=" + tok,
	}, nil
}

// ConsumeLoginNonce atomically validates and deletes a single-use login nonce.
func (a *uiAuthStore) ConsumeLoginNonce(nonce string) (string, bool) {
	key := strings.TrimSpace(nonce)
	if key == "" {
		return "", false
	}
	now := a.nowUTC()
	a.mu.Lock()
	defer a.mu.Unlock()
	rec, ok := a.nonces[key]
	if !ok {
		return "", false
	}
	// Always consume immediately (single-use even if expired).
	delete(a.nonces, key)
	if now.After(rec.ExpiresAt) {
		return "", false
	}
	return rec.OwnerPrincipal, true
}

// CreateSession mints a fresh per-login UI session with its own random session ID and CSRF token.
func (a *uiAuthStore) CreateSession(ownerPrincipal string) (uiSessionRecord, error) {
	sid, err := randomHex32()
	if err != nil {
		return uiSessionRecord{}, err
	}
	csrf, err := randomHex32()
	if err != nil {
		return uiSessionRecord{}, err
	}
	now := a.nowUTC()
	rec := &uiSessionRecord{
		ID:             sid,
		CSRFToken:      csrf,
		OwnerPrincipal: strings.TrimSpace(ownerPrincipal),
		CreatedAt:      now,
		LastSeenAt:     now,
	}
	a.mu.Lock()
	a.pruneLocked(now)
	a.sessions[sid] = rec
	a.mu.Unlock()
	return *rec, nil
}

// ValidateSession verifies a session ID is active, within idle (12h) and absolute (7d) bounds,
// and refreshes its LastSeenAt timestamp.
func (a *uiAuthStore) ValidateSession(sessionID string) (uiSessionRecord, bool) {
	sid := strings.TrimSpace(sessionID)
	if sid == "" {
		return uiSessionRecord{}, false
	}
	now := a.nowUTC()
	a.mu.Lock()
	defer a.mu.Unlock()
	rec, ok := a.sessions[sid]
	if !ok {
		return uiSessionRecord{}, false
	}
	if now.Sub(rec.CreatedAt) > UISessionAbsoluteTTL || now.Sub(rec.LastSeenAt) > UISessionIdleTTL {
		delete(a.sessions, sid)
		return uiSessionRecord{}, false
	}
	rec.LastSeenAt = now
	return *rec, true
}

// RevokeSession immediately invalidates a UI session server-side.
func (a *uiAuthStore) RevokeSession(sessionID string) {
	sid := strings.TrimSpace(sessionID)
	if sid == "" {
		return
	}
	a.mu.Lock()
	delete(a.sessions, sid)
	a.mu.Unlock()
}

func csrfMatches(expected, got string) bool {
	if expected == "" || got == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(expected), []byte(got)) == 1
}
