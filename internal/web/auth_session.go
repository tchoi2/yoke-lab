package web

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/tchoi2/yoke/internal/api"
	"github.com/tchoi2/yoke/internal/store"
)

const (
	// LoginNonceTTL is the lifetime of a single-use `yoke web` login nonce.
	LoginNonceTTL = 60 * time.Second
	// UISessionIdleTTL is the server-side idle expiry of a Web UI browser session.
	UISessionIdleTTL = 12 * time.Hour
	// UISessionAbsoluteTTL is the server-side hard maximum lifetime of a Web UI browser session.
	UISessionAbsoluteTTL = 7 * 24 * time.Hour
	// UISessionTouchInterval throttles persistent last_seen_at writes to at most once per minute per session.
	UISessionTouchInterval = time.Minute
	// defaultStreamExpiryCheckInterval is how often open session-authenticated SSE streams verify
	// that their backing UI session has not expired.
	defaultStreamExpiryCheckInterval = 5 * time.Second

	uiSessionCookieName    = "yoke_ui_session"
	uiSessionTimeFormat    = "2006-01-02T15:04:05.000000000Z"
	daemonMetaAuthTokHashK = "ui_sessions_auth_token_hash"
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

type uiMemorySession struct {
	TokenHash         string
	OwnerPrincipal    string
	CreatedAt         time.Time
	LastSeenAt        time.Time
	ExpiresAt         time.Time
	AbsoluteExpiresAt time.Time
}

type uiAuthStore struct {
	mu                        sync.Mutex
	now                       func() time.Time
	store                     store.Store
	nonces                    map[string]loginNonceRecord
	sessions                  map[string]*uiMemorySession
	lastTouch                 map[string]time.Time
	activeStreams             map[string]map[uint64]context.CancelFunc
	nextStreamID              uint64
	streamExpiryCheckInterval time.Duration
}

func newUIAuthStore(st store.Store) *uiAuthStore {
	return &uiAuthStore{
		now:                       time.Now,
		store:                     st,
		nonces:                    make(map[string]loginNonceRecord),
		sessions:                  make(map[string]*uiMemorySession),
		lastTouch:                 make(map[string]time.Time),
		activeStreams:             make(map[string]map[uint64]context.CancelFunc),
		streamExpiryCheckInterval: defaultStreamExpiryCheckInterval,
	}
}

func randomHex32() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("crypto/rand: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

func hashUISessionToken(sessionID string) string {
	sum := sha256.Sum256([]byte("yoke-ui-session-v1:" + sessionID))
	return hex.EncodeToString(sum[:])
}

func deriveUISessionCSRF(sessionID string) string {
	mac := hmac.New(sha256.New, []byte(sessionID))
	_, _ = mac.Write([]byte("yoke-ui-csrf-v1"))
	return hex.EncodeToString(mac.Sum(nil))
}

func hashAuthTokenForMeta(authToken string) string {
	sum := sha256.Sum256([]byte("yoke-auth-token-meta-v1:" + authToken))
	return hex.EncodeToString(sum[:])
}

func (a *uiAuthStore) nowUTC() time.Time {
	if a == nil {
		return time.Now().UTC()
	}
	a.mu.Lock()
	fn := a.now
	a.mu.Unlock()
	if fn != nil {
		return fn().UTC()
	}
	return time.Now().UTC()
}

func (a *uiAuthStore) pruneMemoryLocked(now time.Time) {
	for k, rec := range a.nonces {
		if now.After(rec.ExpiresAt) {
			delete(a.nonces, k)
		}
	}
	for k, sess := range a.sessions {
		if now.After(sess.ExpiresAt) || now.After(sess.AbsoluteExpiresAt) ||
			now.Sub(sess.CreatedAt) > UISessionAbsoluteTTL || now.Sub(sess.LastSeenAt) > UISessionIdleTTL {
			delete(a.sessions, k)
			delete(a.lastTouch, k)
		}
	}
	for k, ts := range a.lastTouch {
		if now.Sub(ts) > UISessionIdleTTL {
			delete(a.lastTouch, k)
		}
	}
}

// SyncAuthTokenHash stores a SHA-256 hash of authToken in daemon_meta (never plaintext).
// When the hash differs from the previously stored hash on startup, all persisted UI
// sessions are wiped so rotating or setting/clearing auth_token revokes prior browser cookies.
func (a *uiAuthStore) SyncAuthTokenHash(authToken string) error {
	if a == nil || a.store == nil {
		return nil
	}
	wantHash := hashAuthTokenForMeta(authToken)
	prevHash, err := a.store.GetDaemonMeta(daemonMetaAuthTokHashK)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("read auth token metadata: %w", err)
	}
	if err == nil && prevHash != wantHash {
		if _, derr := a.store.DeleteAllUISessions(); derr != nil {
			return fmt.Errorf("wipe ui sessions after auth_token change: %w", derr)
		}
		a.mu.Lock()
		clear(a.sessions)
		clear(a.lastTouch)
		a.mu.Unlock()
		a.cancelAllStreams()
	}
	if err != nil || prevHash != wantHash {
		if serr := a.store.SetDaemonMeta(daemonMetaAuthTokHashK, wantHash); serr != nil {
			return fmt.Errorf("persist auth token metadata hash: %w", serr)
		}
	}
	return nil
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
	a.pruneMemoryLocked(now)
	a.nonces[tok] = loginNonceRecord{
		OwnerPrincipal: owner,
		ExpiresAt:      exp,
	}
	a.mu.Unlock()
	if a.store != nil {
		_, _ = a.store.PruneExpiredUISessions(now)
	}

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

// CreateSession mints a fresh per-login UI session with its own random session ID and
// HMAC-derived CSRF token, persisting only the SHA-256 session token hash to daemon.db.
func (a *uiAuthStore) CreateSession(ownerPrincipal string) (uiSessionRecord, error) {
	owner := strings.TrimSpace(ownerPrincipal)
	if owner == "" {
		return uiSessionRecord{}, fmt.Errorf("owner principal is required")
	}
	sid, err := randomHex32()
	if err != nil {
		return uiSessionRecord{}, err
	}
	tokenHash := hashUISessionToken(sid)
	csrf := deriveUISessionCSRF(sid)

	now := a.nowUTC()
	expiresAt := now.Add(UISessionIdleTTL)
	absExpiresAt := now.Add(UISessionAbsoluteTTL)

	if a.store != nil {
		_, _ = a.store.PruneExpiredUISessions(now)
		if err := a.store.CreateUISession(store.UISession{
			TokenHash:         tokenHash,
			Principal:         owner,
			CreatedAt:         now.Format(uiSessionTimeFormat),
			LastSeenAt:        now.Format(uiSessionTimeFormat),
			ExpiresAt:         expiresAt.Format(uiSessionTimeFormat),
			AbsoluteExpiresAt: absExpiresAt.Format(uiSessionTimeFormat),
		}); err != nil {
			return uiSessionRecord{}, fmt.Errorf("persist ui session: %w", err)
		}
		a.mu.Lock()
		a.pruneMemoryLocked(now)
		a.lastTouch[tokenHash] = now
		a.mu.Unlock()
	} else {
		a.mu.Lock()
		a.pruneMemoryLocked(now)
		a.sessions[tokenHash] = &uiMemorySession{
			TokenHash:         tokenHash,
			OwnerPrincipal:    owner,
			CreatedAt:         now,
			LastSeenAt:        now,
			ExpiresAt:         expiresAt,
			AbsoluteExpiresAt: absExpiresAt,
		}
		a.lastTouch[tokenHash] = now
		a.mu.Unlock()
	}

	return uiSessionRecord{
		ID:             sid,
		CSRFToken:      csrf,
		OwnerPrincipal: owner,
		CreatedAt:      now,
		LastSeenAt:     now,
	}, nil
}

// ValidateSession verifies a session ID is active, within idle (12h) and absolute (7d) bounds,
// and updates LastSeenAt / ExpiresAt at most once per UISessionTouchInterval (1m) per session
// without holding the global auth mutex across SQLite I/O.
func (a *uiAuthStore) ValidateSession(sessionID string) (uiSessionRecord, bool) {
	sid := strings.TrimSpace(sessionID)
	if sid == "" {
		return uiSessionRecord{}, false
	}
	tokenHash := hashUISessionToken(sid)
	expectedCSRF := deriveUISessionCSRF(sid)
	now := a.nowUTC()

	if a.store != nil {
		row, err := a.store.GetUISession(tokenHash)
		if err != nil {
			return uiSessionRecord{}, false
		}
		createdAt, err1 := time.Parse(time.RFC3339Nano, row.CreatedAt)
		lastSeenAt, err2 := time.Parse(time.RFC3339Nano, row.LastSeenAt)
		expiresAt, err3 := time.Parse(time.RFC3339Nano, row.ExpiresAt)
		absExpiresAt, err4 := time.Parse(time.RFC3339Nano, row.AbsoluteExpiresAt)
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
			_ = a.store.DeleteUISession(tokenHash)
			a.mu.Lock()
			delete(a.lastTouch, tokenHash)
			a.mu.Unlock()
			return uiSessionRecord{}, false
		}
		if now.After(expiresAt) || now.After(absExpiresAt) ||
			now.Sub(createdAt) > UISessionAbsoluteTTL || now.Sub(lastSeenAt) > UISessionIdleTTL {
			_ = a.store.DeleteUISession(tokenHash)
			a.mu.Lock()
			delete(a.lastTouch, tokenHash)
			a.mu.Unlock()
			return uiSessionRecord{}, false
		}

		// Throttle persistent last_seen writes to at most once per minute per session,
		// performing SQLite I/O strictly outside a.mu.
		a.mu.Lock()
		prevTouch := lastSeenAt
		if memTouch, ok := a.lastTouch[tokenHash]; ok && memTouch.After(prevTouch) {
			prevTouch = memTouch
		}
		needTouch := now.Sub(prevTouch) >= UISessionTouchInterval
		if needTouch {
			a.lastTouch[tokenHash] = now
		}
		a.mu.Unlock()

		effectiveLastSeen := prevTouch
		if needTouch {
			nextExp := now.Add(UISessionIdleTTL)
			if nextExp.After(absExpiresAt) {
				nextExp = absExpiresAt
			}
			if terr := a.store.TouchUISession(tokenHash, now, nextExp); terr != nil {
				// Revert optimistic timestamp if DB touch failed so the next request retries.
				a.mu.Lock()
				if cur, ok := a.lastTouch[tokenHash]; ok && cur.Equal(now) {
					a.lastTouch[tokenHash] = prevTouch
				}
				a.mu.Unlock()
			} else {
				effectiveLastSeen = now
			}
		}

		return uiSessionRecord{
			ID:             sid,
			CSRFToken:      expectedCSRF,
			OwnerPrincipal: row.Principal,
			CreatedAt:      createdAt,
			LastSeenAt:     effectiveLastSeen,
		}, true
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	rec, ok := a.sessions[tokenHash]
	if !ok {
		return uiSessionRecord{}, false
	}
	if now.After(rec.ExpiresAt) || now.After(rec.AbsoluteExpiresAt) ||
		now.Sub(rec.CreatedAt) > UISessionAbsoluteTTL || now.Sub(rec.LastSeenAt) > UISessionIdleTTL {
		delete(a.sessions, tokenHash)
		delete(a.lastTouch, tokenHash)
		return uiSessionRecord{}, false
	}
	if now.Sub(rec.LastSeenAt) >= UISessionTouchInterval {
		rec.LastSeenAt = now
		nextExp := now.Add(UISessionIdleTTL)
		if nextExp.After(rec.AbsoluteExpiresAt) {
			nextExp = rec.AbsoluteExpiresAt
		}
		rec.ExpiresAt = nextExp
		a.lastTouch[tokenHash] = now
	}
	return uiSessionRecord{
		ID:             sid,
		CSRFToken:      expectedCSRF,
		OwnerPrincipal: rec.OwnerPrincipal,
		CreatedAt:      rec.CreatedAt,
		LastSeenAt:     rec.LastSeenAt,
	}, true
}

// RevokeSession immediately invalidates a UI session server-side and closes any
// active SSE streams authenticated by that session.
func (a *uiAuthStore) RevokeSession(sessionID string) {
	sid := strings.TrimSpace(sessionID)
	if sid == "" {
		return
	}
	tokenHash := hashUISessionToken(sid)
	a.mu.Lock()
	delete(a.sessions, tokenHash)
	delete(a.lastTouch, tokenHash)
	a.mu.Unlock()
	if a.store != nil {
		_ = a.store.DeleteUISession(tokenHash)
	}
	a.cancelStreamsForHash(tokenHash)
}

// RevokeAllSessions immediately invalidates all active Web UI sessions (persistent and in-memory)
// and closes every open SSE stream authenticated by a Web UI session.
func (a *uiAuthStore) RevokeAllSessions() (int64, error) {
	a.mu.Lock()
	memCount := int64(len(a.sessions))
	clear(a.sessions)
	clear(a.lastTouch)
	a.mu.Unlock()
	var (
		n   int64
		err error
	)
	if a.store != nil {
		n, err = a.store.DeleteAllUISessions()
	} else {
		n = memCount
	}
	a.cancelAllStreams()
	if err != nil {
		return 0, err
	}
	return n, nil
}

func (a *uiAuthStore) cancelStreamsForHash(tokenHash string) {
	if a == nil || tokenHash == "" {
		return
	}
	a.mu.Lock()
	byID := a.activeStreams[tokenHash]
	delete(a.activeStreams, tokenHash)
	cancels := make([]context.CancelFunc, 0, len(byID))
	for _, fn := range byID {
		cancels = append(cancels, fn)
	}
	a.mu.Unlock()
	for _, fn := range cancels {
		fn()
	}
}

func (a *uiAuthStore) cancelAllStreams() {
	if a == nil {
		return
	}
	a.mu.Lock()
	var cancels []context.CancelFunc
	for _, byID := range a.activeStreams {
		for _, fn := range byID {
			cancels = append(cancels, fn)
		}
	}
	clear(a.activeStreams)
	a.mu.Unlock()
	for _, fn := range cancels {
		fn()
	}
}

// isSessionActiveReadOnly checks whether tokenHash still exists and is within
// idle and absolute expiry bounds without extending last_seen_at.
func (a *uiAuthStore) isSessionActiveReadOnly(tokenHash string) bool {
	if a == nil || tokenHash == "" {
		return false
	}
	now := a.nowUTC()
	if a.store != nil {
		row, err := a.store.GetUISession(tokenHash)
		if err != nil {
			return false
		}
		createdAt, err1 := time.Parse(time.RFC3339Nano, row.CreatedAt)
		lastSeenAt, err2 := time.Parse(time.RFC3339Nano, row.LastSeenAt)
		expiresAt, err3 := time.Parse(time.RFC3339Nano, row.ExpiresAt)
		absExpiresAt, err4 := time.Parse(time.RFC3339Nano, row.AbsoluteExpiresAt)
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil ||
			now.After(expiresAt) || now.After(absExpiresAt) ||
			now.Sub(createdAt) > UISessionAbsoluteTTL || now.Sub(lastSeenAt) > UISessionIdleTTL {
			_ = a.store.DeleteUISession(tokenHash)
			a.mu.Lock()
			delete(a.lastTouch, tokenHash)
			a.mu.Unlock()
			return false
		}
		return true
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	rec, ok := a.sessions[tokenHash]
	if !ok {
		return false
	}
	if now.After(rec.ExpiresAt) || now.After(rec.AbsoluteExpiresAt) ||
		now.Sub(rec.CreatedAt) > UISessionAbsoluteTTL || now.Sub(rec.LastSeenAt) > UISessionIdleTTL {
		delete(a.sessions, tokenHash)
		delete(a.lastTouch, tokenHash)
		return false
	}
	return true
}

// RegisterSessionContext binds an open streaming request context to sessionID so
// session revocation (logout / logout --all / auth_token change) or session expiry
// immediately cancels and terminates the stream.
func (a *uiAuthStore) RegisterSessionContext(parent context.Context, sessionID string) (context.Context, func()) {
	sid := strings.TrimSpace(sessionID)
	if a == nil || sid == "" {
		return parent, func() {}
	}
	tokenHash := hashUISessionToken(sid)
	ctx, cancel := context.WithCancel(parent)

	a.mu.Lock()
	a.nextStreamID++
	id := a.nextStreamID
	if a.activeStreams[tokenHash] == nil {
		a.activeStreams[tokenHash] = make(map[uint64]context.CancelFunc)
	}
	a.activeStreams[tokenHash][id] = cancel
	interval := a.streamExpiryCheckInterval
	a.mu.Unlock()

	done := make(chan struct{})
	if interval > 0 {
		go func() {
			ticker := time.NewTicker(interval)
			defer ticker.Stop()
			for {
				select {
				case <-done:
					return
				case <-ctx.Done():
					return
				case <-ticker.C:
					if !a.isSessionActiveReadOnly(tokenHash) {
						cancel()
						return
					}
				}
			}
		}()
	}

	var once sync.Once
	release := func() {
		once.Do(func() {
			close(done)
			a.mu.Lock()
			if byID := a.activeStreams[tokenHash]; byID != nil {
				delete(byID, id)
				if len(byID) == 0 {
					delete(a.activeStreams, tokenHash)
				}
			}
			a.mu.Unlock()
			cancel()
		})
	}
	return ctx, release
}

func csrfMatches(expected, got string) bool {
	if expected == "" || got == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(expected), []byte(got)) == 1
}
