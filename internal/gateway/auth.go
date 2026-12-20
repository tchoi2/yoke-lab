package gateway

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
)

const (
	SessionCookieName = "__yoke_gw_session"
	CSRFCookieName    = "__yoke_gw_csrf"
	SessionTTL        = 7 * 24 * time.Hour

	argonMemory  = 64 * 1024
	argonTime    = 3
	argonThreads = 4
	argonKeyLen  = 32
)

// UserRecord describes one human account in `/etc/yoke-lab/users.json`.
type UserRecord struct {
	Username      string   `json:"username"`
	Email         string   `json:"email,omitempty"`
	DisplayName   string   `json:"display_name,omitempty"`
	Role          string   `json:"role"`          // "admin" | "member" | "guest"
	Priority      string   `json:"priority"`      // "P0" | "P1" | "P2"
	PasswordHash  string   `json:"password_hash"` // PHC Argon2id or Open WebUI bcrypt ($2a$/$2b$)
	LocalOnly     bool     `json:"local_only,omitempty"`
	AgyEnabled    bool     `json:"agy_enabled,omitempty"`
	AllowedVaults []string `json:"allowed_vaults,omitempty"`
}

// HashPassword encodes plaintext password as a PHC-formatted Argon2id hash.
func HashPassword(password string) (string, error) {
	if len(password) < 8 {
		return "", errors.New("password must be at least 8 characters")
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	hash := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return fmt.Sprintf(
		"$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		argonMemory,
		argonTime,
		argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash),
	), nil
}

// VerifyPassword verifies plaintext password against either a PHC Argon2id hash
// or an imported Open WebUI bcrypt ($2a$/$2b$/$2y$) hash.
func VerifyPassword(password, encoded string) bool {
	enc := strings.TrimSpace(encoded)
	if strings.HasPrefix(enc, "$2a$") || strings.HasPrefix(enc, "$2b$") || strings.HasPrefix(enc, "$2y$") {
		return bcrypt.CompareHashAndPassword([]byte(enc), []byte(password)) == nil
	}
	parts := strings.Split(enc, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	var mem uint32
	var iter uint32
	var par uint8
	for _, kv := range strings.Split(parts[3], ",") {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			return false
		}
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return false
		}
		switch k {
		case "m":
			mem = uint32(n)
		case "t":
			iter = uint32(n)
		case "p":
			par = uint8(n)
		}
	}
	if mem == 0 || iter == 0 || par == 0 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) == 0 {
		return false
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(expected) == 0 {
		return false
	}
	actual := argon2.IDKey([]byte(password), salt, iter, mem, par, uint32(len(expected)))
	return subtle.ConstantTimeCompare(actual, expected) == 1
}

// LoadUsersFile reads `/etc/yoke-lab/users.json` supporting either a JSON array
// or an object keyed by username.
func LoadUsersFile(path string) (map[string]UserRecord, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	out := make(map[string]UserRecord)
	var list []UserRecord
	if err := json.Unmarshal(b, &list); err == nil && len(list) > 0 {
		for _, u := range list {
			name := strings.ToLower(strings.TrimSpace(u.Username))
			if name != "" {
				u.Username = name
				out[name] = u
			}
		}
		return out, nil
	}
	var obj struct {
		Users []UserRecord `json:"users"`
	}
	if err := json.Unmarshal(b, &obj); err == nil && len(obj.Users) > 0 {
		for _, u := range obj.Users {
			name := strings.ToLower(strings.TrimSpace(u.Username))
			if name != "" {
				u.Username = name
				out[name] = u
			}
		}
		return out, nil
	}
	var m map[string]UserRecord
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("parse users.json: %w", err)
	}
	for k, u := range m {
		name := strings.ToLower(strings.TrimSpace(u.Username))
		if name == "" {
			name = strings.ToLower(strings.TrimSpace(k))
		}
		u.Username = name
		out[name] = u
	}
	return out, nil
}

type Session struct {
	Token     string
	CSRFToken string
	User      UserRecord
	ExpiresAt time.Time
}

type SessionStore struct {
	mu       sync.RWMutex
	sessions map[string]Session
}

func NewSessionStore() *SessionStore {
	return &SessionStore{sessions: make(map[string]Session)}
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (s *SessionStore) Create(u UserRecord) Session {
	sess := Session{
		Token:     randomHex(32),
		CSRFToken: randomHex(24),
		User:      u,
		ExpiresAt: time.Now().Add(SessionTTL),
	}
	s.mu.Lock()
	s.sessions[sess.Token] = sess
	s.mu.Unlock()
	return sess
}

func (s *SessionStore) Get(token string) (Session, bool) {
	tok := strings.TrimSpace(token)
	if tok == "" {
		return Session{}, false
	}
	s.mu.RLock()
	sess, ok := s.sessions[tok]
	s.mu.RUnlock()
	if !ok {
		return Session{}, false
	}
	if time.Now().After(sess.ExpiresAt) {
		s.Delete(tok)
		return Session{}, false
	}
	return sess, true
}

func (s *SessionStore) Delete(token string) {
	s.mu.Lock()
	delete(s.sessions, strings.TrimSpace(token))
	s.mu.Unlock()
}

type loginRateLimiter struct {
	mu       sync.Mutex
	attempts map[string][]time.Time
	limit    int
	window   time.Duration
}

func newLoginRateLimiter(limit int, window time.Duration) *loginRateLimiter {
	return &loginRateLimiter{
		attempts: make(map[string][]time.Time),
		limit:    limit,
		window:   window,
	}
}

func (rl *loginRateLimiter) Allow(key string) bool {
	now := time.Now()
	cutoff := now.Add(-rl.window)
	rl.mu.Lock()
	defer rl.mu.Unlock()
	prev := rl.attempts[key]
	kept := prev[:0]
	for _, ts := range prev {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= rl.limit {
		rl.attempts[key] = kept
		return false
	}
	rl.attempts[key] = append(kept, now)
	return true
}
