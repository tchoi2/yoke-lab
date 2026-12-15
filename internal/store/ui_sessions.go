package store

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

const uiSessionTimeFormat = "2006-01-02T15:04:05.000000000Z"

const uiSessionsSchemaSQL = `
CREATE TABLE IF NOT EXISTS ui_sessions (
    token_hash          TEXT PRIMARY KEY,
    principal           TEXT NOT NULL,
    created_at          TEXT NOT NULL,
    last_seen_at        TEXT NOT NULL,
    expires_at          TEXT NOT NULL,
    absolute_expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ui_sessions_expires ON ui_sessions(expires_at, absolute_expires_at);

CREATE TABLE IF NOT EXISTS daemon_meta (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
`

// UISession persists a Web UI browser session using only the SHA-256 hash of
// the session cookie token (never plaintext credentials; CSRF is HMAC-derived).
type UISession struct {
	TokenHash         string
	Principal         string
	CreatedAt         string
	LastSeenAt        string
	ExpiresAt         string
	AbsoluteExpiresAt string
}

func migrateUISessionsSchema(db *sql.DB) error {
	if _, err := db.Exec(uiSessionsSchemaSQL); err != nil {
		return fmt.Errorf("create ui_sessions/daemon_meta tables: %w", err)
	}
	// Safely drop legacy redundant csrf_hash column if upgrading an existing daemon.db.
	rows, err := db.Query(`PRAGMA table_info(ui_sessions)`)
	if err != nil {
		return fmt.Errorf("inspect ui_sessions columns: %w", err)
	}
	hasCSRFHash := false
	for rows.Next() {
		var (
			cid        int
			name, ctyp string
			notnull    int
			dflt       sql.NullString
			pk         int
		)
		if scanErr := rows.Scan(&cid, &name, &ctyp, &notnull, &dflt, &pk); scanErr == nil && name == "csrf_hash" {
			hasCSRFHash = true
		}
	}
	_ = rows.Close()
	if hasCSRFHash {
		if _, err := db.Exec(`ALTER TABLE ui_sessions DROP COLUMN csrf_hash`); err != nil {
			return fmt.Errorf("drop legacy ui_sessions.csrf_hash column: %w", err)
		}
	}
	return nil
}

func formatUISessionTime(t time.Time) string {
	return t.UTC().Format(uiSessionTimeFormat)
}

func (d *DaemonStore) CreateUISession(sess UISession) error {
	if strings.TrimSpace(sess.TokenHash) == "" {
		return fmt.Errorf("ui session token_hash is required")
	}
	if strings.TrimSpace(sess.Principal) == "" {
		return fmt.Errorf("ui session principal is required")
	}
	_, err := d.db.Exec(`
		INSERT INTO ui_sessions (
			token_hash, principal, created_at, last_seen_at, expires_at, absolute_expires_at
		) VALUES (?, ?, ?, ?, ?, ?)`,
		sess.TokenHash,
		strings.TrimSpace(sess.Principal),
		sess.CreatedAt,
		sess.LastSeenAt,
		sess.ExpiresAt,
		sess.AbsoluteExpiresAt,
	)
	return err
}

func (d *DaemonStore) GetUISession(tokenHash string) (UISession, error) {
	th := strings.TrimSpace(tokenHash)
	if th == "" {
		return UISession{}, ErrNotFound
	}
	var sess UISession
	err := d.db.QueryRow(`
		SELECT token_hash, principal, created_at, last_seen_at, expires_at, absolute_expires_at
		FROM ui_sessions
		WHERE token_hash = ?`, th).Scan(
		&sess.TokenHash,
		&sess.Principal,
		&sess.CreatedAt,
		&sess.LastSeenAt,
		&sess.ExpiresAt,
		&sess.AbsoluteExpiresAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return UISession{}, ErrNotFound
	}
	if err != nil {
		return UISession{}, err
	}
	return sess, nil
}

func (d *DaemonStore) TouchUISession(tokenHash string, lastSeenAt, expiresAt time.Time) error {
	th := strings.TrimSpace(tokenHash)
	if th == "" {
		return nil
	}
	_, err := d.db.Exec(`
		UPDATE ui_sessions
		SET last_seen_at = ?, expires_at = ?
		WHERE token_hash = ?`,
		formatUISessionTime(lastSeenAt),
		formatUISessionTime(expiresAt),
		th,
	)
	return err
}

func (d *DaemonStore) DeleteUISession(tokenHash string) error {
	th := strings.TrimSpace(tokenHash)
	if th == "" {
		return nil
	}
	_, err := d.db.Exec(`DELETE FROM ui_sessions WHERE token_hash = ?`, th)
	return err
}

func (d *DaemonStore) DeleteAllUISessions() (int64, error) {
	res, err := d.db.Exec(`DELETE FROM ui_sessions`)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

func (d *DaemonStore) PruneExpiredUISessions(now time.Time) (int64, error) {
	cutoff := formatUISessionTime(now)
	res, err := d.db.Exec(`
		DELETE FROM ui_sessions
		WHERE expires_at < ? OR absolute_expires_at < ?`,
		cutoff, cutoff,
	)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

func (d *DaemonStore) GetDaemonMeta(key string) (string, error) {
	k := strings.TrimSpace(key)
	if k == "" {
		return "", ErrNotFound
	}
	var val string
	err := d.db.QueryRow(`SELECT value FROM daemon_meta WHERE key = ?`, k).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	return val, nil
}

func (d *DaemonStore) SetDaemonMeta(key, value string) error {
	k := strings.TrimSpace(key)
	if k == "" {
		return fmt.Errorf("daemon_meta key is required")
	}
	_, err := d.db.Exec(`
		INSERT INTO daemon_meta (key, value, updated_at)
		VALUES (?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET
			value = excluded.value,
			updated_at = excluded.updated_at`,
		k, value, formatUISessionTime(time.Now().UTC()),
	)
	return err
}
