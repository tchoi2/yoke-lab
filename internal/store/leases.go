package store

import (
	"database/sql"
	"errors"
	"fmt"
	"math"
	"time"
)

var (
	// ErrLeaseLost indicates a renew failed because the lease no longer matches (holder_id, fence_token).
	ErrLeaseLost = errors.New("session lease lost")
)

// leaseTimeLayout is fixed-width 9-digit UTC RFC3339Nano so that lexicographical
// ordering in SQL (both SQLite and Postgres TEXT columns) always matches chronological order.
const leaseTimeLayout = "2006-01-02T15:04:05.000000000Z"

func formatLeaseTime(t time.Time) string {
	return t.UTC().Format(leaseTimeLayout)
}

// SessionLease represents the single-writer lease on a session key (Component #2).
type SessionLease struct {
	SessionKey string `json:"session_key"`
	HolderID   string `json:"holder_id"`
	Mode       string `json:"mode"` // "headless" | "pty"
	FenceToken int64  `json:"fence_token"`
	AcquiredAt string `json:"acquired_at"`
	ExpiresAt  string `json:"expires_at"`
}

const leasesSchemaSQL = `
CREATE TABLE IF NOT EXISTS session_leases (
    session_key TEXT PRIMARY KEY,
    holder_id   TEXT NOT NULL,
    mode        TEXT NOT NULL CHECK (mode IN ('headless','pty')),
    fence_token INTEGER NOT NULL DEFAULT 1,
    acquired_at TEXT NOT NULL,
    expires_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cost_watermarks (
    harness           TEXT NOT NULL,
    native_session_id TEXT NOT NULL,
    prev_total_usd    REAL NOT NULL DEFAULT 0.0,
    updated_at        TEXT NOT NULL,
    PRIMARY KEY (harness, native_session_id)
);
`

func migrateLeasesSchema(db *sql.DB) error {
	if _, err := db.Exec(leasesSchemaSQL); err != nil {
		return fmt.Errorf("create leases/watermarks schema: %w", err)
	}
	return nil
}

// AcquireSessionLease atomically acquires or re-acquires the single-writer lease for sessionKey.
// Returns ErrLeaseHeld if another holder holds a non-expired lease.
func (d *DaemonStore) AcquireSessionLease(sessionKey, holderID, mode string, ttl time.Duration, now time.Time) (SessionLease, error) {
	if sessionKey == "" {
		return SessionLease{}, fmt.Errorf("acquire session lease: empty session_key")
	}
	if holderID == "" {
		return SessionLease{}, fmt.Errorf("acquire session lease: empty holder_id")
	}
	if mode != "headless" && mode != "pty" {
		return SessionLease{}, fmt.Errorf("acquire session lease: invalid mode %q", mode)
	}
	if ttl <= 0 {
		return SessionLease{}, fmt.Errorf("acquire session lease: ttl must be positive")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	nowStr := formatLeaseTime(now)
	expStr := formatLeaseTime(now.Add(ttl))

	var l SessionLease
	err := d.db.QueryRow(`
		INSERT INTO session_leases (session_key, holder_id, mode, fence_token, acquired_at, expires_at)
		VALUES (?, ?, ?, 1, ?, ?)
		ON CONFLICT(session_key) DO UPDATE SET
			holder_id   = excluded.holder_id,
			mode        = excluded.mode,
			fence_token = session_leases.fence_token + 1,
			acquired_at = excluded.acquired_at,
			expires_at  = excluded.expires_at
		WHERE session_leases.expires_at < ? OR session_leases.holder_id = ?
		RETURNING session_key, holder_id, mode, fence_token, acquired_at, expires_at`,
		sessionKey, holderID, mode, nowStr, expStr, nowStr, holderID,
	).Scan(&l.SessionKey, &l.HolderID, &l.Mode, &l.FenceToken, &l.AcquiredAt, &l.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return SessionLease{}, ErrLeaseHeld
	}
	if err != nil {
		return SessionLease{}, err
	}
	return l, nil
}

// RenewSessionLease extends expires_at for an existing lease matching (sessionKey, holderID, fenceToken).
// Returns ErrLeaseLost if no matching row exists.
func (d *DaemonStore) RenewSessionLease(sessionKey, holderID string, fenceToken int64, ttl time.Duration, now time.Time) (SessionLease, error) {
	if ttl <= 0 {
		return SessionLease{}, fmt.Errorf("renew session lease: ttl must be positive")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	expStr := formatLeaseTime(now.Add(ttl))

	var l SessionLease
	err := d.db.QueryRow(`
		UPDATE session_leases
		SET expires_at = ?
		WHERE session_key = ? AND holder_id = ? AND fence_token = ?
		RETURNING session_key, holder_id, mode, fence_token, acquired_at, expires_at`,
		expStr, sessionKey, holderID, fenceToken,
	).Scan(&l.SessionKey, &l.HolderID, &l.Mode, &l.FenceToken, &l.AcquiredAt, &l.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return SessionLease{}, ErrLeaseLost
	}
	if err != nil {
		return SessionLease{}, err
	}
	return l, nil
}

// ReleaseSessionLease deletes the lease only if (sessionKey, holderID, fenceToken) matches,
// ensuring a stale holder can never clear a replacement holder's lease.
func (d *DaemonStore) ReleaseSessionLease(sessionKey, holderID string, fenceToken int64) error {
	_, err := d.db.Exec(`
		DELETE FROM session_leases
		WHERE session_key = ? AND holder_id = ? AND fence_token = ?`,
		sessionKey, holderID, fenceToken,
	)
	return err
}

// GetSessionLease returns the current lease row for sessionKey or ErrNotFound if absent.
func (d *DaemonStore) GetSessionLease(sessionKey string) (SessionLease, error) {
	var l SessionLease
	err := d.db.QueryRow(`
		SELECT session_key, holder_id, mode, fence_token, acquired_at, expires_at
		FROM session_leases
		WHERE session_key = ?`,
		sessionKey,
	).Scan(&l.SessionKey, &l.HolderID, &l.Mode, &l.FenceToken, &l.AcquiredAt, &l.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return SessionLease{}, fmt.Errorf("session lease %q: %w", sessionKey, ErrNotFound)
	}
	if err != nil {
		return SessionLease{}, err
	}
	return l, nil
}

// GetCostWatermark returns the persisted cumulative USD watermark for (harness, nativeSessionID).
func (d *DaemonStore) GetCostWatermark(harness, nativeSessionID string) (prevTotalUSD float64, found bool, err error) {
	if harness == "" || nativeSessionID == "" {
		return 0, false, nil
	}
	err = d.db.QueryRow(`
		SELECT prev_total_usd
		FROM cost_watermarks
		WHERE harness = ? AND native_session_id = ?`,
		harness, nativeSessionID,
	).Scan(&prevTotalUSD)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return prevTotalUSD, true, nil
}

// RecordCumulativeCost computes the per-turn delta USD against the persisted watermark for
// (harness, nativeSessionID) atomically in one transaction.
//
// Rules:
//   - No prior row: delta = max(0, curTotalUSD), reset = false, inserts watermark.
//   - curTotalUSD >= prev: delta = curTotalUSD - prev, reset = false, updates watermark.
//   - curTotalUSD < prev (fresh process reporting from zero): delta = max(0, curTotalUSD), reset = true, updates watermark.
func (d *DaemonStore) RecordCumulativeCost(harness, nativeSessionID string, curTotalUSD float64, now time.Time) (deltaUSD float64, reset bool, err error) {
	if harness == "" {
		return 0, false, fmt.Errorf("record cumulative cost: empty harness")
	}
	if nativeSessionID == "" {
		return 0, false, fmt.Errorf("record cumulative cost: empty native_session_id")
	}
	if math.IsNaN(curTotalUSD) || math.IsInf(curTotalUSD, 0) || curTotalUSD < 0 {
		curTotalUSD = 0
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)

	tx, err := d.db.Begin()
	if err != nil {
		return 0, false, err
	}
	defer func() { _ = tx.Rollback() }()

	var prev float64
	err = tx.QueryRow(`
		SELECT prev_total_usd
		FROM cost_watermarks
		WHERE harness = ? AND native_session_id = ?`,
		harness, nativeSessionID,
	).Scan(&prev)

	switch {
	case errors.Is(err, sql.ErrNoRows):
		deltaUSD = curTotalUSD
		reset = false
		if _, err := tx.Exec(`
			INSERT INTO cost_watermarks (harness, native_session_id, prev_total_usd, updated_at)
			VALUES (?, ?, ?, ?)`,
			harness, nativeSessionID, curTotalUSD, nowStr,
		); err != nil {
			return 0, false, err
		}
	case err != nil:
		return 0, false, err
	default:
		if curTotalUSD >= prev {
			deltaUSD = curTotalUSD - prev
			reset = false
		} else {
			deltaUSD = curTotalUSD
			reset = true
		}
		if _, err := tx.Exec(`
			UPDATE cost_watermarks
			SET prev_total_usd = ?, updated_at = ?
			WHERE harness = ? AND native_session_id = ?`,
			curTotalUSD, nowStr, harness, nativeSessionID,
		); err != nil {
			return 0, false, err
		}
	}

	if err := tx.Commit(); err != nil {
		return 0, false, err
	}
	return deltaUSD, reset, nil
}
