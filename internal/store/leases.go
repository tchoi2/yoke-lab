package store

import (
	"database/sql"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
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
	Mode       string `json:"mode"` // "headless" | "pty" | "orchestrator"
	Role       string `json:"role,omitempty"`
	FenceToken int64  `json:"fence_token"`
	AcquiredAt string `json:"acquired_at"`
	ExpiresAt  string `json:"expires_at"`
}

const leasesSchemaSQL = `
CREATE TABLE IF NOT EXISTS session_leases (
    session_key TEXT PRIMARY KEY,
    holder_id   TEXT NOT NULL,
    mode        TEXT NOT NULL CHECK (mode IN ('headless','pty','orchestrator')),
    role        TEXT NOT NULL DEFAULT '',
    fence_token INTEGER NOT NULL DEFAULT 1,
    acquired_at TEXT NOT NULL,
    expires_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_session_leases_mode_exp ON session_leases(mode, expires_at, role);

CREATE TABLE IF NOT EXISTS cost_watermarks (
    harness           TEXT NOT NULL,
    native_session_id TEXT NOT NULL,
    prev_total_usd    REAL NOT NULL DEFAULT 0.0,
    updated_at        TEXT NOT NULL,
    PRIMARY KEY (harness, native_session_id)
);
`

func migrateLeasesSchema(db *sql.DB) error {
	var existingDDL string
	err := db.QueryRow(`SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'session_leases'`).Scan(&existingDDL)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("inspect session_leases ddl: %w", err)
	}
	if err == nil && existingDDL != "" {
		hasOrchestrator := strings.Contains(existingDDL, "'orchestrator'")
		hasRole := strings.Contains(strings.ToLower(existingDDL), "role")
		if !hasOrchestrator || !hasRole {
			tx, berr := db.Begin()
			if berr != nil {
				return fmt.Errorf("begin session_leases upgrade: %w", berr)
			}
			defer func() { _ = tx.Rollback() }()

			if _, err := tx.Exec(`
				CREATE TABLE session_leases_v2 (
					session_key TEXT PRIMARY KEY,
					holder_id   TEXT NOT NULL,
					mode        TEXT NOT NULL CHECK (mode IN ('headless','pty','orchestrator')),
					role        TEXT NOT NULL DEFAULT '',
					fence_token INTEGER NOT NULL DEFAULT 1,
					acquired_at TEXT NOT NULL,
					expires_at  TEXT NOT NULL
				)`); err != nil {
				return fmt.Errorf("create session_leases_v2: %w", err)
			}
			copySQL := `
				INSERT INTO session_leases_v2 (session_key, holder_id, mode, role, fence_token, acquired_at, expires_at)
				SELECT session_key, holder_id, mode, '', fence_token, acquired_at, expires_at
				FROM session_leases`
			if hasRole {
				copySQL = `
				INSERT INTO session_leases_v2 (session_key, holder_id, mode, role, fence_token, acquired_at, expires_at)
				SELECT session_key, holder_id, mode, role, fence_token, acquired_at, expires_at
				FROM session_leases`
			}
			if _, err := tx.Exec(copySQL); err != nil {
				return fmt.Errorf("copy session_leases rows: %w", err)
			}
			if _, err := tx.Exec(`DROP TABLE session_leases`); err != nil {
				return fmt.Errorf("drop legacy session_leases: %w", err)
			}
			if _, err := tx.Exec(`ALTER TABLE session_leases_v2 RENAME TO session_leases`); err != nil {
				return fmt.Errorf("rename session_leases_v2: %w", err)
			}
			if err := tx.Commit(); err != nil {
				return fmt.Errorf("commit session_leases upgrade: %w", err)
			}
		}
	}

	if _, err := db.Exec(leasesSchemaSQL); err != nil {
		return fmt.Errorf("create leases/watermarks schema: %w", err)
	}
	return nil
}

// AcquireSessionLease atomically acquires or re-acquires the single-writer lease for sessionKey.
// Returns ErrLeaseHeld if another holder holds a non-expired lease.
func (d *DaemonStore) AcquireSessionLease(sessionKey, holderID, mode string, ttl time.Duration, now time.Time) (SessionLease, error) {
	return d.AcquireSessionLeaseWithRole(sessionKey, holderID, mode, "", ttl, now)
}

// AcquireSessionLeaseWithRole atomically acquires or re-acquires a lease tagged with the agent's role
// so the orchestrator can derive active role concurrency counts from DB state on startup/failover.
func (d *DaemonStore) AcquireSessionLeaseWithRole(sessionKey, holderID, mode, role string, ttl time.Duration, now time.Time) (SessionLease, error) {
	if sessionKey == "" {
		return SessionLease{}, fmt.Errorf("acquire session lease: empty session_key")
	}
	if holderID == "" {
		return SessionLease{}, fmt.Errorf("acquire session lease: empty holder_id")
	}
	if mode != "headless" && mode != "pty" && mode != "orchestrator" {
		return SessionLease{}, fmt.Errorf("acquire session lease: invalid mode %q", mode)
	}
	if ttl <= 0 {
		return SessionLease{}, fmt.Errorf("acquire session lease: ttl must be positive")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	role = strings.TrimSpace(role)
	nowStr := formatLeaseTime(now)
	expStr := formatLeaseTime(now.Add(ttl))

	var l SessionLease
	err := d.db.QueryRow(`
		INSERT INTO session_leases (session_key, holder_id, mode, role, fence_token, acquired_at, expires_at)
		VALUES (?, ?, ?, ?, 1, ?, ?)
		ON CONFLICT(session_key) DO UPDATE SET
			holder_id   = excluded.holder_id,
			mode        = excluded.mode,
			role        = excluded.role,
			fence_token = session_leases.fence_token + 1,
			acquired_at = excluded.acquired_at,
			expires_at  = excluded.expires_at
		WHERE session_leases.expires_at < ? OR session_leases.holder_id = ?
		RETURNING session_key, holder_id, mode, role, fence_token, acquired_at, expires_at`,
		sessionKey, holderID, mode, role, nowStr, expStr, nowStr, holderID,
	).Scan(&l.SessionKey, &l.HolderID, &l.Mode, &l.Role, &l.FenceToken, &l.AcquiredAt, &l.ExpiresAt)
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
		RETURNING session_key, holder_id, mode, role, fence_token, acquired_at, expires_at`,
		expStr, sessionKey, holderID, fenceToken,
	).Scan(&l.SessionKey, &l.HolderID, &l.Mode, &l.Role, &l.FenceToken, &l.AcquiredAt, &l.ExpiresAt)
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

// ExpireStaleLeaderLease marks any persisted orchestrator:leader lease row expired
// without deleting it (so fence_token continues to increment monotonically on the next
// AcquireSessionLease). Call ONLY after acquiring an OS-enforced exclusive DataDir lock
// proving no prior daemon process is alive for this store.
func (d *DaemonStore) ExpireStaleLeaderLease() error {
	_, err := d.db.Exec(`
		UPDATE session_leases
		SET expires_at = ''
		WHERE session_key = ?`,
		LeaderLeaseKey,
	)
	return err
}

const daemonHeadlessEpochSep = ":epoch:"

// FormatDaemonHeadlessHolderID tags a daemon-owned headless session lease holder_id
// with the owning orchestrator leader's (HolderID, FenceToken) epoch and agentID so
// startup crash recovery can reap every prior-epoch daemon headless lease regardless
// of session_key prefix (e.g. yoke-native:ses_..., turn:..., <uuid>, or future harnesses).
func FormatDaemonHeadlessHolderID(fence LeaderFence, agentID, nonce string) string {
	leaderHolder := strings.TrimSpace(fence.HolderID)
	if leaderHolder == "" {
		leaderHolder = "orchestrator:unknown"
	}
	if !strings.HasPrefix(leaderHolder, "orchestrator:") {
		leaderHolder = "orchestrator:" + leaderHolder
	}
	aid := strings.TrimSpace(agentID)
	n := strings.TrimSpace(nonce)
	return fmt.Sprintf("%s%s%d:%s:%s", leaderHolder, daemonHeadlessEpochSep, fence.FenceToken, aid, n)
}

// ParseDaemonHeadlessHolderID parses a structured daemon-owned headless holder_id produced
// by FormatDaemonHeadlessHolderID.
func ParseDaemonHeadlessHolderID(holderID string) (leaderHolderID string, epoch int64, agentID string, ok bool) {
	h := strings.TrimSpace(holderID)
	if !strings.HasPrefix(h, "orchestrator:") {
		return "", 0, "", false
	}
	idx := strings.Index(h, daemonHeadlessEpochSep)
	if idx <= 0 {
		return "", 0, "", false
	}
	leaderHolderID = h[:idx]
	rest := h[idx+len(daemonHeadlessEpochSep):]
	parts := strings.SplitN(rest, ":", 3)
	if len(parts) < 2 {
		return "", 0, "", false
	}
	ep, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || ep < 0 {
		return "", 0, "", false
	}
	return leaderHolderID, ep, strings.TrimSpace(parts[1]), true
}

func isPriorEpochDaemonHeadlessHolder(holderID string, curFence LeaderFence, liveAgents map[string]bool) bool {
	h := strings.TrimSpace(holderID)
	if h == "" {
		return false
	}
	curHolder := strings.TrimSpace(curFence.HolderID)

	// 1. Structured daemon-epoch leases (current format and legacy "orchestrator:<id>:<nonce>").
	if strings.HasPrefix(h, "orchestrator:") {
		if lh, ep, aid, ok := ParseDaemonHeadlessHolderID(h); ok {
			if lh == curHolder && ep >= curFence.FenceToken {
				return false
			}
			if lh == curHolder && aid != "" && liveAgents[aid] {
				return false
			}
			return true
		}
		if curHolder != "" && strings.HasPrefix(h, curHolder+":") {
			return false
		}
		return true
	}

	// 2. Legacy pre-epoch daemon adapter default headless holders (native-<uuid>, headless:<agent>:<uuid>).
	if strings.HasPrefix(h, "native-") {
		return true
	}
	if strings.HasPrefix(h, "headless:") {
		parts := strings.SplitN(h, ":", 3)
		if len(parts) >= 2 && liveAgents[strings.TrimSpace(parts[1])] {
			return false
		}
		return true
	}

	// 3. Non-daemon / external headless holders (e.g. standalone workers): preserve.
	return false
}

// ReapStaleHeadlessLeasesFenced atomically verifies the leader fence and deletes every
// mode='headless' session_leases row owned by a previous daemon epoch (regardless of
// session_key prefix), while preserving current-epoch leases, live in-process agents,
// non-daemon external leases, mode='pty' interactive sessions, and mode='orchestrator' leases.
func (d *DaemonStore) ReapStaleHeadlessLeasesFenced(fence LeaderFence, liveAgentIDs []string, now time.Time) (int, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)
	liveSet := make(map[string]bool, len(liveAgentIDs))
	for _, id := range liveAgentIDs {
		if tid := strings.TrimSpace(id); tid != "" {
			liveSet[tid] = true
		}
	}

	tx, err := d.db.Begin()
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	if err := assertLeaderFenceTx(tx, fence, nowStr); err != nil {
		return 0, err
	}

	rows, err := tx.Query(`SELECT session_key, holder_id FROM session_leases WHERE mode = 'headless'`)
	if err != nil {
		return 0, err
	}
	type staleRow struct {
		key    string
		holder string
	}
	var toDelete []staleRow
	for rows.Next() {
		var key, holder string
		if serr := rows.Scan(&key, &holder); serr != nil {
			_ = rows.Close()
			return 0, serr
		}
		if isPriorEpochDaemonHeadlessHolder(holder, fence, liveSet) {
			toDelete = append(toDelete, staleRow{key: key, holder: holder})
		}
	}
	if rerr := rows.Err(); rerr != nil {
		_ = rows.Close()
		return 0, rerr
	}
	_ = rows.Close()

	deleted := 0
	for _, sr := range toDelete {
		res, derr := tx.Exec(`
			DELETE FROM session_leases
			WHERE session_key = ? AND holder_id = ? AND mode = 'headless'`,
			sr.key, sr.holder,
		)
		if derr != nil {
			return 0, derr
		}
		if n, _ := res.RowsAffected(); n > 0 {
			deleted += int(n)
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return deleted, nil
}

// GetSessionLease returns the current lease row for sessionKey or ErrNotFound if absent.
func (d *DaemonStore) GetSessionLease(sessionKey string) (SessionLease, error) {
	var l SessionLease
	err := d.db.QueryRow(`
		SELECT session_key, holder_id, mode, role, fence_token, acquired_at, expires_at
		FROM session_leases
		WHERE session_key = ?`,
		sessionKey,
	).Scan(&l.SessionKey, &l.HolderID, &l.Mode, &l.Role, &l.FenceToken, &l.AcquiredAt, &l.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return SessionLease{}, fmt.Errorf("session lease %q: %w", sessionKey, ErrNotFound)
	}
	if err != nil {
		return SessionLease{}, err
	}
	return l, nil
}

// CountActiveLeasesByRole returns active non-expired worker/session lease counts grouped by role.
func (d *DaemonStore) CountActiveLeasesByRole(now time.Time) (map[string]int, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	rows, err := d.db.Query(`
		SELECT role, COUNT(*)
		FROM session_leases
		WHERE mode IN ('headless','pty') AND expires_at >= ?
		GROUP BY role`,
		formatLeaseTime(now),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	counts := make(map[string]int)
	for rows.Next() {
		var role string
		var cnt int
		if err := rows.Scan(&role, &cnt); err != nil {
			return nil, err
		}
		counts[role] = cnt
	}
	return counts, rows.Err()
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
