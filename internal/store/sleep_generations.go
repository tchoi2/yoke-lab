package store

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Sleep generations are Zone 1's single-use fence for driver-side sleep tiers
// (sleep tiers implementation plan, section 2.2). Every filesystem_generation_id a
// driver returns is recorded once per environment; a resume is allowed only after
// the active row has been moved to "consumed" by one fenced compare-and-swap, and
// a consumed row is never made active again. The row state is the only authority:
// nothing here, or in any caller, infers "consumed" from a driver-side file.

const sleepGenerationsSchemaSQL = `
CREATE TABLE IF NOT EXISTS sleep_generations (
    env_id           TEXT NOT NULL,
    generation_id    TEXT NOT NULL,
    tier             TEXT NOT NULL CHECK (tier IN ('hot','warm','cold')),
    minted_seq       INTEGER NOT NULL,
    minted_by        TEXT NOT NULL CHECK (minted_by IN ('suspend','demote','notify','recover')),
    state            TEXT NOT NULL CHECK (state IN ('active','consumed','recovering','superseded','destroyed')),
    consumed_seq     INTEGER NOT NULL DEFAULT 0,
    hold_session_key TEXT NOT NULL DEFAULT '',
    hold_holder_id   TEXT NOT NULL DEFAULT '',
    minted_at        TEXT NOT NULL,
    updated_at       TEXT NOT NULL,
    PRIMARY KEY (env_id, generation_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_sleep_generations_one_active
    ON sleep_generations(env_id) WHERE state = 'active';
`

// migrateSleepGenerationsSchema upgrades pre-P5 SQLite databases whose
// sleep_generations CHECK constraint omitted 'recovering'. It is idempotent and
// atomic (table rebuild inside one transaction preserving all rows and the
// one-active partial unique index).
func migrateSleepGenerationsSchema(db *sql.DB) error {
	var ddl string
	err := db.QueryRow(`SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'sleep_generations'`).Scan(&ddl)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if strings.Contains(ddl, "'recovering'") {
		return nil
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	const rebuildSQL = `
CREATE TABLE sleep_generations_v2 (
    env_id           TEXT NOT NULL,
    generation_id    TEXT NOT NULL,
    tier             TEXT NOT NULL CHECK (tier IN ('hot','warm','cold')),
    minted_seq       INTEGER NOT NULL,
    minted_by        TEXT NOT NULL CHECK (minted_by IN ('suspend','demote','notify','recover')),
    state            TEXT NOT NULL CHECK (state IN ('active','consumed','recovering','superseded','destroyed')),
    consumed_seq     INTEGER NOT NULL DEFAULT 0,
    hold_session_key TEXT NOT NULL DEFAULT '',
    hold_holder_id   TEXT NOT NULL DEFAULT '',
    minted_at        TEXT NOT NULL,
    updated_at       TEXT NOT NULL,
    PRIMARY KEY (env_id, generation_id)
);
INSERT INTO sleep_generations_v2 (
    env_id, generation_id, tier, minted_seq, minted_by, state, consumed_seq,
    hold_session_key, hold_holder_id, minted_at, updated_at
)
SELECT env_id, generation_id, tier, minted_seq, minted_by, state, consumed_seq,
       hold_session_key, hold_holder_id, minted_at, updated_at
FROM sleep_generations;
DROP TABLE sleep_generations;
ALTER TABLE sleep_generations_v2 RENAME TO sleep_generations;
CREATE UNIQUE INDEX IF NOT EXISTS idx_sleep_generations_one_active
    ON sleep_generations(env_id) WHERE state = 'active';
`
	if _, err := tx.Exec(rebuildSQL); err != nil {
		return err
	}
	return tx.Commit()
}

// Sleep generation row states.
const (
	SleepGenerationActive     = "active"
	SleepGenerationConsumed   = "consumed"
	SleepGenerationRecovering = "recovering"
	SleepGenerationSuperseded = "superseded"
	SleepGenerationDestroyed  = "destroyed"
)

// Sleep generation mint sources.
const (
	SleepMintedBySuspend = "suspend"
	SleepMintedByDemote  = "demote"
	SleepMintedByNotify  = "notify"
	SleepMintedByRecover = "recover"
)

var (
	// ErrGenerationReused reports a driver-returned generation already recorded for
	// the environment (fence rule G1). The caller treats it as STATE_LOST.
	ErrGenerationReused = errors.New("sleep generation already recorded for environment")
	// ErrGenerationNotActive reports that the consume compare-and-swap did not move
	// exactly one active row (fence rule G3). No resume RPC may be sent.
	ErrGenerationNotActive = errors.New("sleep generation is not the active generation")
	// ErrSleepHoldLost reports that a hot generation's session-lease hold is no
	// longer held by its sleep holder, so the wake must fail closed.
	ErrSleepHoldLost = errors.New("sleep session-lease hold lost")

	// ErrSleepStateUntrusted is returned by RecordSleepGenerationFenced while the
	// environment still carries the sleep record of an abandoned (fallback)
	// generation: the bound sandbox failed the generation check and must be
	// destroyed before any new generation may be recorded for it.
	ErrSleepStateUntrusted = errors.New("environment carries an untrusted sleep record; its sandbox must be destroyed first")

	// ErrRecoveryNotAuthorized reports that the single-use consumed -> recovering
	// repair transition did not move exactly one consumed row (invariant I4).
	// No allow_fsck_recovery=true resume RPC may be sent.
	ErrRecoveryNotAuthorized = errors.New("sleep generation is not authorized for unclean recovery")
)

// SleepGeneration is one row of sleep_generations.
type SleepGeneration struct {
	EnvID          string `json:"env_id"`
	GenerationID   string `json:"generation_id"`
	Tier           string `json:"tier"`
	MintedSeq      int64  `json:"minted_seq"`
	MintedBy       string `json:"minted_by"`
	State          string `json:"state"`
	ConsumedSeq    int64  `json:"consumed_seq,omitempty"`
	HoldSessionKey string `json:"hold_session_key,omitempty"`
	HoldHolderID   string `json:"hold_holder_id,omitempty"`
	MintedAt       string `json:"minted_at"`
	UpdatedAt      string `json:"updated_at"`
}

// SleepEnvUpdate carries the environment columns written together with a new
// generation. BindingState, when set, also rewrites sandbox_id, remote_ref, and
// state in the same transaction (for example "suspended").
type SleepEnvUpdate struct {
	SuspendedSnapshotID string
	HeldMemoryBytes     int64
	HeldDiskBytes       int64
	PlacementKey        string
	DemotionReason      string

	SandboxID    string
	RemoteRef    string
	BindingState string
}

// SleepHold is an orchestrator-mode session-lease hold taken in the same
// transaction that records a generation (proposal 6.1: hot and warm only).
type SleepHold struct {
	SessionKey string
	HolderID   string
	TTL        time.Duration
}

// SleepHoldSwap asks ConsumeSleepGenerationFenced to swap the consumed row's hold
// for a headless lease owned by HolderID, with a new fence token, in the same
// transaction as the consume.
type SleepHoldSwap struct {
	HolderID string
	Role     string
	TTL      time.Duration
}

// SleepHeld is the node cost a running or suspended sandbox reports.
type SleepHeld struct {
	MemoryBytes  int64
	DiskBytes    int64
	PlacementKey string
}

var validSleepTiers = map[string]bool{"hot": true, "warm": true, "cold": true}

var validSleepMintedBy = map[string]bool{
	SleepMintedBySuspend: true, SleepMintedByDemote: true, SleepMintedByNotify: true, SleepMintedByRecover: true,
}

// SleepHoldHolderID is the holder ID of the session-lease hold for one generation.
func SleepHoldHolderID(agentID, generationID string) string {
	return "sleep:" + strings.TrimSpace(agentID) + ":" + strings.TrimSpace(generationID)
}

const sleepGenerationSelectCols = `env_id, generation_id, tier, minted_seq, minted_by, state, consumed_seq,
	hold_session_key, hold_holder_id, minted_at, updated_at`

func scanSleepGeneration(scanner interface{ Scan(...any) error }) (SleepGeneration, error) {
	var g SleepGeneration
	err := scanner.Scan(&g.EnvID, &g.GenerationID, &g.Tier, &g.MintedSeq, &g.MintedBy, &g.State, &g.ConsumedSeq,
		&g.HoldSessionKey, &g.HoldHolderID, &g.MintedAt, &g.UpdatedAt)
	return g, err
}

// releaseSleepHoldsTx deletes the session leases recorded as holds on the
// environment's generation rows that match where (a SQL predicate over g.*): the
// orchestrator-mode hold, or the headless lease it was swapped for on consume
// (ConsumeSleepGenerationFenced records the new holder on the row). Holder IDs of
// both forms are unique to one generation, so no other lease is ever matched.
func releaseSleepHoldsTx(tx *sql.Tx, envID, where string, args ...any) error {
	q := `
		DELETE FROM session_leases
		WHERE EXISTS (
			SELECT 1 FROM sleep_generations g
			WHERE g.env_id = ? AND g.hold_holder_id <> ''
			  AND g.hold_session_key = session_leases.session_key
			  AND g.hold_holder_id = session_leases.holder_id`
	if where != "" {
		q += " AND " + where
	}
	q += ")"
	_, err := tx.Exec(q, append([]any{envID}, args...)...)
	return err
}

// RecordSleepGenerationFenced records a driver-minted generation as the
// environment's active generation in one fenced transaction (fence rules G1, G2):
// it fails with ErrGenerationReused when the generation was ever recorded for the
// environment, supersedes the previous active row (releasing its hold), advances
// sleep_seq, writes the environment sleep columns (and the binding when
// upd.BindingState is set), and, when hold is non-nil, acquires the
// orchestrator-mode session-lease hold. Any failure rolls back everything.
func (d *DaemonStore) RecordSleepGenerationFenced(fence LeaderFence, envID string, gen SleepGeneration, upd SleepEnvUpdate, hold *SleepHold, now time.Time) (int64, error) {
	id := strings.TrimSpace(envID)
	genID := gen.GenerationID
	if id == "" {
		return 0, fmt.Errorf("record sleep generation: empty env_id")
	}
	if genID == "" || strings.TrimSpace(genID) != genID {
		return 0, fmt.Errorf("record sleep generation: invalid generation_id %q", genID)
	}
	if !validSleepTiers[gen.Tier] {
		return 0, fmt.Errorf("record sleep generation: invalid tier %q", gen.Tier)
	}
	if !validSleepMintedBy[gen.MintedBy] {
		return 0, fmt.Errorf("record sleep generation: invalid minted_by %q", gen.MintedBy)
	}
	if upd.HeldMemoryBytes < 0 || upd.HeldDiskBytes < 0 {
		return 0, fmt.Errorf("record sleep generation: negative held bytes")
	}
	if hold != nil {
		if strings.TrimSpace(hold.SessionKey) == "" || strings.TrimSpace(hold.HolderID) == "" || hold.TTL <= 0 {
			return 0, fmt.Errorf("record sleep generation: invalid hold %+v", *hold)
		}
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)

	tx, err := d.db.Begin()
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	if err := assertLeaderFenceTx(tx, fence, nowStr); err != nil {
		return 0, err
	}
	var seq int64
	var envState string
	if err := tx.QueryRow(`SELECT sleep_seq, state FROM environments WHERE id = ?`, id).Scan(&seq, &envState); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, fmt.Errorf("environment %q: %w", id, ErrNotFound)
		}
		return 0, err
	}
	if envState == "retired" {
		return 0, fmt.Errorf("record sleep generation on retired environment %q", id)
	}
	var exists int
	if err := tx.QueryRow(`SELECT COUNT(1) FROM sleep_generations WHERE env_id = ? AND generation_id = ?`, id, genID).Scan(&exists); err != nil {
		return 0, err
	}
	if exists > 0 {
		return 0, fmt.Errorf("environment %q generation %q: %w", id, genID, ErrGenerationReused)
	}
	// A sleep record with no active generation is the durable "untrusted, must
	// destroy" marker a fallback leaves until the sandbox is destroyed: a new
	// generation must never be recorded over it (that would launder the sandbox).
	var markTier, markGen string
	var activeRows int
	if err := tx.QueryRow(`SELECT sleep_tier, filesystem_generation_id FROM environments WHERE id = ?`, id).Scan(&markTier, &markGen); err != nil {
		return 0, err
	}
	if err := tx.QueryRow(`SELECT COUNT(1) FROM sleep_generations WHERE env_id = ? AND state = 'active'`, id).Scan(&activeRows); err != nil {
		return 0, err
	}
	if (markTier != "" || markGen != "") && activeRows == 0 {
		return 0, fmt.Errorf("record sleep generation on environment %q: %w", id, ErrSleepStateUntrusted)
	}
	newSeq := seq + 1

	if err := releaseSleepHoldsTx(tx, id, "g.state = 'active'"); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(`
		UPDATE sleep_generations SET state = 'superseded', updated_at = ?
		WHERE env_id = ? AND state = 'active'`, nowStr, id); err != nil {
		return 0, err
	}

	holdKey, holdHolder := "", ""
	if hold != nil {
		holdKey, holdHolder = strings.TrimSpace(hold.SessionKey), strings.TrimSpace(hold.HolderID)
		expStr := formatLeaseTime(now.Add(hold.TTL))
		var got string
		err := tx.QueryRow(`
			INSERT INTO session_leases (session_key, holder_id, mode, role, fence_token, acquired_at, expires_at)
			VALUES (?, ?, 'orchestrator', '', 1, ?, ?)
			ON CONFLICT(session_key) DO UPDATE SET
				holder_id   = excluded.holder_id,
				mode        = excluded.mode,
				role        = excluded.role,
				fence_token = session_leases.fence_token + 1,
				acquired_at = excluded.acquired_at,
				expires_at  = excluded.expires_at
			WHERE session_leases.expires_at < ? OR session_leases.holder_id = ?
			RETURNING holder_id`,
			holdKey, holdHolder, nowStr, expStr, nowStr, holdHolder,
		).Scan(&got)
		if errors.Is(err, sql.ErrNoRows) {
			return 0, fmt.Errorf("sleep hold on session %q: %w", holdKey, ErrLeaseHeld)
		}
		if err != nil {
			return 0, err
		}
	}

	if _, err := tx.Exec(`
		INSERT INTO sleep_generations (env_id, generation_id, tier, minted_seq, minted_by, state, consumed_seq,
		                               hold_session_key, hold_holder_id, minted_at, updated_at)
		VALUES (?, ?, ?, ?, ?, 'active', 0, ?, ?, ?, ?)`,
		id, genID, gen.Tier, newSeq, gen.MintedBy, holdKey, holdHolder, nowStr, nowStr,
	); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") || strings.Contains(strings.ToLower(err.Error()), "constraint") {
			return 0, fmt.Errorf("environment %q generation %q: %w", id, genID, ErrGenerationReused)
		}
		return 0, err
	}

	suspendedAtExpr := "suspended_at"
	if gen.MintedBy == SleepMintedBySuspend {
		suspendedAtExpr = "?"
	}
	setBinding := ""
	args := []any{gen.Tier, genID}
	q := `UPDATE environments SET sleep_tier = ?, filesystem_generation_id = ?,
		suspended_snapshot_id = CASE WHEN ? = '' THEN suspended_snapshot_id ELSE ? END,
		suspended_at = ` + suspendedAtExpr + `, tier_entered_at = ?,
		held_memory_bytes = ?, held_disk_bytes = ?, placement_key = ?, sleep_seq = ?, demotion_reason = ?,
		demotion_state = '', demotion_target_tier = '', demotion_started_at = '', demotion_generation_id = '',
		demotion_in_progress_reason = '', sleep_fallback_reason = ''`
	args = append(args, upd.SuspendedSnapshotID, strings.TrimSpace(upd.SuspendedSnapshotID))
	if gen.MintedBy == SleepMintedBySuspend {
		args = append(args, nowStr)
	}
	args = append(args, nowStr, upd.HeldMemoryBytes, upd.HeldDiskBytes, strings.TrimSpace(upd.PlacementKey), newSeq, strings.TrimSpace(upd.DemotionReason))
	if st := strings.TrimSpace(upd.BindingState); st != "" {
		setBinding = `, sandbox_id = ?, remote_ref = ?, state = ?, last_error = '', degraded_reason = ''`
		args = append(args, strings.TrimSpace(upd.SandboxID), strings.TrimSpace(upd.RemoteRef), st)
	}
	q += setBinding + `, updated_at = ? WHERE id = ? AND state <> 'retired'`
	args = append(args, nowStr, id)
	res, err := tx.Exec(q, args...)
	if err != nil {
		return 0, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return 0, fmt.Errorf("record sleep generation: environment %q not updated", id)
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return newSeq, nil
}

// ConsumeSleepGenerationFenced is fence rule G3: one fenced compare-and-swap that
// moves the environment's active generation generationID to "consumed" and
// advances sleep_seq. It returns ErrGenerationNotActive unless exactly one row
// moved; the caller must then send no resume RPC.
//
// When swap is non-nil (a generation recorded with a hold), the same transaction
// also swaps the hold for a headless lease owned by swap.HolderID with a new fence
// token. If the hold is no longer held by its sleep holder, the consume is still
// committed (a consumed generation is never retried, G4) and the call returns the
// new sequence with ErrSleepHoldLost: the caller must fail the wake closed.
func (d *DaemonStore) ConsumeSleepGenerationFenced(fence LeaderFence, envID, generationID string, swap *SleepHoldSwap, now time.Time) (int64, SessionLease, error) {
	id := strings.TrimSpace(envID)
	if id == "" || generationID == "" {
		return 0, SessionLease{}, fmt.Errorf("consume sleep generation: %w", ErrGenerationNotActive)
	}
	if swap != nil && (strings.TrimSpace(swap.HolderID) == "" || swap.TTL <= 0) {
		return 0, SessionLease{}, fmt.Errorf("consume sleep generation: invalid hold swap %+v", *swap)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)

	tx, err := d.db.Begin()
	if err != nil {
		return 0, SessionLease{}, err
	}
	defer func() { _ = tx.Rollback() }()

	if err := assertLeaderFenceTx(tx, fence, nowStr); err != nil {
		return 0, SessionLease{}, err
	}
	var seq int64
	if err := tx.QueryRow(`SELECT sleep_seq FROM environments WHERE id = ? AND state <> 'retired'`, id).Scan(&seq); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, SessionLease{}, fmt.Errorf("consume sleep generation: environment %q: %w", id, ErrGenerationNotActive)
		}
		return 0, SessionLease{}, err
	}
	newSeq := seq + 1
	res, err := tx.Exec(`
		UPDATE sleep_generations SET state = 'consumed', consumed_seq = ?, updated_at = ?
		WHERE env_id = ? AND generation_id = ? AND state = 'active'`,
		newSeq, nowStr, id, generationID)
	if err != nil {
		return 0, SessionLease{}, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return 0, SessionLease{}, fmt.Errorf("environment %q generation %q: %w", id, generationID, ErrGenerationNotActive)
	}
	if _, err := tx.Exec(`UPDATE environments SET sleep_seq = ?, updated_at = ? WHERE id = ?`, newSeq, nowStr, id); err != nil {
		return 0, SessionLease{}, err
	}

	var swapped SessionLease
	var swapErr error
	if swap != nil {
		var holdKey, holdHolder string
		if err := tx.QueryRow(`
			SELECT hold_session_key, hold_holder_id FROM sleep_generations
			WHERE env_id = ? AND generation_id = ?`, id, generationID).Scan(&holdKey, &holdHolder); err != nil {
			return 0, SessionLease{}, err
		}
		if holdKey == "" || holdHolder == "" {
			swapErr = fmt.Errorf("generation %q recorded no hold: %w", generationID, ErrSleepHoldLost)
		} else {
			expStr := formatLeaseTime(now.Add(swap.TTL))
			err := tx.QueryRow(`
				UPDATE session_leases
				SET holder_id = ?, mode = 'headless', role = ?, fence_token = fence_token + 1,
				    acquired_at = ?, expires_at = ?
				WHERE session_key = ? AND holder_id = ? AND mode = 'orchestrator'
				RETURNING session_key, holder_id, mode, role, fence_token, acquired_at, expires_at`,
				strings.TrimSpace(swap.HolderID), strings.TrimSpace(swap.Role), nowStr, expStr, holdKey, holdHolder,
			).Scan(&swapped.SessionKey, &swapped.HolderID, &swapped.Mode, &swapped.Role, &swapped.FenceToken, &swapped.AcquiredAt, &swapped.ExpiresAt)
			if errors.Is(err, sql.ErrNoRows) {
				swapErr = fmt.Errorf("session %q holder %q: %w", holdKey, holdHolder, ErrSleepHoldLost)
				swapped = SessionLease{}
			} else if err != nil {
				return 0, SessionLease{}, err
			} else if _, err := tx.Exec(`
				UPDATE sleep_generations SET hold_holder_id = ?, updated_at = ?
				WHERE env_id = ? AND generation_id = ?`, swapped.HolderID, nowStr, id, generationID); err != nil {
				// The swapped lease stays recorded on the row, so a fallback's final
				// clear (after the destroy) releases it.
				return 0, SessionLease{}, err
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, SessionLease{}, err
	}
	return newSeq, swapped, swapErr
}

// ActiveSleepGeneration returns the environment's active generation, or
// ErrNotFound when none is active.
func (d *DaemonStore) ActiveSleepGeneration(envID string) (SleepGeneration, error) {
	row := d.db.QueryRow(`SELECT `+sleepGenerationSelectCols+` FROM sleep_generations
		WHERE env_id = ? AND state = 'active'`, strings.TrimSpace(envID))
	g, err := scanSleepGeneration(row)
	if errors.Is(err, sql.ErrNoRows) {
		return SleepGeneration{}, fmt.Errorf("active sleep generation for environment %q: %w", envID, ErrNotFound)
	}
	return g, err
}

// ListSleepGenerations returns every generation row recorded for the environment,
// oldest first.
func (d *DaemonStore) ListSleepGenerations(envID string) ([]SleepGeneration, error) {
	rows, err := d.db.Query(`SELECT `+sleepGenerationSelectCols+` FROM sleep_generations
		WHERE env_id = ? ORDER BY minted_seq ASC, generation_id ASC`, strings.TrimSpace(envID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SleepGeneration
	for rows.Next() {
		g, err := scanSleepGeneration(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// FinishSleepWakeFenced records a clean wake: it clears the environment's
// suspended-tier columns, keeps sleep_seq, records wakePath as last_wake_path, and
// stores the held cost the running sandbox reports (held values are valid for a
// running sandbox too). The consumed generation row is left consumed.
func (d *DaemonStore) FinishSleepWakeFenced(fence LeaderFence, envID, wakePath string, held SleepHeld, now time.Time) error {
	return d.clearSleepState(fence, envID, wakePath, &held, now)
}

// BeginSleepRecoveryFenced authorizes the single opt-in unclean-shutdown repair
// retry (proposal I4) via one fenced compare-and-swap moving generationID from
// "consumed" to "recovering" on the same sleep_generations row and advancing
// environments.sleep_seq. It binds recovery to the generation currently
// consumed by this wake (environments.filesystem_generation_id == generationID,
// with no reconcile fallback reason set and consumed_seq > 0) and refuses any
// row that is not "consumed" or that was itself minted by "recover",
// guaranteeing that at most one repair attempt can ever be authorized for the
// consumed generation.
func (d *DaemonStore) BeginSleepRecoveryFenced(fence LeaderFence, envID, generationID string, now time.Time) (int64, error) {
	id := strings.TrimSpace(envID)
	if id == "" || generationID == "" {
		return 0, fmt.Errorf("begin sleep recovery: %w", ErrRecoveryNotAuthorized)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)

	tx, err := d.db.Begin()
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	if err := assertLeaderFenceTx(tx, fence, nowStr); err != nil {
		return 0, err
	}
	var seq int64
	var envGenID, fallbackReason string
	if err := tx.QueryRow(`SELECT sleep_seq, filesystem_generation_id, sleep_fallback_reason FROM environments WHERE id = ? AND state <> 'retired'`, id).Scan(&seq, &envGenID, &fallbackReason); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, fmt.Errorf("begin sleep recovery: environment %q: %w", id, ErrRecoveryNotAuthorized)
		}
		return 0, err
	}
	if envGenID == "" || envGenID != generationID || strings.TrimSpace(fallbackReason) != "" {
		return 0, fmt.Errorf("environment %q generation %q (current=%q, fallback=%q): %w", id, generationID, envGenID, fallbackReason, ErrRecoveryNotAuthorized)
	}
	newSeq := seq + 1
	res, err := tx.Exec(`
		UPDATE sleep_generations SET state = 'recovering', updated_at = ?
		WHERE env_id = ? AND generation_id = ? AND state = 'consumed' AND minted_by <> 'recover' AND consumed_seq > 0`,
		nowStr, id, generationID)
	if err != nil {
		return 0, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return 0, fmt.Errorf("environment %q generation %q: %w", id, generationID, ErrRecoveryNotAuthorized)
	}
	if _, err := tx.Exec(`UPDATE environments SET sleep_seq = ?, updated_at = ? WHERE id = ?`, newSeq, nowStr, id); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return newSeq, nil
}

// RecordRecoveredSleepGenerationFenced records the new generation returned by a
// successful opt-in unclean-shutdown repair (proposal I4) in one fenced
// transaction: it verifies fromGenID is currently "recovering", enforces G1
// uniqueness (ErrGenerationReused if gen.GenerationID was ever seen for envID),
// advances sleep_seq, moves fromGenID to "superseded" (transferring any held
// lease to the new row so final cleanup still releases it), inserts gen with
// minted_by = 'recover' and state = 'consumed' (immediately consumed), and
// updates environments.sleep_tier / filesystem_generation_id / sleep_seq while
// keeping the untrusted sleep marker (no active row) until workspace overwrite,
// harness-home re-application, setup script, and FinishSleepWakeFenced succeed.
func (d *DaemonStore) RecordRecoveredSleepGenerationFenced(fence LeaderFence, envID, fromGenID string, gen SleepGeneration, now time.Time) (int64, error) {
	id := strings.TrimSpace(envID)
	genID := gen.GenerationID
	if id == "" || fromGenID == "" {
		return 0, fmt.Errorf("record recovered sleep generation: %w", ErrRecoveryNotAuthorized)
	}
	if genID == "" || strings.TrimSpace(genID) != genID {
		return 0, fmt.Errorf("record recovered sleep generation: invalid generation_id %q", genID)
	}
	if genID == fromGenID {
		return 0, fmt.Errorf("environment %q generation %q: %w", id, genID, ErrGenerationReused)
	}
	if !validSleepTiers[gen.Tier] {
		return 0, fmt.Errorf("record recovered sleep generation: invalid tier %q", gen.Tier)
	}
	if gen.MintedBy != SleepMintedByRecover {
		return 0, fmt.Errorf("record recovered sleep generation: minted_by must be %q, got %q", SleepMintedByRecover, gen.MintedBy)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)

	tx, err := d.db.Begin()
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	if err := assertLeaderFenceTx(tx, fence, nowStr); err != nil {
		return 0, err
	}
	var seq int64
	var envState, envGenID string
	if err := tx.QueryRow(`SELECT sleep_seq, state, filesystem_generation_id FROM environments WHERE id = ?`, id).Scan(&seq, &envState, &envGenID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, fmt.Errorf("environment %q: %w", id, ErrNotFound)
		}
		return 0, err
	}
	if envState == "retired" {
		return 0, fmt.Errorf("record recovered sleep generation on retired environment %q", id)
	}
	if envGenID == "" || envGenID != fromGenID {
		return 0, fmt.Errorf("environment %q generation %q (current=%q): %w", id, fromGenID, envGenID, ErrRecoveryNotAuthorized)
	}
	var fromState, holdKey, holdHolder string
	if err := tx.QueryRow(`
		SELECT state, hold_session_key, hold_holder_id FROM sleep_generations
		WHERE env_id = ? AND generation_id = ?`, id, fromGenID).Scan(&fromState, &holdKey, &holdHolder); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, fmt.Errorf("environment %q generation %q: %w", id, fromGenID, ErrRecoveryNotAuthorized)
		}
		return 0, err
	}
	if fromState != SleepGenerationRecovering {
		return 0, fmt.Errorf("environment %q generation %q state %q: %w", id, fromGenID, fromState, ErrRecoveryNotAuthorized)
	}
	var exists int
	if err := tx.QueryRow(`SELECT COUNT(1) FROM sleep_generations WHERE env_id = ? AND generation_id = ?`, id, genID).Scan(&exists); err != nil {
		return 0, err
	}
	if exists > 0 {
		return 0, fmt.Errorf("environment %q generation %q: %w", id, genID, ErrGenerationReused)
	}
	newSeq := seq + 1
	res, err := tx.Exec(`
		UPDATE sleep_generations SET state = 'superseded', hold_session_key = '', hold_holder_id = '', updated_at = ?
		WHERE env_id = ? AND generation_id = ? AND state = 'recovering'`,
		nowStr, id, fromGenID)
	if err != nil {
		return 0, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return 0, fmt.Errorf("environment %q generation %q: %w", id, fromGenID, ErrRecoveryNotAuthorized)
	}
	if _, err := tx.Exec(`
		INSERT INTO sleep_generations (env_id, generation_id, tier, minted_seq, minted_by, state, consumed_seq,
		                               hold_session_key, hold_holder_id, minted_at, updated_at)
		VALUES (?, ?, ?, ?, 'recover', 'consumed', ?, ?, ?, ?, ?)`,
		id, genID, gen.Tier, newSeq, newSeq, holdKey, holdHolder, nowStr, nowStr,
	); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") || strings.Contains(strings.ToLower(err.Error()), "constraint") {
			return 0, fmt.Errorf("environment %q generation %q: %w", id, genID, ErrGenerationReused)
		}
		return 0, err
	}
	if _, err := tx.Exec(`
		UPDATE environments
		SET sleep_tier = ?, filesystem_generation_id = ?, sleep_seq = ?,
		    demotion_state = '', demotion_target_tier = '', demotion_started_at = '', demotion_generation_id = '',
		    demotion_in_progress_reason = '', updated_at = ?
		WHERE id = ? AND state <> 'retired'`,
		gen.Tier, genID, newSeq, nowStr, id); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return newSeq, nil
}

// MarkSleepReconcileFallbackFenced marks an environment whose suspended sandbox
// failed startup/reconnect validation (proposal QS.5: recorded tier no longer
// advertised, or driver-reported tier/generation differs from the active row) so
// the next wake takes rehydrate_fallback with reason ("advert_lost" or "mismatch")
// without resuming during reconcile. Active/superseded/recovering generation rows
// are marked destroyed so the generation can never be resumed, while the sleep
// record columns, binding, and holds are kept until the next wake destroys the
// suspended sandbox.
func (d *DaemonStore) MarkSleepReconcileFallbackFenced(fence LeaderFence, envID, reason string, now time.Time) error {
	id := strings.TrimSpace(envID)
	r := strings.TrimSpace(reason)
	if id == "" || r == "" {
		return fmt.Errorf("mark sleep reconcile fallback: env_id and reason are required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := assertLeaderFenceTx(tx, fence, nowStr); err != nil {
		return err
	}
	if _, err := tx.Exec(`
		UPDATE sleep_generations SET state = 'destroyed', updated_at = ?
		WHERE env_id = ? AND state IN ('active','superseded','recovering')`, nowStr, id); err != nil {
		return err
	}
	if _, err := tx.Exec(`
		UPDATE environments
		SET sleep_fallback_reason = ?,
		    demotion_state = '', demotion_target_tier = '', demotion_started_at = '', demotion_generation_id = '',
		    demotion_in_progress_reason = '', updated_at = ?
		WHERE id = ? AND state <> 'retired'`, r, nowStr, id); err != nil {
		return err
	}
	return tx.Commit()
}

// DestroyAllSleepGenerationsFenced is the retire-time terminal sleep cleanup
// (proposal 6.4): it releases every recorded hold, marks EVERY sleep_generations
// row for envID (including consumed and recovering rows) as "destroyed", and
// clears the environment's sleep columns while preserving sleep_seq.
func (d *DaemonStore) DestroyAllSleepGenerationsFenced(fence LeaderFence, envID string, now time.Time) error {
	id := strings.TrimSpace(envID)
	if id == "" {
		return fmt.Errorf("destroy all sleep generations: empty env_id")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := assertLeaderFenceTx(tx, fence, nowStr); err != nil {
		return err
	}
	if err := releaseSleepHoldsTx(tx, id, ""); err != nil {
		return err
	}
	if _, err := tx.Exec(`
		UPDATE sleep_generations SET state = 'destroyed', updated_at = ?
		WHERE env_id = ? AND state <> 'destroyed'`, nowStr, id); err != nil {
		return err
	}
	if _, err := tx.Exec(`
		UPDATE environments
		SET sleep_tier = '', filesystem_generation_id = '', suspended_snapshot_id = '', suspended_at = '',
		    tier_entered_at = '', held_memory_bytes = 0, held_disk_bytes = 0, placement_key = '',
		    demotion_reason = '', demotion_state = '', demotion_target_tier = '', demotion_started_at = '',
		    demotion_generation_id = '', demotion_in_progress_reason = '', sleep_fallback_reason = '', updated_at = ?
		WHERE id = ?`,
		nowStr, id); err != nil {
		return err
	}
	return tx.Commit()
}

// AbandonSleepGenerationsFenced is the first half of a rehydrate fallback: every
// generation row still active, superseded, or recovering becomes "destroyed"
// (consumed rows stay consumed), so nothing can ever be resumed, while the
// environment's sleep columns and every recorded hold are deliberately KEPT.
// Those columns are the durable "untrusted, must destroy" marker: until
// ClearSleepStateFenced runs after the bound sandbox is destroyed, any later
// wake sees a sleep record with no active generation and falls back again
// (destroy, never adopt), and no new generation can be recorded for the
// environment (ErrSleepStateUntrusted). The holds keep other writers off the
// session key until the destroy.
func (d *DaemonStore) AbandonSleepGenerationsFenced(fence LeaderFence, envID string, now time.Time) error {
	id := strings.TrimSpace(envID)
	if id == "" {
		return fmt.Errorf("abandon sleep generations: empty env_id")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := assertLeaderFenceTx(tx, fence, nowStr); err != nil {
		return err
	}
	if _, err := tx.Exec(`
		UPDATE sleep_generations SET state = 'destroyed', updated_at = ?
		WHERE env_id = ? AND state IN ('active','superseded','recovering')`, nowStr, id); err != nil {
		return err
	}
	return tx.Commit()
}

// ClearSleepStateFenced abandons every sleep generation of the environment: rows
// still active, superseded, or recovering become "destroyed" (consumed rows stay
// consumed), every recorded hold is released, and the sleep columns are cleared.
// wakePath, when non-empty, is recorded as last_wake_path. sleep_seq is never reset.
func (d *DaemonStore) ClearSleepStateFenced(fence LeaderFence, envID, wakePath string, now time.Time) error {
	return d.clearSleepState(fence, envID, wakePath, nil, now)
}

func (d *DaemonStore) clearSleepState(fence LeaderFence, envID, wakePath string, held *SleepHeld, now time.Time) error {
	id := strings.TrimSpace(envID)
	if id == "" {
		return fmt.Errorf("clear sleep state: empty env_id")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := assertLeaderFenceTx(tx, fence, nowStr); err != nil {
		return err
	}
	if held == nil {
		if err := releaseSleepHoldsTx(tx, id, ""); err != nil {
			return err
		}
		if _, err := tx.Exec(`
			UPDATE sleep_generations SET state = 'destroyed', updated_at = ?
			WHERE env_id = ? AND state IN ('active','superseded','recovering')`, nowStr, id); err != nil {
			return err
		}
	} else {
		// A clean wake leaves no active row (it was consumed); any hold still
		// recorded on an active row would be stale, so release those only.
		if err := releaseSleepHoldsTx(tx, id, "g.state = 'active'"); err != nil {
			return err
		}
	}
	var mem, disk int64
	var placement string
	if held != nil {
		mem, disk, placement = held.MemoryBytes, held.DiskBytes, strings.TrimSpace(held.PlacementKey)
		if mem < 0 || disk < 0 {
			return fmt.Errorf("clear sleep state: negative held bytes")
		}
	}
	if _, err := tx.Exec(`
		UPDATE environments
		SET sleep_tier = '', filesystem_generation_id = '', suspended_snapshot_id = '', suspended_at = '',
		    tier_entered_at = '', held_memory_bytes = ?, held_disk_bytes = ?, placement_key = ?,
		    demotion_reason = '', demotion_state = '', demotion_target_tier = '', demotion_started_at = '',
		    demotion_generation_id = '', demotion_in_progress_reason = '', sleep_fallback_reason = '',
		    last_wake_path = CASE WHEN ? = '' THEN last_wake_path ELSE ? END, updated_at = ?
		WHERE id = ?`,
		mem, disk, placement, strings.TrimSpace(wakePath), strings.TrimSpace(wakePath), nowStr, id); err != nil {
		return err
	}
	return tx.Commit()
}

// RenewSleepHoldsFenced extends every orchestrator-mode hold that belongs to an
// active generation of a non-retired environment. Only the daemon leader renews
// holds; nothing inside a sandbox can keep one alive.
func (d *DaemonStore) RenewSleepHoldsFenced(fence LeaderFence, ttl time.Duration, now time.Time) (int, error) {
	if ttl <= 0 {
		return 0, fmt.Errorf("renew sleep holds: ttl must be positive")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)
	tx, err := d.db.Begin()
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	if err := assertLeaderFenceTx(tx, fence, nowStr); err != nil {
		return 0, err
	}
	res, err := tx.Exec(`
		UPDATE session_leases SET expires_at = ?
		WHERE mode = 'orchestrator' AND EXISTS (
			SELECT 1 FROM sleep_generations g JOIN environments e ON e.id = g.env_id
			WHERE g.state = 'active' AND e.state <> 'retired' AND g.hold_holder_id <> ''
			  AND g.hold_session_key = session_leases.session_key
			  AND g.hold_holder_id = session_leases.holder_id)`,
		formatLeaseTime(now.Add(ttl)))
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return int(n), nil
}
