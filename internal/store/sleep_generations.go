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
    state            TEXT NOT NULL CHECK (state IN ('active','consumed','superseded','destroyed')),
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

// Sleep generation row states.
const (
	SleepGenerationActive     = "active"
	SleepGenerationConsumed   = "consumed"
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
		held_memory_bytes = ?, held_disk_bytes = ?, placement_key = ?, sleep_seq = ?, demotion_reason = ?`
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

// AbandonSleepGenerationsFenced is the first half of a rehydrate fallback: every
// generation row still active or superseded becomes "destroyed" (consumed rows
// stay consumed), so nothing can ever be resumed, while the environment's sleep
// columns and every recorded hold are deliberately KEPT. Those columns are the
// durable "untrusted, must destroy" marker: until ClearSleepStateFenced runs after
// the bound sandbox is destroyed, any later wake sees a sleep record with no
// active generation and falls back again (destroy, never adopt), and no new
// generation can be recorded for the environment (ErrSleepStateUntrusted). The
// holds keep other writers off the session key until the destroy.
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
		WHERE env_id = ? AND state IN ('active','superseded')`, nowStr, id); err != nil {
		return err
	}
	return tx.Commit()
}

// ClearSleepStateFenced abandons every sleep generation of the environment: rows
// still active or superseded become "destroyed" (consumed rows stay consumed),
// every recorded hold is released, and the sleep columns are cleared. wakePath,
// when non-empty, is recorded as last_wake_path. sleep_seq is never reset.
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
			WHERE env_id = ? AND state IN ('active','superseded')`, nowStr, id); err != nil {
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
		    tier_entered_at = '', held_memory_bytes = ?, held_disk_bytes = ?, placement_key = ?, demotion_reason = '',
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
