package store

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

// Sleep demotions (sleep tiers plan, P6). A demotion lowers a suspended
// environment's tier (hot to cold). It is never instant: while data moves the
// environment carries an in_progress marker, and the recorded tier and the active
// generation stay exactly as they were until one commit mints the new generation.
// Every write here carries the leader fence and re-checks the environment's
// recorded state inside its transaction, so a demotion that lost a race with a
// wake, a consume, or a retire changes nothing.

// Demotion progress values stored in environments.demotion_state.
const (
	DemotionStateNone       = ""
	DemotionStateInProgress = "in_progress"
)

var (
	// ErrDemotionNotLower reports a demotion whose target tier is not strictly
	// lower than the recorded tier (fence rule G6).
	ErrDemotionNotLower = errors.New("sleep demotion target tier is not lower than the recorded tier")
	// ErrDemotionNotSuspended reports a demotion for an environment that is not
	// suspended with a recorded tier (fence rule G6, rule R3).
	ErrDemotionNotSuspended = errors.New("environment is not suspended at a recorded sleep tier")
)

// Demoting reports whether a demotion is in progress for the generation the
// environment currently records. A marker written for an earlier generation
// never counts: generations are never reused (G1), so it cannot match again.
func (e Environment) Demoting() bool {
	return e.DemotionState == DemotionStateInProgress &&
		e.SleepTier != "" &&
		e.FilesystemGenerationID != "" &&
		e.DemotionGenerationID == e.FilesystemGenerationID
}

// ActiveDemotion returns the projected in-progress demotion view when e.Demoting()
// is true, or nil when no live demotion is in progress.
func (e Environment) ActiveDemotion() *EnvironmentDemotion {
	if !e.Demoting() {
		return nil
	}
	return &EnvironmentDemotion{
		State:      e.DemotionState,
		TargetTier: e.DemotionTargetTier,
		Reason:     e.DemotionInProgressReason,
		StartedAt:  e.DemotionStartedAt,
	}
}

// EffectiveDemotion returns the active in-progress demotion projection from
// either the pre-projected Demotion wire field or the persisted flat columns.
func (e Environment) EffectiveDemotion() *EnvironmentDemotion {
	if e.Demotion != nil && e.Demotion.State == DemotionStateInProgress {
		cp := *e.Demotion
		return &cp
	}
	return e.ActiveDemotion()
}

// DemotionExpired reports whether a live in_progress marker has passed its
// lease (demotion_started_at + lease <= now). A missing or unparseable
// demotion_started_at on a live marker is treated as expired so a crashed or
// malformed marker cannot disable the ladder or hot cap permanently.
// When lease <= 0, no marker is considered expired.
func (e Environment) DemotionExpired(now time.Time, lease time.Duration) bool {
	if !e.Demoting() || lease <= 0 {
		return false
	}
	started, ok := parseSleepMarkerTime(e.DemotionStartedAt)
	if !ok {
		return true
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return !now.Before(started.Add(lease))
}

// DemotingAt reports whether a live, unexpired demotion marker is in force at
// now under the given marker lease.
func (e Environment) DemotingAt(now time.Time, lease time.Duration) bool {
	return e.Demoting() && !e.DemotionExpired(now, lease)
}

func parseSleepMarkerTime(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t, true
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, true
	}
	return time.Time{}, false
}

// SleepingEnvironment is a suspended environment with its owning agent.
type SleepingEnvironment struct {
	AgentID string
	Env     Environment
}

// ListSleepingEnvironments returns every non-retired environment that is
// suspended at a recorded sleep tier, ordered by environment ID. Callers order by
// suspended_at themselves (the LRU order the hot cap evicts in). The hot-cap
// accounting is rebuilt from this on every use, so it can never drift from the
// record.
func (d *DaemonStore) ListSleepingEnvironments() ([]SleepingEnvironment, error) {
	rows, err := d.db.Query(`
		SELECT COALESCE((SELECT wm.agent_id FROM workspace_mounts wm
		                 WHERE wm.environment_id = environments.id AND wm.active = 1 LIMIT 1), ''),
		       ` + environmentSelectCols + `
		FROM environments
		WHERE sleep_tier <> '' AND state = 'suspended' AND sleep_fallback_reason = ''
		ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SleepingEnvironment
	for rows.Next() {
		var agentID string
		var e Environment
		var rootDevInt int64
		var snapshotPendingInt, workLostInt int
		if err := rows.Scan(&agentID,
			&e.ID, &e.WorkspaceID, &e.Kind, &e.RootPath, &rootDevInt, &e.OwnerPrincipal, &e.RemotePrincipal, &e.DriverName, &e.SandboxID, &e.RemoteRef,
			&e.EgressProfile, &e.RepoRef, &e.LastSnapshotID, &e.LastPromotedSnapshotID, &snapshotPendingInt, &e.State, &e.LastError,
			&workLostInt, &e.WorkLostKind, &e.WorkLostSummary, &e.WorkLostAt, &e.CreatedAt, &e.UpdatedAt,
			&e.SleepTier, &e.FilesystemGenerationID, &e.SuspendedSnapshotID, &e.SuspendedAt, &e.TierEnteredAt,
			&e.HeldMemoryBytes, &e.HeldDiskBytes, &e.PlacementKey, &e.SleepSeq, &e.LastWakePath, &e.DemotionReason,
			&e.DemotionState, &e.DemotionTargetTier, &e.DemotionStartedAt, &e.DemotionGenerationID, &e.DemotionInProgressReason, &e.SleepFallbackReason,
		); err != nil {
			return nil, err
		}
		if rootDevInt > 0 {
			e.RootDev = uint64(rootDevInt)
		}
		e.SnapshotPending = snapshotPendingInt != 0
		e.WorkLost = workLostInt != 0
		if agentID == "" {
			continue
		}
		out = append(out, SleepingEnvironment{AgentID: agentID, Env: e})
	}
	return out, rows.Err()
}

// SleepEnvironmentBySandbox finds the non-retired environment bound to a
// driver's sandbox ID, with its owning agent. It returns ErrNotFound when none is.
func (d *DaemonStore) SleepEnvironmentBySandbox(driverName, sandboxID string) (SleepingEnvironment, error) {
	var agentID, envID string
	err := d.db.QueryRow(`
		SELECT COALESCE((SELECT wm.agent_id FROM workspace_mounts wm
		                 WHERE wm.environment_id = environments.id AND wm.active = 1 LIMIT 1), ''), id
		FROM environments
		WHERE driver_name = ? AND sandbox_id = ? AND state <> 'retired'
		ORDER BY updated_at DESC LIMIT 1`, strings.TrimSpace(driverName), strings.TrimSpace(sandboxID)).Scan(&agentID, &envID)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && agentID == "") {
		return SleepingEnvironment{}, fmt.Errorf("sandbox %q on driver %q: %w", sandboxID, driverName, ErrNotFound)
	}
	if err != nil {
		return SleepingEnvironment{}, err
	}
	env, err := d.getEnvironmentByID(envID)
	if err != nil {
		return SleepingEnvironment{}, err
	}
	return SleepingEnvironment{AgentID: agentID, Env: env}, nil
}

// SetSleepDemotionFenced marks a demotion of the environment's recorded
// generation as in progress. Nothing else changes: the tier, the active
// generation, and every held value stay as recorded until CommitSleepDemotionFenced.
// It fails with ErrGenerationNotActive unless expectedGen is still the active
// generation, ErrDemotionNotSuspended unless the environment is suspended, and
// ErrDemotionNotLower unless target ranks strictly below the recorded tier.
func (d *DaemonStore) SetSleepDemotionFenced(fence LeaderFence, envID, expectedGen, target, reason string, startedAt, now time.Time) error {
	id := strings.TrimSpace(envID)
	if id == "" || expectedGen == "" {
		return fmt.Errorf("set sleep demotion: %w", ErrGenerationNotActive)
	}
	if !validSleepTiers[target] {
		return fmt.Errorf("set sleep demotion: invalid target tier %q", target)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if startedAt.IsZero() {
		startedAt = now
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
	var state, tier string
	if err := tx.QueryRow(`SELECT state, sleep_tier FROM environments WHERE id = ?`, id).Scan(&state, &tier); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("environment %q: %w", id, ErrNotFound)
		}
		return err
	}
	if state != "suspended" || tier == "" {
		return fmt.Errorf("environment %q: %w", id, ErrDemotionNotSuspended)
	}
	var active string
	if err := tx.QueryRow(`SELECT generation_id FROM sleep_generations WHERE env_id = ? AND state = 'active'`, id).Scan(&active); err != nil || active != expectedGen {
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		return fmt.Errorf("environment %q generation %q: %w", id, expectedGen, ErrGenerationNotActive)
	}
	if sandboxdriver.SleepTierRank(target) >= sandboxdriver.SleepTierRank(tier) {
		return fmt.Errorf("environment %q tier %q target %q: %w", id, tier, target, ErrDemotionNotLower)
	}
	if _, err := tx.Exec(`
		UPDATE environments
		SET demotion_state = 'in_progress', demotion_target_tier = ?, demotion_started_at = ?,
		    demotion_generation_id = ?, demotion_in_progress_reason = ?, updated_at = ?
		WHERE id = ? AND state = 'suspended'`,
		target, formatLeaseTime(startedAt), expectedGen, strings.TrimSpace(reason), nowStr, id); err != nil {
		return err
	}
	return tx.Commit()
}

// ClearSleepDemotionFenced removes the in-progress marker written for
// expectedGen (a demotion that timed out or failed, which records nothing new).
// It does nothing when the marker belongs to another generation.
func (d *DaemonStore) ClearSleepDemotionFenced(fence LeaderFence, envID, expectedGen string, now time.Time) error {
	id := strings.TrimSpace(envID)
	if id == "" || expectedGen == "" {
		return nil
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
		UPDATE environments
		SET demotion_state = '', demotion_target_tier = '', demotion_started_at = '',
		    demotion_generation_id = '', demotion_in_progress_reason = '', updated_at = ?
		WHERE id = ? AND demotion_generation_id = ? AND demotion_state = 'in_progress'`,
		nowStr, id, expectedGen); err != nil {
		return err
	}
	return tx.Commit()
}

// SleepDemotionOutcome is how CommitSleepDemotionFenced recorded a demotion.
type SleepDemotionOutcome string

const (
	// SleepDemotionCommitted: the new generation is now the active one.
	SleepDemotionCommitted SleepDemotionOutcome = "committed"
	// SleepDemotionSuperseded: the generation the demotion started from was
	// consumed, replaced, or retired meanwhile, so the new generation is
	// recorded as superseded and never becomes active (rule R2).
	SleepDemotionSuperseded SleepDemotionOutcome = "superseded"
)

// CommitSleepDemotionFenced records a committed demotion in one fenced
// transaction. It is applied only when generation gen.GenerationID was never
// recorded for the environment (G1, ErrGenerationReused otherwise), the
// environment is suspended with expectedGen still active, and gen.Tier ranks
// strictly below the recorded tier (ErrDemotionNotLower, ErrDemotionNotSuspended;
// fence rule G6). On success the previous row is superseded (releasing its hold),
// the new row is active, sleep_seq advances, tier_entered_at restarts, and the
// in-progress marker clears.
//
// When expectedGen is no longer active and recordSuperseded is set (a demotion
// this daemon started), the new generation is still inserted, as superseded, so a
// driver can never hand it out again; nothing else changes (rule R2).
func (d *DaemonStore) CommitSleepDemotionFenced(fence LeaderFence, envID, expectedGen string, gen SleepGeneration, upd SleepEnvUpdate, recordSuperseded bool, now time.Time) (SleepDemotionOutcome, int64, error) {
	id := strings.TrimSpace(envID)
	genID := gen.GenerationID
	if id == "" {
		return "", 0, fmt.Errorf("commit sleep demotion: empty env_id")
	}
	if genID == "" || strings.TrimSpace(genID) != genID {
		return "", 0, fmt.Errorf("commit sleep demotion: invalid generation_id %q", genID)
	}
	if !validSleepTiers[gen.Tier] {
		return "", 0, fmt.Errorf("commit sleep demotion: invalid tier %q", gen.Tier)
	}
	if !validSleepMintedBy[gen.MintedBy] {
		return "", 0, fmt.Errorf("commit sleep demotion: invalid minted_by %q", gen.MintedBy)
	}
	if upd.HeldMemoryBytes < 0 || upd.HeldDiskBytes < 0 {
		return "", 0, fmt.Errorf("commit sleep demotion: negative held bytes")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)
	tx, err := d.db.Begin()
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = tx.Rollback() }()
	if err := assertLeaderFenceTx(tx, fence, nowStr); err != nil {
		return "", 0, err
	}
	var seq int64
	var envState, envTier string
	if err := tx.QueryRow(`SELECT sleep_seq, state, sleep_tier FROM environments WHERE id = ?`, id).Scan(&seq, &envState, &envTier); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", 0, fmt.Errorf("environment %q: %w", id, ErrNotFound)
		}
		return "", 0, err
	}
	var exists int
	if err := tx.QueryRow(`SELECT COUNT(1) FROM sleep_generations WHERE env_id = ? AND generation_id = ?`, id, genID).Scan(&exists); err != nil {
		return "", 0, err
	}
	if exists > 0 {
		return "", 0, fmt.Errorf("environment %q generation %q: %w", id, genID, ErrGenerationReused)
	}
	newSeq := seq + 1

	var active, activeTier string
	aerr := tx.QueryRow(`SELECT generation_id, tier FROM sleep_generations WHERE env_id = ? AND state = 'active'`, id).Scan(&active, &activeTier)
	if aerr != nil && !errors.Is(aerr, sql.ErrNoRows) {
		return "", 0, aerr
	}
	stillActive := aerr == nil && active == expectedGen && expectedGen != ""
	if !stillActive || envState == "retired" {
		if !recordSuperseded || envState == "retired" {
			return "", 0, fmt.Errorf("environment %q generation %q: %w", id, expectedGen, ErrGenerationNotActive)
		}
		if _, err := tx.Exec(`
			INSERT INTO sleep_generations (env_id, generation_id, tier, minted_seq, minted_by, state, consumed_seq,
			                               hold_session_key, hold_holder_id, minted_at, updated_at)
			VALUES (?, ?, ?, ?, ?, 'superseded', 0, '', '', ?, ?)`,
			id, genID, gen.Tier, newSeq, gen.MintedBy, nowStr, nowStr); err != nil {
			return "", 0, err
		}
		if _, err := tx.Exec(`UPDATE environments SET sleep_seq = ?, updated_at = ? WHERE id = ?`, newSeq, nowStr, id); err != nil {
			return "", 0, err
		}
		if err := tx.Commit(); err != nil {
			return "", 0, err
		}
		return SleepDemotionSuperseded, newSeq, nil
	}
	if envState != "suspended" || envTier == "" {
		return "", 0, fmt.Errorf("environment %q: %w", id, ErrDemotionNotSuspended)
	}
	if sandboxdriver.SleepTierRank(gen.Tier) >= sandboxdriver.SleepTierRank(activeTier) {
		return "", 0, fmt.Errorf("environment %q tier %q demoted to %q: %w", id, activeTier, gen.Tier, ErrDemotionNotLower)
	}

	if err := releaseSleepHoldsTx(tx, id, "g.state = 'active'"); err != nil {
		return "", 0, err
	}
	if _, err := tx.Exec(`UPDATE sleep_generations SET state = 'superseded', updated_at = ? WHERE env_id = ? AND state = 'active'`, nowStr, id); err != nil {
		return "", 0, err
	}
	if _, err := tx.Exec(`
		INSERT INTO sleep_generations (env_id, generation_id, tier, minted_seq, minted_by, state, consumed_seq,
		                               hold_session_key, hold_holder_id, minted_at, updated_at)
		VALUES (?, ?, ?, ?, ?, 'active', 0, '', '', ?, ?)`,
		id, genID, gen.Tier, newSeq, gen.MintedBy, nowStr, nowStr); err != nil {
		if s := strings.ToLower(err.Error()); strings.Contains(s, "unique") || strings.Contains(s, "constraint") {
			return "", 0, fmt.Errorf("environment %q generation %q: %w", id, genID, ErrGenerationReused)
		}
		return "", 0, err
	}
	res, err := tx.Exec(`
		UPDATE environments
		SET sleep_tier = ?, filesystem_generation_id = ?, tier_entered_at = ?,
		    held_memory_bytes = ?, held_disk_bytes = ?,
		    placement_key = CASE WHEN ? = '' THEN placement_key ELSE ? END,
		    sleep_seq = ?, demotion_reason = ?,
		    demotion_state = '', demotion_target_tier = '', demotion_started_at = '', demotion_generation_id = '',
		    demotion_in_progress_reason = '',
		    updated_at = ?
		WHERE id = ? AND state = 'suspended'`,
		gen.Tier, genID, nowStr, upd.HeldMemoryBytes, upd.HeldDiskBytes,
		strings.TrimSpace(upd.PlacementKey), strings.TrimSpace(upd.PlacementKey),
		newSeq, strings.TrimSpace(upd.DemotionReason), nowStr, id)
	if err != nil {
		return "", 0, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return "", 0, fmt.Errorf("commit sleep demotion: environment %q not updated", id)
	}
	if err := tx.Commit(); err != nil {
		return "", 0, err
	}
	return SleepDemotionCommitted, newSeq, nil
}
