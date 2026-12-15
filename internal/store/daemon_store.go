package store

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/tchoi2/yoke/internal/authz"
	_ "modernc.org/sqlite"
)

var ErrRateLimitExceeded = errors.New("hourly API rate limit exceeded")

const daemonSchemaSQL = `
CREATE TABLE IF NOT EXISTS sessions_index (
    id                TEXT PRIMARY KEY,
    title             TEXT NOT NULL DEFAULT '',
    kind              TEXT NOT NULL DEFAULT 'standard',
    parent_session_id TEXT NOT NULL DEFAULT '',
    template          TEXT NOT NULL DEFAULT '',
    cwd               TEXT NOT NULL,
    worktree_path     TEXT NOT NULL DEFAULT '',
    worktree_branch   TEXT NOT NULL DEFAULT '',
    model             TEXT NOT NULL DEFAULT 'gemini-4-neon',
    effort            TEXT NOT NULL DEFAULT 'high',
    pinned            INTEGER NOT NULL DEFAULT 0,
    unread            INTEGER NOT NULL DEFAULT 0,
    archived          INTEGER NOT NULL DEFAULT 0,
    active_status     TEXT NOT NULL DEFAULT 'idle',
    is_settled        INTEGER NOT NULL DEFAULT 1,
    last_run_failed   INTEGER NOT NULL DEFAULT 0,
    total_runs        INTEGER NOT NULL DEFAULT 0,
    input_tokens      INTEGER NOT NULL DEFAULT 0,
    cached_tokens     INTEGER NOT NULL DEFAULT 0,
    output_tokens     INTEGER NOT NULL DEFAULT 0,
    total_cost_usd    REAL NOT NULL DEFAULT 0.0,
    created_at        TEXT NOT NULL,
    updated_at        TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS schedules (
    id                TEXT PRIMARY KEY,
    session_id        TEXT NOT NULL,
    name              TEXT NOT NULL,
    every_sec         INTEGER NOT NULL CHECK (every_sec >= 300),
    hours_window      TEXT NOT NULL DEFAULT '',
    check_cmd         TEXT NOT NULL DEFAULT '',
    target_mode       TEXT NOT NULL DEFAULT 'fresh',
    prompt            TEXT NOT NULL DEFAULT '',
    enabled           INTEGER NOT NULL DEFAULT 1,
    active_session_id TEXT NOT NULL DEFAULT '',
    last_run_at       TEXT NOT NULL DEFAULT '',
    last_status       TEXT NOT NULL DEFAULT '',
    created_at        TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS rate_events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    bucket     TEXT NOT NULL,
    epoch_sec  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_rate_bucket_epoch ON rate_events(bucket, epoch_sec);

CREATE TABLE IF NOT EXISTS usage_ledger (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    day               TEXT NOT NULL,
    timestamp         TEXT NOT NULL,
    session_id        TEXT NOT NULL,
    parent_session_id TEXT NOT NULL DEFAULT '',
    kind              TEXT NOT NULL,
    model             TEXT NOT NULL,
    input_tokens      INTEGER NOT NULL,
    cached_tokens     INTEGER NOT NULL,
    output_tokens     INTEGER NOT NULL,
    cost_usd          REAL NOT NULL,
    cost_capacity_billed INTEGER NOT NULL DEFAULT 0,
    cost_untracked    INTEGER NOT NULL DEFAULT 0,
    cost_untracked_reason TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_usage_day ON usage_ledger(day);
`

type DaemonStore struct {
	path string
	db   *sql.DB
}

func OpenDaemonStore(dbPath string) (*DaemonStore, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
		return nil, fmt.Errorf("mkdir daemon dir: %w", err)
	}
	if err := tightenDaemonDirs(dbPath); err != nil {
		return nil, fmt.Errorf("tighten daemon dir perms: %w", err)
	}
	if err := precreatePrivateFile(dbPath); err != nil {
		return nil, fmt.Errorf("precreate daemon db: %w", err)
	}
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)", dbPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open daemon sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(daemonSchemaSQL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate daemon schema: %w", err)
	}
	// Backfill new columns safely if upgrading an older daemon.db
	alterCols := []string{
		`ALTER TABLE sessions_index ADD COLUMN effort TEXT NOT NULL DEFAULT 'high'`,
		`ALTER TABLE sessions_index ADD COLUMN pinned INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE sessions_index ADD COLUMN unread INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE sessions_index ADD COLUMN is_settled INTEGER NOT NULL DEFAULT 1`,
		`ALTER TABLE sessions_index ADD COLUMN last_run_failed INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE sessions_index ADD COLUMN input_tokens INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE sessions_index ADD COLUMN cached_tokens INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE sessions_index ADD COLUMN output_tokens INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE sessions_index ADD COLUMN agent_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE usage_ledger ADD COLUMN cost_capacity_billed INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE usage_ledger ADD COLUMN cost_untracked INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE usage_ledger ADD COLUMN cost_untracked_reason TEXT NOT NULL DEFAULT ''`,
	}
	for _, stmt := range alterCols {
		_, _ = db.Exec(stmt)
	}
	if err := migrateRegistrySchema(db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate registry schema: %w", err)
	}
	if err := migrateLeasesSchema(db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate leases schema: %w", err)
	}
	if err := migrateOrchestratorSchema(db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate orchestrator schema: %w", err)
	}
	if err := migrateOwnershipSchema(db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate ownership schema: %w", err)
	}
	if err := migrateSessionImportsSchema(db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate session_imports schema: %w", err)
	}
	if err := migrateUISessionsSchema(db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate ui_sessions schema: %w", err)
	}
	if err := tightenSQLiteFiles(dbPath); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("tighten daemon db perms: %w", err)
	}
	return &DaemonStore{path: dbPath, db: db}, nil
}

func (d *DaemonStore) Close() error {
	if d == nil || d.db == nil {
		return nil
	}
	return d.db.Close()
}

// migrateOwnershipSchema idempotently adds ownership, visibility, and server-derived principal
// columns to every state table in daemon.db (audit §4b) and backfills any empty values once
// with the daemon's own local UID principal.
func migrateOwnershipSchema(db *sql.DB) error {
	alterStmts := []string{
		`ALTER TABLE agents ADD COLUMN owner_principal TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE agents ADD COLUMN visibility TEXT NOT NULL DEFAULT 'private'`,
		`ALTER TABLE sessions_index ADD COLUMN owner_principal TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE sessions_index ADD COLUMN visibility TEXT NOT NULL DEFAULT 'private'`,
		`ALTER TABLE workspaces ADD COLUMN owner_principal TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE environments ADD COLUMN owner_principal TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE environments ADD COLUMN remote_principal TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE schedules ADD COLUMN owner_principal TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE tasks ADD COLUMN requester_principal TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE inbox ADD COLUMN sender_principal TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE approvals ADD COLUMN owner_principal TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE approvals ADD COLUMN approver_principal TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE agent_events ADD COLUMN actor_principal TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE usage_ledger ADD COLUMN principal TEXT NOT NULL DEFAULT ''`,
	}
	for _, stmt := range alterStmts {
		if _, err := db.Exec(stmt); err != nil {
			if !strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
				return fmt.Errorf("ownership alter (%s): %w", stmt, err)
			}
		}
	}

	daemonOwner := authz.DaemonOwner()
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	backfills := []struct {
		query string
		args  []any
	}{
		{`UPDATE agents SET owner_principal = ? WHERE owner_principal = ''`, []any{daemonOwner}},
		{`UPDATE agents SET visibility = 'private' WHERE visibility = ''`, nil},
		{`UPDATE sessions_index SET owner_principal = COALESCE((SELECT a.owner_principal FROM agents a WHERE (a.id = sessions_index.id OR a.active_session_id = sessions_index.id) AND a.owner_principal <> '' LIMIT 1), ?) WHERE owner_principal = ''`, []any{daemonOwner}},
		{`UPDATE sessions_index SET visibility = 'private' WHERE visibility = ''`, nil},
		{`UPDATE workspaces SET owner_principal = ? WHERE owner_principal = ''`, []any{daemonOwner}},
		{`UPDATE environments SET owner_principal = ? WHERE owner_principal = ''`, []any{daemonOwner}},
		{`UPDATE schedules SET owner_principal = COALESCE((SELECT s.owner_principal FROM sessions_index s WHERE s.id = schedules.session_id AND s.owner_principal <> ''), ?) WHERE owner_principal = ''`, []any{daemonOwner}},
		{`UPDATE tasks SET requester_principal = ? WHERE requester_principal = ''`, []any{daemonOwner}},
		{`UPDATE inbox SET sender_principal = ? WHERE sender_principal = ''`, []any{daemonOwner}},
		{`UPDATE approvals SET owner_principal = COALESCE((SELECT a.owner_principal FROM agents a WHERE a.id = approvals.agent_id AND a.owner_principal <> ''), ?) WHERE owner_principal = ''`, []any{daemonOwner}},
		{`UPDATE approvals SET approver_principal = owner_principal WHERE resolved_at <> '' AND approver_principal = ''`, nil},
		{`UPDATE agent_events SET actor_principal = ? WHERE actor_principal = ''`, []any{daemonOwner}},
		{`UPDATE usage_ledger SET principal = ? WHERE principal = ''`, []any{daemonOwner}},
	}
	for _, bf := range backfills {
		if _, err := tx.Exec(bf.query, bf.args...); err != nil {
			return fmt.Errorf("ownership backfill (%s): %w", bf.query, err)
		}
	}
	return tx.Commit()
}

func (d *DaemonStore) UpsertSessionIndex(row SessionIndexRow) error {
	if row.ActiveStatus == "" {
		row.ActiveStatus = "idle"
	}
	if row.Model == "" {
		row.Model = "gemini-4-neon"
	}
	if row.Effort == "" {
		row.Effort = "high"
	}
	if row.UpdatedAt == "" {
		row.UpdatedAt = nowUTC()
	}
	if row.CreatedAt == "" {
		row.CreatedAt = row.UpdatedAt
	}
	owner := strings.TrimSpace(row.OwnerPrincipal)
	if owner == "" {
		owner = authz.DaemonOwner()
	}
	vis := authz.NormalizeVisibility(row.Visibility)
	_, err := d.db.Exec(`
		INSERT INTO sessions_index (
			id, agent_id, title, kind, parent_session_id, template, cwd, worktree_path, worktree_branch,
			owner_principal, visibility,
			model, effort, pinned, unread, archived, active_status, is_settled, last_run_failed,
			total_runs, input_tokens, cached_tokens, output_tokens, total_cost_usd, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			agent_id = CASE WHEN sessions_index.agent_id = '' THEN excluded.agent_id ELSE sessions_index.agent_id END,
			owner_principal = CASE WHEN sessions_index.owner_principal = '' THEN excluded.owner_principal ELSE sessions_index.owner_principal END,
			visibility = CASE WHEN sessions_index.visibility = '' THEN excluded.visibility ELSE sessions_index.visibility END,
			title = excluded.title,
			worktree_path = excluded.worktree_path,
			worktree_branch = excluded.worktree_branch,
			model = excluded.model,
			effort = excluded.effort,
			pinned = excluded.pinned,
			unread = excluded.unread,
			archived = excluded.archived,
			active_status = excluded.active_status,
			is_settled = excluded.is_settled,
			last_run_failed = excluded.last_run_failed,
			total_runs = excluded.total_runs,
			input_tokens = excluded.input_tokens,
			cached_tokens = excluded.cached_tokens,
			output_tokens = excluded.output_tokens,
			total_cost_usd = excluded.total_cost_usd,
			updated_at = excluded.updated_at`,
		row.ID, row.ID, row.Title, string(row.Kind), row.ParentSessionID, row.Template, row.Cwd,
		row.WorktreePath, row.WorktreeBranch, owner, vis, row.Model, row.Effort,
		boolInt(row.Pinned), boolInt(row.Unread), boolInt(row.Archived),
		row.ActiveStatus, boolInt(row.IsSettled), boolInt(row.LastRunFailed),
		row.TotalRuns, row.InputTokens, row.CachedTokens, row.OutputTokens, row.TotalCostUSD,
		row.CreatedAt, row.UpdatedAt,
	)
	return err
}

func (d *DaemonStore) SetSessionArchived(id string, archived bool) error {
	_, err := d.db.Exec(`UPDATE sessions_index SET archived = ?, updated_at = ? WHERE id = ?`, boolInt(archived), nowUTC(), id)
	return err
}

const sessionIndexSelectCols = `
	id, title, kind, parent_session_id, template, cwd, worktree_path, worktree_branch,
	owner_principal, visibility,
	model, effort, pinned, unread, archived, active_status, is_settled, last_run_failed,
	total_runs, input_tokens, cached_tokens, output_tokens, total_cost_usd, created_at, updated_at`

func scanSessionIndexRow(scanner interface{ Scan(...any) error }) (SessionIndexRow, error) {
	var r SessionIndexRow
	var kindStr string
	var pinned, unread, arch, settled, failed int
	err := scanner.Scan(
		&r.ID, &r.Title, &kindStr, &r.ParentSessionID, &r.Template, &r.Cwd,
		&r.WorktreePath, &r.WorktreeBranch, &r.OwnerPrincipal, &r.Visibility, &r.Model, &r.Effort,
		&pinned, &unread, &arch, &r.ActiveStatus, &settled, &failed,
		&r.TotalRuns, &r.InputTokens, &r.CachedTokens, &r.OutputTokens, &r.TotalCostUSD,
		&r.CreatedAt, &r.UpdatedAt,
	)
	r.Kind = SessionKind(kindStr)
	r.Visibility = authz.NormalizeVisibility(r.Visibility)
	r.Pinned = pinned != 0
	r.Unread = unread != 0
	r.Archived = arch != 0
	r.IsSettled = settled != 0
	r.LastRunFailed = failed != 0
	return r, err
}

func (d *DaemonStore) ListSessions(includeArchived bool) ([]SessionIndexRow, error) {
	q := `SELECT ` + sessionIndexSelectCols + ` FROM sessions_index`
	if !includeArchived {
		q += ` WHERE archived = 0`
	}
	q += ` ORDER BY updated_at DESC`

	rows, err := d.db.Query(q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SessionIndexRow
	for rows.Next() {
		r, serr := scanSessionIndexRow(rows)
		if serr != nil {
			return nil, serr
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (d *DaemonStore) GetSessionIndex(id string) (SessionIndexRow, error) {
	row := d.db.QueryRow(`SELECT `+sessionIndexSelectCols+` FROM sessions_index WHERE id = ?`, id)
	return scanSessionIndexRow(row)
}

func (d *DaemonStore) AddSchedule(sc Schedule) error {
	if sc.EverySec < 300 {
		sc.EverySec = 300
	}
	if sc.TargetMode != "main" {
		sc.TargetMode = "fresh"
	}
	if sc.CreatedAt == "" {
		sc.CreatedAt = nowUTC()
	}
	owner := strings.TrimSpace(sc.OwnerPrincipal)
	if owner == "" {
		_ = d.db.QueryRow(`SELECT owner_principal FROM sessions_index WHERE id = ?`, sc.SessionID).Scan(&owner)
	}
	if strings.TrimSpace(owner) == "" {
		owner = authz.DaemonOwner()
	}
	_, err := d.db.Exec(`
		INSERT INTO schedules (id, session_id, owner_principal, name, every_sec, hours_window, check_cmd, target_mode, prompt, enabled, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		sc.ID, sc.SessionID, owner, sc.Name, sc.EverySec, sc.HoursWindow, sc.CheckCmd, sc.TargetMode, sc.Prompt, boolInt(sc.Enabled), sc.CreatedAt,
	)
	return err
}

func (d *DaemonStore) GetSchedule(id string) (Schedule, error) {
	var sc Schedule
	var en int
	err := d.db.QueryRow(`SELECT id, session_id, owner_principal, name, every_sec, hours_window, check_cmd, target_mode, prompt, enabled, active_session_id, last_run_at, last_status, created_at FROM schedules WHERE id = ?`, id).
		Scan(&sc.ID, &sc.SessionID, &sc.OwnerPrincipal, &sc.Name, &sc.EverySec, &sc.HoursWindow, &sc.CheckCmd, &sc.TargetMode, &sc.Prompt, &en, &sc.ActiveSessionID, &sc.LastRunAt, &sc.LastStatus, &sc.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Schedule{}, fmt.Errorf("schedule %q: %w", id, ErrNotFound)
	}
	sc.Enabled = en != 0
	return sc, err
}

func (d *DaemonStore) ListSchedules(sessionID string) ([]Schedule, error) {
	var rows *sql.Rows
	var err error
	if sessionID != "" {
		rows, err = d.db.Query(`SELECT id, session_id, owner_principal, name, every_sec, hours_window, check_cmd, target_mode, prompt, enabled, active_session_id, last_run_at, last_status, created_at FROM schedules WHERE session_id = ? ORDER BY created_at ASC`, sessionID)
	} else {
		rows, err = d.db.Query(`SELECT id, session_id, owner_principal, name, every_sec, hours_window, check_cmd, target_mode, prompt, enabled, active_session_id, last_run_at, last_status, created_at FROM schedules ORDER BY created_at ASC`)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Schedule
	for rows.Next() {
		var sc Schedule
		var en int
		if err := rows.Scan(&sc.ID, &sc.SessionID, &sc.OwnerPrincipal, &sc.Name, &sc.EverySec, &sc.HoursWindow, &sc.CheckCmd, &sc.TargetMode, &sc.Prompt, &en, &sc.ActiveSessionID, &sc.LastRunAt, &sc.LastStatus, &sc.CreatedAt); err != nil {
			return nil, err
		}
		sc.Enabled = en != 0
		out = append(out, sc)
	}
	return out, rows.Err()
}

func (d *DaemonStore) DeleteSchedule(id string) error {
	_, err := d.db.Exec(`DELETE FROM schedules WHERE id = ?`, id)
	return err
}

func (d *DaemonStore) UpdateScheduleState(id, activeSessionID, lastRunAt, lastStatus string) error {
	_, err := d.db.Exec(`UPDATE schedules SET active_session_id = ?, last_run_at = ?, last_status = ? WHERE id = ?`, activeSessionID, lastRunAt, lastStatus, id)
	return err
}

func (d *DaemonStore) CheckAndRecordRate(bucket string, maxPerHour int) error {
	if maxPerHour <= 0 {
		return nil
	}
	now := time.Now().Unix()
	cutoff := now - 3600
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	_, _ = tx.Exec(`DELETE FROM rate_events WHERE epoch_sec < ?`, cutoff)
	var cnt int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM rate_events WHERE bucket = ? AND epoch_sec >= ?`, bucket, cutoff).Scan(&cnt); err != nil {
		return err
	}
	if cnt >= maxPerHour {
		return fmt.Errorf("%w (%s: %d/%d in rolling hour)", ErrRateLimitExceeded, bucket, cnt, maxPerHour)
	}
	if _, err := tx.Exec(`INSERT INTO rate_events (bucket, epoch_sec) VALUES (?, ?)`, bucket, now); err != nil {
		return err
	}
	return tx.Commit()
}

func (d *DaemonStore) RecordUsage(u UsageRecord) error {
	if u.Day == "" {
		u.Day = time.Now().UTC().Format("2006-01-02")
	}
	if u.Timestamp == "" {
		u.Timestamp = nowUTC()
	}
	principal := strings.TrimSpace(u.Principal)
	if principal == "" && strings.TrimSpace(u.SessionID) != "" {
		_ = d.db.QueryRow(`SELECT owner_principal FROM sessions_index WHERE id = ?`, u.SessionID).Scan(&principal)
		if strings.TrimSpace(principal) == "" {
			_ = d.db.QueryRow(`SELECT owner_principal FROM agents WHERE id = ? OR active_session_id = ? LIMIT 1`, u.SessionID, u.SessionID).Scan(&principal)
		}
	}
	if strings.TrimSpace(principal) == "" {
		principal = authz.DaemonOwner()
	}
	_, err := d.db.Exec(`
		INSERT INTO usage_ledger (day, timestamp, session_id, parent_session_id, principal, kind, model, input_tokens, cached_tokens, output_tokens, cost_usd, cost_capacity_billed, cost_untracked, cost_untracked_reason)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		u.Day, u.Timestamp, u.SessionID, u.ParentSessionID, principal, string(u.Kind), u.Model,
		u.InputTokens, u.CachedTokens, u.OutputTokens, u.CostUSD,
		boolInt(u.CostCapacityBilled), boolInt(u.CostUntracked), strings.TrimSpace(u.CostUntrackedReason),
	)
	return err
}

func (d *DaemonStore) TodaySpendUSD(nonInteractiveOnly bool) float64 {
	return d.SpendUSDForDay(time.Now().UTC(), nonInteractiveOnly)
}

func (d *DaemonStore) TodayUntrackedModels() []string {
	return d.UntrackedModelsForDay(time.Now().UTC())
}

// UntrackedModelsForDay returns the sorted distinct model names that recorded untracked cost
// on the UTC calendar day of now.
func (d *DaemonStore) UntrackedModelsForDay(now time.Time) []string {
	return d.flaggedModelsForDay(now, "cost_untracked")
}

func (d *DaemonStore) TodayCapacityBilledModels() []string {
	return d.CapacityBilledModelsForDay(time.Now().UTC())
}

// CapacityBilledModelsForDay returns the sorted distinct model names that recorded capacity-billed ($0)
// usage on the UTC calendar day of now.
func (d *DaemonStore) CapacityBilledModelsForDay(now time.Time) []string {
	return d.flaggedModelsForDay(now, "cost_capacity_billed")
}

func (d *DaemonStore) flaggedModelsForDay(now time.Time, col string) []string {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	day := now.UTC().Format("2006-01-02")
	var query string
	switch col {
	case "cost_capacity_billed":
		query = `SELECT DISTINCT model FROM usage_ledger WHERE day = ? AND cost_capacity_billed <> 0 ORDER BY model ASC`
	default:
		query = `SELECT DISTINCT model FROM usage_ledger WHERE day = ? AND cost_untracked <> 0 ORDER BY model ASC`
	}
	rows, err := d.db.Query(query, day)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var m string
		if rows.Scan(&m) == nil {
			m = strings.TrimSpace(m)
			if m == "" {
				m = "unknown"
			}
			out = append(out, m)
		}
	}
	return out
}

// SpendUSDForDay sums usage_ledger spend for the UTC calendar day of now (defaulting
// zero now to time.Now().UTC()). All usage_ledger writers key rows by UTC YYYY-MM-DD.
func (d *DaemonStore) SpendUSDForDay(now time.Time, nonInteractiveOnly bool) float64 {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	day := now.UTC().Format("2006-01-02")
	q := `SELECT COALESCE(SUM(cost_usd), 0) FROM usage_ledger WHERE day = ?`
	if nonInteractiveOnly {
		q += ` AND kind IN ('worker', 'heartbeat', 'bot')`
	}
	var sum float64
	_ = d.db.QueryRow(q, day).Scan(&sum)
	return sum
}
