package store

// Store abstracts daemon and control-plane registry persistence.
// In M1b, *DaemonStore (SQLite) is the sole backend; a Postgres backend
// implementing Store is planned for hosted control-plane mode.
type Store interface {
	Close() error

	// Legacy sessions_index, schedules, rate limits, and usage ledger.
	UpsertSessionIndex(row SessionIndexRow) error
	SetSessionArchived(id string, archived bool) error
	ListSessions(includeArchived bool) ([]SessionIndexRow, error)
	GetSessionIndex(id string) (SessionIndexRow, error)
	AddSchedule(sc Schedule) error
	ListSchedules(sessionID string) ([]Schedule, error)
	DeleteSchedule(id string) error
	UpdateScheduleState(id, activeSessionID, lastRunAt, lastStatus string) error
	CheckAndRecordRate(bucket string, maxPerHour int) error
	RecordUsage(u UsageRecord) error
	TodaySpendUSD(nonInteractiveOnly bool) float64
}

var _ Store = (*DaemonStore)(nil)
