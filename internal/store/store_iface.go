package store

import "time"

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

	// M1b registry, graph, tasks, resolution, tags, and external links.
	SyncSessionCreated(row SessionIndexRow, foundingTask *Task) error
	SyncSessionState(row SessionIndexRow) error
	SyncSessionArchived(id string) error
	ListAgents(f AgentFilter) ([]Agent, error)
	GetAgent(id string) (Agent, error)
	GetAgentDetail(id string) (AgentDetail, error)
	GetAgentTree(rootID string, maxDepth int) (*AgentTreeNode, error)
	UpsertTask(t Task) error
	GetTask(id string) (Task, error)
	ListTasks(f TaskFilter) ([]Task, error)
	ResolveRef(ref string) (ResolvedRef, error)
	AddAgentTag(agentID, tagName, contextMD string) error
	RemoveAgentTag(agentID, tagName string) error
	AddExternalLink(l ExternalLink) (ExternalLink, error)
	RemoveExternalLink(agentID, linkID string) error
	// M2 single-writer session leases and cumulative cost watermarks (Postgres-portable).
	AcquireSessionLease(sessionKey, holderID, mode string, ttl time.Duration, now time.Time) (SessionLease, error)
	RenewSessionLease(sessionKey, holderID string, fenceToken int64, ttl time.Duration, now time.Time) (SessionLease, error)
	ReleaseSessionLease(sessionKey, holderID string, fenceToken int64) error
	GetSessionLease(sessionKey string) (SessionLease, error)
	GetCostWatermark(harness, nativeSessionID string) (prevTotalUSD float64, found bool, err error)
	RecordCumulativeCost(harness, nativeSessionID string, curTotalUSD float64, now time.Time) (deltaUSD float64, reset bool, err error)

	// M2 external-agent registration, heartbeats, liveness sweeps, and D1.5 retire.
	RegisterExternalAgent(req RegisterExternalAgentReq, now time.Time) (AgentDetail, error)
	UpdateExternalAgent(id string, patch ExternalAgentPatch, now time.Time) (AgentDetail, error)
	SweepStaleExternalProcesses(localHost string, heartbeatTTL time.Duration, pidAlive func(int) bool, now time.Time) (int, error)
	RetireAgent(id string, childPolicy RetireChildPolicy, now time.Time) (Agent, error)
	ListActiveExternalProcesses() ([]ExternalProcessView, error)
}

var _ Store = (*DaemonStore)(nil)
