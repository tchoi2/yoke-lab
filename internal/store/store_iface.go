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
}

var _ Store = (*DaemonStore)(nil)
