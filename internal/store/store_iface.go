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
	GetSchedule(id string) (Schedule, error)
	ListSchedules(sessionID string) ([]Schedule, error)
	DeleteSchedule(id string) error
	UpdateScheduleState(id, activeSessionID, lastRunAt, lastStatus string) error
	CheckAndRecordRate(bucket string, maxPerHour int) error
	RecordUsage(u UsageRecord) error
	TodaySpendUSD(nonInteractiveOnly bool) float64
	SpendUSDForDay(now time.Time, nonInteractiveOnly bool) float64
	TodayUntrackedModels() []string
	UntrackedModelsForDay(now time.Time) []string
	TodayCapacityBilledModels() []string
	CapacityBilledModelsForDay(now time.Time) []string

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
	ResolveAgentTarget(ref string, opts ResolveAgentTargetOpts) (Agent, error)
	AddAgentTag(agentID, tagName, contextMD string) error
	RemoveAgentTag(agentID, tagName string) error
	AddExternalLink(l ExternalLink) (ExternalLink, error)
	RemoveExternalLink(agentID, linkID string) error
	// M2 single-writer session leases and cumulative cost watermarks (Postgres-portable).
	AcquireSessionLease(sessionKey, holderID, mode string, ttl time.Duration, now time.Time) (SessionLease, error)
	AcquireSessionLeaseWithRole(sessionKey, holderID, mode, role string, ttl time.Duration, now time.Time) (SessionLease, error)
	RenewSessionLease(sessionKey, holderID string, fenceToken int64, ttl time.Duration, now time.Time) (SessionLease, error)
	ReleaseSessionLease(sessionKey, holderID string, fenceToken int64) error
	GetSessionLease(sessionKey string) (SessionLease, error)
	ReapStaleHeadlessLeasesFenced(fence LeaderFence, liveAgentIDs []string, now time.Time) (int, error)
	CountActiveLeasesByRole(now time.Time) (map[string]int, error)
	GetCostWatermark(harness, nativeSessionID string) (prevTotalUSD float64, found bool, err error)
	RecordCumulativeCost(harness, nativeSessionID string, curTotalUSD float64, now time.Time) (deltaUSD float64, reset bool, err error)

	// M2 external-agent registration, heartbeats, liveness sweeps, and D1.5 retire.
	RegisterExternalAgent(req RegisterExternalAgentReq, now time.Time) (AgentDetail, error)
	UpdateExternalAgent(id string, patch ExternalAgentPatch, now time.Time) (AgentDetail, error)
	SweepStaleExternalProcesses(localHost string, heartbeatTTL time.Duration, pidAlive func(int) bool, now time.Time) (int, error)
	RetireAgent(id string, childPolicy RetireChildPolicy, now time.Time) (Agent, error)
	ListActiveExternalProcesses() ([]ExternalProcessView, error)

	// M2 Phase 2 durable orchestrator state, fenced atomic transitions, single inbox, outbox, and spec blobs.
	PutSpecBlob(blob SpecBlob, now time.Time) error
	DeleteSpecBlob(hash string) error
	GetSpecBlobByHash(hashOrPrefix string) (SpecBlob, error)
	EnqueueInboxAndScheduleWake(req EnqueueInboxReq, now time.Time) (InboxItem, error)
	MarkInboxItemDelivered(id int64, now time.Time) (bool, error)
	ClaimDueTimers(fence LeaderFence, limit int, now time.Time) ([]WakeTimer, error)
	ClaimDueTimersExcludingWakeAgents(fence LeaderFence, limit int, now time.Time, excludeWakeAgentIDs []string) ([]WakeTimer, error)
	ClaimDueTimersExcluding(fence LeaderFence, limit int, excludeAgentIDs []string, now time.Time) ([]WakeTimer, error)
	ClaimDueTimersFiltered(fence LeaderFence, limit int, excludeAllAgentIDs, excludeWakeAgentIDs []string, now time.Time) ([]WakeTimer, error)
	ScheduleWakeTimer(fence LeaderFence, agentID, kind, dedupeKey, payloadJSON string, wakeAt, now time.Time) error
	CancelAgentTimers(fence LeaderFence, agentID, kind string, now time.Time) error
	DrainAgentInbox(fence LeaderFence, agentID string, now time.Time) ([]InboxItem, error)
	DrainAgentInboxUpTo(fence LeaderFence, agentID string, maxID int64, now time.Time) ([]InboxItem, error)
	FailAgentQueuedInbox(fence LeaderFence, agentID, reason string, now time.Time) ([]InboxItem, error)
	ListAgentInbox(agentID, state string, limit int) ([]InboxItem, error)
	CountQueuedInbox(agentID string) (int, error)
	ListAgentsWithDueWork(now time.Time) ([]string, error)
	CommitTurnOutcome(fence LeaderFence, req CommitTurnOutcomeReq, now time.Time) error
	StartTurnTasksFenced(fence LeaderFence, tasks []Task, now time.Time) error
	TransitionAgentState(fence LeaderFence, agentID string, state AgentState, idleWarmUntil string, outboxItems []OutboxItem, now time.Time) error
	ClaimPendingOutbox(fence LeaderFence, limit int, now time.Time) ([]OutboxItem, error)
	MarkOutboxSent(fence LeaderFence, id int64, now time.Time) error
	RescheduleOutboxRetry(fence LeaderFence, id int64, nextRetryAt time.Time, lastErr string, now time.Time) error
	UpsertManagedAgent(a Agent, parentID, workDir string, now time.Time) error
	SpawnManagedAgent(fence LeaderFence, req SpawnManagedAgentReq, now time.Time) (AgentDetail, error)
	DemoteInboxItemToFollowUp(id int64, now time.Time) error
	RecordAgentBlocked(fence LeaderFence, req RecordBlockedReq, now time.Time) (Approval, error)
	ListApprovals(agentID string, openOnly bool, limit int) ([]Approval, error)
	GetApproval(nonce string) (Approval, error)
	ResolveApproval(nonce, decision, approverID string, now time.Time) (Approval, error)
	ResolveApprovalWithMeta(nonce, decision string, meta ApprovalResolutionMeta, now time.Time) (Approval, error)
	ListActiveProcessPIDs(localHost string) (map[int]string, error)
	CancelTask(taskID string, now time.Time) (Task, error)
	GetAgentParentID(agentID string) (string, error)
	GetAgentWorkDir(agentID string) (string, error)
	HasOpenApprovals(agentID string, now time.Time) (bool, error)
	RequestAgentRollover(agentID, mode, targetHarness, reason string, now time.Time) (Agent, error)
	CommitAgentRollover(fence LeaderFence, req CommitRolloverReq, now time.Time) (AgentSession, error)
	RecordControlPlaneUsage(req ControlPlaneUsageReq, now time.Time) (bool, error)
	ListAgentSessions(agentID string, limit int) ([]AgentSession, error)
	GetActiveAgentSession(agentID string) (AgentSession, bool, error)
	UpdateSessionNativeRef(fence LeaderFence, sessionID, nativeSessionID string, now time.Time) error

	// Remote sandbox environment metadata and fenced startup reconciliation.
	GetAgentEnvironment(agentID string) (Environment, error)
	UpdateEnvironmentRemoteRef(envID, remoteRef, state, lastErr string, now time.Time) error
	UpdateEnvironmentBindingFenced(fence LeaderFence, envID, sandboxID, remoteRef, state, lastErr string, now time.Time) error
	UpdateEnvironmentBindingReasonFenced(fence LeaderFence, envID, sandboxID, remoteRef, state, lastErr, degradedReason string, now time.Time) error
	UpdateEnvironmentLastSnapshot(fence LeaderFence, envID, snapshotID string, now time.Time) error
	UpdateEnvironmentLastSnapshotPreserveWorkLost(fence LeaderFence, envID, snapshotID string, now time.Time) error
	SetEnvironmentSnapshotPendingFenced(fence LeaderFence, envID string, pending bool, now time.Time) error
	SetEnvironmentLastPromotedSnapshotFenced(fence LeaderFence, envID, snapshotID string, now time.Time) error
	ListRemoteAgentsForReconcile() ([]RemoteAgentEnvironment, error)
	ListRemoteEnvironmentsWithErrors() ([]RemoteAgentEnvironment, error)
	ListAllRemoteEnvironments() ([]Environment, error)

	// Sleep-tier single-use generation fence (sleep_generations.go).
	RecordSleepGenerationFenced(fence LeaderFence, envID string, gen SleepGeneration, upd SleepEnvUpdate, hold *SleepHold, now time.Time) (int64, error)
	ConsumeSleepGenerationFenced(fence LeaderFence, envID, generationID string, swap *SleepHoldSwap, now time.Time) (int64, SessionLease, error)
	BeginSleepRecoveryFenced(fence LeaderFence, envID, generationID string, now time.Time) (int64, error)
	RecordRecoveredSleepGenerationFenced(fence LeaderFence, envID, fromGenID string, gen SleepGeneration, now time.Time) (int64, error)
	ActiveSleepGeneration(envID string) (SleepGeneration, error)
	ListSleepGenerations(envID string) ([]SleepGeneration, error)
	FinishSleepWakeFenced(fence LeaderFence, envID, wakePath string, held SleepHeld, now time.Time) error
	MarkSleepReconcileFallbackFenced(fence LeaderFence, envID, reason string, now time.Time) error
	DestroyAllSleepGenerationsFenced(fence LeaderFence, envID string, now time.Time) error
	AbandonSleepGenerationsFenced(fence LeaderFence, envID string, now time.Time) error
	ClearSleepStateFenced(fence LeaderFence, envID, wakePath string, now time.Time) error
	RenewSleepHoldsFenced(fence LeaderFence, ttl time.Duration, now time.Time) (int, error)

	// Sleep demotion (sleep_demotion.go).
	ListSleepingEnvironments() ([]SleepingEnvironment, error)
	SleepEnvironmentBySandbox(driverName, sandboxID string) (SleepingEnvironment, error)
	SetSleepDemotionFenced(fence LeaderFence, envID, expectedGen, target, reason string, startedAt, now time.Time) error
	ClearSleepDemotionFenced(fence LeaderFence, envID, expectedGen string, now time.Time) error
	CommitSleepDemotionFenced(fence LeaderFence, envID, expectedGen string, gen SleepGeneration, upd SleepEnvUpdate, recordSuperseded bool, now time.Time) (SleepDemotionOutcome, int64, error)
	RecordDriverRun(driverName, runID, origin string, now time.Time) error
	ListDriverRuns(driverName string) ([]string, error)
	ListReapableDriverRuns(driverName string) ([]string, error)
	ReconcileRemoteAgentOnStartup(fence LeaderFence, agentID, envID string, now time.Time) error
	ReconcileLocalAgentOnStartup(fence LeaderFence, req ReconcileLocalAgentStartupReq, now time.Time) (ReconcileLocalAgentStartupResult, error)
	MarkLocalAgentCrashRecoveryStalledFenced(fence LeaderFence, agentID, summary, payloadJSON string, now time.Time) error
	ClearLocalAgentCrashRecoveryStalledFenced(fence LeaderFence, agentID, summary, actorPrincipal string, now time.Time) (bool, error)
	SetEnvironmentDegradedReasonFenced(fence LeaderFence, envID, reason string, now time.Time) error
	GetEnvironmentDegradedReason(envID string) (string, error)
	ClearAgentBlockedKindFenced(fence LeaderFence, agentID, kind string, now time.Time) (bool, error)
	UpdateEnvironmentRootDevFenced(fence LeaderFence, envID string, rootDev uint64, now time.Time) error
	MarkRemoteEnvironmentReapPending(fence LeaderFence, agentID, envID, lastErr string, now time.Time) error
	MarkEnvironmentWorkLost(fence LeaderFence, envID, kind, summary string, now time.Time) error
	ListWorkLostNotices(agentID string, limit int) ([]WorkLostNotice, error)
	RecordAgentEvent(agentID, kind, summary string, now time.Time) (AgentEvent, error)
	RecordAgentEventWithActor(agentID, kind, summary, actorPrincipal string, now time.Time) (AgentEvent, error)
	ListAgentEvents(agentID string, limit int) ([]AgentEvent, error)
	RecordAgentNotice(n AgentNotice, now time.Time) (AgentNotice, bool, error)
	ListAgentNotices(agentID string, limit int) ([]AgentNotice, error)
	AcquireAgentHold(fence LeaderFence, hold AgentHold, now time.Time) (AgentHold, error)
	HeartbeatAgentHold(fence LeaderFence, agentID, holdID string, childPID int, childStartTime uint64, now time.Time) (AgentHold, error)
	ReleaseAgentHold(fence LeaderFence, agentID, holdID string, now time.Time) (AgentHold, bool, error)
	GetAgentHold(agentID string) (AgentHold, error)
	ListAgentHolds() ([]AgentHold, error)
	EnsureAgentSessionNativeRef(fence LeaderFence, agentID, harness, nativeSessionID string, now time.Time) (AgentSession, error)
	UpsertAgyConversationGuard(guard AgyConversationGuard, now time.Time) error
	GetAgyConversationGuard(convID string) (AgyConversationGuard, bool, error)
	// Git worktree workspace registration and lookup.
	EnsureWorktreeWorkspace(canonicalPath, name, branch string, now time.Time) (Workspace, bool, error)
	EnsureWorktreeWorkspaceForOwner(canonicalPath, name, branch, ownerPrincipal string, now time.Time) (Workspace, bool, error)
	ListAgentsByWorktreePath(canonicalPath string, includeRetired bool) ([]AgentDetail, error)
	// Rewind turn checkpoints, session switching, and durable undo checkpoints.
	BackfillTurnSnapshotFenced(fence LeaderFence, agentID, taskID, snapshotID, workspaceID string, now time.Time) (int64, error)
	RecordTurnCheckpoint(fence LeaderFence, cp TurnCheckpoint, now time.Time) (TurnCheckpoint, error)
	ListTurnCheckpoints(agentID, sessionID string, limit int) ([]TurnCheckpoint, error)
	SwitchAgentSessionFenced(fence LeaderFence, req SwitchSessionReq, now time.Time) (AgentSession, error)
	RecordRewindCheckpoint(fence LeaderFence, cp RewindCheckpoint, now time.Time) (RewindCheckpoint, error)
	GetLatestUndoableRewind(agentID string) (RewindCheckpoint, bool, error)
	GetLatestUndoneRewind(agentID string) (RewindCheckpoint, bool, error)
	ListRewindCheckpoints(agentID string, limit int) ([]RewindCheckpoint, error)
	MarkRewindUndone(fence LeaderFence, rewindID, preUndoSnapshotID string, now time.Time) error

	// Session export/import provenance and spec pin updates.
	RecordSessionImport(rec SessionImport) error
	GetSessionImport(sessionID string) (SessionImport, error)
	UpdateAgentSpecPin(agentID, specRef, specPin string, now time.Time) error
	DeleteSessionRollback(sessionID string) error

	// Persistent hashed Web UI browser sessions and daemon metadata.
	CreateUISession(sess UISession) error
	GetUISession(tokenHash string) (UISession, error)
	TouchUISession(tokenHash string, lastSeenAt, expiresAt time.Time) error
	DeleteUISession(tokenHash string) error
	DeleteAllUISessions() (int64, error)
	PruneExpiredUISessions(now time.Time) (int64, error)
	GetDaemonMeta(key string) (string, error)
	SetDaemonMeta(key, value string) error
}

var _ Store = (*DaemonStore)(nil)
