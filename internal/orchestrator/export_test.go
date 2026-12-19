package orchestrator

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/sandbox/remote"
	"github.com/tchoi2/yoke/internal/store"
)

// SetTestSleepMutantSkipConsume removes the G3 consume step (mutation check only).
func (o *Orchestrator) SetTestSleepMutantSkipConsume(skip bool) {
	o.mu.Lock()
	o.testSleepMutants.skipConsume = skip
	o.mu.Unlock()
}

// SetTestSleepMutantSkipGenerationCompare makes classifyWake skip the generation
// comparison (mutation check only).
func (o *Orchestrator) SetTestSleepMutantSkipGenerationCompare(skip bool) {
	o.mu.Lock()
	o.testSleepMutants.skipGenerationCompare = skip
	o.mu.Unlock()
}

// SetTestSleepMutantSkipStateMismatch turns sleepRecordStateMismatch into a no-op
// (mutation check only).
func (o *Orchestrator) SetTestSleepMutantSkipStateMismatch(skip bool) {
	o.mu.Lock()
	o.testSleepMutants.skipStateMismatch = skip
	o.mu.Unlock()
}

// SetTestSleepMutantClearOnFallback restores the pre-fix fallback that cleared
// the sleep record before the destroy (mutation check only).
func (o *Orchestrator) SetTestSleepMutantClearOnFallback(on bool) {
	o.mu.Lock()
	o.testSleepMutants.clearOnFallback = on
	o.mu.Unlock()
}

// SetTestSleepBeforeFinishWakeHook installs a crash point after a clean resume
// and before the wake is recorded.
func (o *Orchestrator) SetTestSleepBeforeFinishWakeHook(fn func(agentID string) error) {
	o.mu.Lock()
	o.testSleepMutants.beforeFinishWake = fn
	o.mu.Unlock()
}

// SetTestSleepFallbackBeforeDestroyHook installs a crash point after a fallback
// decision and before the untrusted sandbox is destroyed.
func (o *Orchestrator) SetTestSleepFallbackBeforeDestroyHook(fn func(agentID string) error) {
	o.mu.Lock()
	o.testSleepMutants.fallbackBeforeDestroy = fn
	o.mu.Unlock()
}

// SetTestVerifyCurrentSnapHook overrides rewind's current-snapshot verification.
func (o *Orchestrator) SetTestVerifyCurrentSnapHook(fn func(ctx context.Context, workspaceID, snapshotID string) error) {
	o.testVerifyCurrentSnapHook = fn
}

// TestEnsureRemoteSandbox runs the remote wake path for agt outside a turn and
// returns the live sandbox ID.
func (o *Orchestrator) TestEnsureRemoteSandbox(ctx context.Context, agt store.Agent) (string, error) {
	fence, ok := o.leader.Fence()
	if !ok {
		return "", errors.New("not leader")
	}
	adp, _ := o.cfg.Driver.AdapterFor(agt.Harness)
	env, err := o.cfg.Store.GetAgentEnvironment(agt.ID)
	if err != nil {
		return "", err
	}
	lr, err := o.ensureRemoteSandboxForTurn(ctx, fence, agt, adp, env)
	if lr == nil {
		return "", err
	}
	return lr.sandboxID, err
}

// TestSnapshotRemoteTurnBoundary invokes snapshotRemoteTurnBoundary directly
// under the active leader fence (used to test defense-in-depth guards).
func (o *Orchestrator) TestSnapshotRemoteTurnBoundary(ctx context.Context, agentID string) error {
	fence, ok := o.leader.Fence()
	if !ok {
		return errors.New("not leader")
	}
	env, err := o.cfg.Store.GetAgentEnvironment(agentID)
	if err != nil {
		return err
	}
	_, err = o.snapshotRemoteTurnBoundary(ctx, fence, agentID, env)
	return err
}

// TestSnapshotRemoteWorkspace invokes snapshotRemoteWorkspace directly under
// the active leader fence (used to test defense-in-depth backstop guards).
func (o *Orchestrator) TestSnapshotRemoteWorkspace(ctx context.Context, agentID string) error {
	fence, ok := o.leader.Fence()
	if !ok {
		return errors.New("not leader")
	}
	env, err := o.cfg.Store.GetAgentEnvironment(agentID)
	if err != nil {
		return err
	}
	_, err = o.snapshotRemoteWorkspace(ctx, fence, agentID, env, "test")
	return err
}

// TestSleepIdleRemoteAgent invokes sleepIdleRemoteAgent directly under the
// active leader fence for agentID.
func (o *Orchestrator) TestSleepIdleRemoteAgent(ctx context.Context, agentID string) error {
	fence, ok := o.leader.Fence()
	if !ok {
		return errors.New("not leader")
	}
	agt, err := o.cfg.Store.GetAgent(agentID)
	if err != nil {
		return err
	}
	env, err := o.cfg.Store.GetAgentEnvironment(agentID)
	if err != nil {
		return err
	}
	return o.sleepIdleRemoteAgent(ctx, fence, agt, env, o.now())
}

// maxParallelTests caps concurrent heavy integration tests in this package so
// high-core hosts (where go test defaults -parallel to GOMAXPROCS, e.g. 64-192)
// do not oversubscribe git/SQLite/fakedriver subprocesses and trip per-test
// context deadlines. On smaller runners (e.g. GOMAXPROCS=2), go test's own
// -parallel limit applies naturally before the semaphore is ever contended.
const maxParallelTests = 4

var parallelTestSem = make(chan struct{}, maxParallelTests)

// ParallelTest marks t as parallel and bounds concurrent execution across both
// internal (package orchestrator) and external (package orchestrator_test) tests
// in the same test binary. Must only be called on top-level tests (never inside
// a subtest whose parent already holds a slot).
//
// Exclusion rules -- do NOT opt a test into ParallelTest if it:
//   - calls t.Setenv, os.Setenv, or os.Chdir (mutates process-wide state)
//   - mutates shared package globals, hooks, or test mutant flags
//   - runs real bwrap jails
//   - binds fixed ports, shares tmux sockets, or relies on the default XDG_RUNTIME_DIR
//   - asserts tight real-clock upper-bound deadlines
func ParallelTest(t *testing.T) {
	t.Helper()
	t.Parallel()
	parallelTestSem <- struct{}{}
	t.Cleanup(func() { <-parallelTestSem })
}

// SetTestMutantPreSanitizeRealKey injects key into remote Mode B BaseEnv BEFORE
// sanitizer checks (compiled strictly under `go test`, never in production binaries).
func (o *Orchestrator) SetTestMutantPreSanitizeRealKey(key string) {
	o.mu.Lock()
	o.testMutantPreSanitizeRealKey = key
	o.mu.Unlock()
}

// SetTestMutantBypassSanitizerWrapOpener wraps the remote proc.spawn opener AFTER
// daemon env sanitization so security-mutant tests can prove wire-level leak checks
// catch a bypassed sanitizer (compiled strictly under `go test`).
func (o *Orchestrator) SetTestMutantBypassSanitizerWrapOpener(fn func(adapter.RemoteProcOpener) adapter.RemoteProcOpener) {
	o.mu.Lock()
	o.testMutantBypassSanitizerWrapOpener = fn
	o.mu.Unlock()
}

// SetTestMutantSkipModeBPostQuiesceSnapshot disables the B2 post-quiesce workspace
// snapshot so regression tests can verify the B2 test catches silent work loss.
func (o *Orchestrator) SetTestMutantSkipModeBPostQuiesceSnapshot(skip bool) {
	o.mu.Lock()
	o.testMutantSkipModeBPostQuiesceSnapshot = skip
	o.mu.Unlock()
}

// SetTestClaudeManagedSettingsDir overrides the system managed-settings directory
// inspected by remote Mode B claude-code baseline and BeforeStart checks
// (compiled strictly under `go test`, never in production binaries).
func (o *Orchestrator) SetTestClaudeManagedSettingsDir(dir string) {
	o.mu.Lock()
	o.testClaudeManagedSettingsDir = dir
	o.mu.Unlock()
}

// SetTestClaudeIntegrityExecErrHook injects a synthetic exec/transport error
// into remote Mode B claude-code pre-turn integrity verification so tests can
// verify non-tamper transport errors retry transiently without tamper events.
func (o *Orchestrator) SetTestClaudeIntegrityExecErrHook(fn func(agentID string) error) {
	o.mu.Lock()
	o.testClaudeIntegrityExecErrHook = fn
	o.mu.Unlock()
}

// WriteExecFileAtomic writes an executable file via a temporary file in the
// target directory (write -> close -> chmod -> rename) so concurrent readers
// and executors never observe a half-written or truncated executable. Transient
// Linux ETXTBSY errors (when a concurrent fork inherits the temporary write fd
// before execve completes) are resolved on the exec side by
// sandboxdriver.RetryStartOnETXTBSY.
func WriteExecFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-exec-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Chmod(tmpName, perm); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

// WriteTestExecFile writes an executable test script/binary atomically and fails
// t on error.
func WriteTestExecFile(t *testing.T, path string, data []byte, perm os.FileMode) {
	t.Helper()
	if err := WriteExecFileAtomic(path, data, perm); err != nil {
		t.Fatalf("write exec file %s: %v", path, err)
	}
}

// OpencodePinnedSchemaV226DDL returns a copy of the exact sqlite_master DDL
// statements pinned for opencode v2.2.6 (compiled strictly under `go test`).
func OpencodePinnedSchemaV226DDL() []string {
	out := make([]string, len(opencodePinnedSchemaV226DDL))
	copy(out, opencodePinnedSchemaV226DDL)
	return out
}

// ClassifyPreTurnErrorForTest exposes classifyPreTurnError to external tests.
func ClassifyPreTurnErrorForTest(err error) (string, bool) { return classifyPreTurnError(err) }

// LaunchCauseBadSpecForTest exposes the bad-spec launch cause label to external tests.
const LaunchCauseBadSpecForTest = LaunchCauseBadSpec

// AgentInFlight reports whether a turn is currently in flight for agentID.
func (o *Orchestrator) AgentInFlight(agentID string) bool { return o.isInFlight(agentID) }

// RemoteSnapshotStateAndChanged returns agentID's current snapshot coordinator status
// together with a channel that closes on the next coordinator state transition (or nil
// when no coordinator exists). Both are captured atomically under the coordinator lock.
func (o *Orchestrator) RemoteSnapshotStateAndChanged(agentID string) (RemoteSnapshotCoordStatus, <-chan struct{}) {
	c := o.getSnapshotCoord(agentID)
	if c == nil {
		return RemoteSnapshotCoordStatus{}, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.statusLocked(), c.changedCh
}

// SetTestSleepMutantNoLRUSort makes hot-cap eviction ignore LRU order (mutation
// check only).
func (o *Orchestrator) SetTestSleepMutantNoLRUSort(skip bool) {
	o.mu.Lock()
	o.testSleepMutants.noLRUSort = skip
	o.mu.Unlock()
}

// TestSleepPolicyTick runs one controller tick with the current leader fence.
func (o *Orchestrator) TestSleepPolicyTick() error {
	fence, ok := o.leader.Fence()
	if !ok {
		return errors.New("not leader")
	}
	o.sleepPolicyTick(fence, o.now())
	return nil
}

// TestWaitSleepPolicyIdle waits until no demotion or notification is in flight.
func (o *Orchestrator) TestWaitSleepPolicyIdle(timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		o.sleepPolicy.mu.Lock()
		idle := len(o.sleepPolicy.runs) == 0 && len(o.sleepPolicy.noticeQueues) == 0
		o.sleepPolicy.mu.Unlock()
		if idle {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return false
}

// TestReclaimExpiredSleepDemotions triggers leader-acquire expired marker
// reclaim synchronously using the current leader fence.
func (o *Orchestrator) TestReclaimExpiredSleepDemotions(ctx context.Context) error {
	fence, ok := o.leader.Fence()
	if !ok {
		return errors.New("not leader")
	}
	o.reclaimExpiredSleepDemotions(ctx, fence, o.now())
	return nil
}

// TestSleepDemotionLease exposes the computed in_progress marker lease duration.
func (o *Orchestrator) TestSleepDemotionLease() time.Duration {
	return o.sleepDemotionLease()
}

// TestSleepDemotionInFlight reports whether agentID currently has an active
// demotion or reclaim run in the sleep policy controller.
func (o *Orchestrator) TestSleepDemotionInFlight(agentID string) bool {
	o.sleepPolicy.mu.Lock()
	defer o.sleepPolicy.mu.Unlock()
	return o.sleepPolicy.runs[agentID] != nil
}

// SetTestBeforeRetireReapHook installs a callback invoked right before Step C
// reapRemoteSandbox in prepareRetireBody (test-only).
func (o *Orchestrator) SetTestBeforeRetireReapHook(fn func(agentID string)) {
	o.testBeforeRetireReapHook = fn
}

// SetTestBeforeShellExecRPCHook installs a callback invoked right before the
// suspended-RPC allowlist check in ExecAgent and OpenAgentShell (test-only).
func (o *Orchestrator) SetTestBeforeShellExecRPCHook(fn func(sandboxID, method string)) {
	o.mu.Lock()
	o.testBeforeShellExecRPC = fn
	o.mu.Unlock()
}

// SetTestSleepPolicyLogf captures sleep policy log lines (test-only).
func (o *Orchestrator) SetTestSleepPolicyLogf(fn func(format string, args ...any)) {
	o.sleepPolicy.mu.Lock()
	o.sleepPolicy.logf = fn
	o.sleepPolicy.mu.Unlock()
}

// TestIngestSleepNotice applies one provider demotion notification synchronously
// for the driver named driverName.
func (o *Orchestrator) TestIngestSleepNotice(driverName string, ev remote.StateEvent) {
	o.ingestSleepNotice(&remoteDriverEntry{name: driverName}, ev)
}
