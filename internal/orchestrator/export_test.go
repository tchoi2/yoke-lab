package orchestrator

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/tchoi2/yoke/internal/adapter"
)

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
