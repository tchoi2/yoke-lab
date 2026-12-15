package orchestrator

import (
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
