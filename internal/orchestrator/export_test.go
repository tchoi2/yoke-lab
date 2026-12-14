package orchestrator

import "github.com/tchoi2/tawl/internal/adapter"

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
