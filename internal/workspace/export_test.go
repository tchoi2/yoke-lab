package workspace

// SetTestMutantSkipHarnessHomeSHA256Check disables B1 SHA-256 hex/containment
// validation strictly under `go test` so the B1 traversal regression test can
// prove it fails under the mutant.
func SetTestMutantSkipHarnessHomeSHA256Check(skip bool) {
	testMutantSkipHarnessHomeSHA256Check = skip
}

// RunPortableHarnessHomeScriptWithNodeForTest exposes the Node write/walk helper
// paths for S2 regression tests.
var (
	PyWalkHarnessHomeScriptForTest   = pyWalkHarnessHomeScript
	NodeWalkHarnessHomeScriptForTest = nodeWalkHarnessHomeScript
	PyWriteBatchScriptForTest        = pyWriteBatchScript
	NodeWriteBatchScriptForTest      = nodeWriteBatchScript
)
