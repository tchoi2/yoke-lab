package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/tchoi2/yoke/internal/spec"
)

func TestSpecsCLIOutputFormatters(t *testing.T) {
	idx, err := spec.NewIndex("")
	if err != nil {
		t.Fatal(err)
	}
	listed := idx.List()

	var lsBuf bytes.Buffer
	writeSpecsTable(&lsBuf, listed)
	lsOut := lsBuf.String()
	for _, role := range []string{"coordinator", "owner", "steward", "worker", "scout", "reviewer"} {
		if !strings.Contains(lsOut, role) {
			t.Fatalf("writeSpecsTable missing role %q:\n%s", role, lsOut)
		}
	}

	worker, err := idx.Resolve("spec:worker", false)
	if err != nil {
		t.Fatal(err)
	}
	var inspBuf bytes.Buffer
	writeSpecInspect(&inspBuf, worker)
	if !strings.Contains(inspBuf.String(), worker.Ref) || !strings.Contains(inspBuf.String(), "report_cap_bytes=2048") {
		t.Fatalf("unexpected writeSpecInspect output:\n%s", inspBuf.String())
	}

	cat := spec.DefaultDescriptorCatalog()
	cc, _ := cat.Get("claude-code")
	compiled, err := spec.Compile(worker, cc, spec.BoundedOverrides{}, spec.CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var compBuf bytes.Buffer
	writeCompiledPolicy(&compBuf, compiled)
	if !strings.Contains(compBuf.String(), "compact_at") || !strings.Contains(compBuf.String(), "1 C6 harness event(s)") {
		t.Fatalf("unexpected writeCompiledPolicy output:\n%s", compBuf.String())
	}

	dirtySpec := worker.Clone()
	dirtySpec.Source = spec.SourceFile
	dirtySpec.Path = "/tmp/specs/custom.toml"
	dirtySpec.Dirty = true
	dirtySpec.DirtyReason = spec.DirtyNotInGitRepo

	var dirtyInsp bytes.Buffer
	writeSpecInspect(&dirtyInsp, dirtySpec)
	if !strings.Contains(dirtyInsp.String(), "Dirty:       true (not_in_git_repo)") ||
		!strings.Contains(dirtyInsp.String(), "Source:      file (/tmp/specs/custom.toml)") {
		t.Fatalf("unexpected dirty writeSpecInspect output:\n%s", dirtyInsp.String())
	}

	var verbBuf bytes.Buffer
	writeSpecsTableVerbose(&verbBuf, []spec.IndexedSpec{worker, dirtySpec})
	verbOut := verbBuf.String()
	for _, want := range []string{"DIRTY_REASON", "PATH", "not_in_git_repo", "/tmp/specs/custom.toml"} {
		if !strings.Contains(verbOut, want) {
			t.Fatalf("writeSpecsTableVerbose missing %q:\n%s", want, verbOut)
		}
	}
}
