package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/tchoi2/yoke/internal/workspace"
)

func TestWriteAgentDiffDisplaysExecutableHarnessConfigLabel(t *testing.T) {
	var buf bytes.Buffer
	writeAgentDiff(&buf, workspace.DiffReport{
		WorkspaceID:         "ws_1",
		BaseSnapshotID:      "snap_base",
		CandidateSnapshotID: "snap_cand",
		Changes: []workspace.FileChange{
			{Path: ".agents/hooks.json", Action: "add", Labels: []string{workspace.LabelExecutableHarnessConfig}},
			{Path: "proof.txt", Action: "add"},
		},
	})
	out := buf.String()
	if !strings.Contains(out, "A  .agents/hooks.json  [executable-harness-config]") {
		t.Fatalf("expected executable-harness-config label in diff output:\n%s", out)
	}
	if strings.Contains(out, "proof.txt  [") {
		t.Fatalf("did not expect label on proof.txt:\n%s", out)
	}
}
