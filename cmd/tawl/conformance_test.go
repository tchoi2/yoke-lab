package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tchoi2/tawl/internal/conformance"
)

func TestConformanceCLIRunFormatsAndOutFile(t *testing.T) {
	outPath := filepath.Join(t.TempDir(), "out", "scoreboard.md")
	var buf bytes.Buffer

	err := runConformanceCommand(context.Background(), []string{
		"run",
		"--harness", "tawl-native",
		"--mode", "replay",
		"--format", "markdown",
		"--out", outPath,
	}, &buf)
	if err != nil {
		t.Fatalf("runConformanceCommand markdown: %v\n%s", err, buf.String())
	}

	disk, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read --out file: %v", err)
	}
	if string(disk) != buf.String() {
		t.Fatalf("--out file content differs from stdout")
	}
	if !strings.Contains(buf.String(), "## 11-Task Conformance Matrix") ||
		!strings.Contains(buf.String(), "## Harness Info") ||
		!strings.Contains(buf.String(), "## C8 Cost & Latency Scoreboard") ||
		!strings.Contains(buf.String(), "| Harness | Task | Status | Enforcement | Duration (ms) | Detail |") ||
		!strings.Contains(buf.String(), "**9 PASS** / **0 FAIL** / **2 GAP** / **0 SKIP**") {
		t.Fatalf("unexpected markdown output:\n%s", buf.String())
	}

	// JSON format round-trip check.
	var jbuf bytes.Buffer
	if err := runConformanceCommand(context.Background(), []string{
		"run",
		"--harness", "tawl-native",
		"--mode", "replay",
		"--format", "json",
	}, &jbuf); err != nil {
		t.Fatalf("runConformanceCommand json: %v", err)
	}
	var rep conformance.SuiteReport
	if err := json.Unmarshal(jbuf.Bytes(), &rep); err != nil {
		t.Fatalf("invalid JSON output: %v\n%s", err, jbuf.String())
	}
	if rep.TotalPass != 9 || rep.TotalGap != 2 || rep.TotalFail != 0 {
		t.Fatalf("unexpected JSON report totals: %+v", rep)
	}
}

func TestConformanceCLISkipsMissingExternalsCleanly(t *testing.T) {
	t.Setenv("PATH", "/usr/bin:/bin")
	var buf bytes.Buffer
	err := runConformanceCommand(context.Background(), []string{
		"run",
		"--harness", "all",
		"--mode", "replay",
		"--format", "table",
	}, &buf)
	if err != nil {
		t.Fatalf("expected clean exit 0 when external binaries are absent, got %v\n%s", err, buf.String())
	}
	if !strings.Contains(buf.String(), "PASS=9 FAIL=0 GAP=2 SKIP=22") {
		t.Fatalf("expected PASS=9 FAIL=0 GAP=2 SKIP=22 in table output:\n%s", buf.String())
	}
}

func TestConformanceCLIValidationErrors(t *testing.T) {
	var buf bytes.Buffer
	if err := runConformanceCommand(context.Background(), nil, &buf); err == nil {
		t.Fatalf("expected usage error for missing subcommand")
	}
	if err := runConformanceCommand(context.Background(), []string{"bogus"}, &buf); err == nil {
		t.Fatalf("expected error for unknown subcommand")
	}
	if err := runConformanceCommand(context.Background(), []string{"run", "--mode", "nope"}, &buf); err == nil {
		t.Fatalf("expected error for invalid --mode")
	}
	if err := runConformanceCommand(context.Background(), []string{"run", "--format", "xml"}, &buf); err == nil {
		t.Fatalf("expected error for invalid --format")
	}
}
