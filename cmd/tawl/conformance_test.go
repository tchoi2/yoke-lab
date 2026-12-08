package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/tchoi2/tawl/internal/conformance"
	"github.com/tchoi2/tawl/internal/conformance/jail"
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

func TestConformanceCLIJailTierFormats(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("jail conformance probes target Linux")
	}

	// Table format (full P1-P13 run against none backend -> exit 0 on honest GAPs).
	var tbuf bytes.Buffer
	if err := runConformanceCommand(context.Background(), []string{
		"run",
		"--tier", "jail",
		"--sandbox", "none",
		"--format", "table",
	}, &tbuf); err != nil {
		t.Fatalf("runConformanceCommand jail table: %v\n%s", err, tbuf.String())
	}
	for _, want := range []string{
		"TAWL Jail Conformance Tier",
		"probe_sha=",
		"sandbox=none (I1)",
		"PASS=0 GAP=13 FAIL=0 INVALID=0",
		"Host:",
		"UserNS:",
		"CgroupV2:",
		"P01_filesystem_view",
		"P13_verified_not_assumed",
	} {
		if !strings.Contains(tbuf.String(), want) {
			t.Fatalf("jail table missing %q:\n%s", want, tbuf.String())
		}
	}

	// Markdown format + --out file (subset filter for fast coverage).
	outPath := filepath.Join(t.TempDir(), "jail.md")
	var mbuf bytes.Buffer
	if err := runConformanceCommand(context.Background(), []string{
		"run",
		"--tier", "jail",
		"--sandbox", "none",
		"--properties", "P1,P8,P12,P13",
		"--format", "markdown",
		"--out", outPath,
	}, &mbuf); err != nil {
		t.Fatalf("runConformanceCommand jail markdown: %v\n%s", err, mbuf.String())
	}
	disk, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read --out jail.md: %v", err)
	}
	if string(disk) != mbuf.String() {
		t.Fatalf("--out jail.md content differs from stdout")
	}
	if !strings.Contains(mbuf.String(), "## Host Fingerprint") ||
		!strings.Contains(mbuf.String(), "## Property Matrix (P1–P13)") ||
		!strings.Contains(mbuf.String(), "**0 PASS** / **4 GAP** / **0 FAIL** / **0 INVALID**") {
		t.Fatalf("unexpected jail markdown output:\n%s", mbuf.String())
	}

	// JSON format round-trip check.
	var jbuf bytes.Buffer
	if err := runConformanceCommand(context.Background(), []string{
		"run",
		"--tier", "jail",
		"--sandbox", "none",
		"--properties", "P1,P10",
		"--format", "json",
	}, &jbuf); err != nil {
		t.Fatalf("runConformanceCommand jail json: %v\n%s", err, jbuf.String())
	}
	var jrep jail.Report
	if err := json.Unmarshal(jbuf.Bytes(), &jrep); err != nil {
		t.Fatalf("invalid jail JSON output: %v\n%s", err, jbuf.String())
	}
	if jrep.Provider != "none" || jrep.IsolationLevel != "I1" || jrep.TotalGap != 2 || jrep.TotalInvalid != 0 || jrep.TotalFail != 0 {
		t.Fatalf("unexpected jail JSON report: %+v", jrep)
	}

	// Combined --tier all JSON check.
	var abuf bytes.Buffer
	if err := runConformanceCommand(context.Background(), []string{
		"run",
		"--tier", "all",
		"--harness", "tawl-native",
		"--sandbox", "none",
		"--properties", "P1,P8",
		"--format", "json",
	}, &abuf); err != nil {
		t.Fatalf("runConformanceCommand all json: %v\n%s", err, abuf.String())
	}
	var combined struct {
		SchemaVersion string                  `json:"schema_version"`
		Harness       conformance.SuiteReport `json:"harness"`
		Jail          jail.Report             `json:"jail"`
	}
	if err := json.Unmarshal(abuf.Bytes(), &combined); err != nil {
		t.Fatalf("invalid combined JSON output: %v\n%s", err, abuf.String())
	}
	if combined.SchemaVersion != "conformance-all/v1" || combined.Harness.TotalPass != 9 || combined.Jail.TotalGap != 2 {
		t.Fatalf("unexpected combined JSON report: %+v", combined)
	}
}

func TestResolveSandboxProvider(t *testing.T) {
	noneDef, err := resolveSandboxProvider("")
	if err != nil || noneDef.Name() != "none" || noneDef.IsolationLevel() != "I1" {
		t.Fatalf("resolveSandboxProvider(\"\") = %v, %v", noneDef, err)
	}
	noneExp, err := resolveSandboxProvider("none")
	if err != nil || noneExp.Name() != "none" || noneExp.IsolationLevel() != "I1" {
		t.Fatalf("resolveSandboxProvider(\"none\") = %v, %v", noneExp, err)
	}
	bw, err := resolveSandboxProvider("bwrap")
	if err != nil || bw.Name() != "bwrap" || bw.IsolationLevel() != "I2" {
		t.Fatalf("resolveSandboxProvider(\"bwrap\") = %v, %v", bw, err)
	}
	if _, err := resolveSandboxProvider("bogus"); err == nil || !strings.Contains(err.Error(), "bwrap") {
		t.Fatalf("resolveSandboxProvider(\"bogus\") expected error listing bwrap, got %v", err)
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
	if err := runConformanceCommand(context.Background(), []string{"run", "--tier", "bogus"}, &buf); err == nil {
		t.Fatalf("expected error for invalid --tier")
	}
	if err := runConformanceCommand(context.Background(), []string{"run", "--tier", "jail", "--sandbox", "bogus"}, &buf); err == nil {
		t.Fatalf("expected error for invalid --sandbox")
	}
	if err := runConformanceCommand(context.Background(), []string{"run", "--mode", "nope"}, &buf); err == nil {
		t.Fatalf("expected error for invalid --mode")
	}
	if err := runConformanceCommand(context.Background(), []string{"run", "--format", "xml"}, &buf); err == nil {
		t.Fatalf("expected error for invalid --format")
	}
}
