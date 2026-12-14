package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/sessionmanager"
)

func TestWriteOrphanSandboxesAndDoctorText(t *testing.T) {
	now := time.Date(2026, 12, 13, 18, 0, 0, 0, time.UTC)
	rep := orchestrator.OrphanScanReport{
		ScannedAt:   now,
		GracePeriod: "15m0s",
		LastScanAt:  &now,
		LastReaped:  2,
		Orphans: []orchestrator.OrphanSandbox{
			{
				DriverName: "cloud",
				SandboxID:  "sb-1\x1b[31m",
				RemoteRef:  "ref-1",
				Status:     "running",
				CreatedAt:  now.Add(-5 * time.Minute),
				AgeSeconds: 300,
				RunID:      "run-other",
				Reason:     "unknown_run_id,within_grace_period",
			},
		},
	}

	var buf bytes.Buffer
	writeOrphanSandboxesText(&buf, rep)
	out := buf.String()
	if strings.Contains(out, "\x1b[31m") {
		t.Fatalf("ANSI escape leaked into orphan output: %q", out)
	}
	for _, want := range []string{"15m0s", "reaped=2", "cloud", "ref-1", "5m0s", "run-other", "unknown_run_id,within_grace_period"} {
		if !strings.Contains(out, want) {
			t.Fatalf("orphan output missing %q:\n%s", want, out)
		}
	}

	var docBuf bytes.Buffer
	st := sessionmanager.ManagerStatus{
		SandboxDrivers: []sessionmanager.SandboxDriverStatus{
			{Name: "cloud", State: "ok", MinIsolation: "I3"},
		},
	}
	writeDoctorText(&docBuf, st, rep)
	docOut := docBuf.String()
	if !strings.Contains(docOut, "yoke doctor") || !strings.Contains(docOut, "1 unreferenced remote sandbox(es)") {
		t.Fatalf("unexpected doctor output:\n%s", docOut)
	}

	var okBuf bytes.Buffer
	writeDoctorText(&okBuf, st, orchestrator.OrphanScanReport{GracePeriod: "15m0s"})
	if !strings.Contains(okBuf.String(), "Summary: OK") {
		t.Fatalf("expected Summary: OK for clean doctor report:\n%s", okBuf.String())
	}

	var i2Buf bytes.Buffer
	stI2 := st
	stI2.LocalIsolation = "I2"
	writeDoctorText(&i2Buf, stI2, orchestrator.OrphanScanReport{GracePeriod: "15m0s"})
	if !strings.Contains(i2Buf.String(), "Local isolation: I2") || !strings.Contains(i2Buf.String(), "Summary: OK") {
		t.Fatalf("expected clean I2 doctor output:\n%s", i2Buf.String())
	}

	var i1Buf bytes.Buffer
	stI1 := st
	stI1.LocalIsolation = "I1"
	stI1.I1AgentCount = 2
	writeDoctorText(&i1Buf, stI1, orchestrator.OrphanScanReport{GracePeriod: "15m0s"})
	i1Out := i1Buf.String()
	for _, want := range []string{
		"WARNING: local daemon default isolation is I1",
		"same OS user and can read daemon files directly",
		"2 non-retired local agent(s) are running at I0/I1",
		"local isolation fallback to I1",
		"2 agent(s) running at I0/I1",
	} {
		if !strings.Contains(i1Out, want) {
			t.Fatalf("expected I1 warning containing %q, got:\n%s", want, i1Out)
		}
	}
}
