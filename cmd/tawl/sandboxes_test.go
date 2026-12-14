package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/tawl/internal/orchestrator"
	"github.com/tchoi2/tawl/internal/sessionmanager"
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
	if !strings.Contains(docOut, "tawl doctor") || !strings.Contains(docOut, "1 unreferenced remote sandbox(es)") {
		t.Fatalf("unexpected doctor output:\n%s", docOut)
	}

	var okBuf bytes.Buffer
	writeDoctorText(&okBuf, st, orchestrator.OrphanScanReport{GracePeriod: "15m0s"})
	if !strings.Contains(okBuf.String(), "Summary: OK") {
		t.Fatalf("expected Summary: OK for clean doctor report:\n%s", okBuf.String())
	}
}
