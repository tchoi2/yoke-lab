package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/sandbox"
	"github.com/tchoi2/yoke/internal/sessionmanager"
)

func isoStatusForCLI(state, summary string, failClosed bool, outcome string) *sandbox.IsolationStatus {
	at := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	next := at.Add(8 * time.Second)
	iso := &sandbox.IsolationStatus{
		Require: "bwrap", State: state, Level: "I2", Summary: summary, FailClosed: failClosed,
		LastProbe: &sandbox.PrereqProbeResult{At: at, Outcome: outcome, Detail: "systemd_user=unverified(timed out)"},
		Probes:    3,
	}
	if outcome != sandbox.ProbeOutcomeSupported {
		iso.Reason = "transient prerequisite probe failure: systemd_user"
		iso.LastProbe.Missing = []string{"systemd_user"}
		iso.NextProbeAt = &next
	}
	return iso
}

func TestStatusTextShowsRuntimeIsolationState(t *testing.T) {
	var buf bytes.Buffer
	writeStatusText(&buf, sessionmanager.ManagerStatus{
		LocalIsolation: "I2",
		SandboxIsolation: isoStatusForCLI(sandbox.IsolationStateUnverified,
			"I2 unverified (fail-closed)", true, sandbox.ProbeOutcomeTransient),
	})
	out := buf.String()
	for _, want := range []string{
		"Sandbox:         I2 unverified (fail-closed) (require=bwrap)",
		"REFUSED fail-closed",
		"reason:        transient prerequisite probe failure: systemd_user",
		"last probe:    transient at 2026-03-04T05:06:07Z missing=systemd_user (3 probe(s))",
		"probe detail:  systemd_user=unverified(timed out)",
		"next probe:    2026-03-04T05:06:15Z",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("status text missing %q:\n%s", want, out)
		}
	}

	buf.Reset()
	writeStatusText(&buf, sessionmanager.ManagerStatus{
		SandboxIsolation: isoStatusForCLI(sandbox.IsolationStateVerified, "I2 verified", false, sandbox.ProbeOutcomeSupported),
	})
	out = buf.String()
	if !strings.Contains(out, "Sandbox:         I2 verified (require=bwrap)") || strings.Contains(out, "REFUSED") ||
		!strings.Contains(out, "last probe:    supported at 2026-03-04T05:06:07Z") {
		t.Fatalf("verified status text:\n%s", out)
	}

	buf.Reset()
	writeStatusText(&buf, sessionmanager.ManagerStatus{})
	if strings.Contains(buf.String(), "Sandbox:") {
		t.Fatalf("status text without isolation source must not print a Sandbox line:\n%s", buf.String())
	}
}

func TestDoctorTextWarnsWhenJailFailClosed(t *testing.T) {
	var buf bytes.Buffer
	writeDoctorText(&buf, sessionmanager.ManagerStatus{
		LocalIsolation: "I2",
		SandboxIsolation: isoStatusForCLI(sandbox.IsolationStateUnverified,
			"I2 unverified (fail-closed)", true, sandbox.ProbeOutcomeTransient),
	}, orchestrator.OrphanScanReport{})
	out := buf.String()
	if !strings.Contains(out, "jailed launches are refused fail-closed") || !strings.Contains(out, "local I2 jail unverified") {
		t.Fatalf("doctor output must flag the fail-closed jail:\n%s", out)
	}
}

func TestStatusJSONCarriesRuntimeIsolation(t *testing.T) {
	raw, err := json.Marshal(sessionmanager.ManagerStatus{
		SandboxIsolation: isoStatusForCLI(sandbox.IsolationStateUnverified,
			"I2 unverified (fail-closed)", true, sandbox.ProbeOutcomeTransient),
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"sandbox_isolation"`, `"state":"unverified"`, `"require":"bwrap"`, `"fail_closed":true`, `"outcome":"transient"`, `"missing":["systemd_user"]`} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("status JSON missing %s: %s", want, raw)
		}
	}
}
