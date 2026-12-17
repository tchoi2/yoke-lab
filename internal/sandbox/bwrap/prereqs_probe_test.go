package bwrap

import (
	"testing"

	"github.com/tchoi2/yoke/internal/sandbox"
)

func TestFormatPrereqReportClassifiesTransientVsDeterministic(t *testing.T) {
	host := sandbox.HostFingerprint{}
	cases := []struct {
		name          string
		checks        []PrereqCheck
		wantSupported bool
		wantTransient bool
	}{
		{"all_present", []PrereqCheck{{Name: "a", Required: true, Present: true}}, true, false},
		{"only_transient_missing", []PrereqCheck{
			{Name: "a", Required: true, Present: true},
			{Name: "b", Required: true, Transient: true},
		}, false, true},
		{"only_deterministic_missing", []PrereqCheck{
			{Name: "a", Required: true},
		}, false, false},
		{"deterministic_wins_over_transient", []PrereqCheck{
			{Name: "a", Required: true, Transient: true},
			{Name: "b", Required: true},
		}, false, false},
		{"optional_absent_is_ignored", []PrereqCheck{
			{Name: "a", Required: true, Present: true},
			{Name: "cpu", Required: false},
		}, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rep := formatPrereqReport(host, tc.checks)
			if rep.Supported != tc.wantSupported || rep.Transient != tc.wantTransient {
				t.Fatalf("report = supported:%v transient:%v, want supported:%v transient:%v",
					rep.Supported, rep.Transient, tc.wantSupported, tc.wantTransient)
			}
		})
	}
}

func TestProbeOptionsNormalizedDefaults(t *testing.T) {
	o := ProbeOptions{}.normalized()
	if o.CheckTimeout != DefaultProbeCheckTimeout || o.Attempts != DefaultProbeAttempts || o.RetryBackoff != DefaultProbeRetryBackoff {
		t.Fatalf("defaults = %+v", o)
	}
	if DefaultProbeCheckTimeout < 15*1e9 {
		t.Fatalf("per-check budget %v must not shrink below 15s", DefaultProbeCheckTimeout)
	}
}

func sandboxLaunchSpec() sandbox.LaunchSpec { return sandbox.LaunchSpec{} }
