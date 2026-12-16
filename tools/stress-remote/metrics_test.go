package main

import (
	"strings"
	"testing"
	"time"
)

func TestSummarizeLatencies(t *testing.T) {
	samples := []time.Duration{
		100 * time.Millisecond,
		500 * time.Millisecond,
		200 * time.Millisecond,
		900 * time.Millisecond,
		300 * time.Millisecond,
		400 * time.Millisecond,
		800 * time.Millisecond,
		600 * time.Millisecond,
		700 * time.Millisecond,
		1000 * time.Millisecond,
	}
	got := summarizeLatencies(samples)
	if got.Count != 10 {
		t.Fatalf("count=%d, want 10", got.Count)
	}
	if got.P50MS != 500 {
		t.Fatalf("p50=%.1f, want 500", got.P50MS)
	}
	if got.P95MS != 1000 {
		t.Fatalf("p95=%.1f, want 1000", got.P95MS)
	}
	if got.MaxMS != 1000 {
		t.Fatalf("max=%.1f, want 1000", got.MaxMS)
	}

	bs := summarizeBytes([]int64{1024, 4096, 2048, 8192})
	if bs.Count != 4 || bs.TotalBytes != 15360 || bs.MaxBytes != 8192 || bs.P50Bytes != 2048 {
		t.Fatalf("unexpected byte summary: %+v", bs)
	}
	sc, err := parseScenarioSet("all")
	if err != nil || len(sc) != 7 || !sc[7] {
		t.Fatalf("parseScenarioSet(all) = %v, err=%v; want 1..7", sc, err)
	}
}

func TestValidateHarnessConfigHardConcurrencyCap(t *testing.T) {
	cfg := HarnessConfig{
		YokeBin:   "/bin/true",
		DriverBin: "/bin/true",
		Tiers:     []int{5, 26},
	}
	if err := validateHarnessConfig(&cfg); err == nil {
		t.Fatalf("expected error for tier concurrency > %d", HardMaxConcurrency)
	}

	cfg.Tiers = []int{5, 10, 25}
	if err := validateHarnessConfig(&cfg); err != nil {
		t.Fatalf("unexpected error for valid tiers 5,10,25: %v", err)
	}
}

func TestTierMetricsAbortThresholdAndAuthStop(t *testing.T) {
	m := newTierMetrics(0.10)
	for i := 0; i < 10; i++ {
		m.recordOp()
	}
	m.recordError("timeout")
	if abort, _ := m.shouldAbort(10); abort {
		t.Fatalf("1/10 (10%%) must not abort >10%% gate")
	}
	m.recordError("timeout")
	if abort, reason := m.shouldAbort(10); !abort {
		t.Fatalf("2/10 (20%%) must abort >10%% gate")
	} else if !strings.Contains(reason, "20.0%") {
		t.Fatalf("unexpected abort reason: %q", reason)
	}

	m2 := newTierMetrics(0.10)
	m2.markAuthStopped("HTTP 403 Forbidden")
	if abort, reason := m2.shouldAbort(25); !abort || !strings.Contains(reason, "401/403") {
		t.Fatalf("expected immediate auth stop, got abort=%v reason=%q", abort, reason)
	}
}

func TestAssessLeaksFlagsSandboxGoroutineFDAndRSS(t *testing.T) {
	before := DaemonTelemetry{
		RSSKB:           20000,
		Goroutines:      30,
		OpenFDs:         18,
		ActiveSandboxes: 0,
		ProcSampleOK:    true,
	}
	cleanAfter := DaemonTelemetry{
		RSSKB:           24000,
		Goroutines:      32,
		OpenFDs:         19,
		ActiveSandboxes: 0,
		ProcSampleOK:    true,
	}
	if la := assessLeaks(before, cleanAfter); len(la.SuspectedLeakFlags) != 0 {
		t.Fatalf("expected zero leak flags, got %v", la.SuspectedLeakFlags)
	}

	leakyAfter := DaemonTelemetry{
		RSSKB:           20000 + leakThresholdRSSKB + 1024,
		Goroutines:      30 + leakThresholdGoroutines + 5,
		OpenFDs:         18 + leakThresholdFDs + 3,
		ActiveSandboxes: 2,
		ReapPending:     1,
		ProcSampleOK:    true,
	}
	la := assessLeaks(before, leakyAfter)
	if len(la.SuspectedLeakFlags) != 5 {
		t.Fatalf("expected 5 leak flags (sandbox, reap_pending, goroutine, fd, rss), got %d: %v",
			len(la.SuspectedLeakFlags), la.SuspectedLeakFlags)
	}
}

func TestRenderIsolatedConfigTOMLUsesEphemeralListenerAndIsolatedPaths(t *testing.T) {
	out := renderIsolatedConfigTOML(
		"/tmp/iso/data",
		"/tmp/iso/run/api.sock",
		"/tmp/iso/run/ingest.sock",
		"/tmp/iso/specs",
		"/tmp/iso/vp",
		daemonConfigSpec{
			DriverName:           "remote-test",
			DriverBin:            "/tmp/bin/driver",
			MinIsolation:         "I3",
			IdleTimeout:          "4s",
			AllowLoopbackReplay:  true,
			RemoteClaudeBinary:   "/workspace/stress_harness/fake-claude.js",
			DefaultClaudeVersion: "2.1.72",
		},
	)
	for _, want := range []string{
		`listen_addr = "127.0.0.1:0"`,
		`data_dir = "/tmp/iso/data"`,
		`socket_path = "/tmp/iso/run/api.sock"`,
		`allow_loopback_replay = true`,
		`remote_claude_binary = "/workspace/stress_harness/fake-claude.js"`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("config missing %q:\n%s", want, out)
		}
	}
}

func TestRenderIsolatedConfigTOMLOrchestratorMaxActive(t *testing.T) {
	render := func(n int) string {
		return renderIsolatedConfigTOML("/d", "/s", "/i", "/sp", "/vp", daemonConfigSpec{DriverName: "x", DriverBin: "/b", MaxActive: n})
	}
	if out := render(25); !strings.Contains(out, "[orchestrator]\nmax_active = 25\n") {
		t.Fatalf("missing orchestrator max_active:\n%s", out)
	}
	if out := render(0); strings.Contains(out, "[orchestrator]") {
		t.Fatalf("unexpected orchestrator block when unset:\n%s", render(0))
	}
}
