//go:build stress_remote

package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// TestStressRemote_FakeDriverSmoke runs the full 6-scenario opt-in Remote Mode B
// stress harness locally against yoke-fake-sandbox-driver with zero cloud access
// and zero model spend. Excluded from normal `go test ./...` via //go:build stress_remote.
func TestStressRemote_FakeDriverSmoke(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node runtime required for fake-claude replay harness")
	}

	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	binDir := t.TempDir()
	yokeBin := filepath.Join(binDir, "yoke")
	fakeDrvBin := filepath.Join(binDir, "yoke-fake-sandbox-driver")

	build := func(pkg, dst string) {
		t.Helper()
		cmd := exec.Command("go", "build", "-o", dst, pkg)
		cmd.Dir = repoRoot
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("go build %s failed: %v\n%s", pkg, err, string(out))
		}
	}
	build("./cmd/yoke", yokeBin)
	build("./cmd/yoke-fake-sandbox-driver", fakeDrvBin)

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()

	cfg := HarnessConfig{
		RunID:                 "smoke-" + randomHex(3),
		YokeBin:               yokeBin,
		DriverBin:             fakeDrvBin,
		DriverName:            "fake-remote",
		DriverArgs:            []string{"--no-suspend"},
		MinIsolation:          "I3",
		RemoteHarnessLocation: "host",
		Tiers:                 []int{3},
		Scenarios:             map[int]bool{1: true, 2: true, 3: true, 4: true, 5: true, 6: true},
		SleepCycles:           2,
		IdleTimeout:           "2s",
		TurnTimeout:           60 * time.Second,
		RecoveryTimeout:       90 * time.Second,
		MaxErrorRate:          DefaultMaxErrorRate,
		Logf:                  t.Logf,
	}

	rep, err := Run(ctx, cfg)
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	t.Log("\n" + formatMarkdownReport(rep))

	if len(rep.Tiers) != 1 {
		t.Fatalf("expected 1 tier report, got %d", len(rep.Tiers))
	}
	tr := rep.Tiers[0]
	if tr.Status != "passed" {
		t.Fatalf("smoke tier status=%q abort=%q errors=%v", tr.Status, tr.AbortReason, tr.ErrorByKind)
	}
	if tr.FinalActiveSandbox != 0 {
		t.Fatalf("final active sandboxes=%d, want 0", tr.FinalActiveSandbox)
	}
	if len(tr.Leaks.SuspectedLeakFlags) > 0 {
		t.Fatalf("unexpected leak flags: %v", tr.Leaks.SuspectedLeakFlags)
	}
	if tr.SpawnToReady.Count == 0 || tr.TurnLatency.Count == 0 || tr.SnapshotLatency.Count == 0 ||
		tr.SnapshotBytes.Count == 0 || tr.WakeLatency.Count == 0 || tr.RehydrateLatency.Count == 0 {
		t.Fatalf("expected non-zero telemetry samples across spawn(%d)/turn(%d)/snap(%d)/snapBytes(%d)/wake(%d)/rehydrate(%d)",
			tr.SpawnToReady.Count, tr.TurnLatency.Count, tr.SnapshotLatency.Count,
			tr.SnapshotBytes.Count, tr.WakeLatency.Count, tr.RehydrateLatency.Count)
	}
	_ = os.Stdout
}

func TestPrivateTmuxSocketPathAndRemoval(t *testing.T) {
	dir := t.TempDir()
	env := []string{"TMUX_TMPDIR=" + dir}
	const name = "yoke-stress-wt-run-1"
	sockDir := filepath.Dir(privateTmuxSocketPath(env, name))
	if err := os.MkdirAll(sockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sock := privateTmuxSocketPath(env, name)
	if err := os.WriteFile(sock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	removePrivateTmuxSocket(env, name)
	if _, err := os.Stat(sock); !os.IsNotExist(err) {
		t.Fatalf("private socket must be removed, stat err=%v", err)
	}
	// Never removes a socket that is not one of this harness' private sockets.
	other := filepath.Join(sockDir, "default")
	if err := os.WriteFile(other, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	removePrivateTmuxSocket(env, "default")
	if _, err := os.Stat(other); err != nil {
		t.Fatalf("non-private socket must be left alone: %v", err)
	}
}

func TestScenario8IsOptInAndDetectsTransientBlock(t *testing.T) {
	all, err := parseScenarioSet("all")
	if err != nil || all[8] {
		t.Fatalf("scenario 8 must be opt-in (not in all): %v err=%v", all, err)
	}
	one, err := parseScenarioSet("8")
	if err != nil || !one[8] || len(one) != 1 {
		t.Fatalf("parseScenarioSet(8) = %v err=%v", one, err)
	}
	if _, err := parseScenarioSet("9"); err == nil {
		t.Fatalf("scenario 9 must be rejected")
	}
	var det store.AgentDetail
	det.Agent.Blocked = true
	det.Agent.BlockedKind = "snapshot_failed"
	det.Agent.BlockedPayloadJSON = `{"cause":"driver_unavailable","transient":true}`
	if !isTransientDriverLostSnapshotBlock(det) {
		t.Fatalf("transient driver-unavailable block must be detected")
	}
	det.Agent.BlockedPayloadJSON = `{"error":"disk full"}`
	if isTransientDriverLostSnapshotBlock(det) {
		t.Fatalf("genuine snapshot_failed must not be detected as transient")
	}
}
