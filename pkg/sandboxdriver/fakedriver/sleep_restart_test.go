package fakedriver_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tchoi2/yoke/pkg/sandboxdriver"
	"github.com/tchoi2/yoke/pkg/sandboxdriver/fakedriver"
)

func startDriverProcess(t *testing.T, args ...string) *sandboxdriver.Client {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cli, err := sandboxdriver.StartClient(bg, sandboxdriver.ClientConfig{
		Command:          exe,
		Args:             args,
		Env:              []string{"YOKE_FAKEDRIVER_TEST_CLI=1"},
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatalf("StartClient: %v", err)
	}
	t.Cleanup(func() { _ = cli.Close() })
	hctx, cancel := contextWithTimeout(20 * time.Second)
	defer cancel()
	if _, err := cli.Handshake(hctx); err != nil {
		t.Fatalf("Handshake: %v (%s)", err, cli.Stderr())
	}
	return cli
}

// TestFakeSleepCrashMidSuspendRestart kills a real fake-driver subprocess in the
// middle of a suspend (after the temp journal is durable, before the rename),
// restarts it over the same state, and checks the previous generation is served
// and a sandbox that never had one reports STATE_LOST.
func TestFakeSleepCrashMidSuspendRestart(t *testing.T) {
	root := t.TempDir()
	stateDir := t.TempDir()
	faultDir := t.TempDir()
	args := []string{
		"--root", root, "--sleep-tiers", "hot,cold", "--sleep-state-dir", stateDir,
		"--sleep-fault-dir", faultDir, "--sleep-placement-keys", "2",
	}

	first := startDriverProcess(t, args...)
	for _, id := range []string{"sb-prev", "sb-none"} {
		if _, err := first.CreateSandbox(bg, sandboxdriver.CreateSandboxReq{SandboxID: id, MinIsolation: "I3"}); err != nil {
			t.Fatal(err)
		}
	}
	runIn := func(cli *sandboxdriver.Client) func(sandboxdriver.ExecRunReq) (sandboxdriver.ExecRunResp, error) {
		return func(r sandboxdriver.ExecRunReq) (sandboxdriver.ExecRunResp, error) { return cli.ExecRun(bg, r) }
	}
	execOut(t, runIn(first), "sb-prev", "sh", "-c", "echo survived > f.txt")
	prev, err := first.SuspendSandboxWith(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb-prev", Tier: "cold"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := first.ResumeSandboxWith(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb-prev", ExpectedFilesystemGenerationID: prev.FilesystemGenerationID}); err != nil {
		t.Fatal(err)
	}

	// Out-of-process fault: the next suspend of each sandbox kills the driver.
	writeFaultFile(t, faultDir, "sb-prev", fakedriver.SleepFault{Kind: fakedriver.SleepFaultCrashMidSuspend})
	if _, err := first.SuspendSandboxWith(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb-prev", Tier: "cold"}); err == nil {
		t.Fatal("suspend should fail when the driver dies mid suspend")
	}
	if fileExists(filepath.Join(faultDir, "sb-prev.json")) {
		t.Fatal("fault file must be consumed before the crash")
	}
	// The temp journal is durable, the committed journal is still the previous one.
	if !fileExists(filepath.Join(stateDir, "sb-prev.sleep.json.tmp")) {
		t.Fatal("expected the crash to leave the temp journal")
	}

	second := startDriverProcess(t, args...)
	if fileExists(filepath.Join(stateDir, "sb-prev.sleep.json.tmp")) {
		t.Fatal("restart did not clean the temp journal")
	}
	st, err := second.SandboxStatus(bg, "sb-prev")
	if err != nil {
		t.Fatal(err)
	}
	if st.State != sandboxdriver.StateSuspended || st.SleepTier != "cold" || st.FilesystemGenerationID != prev.FilesystemGenerationID {
		t.Fatalf("restarted status should serve the previous generation: %+v", st)
	}
	rr, err := second.ResumeSandboxWith(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb-prev", ExpectedFilesystemGenerationID: prev.FilesystemGenerationID})
	if err != nil {
		t.Fatalf("resume previous generation: %v (%s)", err, second.Stderr())
	}
	if rr.ResumedFromTier != "cold" || rr.FilesystemGenerationID != prev.FilesystemGenerationID {
		t.Fatalf("resume: %+v", rr)
	}
	if got := execOut(t, runIn(second), "sb-prev", "cat", "f.txt"); got != "survived" {
		t.Fatalf("file after crash restart = %q", got)
	}

	// A sandbox whose first suspend crashed never had a generation: STATE_LOST.
	writeFaultFile(t, faultDir, "sb-none", fakedriver.SleepFault{Kind: fakedriver.SleepFaultCrashMidSuspend})
	if _, err := second.SuspendSandboxWith(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb-none", Tier: "cold"}); err == nil {
		t.Fatal("suspend should fail when the driver dies mid suspend")
	}
	third := startDriverProcess(t, args...)
	_, err = third.ResumeSandboxWith(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb-none"})
	wantStateErr(t, err, sandboxdriver.ErrStateLost)
	if fileExists(filepath.Join(stateDir, "sb-none.sleep.json")) {
		t.Fatal("a crashed first suspend must not leave a committed journal")
	}
}

// TestFakeSleepCrashMidWarmSuspendRestart kills a real fake-driver subprocess
// after the warm snapshot file is fsynced and before the journal rename,
// restarts it over the same state, and checks:
//   - a sandbox with a previous cold generation serves the previous generation
//     and cleans the orphaned partial warm snapshot;
//   - a sandbox whose previous warm generation was already consumed reports
//     STATE_LOST and never serves the partial image;
//   - a sandbox with no previous generation reports STATE_LOST and cleans the
//     orphaned partial warm snapshot;
//   - a cleanly suspended warm sandbox survives restart intact, and a warm
//     snapshot corrupted on disk returns STATE_CORRUPT after restart.
func TestFakeSleepCrashMidWarmSuspendRestart(t *testing.T) {
	root := t.TempDir()
	stateDir := t.TempDir()
	faultDir := t.TempDir()
	args := []string{
		"--root", root, "--sleep-tiers", "hot,warm,cold", "--sleep-memory-bytes", "4194304",
		"--sleep-state-dir", stateDir, "--sleep-fault-dir", faultDir, "--sleep-placement-keys", "2",
	}
	runIn := func(cli *sandboxdriver.Client) func(sandboxdriver.ExecRunReq) (sandboxdriver.ExecRunResp, error) {
		return func(r sandboxdriver.ExecRunReq) (sandboxdriver.ExecRunResp, error) { return cli.ExecRun(bg, r) }
	}

	first := startDriverProcess(t, args...)
	for _, id := range []string{"sb-prev-cold", "sb-prev-warm", "sb-clean-warm", "sb-corrupt-warm"} {
		if _, err := first.CreateSandbox(bg, sandboxdriver.CreateSandboxReq{SandboxID: id, MinIsolation: "I3"}); err != nil {
			t.Fatal(err)
		}
	}
	execOut(t, runIn(first), "sb-prev-cold", "sh", "-c", "echo prev-cold > f.txt")
	prevCold, err := first.SuspendSandboxWith(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb-prev-cold", Tier: "cold"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := first.ResumeSandboxWith(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb-prev-cold", ExpectedFilesystemGenerationID: prevCold.FilesystemGenerationID}); err != nil {
		t.Fatal(err)
	}

	// sb-prev-warm: committed warm gen, then resumed (consumed=true).
	prevWarm, err := first.SuspendSandboxWith(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb-prev-warm", Tier: "warm"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := first.ResumeSandboxWith(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb-prev-warm", ExpectedFilesystemGenerationID: prevWarm.FilesystemGenerationID}); err != nil {
		t.Fatal(err)
	}

	// sb-clean-warm and sb-corrupt-warm: stay cleanly suspended at warm.
	execOut(t, runIn(first), "sb-clean-warm", "sh", "-c", "echo clean-warm > f.txt")
	cleanWarm, err := first.SuspendSandboxWith(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb-clean-warm", Tier: "warm"})
	if err != nil {
		t.Fatal(err)
	}
	corruptWarm, err := first.SuspendSandboxWith(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb-corrupt-warm", Tier: "warm"})
	if err != nil {
		t.Fatal(err)
	}

	// Crash first driver mid warm suspend of sb-prev-cold.
	writeFaultFile(t, faultDir, "sb-prev-cold", fakedriver.SleepFault{Kind: fakedriver.SleepFaultCrashMidWarmSuspend})
	if _, err := first.SuspendSandboxWith(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb-prev-cold", Tier: "warm"}); err == nil {
		t.Fatal("warm suspend should fail when driver dies mid warm suspend")
	}
	if !fileExists(filepath.Join(stateDir, "sb-prev-cold.sleep.json.tmp")) {
		t.Fatal("expected crash_mid_warm_suspend to leave temp journal")
	}
	if snaps, _ := filepath.Glob(filepath.Join(stateDir, "sb-prev-cold.*.warm.snap")); len(snaps) != 1 {
		t.Fatalf("expected 1 uncommitted warm snapshot before restart, got %v", snaps)
	}

	// Corrupt sb-corrupt-warm's snapshot file on disk before restart.
	corruptJD := readWarmJournalDisk(t, stateDir, "sb-corrupt-warm")
	corruptPath := filepath.Join(stateDir, corruptJD.SnapshotFile)
	rawSnap, err := os.ReadFile(corruptPath)
	if err != nil || len(rawSnap) == 0 {
		t.Fatalf("read corrupt target snapshot: %v", err)
	}
	rawSnap[0] ^= 0xff
	if err := os.WriteFile(corruptPath, rawSnap, 0o600); err != nil {
		t.Fatal(err)
	}

	second := startDriverProcess(t, args...)
	if fileExists(filepath.Join(stateDir, "sb-prev-cold.sleep.json.tmp")) {
		t.Fatal("restart did not clean temp journal")
	}
	if snaps, _ := filepath.Glob(filepath.Join(stateDir, "sb-prev-cold.*.warm.snap")); len(snaps) != 0 {
		t.Fatalf("restart did not clean orphan warm snapshot: %v", snaps)
	}
	st, err := second.SandboxStatus(bg, "sb-prev-cold")
	if err != nil {
		t.Fatal(err)
	}
	if st.State != sandboxdriver.StateSuspended || st.SleepTier != "cold" || st.FilesystemGenerationID != prevCold.FilesystemGenerationID {
		t.Fatalf("sb-prev-cold restarted status = %+v, want cold %s", st, prevCold.FilesystemGenerationID)
	}
	rr, err := second.ResumeSandboxWith(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb-prev-cold", ExpectedFilesystemGenerationID: prevCold.FilesystemGenerationID})
	if err != nil || rr.ResumedFromTier != "cold" || rr.FilesystemGenerationID != prevCold.FilesystemGenerationID {
		t.Fatalf("resume sb-prev-cold: %+v %v", rr, err)
	}
	if got := execOut(t, runIn(second), "sb-prev-cold", "cat", "f.txt"); got != "prev-cold" {
		t.Fatalf("sb-prev-cold file = %q", got)
	}

	// sb-prev-warm had a consumed warm generation: must return STATE_LOST after restart.
	_, err = second.ResumeSandboxWith(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb-prev-warm", ExpectedFilesystemGenerationID: prevWarm.FilesystemGenerationID})
	wantStateErr(t, err, sandboxdriver.ErrStateLost)

	// sb-clean-warm survives restart with same warm generation and verified snapshot.
	rrClean, err := second.ResumeSandboxWith(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb-clean-warm", ExpectedFilesystemGenerationID: cleanWarm.FilesystemGenerationID})
	if err != nil || rrClean.ResumedFromTier != "warm" || rrClean.FilesystemGenerationID != cleanWarm.FilesystemGenerationID {
		t.Fatalf("resume sb-clean-warm after restart: %+v %v", rrClean, err)
	}
	if got := execOut(t, runIn(second), "sb-clean-warm", "cat", "f.txt"); got != "clean-warm" {
		t.Fatalf("sb-clean-warm file = %q", got)
	}

	// sb-corrupt-warm detects the checksum mismatch after restart.
	_, err = second.ResumeSandboxWith(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb-corrupt-warm", ExpectedFilesystemGenerationID: corruptWarm.FilesystemGenerationID})
	wantStateErr(t, err, sandboxdriver.ErrStateCorrupt)

	// Fresh sandbox whose very first warm suspend crashes mid-suspend: orphan
	// snapshot is cleaned and restart reports STATE_LOST.
	if _, err := second.CreateSandbox(bg, sandboxdriver.CreateSandboxReq{SandboxID: "sb-none-warm", MinIsolation: "I3"}); err != nil {
		t.Fatal(err)
	}
	writeFaultFile(t, faultDir, "sb-none-warm", fakedriver.SleepFault{Kind: fakedriver.SleepFaultCrashMidWarmSuspend})
	if _, err := second.SuspendSandboxWith(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb-none-warm", Tier: "warm"}); err == nil {
		t.Fatal("first warm suspend should fail on crash_mid_warm_suspend")
	}
	if snaps, _ := filepath.Glob(filepath.Join(stateDir, "sb-none-warm.*.warm.snap")); len(snaps) != 1 {
		t.Fatalf("expected 1 orphan warm snapshot for sb-none-warm, got %v", snaps)
	}
	third := startDriverProcess(t, args...)
	if snaps, _ := filepath.Glob(filepath.Join(stateDir, "sb-none-warm.*.warm.snap")); len(snaps) != 0 {
		t.Fatalf("restart did not clean sb-none-warm orphan snapshot: %v", snaps)
	}
	if fileExists(filepath.Join(stateDir, "sb-none-warm.sleep.json")) {
		t.Fatal("crashed first warm suspend must not leave a committed journal")
	}
	_, err = third.ResumeSandboxWith(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb-none-warm"})
	wantStateErr(t, err, sandboxdriver.ErrStateLost)
}
