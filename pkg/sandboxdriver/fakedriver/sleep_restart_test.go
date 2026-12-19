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
