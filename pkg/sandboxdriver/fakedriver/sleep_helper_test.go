package fakedriver_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tchoi2/yoke/pkg/sandboxdriver"
	"github.com/tchoi2/yoke/pkg/sandboxdriver/fakedriver"
)

// TestMain lets the test binary double as the fake driver CLI so tests can run a
// real driver subprocess (and kill it) without building cmd/.
func TestMain(m *testing.M) {
	if os.Getenv("YOKE_FAKEDRIVER_TEST_CLI") == "1" {
		if err := fakedriver.RunCLI(os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil {
			os.Exit(2)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func sleepCfg(t *testing.T, tiers ...string) fakedriver.Config {
	t.Helper()
	cfg := fakedriver.DefaultConfig()
	cfg.RootDir = t.TempDir()
	cfg.SleepTiers = tiers
	return cfg
}

func newSleepDriver(t *testing.T, cfg fakedriver.Config) *fakedriver.Driver {
	t.Helper()
	drv, err := fakedriver.New(cfg)
	if err != nil {
		t.Fatalf("fakedriver.New: %v", err)
	}
	t.Cleanup(func() { _ = drv.Close() })
	return drv
}

func createSB(t *testing.T, drv *fakedriver.Driver, id string) {
	t.Helper()
	if _, err := drv.CreateSandbox(context.Background(), sandboxdriver.CreateSandboxReq{SandboxID: id, MinIsolation: "I3"}, nil); err != nil {
		t.Fatalf("CreateSandbox(%s): %v", id, err)
	}
}

func execOut(t *testing.T, run func(sandboxdriver.ExecRunReq) (sandboxdriver.ExecRunResp, error), id string, argv ...string) string {
	t.Helper()
	resp, err := run(sandboxdriver.ExecRunReq{SandboxID: id, Argv: argv, TimeoutMS: 20000})
	if err != nil {
		t.Fatalf("exec %v: %v", argv, err)
	}
	if resp.ExitCode != 0 {
		t.Fatalf("exec %v: exit %d", argv, resp.ExitCode)
	}
	raw, err := base64.StdEncoding.DecodeString(resp.StdoutB64)
	if err != nil {
		t.Fatalf("decode stdout: %v", err)
	}
	return strings.TrimSpace(string(raw))
}

func drvExec(t *testing.T, drv *fakedriver.Driver, id string, argv ...string) string {
	t.Helper()
	return execOut(t, func(r sandboxdriver.ExecRunReq) (sandboxdriver.ExecRunResp, error) {
		return drv.ExecRun(context.Background(), r)
	}, id, argv...)
}

// startBackground starts a long sleep in its own background child of an exec.run
// command (output redirected so exec.run returns) and returns its PID.
func startBackground(t *testing.T, drv *fakedriver.Driver, id string) int {
	t.Helper()
	out := drvExec(t, drv, id, "sh", "-c", "sleep 300 >/dev/null 2>&1 </dev/null & echo $!")
	pid, err := strconv.Atoi(out)
	if err != nil || pid <= 1 {
		t.Fatalf("background pid %q: %v", out, err)
	}
	t.Cleanup(func() { _ = exec.Command("kill", "-KILL", strconv.Itoa(pid)).Run() })
	return pid
}

// procState returns the Linux process state letter, or "" when the process is
// gone. It skips the test when /proc is unavailable.
func procState(t *testing.T, pid int) string {
	t.Helper()
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		if _, serr := os.Stat("/proc/self/stat"); serr != nil {
			t.Skip("/proc not available")
		}
		return ""
	}
	s := string(b)
	i := strings.LastIndexByte(s, ')')
	if i < 0 || i+2 >= len(s) {
		return ""
	}
	return s[i+2 : i+3]
}

func waitProcGone(t *testing.T, pid int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if st := procState(t, pid); st == "" || st == "Z" {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("process %d still alive (state %q)", pid, procState(t, pid))
}

func journalFile(root, id string) string { return filepath.Join(root, id+".sleep.json") }

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// stateCollector records sandbox.state notifications delivered to a client.
type stateCollector struct {
	mu   sync.Mutex
	got  []sandboxdriver.SandboxStateNotif
	wake chan struct{}
}

func collectStates(cli *sandboxdriver.Client) *stateCollector {
	c := &stateCollector{wake: make(chan struct{}, 64)}
	cli.SubscribeState(func(n sandboxdriver.SandboxStateNotif) {
		c.mu.Lock()
		c.got = append(c.got, n)
		c.mu.Unlock()
		select {
		case c.wake <- struct{}{}:
		default:
		}
	})
	return c
}

func (c *stateCollector) snapshot() []sandboxdriver.SandboxStateNotif {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]sandboxdriver.SandboxStateNotif(nil), c.got...)
}

// waitFor returns the first collected notification matching pred.
func (c *stateCollector) waitFor(t *testing.T, what string, pred func(sandboxdriver.SandboxStateNotif) bool) sandboxdriver.SandboxStateNotif {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		for _, n := range c.snapshot() {
			if pred(n) {
				return n
			}
		}
		select {
		case <-c.wake:
		case <-deadline:
			t.Fatalf("timed out waiting for %s; got %+v", what, c.snapshot())
		}
	}
}

func writeFaultFile(t *testing.T, dir, id string, f fakedriver.SleepFault) {
	t.Helper()
	raw, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, id+".json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func contextWithTimeout(d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), d)
}

// waitProcState polls until pid reaches the wanted state letter (a stop signal
// takes effect asynchronously) and fails the test on timeout.
func waitProcState(t *testing.T, pid int, want string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if procState(t, pid) == want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("pid %d state %q, want %q", pid, procState(t, pid), want)
}
