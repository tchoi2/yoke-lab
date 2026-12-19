package fakedriver_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/yoke/pkg/sandboxdriver"
	"github.com/tchoi2/yoke/pkg/sandboxdriver/fakedriver"
)

var bg = context.Background()

func TestFakeSleepDisabledByDefault(t *testing.T) {
	cli, drv := startInProcessFakeClient(t, fakedriver.DefaultConfig())
	hs, err := cli.Handshake(bg)
	if err != nil {
		t.Fatal(err)
	}
	if hs.Capabilities.SleepTiers != nil {
		t.Fatalf("sleep_tiers advertised by default: %+v", hs.Capabilities.SleepTiers)
	}
	sb, err := cli.CreateSandbox(bg, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"})
	if err != nil {
		t.Fatal(err)
	}
	sresp, err := cli.SuspendSandbox(bg, sb.SandboxID)
	if err != nil {
		t.Fatal(err)
	}
	if sresp.State != sandboxdriver.StateSuspended || sresp.Tier != "" || sresp.FilesystemGenerationID != "" || sresp.PlacementKey != "" {
		t.Fatalf("legacy suspend answer carries tier fields: %+v", sresp)
	}
	st, err := cli.SandboxStatus(bg, sb.SandboxID)
	if err != nil {
		t.Fatal(err)
	}
	if st.State != sandboxdriver.StateSuspended || st.SleepTier != "" || st.FilesystemGenerationID != "" || st.HeldDiskBytes != 0 {
		t.Fatalf("legacy status carries tier fields: %+v", st)
	}
	rresp, err := cli.ResumeSandbox(bg, sb.SandboxID)
	if err != nil {
		t.Fatal(err)
	}
	if rresp.State != sandboxdriver.StateRunning || rresp.ResumedFromTier != "" || rresp.FilesystemGenerationID != "" || rresp.ClockResynced != nil {
		t.Fatalf("legacy resume answer carries tier fields: %+v", rresp)
	}
	// A tier on a driver that serves none is refused, state unchanged.
	if _, err := drv.SuspendSandbox(bg, sandboxdriver.SuspendSandboxReq{SandboxID: sb.SandboxID, Tier: "cold"}); !errors.Is(err, sandboxdriver.ErrNotSupported) {
		t.Fatalf("tiered suspend on tier-less driver: want ErrNotSupported, got %v", err)
	}
	if err := drv.InjectSleepFault(sb.SandboxID, fakedriver.SleepFault{Kind: fakedriver.SleepFaultStateLost}); err == nil {
		t.Fatal("InjectSleepFault with sleep disabled should fail")
	}
	// No journal files are ever written.
	matches, _ := filepath.Glob(filepath.Join(t.TempDir(), "*.sleep.json"))
	if len(matches) != 0 {
		t.Fatalf("unexpected journals: %v", matches)
	}
}

func TestFakeSleepConfigValidation(t *testing.T) {
	cases := map[string]func(*fakedriver.Config){
		"warm not simulated":      func(c *fakedriver.Config) { c.SleepTiers = []string{"warm"} },
		"unknown tier":            func(c *fakedriver.Config) { c.SleepTiers = []string{"lukewarm"} },
		"duplicate tier":          func(c *fakedriver.Config) { c.SleepTiers = []string{"hot", "hot"} },
		"needs suspend":           func(c *fakedriver.Config) { c.SleepTiers = []string{"hot"}; c.SupportSuspendResume = false },
		"negative placement keys": func(c *fakedriver.Config) { c.SleepTiers = []string{"hot"}; c.SleepPlacementKeys = -1 },
		"negative memory":         func(c *fakedriver.Config) { c.SleepTiers = []string{"hot"}; c.SleepMemoryBytes = -1 },
		"latency for unserved tier": func(c *fakedriver.Config) {
			c.SleepTiers = []string{"hot"}
			c.SleepResumeLatency = map[string]time.Duration{"cold": 1}
		},
		"negative latency": func(c *fakedriver.Config) {
			c.SleepTiers = []string{"hot"}
			c.SleepSuspendLatency = map[string]time.Duration{"hot": -1}
		},
		"bad demote policy":    func(c *fakedriver.Config) { c.SleepTiers = []string{"hot"}; c.SleepDemoteResumePolicy = "maybe" },
		"option without tiers": func(c *fakedriver.Config) { c.SleepPlacementKeys = 2 },
		"fault without tiers":  func(c *fakedriver.Config) { c.FaultReuseGeneration = true },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := fakedriver.DefaultConfig()
			cfg.RootDir = t.TempDir()
			mut(&cfg)
			if drv, err := fakedriver.New(cfg); err == nil {
				_ = drv.Close()
				t.Fatal("expected a config error")
			}
		})
	}
}

func TestFakeSleepCLIFlags(t *testing.T) {
	var out, errOut bytes.Buffer
	in := strings.NewReader(fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"driver.handshake","params":{"protocol_version":%q}}`+"\n", sandboxdriver.ProtocolVersion))
	args := []string{
		"--root", t.TempDir(), "--sleep-tiers", "hot,cold", "--sleep-placement-keys", "3",
		"--sleep-memory-bytes", "1048576", "--sleep-resume-latency", "hot=2ms,cold=300ms",
		"--sleep-suspend-latency", "cold=5ms", "--sleep-demote-without-resume", "--sleep-fsck-recovery",
		"--sleep-no-clock-resync", "--sleep-demote-resume-policy", "lost",
	}
	if err := fakedriver.RunCLI(args, in, &out, &errOut); err != nil {
		t.Fatalf("RunCLI: %v (%s)", err, errOut.String())
	}
	body := out.String()
	for _, want := range []string{`"sleep_tiers"`, `"tier":"hot"`, `"tier":"cold"`, `"demote_without_resume":true`, `"demotion_fence":true`, `"fsck_recovery":true`, `"reports_placement":true`, `"reports_held_cost":true`} {
		if !strings.Contains(body, want) {
			t.Fatalf("handshake missing %s: %s", want, body)
		}
	}
	if strings.Contains(body, `"clock_resync":true`) {
		t.Fatalf("--sleep-no-clock-resync still advertises clock_resync: %s", body)
	}
	var outNoFence, errNoFence bytes.Buffer
	inNoFence := strings.NewReader(fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"driver.handshake","params":{"protocol_version":%q}}`+"\n", sandboxdriver.ProtocolVersion))
	if err := fakedriver.RunCLI([]string{"--root", t.TempDir(), "--sleep-tiers", "hot,cold", "--sleep-demote-without-resume", "--sleep-no-demotion-fence"}, inNoFence, &outNoFence, &errNoFence); err != nil {
		t.Fatalf("RunCLI(--sleep-no-demotion-fence): %v (%s)", err, errNoFence.String())
	}
	if !strings.Contains(outNoFence.String(), `"demote_without_resume":true`) || strings.Contains(outNoFence.String(), `"demotion_fence":true`) {
		t.Fatalf("--sleep-no-demotion-fence handshake: %s", outNoFence.String())
	}
	for _, bad := range [][]string{
		{"--sleep-tiers", "warm"},
		{"--sleep-tiers", "hot", "--sleep-resume-latency", "hot"},
		{"--sleep-tiers", "hot", "--sleep-resume-latency", "hot=soon"},
		{"--sleep-tiers", "hot", "--sleep-suspend-latency", "hot=1ms,hot=2ms"},
		{"--sleep-placement-keys", "2"},
	} {
		if err := fakedriver.RunCLI(append([]string{"--root", t.TempDir()}, bad...), strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{}); err == nil {
			t.Fatalf("RunCLI(%v): expected an error", bad)
		}
	}
}

func TestFakeSleepHandshakeAndPlacement(t *testing.T) {
	cfg := sleepCfg(t, "hot", "cold")
	cfg.SleepPlacementKeys = 2
	cfg.SleepMemoryBytes = 4 << 20
	cfg.SleepDemoteWithoutResume = true
	cfg.SleepFSCKRecovery = true
	cli, _ := startInProcessFakeClient(t, cfg)
	hs, err := cli.Handshake(bg)
	if err != nil {
		t.Fatal(err)
	}
	st := hs.Capabilities.SleepTiers
	if st == nil || !st.Advertises("hot") || !st.Advertises("cold") || st.Advertises("warm") {
		t.Fatalf("tiers: %+v", st)
	}
	if !st.DemoteWithoutResume || !st.DemotionFence || !st.FSCKRecovery || !st.ClockResync || !st.ReportsPlacement || !st.ReportsHeldCost {
		t.Fatalf("capability flags: %+v", st)
	}
	pk := regexp.MustCompile(`^pk-[0-9a-f]{12}$`)
	var keys []string
	for i := 0; i < 5; i++ {
		sb, err := cli.CreateSandbox(bg, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"})
		if err != nil {
			t.Fatal(err)
		}
		resp, err := cli.SuspendSandboxWith(bg, sandboxdriver.SuspendSandboxReq{SandboxID: sb.SandboxID, Tier: "hot"})
		if err != nil {
			t.Fatal(err)
		}
		if !pk.MatchString(resp.PlacementKey) {
			t.Fatalf("placement key %q is not opaque pk-<12 hex>", resp.PlacementKey)
		}
		keys = append(keys, resp.PlacementKey)
	}
	if keys[0] == keys[1] || keys[0] != keys[2] || keys[1] != keys[3] || keys[0] != keys[4] {
		t.Fatalf("placements are not round-robin over 2 keys: %v", keys)
	}
	// Placement is reported on running sandboxes too, and survives resume.
	list, err := cli.ListSandboxes(bg, sandboxdriver.ListSandboxesReq{})
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range list.Sandboxes {
		if l.SleepTier != "hot" || l.HeldMemoryBytes != 4<<20 || l.HeldDiskBytes != 0 || !pk.MatchString(l.PlacementKey) || l.FilesystemGenerationID == "" {
			t.Fatalf("list entry: %+v", l)
		}
	}
}

func TestFakeSleepHotKeepsPIDs(t *testing.T) {
	cfg := sleepCfg(t, "hot", "cold")
	cfg.SleepMemoryBytes = 8 << 20
	cfg.SleepPlacementKeys = 1
	cli, drv := startInProcessFakeClient(t, cfg)
	if _, err := cli.Handshake(bg); err != nil {
		t.Fatal(err)
	}
	createSB(t, drv, "sb-hot")
	pid := startBackground(t, drv, "sb-hot")
	if st := procState(t, pid); st == "" || st == "T" {
		t.Fatalf("background process state %q before suspend", st)
	}

	resp, err := cli.SuspendSandboxWith(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb-hot", Tier: "hot"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Tier != "hot" || resp.HeldMemoryBytes != 8<<20 || resp.HeldDiskBytes != 0 || resp.PlacementKey == "" || resp.FilesystemGenerationID == "" {
		t.Fatalf("hot suspend answer: %+v", resp)
	}
	waitProcState(t, pid, "T") // same PID, frozen
	status, err := cli.SandboxStatus(bg, "sb-hot")
	if err != nil {
		t.Fatal(err)
	}
	if status.State != sandboxdriver.StateSuspended || status.SleepTier != "hot" || status.FilesystemGenerationID != resp.FilesystemGenerationID ||
		status.HeldMemoryBytes != 8<<20 || status.PlacementKey != resp.PlacementKey {
		t.Fatalf("hot status: %+v", status)
	}

	rr, err := cli.ResumeSandboxWith(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb-hot", ExpectedFilesystemGenerationID: resp.FilesystemGenerationID})
	if err != nil {
		t.Fatal(err)
	}
	if rr.ResumedFromTier != "hot" || rr.FilesystemGenerationID != resp.FilesystemGenerationID || rr.PlacementKey != resp.PlacementKey ||
		rr.ClockResynced == nil || !*rr.ClockResynced || rr.RecoveredFromUncleanShutdown {
		t.Fatalf("hot resume answer: %+v", rr)
	}
	deadline := time.Now().Add(5 * time.Second)
	for procState(t, pid) == "T" && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if st := procState(t, pid); st == "" || st == "T" || st == "Z" {
		t.Fatalf("pid %d after hot resume: state %q, want alive and running", pid, st)
	}
	// Running sandboxes report no held cost (no warm copy-on-write here).
	if status, _ = cli.SandboxStatus(bg, "sb-hot"); status.SleepTier != "" || status.HeldMemoryBytes != 0 {
		t.Fatalf("running status carries tier fields: %+v", status)
	}
	// Destroy reaps the formerly frozen group.
	if _, err := cli.DestroySandbox(bg, "sb-hot"); err != nil {
		t.Fatal(err)
	}
	waitProcGone(t, pid)
}

func TestFakeSleepHotSpawnedProcsStillTerminated(t *testing.T) {
	cfg := sleepCfg(t, "hot")
	cli, drv := startInProcessFakeClient(t, cfg)
	if _, err := cli.Handshake(bg); err != nil {
		t.Fatal(err)
	}
	createSB(t, drv, "sb-spawn")
	resp, err := drv.ProcSpawn(bg, sandboxdriver.ProcSpawnReq{SandboxID: "sb-spawn", Argv: []string{"sleep", "300"}}, nopProcNotifier{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := drv.SuspendSandbox(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb-spawn", Tier: "hot"}); err != nil {
		t.Fatal(err)
	}
	if _, err := drv.ProcWrite(bg, sandboxdriver.ProcWriteReq{SandboxID: "sb-spawn", ProcID: resp.ProcID, DataB64: "AA=="}); err == nil {
		t.Fatal("proc.write after hot suspend should fail: spawned procs are terminated at every tier")
	}
}

type nopProcNotifier struct{}

func (nopProcNotifier) NotifyProcStdout(sandboxdriver.ProcOutputNotif) error { return nil }
func (nopProcNotifier) NotifyProcStderr(sandboxdriver.ProcOutputNotif) error { return nil }
func (nopProcNotifier) NotifyProcExit(sandboxdriver.ProcExitNotif) error     { return nil }

func TestFakeSleepColdStopsProcessesKeepsFiles(t *testing.T) {
	cfg := sleepCfg(t, "hot", "cold")
	cfg.SleepMemoryBytes = 8 << 20
	cli, drv := startInProcessFakeClient(t, cfg)
	if _, err := cli.Handshake(bg); err != nil {
		t.Fatal(err)
	}
	createSB(t, drv, "sb-cold")
	pid := startBackground(t, drv, "sb-cold")
	drvExec(t, drv, "sb-cold", "sh", "-c", "head -c 4096 /dev/zero > blob.bin && echo kept > note.txt")

	resp, err := cli.SuspendSandboxWith(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb-cold", Tier: "cold"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Tier != "cold" || resp.HeldMemoryBytes != 0 || resp.HeldDiskBytes < 4096 {
		t.Fatalf("cold suspend answer: %+v", resp)
	}
	waitProcGone(t, pid)

	for i := 0; i < 2; i++ { // cold may be restored any number of times, one at a time
		rr, err := cli.ResumeSandboxWith(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb-cold", ExpectedFilesystemGenerationID: resp.FilesystemGenerationID})
		if err != nil {
			t.Fatalf("resume %d: %v", i, err)
		}
		if rr.ResumedFromTier != "cold" || rr.FilesystemGenerationID != resp.FilesystemGenerationID {
			t.Fatalf("cold resume answer: %+v", rr)
		}
		if got := drvExec(t, drv, "sb-cold", "cat", "note.txt"); got != "kept" {
			t.Fatalf("file after cold resume = %q", got)
		}
		if i == 0 { // suspend again at the same generation boundary to prove re-suspend mints anew
			next, err := cli.SuspendSandboxWith(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb-cold", Tier: "cold"})
			if err != nil {
				t.Fatal(err)
			}
			if next.FilesystemGenerationID == resp.FilesystemGenerationID {
				t.Fatal("re-suspend reused the generation")
			}
			resp = next
		}
	}
}

func TestFakeSleepEmptyTierUsesDefault(t *testing.T) {
	cli, drv := startInProcessFakeClient(t, sleepCfg(t, "hot", "cold"))
	if _, err := cli.Handshake(bg); err != nil {
		t.Fatal(err)
	}
	createSB(t, drv, "sb-def")
	resp, err := cli.SuspendSandbox(bg, "sb-def")
	if err != nil {
		t.Fatal(err)
	}
	if resp.Tier != "cold" || resp.FilesystemGenerationID == "" {
		t.Fatalf("default-tier suspend: %+v", resp)
	}
	// A hot-only driver defaults to hot.
	cli2, drv2 := startInProcessFakeClient(t, sleepCfg(t, "hot"))
	if _, err := cli2.Handshake(bg); err != nil {
		t.Fatal(err)
	}
	createSB(t, drv2, "sb-def2")
	if resp, err = cli2.SuspendSandbox(bg, "sb-def2"); err != nil || resp.Tier != "hot" {
		t.Fatalf("hot-only default: %+v, %v", resp, err)
	}
}

var genRe = regexp.MustCompile(`^g([0-9]+)-[0-9a-f]{8}$`)

func TestFakeSleepGenerationNeverReused(t *testing.T) {
	cfg := sleepCfg(t, "hot", "cold")
	drv := newSleepDriver(t, cfg)
	createSB(t, drv, "sb-gen")
	seen := map[string]bool{}
	var lastSeq int64
	for i := 0; i < 1000; i++ {
		tier := "cold"
		if i%2 == 0 {
			tier = "hot"
		}
		s, err := drv.SuspendSandbox(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb-gen", Tier: tier})
		if err != nil {
			t.Fatalf("suspend %d: %v", i, err)
		}
		m := genRe.FindStringSubmatch(s.FilesystemGenerationID)
		if m == nil {
			t.Fatalf("generation %q does not match g<seq>-<8 hex>", s.FilesystemGenerationID)
		}
		if seen[s.FilesystemGenerationID] {
			t.Fatalf("generation %q reused at cycle %d", s.FilesystemGenerationID, i)
		}
		seen[s.FilesystemGenerationID] = true
		seq, _ := strconv.ParseInt(m[1], 10, 64)
		if seq <= lastSeq {
			t.Fatalf("sequence %d not greater than %d at cycle %d", seq, lastSeq, i)
		}
		lastSeq = seq
		r, err := drv.ResumeSandbox(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb-gen", ExpectedFilesystemGenerationID: s.FilesystemGenerationID})
		if err != nil {
			t.Fatalf("resume %d: %v", i, err)
		}
		if r.FilesystemGenerationID != s.FilesystemGenerationID || r.ResumedFromTier != tier {
			t.Fatalf("resume %d: %+v (suspend %+v)", i, r, s)
		}
	}
}

func TestFakeSleepUnsupportedTierRefused(t *testing.T) {
	cfg := sleepCfg(t, "cold")
	drv := newSleepDriver(t, cfg)
	createSB(t, drv, "sb-unsup")
	for _, tier := range []string{"hot", "warm"} {
		_, err := drv.SuspendSandbox(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb-unsup", Tier: tier})
		if !errors.Is(err, sandboxdriver.ErrNotSupported) {
			t.Fatalf("tier %s: want ErrNotSupported, got %v", tier, err)
		}
		if rpc := sandboxdriver.ErrorToRPC(err); rpc.Code != sandboxdriver.ErrCodeNotSupported {
			t.Fatalf("tier %s: wire code %d, want %d", tier, rpc.Code, sandboxdriver.ErrCodeNotSupported)
		}
		st, serr := drv.SandboxStatus(bg, sandboxdriver.StatusSandboxReq{SandboxID: "sb-unsup"})
		if serr != nil || st.State != sandboxdriver.StateRunning {
			t.Fatalf("state changed after refused tier %s: %+v %v", tier, st, serr)
		}
	}
	if _, err := drv.SuspendSandbox(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb-unsup", Tier: "lukewarm"}); !errors.Is(err, sandboxdriver.ErrInvalidParams) {
		t.Fatalf("unknown tier: want ErrInvalidParams, got %v", err)
	}
	if fileExists(journalFile(cfg.RootDir, "sb-unsup")) {
		t.Fatal("a refused suspend wrote a journal")
	}
}
