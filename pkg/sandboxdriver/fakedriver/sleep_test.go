package fakedriver_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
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
		"unknown tier":               func(c *fakedriver.Config) { c.SleepTiers = []string{"lukewarm"} },
		"duplicate tier":             func(c *fakedriver.Config) { c.SleepTiers = []string{"hot", "hot"} },
		"needs suspend":              func(c *fakedriver.Config) { c.SleepTiers = []string{"hot"}; c.SupportSuspendResume = false },
		"negative placement keys":    func(c *fakedriver.Config) { c.SleepTiers = []string{"hot"}; c.SleepPlacementKeys = -1 },
		"negative memory":            func(c *fakedriver.Config) { c.SleepTiers = []string{"hot"}; c.SleepMemoryBytes = -1 },
		"negative simulated elapsed": func(c *fakedriver.Config) { c.SleepTiers = []string{"warm"}; c.SleepSimulatedElapsed = -time.Second },
		"latency for unserved tier": func(c *fakedriver.Config) {
			c.SleepTiers = []string{"hot"}
			c.SleepResumeLatency = map[string]time.Duration{"cold": 1}
		},
		"negative latency": func(c *fakedriver.Config) {
			c.SleepTiers = []string{"hot"}
			c.SleepSuspendLatency = map[string]time.Duration{"hot": -1}
		},
		"bad demote policy":            func(c *fakedriver.Config) { c.SleepTiers = []string{"hot"}; c.SleepDemoteResumePolicy = "maybe" },
		"bad warm node loss":           func(c *fakedriver.Config) { c.SleepTiers = []string{"warm"}; c.SleepWarmNodeLoss = "vanish" },
		"announce-cold requires cold":  func(c *fakedriver.Config) { c.SleepTiers = []string{"warm"}; c.SleepWarmNodeLoss = "announce-cold" },
		"option without tiers":         func(c *fakedriver.Config) { c.SleepPlacementKeys = 2 },
		"warm node loss without tiers": func(c *fakedriver.Config) { c.SleepWarmNodeLoss = "lost" },
		"sim elapsed without tiers":    func(c *fakedriver.Config) { c.SleepSimulatedElapsed = time.Second },
		"fault without tiers":          func(c *fakedriver.Config) { c.FaultReuseGeneration = true },
		"warm multi without tiers":     func(c *fakedriver.Config) { c.FaultWarmMultiRestore = true },
		"skip clock without tiers":     func(c *fakedriver.Config) { c.FaultSkipClockStep = true },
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
		"--root", t.TempDir(), "--sleep-tiers", "hot,warm,cold", "--sleep-placement-keys", "3",
		"--sleep-memory-bytes", "1048576", "--sleep-resume-latency", "hot=2ms,warm=10ms,cold=300ms",
		"--sleep-suspend-latency", "cold=5ms", "--sleep-demote-without-resume", "--sleep-fsck-recovery",
		"--sleep-no-clock-resync", "--sleep-demote-resume-policy", "lost",
		"--sleep-warm-node-loss", "announce-cold", "--sleep-simulated-elapsed", "60s",
		"--fault-warm-multi-restore", "--fault-skip-clock-step",
	}
	if err := fakedriver.RunCLI(args, in, &out, &errOut); err != nil {
		t.Fatalf("RunCLI: %v (%s)", err, errOut.String())
	}
	body := out.String()
	for _, want := range []string{`"sleep_tiers"`, `"tier":"hot"`, `"tier":"warm"`, `"tier":"cold"`, `"demote_without_resume":true`, `"demotion_fence":true`, `"fsck_recovery":true`, `"reports_placement":true`, `"reports_held_cost":true`} {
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
		{"--sleep-tiers", "lukewarm"},
		{"--sleep-tiers", "warm", "--sleep-warm-node-loss", "announce-cold"},
		{"--sleep-tiers", "warm", "--sleep-warm-node-loss", "bogus"},
		{"--sleep-tiers", "warm", "--sleep-simulated-elapsed", "-1s"},
		{"--sleep-tiers", "hot", "--sleep-resume-latency", "hot"},
		{"--sleep-tiers", "hot", "--sleep-resume-latency", "hot=soon"},
		{"--sleep-tiers", "hot", "--sleep-suspend-latency", "hot=1ms,hot=2ms"},
		{"--sleep-placement-keys", "2"},
		{"--fault-warm-multi-restore"},
		{"--fault-skip-clock-step"},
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

type warmJournalDisk struct {
	Tier           string `json:"tier"`
	Generation     string `json:"filesystem_generation_id"`
	Consumed       bool   `json:"consumed"`
	SnapshotFile   string `json:"snapshot_file"`
	SnapshotSHA256 string `json:"snapshot_sha256"`
}

func readWarmJournalDisk(t *testing.T, stateDir, id string) warmJournalDisk {
	t.Helper()
	raw, err := os.ReadFile(journalFile(stateDir, id))
	if err != nil {
		t.Fatalf("read journal for %s: %v", id, err)
	}
	var j warmJournalDisk
	if err := json.Unmarshal(raw, &j); err != nil {
		t.Fatalf("decode journal for %s: %v", id, err)
	}
	return j
}

func TestFakeSleepWarmKeepsPIDsSnapshotAndSingleUse(t *testing.T) {
	cfg := sleepCfg(t, "hot", "warm", "cold")
	cfg.SleepMemoryBytes = 8 << 20
	cfg.SleepPlacementKeys = 1
	cfg.SleepDemoteWithoutResume = true
	cli, drv := startInProcessFakeClient(t, cfg)
	hs, err := cli.Handshake(bg)
	if err != nil {
		t.Fatal(err)
	}
	st := hs.Capabilities.SleepTiers
	if st == nil || !st.Advertises("warm") {
		t.Fatalf("handshake did not advertise warm: %+v", st)
	}
	var warmCap *sandboxdriver.SleepTierAdvert
	for i := range st.Tiers {
		if st.Tiers[i].Tier == sandboxdriver.SleepTierWarm {
			warmCap = &st.Tiers[i]
		}
	}
	if warmCap == nil || warmCap.Survives != sandboxdriver.SurvivesNodeReboot || warmCap.HeldDiskBytesPerGiB <= 0 {
		t.Fatalf("warm capability = %+v", warmCap)
	}

	createSB(t, drv, "sb-warm")
	drvExec(t, drv, "sb-warm", "sh", "-c", "head -c 4096 /dev/zero > blob.bin && echo warm-data > note.txt")
	pid := startBackground(t, drv, "sb-warm")
	if ps := procState(t, pid); ps == "" || ps == "T" {
		t.Fatalf("background process state %q before warm suspend", ps)
	}

	// Warm suspend freezes PIDs, holds 0 memory and SleepMemoryBytes + dir disk,
	// and writes an fsynced snapshot file whose SHA-256 is recorded in the journal.
	sus, err := cli.SuspendSandboxWith(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb-warm", Tier: "warm"})
	if err != nil {
		t.Fatal(err)
	}
	if sus.Tier != "warm" || sus.HeldMemoryBytes != 0 || sus.HeldDiskBytes < (8<<20)+4096 || sus.PlacementKey == "" || sus.FilesystemGenerationID == "" {
		t.Fatalf("warm suspend answer: %+v", sus)
	}
	waitProcState(t, pid, "T")

	jd := readWarmJournalDisk(t, cfg.RootDir, "sb-warm")
	if jd.Tier != "warm" || jd.Generation != sus.FilesystemGenerationID || jd.Consumed || jd.SnapshotFile == "" || jd.SnapshotSHA256 == "" {
		t.Fatalf("warm journal on disk: %+v", jd)
	}
	snapPath := filepath.Join(cfg.RootDir, jd.SnapshotFile)
	snapBytes, err := os.ReadFile(snapPath)
	if err != nil {
		t.Fatalf("read warm snapshot %s: %v", snapPath, err)
	}
	sum := sha256.Sum256(snapBytes)
	if hex.EncodeToString(sum[:]) != jd.SnapshotSHA256 {
		t.Fatalf("snapshot sha256 mismatch: file=%x journal=%s", sum, jd.SnapshotSHA256)
	}

	status, err := cli.SandboxStatus(bg, "sb-warm")
	if err != nil {
		t.Fatal(err)
	}
	if status.State != sandboxdriver.StateSuspended || status.SleepTier != "warm" ||
		status.HeldMemoryBytes != 0 || status.HeldDiskBytes != sus.HeldDiskBytes ||
		status.FilesystemGenerationID != sus.FilesystemGenerationID {
		t.Fatalf("warm suspended status: %+v", status)
	}

	// Resume unfreezes the same PID, answers clock_resynced=true with residual,
	// marks the journal consumed, and keeps the snapshot file while running.
	rr, err := cli.ResumeSandboxWith(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb-warm", ExpectedFilesystemGenerationID: sus.FilesystemGenerationID})
	if err != nil {
		t.Fatal(err)
	}
	if rr.ResumedFromTier != "warm" || rr.FilesystemGenerationID != sus.FilesystemGenerationID ||
		rr.ClockResynced == nil || !*rr.ClockResynced || rr.ClockResidualSkewUs == nil || *rr.ClockResidualSkewUs != 0 {
		t.Fatalf("warm resume answer: %+v", rr)
	}
	deadline := time.Now().Add(5 * time.Second)
	for procState(t, pid) == "T" && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if ps := procState(t, pid); ps == "" || ps == "T" || ps == "Z" {
		t.Fatalf("pid %d after warm resume: state %q, want running", pid, ps)
	}
	if got := drvExec(t, drv, "sb-warm", "cat", "note.txt"); got != "warm-data" {
		t.Fatalf("file after warm resume = %q", got)
	}

	// G7 single-use & kept snapshot: journal has consumed=true, snapshot file stays
	// on disk, status and list keep reporting non-zero held_disk_bytes while running.
	jdAfter := readWarmJournalDisk(t, cfg.RootDir, "sb-warm")
	if !jdAfter.Consumed {
		t.Fatalf("warm journal not marked consumed after resume: %+v", jdAfter)
	}
	if !fileExists(snapPath) {
		t.Fatalf("warm snapshot file %s should remain kept while sandbox runs", snapPath)
	}
	status, err = cli.SandboxStatus(bg, "sb-warm")
	if err != nil {
		t.Fatal(err)
	}
	if status.State != sandboxdriver.StateRunning || status.SleepTier != "" ||
		status.HeldMemoryBytes != 0 || status.HeldDiskBytes != sus.HeldDiskBytes {
		t.Fatalf("running status after warm resume must keep non-zero held_disk_bytes: %+v", status)
	}
	list, err := cli.ListSandboxes(bg, sandboxdriver.ListSandboxesReq{})
	if err != nil || len(list.Sandboxes) != 1 || list.Sandboxes[0].HeldDiskBytes != sus.HeldDiskBytes {
		t.Fatalf("list after warm resume: %+v %v", list, err)
	}

	// Second resume naming the consumed generation returns STATE_LOST (with snapshot present).
	_, err = cli.ResumeSandboxWith(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb-warm", ExpectedFilesystemGenerationID: sus.FilesystemGenerationID})
	data := wantStateErr(t, err, sandboxdriver.ErrStateLost)
	if data.Tier != "warm" || data.FilesystemGenerationID != sus.FilesystemGenerationID {
		t.Fatalf("consumed warm STATE_LOST data: %+v", data)
	}
	// Single-use reads the journal record only (still STATE_LOST even if snapshot file is removed).
	if err := os.Remove(snapPath); err != nil {
		t.Fatal(err)
	}
	_, err = cli.ResumeSandboxWith(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb-warm", ExpectedFilesystemGenerationID: sus.FilesystemGenerationID})
	wantStateErr(t, err, sandboxdriver.ErrStateLost)

	// Next warm suspend creates a new snapshot; subsequent hot->warm->cold demotions
	// work and warm->hot / cold->warm promotions are refused.
	sus2, err := cli.SuspendSandboxWith(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb-warm", Tier: "warm"})
	if err != nil {
		t.Fatal(err)
	}
	jd2 := readWarmJournalDisk(t, cfg.RootDir, "sb-warm")
	snapPath2 := filepath.Join(cfg.RootDir, jd2.SnapshotFile)
	if !fileExists(snapPath2) {
		t.Fatalf("second warm snapshot missing: %s", snapPath2)
	}
	if _, err := cli.SuspendSandboxWith(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb-warm", Tier: "hot"}); !errors.Is(err, sandboxdriver.ErrNotSupported) {
		t.Fatalf("warm->hot promotion: want ErrNotSupported, got %v", err)
	}
	demCold, err := cli.SuspendSandboxWith(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb-warm", Tier: "cold", ExpectedFilesystemGenerationID: sus2.FilesystemGenerationID})
	if err != nil || demCold.Tier != "cold" || demCold.FilesystemGenerationID == sus2.FilesystemGenerationID {
		t.Fatalf("warm->cold demotion: %+v %v", demCold, err)
	}
	waitProcGone(t, pid)
	if fileExists(snapPath2) {
		t.Fatalf("warm->cold demotion left snapshot %s behind", snapPath2)
	}
	if _, err := cli.SuspendSandboxWith(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb-warm", Tier: "warm"}); !errors.Is(err, sandboxdriver.ErrNotSupported) {
		t.Fatalf("cold->warm promotion: want ErrNotSupported, got %v", err)
	}
	if _, err := cli.ResumeSandboxWith(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb-warm", ExpectedFilesystemGenerationID: demCold.FilesystemGenerationID}); err != nil {
		t.Fatal(err)
	}
	// After cold resume, running held_disk_bytes is back to 0.
	if status, _ = cli.SandboxStatus(bg, "sb-warm"); status.HeldDiskBytes != 0 {
		t.Fatalf("running status after cold resume should clear held_disk_bytes: %+v", status)
	}

	// hot -> warm demotion keeps PIDs frozen and creates a warm snapshot.
	pid2 := startBackground(t, drv, "sb-warm")
	hotSus, err := cli.SuspendSandboxWith(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb-warm", Tier: "hot"})
	if err != nil {
		t.Fatal(err)
	}
	waitProcState(t, pid2, "T")
	demWarm, err := cli.SuspendSandboxWith(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb-warm", Tier: "warm", ExpectedFilesystemGenerationID: hotSus.FilesystemGenerationID})
	if err != nil || demWarm.Tier != "warm" || demWarm.HeldMemoryBytes != 0 || demWarm.HeldDiskBytes < (8<<20) {
		t.Fatalf("hot->warm demotion: %+v %v", demWarm, err)
	}
	waitProcState(t, pid2, "T")
	jd3 := readWarmJournalDisk(t, cfg.RootDir, "sb-warm")
	snapPath3 := filepath.Join(cfg.RootDir, jd3.SnapshotFile)
	if !fileExists(snapPath3) {
		t.Fatalf("hot->warm demotion did not write snapshot %s", snapPath3)
	}
	if _, err := cli.ResumeSandboxWith(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb-warm", ExpectedFilesystemGenerationID: demWarm.FilesystemGenerationID}); err != nil {
		t.Fatal(err)
	}
	// Destroy cleans up the kept snapshot file and reaps the process.
	if _, err := cli.DestroySandbox(bg, "sb-warm"); err != nil {
		t.Fatal(err)
	}
	waitProcGone(t, pid2)
	if fileExists(snapPath3) {
		t.Fatalf("destroy left kept warm snapshot %s behind", snapPath3)
	}
}

func TestFakeSleepWarmVirtualClockAndSimulatedElapsed(t *testing.T) {
	cfg := sleepCfg(t, "hot", "warm", "cold")
	cfg.SleepSimulatedElapsed = 60 * time.Second
	cli, drv := startInProcessFakeClient(t, cfg)
	if _, err := cli.Handshake(bg); err != nil {
		t.Fatal(err)
	}
	createSB(t, drv, "sb-clk")

	probeSkew := func() time.Duration {
		t.Helper()
		t0 := time.Now()
		out := drvExec(t, drv, "sb-clk", sandboxdriver.GuestClockProbeArgv...)
		t1 := time.Now()
		ns, err := strconv.ParseInt(out, 10, 64)
		if err != nil {
			t.Fatalf("parse GuestClockProbeArgv stdout %q: %v", out, err)
		}
		mid := t0.Add(t1.Sub(t0) / 2)
		return time.Unix(0, ns).Sub(mid)
	}

	if skew := probeSkew(); skew < -100*time.Millisecond || skew > 100*time.Millisecond {
		t.Fatalf("initial virtual clock skew = %v, want within 100ms", skew)
	}
	for _, tier := range []string{"warm", "hot"} {
		sus, err := cli.SuspendSandboxWith(bg, sandboxdriver.SuspendSandboxReq{SandboxID: "sb-clk", Tier: tier})
		if err != nil {
			t.Fatalf("suspend %s: %v", tier, err)
		}
		rr, err := cli.ResumeSandboxWith(bg, sandboxdriver.ResumeSandboxReq{SandboxID: "sb-clk", ExpectedFilesystemGenerationID: sus.FilesystemGenerationID})
		if err != nil {
			t.Fatalf("resume %s: %v", tier, err)
		}
		if rr.ClockResynced == nil || !*rr.ClockResynced || rr.ClockResidualSkewUs == nil || *rr.ClockResidualSkewUs != 0 {
			t.Fatalf("resume %s clock fields: %+v", tier, rr)
		}
		if skew := probeSkew(); skew < -100*time.Millisecond || skew > 100*time.Millisecond {
			t.Fatalf("post-%s resume virtual clock skew = %v, want stepped to 0", tier, skew)
		}
	}
	// Non-probe exec.run still executes normally.
	if got := drvExec(t, drv, "sb-clk", "echo", "hello"); got != "hello" {
		t.Fatalf("regular exec.run = %q, want hello", got)
	}
}
