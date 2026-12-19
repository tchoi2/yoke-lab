package orchestrator_test

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter/claudecode"
	"github.com/tchoi2/yoke/internal/executor"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/sandbox/remote"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

// Sleep-tier end-to-end tests: one daemon, the compiled fake driver with hot and
// cold tiers and one-shot fault files, and a scripted native agent whose bash
// probe reports the HOME marker count, a background process and whether it is
// still alive, the setup-script run count, and a file written by an earlier turn.

const sleepProbe = `mkdir -p "$HOME"; [ -s "$HOME/.bgpid" ] || { sleep 600 >/dev/null 2>&1 </dev/null & echo $! > "$HOME/.bgpid"; }; P=$(cat "$HOME/.bgpid"); if kill -0 "$P" 2>/dev/null; then A=alive; else A=dead; fi; echo m >> "$HOME/.marker"; echo "home=$(wc -l < "$HOME/.marker") bg=$P $A runs=$(cat .setup_runs 2>/dev/null | wc -l) ws=$(cat src/step1.txt 2>/dev/null)"`

var sleepProbeRE = regexp.MustCompile(`home=(\d+) bg=(\d+) (alive|dead) runs=(\d+) ws=(\S*)`)

type probeOut struct {
	home  int
	bgPID int
	alive bool
	runs  int
	ws    string
}

func parseProbe(t *testing.T, out string) probeOut {
	t.Helper()
	m := sleepProbeRE.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("probe output not recognised: %q", out)
	}
	h, _ := strconv.Atoi(m[1])
	p, _ := strconv.Atoi(m[2])
	r, _ := strconv.Atoi(m[4])
	return probeOut{home: h, bgPID: p, alive: m[3] == "alive", runs: r, ws: m[5]}
}

type sleepStack struct {
	*snapshotControlsStack
	faultDir string
	reqLog   string
	agentID  string
	specName string
	ctx      context.Context
}

type sleepStackCfg struct {
	tiers             []string // [sandbox.sleep].tiers
	resumeTimeout     time.Duration
	allowFSCKRecovery *bool
	orphanGracePeriod time.Duration
	driverArgs        []string // extra fake-driver args
	driverTiers       string   // fake --sleep-tiers (default "hot,cold")

	// Sleep ladder (P6).
	coldAfter     time.Duration
	hotMaxCount   int
	hotMaxBytes   int64
	demoteTimeout time.Duration
	extraSpecs    map[string]string
	leaseTTL      time.Duration
}

func newSleepStack(t *testing.T, name string, c sleepStackCfg) *sleepStack {
	t.Helper()
	faultDir := t.TempDir()
	reqLog := filepath.Join(t.TempDir(), "requests.jsonl")
	driverTiers := c.driverTiers
	if driverTiers == "" {
		driverTiers = "hot,cold"
	}
	args := []string{"--isolation", "I3,I4", "--attestation-source", "driver_probe", "--request-log", reqLog}
	if driverTiers != "none" { // the fake refuses sleep options without tiers
		args = append(args, "--sleep-tiers", driverTiers,
			"--sleep-memory-bytes", "8388608", "--sleep-placement-keys", "2", "--sleep-fault-dir", faultDir)
	}
	args = append(args, c.driverArgs...)
	if c.resumeTimeout == 0 && len(c.tiers) > 0 {
		c.resumeTimeout = 20 * time.Second
	}
	specTOML := specWithSections(name, `[execution.sandbox]
setup_script = """
echo run >> .setup_runs
"""
setup_timeout = "30s"
`)
	s := newSnapshotControlsStackOpts(t, name, specTOML, sleepProbe, true, snapshotStackOpts{
		DriverArgs:             args,
		SleepTiers:             c.tiers,
		SleepResumeTimeout:     c.resumeTimeout,
		SleepAllowFSCKRecovery: c.allowFSCKRecovery,
		OrphanGracePeriod:      c.orphanGracePeriod,
		SleepColdAfter:         c.coldAfter,
		SleepHotMaxCount:       c.hotMaxCount,
		SleepHotMaxBytes:       c.hotMaxBytes,
		SleepDemoteTimeout:     c.demoteTimeout,
		ExtraSpecs:             c.extraSpecs,
		LeaseTTL:               c.leaseTTL,
	})
	// Each sleep test runs several full turns on a shared, often heavily loaded
	// host; the per-turn wait bounds a hang, not latency.
	s.turnWait = 120 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), 600*time.Second)
	t.Cleanup(cancel)
	return &sleepStack{snapshotControlsStack: s, faultDir: faultDir, reqLog: reqLog, agentID: "agt_" + name, specName: name, ctx: ctx}
}

func (s *sleepStack) turn(t *testing.T, n int) probeOut {
	t.Helper()
	s.runTurn(t, s.ctx, s.agentID, n, n == 1, fmt.Sprintf("turn %d", n))
	out, _ := s.out(n)
	return parseProbe(t, out)
}

// sleep advances past the idle timeout and runs one reconcile (idle sleep).
func (s *sleepStack) sleep(t *testing.T) store.Environment {
	t.Helper()
	s.adv(3 * time.Minute)
	if err := s.orch.ReconcileOnce(s.ctx); err != nil {
		t.Fatalf("ReconcileOnce(sleep): %v", err)
	}
	det, err := s.ds.GetAgentDetail(s.agentID)
	if err != nil || det.Agent.State != store.AgentStateSleeping || det.Environment == nil {
		t.Fatalf("agent not sleeping after idle timeout: %+v err=%v", det.Agent.State, err)
	}
	return *det.Environment
}

func (s *sleepStack) inject(t *testing.T, sandboxID, kind string) {
	t.Helper()
	b, _ := json.Marshal(map[string]string{"kind": kind})
	if err := os.WriteFile(filepath.Join(s.faultDir, sandboxID+".json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

type loggedReq struct {
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
}

func (s *sleepStack) requests(t *testing.T, method string) []json.RawMessage {
	t.Helper()
	f, err := os.Open(s.reqLog)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []json.RawMessage
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var r loggedReq
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatalf("bad request log line %q: %v", sc.Text(), err)
		}
		if r.Method == method {
			out = append(out, r.Params)
		}
	}
	return out
}

// resumesFor counts resume requests that carried gen as the expected generation.
func (s *sleepStack) resumesFor(t *testing.T, gen string) int {
	t.Helper()
	n := 0
	for _, p := range s.requests(t, sandboxdriver.MethodSandboxResume) {
		var req sandboxdriver.ResumeSandboxReq
		_ = json.Unmarshal(p, &req)
		if req.ExpectedFilesystemGenerationID == gen {
			n++
		}
		if req.AllowFSCKRecovery {
			t.Fatalf("a resume asked for an fsck repair: %s", p)
		}
	}
	return n
}

func (s *sleepStack) setupCompleted() int {
	n := 0
	for _, ev := range s.eventsOfType(orchestrator.EventTypeRemoteSetupScript) {
		if ev.Payload["status"] == "completed" {
			n++
		}
	}
	return n
}

func (s *sleepStack) wakeEvents() []map[string]any {
	var out []map[string]any
	for _, ev := range s.eventsOfType(orchestrator.EventTypeRemoteSleepWake) {
		out = append(out, ev.Payload)
	}
	return out
}

func (s *sleepStack) activeGen(t *testing.T, envID string) store.SleepGeneration {
	t.Helper()
	g, err := s.ds.ActiveSleepGeneration(envID)
	if err != nil {
		t.Fatalf("ActiveSleepGeneration: %v", err)
	}
	return g
}

func TestRemoteSleepHotWakeSkipsSetupAndNotice(t *testing.T) {
	s := newSleepStack(t, "sleep-hot", sleepStackCfg{tiers: []string{"hot"}})
	p1 := s.turn(t, 1)
	sb1 := s.orch.LiveRemoteSandboxID(s.agentID)
	if p1.home != 1 || !p1.alive || p1.runs != 1 || s.setupCompleted() != 1 {
		t.Fatalf("turn 1 = %+v setup=%d", p1, s.setupCompleted())
	}

	env := s.sleep(t)
	gen := s.activeGen(t, env.ID)
	if env.SleepTier != "hot" || env.FilesystemGenerationID != gen.GenerationID || env.State != "suspended" ||
		env.SuspendedSnapshotID == "" || env.SuspendedSnapshotID != env.LastSnapshotID || env.HeldMemoryBytes != 8388608 || env.PlacementKey == "" {
		t.Fatalf("environment after hot suspend = %+v", env)
	}
	if gen.Tier != "hot" || gen.HoldHolderID != store.SleepHoldHolderID(s.agentID, gen.GenerationID) || gen.HoldSessionKey == "" {
		t.Fatalf("hot generation = %+v", gen)
	}

	p2 := s.turn(t, 2)
	if got := s.orch.LiveRemoteSandboxID(s.agentID); got != sb1 {
		t.Fatalf("hot wake must keep sandbox %q, got %q", sb1, got)
	}
	_, notices := s.out(2)
	if p2.home != 2 || p2.bgPID != p1.bgPID || !p2.alive || p2.runs != 1 || p2.ws != "step-1" {
		t.Fatalf("hot wake lost the environment: turn1=%+v turn2=%+v", p1, p2)
	}
	if notices != 0 || s.setupCompleted() != 1 {
		t.Fatalf("hot wake must skip setup and notice: notices=%d setup=%d", notices, s.setupCompleted())
	}
	if n := s.resumesFor(t, gen.GenerationID); n != 1 {
		t.Fatalf("resume RPCs for generation %s = %d, want 1", gen.GenerationID, n)
	}
	wakes := s.wakeEvents()
	if len(wakes) != 1 || wakes[0]["wake_path"] != orchestrator.WakePathHot || wakes[0]["setup_script"] != false {
		t.Fatalf("wake events = %v", wakes)
	}
	gens, _ := s.ds.ListSleepGenerations(env.ID)
	if len(gens) != 1 || gens[0].State != store.SleepGenerationConsumed {
		t.Fatalf("generation not consumed after wake: %+v", gens)
	}
	envAfter, _ := s.ds.GetAgentEnvironment(s.agentID)
	if envAfter.LastWakePath != orchestrator.WakePathHot || envAfter.FilesystemGenerationID != "" || envAfter.State != "running" {
		t.Fatalf("environment after hot wake = %+v", envAfter)
	}
	// The hold was swapped and released; nothing is left on the key but the worker.
	if l, err := s.ds.GetSessionLease(gen.HoldSessionKey); err == nil && l.Mode == "orchestrator" {
		t.Fatalf("sleep hold survived the wake: %+v", l)
	}

	// A second cycle mints a new generation; the old one is never resumed again.
	env2 := s.sleep(t)
	gen2 := s.activeGen(t, env2.ID)
	if gen2.GenerationID == gen.GenerationID || gen2.MintedSeq <= gen.ConsumedSeq {
		t.Fatalf("second cycle generation %+v vs first %+v", gen2, gen)
	}
	p3 := s.turn(t, 3)
	if p3.bgPID != p1.bgPID || !p3.alive || p3.home != 3 {
		t.Fatalf("second hot wake = %+v", p3)
	}
	if s.resumesFor(t, gen.GenerationID) != 1 || s.resumesFor(t, gen2.GenerationID) != 1 {
		t.Fatalf("resume RPC counts: first=%d second=%d", s.resumesFor(t, gen.GenerationID), s.resumesFor(t, gen2.GenerationID))
	}
}

func TestRemoteSleepColdWakeShortNotice(t *testing.T) {
	s := newSleepStack(t, "sleep-cold", sleepStackCfg{tiers: []string{"cold"}})
	p1 := s.turn(t, 1)
	sb1 := s.orch.LiveRemoteSandboxID(s.agentID)
	env := s.sleep(t)
	gen := s.activeGen(t, env.ID)
	if env.SleepTier != "cold" || gen.Tier != "cold" || gen.HoldHolderID != "" || env.HeldMemoryBytes != 0 || env.HeldDiskBytes <= 0 {
		t.Fatalf("cold suspend: env=%+v gen=%+v", env, gen)
	}
	p2 := s.turn(t, 2)
	if got := s.orch.LiveRemoteSandboxID(s.agentID); got != sb1 {
		t.Fatalf("cold wake must keep sandbox %q, got %q", sb1, got)
	}
	if p2.home != 2 || p2.bgPID != p1.bgPID || p2.alive || p2.runs != 1 || p2.ws != "step-1" {
		t.Fatalf("cold wake: files must survive and processes must stop: turn1=%+v turn2=%+v", p1, p2)
	}
	_, notices := s.out(2)
	s.mu.Lock()
	texts := append([]string(nil), s.noticeTexts[2]...)
	s.mu.Unlock()
	if notices != 1 || len(texts) != 1 || !strings.Contains(texts[0], "every process was stopped") || strings.Contains(texts[0], "recreated") {
		t.Fatalf("cold wake notice: count=%d texts=%q", notices, texts)
	}
	// Structured notice metadata must distinguish a real cold-tier wake from a fallback.
	recNotices, nerr := s.ds.ListAgentNotices(s.agentID, 10)
	if nerr != nil || len(recNotices) != 1 {
		t.Fatalf("cold wake recorded notices = %+v err=%v", recNotices, nerr)
	}
	if cn := recNotices[0]; cn.Tier != "cold" || cn.WakePath != orchestrator.WakePathCold || cn.FallbackReason != "" || cn.SnapshotRestored || cn.SetupRan {
		t.Fatalf("cold wake notice metadata = %+v, want wake_path=%s fallback_reason='' snapshot_restored=false setup_ran=false", cn, orchestrator.WakePathCold)
	}
	if s.setupCompleted() != 1 {
		t.Fatalf("cold wake must skip the setup script: setup=%d", s.setupCompleted())
	}
	if n := s.resumesFor(t, gen.GenerationID); n != 1 {
		t.Fatalf("resume RPCs for %s = %d", gen.GenerationID, n)
	}
	// The running sandbox still holds node disk; the held value is kept.
	if envAfter, _ := s.ds.GetAgentEnvironment(s.agentID); envAfter.LastWakePath != orchestrator.WakePathCold {
		t.Fatalf("environment after cold wake = %+v", envAfter)
	}
	// The notice is delivered once: the next warm turn adds none.
	s.turn(t, 3)
	if _, n3 := s.out(3); n3 != 1 {
		t.Fatalf("cold notice repeated: turn 3 sees %d notices", n3)
	}
}

// fallbackCase runs: turn 1, sleep at tier, (optionally one clean cycle), inject
// a fault, wake. It asserts the rehydrate fallback contract and returns the wake
// event of the faulted wake.
func runFallbackCase(t *testing.T, name, tier, fault, wantReason string, extraCycle bool, cfg sleepStackCfg, beforeWake func(*sleepStack, store.SleepGeneration)) map[string]any {
	t.Helper()
	cfg.tiers = []string{tier}
	s := newSleepStack(t, name, cfg)
	s.turn(t, 1)
	n := 1
	if extraCycle {
		s.sleep(t)
		n++
		if p := s.turn(t, n); !p.alive && tier == "hot" {
			t.Fatalf("clean cycle before fault failed: %+v", p)
		}
	}
	sbBefore := s.orch.LiveRemoteSandboxID(s.agentID)
	setupBefore := s.setupCompleted()
	env := s.sleep(t)
	gen := s.activeGen(t, env.ID)
	if fault != "" {
		s.inject(t, sbBefore, fault)
	}
	if beforeWake != nil {
		beforeWake(s, gen)
	}
	n++
	p := s.turn(t, n)
	sbAfter := s.orch.LiveRemoteSandboxID(s.agentID)
	if sbAfter == "" || sbAfter == sbBefore {
		t.Fatalf("fallback must recreate the sandbox: before=%q after=%q", sbBefore, sbAfter)
	}
	// The untrusted sandbox was destroyed before the rehydrate.
	assertDestroyed(t, s, sbBefore)
	if p.home != 1 || p.ws != "step-1" || p.runs != setupBefore+1 {
		t.Fatalf("fallback turn: want fresh HOME, restored workspace and one more setup run, got %+v (setup before=%d)", p, setupBefore)
	}
	if got := s.setupCompleted(); got != setupBefore+1 {
		t.Fatalf("setup script runs on fallback = %d, want exactly one more than %d", got, setupBefore)
	}
	_, notices := s.out(n)
	s.mu.Lock()
	texts := append([]string(nil), s.noticeTexts[n]...)
	s.mu.Unlock()
	if notices != 1 || len(texts) != 1 || !strings.Contains(texts[0], "recreated") || !strings.Contains(texts[0], "("+wantReason+").") {
		t.Fatalf("fallback notice: count=%d texts=%q want reason %q", notices, texts, wantReason)
	}
	// Structured notice metadata must carry wake_path=rehydrate_fallback and fallback_reason.
	recNotices, nerr := s.ds.ListAgentNotices(s.agentID, 10)
	if nerr != nil || len(recNotices) == 0 {
		t.Fatalf("fallback recorded notices = %+v err=%v", recNotices, nerr)
	}
	if fn := recNotices[0]; fn.Tier != "cold" || fn.WakePath != orchestrator.WakePathRehydrateFallback || fn.FallbackReason != wantReason || !fn.SnapshotRestored || !fn.SetupRan {
		t.Fatalf("fallback notice metadata = %+v, want wake_path=%s fallback_reason=%q snapshot_restored=true setup_ran=true", fn, orchestrator.WakePathRehydrateFallback, wantReason)
	}
	if c := s.resumesFor(t, gen.GenerationID); c > 1 {
		t.Fatalf("generation %s resumed %d times", gen.GenerationID, c)
	}
	gens, _ := s.ds.ListSleepGenerations(env.ID)
	for _, g := range gens {
		if g.State == store.SleepGenerationActive {
			t.Fatalf("a generation is still active after fallback: %+v", gens)
		}
	}
	envAfter, _ := s.ds.GetAgentEnvironment(s.agentID)
	if envAfter.LastWakePath != orchestrator.WakePathRehydrateFallback || envAfter.SleepTier != "" {
		t.Fatalf("environment after fallback = %+v", envAfter)
	}
	var last map[string]any
	for _, w := range s.wakeEvents() {
		if w["filesystem_generation_id"] == gen.GenerationID {
			last = w
		}
	}
	if last == nil || last["wake_path"] != orchestrator.WakePathRehydrateFallback || last["fallback_reason"] != wantReason || last["setup_script"] != true {
		t.Fatalf("wake event for %s = %v (all: %v)", gen.GenerationID, last, s.wakeEvents())
	}
	return last
}

func assertDestroyed(t *testing.T, s *sleepStack, sandboxID string) {
	t.Helper()
	ev, err := s.prov.PollStatus(s.ctx, sandboxID)
	if err == nil && !(ev.State == sandboxdriver.StateStopped && ev.Detail == "sandbox destroyed") {
		t.Fatalf("faulted sandbox %q still exists after fallback: %+v", sandboxID, ev)
	}
}

func TestRemoteSleepFallbackStateLost(t *testing.T) {
	runFallbackCase(t, "fb-lost", "hot", "state_lost", orchestrator.FallbackStateLost, false, sleepStackCfg{}, nil)
}

func TestRemoteSleepFallbackStateCorrupt(t *testing.T) {
	runFallbackCase(t, "fb-corrupt", "cold", "state_corrupt", orchestrator.FallbackStateCorrupt, false, sleepStackCfg{}, nil)
}

func TestRemoteSleepFallbackStateUnclean(t *testing.T) {
	runFallbackCase(t, "fb-unclean", "hot", "state_unclean", orchestrator.FallbackStateUnclean, false, sleepStackCfg{}, nil)
}

func TestRemoteSleepFallbackStaleGeneration(t *testing.T) {
	runFallbackCase(t, "fb-stale", "hot", "stale_generation", orchestrator.FallbackGenerationMismatch, true, sleepStackCfg{}, nil)
}

func TestRemoteSleepFallbackResumeTimeout(t *testing.T) {
	runFallbackCase(t, "fb-timeout", "hot", "", orchestrator.FallbackTimeout, false, sleepStackCfg{
		resumeTimeout: 300 * time.Millisecond,
		driverArgs:    []string{"--sleep-resume-latency", "hot=2s"},
	}, nil)
}

// TestRemoteSleepFallbackRecordedTierNotAdvertised: a generation recorded at a
// tier Zone 1 no longer accepts (here: the record says cold while only hot is
// configured, as after a config narrowing across a daemon restart) is never
// resumed: no resume RPC, destroy, rehydrate with tier_not_advertised.
func TestRemoteSleepFallbackRecordedTierNotAdvertised(t *testing.T) {
	runFallbackCase(t, "fb-unadv", "hot", "", orchestrator.FallbackTierNotAdvertised, false, sleepStackCfg{}, func(s *sleepStack, gen store.SleepGeneration) {
		db, err := sql.Open("sqlite", "file:"+s.dbPath+"?_pragma=busy_timeout(5000)")
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if _, err := db.Exec(`UPDATE sleep_generations SET tier='cold' WHERE generation_id=?`, gen.GenerationID); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`UPDATE environments SET sleep_tier='cold' WHERE filesystem_generation_id=?`, gen.GenerationID); err != nil {
			t.Fatal(err)
		}
	})
}

// TestRemoteSleepHotWithoutClockResyncNeverTiered: a driver that advertises hot
// without clock_resync has hot dropped from its effective tiers. With sleep
// enabled there is then no fenced tier, so Zone 1 sends no suspend at all (not
// even a tier-less one) and takes today's destroy path; the next turn rehydrates.
func TestRemoteSleepHotWithoutClockResyncNeverTiered(t *testing.T) {
	s := newSleepStack(t, "no-clock", sleepStackCfg{tiers: []string{"hot"}, driverArgs: []string{"--sleep-no-clock-resync"}})
	s.turn(t, 1)
	sb1 := s.orch.LiveRemoteSandboxID(s.agentID)
	env := s.sleep(t)
	if env.SleepTier != "" || env.FilesystemGenerationID != "" || env.SleepSeq != 0 || env.SandboxID != "" {
		t.Fatalf("hot without clock_resync must take the destroy path: %+v", env)
	}
	if gens, _ := s.ds.ListSleepGenerations(env.ID); len(gens) != 0 {
		t.Fatalf("generation recorded without an effective tier: %+v", gens)
	}
	if n := len(s.requests(t, sandboxdriver.MethodSandboxSuspend)); n != 0 {
		t.Fatalf("suspend RPCs sent without an effective tier: %d", n)
	}
	assertDestroyed(t, s, sb1)
	p := s.turn(t, 2)
	if got := s.orch.LiveRemoteSandboxID(s.agentID); got == "" || got == sb1 {
		t.Fatalf("expected a recreated sandbox, got %q", got)
	}
	if p.home != 1 || p.ws != "step-1" || p.runs != 2 {
		t.Fatalf("rehydrated turn = %+v", p)
	}
	if wakes := s.wakeEvents(); len(wakes) != 0 {
		t.Fatalf("untiered wake emitted sleep wake events: %v", wakes)
	}
}

// TestRemoteSleepFallbackCrashMidSuspendRestart: the fake crashes mid-suspend
// (no generation minted). Zone 1 records nothing, never adopts what a restarted
// driver later reports, and the next wake rehydrates from the verified snapshot.
func TestRemoteSleepFallbackCrashMidSuspendRestart(t *testing.T) {
	root := t.TempDir()
	s := newSleepStack(t, "fb-crash", sleepStackCfg{tiers: []string{"hot"}, driverArgs: []string{"--root", root}})
	s.turn(t, 1)
	sb1 := s.orch.LiveRemoteSandboxID(s.agentID)
	s.inject(t, sb1, "crash_mid_suspend")
	s.adv(3 * time.Minute)
	_ = s.orch.ReconcileOnce(s.ctx) // suspend crashes the driver
	det, _ := s.ds.GetAgentDetail(s.agentID)
	if det.Environment == nil || det.Environment.SleepTier != "" || det.Environment.FilesystemGenerationID != "" {
		t.Fatalf("a generation was recorded although the suspend never completed: %+v", det.Environment)
	}
	if gens, _ := s.ds.ListSleepGenerations(det.Environment.ID); len(gens) != 0 {
		t.Fatalf("generations recorded for a crashed suspend: %+v", gens)
	}
	// Drive reaps and wakes until the turn completes against a restarted driver.
	waitForCondition(t, 120*time.Second, "reap after driver restart", func() bool {
		_ = s.prov.ProbeHealth(s.ctx) // respawns the crashed driver (state under --root)
		_, _ = s.orch.ProcessPendingRemoteReapsOnce(s.ctx)
		_ = s.orch.ReconcileOnce(s.ctx)
		d, err := s.ds.GetAgentDetail(s.agentID)
		return err == nil && d.Environment != nil && d.Environment.State != "reap_pending"
	})
	p := s.turn(t, 2)
	if got := s.orch.LiveRemoteSandboxID(s.agentID); got == "" || got == sb1 {
		t.Fatalf("crash mid-suspend must end in a recreated sandbox, got %q", got)
	}
	if p.home != 1 || p.ws != "step-1" || p.runs != 2 || s.setupCompleted() != 2 {
		t.Fatalf("crash fallback turn = %+v setup=%d", p, s.setupCompleted())
	}
	if _, n := s.out(2); n != 1 {
		t.Fatalf("crash fallback notices = %d, want 1", n)
	}
	for _, p := range s.requests(t, sandboxdriver.MethodSandboxResume) {
		t.Fatalf("a sandbox with no recorded generation was resumed: %s", p)
	}
}

// TestRemoteSleepInterruptedResumeNeverRetried proves fence rule G4 end to end:
// a wake whose resume RPC was sent but never answered (the caller gave up) leaves
// the generation consumed, and the next wake takes the fallback without a second
// resume RPC for it.
func TestRemoteSleepInterruptedResumeNeverRetried(t *testing.T) {
	s := runInterruptedResume(t, "interrupt", false)
	_ = s
}

// TestRemoteSleepInterruptedResumeMutantSkipConsumeFails is the mutation check:
// without the consume step the same scenario sends a second resume RPC.
func TestRemoteSleepInterruptedResumeMutantSkipConsumeFails(t *testing.T) {
	runInterruptedResume(t, "interrupt-mut", true)
}

func runInterruptedResume(t *testing.T, name string, mutant bool) *sleepStack {
	t.Helper()
	s := newSleepStack(t, name, sleepStackCfg{tiers: []string{"hot"}, resumeTimeout: 30 * time.Second, driverArgs: []string{"--sleep-resume-latency", "hot=1500ms"}})
	if mutant {
		s.orch.SetTestSleepMutantSkipConsume(true)
	}
	s.turn(t, 1)
	env := s.sleep(t)
	gen := s.activeGen(t, env.ID)
	det, _ := s.ds.GetAgentDetail(s.agentID)

	// First wake: the resume RPC is sent, then the caller gives up.
	ictx, cancel := context.WithTimeout(s.ctx, 300*time.Millisecond)
	_, err := s.orch.TestEnsureRemoteSandbox(ictx, det.Agent)
	cancel()
	if err == nil {
		t.Fatalf("interrupted wake unexpectedly succeeded")
	}
	waitForCondition(t, 10*time.Second, "first resume logged", func() bool { return s.resumesFor(t, gen.GenerationID) >= 1 })

	// Second wake, while the driver is still finishing the first resume.
	det, _ = s.ds.GetAgentDetail(s.agentID)
	_, _ = s.orch.TestEnsureRemoteSandbox(s.ctx, det.Agent)
	got := s.resumesFor(t, gen.GenerationID)
	if mutant {
		if got < 2 {
			t.Fatalf("mutation check did not bite: without the consume step the generation was resumed %d time(s), want a second resume", got)
		}
		return s
	}
	if got != 1 {
		t.Fatalf("consumed generation %s resumed %d times, want exactly 1", gen.GenerationID, got)
	}
	return s
}

// TestRemoteSleepStaleGenerationMutantSkipCompareFails is the mutation check for
// the generation comparison: with it skipped, the stale_generation fault would be
// accepted as a clean hot wake.
func TestRemoteSleepStaleGenerationMutantSkipCompareFails(t *testing.T) {
	s := newSleepStack(t, "stale-mut", sleepStackCfg{tiers: []string{"hot"}})
	s.orch.SetTestSleepMutantSkipGenerationCompare(true)
	s.turn(t, 1)
	s.sleep(t)
	s.turn(t, 2)
	sb := s.orch.LiveRemoteSandboxID(s.agentID)
	env := s.sleep(t)
	gen := s.activeGen(t, env.ID)
	s.inject(t, sb, "stale_generation")
	s.turn(t, 3)
	var path any
	for _, w := range s.wakeEvents() {
		if w["filesystem_generation_id"] == gen.GenerationID {
			path = w["wake_path"]
		}
	}
	if path != orchestrator.WakePathHot {
		t.Fatalf("mutation check did not bite: with the comparison skipped the stale wake took %v, want it (wrongly) accepted as %s", path, orchestrator.WakePathHot)
	}
}

func TestRemoteSleepHotLeaseHoldBlocksPTYOpen(t *testing.T) {
	s := newSleepStack(t, "hold", sleepStackCfg{tiers: []string{"hot"}})
	s.turn(t, 1)
	env := s.sleep(t)
	gen := s.activeGen(t, env.ID)
	key := gen.HoldSessionKey
	l, err := s.ds.GetSessionLease(key)
	if err != nil || l.Mode != "orchestrator" || l.HolderID != gen.HoldHolderID {
		t.Fatalf("hot hold lease = %+v err=%v", l, err)
	}
	// Any other writer on the session key is refused while the sandbox sleeps.
	if _, err := s.ds.AcquireSessionLease(key, "pty-open", "pty", time.Minute, s.clock()); !errors.Is(err, store.ErrLeaseHeld) {
		t.Fatalf("PTY open on a hot-sleeping session err = %v, want ErrLeaseHeld", err)
	}
	if _, err := s.ds.AcquireSessionLease(key, "second-wake", "headless", time.Minute, s.clock()); !errors.Is(err, store.ErrLeaseHeld) {
		t.Fatalf("second writer on a hot-sleeping session err = %v, want ErrLeaseHeld", err)
	}
	// The leader keeps renewing it: well past one lease TTL, still held.
	s.adv(5 * time.Minute)
	if err := s.orch.ReconcileOnce(s.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ds.AcquireSessionLease(key, "pty-open", "pty", time.Minute, s.clock()); !errors.Is(err, store.ErrLeaseHeld) {
		t.Fatalf("hold lapsed although the leader renews it: %v", err)
	}
	// The wake swaps it (new fence token) and the turn runs; afterwards a PTY
	// open is possible again, exactly as between turns today.
	s.turn(t, 2)
	if l2, err := s.ds.GetSessionLease(key); err == nil && l2.Mode == "orchestrator" {
		t.Fatalf("hold still present after wake: %+v", l2)
	}
}

// TestRemoteSleepHotHoldLostFailsClosed: if another writer took the session key
// while the sandbox slept (the hold lapsed), the wake fails closed: no resume
// RPC, destroy, rehydrate with the hold_lost reason.
func TestRemoteSleepHotHoldLostFailsClosed(t *testing.T) {
	runFallbackCase(t, "hold-lost", "hot", "", orchestrator.FallbackHoldLost, false, sleepStackCfg{}, func(s *sleepStack, gen store.SleepGeneration) {
		// No reconcile runs for longer than the hold TTL (a stalled leader), and
		// another writer takes the key meanwhile.
		// Renew only the leader lease (TTL 10m) while the sleep hold (TTL 4x
		// the leader TTL) lapses.
		for i := 0; i < 5; i++ {
			s.adv(9 * time.Minute)
			if ok, err := s.orch.Leader().TryAcquire(s.clock()); err != nil || !ok {
				t.Fatalf("renew leader: ok=%v err=%v", ok, err)
			}
		}
		l, err := s.ds.AcquireSessionLease(gen.HoldSessionKey, "pty-open", "pty", time.Minute, s.clock())
		if err != nil {
			t.Fatalf("steal lapsed hold: %v", err)
		}
		// The other writer finishes; the sleep hold is gone for good.
		if err := s.ds.ReleaseSessionLease(gen.HoldSessionKey, l.HolderID, l.FenceToken); err != nil {
			t.Fatal(err)
		}
	})
}

// TestRemoteSleepTiersEmptyIsToday is P4-I1: with [sandbox.sleep].tiers empty,
// even against a driver that advertises hot and cold, idle sleep and wake send
// exactly today's tier-less requests, write no sleep column, and keep today's
// notice and setup behaviour.
func TestRemoteSleepTiersEmptyIsToday(t *testing.T) {
	s := newSleepStack(t, "tiers-empty", sleepStackCfg{})
	s.turn(t, 1)
	sb1 := s.orch.LiveRemoteSandboxID(s.agentID)
	env := s.sleep(t)
	if env.State != "suspended" {
		t.Fatalf("tier-less suspend expected (driver supports suspend_resume): %+v", env)
	}
	p2 := s.turn(t, 2)
	if got := s.orch.LiveRemoteSandboxID(s.agentID); got != sb1 {
		t.Fatalf("tier-less resume must keep sandbox %q, got %q", sb1, got)
	}
	_ = p2
	want := `{"sandbox_id":"` + sb1 + `"}`
	for _, m := range []string{sandboxdriver.MethodSandboxSuspend, sandboxdriver.MethodSandboxResume} {
		reqs := s.requests(t, m)
		if len(reqs) != 1 || string(reqs[0]) != want {
			t.Fatalf("%s requests = %s, want exactly [%s]", m, reqs, want)
		}
	}
	envAfter, _ := s.ds.GetAgentEnvironment(s.agentID)
	if envAfter.SleepTier != "" || envAfter.FilesystemGenerationID != "" || envAfter.SuspendedSnapshotID != "" || envAfter.SuspendedAt != "" ||
		envAfter.TierEnteredAt != "" || envAfter.HeldMemoryBytes != 0 || envAfter.HeldDiskBytes != 0 || envAfter.PlacementKey != "" ||
		envAfter.SleepSeq != 0 || envAfter.LastWakePath != "" || envAfter.DemotionReason != "" {
		t.Fatalf("sleep columns written with tiers disabled: %+v", envAfter)
	}
	if gens, _ := s.ds.ListSleepGenerations(env.ID); len(gens) != 0 {
		t.Fatalf("generations recorded with tiers disabled: %+v", gens)
	}
	if len(s.wakeEvents()) != 0 || len(s.eventsOfType(orchestrator.EventTypeRemoteSleepSuspend)) != 0 {
		t.Fatalf("sleep-tier events emitted with tiers disabled")
	}
}

// --- r2: the untrusted-record marker, state mismatch, and unrecorded suspends ---

var errInjectedCrash = errors.New("injected crash point")

// crashOnce returns a hook that fails the first call only.
func crashOnce() func(string) error {
	var fired atomic.Bool
	return func(string) error {
		if fired.CompareAndSwap(false, true) {
			return errInjectedCrash
		}
		return nil
	}
}

// assertRehydrated checks the turn ran on a recreated sandbox restored from the
// verified snapshot, with the old sandbox destroyed and the record cleared.
func assertRehydrated(t *testing.T, s *sleepStack, sbBefore string, p probeOut, setupBefore int) {
	t.Helper()
	sbAfter := s.orch.LiveRemoteSandboxID(s.agentID)
	if sbAfter == "" || sbAfter == sbBefore {
		t.Fatalf("untrusted sandbox %q was adopted (live=%q)", sbBefore, sbAfter)
	}
	assertDestroyed(t, s, sbBefore)
	if p.home != 1 || p.ws != "step-1" || p.runs != setupBefore+1 {
		t.Fatalf("want fresh HOME, restored workspace, one more setup run: %+v (setup before=%d)", p, setupBefore)
	}
	envAfter, _ := s.ds.GetAgentEnvironment(s.agentID)
	if envAfter.SleepTier != "" || envAfter.FilesystemGenerationID != "" {
		t.Fatalf("sleep record not cleared after the destroy: %+v", envAfter)
	}
}

func wakeReasons(s *sleepStack) []any {
	var out []any
	for _, w := range s.wakeEvents() {
		out = append(out, w["fallback_reason"])
	}
	return out
}

// runCrashBeforeDestroy: a stale_generation wake is refused, and the daemon
// "crashes" between the fallback decision and the destroy. The sandbox is running
// (the driver resumed it before answering the wrong generation). The next turn
// must destroy and rehydrate, never adopt it. With the clearOnFallback mutant
// (record cleared before the destroy) the next turn adopts it.
func runCrashBeforeDestroy(t *testing.T, name string, mutant bool) {
	s := newSleepStack(t, name, sleepStackCfg{tiers: []string{"hot"}})
	if mutant {
		s.orch.SetTestSleepMutantClearOnFallback(true)
	}
	s.turn(t, 1)
	sbBefore := s.orch.LiveRemoteSandboxID(s.agentID)
	setupBefore := s.setupCompleted()
	env := s.sleep(t)
	gen := s.activeGen(t, env.ID)
	s.inject(t, sbBefore, "stale_generation")
	s.orch.SetTestSleepFallbackBeforeDestroyHook(crashOnce())
	det, _ := s.ds.GetAgentDetail(s.agentID)
	if _, err := s.orch.TestEnsureRemoteSandbox(s.ctx, det.Agent); !errors.Is(err, errInjectedCrash) {
		t.Fatalf("wake err = %v, want the injected crash", err)
	}
	if ev, err := s.prov.PollStatus(s.ctx, sbBefore); err != nil || ev.State != sandboxdriver.StateRunning {
		t.Fatalf("precondition: refused sandbox should be running after the stale resume: %+v err=%v", ev, err)
	}
	if !mutant {
		mid, _ := s.ds.GetAgentEnvironment(s.agentID)
		if mid.SleepTier != "hot" || mid.FilesystemGenerationID != gen.GenerationID {
			t.Fatalf("the untrusted marker was dropped before the destroy: %+v", mid)
		}
		if l, err := s.ds.GetSessionLease(gen.HoldSessionKey); err != nil || l.HolderID == "" {
			t.Fatalf("the session hold was released before the destroy: %+v err=%v", l, err)
		}
		if _, err := s.ds.AcquireSessionLease(gen.HoldSessionKey, "pty-open", "pty", time.Minute, s.clock()); !errors.Is(err, store.ErrLeaseHeld) {
			t.Fatalf("PTY open on the refused, undestroyed sandbox err = %v, want ErrLeaseHeld", err)
		}
	}
	p := s.turn(t, 2)
	if mutant {
		if got := s.orch.LiveRemoteSandboxID(s.agentID); got != sbBefore {
			t.Fatalf("mutation check did not bite: with the record cleared before the destroy the refused sandbox should have been adopted, live=%q", got)
		}
		return
	}
	assertRehydrated(t, s, sbBefore, p, setupBefore)
	if c := s.resumesFor(t, gen.GenerationID); c != 1 {
		t.Fatalf("generation %s resumed %d times", gen.GenerationID, c)
	}
}

func TestRemoteSleepFallbackCrashBeforeDestroyNeverAdopts(t *testing.T) {
	runCrashBeforeDestroy(t, "crash-destroy", false)
}

func TestRemoteSleepFallbackCrashBeforeDestroyMutantClearFirstAdopts(t *testing.T) {
	runCrashBeforeDestroy(t, "crash-destroy-mut", true)
}

// TestRemoteSleepFallbackRewindEarlyReturnNeverAdopts: rewind refuses a
// stale_generation wake, then returns early on a transient snapshot verification
// error before destroying. The next turn must destroy and rehydrate.
func TestRemoteSleepFallbackRewindEarlyReturnNeverAdopts(t *testing.T) {
	s := newSleepStack(t, "rewind-early", sleepStackCfg{tiers: []string{"hot"}})
	s.turn(t, 1)
	s.turn(t, 2)
	sbBefore := s.orch.LiveRemoteSandboxID(s.agentID)
	setupBefore := s.setupCompleted()
	env := s.sleep(t)
	gen := s.activeGen(t, env.ID)
	s.inject(t, sbBefore, "stale_generation")
	var verifyCalls atomic.Int32
	s.orch.SetTestVerifyCurrentSnapHook(func(context.Context, string, string) error {
		verifyCalls.Add(1)
		return errors.New("injected transient verify error")
	})
	_, err := s.orch.RewindAgent(s.ctx, orchestrator.RewindRequest{AgentID: s.agentID, Target: "turn:1", Mode: orchestrator.RewindModeCode})
	if err == nil || verifyCalls.Load() == 0 {
		t.Fatalf("rewind err = %v verify calls = %d; want the early return on the injected verify error", err, verifyCalls.Load())
	}
	s.orch.SetTestVerifyCurrentSnapHook(nil)
	mid, _ := s.ds.GetAgentEnvironment(s.agentID)
	if mid.SleepTier != "hot" || mid.FilesystemGenerationID != gen.GenerationID {
		t.Fatalf("rewind early return dropped the untrusted marker: %+v", mid)
	}
	p := s.turn(t, 3)
	if p.home != 1 {
		t.Fatalf("refused sandbox adopted after the rewind early return: %+v", p)
	}
	sbAfter := s.orch.LiveRemoteSandboxID(s.agentID)
	if sbAfter == "" || sbAfter == sbBefore {
		t.Fatalf("untrusted sandbox %q was adopted (live=%q)", sbBefore, sbAfter)
	}
	assertDestroyed(t, s, sbBefore)
	if p.runs != setupBefore+1 {
		t.Fatalf("setup runs = %d, want %d", p.runs, setupBefore+1)
	}
	if c := s.resumesFor(t, gen.GenerationID); c != 1 {
		t.Fatalf("generation %s resumed %d times", gen.GenerationID, c)
	}
}

// runRecordedButRunning: a clean hot resume whose wake record is never written
// (crash after the resume RPC, before FinishSleepWakeFenced) leaves a running
// sandbox with a sleep record. The next turn must destroy it (unexpected_state).
// With sleepRecordStateMismatch a no-op, the next turn adopts it.
func runRecordedButRunning(t *testing.T, name string, mutant bool) {
	s := newSleepStack(t, name, sleepStackCfg{tiers: []string{"hot"}})
	if mutant {
		s.orch.SetTestSleepMutantSkipStateMismatch(true)
	}
	s.turn(t, 1)
	sbBefore := s.orch.LiveRemoteSandboxID(s.agentID)
	setupBefore := s.setupCompleted()
	s.sleep(t)
	s.orch.SetTestSleepBeforeFinishWakeHook(crashOnce())
	det, _ := s.ds.GetAgentDetail(s.agentID)
	if _, err := s.orch.TestEnsureRemoteSandbox(s.ctx, det.Agent); !errors.Is(err, errInjectedCrash) {
		t.Fatalf("wake err = %v, want the injected crash", err)
	}
	if ev, err := s.prov.PollStatus(s.ctx, sbBefore); err != nil || ev.State != sandboxdriver.StateRunning {
		t.Fatalf("precondition: resumed sandbox should be running: %+v err=%v", ev, err)
	}
	if mutant {
		det, _ = s.ds.GetAgentDetail(s.agentID)
		got, err := s.orch.TestEnsureRemoteSandbox(s.ctx, det.Agent)
		if err != nil || got != sbBefore {
			t.Fatalf("mutation check did not bite: with the state-mismatch check skipped the running sandbox should have been adopted, got %q err=%v", got, err)
		}
		return
	}
	p := s.turn(t, 2)
	assertRehydrated(t, s, sbBefore, p, setupBefore)
	found := false
	for _, r := range wakeReasons(s) {
		found = found || r == orchestrator.FallbackUnexpectedState
	}
	if !found {
		t.Fatalf("wake reasons = %v, want %s", wakeReasons(s), orchestrator.FallbackUnexpectedState)
	}
}

func TestRemoteSleepRecordedButRunningNeverAdopted(t *testing.T) {
	runRecordedButRunning(t, "rec-running", false)
}

func TestRemoteSleepRecordedButRunningMutantSkipMismatchAdopts(t *testing.T) {
	runRecordedButRunning(t, "rec-running-mut", true)
}

// runRecordedButNotFound: the driver restarts without its state while a hot
// sandbox sleeps, so sandbox.status answers not found. The next turn must take
// the fallback with reason state_lost. With sleepRecordStateMismatch a no-op the
// reason is lost (no state_lost wake is recorded).
func runRecordedButNotFound(t *testing.T, name string, mutant bool) {
	s := newSleepStack(t, name, sleepStackCfg{tiers: []string{"hot"}})
	if mutant {
		s.orch.SetTestSleepMutantSkipStateMismatch(true)
	}
	s.turn(t, 1)
	sbBefore := s.orch.LiveRemoteSandboxID(s.agentID)
	setupBefore := s.setupCompleted()
	s.sleep(t)
	// Kill this test's fake driver (matched by its unique request-log path) and
	// let the provider respawn it empty.
	if out, err := exec.Command("pkill", "-KILL", "-f", s.reqLog).CombinedOutput(); err != nil {
		t.Fatalf("kill fake driver: %v %s", err, out)
	}
	waitForCondition(t, 60*time.Second, "driver respawned", func() bool {
		if s.prov.ProbeHealth(s.ctx) != nil {
			return false
		}
		_, err := s.prov.PollStatus(s.ctx, sbBefore)
		return err != nil && errors.Is(err, sandboxdriver.ErrNotFound)
	})
	p := s.turn(t, 2)
	lost := false
	for _, r := range wakeReasons(s) {
		lost = lost || r == orchestrator.FallbackStateLost
	}
	if mutant {
		if lost {
			t.Fatalf("mutation check did not bite: with the state-mismatch check skipped no state_lost wake should be recorded")
		}
		return
	}
	if !lost {
		t.Fatalf("wake reasons = %v, want %s", wakeReasons(s), orchestrator.FallbackStateLost)
	}
	sbAfter := s.orch.LiveRemoteSandboxID(s.agentID)
	if sbAfter == "" || sbAfter == sbBefore || p.home != 1 || p.ws != "step-1" || p.runs != setupBefore+1 {
		t.Fatalf("state_lost turn: live=%q probe=%+v setup before=%d", sbAfter, p, setupBefore)
	}
	_, texts := s.out(2)
	s.mu.Lock()
	nt := append([]string(nil), s.noticeTexts[2]...)
	s.mu.Unlock()
	if texts != 1 || len(nt) != 1 || !strings.Contains(nt[0], "("+orchestrator.FallbackStateLost+").") {
		t.Fatalf("state_lost notice = %d %q", texts, nt)
	}
}

func TestRemoteSleepRecordedButNotFoundIsStateLost(t *testing.T) {
	runRecordedButNotFound(t, "rec-notfound", false)
}

func TestRemoteSleepRecordedButNotFoundMutantSkipMismatchLosesReason(t *testing.T) {
	runRecordedButNotFound(t, "rec-notfound-mut", true)
}

// TestRemoteSleepSuspendedWithoutRecordFallsBack: with sleep enabled, a suspended
// sandbox that has no sleep record (a crash between sandbox.suspend and the fenced
// record write; here a driver without tiers whose status carries no tier or
// generation) is never resumed: unrecorded_generation fallback, zero resume RPCs.
func TestRemoteSleepSuspendedWithoutRecordFallsBack(t *testing.T) {
	s := newSleepStack(t, "unrec", sleepStackCfg{tiers: []string{"hot"}, driverTiers: "none"})
	s.turn(t, 1)
	sbBefore := s.orch.LiveRemoteSandboxID(s.agentID)
	setupBefore := s.setupCompleted()
	if err := s.prov.SuspendSandbox(s.ctx, sbBefore); err != nil {
		t.Fatalf("out-of-band suspend: %v", err)
	}
	ev, err := s.prov.PollStatus(s.ctx, sbBefore)
	if err != nil || ev.State != sandboxdriver.StateSuspended || ev.SleepTier != "" || ev.FilesystemGenerationID != "" {
		t.Fatalf("precondition: suspended with no tier or generation in status: %+v err=%v", ev, err)
	}
	p := s.turn(t, 2)
	if n := len(s.requests(t, sandboxdriver.MethodSandboxResume)); n != 0 {
		t.Fatalf("an unrecorded suspended sandbox was resumed (%d resume RPCs)", n)
	}
	sbAfter := s.orch.LiveRemoteSandboxID(s.agentID)
	if sbAfter == "" || sbAfter == sbBefore {
		t.Fatalf("unrecorded suspended sandbox %q was adopted (live=%q)", sbBefore, sbAfter)
	}
	assertDestroyed(t, s, sbBefore)
	if p.home != 1 || p.ws != "step-1" || p.runs != setupBefore+1 {
		t.Fatalf("rehydrated turn = %+v (setup before=%d)", p, setupBefore)
	}
	found := false
	for _, r := range wakeReasons(s) {
		found = found || r == orchestrator.FallbackUnrecordedGeneration
	}
	if !found {
		t.Fatalf("wake reasons = %v, want %s", wakeReasons(s), orchestrator.FallbackUnrecordedGeneration)
	}
}

// --- r3: rewind post-destroy clear (n1) and untrusted-marker snapshot guards (B2) ---

// TestRemoteSleepFallbackRewindClearsMarker (n1): after a rewind refuses a
// stale_generation wake and destroys the untrusted sandbox cleanly, the
// post-destroy clear MUST drop the untrusted sleep marker and release its
// session-lease hold immediately (before any subsequent turn).
func TestRemoteSleepFallbackRewindClearsMarker(t *testing.T) {
	s := newSleepStack(t, "rewind-clear", sleepStackCfg{tiers: []string{"hot"}})
	s.turn(t, 1)
	s.turn(t, 2)
	sbBefore := s.orch.LiveRemoteSandboxID(s.agentID)
	env := s.sleep(t)
	gen := s.activeGen(t, env.ID)
	s.inject(t, sbBefore, "stale_generation")

	if _, err := s.orch.RewindAgent(s.ctx, orchestrator.RewindRequest{
		AgentID: s.agentID, Target: "turn:1", Mode: orchestrator.RewindModeCode,
	}); err != nil {
		t.Fatalf("RewindAgent: %v", err)
	}
	assertDestroyed(t, s, sbBefore)

	after, err := s.ds.GetAgentEnvironment(s.agentID)
	if err != nil {
		t.Fatalf("GetAgentEnvironment: %v", err)
	}
	if after.SandboxID != "" || after.State != "sleeping" {
		t.Fatalf("binding not cleared after rewind fallback: %+v", after)
	}
	if after.SleepTier != "" || after.FilesystemGenerationID != "" {
		t.Fatalf("untrusted sleep marker survived successful rewind fallback: %+v", after)
	}
	if after.LastWakePath != orchestrator.WakePathRehydrateFallback {
		t.Fatalf("last_wake_path after rewind fallback = %q, want %q", after.LastWakePath, orchestrator.WakePathRehydrateFallback)
	}
	// The hot hold must be released once the untrusted sandbox is destroyed.
	l, lerr := s.ds.AcquireSessionLease(gen.HoldSessionKey, "pty-after-rewind", "pty", time.Minute, s.clock())
	if lerr != nil {
		t.Fatalf("session hold not released after rewind fallback destroy: %v", lerr)
	}
	_ = s.ds.ReleaseSessionLease(gen.HoldSessionKey, l.HolderID, l.FenceToken)

	// Next turn rehydrates cleanly from turn 1's snapshot.
	p := s.turn(t, 3)
	if p.home != 1 || p.ws != "step-1" {
		t.Fatalf("turn after rewind fallback = %+v, want fresh HOME and step-1 workspace", p)
	}
}

type modeBSleepStack struct {
	ctx       context.Context
	tmp       string
	repo      string
	faultDir  string
	ds        *store.DaemonStore
	prov      *remote.Provider
	bs        *workspace.GitBundleStore
	orch      *orchestrator.Orchestrator
	clock     func() time.Time
	adv       func(time.Duration)
	agentID   string
	makeOrch  func() *orchestrator.Orchestrator
	snapCalls *atomic.Int32
}

func newModeBSleepStack(t *testing.T, name string, extraDriverArgs ...string) *modeBSleepStack {
	t.Helper()
	orchestrator.ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Second)
	t.Cleanup(cancel)

	driverBin := buildFakeDriverBin(t)
	fakeClaude := writeFakeClaudeBinary(t)
	tmp := t.TempDir()
	faultDir := t.TempDir()
	repo := initTestGitRepo(t)

	var clockMu sync.Mutex
	cur := time.Now().UTC()
	clock := func() time.Time { clockMu.Lock(); defer clockMu.Unlock(); return cur }
	adv := func(d time.Duration) { clockMu.Lock(); cur = cur.Add(d); clockMu.Unlock() }

	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	driverArgs := []string{
		"--isolation", "I3,I4",
		"--attestation-source", "driver_probe",
		"--egress-profiles", "anthropic-model=pol-anthropic;npm-only=pol-npm",
		"--gateway-ca-path", "/etc/ssl/certs/yoke-test-gateway-ca.pem",
		"--sleep-tiers", "hot,cold",
		"--sleep-memory-bytes", "8388608",
		"--sleep-placement-keys", "2",
		"--sleep-fault-dir", faultDir,
	}
	driverArgs = append(driverArgs, extraDriverArgs...)
	prov, err := remote.NewProvider(remote.Config{
		Name: "cloud", DriverBin: driverBin, DriverArgs: driverArgs,
		MinIsolation: "I3", DisableKeepalive: true, PollInterval: 200 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("remote.NewProvider: %v", err)
	}
	t.Cleanup(func() { _ = prov.Close() })

	bs := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ShadowRootDir:   filepath.Join(tmp, "shadow"),
		PrivateStoreDir: filepath.Join(tmp, "private"),
		FenceValidator:  &workspace.StoreFenceValidator{Store: ds, Now: clock},
		Now:             clock,
	})
	bs.SetPersistSnapshots(true)
	t.Cleanup(func() { _ = bs.Close(context.Background()) })

	specIdx := initCommittedSpecIndex(t, map[string]string{"remote-cc.toml": remoteModeBCCSpec}, nil)
	snapCalls := &atomic.Int32{}
	makeOrch := func() *orchestrator.Orchestrator {
		ccAdp, cerr := claudecode.New(claudecode.Config{
			Binary: fakeClaude, Store: ds,
			InterruptEscalateAfter: 300 * time.Millisecond, SleepTimeout: 2 * time.Second,
		})
		if cerr != nil {
			t.Fatalf("claudecode.New: %v", cerr)
		}
		o, oerr := orchestrator.New(orchestrator.Config{
			Store:               ds,
			Driver:              orchestrator.NewLocalPlacementDriver(ds, tmp, ccAdp),
			BundleStore:         bs,
			SpecIndex:           specIdx,
			DefaultRemoteDriver: "cloud",
			RemoteIdleTimeout:   2 * time.Minute,
			MemoryRootDir:       filepath.Join(tmp, "mem"),
			Leader:              orchestrator.LeaderConfig{LeaseTTL: 10 * time.Minute, Now: clock},
			RemoteDrivers: []orchestrator.RemoteDriverConfig{{
				Name: "cloud", Provider: prov, MinIsolation: "I3", RemoteClaudeBinary: fakeClaude,
			}},
			SleepTiers:         []string{"hot"},
			SleepResumeTimeout: 20 * time.Second,
			RemoteSnapshotHook: func(context.Context, string, string) error {
				snapCalls.Add(1)
				return nil
			},
			Now: clock,
		})
		if oerr != nil {
			t.Fatalf("orchestrator.New: %v", oerr)
		}
		return o
	}

	orch := makeOrch()
	t.Cleanup(func() { orch.Stop() })
	if ok, err := orch.Leader().TryAcquire(clock()); err != nil || !ok {
		t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
	}
	return &modeBSleepStack{
		ctx: ctx, tmp: tmp, repo: repo, faultDir: faultDir,
		ds: ds, prov: prov, bs: bs, orch: orch,
		clock: clock, adv: adv, agentID: "agt_" + name, makeOrch: makeOrch,
		snapCalls: snapCalls,
	}
}

func (m *modeBSleepStack) spawnAndTurn1(t *testing.T) (string, store.Environment, store.SleepGeneration) {
	t.Helper()
	if _, err := m.orch.SpawnManagedAgent(m.ctx, orchestrator.SpawnRequest{
		ID: m.agentID, Name: m.agentID, SpecRef: "remote-cc", Harness: "claude-code",
		DriverName: "cloud", EgressProfile: "anthropic-model", WorkDir: m.repo,
		Prompt: "WRITE:a.txt:from-turn-1",
	}); err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	if err := m.orch.ReconcileOnce(m.ctx); err != nil {
		t.Fatalf("ReconcileOnce(turn1): %v", err)
	}
	waitForCondition(t, 120*time.Second, "Mode B turn 1 completed", func() bool {
		det, err := m.ds.GetAgentDetail(m.agentID)
		return err == nil && det.Agent.State == store.AgentStateIdleWarm &&
			det.Environment != nil && det.Environment.LastSnapshotID != ""
	})
	sb1 := m.orch.LiveRemoteSandboxID(m.agentID)
	if sb1 == "" {
		t.Fatalf("no live sandbox after turn 1")
	}

	m.adv(3 * time.Minute)
	if err := m.orch.ReconcileOnce(m.ctx); err != nil {
		t.Fatalf("ReconcileOnce(sleep): %v", err)
	}
	det, err := m.ds.GetAgentDetail(m.agentID)
	if err != nil || det.Agent.State != store.AgentStateSleeping || det.Environment == nil || det.Environment.State != "suspended" {
		t.Fatalf("Mode B agent not suspended after idle sleep: state=%v env=%+v err=%v", det.Agent.State, det.Environment, err)
	}
	gen, err := m.ds.ActiveSleepGeneration(det.Environment.ID)
	if err != nil {
		t.Fatalf("ActiveSleepGeneration: %v", err)
	}
	return sb1, *det.Environment, gen
}

func (m *modeBSleepStack) injectFault(t *testing.T, sandboxID, kind string) {
	t.Helper()
	b, _ := json.Marshal(map[string]string{"kind": kind})
	if err := os.WriteFile(filepath.Join(m.faultDir, sandboxID+".json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (m *modeBSleepStack) writePoison(t *testing.T, sandboxID, remoteRef string) {
	t.Helper()
	ex, err := m.prov.Executor(sandboxID)
	detached := false
	if err != nil {
		if _, aerr := m.prov.AttachSandbox(m.ctx, sandboxID, remoteRef); aerr != nil {
			t.Fatalf("AttachSandbox(%s): %v", sandboxID, aerr)
		}
		detached = true
		ex, err = m.prov.Executor(sandboxID)
		if err != nil {
			t.Fatalf("Executor(%s): %v", sandboxID, err)
		}
	}
	if _, err := ex.Write(m.ctx, executor.WriteReq{Path: "poison.txt", Data: []byte("untrusted-sandbox-data\n")}); err != nil {
		t.Fatalf("Write(poison.txt): %v", err)
	}
	if detached {
		m.prov.DetachSandbox(sandboxID)
	}
}

func assertSnapshotCleanAndDestroyed(t *testing.T, ctx context.Context, ds *store.DaemonStore, bs *workspace.GitBundleStore, prov *remote.Provider, agentID, sbID, wantSnapID string, gen store.SleepGeneration, now time.Time) {
	t.Helper()
	envAfter, err := ds.GetAgentEnvironment(agentID)
	if err != nil {
		t.Fatalf("GetAgentEnvironment: %v", err)
	}
	if envAfter.LastSnapshotID != wantSnapID {
		t.Fatalf("B2 VIOLATION: untrusted sandbox was snapshotted! LastSnapshotID changed %q -> %q", wantSnapID, envAfter.LastSnapshotID)
	}
	ev, err := prov.PollStatus(ctx, sbID)
	if err == nil && !(ev.State == sandboxdriver.StateStopped && ev.Detail == "sandbox destroyed") {
		t.Fatalf("untrusted sandbox %q was not destroyed: %+v", sbID, ev)
	}
	if envAfter.SandboxID != "" || envAfter.State != "sleeping" {
		t.Fatalf("binding not cleared after untrusted destroy: %+v", envAfter)
	}
	if envAfter.SleepTier != "" || envAfter.FilesystemGenerationID != "" {
		t.Fatalf("untrusted sleep marker not cleared after destroy: %+v", envAfter)
	}
	diff, err := bs.Diff(ctx, workspace.DiffReq{WorkspaceID: envAfter.WorkspaceID, CandidateSnapshotID: envAfter.LastSnapshotID})
	if err != nil {
		t.Fatalf("bs.Diff: %v", err)
	}
	hasA, hasPoison := false, false
	for _, ch := range diff.Changes {
		if ch.Path == "a.txt" {
			hasA = true
		}
		if ch.Path == "poison.txt" {
			hasPoison = true
		}
	}
	if !hasA || hasPoison {
		t.Fatalf("snapshot %s diff unexpected (hasA=%v hasPoison=%v): %+v", envAfter.LastSnapshotID, hasA, hasPoison, diff.Changes)
	}
	l, lerr := ds.AcquireSessionLease(gen.HoldSessionKey, "pty-after-b2", "pty", time.Minute, now)
	if lerr != nil {
		t.Fatalf("session hold not released after untrusted destroy: %v", lerr)
	}
	_ = ds.ReleaseSessionLease(gen.HoldSessionKey, l.HolderID, l.FenceToken)
}

func runModeBTurn2CleanCheck(t *testing.T, ctx context.Context, orch *orchestrator.Orchestrator, ds *store.DaemonStore, prov *remote.Provider, agentID, oldSbID string) {
	t.Helper()
	if _, err := orch.Wake(ctx, orchestrator.WakeRequest{AgentID: agentID, Body: "WRITE:b.txt:from-turn-2"}); err != nil {
		t.Fatalf("Wake(turn 2): %v", err)
	}
	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(turn 2): %v", err)
	}
	waitForCondition(t, 120*time.Second, "Mode B turn 2 completed", func() bool {
		ts, err := ds.ListTasks(store.TaskFilter{AgentID: agentID, Limit: 10})
		if err != nil || len(ts) < 2 {
			return false
		}
		det, derr := ds.GetAgentDetail(agentID)
		return derr == nil && det.Agent.State == store.AgentStateIdleWarm && ts[0].Status == store.TaskStatusCompleted
	})
	sb2 := orch.LiveRemoteSandboxID(agentID)
	if sb2 == "" || sb2 == oldSbID {
		t.Fatalf("turn 2 did not rehydrate into a fresh sandbox: old=%q new=%q", oldSbID, sb2)
	}
	ex2, err := prov.Executor(sb2)
	if err != nil {
		t.Fatalf("Executor(%s): %v", sb2, err)
	}
	if _, err := ex2.Read(ctx, executor.ReadReq{Path: "a.txt"}); err != nil {
		t.Fatalf("expected pre-suspend a.txt in rehydrated sandbox: %v", err)
	}
	if got, err := ex2.Read(ctx, executor.ReadReq{Path: "poison.txt"}); err == nil {
		t.Fatalf("B2 VIOLATION: untrusted poison.txt leaked into rehydrated sandbox: %q", string(got.Data))
	}
}

// TestRemoteSleepUntrustedReapPendingNeverSnapshots (B2a): fallback destroy fails
// so the running refused Mode B sandbox enters reap_pending carrying the untrusted
// sleep marker. ProcessPendingRemoteReapsOnce MUST destroy it without snapshotting
// (leaving LastSnapshotID unchanged and never capturing poison.txt).
func TestRemoteSleepUntrustedReapPendingNeverSnapshots(t *testing.T) {
	m := newModeBSleepStack(t, "b2-reap", "--fault-destroy-count", "1")
	sb1, envSleep, gen := m.spawnAndTurn1(t)
	preSuspendSnapID := envSleep.LastSnapshotID

	m.injectFault(t, sb1, "stale_generation")
	det, _ := m.ds.GetAgentDetail(m.agentID)
	if _, err := m.orch.TestEnsureRemoteSandbox(m.ctx, det.Agent); !errors.Is(err, orchestrator.ErrRemoteReapPending) {
		t.Fatalf("fallback with failing destroy err = %v, want ErrRemoteReapPending", err)
	}
	envMid, _ := m.ds.GetAgentEnvironment(m.agentID)
	if envMid.State != "reap_pending" || envMid.SandboxID != sb1 || envMid.SleepTier != "hot" || envMid.FilesystemGenerationID != gen.GenerationID {
		t.Fatalf("precondition reap_pending with untrusted marker not met: %+v", envMid)
	}
	if _, err := m.ds.ActiveSleepGeneration(envMid.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("precondition: active generation should be absent after fallback, err=%v", err)
	}
	if ev, err := m.prov.PollStatus(m.ctx, sb1); err != nil || ev.State != sandboxdriver.StateRunning {
		t.Fatalf("precondition: refused sandbox must be running, got %+v err=%v", ev, err)
	}
	m.writePoison(t, sb1, envMid.RemoteRef)
	snapCallsBefore := m.snapCalls.Load()

	reaped, err := m.orch.ProcessPendingRemoteReapsOnce(m.ctx)
	if err != nil || reaped != 1 {
		t.Fatalf("ProcessPendingRemoteReapsOnce = (%d, %v), want (1, nil)", reaped, err)
	}
	if got := m.snapCalls.Load(); got != snapCallsBefore {
		t.Fatalf("B2 VIOLATION: reap attempted %d snapshot(s) on untrusted sandbox", got-snapCallsBefore)
	}
	assertSnapshotCleanAndDestroyed(t, m.ctx, m.ds, m.bs, m.prov, m.agentID, sb1, preSuspendSnapID, gen, m.clock())
	runModeBTurn2CleanCheck(t, m.ctx, m.orch, m.ds, m.prov, m.agentID, sb1)
}

// TestRemoteSleepUntrustedPendingSnapshotReapNeverSnapshots (B2a, non-Mode-B):
// even when snapshot_pending is set (so decideDisposition itself returns
// dispositionSnapshotThenDestroy), ProcessPendingRemoteReapsOnce MUST force a
// plain destroy when the untrusted sleep marker is present.
func TestRemoteSleepUntrustedPendingSnapshotReapNeverSnapshots(t *testing.T) {
	s := newSleepStack(t, "b2-pending-reap", sleepStackCfg{
		tiers:      []string{"hot"},
		driverArgs: []string{"--fault-destroy-count", "1"},
	})
	s.turn(t, 1)
	sb1 := s.orch.LiveRemoteSandboxID(s.agentID)
	envSleep := s.sleep(t)
	preSuspendSnapID := envSleep.LastSnapshotID
	gen := s.activeGen(t, envSleep.ID)

	s.inject(t, sb1, "stale_generation")
	det, _ := s.ds.GetAgentDetail(s.agentID)
	if _, err := s.orch.TestEnsureRemoteSandbox(s.ctx, det.Agent); !errors.Is(err, orchestrator.ErrRemoteReapPending) {
		t.Fatalf("fallback with failing destroy err = %v, want ErrRemoteReapPending", err)
	}
	// Mark snapshot_pending=true so decideDisposition returns dispositionSnapshotThenDestroy.
	fence, ok := s.orch.Leader().Fence()
	if !ok {
		t.Fatalf("no leader fence")
	}
	if err := s.ds.SetEnvironmentSnapshotPendingFenced(fence, envSleep.ID, true, s.clock()); err != nil {
		t.Fatalf("SetEnvironmentSnapshotPendingFenced: %v", err)
	}
	if _, err := s.prov.AttachSandbox(s.ctx, sb1, envSleep.RemoteRef); err != nil {
		t.Fatalf("AttachSandbox(%s): %v", sb1, err)
	}
	ex, err := s.prov.Executor(sb1)
	if err != nil {
		t.Fatalf("Executor(%s): %v", sb1, err)
	}
	if _, err := ex.Write(s.ctx, executor.WriteReq{Path: "poison.txt", Data: []byte("untrusted-pending\n")}); err != nil {
		t.Fatalf("Write(poison.txt): %v", err)
	}
	s.prov.DetachSandbox(sb1)

	reaped, err := s.orch.ProcessPendingRemoteReapsOnce(s.ctx)
	if err != nil || reaped != 1 {
		t.Fatalf("ProcessPendingRemoteReapsOnce = (%d, %v), want (1, nil)", reaped, err)
	}
	assertDestroyed(t, s, sb1)
	envAfter, err := s.ds.GetAgentEnvironment(s.agentID)
	if err != nil {
		t.Fatalf("GetAgentEnvironment: %v", err)
	}
	if envAfter.LastSnapshotID != preSuspendSnapID {
		t.Fatalf("B2 VIOLATION: untrusted sandbox with snapshot_pending was snapshotted! %q -> %q", preSuspendSnapID, envAfter.LastSnapshotID)
	}
	if envAfter.SandboxID != "" || envAfter.State != "sleeping" || envAfter.SleepTier != "" || envAfter.FilesystemGenerationID != "" {
		t.Fatalf("environment after untrusted reap = %+v", envAfter)
	}
	if !envAfter.WorkLost || envAfter.WorkLostKind != "crash_unsnapshotted" {
		t.Fatalf("C1 VIOLATION: destroying marked snapshot_pending env must record work_lost: work_lost=%v kind=%q", envAfter.WorkLost, envAfter.WorkLostKind)
	}
	l, lerr := s.ds.AcquireSessionLease(gen.HoldSessionKey, "pty-after-pending-reap", "pty", time.Minute, s.clock())
	if lerr != nil {
		t.Fatalf("session hold not released after untrusted reap: %v", lerr)
	}
	_ = s.ds.ReleaseSessionLease(gen.HoldSessionKey, l.HolderID, l.FenceToken)
}

// TestRemoteSleepUntrustedLeaderAcquireNeverSnapshots (B2b): after a fallback
// destroy fails (reap_pending with untrusted marker on a running Mode B sandbox),
// a new leader acquires leadership and runs the leader-acquire reconcile
// (reconcileRemoteAgentsWithFence -> reconcileOneRemoteAgent). It MUST destroy
// the sandbox without snapshotting and leave LastSnapshotID unchanged.
func TestRemoteSleepUntrustedLeaderAcquireNeverSnapshots(t *testing.T) {
	m := newModeBSleepStack(t, "b2-acquire", "--fault-destroy-count", "1")
	sb1, envSleep, gen := m.spawnAndTurn1(t)
	preSuspendSnapID := envSleep.LastSnapshotID

	m.injectFault(t, sb1, "stale_generation")
	det, _ := m.ds.GetAgentDetail(m.agentID)
	if _, err := m.orch.TestEnsureRemoteSandbox(m.ctx, det.Agent); !errors.Is(err, orchestrator.ErrRemoteReapPending) {
		t.Fatalf("fallback with failing destroy err = %v, want ErrRemoteReapPending", err)
	}
	m.writePoison(t, sb1, envSleep.RemoteRef)
	snapCallsBefore := m.snapCalls.Load()

	// Hand leadership to a fresh orchestrator sharing the same store, bundle store,
	// and live driver (so sb1 remains StateRunning across leader failover).
	if err := m.orch.Leader().Release(); err != nil {
		t.Fatalf("Release leader: %v", err)
	}
	orch2 := m.makeOrch()
	t.Cleanup(func() { orch2.Stop() })
	if ok, err := orch2.Leader().TryAcquire(m.clock()); err != nil || !ok {
		t.Fatalf("orch2 TryAcquire: ok=%v err=%v", ok, err)
	}
	if got := m.snapCalls.Load(); got != snapCallsBefore {
		t.Fatalf("B2 VIOLATION: leader-acquire reconcile attempted %d snapshot(s) on untrusted sandbox", got-snapCallsBefore)
	}

	assertSnapshotCleanAndDestroyed(t, m.ctx, m.ds, m.bs, m.prov, m.agentID, sb1, preSuspendSnapID, gen, m.clock())
	runModeBTurn2CleanCheck(t, m.ctx, orch2, m.ds, m.prov, m.agentID, sb1)
}

// TestRemoteSleepUntrustedShutdownModeBNeverSnapshots (B2c): a fallback leaves a
// running Mode B sandbox still tracked in remoteSandboxes with the untrusted
// sleep marker, and graceful Stop() runs shutdownOneRemoteSandbox. The Mode B
// post-quiesce shutdown path MUST skip snapshotting, leave LastSnapshotID
// unchanged, and destroy the untrusted sandbox.
func TestRemoteSleepUntrustedShutdownModeBNeverSnapshots(t *testing.T) {
	m := newModeBSleepStack(t, "b2-shutdown")
	sb1, envSleep, gen := m.spawnAndTurn1(t)
	preSuspendSnapID := envSleep.LastSnapshotID

	m.injectFault(t, sb1, "stale_generation")
	m.orch.SetTestSleepFallbackBeforeDestroyHook(crashOnce())
	det, _ := m.ds.GetAgentDetail(m.agentID)
	if _, err := m.orch.TestEnsureRemoteSandbox(m.ctx, det.Agent); !errors.Is(err, errInjectedCrash) {
		t.Fatalf("wake err = %v, want injected crash before destroy", err)
	}
	if got := m.orch.LiveRemoteSandboxID(m.agentID); got != sb1 {
		t.Fatalf("precondition: sb1 must remain in remoteSandboxes for shutdown test, got %q", got)
	}
	if ev, err := m.prov.PollStatus(m.ctx, sb1); err != nil || ev.State != sandboxdriver.StateRunning {
		t.Fatalf("precondition: refused sandbox must be running before shutdown, got %+v err=%v", ev, err)
	}
	m.writePoison(t, sb1, envSleep.RemoteRef)
	snapCallsBefore := m.snapCalls.Load()

	// Graceful Stop() runs shutdownRemoteSandboxes -> shutdownOneRemoteSandbox.
	m.orch.Stop()

	if got := m.snapCalls.Load(); got != snapCallsBefore {
		t.Fatalf("B2 VIOLATION: graceful shutdown attempted %d Mode B post-quiesce snapshot(s) on untrusted sandbox", got-snapCallsBefore)
	}
	assertSnapshotCleanAndDestroyed(t, m.ctx, m.ds, m.bs, m.prov, m.agentID, sb1, preSuspendSnapID, gen, m.clock())
}

// --- r4: C1 (FinishSleepWakeFenced failure & work_lost), m-a, m-b ---

// TestRemoteSleepFinishWakeFailureFallsBackAndPreservesTurnWork (C1): a clean
// hot resume whose FinishSleepWakeFenced write fails with a non-lease error
// (e.g. SQLITE_BUSY under load) must never let the turn run on a still-marked
// sandbox (whose turn-boundary snapshot would be refused by the B2 guard and
// whose work would be destroyed on the next turn). Instead it treats the failed
// finish as a failed wake, falls back (abandon, destroy, rehydrate) before turn 2
// runs, and turn 2's work (src/step2.txt) survives cleanly to turn 3.
func TestRemoteSleepFinishWakeFailureFallsBackAndPreservesTurnWork(t *testing.T) {
	s := newSleepStack(t, "finishfail", sleepStackCfg{tiers: []string{"hot"}})
	s.turn(t, 1)
	sb1 := s.orch.LiveRemoteSandboxID(s.agentID)
	setupBefore := s.setupCompleted()
	s.sleep(t)
	execSQL := func(q string) {
		db, err := sql.Open("sqlite", "file:"+s.dbPath+"?_pragma=busy_timeout(5000)")
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	fired := false
	s.orch.SetTestSleepBeforeFinishWakeHook(func(string) error {
		if !fired {
			fired = true
			// Fail FinishSleepWakeFenced (hot_wake/cold_wake) with a non-lease
			// store error while allowing fallback ClearSleepStateFenced
			// (rehydrate_fallback) to succeed, modeling a transient store write
			// failure such as SQLITE_BUSY on the clean-wake bookkeeping write.
			execSQL(`CREATE TRIGGER finish_wake_fail BEFORE UPDATE OF last_wake_path ON environments WHEN NEW.last_wake_path IN ('hot_wake', 'cold_wake') BEGIN SELECT RAISE(ABORT, 'injected finish wake failure'); END`)
		}
		return nil
	})
	t.Cleanup(func() { execSQL(`DROP TRIGGER IF EXISTS finish_wake_fail`) })

	p2 := s.turn(t, 2)
	execSQL(`DROP TRIGGER IF EXISTS finish_wake_fail`)
	if !fired {
		t.Fatalf("beforeFinishWake hook never fired")
	}
	sb2 := s.orch.LiveRemoteSandboxID(s.agentID)
	if sb2 == "" || sb2 == sb1 {
		t.Fatalf("failed FinishSleepWakeFenced must fall back to a fresh sandbox before turn 2: sb1=%q sb2=%q", sb1, sb2)
	}
	assertDestroyed(t, s, sb1)
	if p2.home != 1 || p2.ws != "step-1" || p2.runs != setupBefore+1 {
		t.Fatalf("turn 2 probe after FinishSleepWakeFenced fallback = %+v (setupBefore=%d)", p2, setupBefore)
	}
	env2, err := s.ds.GetAgentEnvironment(s.agentID)
	if err != nil {
		t.Fatalf("GetAgentEnvironment(turn 2): %v", err)
	}
	if env2.SleepTier != "" || env2.FilesystemGenerationID != "" || env2.SnapshotPending || env2.State != "running" || env2.WorkLost {
		t.Fatalf("after turn 2 env must be clean and unmarked: %+v", env2)
	}
	if w := s.wakeEvents(); len(w) == 0 || w[0]["wake_path"] != orchestrator.WakePathRehydrateFallback || w[0]["fallback_reason"] != orchestrator.FallbackRecordFailed {
		t.Fatalf("failed FinishSleepWakeFenced wake events = %v, want rehydrate_fallback with fallback_reason=%q", w, orchestrator.FallbackRecordFailed)
	}

	p3 := s.turn(t, 3)
	env3, err := s.ds.GetAgentEnvironment(s.agentID)
	if err != nil {
		t.Fatalf("GetAgentEnvironment(turn 3): %v", err)
	}
	if p3.ws != "step-1" || env3.WorkLost {
		t.Fatalf("turn 3 unexpected state: probe=%+v work_lost=%v kind=%q summary=%q", p3, env3.WorkLost, env3.WorkLostKind, env3.WorkLostSummary)
	}
	sb3 := s.orch.LiveRemoteSandboxID(s.agentID)
	ex, err := s.prov.Executor(sb3)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ex.Read(s.ctx, executor.ReadReq{Path: "src/step2.txt"}); err != nil {
		t.Fatalf("turn 2 work lost: src/step2.txt missing in turn 3 sandbox %s (%v); work_lost=%v kind=%q", sb3, err, env3.WorkLost, env3.WorkLostKind)
	}
}

// TestRemoteSleepFinishWakePersistentDBFailureNeverRunsTurnOnMarkedSandbox (C1):
// even when ALL updates to environments.last_wake_path fail (blocking both
// FinishSleepWakeFenced and ClearSleepStateFenced), no turn may run on a marked
// sandbox. The attempt reschedules; once the store recovers, turn 2 rehydrates
// cleanly and its work survives to turn 3.
func TestRemoteSleepFinishWakePersistentDBFailureNeverRunsTurnOnMarkedSandbox(t *testing.T) {
	s := newSleepStack(t, "finishfail-persist", sleepStackCfg{tiers: []string{"hot"}})
	s.turn(t, 1)
	sb1 := s.orch.LiveRemoteSandboxID(s.agentID)
	s.sleep(t)
	execSQL := func(q string) {
		db, err := sql.Open("sqlite", "file:"+s.dbPath+"?_pragma=busy_timeout(5000)")
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	var fired atomic.Bool
	s.orch.SetTestSleepBeforeFinishWakeHook(func(string) error {
		if fired.CompareAndSwap(false, true) {
			execSQL(`CREATE TRIGGER finish_wake_persist_fail BEFORE UPDATE OF last_wake_path ON environments BEGIN SELECT RAISE(ABORT, 'injected persistent wake write failure'); END`)
		}
		return nil
	})
	t.Cleanup(func() { execSQL(`DROP TRIGGER IF EXISTS finish_wake_persist_fail`) })

	if _, err := s.orch.Wake(s.ctx, orchestrator.WakeRequest{AgentID: s.agentID, Body: "turn 2"}); err != nil {
		t.Fatalf("Wake(turn 2): %v", err)
	}
	if err := s.orch.ReconcileOnce(s.ctx); err != nil {
		t.Fatalf("ReconcileOnce(turn 2 fail): %v", err)
	}
	waitForCondition(t, 60*time.Second, "turn 2 pre-turn failure reschedules", func() bool {
		if !fired.Load() || s.orch.AgentInFlight(s.agentID) {
			return false
		}
		det, err := s.ds.GetAgentDetail(s.agentID)
		return err == nil && det.Agent.State == store.AgentStateRescheduling
	})
	if got := s.turns.Load(); got != 1 {
		t.Fatalf("C1 VIOLATION: turn 2 ran while store rejected wake bookkeeping (turns=%d, want 1)", got)
	}

	// Store recovers; retry runs turn 2 on a fresh unmarked sandbox.
	execSQL(`DROP TRIGGER IF EXISTS finish_wake_persist_fail`)
	s.adv(10 * time.Second)
	if err := s.orch.ReconcileOnce(s.ctx); err != nil {
		t.Fatalf("ReconcileOnce(turn 2 retry): %v", err)
	}
	waitForCondition(t, s.turnWait, "turn 2 done after recovery", func() bool {
		det, err := s.ds.GetAgentDetail(s.agentID)
		return s.turns.Load() >= 2 && err == nil && det.Agent.State == store.AgentStateIdleWarm &&
			det.Environment != nil && det.Environment.LastSnapshotID != ""
	})
	sb2 := s.orch.LiveRemoteSandboxID(s.agentID)
	if sb2 == "" || sb2 == sb1 {
		t.Fatalf("expected fresh sandbox after retry, got %q (old %q)", sb2, sb1)
	}
	assertDestroyed(t, s, sb1)

	s.turn(t, 3)
	sb3 := s.orch.LiveRemoteSandboxID(s.agentID)
	ex, err := s.prov.Executor(sb3)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ex.Read(s.ctx, executor.ReadReq{Path: "src/step2.txt"}); err != nil {
		t.Fatalf("turn 2 work lost after recovery: src/step2.txt missing in %s: %v", sb3, err)
	}
}

// TestRemoteSleepUntrustedMarkedPendingRecordsWorkLost (C1 part 2): destroying
// a marked sandbox without snapshotting is right, but when the environment is
// snapshot_pending or degraded, work_lost MUST still be recorded across both
// turn-fallback destroy (ensureRemoteSandboxForTurn) and shutdown destroy
// (shutdownOneRemoteSandbox).
func TestRemoteSleepUntrustedMarkedPendingRecordsWorkLost(t *testing.T) {
	t.Run("turn_fallback_destroy", func(t *testing.T) {
		s := newSleepStack(t, "c1-wl-turn", sleepStackCfg{tiers: []string{"hot"}})
		s.turn(t, 1)
		sb1 := s.orch.LiveRemoteSandboxID(s.agentID)
		envSleep := s.sleep(t)
		preSuspendSnapID := envSleep.LastSnapshotID

		s.inject(t, sb1, "stale_generation")
		s.orch.SetTestSleepFallbackBeforeDestroyHook(crashOnce())
		det, _ := s.ds.GetAgentDetail(s.agentID)
		if _, err := s.orch.TestEnsureRemoteSandbox(s.ctx, det.Agent); !errors.Is(err, errInjectedCrash) {
			t.Fatalf("wake err = %v, want injected crash", err)
		}
		ex1, err := s.prov.Executor(sb1)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ex1.Write(s.ctx, executor.WriteReq{Path: "poison.txt", Data: []byte("unsnapshotted-marked\n")}); err != nil {
			t.Fatal(err)
		}
		fence, ok := s.orch.Leader().Fence()
		if !ok {
			t.Fatalf("no leader fence")
		}
		if err := s.ds.UpdateEnvironmentBindingFenced(fence, envSleep.ID, sb1, envSleep.RemoteRef, "degraded", "simulated degraded marked env", s.clock()); err != nil {
			t.Fatal(err)
		}

		// Next ensureRemoteSandboxForTurn must destroy sb1 without snapshotting,
		// rehydrate into a fresh sandbox, AND record work_lost=true at the
		// dispositionDestroy gate (with snapshot_pending=false so the post-replace
		// pending backstop cannot mask a regression there).
		det, _ = s.ds.GetAgentDetail(s.agentID)
		sb2, err := s.orch.TestEnsureRemoteSandbox(s.ctx, det.Agent)
		if err != nil {
			t.Fatalf("TestEnsureRemoteSandbox: %v", err)
		}
		if sb2 == "" || sb2 == sb1 {
			t.Fatalf("expected fresh replacement sandbox, got %q (old %q)", sb2, sb1)
		}
		assertDestroyed(t, s, sb1)
		envAfter, err := s.ds.GetAgentEnvironment(s.agentID)
		if err != nil {
			t.Fatal(err)
		}
		if envAfter.LastSnapshotID != preSuspendSnapID {
			t.Fatalf("marked sandbox was snapshotted: %q -> %q", preSuspendSnapID, envAfter.LastSnapshotID)
		}
		if !envAfter.WorkLost || envAfter.WorkLostKind != "crash_unsnapshotted" {
			t.Fatalf("C1 VIOLATION: work_lost suppressed on marked degraded/pending fallback: work_lost=%v kind=%q", envAfter.WorkLost, envAfter.WorkLostKind)
		}
		ex2, err := s.prov.Executor(sb2)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ex2.Read(s.ctx, executor.ReadReq{Path: "poison.txt"}); err == nil {
			t.Fatalf("B2 VIOLATION: poison.txt leaked into rehydrated sandbox")
		}
	})

	t.Run("shutdown_destroy", func(t *testing.T) {
		m := newModeBSleepStack(t, "c1-wl-shut")
		sb1, envSleep, gen := m.spawnAndTurn1(t)
		preSuspendSnapID := envSleep.LastSnapshotID

		m.injectFault(t, sb1, "stale_generation")
		m.orch.SetTestSleepFallbackBeforeDestroyHook(crashOnce())
		det, _ := m.ds.GetAgentDetail(m.agentID)
		if _, err := m.orch.TestEnsureRemoteSandbox(m.ctx, det.Agent); !errors.Is(err, errInjectedCrash) {
			t.Fatalf("wake err = %v, want injected crash", err)
		}
		m.writePoison(t, sb1, envSleep.RemoteRef)
		fence, ok := m.orch.Leader().Fence()
		if !ok {
			t.Fatalf("no leader fence")
		}
		if err := m.ds.UpdateEnvironmentBindingFenced(fence, envSleep.ID, sb1, envSleep.RemoteRef, "degraded", "simulated pending marked env", m.clock()); err != nil {
			t.Fatal(err)
		}
		if err := m.ds.SetEnvironmentSnapshotPendingFenced(fence, envSleep.ID, true, m.clock()); err != nil {
			t.Fatal(err)
		}
		snapCallsBefore := m.snapCalls.Load()

		m.orch.Stop()

		if got := m.snapCalls.Load(); got != snapCallsBefore {
			t.Fatalf("B2 VIOLATION: shutdown attempted %d snapshot(s) on marked sandbox", got-snapCallsBefore)
		}
		assertSnapshotCleanAndDestroyed(t, m.ctx, m.ds, m.bs, m.prov, m.agentID, sb1, preSuspendSnapID, gen, m.clock())
		envAfter, err := m.ds.GetAgentEnvironment(m.agentID)
		if err != nil {
			t.Fatal(err)
		}
		if !envAfter.WorkLost || envAfter.WorkLostKind != "crash_unsnapshotted" {
			t.Fatalf("C1 VIOLATION: work_lost suppressed on marked degraded/pending shutdown: work_lost=%v kind=%q", envAfter.WorkLost, envAfter.WorkLostKind)
		}
	})
}

// TestRemoteSleepUntrustedRewindEarlyReturnIdleSleepAndSnapshotBackstops (m-a, m-b):
// after a rewind early return leaves an untrusted Mode B sandbox live and running
// in remoteSandboxes carrying the untrusted sleep marker:
//   - snapshotRemoteTurnBoundary MUST refuse (kills B2t directly);
//   - snapshotRemoteWorkspace MUST refuse (tests m-a backstop directly);
//   - sleepIdleRemoteAgent MUST destroy the sandbox without snapshotting or
//     suspending, clear the marker and release the session hold, and leave the
//     environment sleeping (not degraded) so the next turn rehydrates cleanly
//     without poison.txt (kills B2i directly).
func TestRemoteSleepUntrustedRewindEarlyReturnIdleSleepAndSnapshotBackstops(t *testing.T) {
	reqLog := filepath.Join(t.TempDir(), "requests.jsonl")
	m := newModeBSleepStack(t, "mb-rewind-idle", "--request-log", reqLog)
	countSuspendReqs := func() int {
		f, err := os.Open(reqLog)
		if errors.Is(err, os.ErrNotExist) {
			return 0
		}
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		n := 0
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			var r loggedReq
			if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
				t.Fatalf("bad request log line %q: %v", sc.Text(), err)
			}
			if r.Method == sandboxdriver.MethodSandboxSuspend {
				n++
			}
		}
		return n
	}
	sb1, _, _ := m.spawnAndTurn1(t)

	// Run a second turn so rewind to turn:1 is a distinct earlier checkpoint,
	// then idle-sleep into hot tier.
	if _, err := m.orch.Wake(m.ctx, orchestrator.WakeRequest{AgentID: m.agentID, Body: "WRITE:b.txt:from-turn-2"}); err != nil {
		t.Fatalf("Wake(turn 2): %v", err)
	}
	if err := m.orch.ReconcileOnce(m.ctx); err != nil {
		t.Fatalf("ReconcileOnce(turn 2): %v", err)
	}
	waitForCondition(t, 120*time.Second, "Mode B turn 2 completed", func() bool {
		ts, err := m.ds.ListTasks(store.TaskFilter{AgentID: m.agentID, Limit: 10})
		if err != nil || len(ts) < 2 {
			return false
		}
		det, derr := m.ds.GetAgentDetail(m.agentID)
		return derr == nil && det.Agent.State == store.AgentStateIdleWarm && ts[0].Status == store.TaskStatusCompleted
	})
	m.adv(3 * time.Minute)
	if err := m.orch.ReconcileOnce(m.ctx); err != nil {
		t.Fatalf("ReconcileOnce(sleep 2): %v", err)
	}
	det, err := m.ds.GetAgentDetail(m.agentID)
	if err != nil || det.Agent.State != store.AgentStateSleeping || det.Environment == nil || det.Environment.State != "suspended" {
		t.Fatalf("Mode B agent not suspended before rewind: state=%v env=%+v err=%v", det.Agent.State, det.Environment, err)
	}
	preSuspendSnapID := det.Environment.LastSnapshotID
	gen, err := m.ds.ActiveSleepGeneration(det.Environment.ID)
	if err != nil {
		t.Fatalf("ActiveSleepGeneration: %v", err)
	}

	// Rewind hits stale_generation fallback, then returns early on a transient
	// snapshot verification error before destroying sb1.
	m.injectFault(t, sb1, "stale_generation")
	var verifyCalls atomic.Int32
	m.orch.SetTestVerifyCurrentSnapHook(func(context.Context, string, string) error {
		verifyCalls.Add(1)
		return errors.New("injected transient verify error")
	})
	if _, rerr := m.orch.RewindAgent(m.ctx, orchestrator.RewindRequest{
		AgentID: m.agentID, Target: "turn:1", Mode: orchestrator.RewindModeCode,
	}); rerr == nil || verifyCalls.Load() == 0 {
		t.Fatalf("RewindAgent err=%v verifyCalls=%d; want early return on injected verify error", rerr, verifyCalls.Load())
	}
	m.orch.SetTestVerifyCurrentSnapHook(nil)

	if got := m.orch.LiveRemoteSandboxID(m.agentID); got != sb1 {
		t.Fatalf("precondition: sb1 must remain live after rewind early return, got %q", got)
	}
	envMid, err := m.ds.GetAgentEnvironment(m.agentID)
	if err != nil {
		t.Fatal(err)
	}
	if envMid.SleepTier != "hot" || envMid.FilesystemGenerationID != gen.GenerationID {
		t.Fatalf("precondition: untrusted sleep marker missing after rewind early return: %+v", envMid)
	}
	if _, err := m.ds.ActiveSleepGeneration(envMid.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("precondition: active generation should be absent after fallback, err=%v", err)
	}
	if ev, err := m.prov.PollStatus(m.ctx, sb1); err != nil || ev.State != sandboxdriver.StateRunning {
		t.Fatalf("precondition: refused sandbox must be running after rewind early return: %+v err=%v", ev, err)
	}
	m.writePoison(t, sb1, envMid.RemoteRef)
	snapCallsBefore := m.snapCalls.Load()

	// B2t check: snapshotRemoteTurnBoundary MUST refuse directly.
	if serr := m.orch.TestSnapshotRemoteTurnBoundary(m.ctx, m.agentID); serr == nil {
		t.Fatalf("B2t VIOLATION: snapshotRemoteTurnBoundary accepted an environment carrying untrusted sleep marker")
	}
	if got := m.snapCalls.Load(); got != snapCallsBefore {
		t.Fatalf("B2t VIOLATION: snapshotRemoteTurnBoundary invoked snapshot hook (%d calls)", got-snapCallsBefore)
	}

	// m-a check: snapshotRemoteWorkspace MUST refuse directly.
	if serr := m.orch.TestSnapshotRemoteWorkspace(m.ctx, m.agentID); serr == nil {
		t.Fatalf("m-a VIOLATION: snapshotRemoteWorkspace accepted an environment carrying untrusted sleep marker")
	}
	if got := m.snapCalls.Load(); got != snapCallsBefore {
		t.Fatalf("m-a VIOLATION: snapshotRemoteWorkspace invoked snapshot hook (%d calls)", got-snapCallsBefore)
	}

	// B2i check: idle sleep MUST destroy the live untrusted sandbox cleanly
	// without snapshotting or suspending, clear the marker, and release the hold.
	suspendsBefore := countSuspendReqs()
	if err := m.orch.TestSleepIdleRemoteAgent(m.ctx, m.agentID); err != nil {
		t.Fatalf("TestSleepIdleRemoteAgent: %v", err)
	}
	if got := m.snapCalls.Load(); got != snapCallsBefore {
		t.Fatalf("B2i VIOLATION: sleepIdleRemoteAgent attempted %d snapshot(s) on untrusted sandbox", got-snapCallsBefore)
	}
	if got := countSuspendReqs(); got != suspendsBefore {
		t.Fatalf("B2i VIOLATION: sleepIdleRemoteAgent sent %d suspend RPC(s) on untrusted sandbox", got-suspendsBefore)
	}
	assertSnapshotCleanAndDestroyed(t, m.ctx, m.ds, m.bs, m.prov, m.agentID, sb1, preSuspendSnapID, gen, m.clock())

	// Next turn (turn 3) must rehydrate into a fresh sandbox without poison.txt.
	if _, err := m.orch.Wake(m.ctx, orchestrator.WakeRequest{AgentID: m.agentID, Body: "WRITE:c.txt:from-turn-3"}); err != nil {
		t.Fatalf("Wake(turn 3): %v", err)
	}
	if err := m.orch.ReconcileOnce(m.ctx); err != nil {
		t.Fatalf("ReconcileOnce(turn 3): %v", err)
	}
	waitForCondition(t, 120*time.Second, "Mode B turn 3 completed", func() bool {
		ts, err := m.ds.ListTasks(store.TaskFilter{AgentID: m.agentID, Limit: 10})
		if err != nil || len(ts) < 3 {
			return false
		}
		det, derr := m.ds.GetAgentDetail(m.agentID)
		return derr == nil && det.Agent.State == store.AgentStateIdleWarm && ts[0].Status == store.TaskStatusCompleted
	})
	sb2 := m.orch.LiveRemoteSandboxID(m.agentID)
	if sb2 == "" || sb2 == sb1 {
		t.Fatalf("turn 3 did not rehydrate into a fresh sandbox: old=%q new=%q", sb1, sb2)
	}
	ex2, err := m.prov.Executor(sb2)
	if err != nil {
		t.Fatalf("Executor(%s): %v", sb2, err)
	}
	if _, err := ex2.Read(m.ctx, executor.ReadReq{Path: "a.txt"}); err != nil {
		t.Fatalf("expected pre-suspend a.txt in rehydrated sandbox: %v", err)
	}
	if got, err := ex2.Read(m.ctx, executor.ReadReq{Path: "poison.txt"}); err == nil {
		t.Fatalf("B2 VIOLATION: untrusted poison.txt leaked into rehydrated sandbox: %q", string(got.Data))
	}
}
