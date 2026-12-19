package orchestrator_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

// Sleep ladder end-to-end tests (P6): the compiled fake driver with hot and cold
// tiers, demotion without resume, placement keys, and one-shot fault files.

var demoteArgs = []string{"--sleep-demote-without-resume"}

func ladderCfg(c sleepStackCfg) sleepStackCfg {
	c.tiers = []string{"hot", "cold"}
	if c.demoteTimeout == 0 {
		c.demoteTimeout = 30 * time.Second
	}
	if c.leaseTTL == 0 {
		c.leaseTTL = 48 * time.Hour
	}
	return c
}

// spawnAgent starts an additional agent on its own repo and runs its first turn.
func (s *sleepStack) spawnAgent(t *testing.T, id string, turn int) {
	t.Helper()
	if _, err := s.orch.SpawnManagedAgent(s.ctx, orchestrator.SpawnRequest{
		ID: id, Name: id, SpecRef: s.specName, WorkDir: initTestGitRepo(t), Prompt: "turn one",
	}); err != nil {
		t.Fatalf("SpawnManagedAgent(%s): %v", id, err)
	}
	if err := s.orch.ReconcileOnce(s.ctx); err != nil {
		t.Fatalf("ReconcileOnce: %v", err)
	}
	waitForCondition(t, s.turnWait, id+" first turn done", func() bool {
		det, err := s.ds.GetAgentDetail(id)
		return int(s.turns.Load()) >= turn && err == nil && det.Agent.State == store.AgentStateIdleWarm &&
			det.Environment != nil && det.Environment.LastSnapshotID != ""
	})
}

// sleepAgent idles one agent into its tier (the clock moves past the idle timeout).
func (s *sleepStack) sleepAgent(t *testing.T, id string) store.Environment {
	t.Helper()
	s.adv(3 * time.Minute)
	if err := s.orch.ReconcileOnce(s.ctx); err != nil {
		t.Fatalf("ReconcileOnce(sleep %s): %v", id, err)
	}
	det, err := s.ds.GetAgentDetail(id)
	if err != nil || det.Agent.State != store.AgentStateSleeping || det.Environment == nil || det.Environment.SleepTier == "" {
		t.Fatalf("agent %s not suspended into a tier: %+v err=%v", id, det, err)
	}
	return *det.Environment
}

func (s *sleepStack) env(t *testing.T, id string) store.Environment {
	t.Helper()
	e, err := s.ds.GetAgentEnvironment(id)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// tick runs one reconcile (which runs the policy controller) and waits for every
// demotion it started.
func (s *sleepStack) tick(t *testing.T) {
	t.Helper()
	if err := s.orch.ReconcileOnce(s.ctx); err != nil {
		t.Fatalf("ReconcileOnce: %v", err)
	}
	if !s.orch.TestWaitSleepPolicyIdle(30 * time.Second) {
		t.Fatal("sleep policy did not go idle")
	}
}

type suspendReq struct{ sandbox, tier, expectedGen string }

func (s *sleepStack) suspends(t *testing.T) []suspendReq {
	t.Helper()
	var out []suspendReq
	for _, p := range s.requests(t, sandboxdriver.MethodSandboxSuspend) {
		var r sandboxdriver.SuspendSandboxReq
		_ = json.Unmarshal(p, &r)
		out = append(out, suspendReq{r.SandboxID, r.Tier, r.ExpectedFilesystemGenerationID})
	}
	return out
}

func (s *sleepStack) demotionStatuses(agentID string) []string {
	var out []string
	for _, ev := range s.eventsOfType(orchestrator.EventTypeRemoteSleepDemotion) {
		if ev.AgentID != agentID {
			continue
		}
		st, _ := ev.Payload["status"].(string)
		if r, _ := ev.Payload["ignored_reason"].(string); r != "" {
			st += ":" + r
		} else if r, _ := ev.Payload["reason"].(string); st == "ignored" && r != "" {
			st += ":" + r
		}
		out = append(out, st)
	}
	return out
}

func hotCount(t *testing.T, s *sleepStack) int {
	t.Helper()
	list, err := s.ds.ListSleepingEnvironments()
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, se := range list {
		if se.Env.SleepTier == "hot" {
			n++
		}
	}
	return n
}

func TestSleepLadderHotThenColdOnTimer(t *testing.T) {
	s := newSleepStack(t, "ladder-timer", ladderCfg(sleepStackCfg{coldAfter: 5 * time.Minute, hotMaxCount: 4, driverArgs: demoteArgs}))
	p1 := s.turn(t, 1)
	env := s.sleep(t)
	gen1 := s.activeGen(t, env.ID)
	if env.SleepTier != "hot" || gen1.HoldHolderID == "" {
		t.Fatalf("idle entry tier = %+v", env)
	}

	// Before cold_after: nothing is demoted.
	s.adv(2 * time.Minute)
	s.tick(t)
	if e := s.env(t, s.agentID); e.SleepTier != "hot" || e.FilesystemGenerationID != gen1.GenerationID {
		t.Fatalf("demoted before cold_after: %+v", e)
	}
	if n := len(s.suspends(t)); n != 1 {
		t.Fatalf("suspend RPCs before the timer = %d, want 1", n)
	}

	// After cold_after: hot demotes to cold, off the loop, minting a new generation.
	s.adv(4 * time.Minute)
	s.tick(t)
	e := s.env(t, s.agentID)
	gen2 := s.activeGen(t, e.ID)
	if e.SleepTier != "cold" || gen2.GenerationID == gen1.GenerationID || gen2.Tier != "cold" || gen2.MintedBy != store.SleepMintedByDemote ||
		e.Demoting() || e.DemotionReason != orchestrator.DemotionReasonPolicy || e.HeldMemoryBytes != 0 || e.TierEnteredAt == env.TierEnteredAt {
		t.Fatalf("after the timer: env=%+v gen=%+v", e, gen2)
	}
	gens, _ := s.ds.ListSleepGenerations(e.ID)
	if len(gens) != 2 || gens[0].State != store.SleepGenerationSuperseded || gens[1].State != store.SleepGenerationActive {
		t.Fatalf("generations after demotion: %+v", gens)
	}
	if l, err := s.ds.GetSessionLease(gen1.HoldSessionKey); err == nil && l.Mode == "orchestrator" {
		t.Fatalf("the hot hold survived the demotion to cold: %+v", l)
	}
	sus := s.suspends(t)
	if len(sus) != 2 || sus[1].tier != "cold" || sus[1].expectedGen != gen1.GenerationID {
		t.Fatalf("suspend RPCs = %+v, want hot then cold pinned to %q", sus, gen1.GenerationID)
	}
	if got := strings.Join(s.demotionStatuses(s.agentID), ","); got != "started,committed" {
		t.Fatalf("demotion events = %s", got)
	}

	// The wake resumes the new generation only, as a clean cold wake.
	p2 := s.turn(t, 2)
	if p2.home != 2 || p2.bgPID != p1.bgPID || p2.alive || p2.ws != "step-1" || p2.runs != 1 {
		t.Fatalf("cold wake after ladder: files must survive and processes stop: %+v vs %+v", p1, p2)
	}
	if s.resumesFor(t, gen1.GenerationID) != 0 || s.resumesFor(t, gen2.GenerationID) != 1 {
		t.Fatalf("resumes: old=%d new=%d", s.resumesFor(t, gen1.GenerationID), s.resumesFor(t, gen2.GenerationID))
	}
	if w := s.wakeEvents(); len(w) != 1 || w[0]["wake_path"] != orchestrator.WakePathCold || w[0]["setup_script"] != false {
		t.Fatalf("wake events = %v", w)
	}
}

func TestNoDemotionWithoutCapability(t *testing.T) {
	s := newSleepStack(t, "ladder-nodemote", ladderCfg(sleepStackCfg{coldAfter: 5 * time.Minute, hotMaxCount: 4}))
	p1 := s.turn(t, 1)
	env := s.sleep(t)
	gen := s.activeGen(t, env.ID)
	for i := 0; i < 4; i++ {
		s.adv(4 * time.Minute)
		s.tick(t)
	}
	if e := s.env(t, s.agentID); e.SleepTier != "hot" || e.FilesystemGenerationID != gen.GenerationID || e.Demoting() {
		t.Fatalf("a driver without demote_without_resume was demoted: %+v", e)
	}
	if sus := s.suspends(t); len(sus) != 1 {
		t.Fatalf("suspend RPCs = %+v, want only the entry suspend", sus)
	}
	// The sandbox is left until its next wake, which is a clean hot wake.
	p2 := s.turn(t, 2)
	if !p2.alive || p2.bgPID != p1.bgPID {
		t.Fatalf("hot wake after the idle ladder window: %+v", p2)
	}
}

// A driver that advertises demote_without_resume without demotion_fence is a
// pre-fence driver whose sandbox.suspend may ignore
// expected_filesystem_generation_id. Yoke must refuse to issue yoke-initiated
// demotions to it on both the timer path and the hot-cap eviction path.
func TestNoDemotionWithoutDemotionFenceCapability(t *testing.T) {
	noFenceArgs := []string{"--sleep-demote-without-resume", "--sleep-no-demotion-fence", "--sleep-placement-keys", "1"}
	s := newSleepStack(t, "ladder-nofence", ladderCfg(sleepStackCfg{
		coldAfter:   5 * time.Minute,
		hotMaxCount: 1,
		driverArgs:  noFenceArgs,
	}))
	p1 := s.turn(t, 1)
	env := s.sleep(t)
	gen := s.activeGen(t, env.ID)

	// Timer path: cold_after elapses multiple times; agent must remain hot with
	// zero demotion RPCs.
	for i := 0; i < 3; i++ {
		s.adv(4 * time.Minute)
		s.tick(t)
	}
	if e := s.env(t, s.agentID); e.SleepTier != "hot" || e.FilesystemGenerationID != gen.GenerationID || e.Demoting() {
		t.Fatalf("driver without demotion_fence was demoted by timer: %+v", e)
	}
	if sus := s.suspends(t); len(sus) != 1 {
		t.Fatalf("suspend RPCs after timer = %+v, want only entry suspend", sus)
	}

	// Hot-cap path (cap = 1): sleeping a second agent on the same placement key
	// must NOT demote the first agent; the newcomer enters cold directly.
	s.spawnAgent(t, "agt_second", 2)
	s.sleepAgent(t, "agt_second")
	s.tick(t)
	if e := s.env(t, s.agentID); e.SleepTier != "hot" || e.FilesystemGenerationID != gen.GenerationID || e.Demoting() {
		t.Fatalf("driver without demotion_fence had hot peer demoted under cap: %+v", e)
	}
	if e2 := s.env(t, "agt_second"); e2.SleepTier != "cold" {
		t.Fatalf("second agent under cap without demotion_fence = %+v, want cold entry", e2)
	}
	if n := len(s.eventsOfType(orchestrator.EventTypeRemoteSleepDemotion)); n != 0 {
		t.Fatalf("unexpected demotion events without demotion_fence: %d", n)
	}
	// First agent still gets a clean hot wake.
	p2 := s.turn(t, 3)
	if !p2.alive || p2.bgPID != p1.bgPID {
		t.Fatalf("hot wake after no-fence cap window: %+v", p2)
	}
}

func TestSleepLadderSingleTierNeverDemotesByTimer(t *testing.T) {
	// A single tier with no cold_after has no ladder: time alone never demotes.
	s := newSleepStack(t, "ladder-off", sleepStackCfg{tiers: []string{"hot"}, hotMaxCount: 4, leaseTTL: 48 * time.Hour, driverArgs: demoteArgs})
	s.turn(t, 1)
	env := s.sleep(t)
	gen := s.activeGen(t, env.ID)
	for i := 0; i < 5; i++ {
		s.adv(5 * time.Hour)
		s.tick(t)
	}
	if e := s.env(t, s.agentID); e.SleepTier != "hot" || e.FilesystemGenerationID != gen.GenerationID {
		t.Fatalf("a single-tier config demoted by timer: %+v", e)
	}
	if n := len(s.eventsOfType(orchestrator.EventTypeRemoteSleepDemotion)); n != 0 {
		t.Fatalf("demotion events with no ladder: %d", n)
	}
	if p := s.turn(t, 2); !p.alive {
		t.Fatalf("hot wake after a long idle: %+v", p)
	}
}

// Minor #9: with [sandbox.sleep].tiers = [] (disabled by default), the sleep
// ladder and tiered suspend do not run at all even when the driver advertises
// hot/cold and demote_without_resume: idle sleep uses the legacy tier-less
// path, writes zero sleep-tier columns or generations, and subsequent ticks
// never issue a demotion RPC or emit demotion events.
func TestSleepLadderDisabledByDefault(t *testing.T) {
	s := newSleepStack(t, "ladder-disabled", sleepStackCfg{tiers: nil, leaseTTL: 48 * time.Hour, driverArgs: demoteArgs})
	s.turn(t, 1)
	sb1 := s.orch.LiveRemoteSandboxID(s.agentID)
	s.adv(3 * time.Minute)
	if err := s.orch.ReconcileOnce(s.ctx); err != nil {
		t.Fatalf("ReconcileOnce(sleep): %v", err)
	}
	det, err := s.ds.GetAgentDetail(s.agentID)
	if err != nil || det.Agent.State != store.AgentStateSleeping || det.Environment == nil {
		t.Fatalf("agent did not enter legacy sleeping state: %+v err=%v", det, err)
	}
	env := det.Environment
	if env.State != "suspended" {
		t.Fatalf("expected legacy tier-less suspend against suspend_resume driver, got state %q", env.State)
	}
	if env.SleepTier != "" || env.FilesystemGenerationID != "" || env.SuspendedSnapshotID != "" || env.SuspendedAt != "" ||
		env.TierEnteredAt != "" || env.HeldMemoryBytes != 0 || env.HeldDiskBytes != 0 || env.PlacementKey != "" ||
		env.SleepSeq != 0 || env.LastWakePath != "" || env.DemotionReason != "" || env.DemotionState != "" ||
		env.DemotionTargetTier != "" || env.DemotionStartedAt != "" || env.DemotionGenerationID != "" || env.DemotionInProgressReason != "" {
		t.Fatalf("disabled tiers wrote sleep-tier columns: %+v", env)
	}
	if gens, _ := s.ds.ListSleepGenerations(env.ID); len(gens) != 0 {
		t.Fatalf("disabled tiers recorded sleep generations: %+v", gens)
	}
	s.adv(24 * time.Hour)
	s.tick(t)
	reqs := s.requests(t, sandboxdriver.MethodSandboxSuspend)
	want := `{"sandbox_id":"` + sb1 + `"}`
	if len(reqs) != 1 || string(reqs[0]) != want {
		t.Fatalf("sandbox.suspend requests = %s, want only legacy tier-less [%s]", reqs, want)
	}
	if n := len(s.eventsOfType(orchestrator.EventTypeRemoteSleepDemotion)); n != 0 {
		t.Fatalf("disabled tiers emitted demotion events: %d", n)
	}
	if n := len(s.eventsOfType(orchestrator.EventTypeRemoteSleepSuspend)); n != 0 {
		t.Fatalf("disabled tiers emitted sleep_suspend events: %d", n)
	}
}

// capScenario sleeps three agents one after another under a count cap of two.
// The oldest is named last alphabetically, so only the LRU sort evicts it.
func capScenario(t *testing.T, mutant bool, extra sleepStackCfg) (s *sleepStack, tiers map[string]string) {
	t.Helper()
	cfg := ladderCfg(extra)
	cfg.hotMaxCount = 2
	// One placement key, so the three sandboxes share a cap.
	cfg.driverArgs = append(append([]string(nil), demoteArgs...), append([]string{"--sleep-placement-keys", "1"}, cfg.driverArgs...)...)
	s = newSleepStack(t, "ladder-cap", cfg)
	if mutant {
		s.orch.SetTestSleepMutantNoLRUSort(true)
	}
	ids := []string{"agt_z-oldest", "agt_m-middle", "agt_a-newest"}
	for i, id := range ids {
		s.spawnAgent(t, id, i+1)
		s.sleepAgent(t, id)
		s.tick(t) // a post-suspend pass: nothing more to evict beyond the pre-check
	}
	tiers = map[string]string{}
	for _, id := range ids {
		tiers[id] = s.env(t, id).SleepTier
	}
	return s, tiers
}

func TestHotCapLRUEvictsOldestEndToEnd(t *testing.T) {
	s, tiers := capScenario(t, false, sleepStackCfg{})
	if tiers["agt_z-oldest"] != "cold" || tiers["agt_m-middle"] != "hot" || tiers["agt_a-newest"] != "hot" {
		t.Fatalf("tiers = %v, want the two most recent hot and the oldest cold", tiers)
	}
	if n := hotCount(t, s); n != 2 {
		t.Fatalf("hot count = %d, want the cap of 2", n)
	}
	if got := strings.Join(s.demotionStatuses("agt_z-oldest"), ","); got != "started,committed" {
		t.Fatalf("demotion events for the evicted agent = %s", got)
	}
	e := s.env(t, "agt_z-oldest")
	if e.DemotionReason != orchestrator.DemotionReasonHotCap {
		t.Fatalf("eviction reason = %q", e.DemotionReason)
	}
}

// Mutation: dropping the LRU sort must break the end-to-end result.
func TestHotCapLRUMutantNoSortFails(t *testing.T) {
	_, tiers := capScenario(t, true, sleepStackCfg{})
	if tiers["agt_z-oldest"] == "cold" && tiers["agt_a-newest"] == "hot" && tiers["agt_m-middle"] == "hot" {
		t.Fatalf("the no-LRU-sort mutant still produced the LRU outcome: %v", tiers)
	}
}

func TestHotCapScopedPerPlacementKey(t *testing.T) {
	cfg := ladderCfg(sleepStackCfg{hotMaxCount: 1, driverArgs: demoteArgs})
	s := newSleepStack(t, "ladder-keys", cfg) // the fake assigns two placement keys round-robin
	ids := []string{"agt_k1", "agt_k2", "agt_k3"}
	for i, id := range ids {
		s.spawnAgent(t, id, i+1)
		s.sleepAgent(t, id)
		s.tick(t)
	}
	e1, e2, e3 := s.env(t, "agt_k1"), s.env(t, "agt_k2"), s.env(t, "agt_k3")
	if e1.PlacementKey == "" || e1.PlacementKey == e2.PlacementKey || e1.PlacementKey != e3.PlacementKey {
		t.Fatalf("placement keys = %q %q %q (expected round-robin over two keys)", e1.PlacementKey, e2.PlacementKey, e3.PlacementKey)
	}
	if e1.SleepTier != "cold" || e2.SleepTier != "hot" || e3.SleepTier != "hot" {
		t.Fatalf("tiers = %s %s %s: only the sandbox sharing a key with the newcomer may be demoted", e1.SleepTier, e2.SleepTier, e3.SleepTier)
	}
}

func TestHotCapCountOnlyWithoutPlacement(t *testing.T) {
	// No placement keys: every sandbox shares one key, and a byte cap is not
	// enforceable, so only the count cap applies.
	cfg := ladderCfg(sleepStackCfg{hotMaxCount: 2, hotMaxBytes: 1, driverArgs: append(append([]string(nil), demoteArgs...), "--sleep-placement-keys", "0")})
	s := newSleepStack(t, "ladder-count", cfg)
	ids := []string{"agt_c3", "agt_c2", "agt_c1"}
	for i, id := range ids {
		s.spawnAgent(t, id, i+1)
		s.sleepAgent(t, id)
		s.tick(t)
	}
	if e := s.env(t, "agt_c3"); e.SleepTier != "cold" || e.PlacementKey != "" {
		t.Fatalf("oldest = %+v, want cold with no placement key", e)
	}
	if s.env(t, "agt_c2").SleepTier != "hot" || s.env(t, "agt_c1").SleepTier != "hot" {
		t.Fatal("the byte cap (1 byte) must be ignored for a driver that does not report placement")
	}
}

func TestHotCapByteCapPerKey(t *testing.T) {
	// 8 MiB per hot sandbox, a 12 MiB cap per placement key: a second sandbox on
	// one key goes over (16 MiB) and the older one is demoted by the next pass.
	cfg := ladderCfg(sleepStackCfg{hotMaxBytes: 12 << 20, driverArgs: demoteArgs})
	s := newSleepStack(t, "ladder-bytes", cfg)
	ids := []string{"agt_b1", "agt_b2", "agt_b3"}
	for i, id := range ids {
		s.spawnAgent(t, id, i+1)
		s.sleepAgent(t, id)
		s.tick(t)
	}
	s.tick(t)
	e1, e2, e3 := s.env(t, "agt_b1"), s.env(t, "agt_b2"), s.env(t, "agt_b3")
	if e1.PlacementKey != e3.PlacementKey {
		t.Fatalf("placement keys %q %q %q", e1.PlacementKey, e2.PlacementKey, e3.PlacementKey)
	}
	if e1.SleepTier != "cold" || e2.SleepTier != "hot" || e3.SleepTier != "hot" {
		t.Fatalf("tiers = %s %s %s, want the older sandbox on the over-cap key demoted", e1.SleepTier, e2.SleepTier, e3.SleepTier)
	}
}

func TestHotCapLimitExceededFallsToColdAndDemotesPeerAsync(t *testing.T) {
	// B2: when the driver refuses a second hot sandbox (-32006), ReconcileOnce
	// never blocks waiting for demote_timeout. Instead it starts demoting one
	// LRU peer asynchronously and immediately suspends the newcomer into cold.
	// Once the async peer demotion finishes, the freed slot admits the next agent hot.
	cfg := ladderCfg(sleepStackCfg{hotMaxCount: 5, driverArgs: append(append([]string(nil), demoteArgs...), "--sleep-placement-keys", "1", "--sleep-hot-limit", "1")})
	s := newSleepStack(t, "ladder-limit", cfg)
	s.spawnAgent(t, "agt_l1", 1)
	s.sleepAgent(t, "agt_l1")
	s.spawnAgent(t, "agt_l2", 2)
	env2 := s.sleepAgent(t, "agt_l2")
	if env2.SleepTier != "cold" {
		t.Fatalf("newcomer should fall immediately to cold on -32006 without blocking: %+v", env2)
	}
	var tiers []string
	for _, r := range s.suspends(t) {
		if r.sandbox == env2.SandboxID {
			tiers = append(tiers, r.tier)
		}
	}
	if strings.Join(tiers, ",") != "hot,cold" {
		t.Fatalf("suspend RPCs for the newcomer = %v, want refused hot then immediate cold", tiers)
	}
	if !s.orch.TestWaitSleepPolicyIdle(20 * time.Second) {
		t.Fatal("async peer demotion did not finish")
	}
	if e1 := s.env(t, "agt_l1"); e1.SleepTier != "cold" {
		t.Fatalf("the LRU peer was not demoted asynchronously: %+v", e1)
	}
	// With the peer demoted, the driver's hot slot is free for the next agent.
	s.spawnAgent(t, "agt_l3", 3)
	if env3 := s.sleepAgent(t, "agt_l3"); env3.SleepTier != "hot" {
		t.Fatalf("next agent did not get hot after async peer eviction: %+v", env3)
	}
}

// B2: pre-hot admission under a full cap must never block ReconcileOnce for a
// slow cold demotion (4s cold upload latency); the newcomer enters hot
// optimistically and the post-suspend cap pass evicts the LRU peer off-loop.
func TestHotCapAdmissionDoesNotBlockReconcile(t *testing.T) {
	cfg := ladderCfg(sleepStackCfg{
		hotMaxCount: 1,
		driverArgs:  append(append([]string(nil), demoteArgs...), "--sleep-placement-keys", "1", "--sleep-suspend-latency", "cold=4s"),
	})
	s := newSleepStack(t, "ladder-nonblock", cfg)
	s.spawnAgent(t, "agt_nb1", 1)
	s.sleepAgent(t, "agt_nb1")
	s.spawnAgent(t, "agt_nb2", 2)

	s.adv(3 * time.Minute)
	start := time.Now()
	if err := s.orch.ReconcileOnce(s.ctx); err != nil {
		t.Fatalf("ReconcileOnce: %v", err)
	}
	elapsed := time.Since(start)
	if elapsed >= 3*time.Second {
		t.Fatalf("ReconcileOnce blocked on cold demotion: elapsed=%s (want < 3s for 4s cold latency)", elapsed)
	}
	if e1 := s.env(t, "agt_nb1"); e1.SleepTier != "hot" {
		t.Fatalf("ReconcileOnce waited for peer cold demotion to commit: %+v", e1)
	}
	if e2 := s.env(t, "agt_nb2"); e2.SleepTier != "hot" {
		t.Fatalf("newcomer should be admitted hot optimistically: %+v", e2)
	}
	// The asynchronous post-suspend cap pass evicts agt_nb1 to cold in the background.
	if !s.orch.TestWaitSleepPolicyIdle(20 * time.Second) {
		t.Fatal("async hot-cap eviction did not finish")
	}
	if e1 := s.env(t, "agt_nb1"); e1.SleepTier != "cold" {
		t.Fatalf("LRU peer was not evicted to cold by post-suspend cap pass: %+v", e1)
	}
	if e2 := s.env(t, "agt_nb2"); e2.SleepTier != "hot" {
		t.Fatalf("newcomer should remain hot: %+v", e2)
	}
}

func TestHotCapLimitExceededFallsToColdWithoutDemotion(t *testing.T) {
	// No demote capability: the refusal cannot free a slot, so the new sandbox
	// enters the next lower tier immediately and the older one stays hot.
	cfg := ladderCfg(sleepStackCfg{hotMaxCount: 5, driverArgs: []string{"--sleep-hot-limit", "1"}})
	s := newSleepStack(t, "ladder-limit2", cfg)
	s.spawnAgent(t, "agt_m1", 1)
	s.sleepAgent(t, "agt_m1")
	s.spawnAgent(t, "agt_m2", 2)
	env2 := s.sleepAgent(t, "agt_m2")
	if s.env(t, "agt_m1").SleepTier != "hot" || env2.SleepTier != "cold" {
		t.Fatalf("tiers = %s %s, want the older hot and the newcomer cold", s.env(t, "agt_m1").SleepTier, env2.SleepTier)
	}
	var tiers []string
	for _, r := range s.suspends(t) {
		if r.sandbox == env2.SandboxID {
			tiers = append(tiers, r.tier)
		}
	}
	if strings.Join(tiers, ",") != "hot,cold" {
		t.Fatalf("suspend RPCs for the newcomer = %v", tiers)
	}
}

func TestHotCapPinnedHotLastEndToEnd(t *testing.T) {
	pinned := specWithSections("ladder-pin", "[execution.lifecycle]\nmin_sleep_tier = \"hot\"\n")
	cfg := ladderCfg(sleepStackCfg{hotMaxCount: 2, driverArgs: append(append([]string(nil), demoteArgs...), "--sleep-placement-keys", "1"), extraSpecs: map[string]string{"pinned.toml": pinned}})
	s := newSleepStack(t, "ladder-pins", cfg)
	spawn := func(id, spec string, n int) {
		if _, err := s.orch.SpawnManagedAgent(s.ctx, orchestrator.SpawnRequest{ID: id, Name: id, SpecRef: spec, WorkDir: initTestGitRepo(t), Prompt: "turn"}); err != nil {
			t.Fatalf("spawn %s: %v", id, err)
		}
		_ = s.orch.ReconcileOnce(s.ctx)
		waitForCondition(t, s.turnWait, id+" turn", func() bool {
			det, err := s.ds.GetAgentDetail(id)
			return int(s.turns.Load()) >= n && err == nil && det.Agent.State == store.AgentStateIdleWarm && det.Environment != nil && det.Environment.LastSnapshotID != ""
		})
	}
	spawn("agt_pin", "ladder-pin", 1) // oldest, but pinned hot
	s.sleepAgent(t, "agt_pin")
	spawn("agt_u1", "ladder-pins", 2)
	s.sleepAgent(t, "agt_u1")
	spawn("agt_u2", "ladder-pins", 3)
	s.sleepAgent(t, "agt_u2")
	s.tick(t)
	if s.env(t, "agt_pin").SleepTier != "hot" || s.env(t, "agt_u1").SleepTier != "cold" || s.env(t, "agt_u2").SleepTier != "hot" {
		t.Fatalf("tiers pin=%s u1=%s u2=%s, want the pinned-hot oldest kept and the next oldest demoted",
			s.env(t, "agt_pin").SleepTier, s.env(t, "agt_u1").SleepTier, s.env(t, "agt_u2").SleepTier)
	}
}

func TestMaxSleepTierPinSkipsHot(t *testing.T) {
	pinned := specWithSections("ladder-max", "[execution.lifecycle]\nmax_sleep_tier = \"cold\"\n")
	cfg := ladderCfg(sleepStackCfg{hotMaxCount: 2, driverArgs: demoteArgs, extraSpecs: map[string]string{"maxcold.toml": pinned}})
	s := newSleepStack(t, "ladder-maxp", cfg)
	if _, err := s.orch.SpawnManagedAgent(s.ctx, orchestrator.SpawnRequest{ID: "agt_mc", Name: "mc", SpecRef: "ladder-max", WorkDir: initTestGitRepo(t), Prompt: "turn"}); err != nil {
		t.Fatal(err)
	}
	_ = s.orch.ReconcileOnce(s.ctx)
	waitForCondition(t, s.turnWait, "turn", func() bool {
		det, err := s.ds.GetAgentDetail("agt_mc")
		return s.turns.Load() >= 1 && err == nil && det.Agent.State == store.AgentStateIdleWarm && det.Environment != nil && det.Environment.LastSnapshotID != ""
	})
	if e := s.sleepAgent(t, "agt_mc"); e.SleepTier != "cold" {
		t.Fatalf("max_sleep_tier = cold entered %q", e.SleepTier)
	}
}

// --- Provider-initiated demotion -----------------------------------------

func writeFault(t *testing.T, s *sleepStack, sandboxID string, fault map[string]string) {
	t.Helper()
	b, _ := json.Marshal(fault)
	if err := os.WriteFile(filepath.Join(s.faultDir, sandboxID+".json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func awaitEnv(t *testing.T, s *sleepStack, id, what string, d time.Duration, ok func(store.Environment) bool) store.Environment {
	t.Helper()
	var last store.Environment
	waitForCondition(t, d, what, func() bool { last = s.env(t, id); return ok(last) })
	return last
}

func TestProviderDemotionAppliedEndToEnd(t *testing.T) {
	s := newSleepStack(t, "ladder-prov", ladderCfg(sleepStackCfg{hotMaxCount: 4, driverArgs: demoteArgs}))
	p1 := s.turn(t, 1)
	sb := s.orch.LiveRemoteSandboxID(s.agentID)
	writeFault(t, s, sb, map[string]string{"kind": "demote", "to_tier": "cold", "reason": "node_drain", "duration": "100ms"})
	env := s.sleep(t)
	gen1 := s.activeGen(t, env.ID)
	if env.SleepTier != "hot" {
		t.Fatalf("entry tier = %q", env.SleepTier)
	}
	e := awaitEnv(t, s, s.agentID, "provider demotion committed", 20*time.Second, func(e store.Environment) bool { return e.SleepTier == "cold" && !e.Demoting() })
	gen2 := s.activeGen(t, e.ID)
	if gen2.GenerationID == gen1.GenerationID || gen2.MintedBy != store.SleepMintedByNotify || e.DemotionReason != "node_drain" ||
		e.HeldMemoryBytes != 0 || e.HeldDiskBytes <= 0 || e.FilesystemGenerationID != gen2.GenerationID {
		t.Fatalf("after provider demotion: env=%+v gen=%+v", e, gen2)
	}
	if l, err := s.ds.GetSessionLease(gen1.HoldSessionKey); err == nil && l.Mode == "orchestrator" {
		t.Fatalf("the hot hold survived a provider demotion: %+v", l)
	}
	if got := strings.Join(s.demotionStatuses(s.agentID), ","); got != "started,committed" {
		t.Fatalf("demotion events = %s", got)
	}
	// The wake resumes the new generation as a clean cold wake.
	p2 := s.turn(t, 2)
	if p2.home != 2 || p2.alive || p2.bgPID != p1.bgPID || p2.ws != "step-1" || p2.runs != 1 {
		t.Fatalf("wake after provider demotion: %+v vs %+v", p1, p2)
	}
	if s.resumesFor(t, gen1.GenerationID) != 0 || s.resumesFor(t, gen2.GenerationID) != 1 {
		t.Fatalf("resumes old=%d new=%d", s.resumesFor(t, gen1.GenerationID), s.resumesFor(t, gen2.GenerationID))
	}
}

// TestProviderDemotionInProgressThenCommitted: a provider demotion that takes
// time (an upload) is shown as demoting for the whole window while the tier,
// the generation, and the hot accounting stay as they were; only the commit
// moves them.
func TestProviderDemotionInProgressThenCommitted(t *testing.T) {
	s := newSleepStack(t, "ladder-prog", ladderCfg(sleepStackCfg{hotMaxCount: 4, driverArgs: demoteArgs}))
	s.turn(t, 1)
	sb := s.orch.LiveRemoteSandboxID(s.agentID)
	writeFault(t, s, sb, map[string]string{"kind": "demote", "to_tier": "cold", "reason": "memory_pressure", "duration": "2500ms"})
	env := s.sleep(t)
	gen1 := s.activeGen(t, env.ID)
	e := awaitEnv(t, s, s.agentID, "demotion in progress", 20*time.Second, func(e store.Environment) bool { return e.Demoting() })
	if e.DemotionTargetTier != "cold" || e.DemotionInProgressReason != "memory_pressure" || e.DemotionStartedAt == "" {
		t.Fatalf("in-progress marker: %+v", e)
	}
	// Hold the observation window open: the marker stays and nothing else moves.
	deadline := time.Now().Add(1200 * time.Millisecond)
	for time.Now().Before(deadline) {
		cur := s.env(t, s.agentID)
		if !cur.Demoting() || cur.SleepTier != "hot" || cur.FilesystemGenerationID != gen1.GenerationID || cur.HeldMemoryBytes != env.HeldMemoryBytes {
			t.Fatalf("environment moved before the commit: %+v", cur)
		}
		if g := s.activeGen(t, cur.ID); g.GenerationID != gen1.GenerationID {
			t.Fatalf("active generation moved before the commit: %+v", g)
		}
		if n := hotCount(t, s); n != 1 {
			t.Fatalf("hot accounting during the demotion = %d, want the sandbox still counted hot", n)
		}
		time.Sleep(50 * time.Millisecond)
	}
	done := awaitEnv(t, s, s.agentID, "demotion committed", 20*time.Second, func(e store.Environment) bool { return e.SleepTier == "cold" && !e.Demoting() })
	if done.FilesystemGenerationID == gen1.GenerationID || hotCount(t, s) != 0 {
		t.Fatalf("after commit: %+v hot=%d", done, hotCount(t, s))
	}
}

func TestWakeDuringProviderDemotion(t *testing.T) {
	for _, policy := range []string{"lost", "wait"} {
		t.Run(policy, func(t *testing.T) {
			s := newSleepStack(t, "ladder-wake-"+policy, ladderCfg(sleepStackCfg{
				hotMaxCount: 4, driverArgs: append(append([]string(nil), demoteArgs...), "--sleep-demote-resume-policy", policy),
			}))
			s.turn(t, 1)
			sb := s.orch.LiveRemoteSandboxID(s.agentID)
			setupBefore := s.setupCompleted()
			writeFault(t, s, sb, map[string]string{"kind": "demote", "to_tier": "cold", "reason": "node_drain", "duration": "2s"})
			env := s.sleep(t)
			gen1 := s.activeGen(t, env.ID)
			awaitEnv(t, s, s.agentID, "demotion in progress", 20*time.Second, func(e store.Environment) bool { return e.Demoting() })

			// The wake proceeds against the old generation; the driver's answer decides.
			p := s.turn(t, 2)
			if p.home != 1 || p.ws != "step-1" || p.runs != setupBefore+1 || s.setupCompleted() != setupBefore+1 {
				t.Fatalf("wake during demotion: want a completed turn on a rehydrated workspace with one setup run, got %+v", p)
			}
			_, notices := s.out(2)
			s.mu.Lock()
			texts := append([]string(nil), s.noticeTexts[2]...)
			s.mu.Unlock()
			if notices != 1 || len(texts) != 1 || !strings.Contains(texts[0], "recreated") || !strings.Contains(texts[0], "(state_lost).") {
				t.Fatalf("notice: count=%d texts=%q", notices, texts)
			}
			if n := s.resumesFor(t, gen1.GenerationID); n != 1 {
				t.Fatalf("resumes for the consumed generation = %d, want 1", n)
			}
			// Whatever the provider announces after the wake changes nothing.
			if !s.orch.TestWaitSleepPolicyIdle(30 * time.Second) {
				t.Fatal("controller did not go idle")
			}
			after := s.env(t, s.agentID)
			if after.SleepTier != "" || after.Demoting() || after.FilesystemGenerationID != "" {
				t.Fatalf("environment after the wake: %+v", after)
			}
			gens, _ := s.ds.ListSleepGenerations(env.ID)
			for _, g := range gens {
				if g.State == store.SleepGenerationActive {
					t.Fatalf("a generation became active after the wake: %+v", gens)
				}
			}
			if w := s.wakeEvents(); len(w) == 0 || w[len(w)-1]["wake_path"] != orchestrator.WakePathRehydrateFallback {
				t.Fatalf("wake events = %v", w)
			}
		})
	}
}

// TestYokeDemotionTimeoutEndToEnd: a demotion RPC that times out records nothing:
// the old generation stays expected. The driver has no way to learn that the
// caller gave up, so it finishes the demotion on its own; the wake then resumes
// the old generation, the driver answers STATE_LOST, and the classified outcome
// is the rehydrate fallback (never a second resume, never an adopted generation).
func TestYokeDemotionTimeoutEndToEnd(t *testing.T) {
	cfg := ladderCfg(sleepStackCfg{coldAfter: 5 * time.Minute, hotMaxCount: 4, demoteTimeout: 400 * time.Millisecond,
		driverArgs: append(append([]string(nil), demoteArgs...), "--sleep-suspend-latency", "cold=3s")})
	s := newSleepStack(t, "ladder-timeout", cfg)
	s.turn(t, 1)
	setupBefore := s.setupCompleted()
	env := s.sleep(t)
	gen := s.activeGen(t, env.ID)
	s.adv(6 * time.Minute)
	s.tick(t)
	e := s.env(t, s.agentID)
	if e.SleepTier != "hot" || e.FilesystemGenerationID != gen.GenerationID || e.Demoting() {
		t.Fatalf("a timed-out demotion changed the record: %+v", e)
	}
	if got := strings.Join(s.demotionStatuses(s.agentID), ","); got != "started,timed_out" {
		t.Fatalf("demotion events = %s", got)
	}
	if gens, _ := s.ds.ListSleepGenerations(env.ID); len(gens) != 1 || gens[0].State != store.SleepGenerationActive {
		t.Fatalf("a timed-out demotion recorded a generation: %+v", gens)
	}
	p := s.turn(t, 2)
	if p.home != 1 || p.ws != "step-1" || p.runs != setupBefore+1 {
		t.Fatalf("wake after a timed-out demotion: %+v", p)
	}
	if n := s.resumesFor(t, gen.GenerationID); n != 1 {
		t.Fatalf("resumes for the consumed generation = %d, want 1", n)
	}
	if w := s.wakeEvents(); len(w) != 1 || w[0]["wake_path"] != orchestrator.WakePathRehydrateFallback || w[0]["fallback_reason"] != orchestrator.FallbackStateLost {
		t.Fatalf("wake events = %v", w)
	}
}

// M-a (kills mutant M7): RetireAgentWithOptions must cancel and wait for an
// in-flight demotion BEFORE Step C reaps the sandbox.
func TestRetireCancelsAndWaitsForInFlightDemotionBeforeReap(t *testing.T) {
	cfg := ladderCfg(sleepStackCfg{
		coldAfter:     5 * time.Minute,
		hotMaxCount:   4,
		demoteTimeout: 20 * time.Second,
		driverArgs:    append(append([]string(nil), demoteArgs...), "--sleep-suspend-latency", "cold=10s"),
	})
	s := newSleepStack(t, "ladder-retire", cfg)
	s.turn(t, 1)
	s.sleep(t)
	s.adv(6 * time.Minute)
	if err := s.orch.ReconcileOnce(s.ctx); err != nil {
		t.Fatalf("ReconcileOnce: %v", err)
	}
	// Wait until the slow 10s demotion is actually in flight.
	awaitEnv(t, s, s.agentID, "demotion in progress before retire", 10*time.Second, func(e store.Environment) bool {
		return e.Demoting() && s.orch.TestSleepDemotionInFlight(s.agentID)
	})

	var inFlightAtReap bool
	var hookCalled bool
	s.orch.SetTestBeforeRetireReapHook(func(agentID string) {
		if agentID == s.agentID {
			hookCalled = true
			inFlightAtReap = s.orch.TestSleepDemotionInFlight(agentID)
		}
	})

	start := time.Now()
	retired, err := s.orch.RetireAgentWithOptions(s.ctx, s.agentID, store.RetireRejectIfActive, orchestrator.RetireOptions{}, nil)
	elapsed := time.Since(start)
	if err != nil || retired.State != store.AgentStateRetired {
		t.Fatalf("RetireAgentWithOptions: retired=%+v err=%v", retired, err)
	}
	if !hookCalled {
		t.Fatal("before-retire-reap hook was not invoked")
	}
	if inFlightAtReap {
		t.Fatal("demotion was STILL in flight when Step C reap started (R4/M-a violated)")
	}
	if elapsed >= 5*time.Second {
		t.Fatalf("RetireAgentWithOptions waited %s (expected fast cancel of 10s demotion)", elapsed)
	}
	if !s.orch.TestWaitSleepPolicyIdle(5 * time.Second) {
		t.Fatal("sleep policy did not become idle after retire")
	}
}

// M-b: built-in presets set execution.lifecycle.sleep_to_hibernate = "24h",
// which must NOT override [sandbox.sleep].cold_after. Only the explicit
// execution.sleep.cold_after key overrides the global setting, and the
// effective cold_after is logged per agent.
func TestPerAgentColdAfterExplicitKeyIgnoresPresetSleepToHibernate(t *testing.T) {
	presetLike := specWithSections("preset-like", "[execution.lifecycle]\nsleep_to_hibernate = \"24h\"\n")
	explicit := specWithSections("explicit-cold", "[execution.lifecycle]\nsleep_to_hibernate = \"24h\"\n[execution.sleep]\ncold_after = \"30m\"\n")
	cfg := ladderCfg(sleepStackCfg{
		coldAfter:   5 * time.Minute,
		hotMaxCount: 4,
		driverArgs:  demoteArgs,
		extraSpecs: map[string]string{
			"preset-like.toml":   presetLike,
			"explicit-cold.toml": explicit,
		},
	})
	s := newSleepStack(t, "ladder-coldafter", cfg)

	var logMu sync.Mutex
	var formattedLogs []string
	s.orch.SetTestSleepPolicyLogf(func(format string, args ...any) {
		logMu.Lock()
		formattedLogs = append(formattedLogs, strings.TrimSpace(fmt.Sprintf(format, args...)))
		logMu.Unlock()
	})

	spawnSpec := func(id, specRef string, n int) {
		if _, err := s.orch.SpawnManagedAgent(s.ctx, orchestrator.SpawnRequest{
			ID: id, Name: id, SpecRef: specRef, WorkDir: initTestGitRepo(t), Prompt: "turn",
		}); err != nil {
			t.Fatalf("spawn %s: %v", id, err)
		}
		_ = s.orch.ReconcileOnce(s.ctx)
		waitForCondition(t, s.turnWait, id+" turn", func() bool {
			det, err := s.ds.GetAgentDetail(id)
			return int(s.turns.Load()) >= n && err == nil && det.Agent.State == store.AgentStateIdleWarm && det.Environment != nil && det.Environment.LastSnapshotID != ""
		})
	}
	spawnSpec("agt_preset", "preset-like", 1)
	spawnSpec("agt_explicit", "explicit-cold", 2)
	s.sleepAgent(t, "agt_preset")
	s.sleepAgent(t, "agt_explicit")

	// After 6 minutes (> 5m global, < 30m explicit, << 24h preset sleep_to_hibernate):
	// agt_preset must demote using global 5m; agt_explicit must stay hot until 30m.
	s.adv(6 * time.Minute)
	s.tick(t)
	if e := s.env(t, "agt_preset"); e.SleepTier != "cold" {
		t.Fatalf("preset-like agent did not follow global cold_after=5m (sleep_to_hibernate=24h leaked): %+v", e)
	}
	if e := s.env(t, "agt_explicit"); e.SleepTier != "hot" {
		t.Fatalf("explicit execution.sleep.cold_after=30m agent demoted too early at 6m: %+v", e)
	}

	// After 25 more minutes (total 31m > 30m): agt_explicit demotes to cold.
	s.adv(25 * time.Minute)
	s.tick(t)
	if e := s.env(t, "agt_explicit"); e.SleepTier != "cold" {
		t.Fatalf("explicit execution.sleep.cold_after=30m agent did not demote at 31m: %+v", e)
	}

	logMu.Lock()
	joined := strings.Join(formattedLogs, " ; ")
	logMu.Unlock()
	if !strings.Contains(joined, "agent agt_preset: 5m0s (source=global)") {
		t.Fatalf("missing effective cold_after global log for agt_preset: %s", joined)
	}
	if !strings.Contains(joined, "agent agt_explicit: 30m0s (source=spec)") {
		t.Fatalf("missing effective cold_after spec log for agt_explicit: %s", joined)
	}
}
