package orchestrator_test

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/adapter/native"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/executor"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/sandbox/remote"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
)

const wakeNoticeMarker = "[environment notice]"
const wakeNoticeBlockOpen = `<yoke-notice kind="wake">`

type snapshotControlsStack struct {
	ds    *store.DaemonStore
	prov  *remote.Provider
	bs    *workspace.GitBundleStore
	orch  *orchestrator.Orchestrator
	repo  string
	clock func() time.Time
	adv   func(time.Duration)

	mu       sync.Mutex
	events   []adapter.Event
	llmCalls atomic.Int32
	turns    atomic.Int32
	bashOut  map[int]string
	notices  map[int]int
	// noticeTexts holds every wake-notice message seen in the context of a step.
	noticeTexts map[int][]string

	splicedNotice bool

	// dbPath is the daemon store file; turnWait overrides the 20s turn wait.
	dbPath   string
	turnWait time.Duration
}

// snapshotStackOpts customizes newSnapshotControlsStackOpts (sleep-tier tests).
type snapshotStackOpts struct {
	DriverArgs             []string // replaces the default fake-driver args when set
	SleepTiers             []string
	SleepResumeTimeout     time.Duration
	SleepAllowFSCKRecovery *bool
	DriverSleepTiers       []string
	OrphanGracePeriod      time.Duration

	// Sleep ladder (P6).
	SleepColdAfter     time.Duration
	SleepHotMaxCount   int
	SleepHotMaxBytes   int64
	SleepDemoteTimeout time.Duration
	// ExtraSpecs are additional committed specs, by file name (for example
	// "pinned.toml"), next to the stack's main spec.
	ExtraSpecs map[string]string
	// LeaseTTL overrides the leader lease TTL (default 10 minutes) for tests that
	// advance the fake clock a long way.
	LeaseTTL time.Duration
}

func (s *snapshotControlsStack) eventsOfType(typ string) []adapter.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []adapter.Event
	for _, ev := range s.events {
		if ev.Type == typ {
			out = append(out, ev)
		}
	}
	return out
}

func specWithSections(name, sections string) string {
	doc := strings.Replace(remoteWorkerSpecTOML, `name = "remote-worker"`, `name = "`+name+`"`, 1)
	return strings.Replace(doc, "[payload]", sections+"\n[payload]", 1)
}

// newSnapshotControlsStack builds one daemon with a scripted native agent. Each turn the
// agent runs `probe` through bash, records its output and how many wake notices are in its
// context, and (when writeStep is set) writes src/step<N>.txt so the turn mutates the workspace.
func newSnapshotControlsStack(t *testing.T, specName, specTOML, probe string, writeStep bool) *snapshotControlsStack {
	t.Helper()
	return newSnapshotControlsStackOpts(t, specName, specTOML, probe, writeStep, snapshotStackOpts{})
}

func newSnapshotControlsStackOpts(t *testing.T, specName, specTOML, probe string, writeStep bool, opts snapshotStackOpts) *snapshotControlsStack {
	t.Helper()
	orchestrator.ParallelTest(t)
	driverBin := buildFakeDriverBin(t)
	tmp := t.TempDir()
	driverArgs := []string{"--isolation", "I3,I4", "--no-suspend", "--attestation-source", "driver_probe"}
	if len(opts.DriverArgs) > 0 {
		driverArgs = opts.DriverArgs
	}

	s := &snapshotControlsStack{bashOut: map[int]string{}, notices: map[int]int{}, noticeTexts: map[int][]string{}}
	s.repo = initTestGitRepo(t)
	specFiles := map[string]string{specName + ".toml": specTOML}
	for name, body := range opts.ExtraSpecs {
		specFiles[name] = body
	}
	specIdx := initCommittedSpecIndex(t, specFiles, nil)

	var clockMu sync.Mutex
	cur := time.Now().UTC()
	s.clock = func() time.Time { clockMu.Lock(); defer clockMu.Unlock(); return cur }
	s.adv = func(d time.Duration) { clockMu.Lock(); cur = cur.Add(d); clockMu.Unlock() }

	var err error
	leaseTTL := 10 * time.Minute
	if opts.LeaseTTL > 0 {
		leaseTTL = opts.LeaseTTL
	}
	s.dbPath = filepath.Join(tmp, "daemon.db")
	s.ds, err = store.OpenDaemonStore(s.dbPath)
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	s.prov, err = remote.NewProvider(remote.Config{
		Name: "cloud", DriverBin: driverBin,
		DriverArgs:   driverArgs,
		MinIsolation: "I3", DisableKeepalive: true, PollInterval: 200 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("remote.NewProvider: %v", err)
	}
	llm := &scriptedLLMProvider{fn: func(_ context.Context, _ int, req provider.GenerateRequest) (provider.GenerateResult, error) {
		s.llmCalls.Add(1)
		step := int(s.turns.Load()) + 1
		last := req.Messages[len(req.Messages)-1]
		for _, part := range last.Parts {
			if part.FunctionResponse == nil {
				continue
			}
			if part.FunctionResponse.Name == "bash" {
				noticeCount := 0
				var texts []string
				for _, m := range req.Messages {
					for _, p := range m.Parts {
						noticeCount += strings.Count(p.Text, wakeNoticeMarker)
						if strings.Contains(p.Text, wakeNoticeMarker) {
							texts = append(texts, p.Text)
						}
						// The notice must be its own delimited block, never spliced into another body:
						// it opens the text and the delimiter closes before any user text.
						if strings.Contains(p.Text, wakeNoticeMarker) && (!strings.HasPrefix(strings.TrimSpace(p.Text), wakeNoticeBlockOpen+"\n"+wakeNoticeMarker) ||
							!strings.Contains(p.Text, "</yoke-notice>")) {
							s.mu.Lock()
							s.splicedNotice = true
							s.mu.Unlock()
						}
					}
				}
				s.mu.Lock()
				s.bashOut[step] = fmt.Sprintf("%v", part.FunctionResponse.Response)
				s.notices[step] = noticeCount
				s.noticeTexts[step] = texts
				s.mu.Unlock()
				if writeStep {
					args, _ := json.Marshal(map[string]string{"path": fmt.Sprintf("src/step%d.txt", step), "content": fmt.Sprintf("step-%d\n", step)})
					return provider.GenerateResult{Parts: []store.MessagePart{{FunctionCall: &store.FunctionCall{ID: fmt.Sprintf("w%d", step), Name: "write", Args: args}}}}, nil
				}
			}
			s.turns.Add(1)
			return provider.GenerateResult{Parts: []store.MessagePart{{Text: fmt.Sprintf("done %d", step)}}}, nil
		}
		args, _ := json.Marshal(map[string]string{"command": probe})
		return provider.GenerateResult{Parts: []store.MessagePart{{FunctionCall: &store.FunctionCall{ID: fmt.Sprintf("p%d", step), Name: "bash", Args: args}}}}, nil
	}}
	baseCfg := config.Default()
	baseCfg.DataDir = filepath.Join(tmp, "data")
	baseCfg.Model = "test-model"
	adp, err := native.New(native.Config{Store: s.ds, Provider: llm, BaseConfig: baseCfg, SessionsDir: filepath.Join(tmp, "sessions"), Now: s.clock})
	if err != nil {
		t.Fatalf("native.New: %v", err)
	}
	s.bs = workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ShadowRootDir: filepath.Join(tmp, "shadow"), PrivateStoreDir: filepath.Join(tmp, "priv"),
		FenceValidator: &workspace.StoreFenceValidator{Store: s.ds, Now: s.clock}, Now: s.clock,
	})
	s.bs.SetPersistSnapshots(true)
	s.orch, err = orchestrator.New(orchestrator.Config{
		Store: s.ds, Driver: orchestrator.NewLocalPlacementDriver(s.ds, tmp, adp), BundleStore: s.bs, SpecIndex: specIdx,
		DefaultRemoteDriver: "cloud", RemoteIdleTimeout: 2 * time.Minute, MemoryRootDir: filepath.Join(tmp, "mem"),
		Leader:                 orchestrator.LeaderConfig{LeaseTTL: leaseTTL, Now: s.clock},
		RemoteDrivers:          []orchestrator.RemoteDriverConfig{{Name: "cloud", Provider: s.prov, MinIsolation: "I3", SleepTiers: opts.DriverSleepTiers}},
		SleepTiers:             opts.SleepTiers,
		SleepResumeTimeout:     opts.SleepResumeTimeout,
		SleepAllowFSCKRecovery: opts.SleepAllowFSCKRecovery,
		SleepColdAfter:         opts.SleepColdAfter,
		SleepHotMaxCount:       opts.SleepHotMaxCount,
		SleepHotMaxBytes:       opts.SleepHotMaxBytes,
		SleepDemoteTimeout:     opts.SleepDemoteTimeout,
		OrphanGracePeriod:      opts.OrphanGracePeriod,
		DisableOrphanScan:      opts.OrphanGracePeriod > 0,
		EventSink: adapter.CallbackSink{OnEvent: func(ev adapter.Event) {
			s.mu.Lock()
			s.events = append(s.events, ev)
			s.mu.Unlock()
		}},
		Now: s.clock,
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	t.Cleanup(func() {
		s.orch.Stop()
		_ = adp.Close()
		_ = s.bs.Close(context.Background())
		_ = s.prov.Close()
		_ = s.ds.Close()
	})
	if ok, err := s.orch.Leader().TryAcquire(s.clock()); err != nil || !ok {
		t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
	}
	return s
}

func (s *snapshotControlsStack) runTurn(t *testing.T, ctx context.Context, agentID string, n int, first bool, body string) {
	t.Helper()
	if first {
		if _, err := s.orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
			ID: agentID, Name: agentID, SpecRef: strings.TrimPrefix(agentID, "agt_"), WorkDir: s.repo, Prompt: body,
		}); err != nil {
			t.Fatalf("SpawnManagedAgent: %v", err)
		}
	} else if _, err := s.orch.Wake(ctx, orchestrator.WakeRequest{AgentID: agentID, Body: body}); err != nil {
		t.Fatalf("Wake(turn %d): %v", n, err)
	}
	if err := s.orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(turn %d): %v", n, err)
	}
	wait := 20 * time.Second
	if s.turnWait > 0 {
		wait = s.turnWait
	}
	waitForCondition(t, wait, fmt.Sprintf("turn %d done", n), func() bool {
		det, err := s.ds.GetAgentDetail(agentID)
		return int(s.turns.Load()) >= n && err == nil && det.Agent.State == store.AgentStateIdleWarm &&
			det.Environment != nil && det.Environment.LastSnapshotID != ""
	})
}

func (s *snapshotControlsStack) out(step int) (string, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.bashOut[step], s.notices[step]
}

const setupProbe = `echo "runs=$(cat .setup_runs 2>/dev/null | wc -l) marker=$(cat .setup_marker 2>/dev/null | wc -l)"; ls -d node_modules 2>&1 | head -1`

func TestRemoteSetupScriptAndWakeNoticeAcrossSleepWake(t *testing.T) {
	specTOML := specWithSections("setup-wake", `[execution.sandbox]
setup_script = """
echo run >> .setup_runs
cat > /dev/null
echo marker >> .setup_marker
mkdir -p node_modules/dep
echo x > node_modules/dep/index.js
"""
setup_timeout = "30s"
`)
	s := newSnapshotControlsStack(t, "setup-wake", specTOML, setupProbe, false)
	// Start the deadline only after the (semaphore-gated, load-sensitive) stack setup so
	// queueing behind other parallel tests cannot consume the test's time budget.
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Second)
	defer cancel()
	const agentID = "agt_setup-wake"

	// Turn 1: fresh create. Setup ran before the harness turn; no wake notice (first turn ever).
	s.runTurn(t, ctx, agentID, 1, true, "turn one")
	sb1 := s.orch.LiveRemoteSandboxID(agentID)
	out1, notices1 := s.out(1)
	// The script reads stdin before writing the marker: the marker must still run (stdin is /dev/null).
	if !strings.Contains(out1, "runs=1 marker=1") || notices1 != 0 {
		t.Fatalf("turn 1: want setup run once before turn and no notice, out=%q notices=%d", out1, notices1)
	}

	// Turn 2: warm, same sandbox. Setup must not re-run and no notice is delivered.
	s.runTurn(t, ctx, agentID, 2, false, "turn two")
	if got := s.orch.LiveRemoteSandboxID(agentID); got != sb1 {
		t.Fatalf("turn 2 expected warm sandbox %q, got %q", sb1, got)
	}
	out2, notices2 := s.out(2)
	if !strings.Contains(out2, "runs=1") || notices2 != 0 {
		t.Fatalf("turn 2 (warm): setup must not re-run and no notice, out=%q notices=%d", out2, notices2)
	}

	// Idle sleep destroys the sandbox after a verified snapshot.
	s.adv(3 * time.Minute)
	if err := s.orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(sleep): %v", err)
	}
	if det, _ := s.ds.GetAgentDetail(agentID); det.Agent.State != store.AgentStateSleeping || s.orch.LiveRemoteSandboxID(agentID) != "" {
		t.Fatalf("expected sleeping without live sandbox, state=%s live=%q", det.Agent.State, s.orch.LiveRemoteSandboxID(agentID))
	}

	// Turn 3: wake into a recreated sandbox. Setup re-runs before the turn; notice delivered once.
	s.runTurn(t, ctx, agentID, 3, false, "turn three")
	if got := s.orch.LiveRemoteSandboxID(agentID); got == "" || got == sb1 {
		t.Fatalf("turn 3 expected a fresh sandbox, got %q (previous %q)", got, sb1)
	}
	out3, notices3 := s.out(3)
	if !strings.Contains(out3, "runs=2 marker=2") || notices3 != 1 {
		t.Fatalf("turn 3 (wake): want setup re-run (runs=2) and exactly one notice, out=%q notices=%d", out3, notices3)
	}
	// node_modules was recreated by the setup script, not restored from the snapshot.
	if !strings.Contains(out3, "node_modules") || strings.Contains(out3, "No such file") {
		t.Fatalf("turn 3: setup script must recreate node_modules, out=%q", out3)
	}

	// Turn 4: warm again. No repeat of setup or notice.
	s.runTurn(t, ctx, agentID, 4, false, "turn four")
	out4, notices4 := s.out(4)
	if !strings.Contains(out4, "runs=2") || notices4 != 1 {
		t.Fatalf("turn 4 (warm): want runs=2 and still one notice in context, out=%q notices=%d", out4, notices4)
	}

	// Snapshot ignore defaults kept node_modules out of the snapshot; the setup marker is in.
	rep, err := s.orch.DiffAgentWorkspace(ctx, agentID)
	if err != nil {
		t.Fatalf("DiffAgentWorkspace: %v", err)
	}
	var paths []string
	for _, ch := range rep.Changes {
		paths = append(paths, ch.Path)
	}
	for _, p := range paths {
		if strings.HasPrefix(p, "node_modules") {
			t.Fatalf("node_modules leaked into snapshot: %v", paths)
		}
	}
	if !strings.Contains(strings.Join(paths, ","), ".setup_runs") {
		t.Fatalf("expected .setup_runs in snapshot diff, got %v", paths)
	}

	s.mu.Lock()
	spliced := s.splicedNotice
	s.mu.Unlock()
	if spliced {
		t.Fatalf("wake notice was spliced into another message body")
	}

	// The wake notice is recorded exactly once as its own structured entry, not as user text.
	recorded, err := s.ds.ListAgentNotices(agentID, 10)
	if err != nil || len(recorded) != 1 {
		t.Fatalf("ListAgentNotices: want exactly 1 wake notice, got %d err=%v", len(recorded), err)
	}
	if n := recorded[0]; n.Kind != adapter.MessageKindEnvironmentNotice || n.Sender != "control_plane" ||
		n.Subkind != "wake" || n.Tier != "cold" || !n.SnapshotRestored || !n.SetupRan ||
		!strings.Contains(n.Text, wakeNoticeMarker) || n.TaskID == "" {
		t.Fatalf("wake notice record has wrong structured fields: %+v", n)
	}

	evs := s.eventsOfType(orchestrator.EventTypeRemoteSetupScript)
	var completed, rehydrated int
	for _, ev := range evs {
		if ev.Payload["status"] == "completed" {
			completed++
		}
		if ev.Payload["status"] == "started" && ev.Payload["rehydrated"] == true {
			rehydrated++
		}
	}
	if completed != 2 || rehydrated != 1 {
		t.Fatalf("setup events: completed=%d rehydrated_starts=%d (want 2 and 1); events=%v", completed, rehydrated, evs)
	}
}

func TestRemoteWakeNoticeWithoutSetupScript(t *testing.T) {
	s := newSnapshotControlsStack(t, "wake-only", specWithSections("wake-only", ""), setupProbe, false)
	// Start the deadline only after the (semaphore-gated, load-sensitive) stack setup so
	// queueing behind other parallel tests cannot consume the test's time budget.
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Second)
	defer cancel()
	const agentID = "agt_wake-only"
	s.runTurn(t, ctx, agentID, 1, true, "turn one")
	s.adv(3 * time.Minute)
	if err := s.orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(sleep): %v", err)
	}
	s.runTurn(t, ctx, agentID, 2, false, "turn two")
	_, n1 := s.out(1)
	_, n2 := s.out(2)
	if n1 != 0 || n2 != 1 {
		t.Fatalf("notice counts turn1=%d turn2=%d, want 0 and 1", n1, n2)
	}
	if got := len(s.eventsOfType(orchestrator.EventTypeRemoteSetupScript)); got != 0 {
		t.Fatalf("no setup script declared but %d setup events emitted", got)
	}
}

func TestRemoteSetupScriptFailsClosedBeforeHarnessStarts(t *testing.T) {
	specTOML := specWithSections("setup-fail", `[execution.sandbox]
setup_script = "echo boom-detail >&2; exit 3"
`)
	s := newSnapshotControlsStack(t, "setup-fail", specTOML, setupProbe, false)
	// Start the deadline only after the (semaphore-gated, load-sensitive) stack setup so
	// queueing behind other parallel tests cannot consume the test's time budget.
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	const agentID = "agt_setup-fail"
	if _, err := s.orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		ID: agentID, Name: agentID, SpecRef: "setup-fail", WorkDir: s.repo, Prompt: "go",
	}); err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	_ = s.orch.ReconcileOnce(ctx)
	waitForCondition(t, 15*time.Second, "setup failure event", func() bool {
		for _, ev := range s.eventsOfType(orchestrator.EventTypeRemoteSetupScript) {
			if ev.Payload["status"] == "failed" {
				return true
			}
		}
		return false
	})
	if n := s.llmCalls.Load(); n != 0 {
		t.Fatalf("harness must not start after a failed setup script, llm calls=%d", n)
	}
	if live := s.orch.LiveRemoteSandboxID(agentID); live != "" {
		t.Fatalf("failed setup must tear the new sandbox down, live=%q", live)
	}
	var failed adapter.Event
	for _, ev := range s.eventsOfType(orchestrator.EventTypeRemoteSetupScript) {
		if ev.Payload["status"] == "failed" {
			failed = ev
		}
	}
	if failed.Payload["output_untrusted"] != true || failed.Payload["exit_code"] != 3 || !strings.Contains(fmt.Sprint(failed.Payload["output"]), "boom-detail") {
		t.Fatalf("failed event payload = %v", failed.Payload)
	}
	if det, err := s.ds.GetAgentDetail(agentID); err != nil || det.Environment == nil || det.Environment.SandboxID != "" {
		t.Fatalf("environment must not retain a sandbox after failed setup: %+v err=%v", det.Environment, err)
	}
}

func TestRemoteSnapshotRetentionPrunesUnreferencedKeepsReferenced(t *testing.T) {
	specTOML := specWithSections("retain", "[execution.snapshot]\nretain = 2\n")
	s := newSnapshotControlsStack(t, "retain", specTOML, "ls src", true)
	// Start the deadline only after the (semaphore-gated, load-sensitive) stack setup so
	// queueing behind other parallel tests cannot consume the test's time budget.
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Second)
	defer cancel()
	const agentID = "agt_retain"

	s.runTurn(t, ctx, agentID, 1, true, "turn one")
	det1, _ := s.ds.GetAgentDetail(agentID)
	wsID, snapTurn1 := det1.Environment.WorkspaceID, det1.Environment.LastSnapshotID

	fence, ok := s.orch.Leader().Fence()
	if !ok {
		t.Fatalf("leader fence unavailable")
	}
	ex, err := s.prov.Executor(s.orch.LiveRemoteSandboxID(agentID))
	if err != nil {
		t.Fatalf("Executor: %v", err)
	}
	var extra []string
	for i := 0; i < 3; i++ {
		s.adv(time.Second) // snapshots are ordered by CreatedAt on the test clock
		if _, err := ex.Exec(ctx, execShell(fmt.Sprintf("printf 'extra-%d\\n' > extra.txt", i))); err != nil {
			t.Fatalf("exec: %v", err)
		}
		snap, err := s.bs.Snapshot(ctx, workspace.SnapshotReq{WorkspaceID: wsID, Fence: workspace.FromLeaderFence(fence)})
		if err != nil {
			t.Fatalf("Snapshot extra %d: %v", i, err)
		}
		extra = append(extra, snap.SnapshotID)
	}

	// Turn 2 snapshots at the turn boundary and runs the retention pass (retain = 2).
	s.adv(time.Second)
	s.runTurn(t, ctx, agentID, 2, false, "turn two")
	det2, _ := s.ds.GetAgentDetail(agentID)
	snapTurn2 := det2.Environment.LastSnapshotID

	for _, id := range []string{snapTurn1, snapTurn2, extra[2]} {
		if !s.bs.HasSnapshot(wsID, id) {
			t.Errorf("snapshot %s must be retained (referenced or within newest 2)", id)
		}
	}
	for _, id := range extra[:2] {
		if s.bs.HasSnapshot(wsID, id) {
			t.Errorf("unreferenced snapshot %s beyond retention must be pruned", id)
		}
	}
	pruned := s.eventsOfType(orchestrator.EventTypeRemoteSnapshotPruned)
	if len(pruned) == 0 {
		t.Fatalf("expected a %s event", orchestrator.EventTypeRemoteSnapshotPruned)
	}
	// Referenced snapshots remain usable for diff after pruning.
	if _, err := s.orch.DiffAgentWorkspace(ctx, agentID); err != nil {
		t.Fatalf("DiffAgentWorkspace after prune: %v", err)
	}
}

func execShell(cmd string) executor.ExecReq {
	return executor.ExecReq{Argv: []string{"/bin/sh", "-c", cmd}}
}
