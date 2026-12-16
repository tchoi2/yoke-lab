package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/tchoi2/yoke/internal/api"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
)

// HarnessConfig parameterizes a vendor-neutral Remote Mode B stress run.
type HarnessConfig struct {
	RunID                    string
	YokeBin                  string
	DriverBin                string
	DriverName               string
	DriverArgs               []string
	DriverEnv                map[string]string
	DriverEnvFrom            []string
	MinIsolation             string
	RequireAttestationSource string
	RemoteWorkDir            string
	RemoteHarnessLocation    string // "auto" | "workspace" | "host"
	Tiers                    []int
	Scenarios                map[int]bool
	SleepCycles              int
	IdleTimeout              string
	MaxActive                int
	TurnTimeout              time.Duration
	RecoveryTimeout          time.Duration
	MaxErrorRate             float64
	PostTierCheckCmd         string
	RealismAgents            int
	RealismEgressProfile     string
	RealismHarness           string
	RealismHarnessVersion    string
	RealismModel             string
	RealismProviderBaseURL   string
	RealismDriverEnv         map[string]string
	KeepTemp                 bool
	Logf                     func(format string, args ...any)
}

func (c *HarnessConfig) logf(format string, args ...any) {
	if c.Logf != nil {
		c.Logf(format, args...)
	}
}

func validateHarnessConfig(cfg *HarnessConfig) error {
	if strings.TrimSpace(cfg.RunID) == "" {
		cfg.RunID = "stress-" + randomHex(4)
	}
	if strings.TrimSpace(cfg.DriverName) == "" {
		cfg.DriverName = "stress-remote"
	}
	if strings.TrimSpace(cfg.MinIsolation) == "" {
		cfg.MinIsolation = "I3"
	}
	if strings.TrimSpace(cfg.RemoteWorkDir) == "" {
		cfg.RemoteWorkDir = "/workspace"
	}
	loc := strings.ToLower(strings.TrimSpace(cfg.RemoteHarnessLocation))
	if loc == "" || loc == "auto" {
		if strings.Contains(strings.ToLower(filepath.Base(cfg.DriverBin)), "fake") {
			loc = "host"
		} else {
			loc = "workspace"
		}
	}
	if loc != "host" && loc != "workspace" {
		return fmt.Errorf("invalid --remote-harness-location %q (expected auto, workspace, or host)", cfg.RemoteHarnessLocation)
	}
	cfg.RemoteHarnessLocation = loc

	if cfg.SleepCycles <= 0 {
		cfg.SleepCycles = 5
	}
	if strings.TrimSpace(cfg.IdleTimeout) == "" {
		cfg.IdleTimeout = "4s"
	}
	if cfg.TurnTimeout <= 0 {
		cfg.TurnTimeout = 4 * time.Minute
	}
	if cfg.RecoveryTimeout <= 0 {
		cfg.RecoveryTimeout = 3 * time.Minute
	}
	if cfg.MaxErrorRate <= 0 {
		cfg.MaxErrorRate = DefaultMaxErrorRate
	}
	if len(cfg.Scenarios) == 0 {
		cfg.Scenarios = map[int]bool{1: true, 2: true, 3: true, 4: true, 5: true, 6: true, 7: true}
	}
	for _, n := range cfg.Tiers {
		if n <= 0 || n > HardMaxConcurrency {
			return fmt.Errorf("tier concurrency %d out of bounds (must be 1..%d)", n, HardMaxConcurrency)
		}
	}
	if cfg.RealismAgents < 0 || cfg.RealismAgents > HardMaxConcurrency {
		return fmt.Errorf("realism-agents %d out of bounds (must be 0..%d)", cfg.RealismAgents, HardMaxConcurrency)
	}
	if strings.TrimSpace(cfg.YokeBin) == "" {
		return fmt.Errorf("yoke binary path is required")
	}
	if strings.TrimSpace(cfg.DriverBin) == "" {
		return fmt.Errorf("driver binary path is required")
	}
	return nil
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// managedAgentState tracks expected files, markers, snapshot IDs, and keepalive lease per agent.
type managedAgentState struct {
	Index           int
	AgentID         string
	Name            string
	LastSnapshotID  string
	LastSandboxID   string
	ExpectedFiles   map[string]string // relPath -> expected content line
	ExpectedMarkers []string
	KeepAliveLease  string
	CompletedTasks  map[string]bool
	mu              sync.Mutex
}

func (a *managedAgentState) addExpectedFile(rel, content string) {
	a.mu.Lock()
	if a.ExpectedFiles == nil {
		a.ExpectedFiles = make(map[string]string)
	}
	a.ExpectedFiles[rel] = content
	a.mu.Unlock()
}

func (a *managedAgentState) addExpectedMarker(m string) {
	a.mu.Lock()
	a.ExpectedMarkers = append(a.ExpectedMarkers, m)
	a.mu.Unlock()
}

func (a *managedAgentState) sortedFilePaths() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]string, 0, len(a.ExpectedFiles))
	for k := range a.ExpectedFiles {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (a *managedAgentState) markersSnapshot() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.ExpectedMarkers...)
}

// sseObserverGroup subscribes to /v1/agents/{id}/events for a tier's agents to capture
// exact PhaseReady (spawn/wake) and PhaseSnapshotting->PhaseIdleWarm (snapshot) durations.
type sseObserverGroup struct {
	client  *api.Client
	metrics *tierMetrics

	mu                 sync.Mutex
	cancel             context.CancelFunc
	wg                 sync.WaitGroup
	pendingSpawn       map[string]time.Time
	pendingWake        map[string]time.Time
	pendingRehydrateAt map[string]time.Time
	pendingSnapAt      map[string]time.Time
	subscribed         map[string]bool
}

func newSSEObserverGroup(client *api.Client, metrics *tierMetrics) *sseObserverGroup {
	return &sseObserverGroup{
		client:             client,
		metrics:            metrics,
		pendingSpawn:       make(map[string]time.Time),
		pendingWake:        make(map[string]time.Time),
		pendingRehydrateAt: make(map[string]time.Time),
		pendingSnapAt:      make(map[string]time.Time),
		subscribed:         make(map[string]bool),
	}
}

func (g *sseObserverGroup) Start(parent context.Context) context.Context {
	g.mu.Lock()
	defer g.mu.Unlock()
	ctx, cancel := context.WithCancel(parent)
	g.cancel = cancel
	return ctx
}

func (g *sseObserverGroup) MarkSpawnStart(agentID string, at time.Time) {
	g.mu.Lock()
	g.pendingSpawn[agentID] = at
	g.mu.Unlock()
}

func (g *sseObserverGroup) MarkWakeStart(agentID string, at time.Time) {
	g.mu.Lock()
	g.pendingWake[agentID] = at
	g.mu.Unlock()
}

func (g *sseObserverGroup) Watch(ctx context.Context, agentID string) {
	g.mu.Lock()
	if g.subscribed[agentID] {
		g.mu.Unlock()
		return
	}
	g.subscribed[agentID] = true
	g.wg.Add(1)
	g.mu.Unlock()

	go func() {
		defer g.wg.Done()
		var afterSeq int64
		for {
			if ctx.Err() != nil {
				return
			}
			_ = g.client.StreamAgentEvents(ctx, agentID, afterSeq, nil, func(ev orchestrator.AgentStreamEvent) {
				if ev.Seq > afterSeq {
					afterSeq = ev.Seq
				}
				if ev.Type != orchestrator.StreamEventLifecycle {
					return
				}
				now := time.Now()
				evTS := now
				if parsed, perr := time.Parse(time.RFC3339Nano, ev.Timestamp); perr == nil && !parsed.IsZero() {
					evTS = parsed
				}
				g.mu.Lock()
				switch ev.Phase {
				case orchestrator.PhaseRehydrating:
					g.pendingRehydrateAt[agentID] = evTS
				case orchestrator.PhaseReady:
					if rehydStart, ok := g.pendingRehydrateAt[agentID]; ok {
						delete(g.pendingRehydrateAt, agentID)
						d := evTS.Sub(rehydStart)
						if d < 0 {
							d = 0
						}
						g.metrics.recordRehydrate(d)
					}
					if start, ok := g.pendingSpawn[agentID]; ok {
						delete(g.pendingSpawn, agentID)
						d := now.Sub(start)
						if d < 0 {
							d = 0
						}
						g.metrics.recordSpawn(d)
					} else if start, ok := g.pendingWake[agentID]; ok {
						delete(g.pendingWake, agentID)
						d := now.Sub(start)
						if d < 0 {
							d = 0
						}
						g.metrics.recordWake(d)
					}
				case orchestrator.PhaseSnapshotting:
					g.pendingSnapAt[agentID] = evTS
				case orchestrator.PhaseIdleWarm, orchestrator.PhaseSleeping:
					if snapStart, ok := g.pendingSnapAt[agentID]; ok {
						delete(g.pendingSnapAt, agentID)
						d := evTS.Sub(snapStart)
						if d < 0 {
							d = 0
						}
						g.metrics.recordSnapshot(d)
					}
				}
				g.mu.Unlock()
			})
			if ctx.Err() != nil {
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(250 * time.Millisecond):
			}
		}
	}()
}

func (g *sseObserverGroup) Stop() {
	g.mu.Lock()
	cancel := g.cancel
	g.cancel = nil
	g.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	g.wg.Wait()
	g.mu.Lock()
	g.subscribed = make(map[string]bool)
	g.pendingSnapAt = make(map[string]time.Time)
	g.pendingRehydrateAt = make(map[string]time.Time)
	g.mu.Unlock()
}

// Run executes all configured replay tiers (5 -> 10 -> 25) and optional realism tier.
func Run(ctx context.Context, cfg HarnessConfig) (FullReport, error) {
	if err := validateHarnessConfig(&cfg); err != nil {
		return FullReport{}, err
	}
	rep := FullReport{
		RunID:      cfg.RunID,
		StartedAt:  time.Now().UTC(),
		DriverName: cfg.DriverName,
	}

	for _, n := range cfg.Tiers {
		if ctx.Err() != nil {
			break
		}
		cfg.logf("=== Starting replay tier N=%d ===", n)
		tierRep := runReplayTier(ctx, cfg, n)
		rep.Tiers = append(rep.Tiers, tierRep)
		if len(tierRep.Leaks.SuspectedLeakFlags) > 0 {
			for _, lf := range tierRep.Leaks.SuspectedLeakFlags {
				rep.Findings = append(rep.Findings, fmt.Sprintf("[%s] %s", tierRep.TierName, lf))
			}
		}
		if tierRep.Status == "auth_stopped" {
			rep.Findings = append(rep.Findings, fmt.Sprintf("[%s] stopped immediately on 401/403: %s", tierRep.TierName, tierRep.AbortReason))
			break
		}
		if tierRep.Status == "aborted" {
			rep.Findings = append(rep.Findings, fmt.Sprintf("[%s] aborted: %s", tierRep.TierName, tierRep.AbortReason))
		}
	}

	if cfg.RealismAgents > 0 && ctx.Err() == nil {
		cfg.logf("=== Starting realism tier N=%d ===", cfg.RealismAgents)
		tierRep := runRealismTier(ctx, cfg)
		rep.Tiers = append(rep.Tiers, tierRep)
		if tierRep.Status == "auth_stopped" {
			rep.Findings = append(rep.Findings, fmt.Sprintf("[%s] stopped immediately on 401/403: %s", tierRep.TierName, tierRep.AbortReason))
		}
		for _, lf := range tierRep.Leaks.SuspectedLeakFlags {
			rep.Findings = append(rep.Findings, fmt.Sprintf("[%s] %s", tierRep.TierName, lf))
		}
	}

	rep.FinishedAt = time.Now().UTC()
	return rep, nil
}

func runReplayTier(ctx context.Context, cfg HarnessConfig, n int) TierReport {
	tierName := fmt.Sprintf("replay-n%d", n)
	tr := TierReport{
		TierName:    tierName,
		Concurrency: n,
		Mode:        "replay",
		StartedAt:   time.Now().UTC(),
		Status:      "passed",
		ErrorByKind: make(map[string]int),
	}

	rootDir, err := os.MkdirTemp("", fmt.Sprintf("yoke-stress-%s-n%d-*", cfg.RunID, n))
	if err != nil {
		tr.Status = "failed"
		tr.AbortReason = fmt.Sprintf("mkdirtemp: %v", err)
		tr.FinishedAt = time.Now().UTC()
		return tr
	}
	if !cfg.KeepTemp {
		defer os.RemoveAll(rootDir)
	} else {
		cfg.logf("[%s] keeping temp dir: %s", tierName, rootDir)
	}

	hostFakeScript := ""
	if cfg.RemoteHarnessLocation == "host" {
		hostFakeScript, err = writeFakeClaudePackage(filepath.Join(rootDir, "host-fake-claude"))
		if err != nil {
			tr.Status = "failed"
			tr.AbortReason = fmt.Sprintf("write host fake-claude: %v", err)
			tr.FinishedAt = time.Now().UTC()
			return tr
		}
	}
	remoteClaudeBin := remoteClaudePathForConfig(cfg.RemoteHarnessLocation, cfg.RemoteWorkDir, hostFakeScript)

	daemon, err := newIsolatedDaemon(rootDir, daemonConfigSpec{
		YokeBin:                  cfg.YokeBin,
		DriverBin:                cfg.DriverBin,
		DriverName:               cfg.DriverName,
		DriverArgs:               cfg.DriverArgs,
		DriverEnv:                cfg.DriverEnv,
		DriverEnvFrom:            cfg.DriverEnvFrom,
		MinIsolation:             cfg.MinIsolation,
		RequireAttestationSource: cfg.RequireAttestationSource,
		IdleTimeout:              cfg.IdleTimeout,
		MaxActive:                cfg.MaxActive,
		AllowLoopbackReplay:      true,
		RemoteClaudeBinary:       remoteClaudeBin,
		DefaultClaudeVersion:     fakeClaudeVersion,
	})
	if err != nil {
		tr.Status = "failed"
		tr.AbortReason = fmt.Sprintf("init isolated daemon: %v", err)
		tr.FinishedAt = time.Now().UTC()
		return tr
	}
	defer daemon.Stop()

	if err := daemon.Start(ctx); err != nil {
		tr.AbortReason = fmt.Sprintf("start isolated daemon: %v", err)
		if isAuthFailureMessage(strings.ToLower(err.Error())) {
			tr.Status = "auth_stopped"
			tr.ErrorByKind["auth_401_403"]++
		} else {
			tr.Status = "failed"
			tr.ErrorByKind[classifyErrorKind(err)]++
		}
		tr.TotalErrors++
		tr.FinishedAt = time.Now().UTC()
		return tr
	}

	client := daemon.Client()
	metrics := newTierMetrics(cfg.MaxErrorRate)
	obs := newSSEObserverGroup(client, metrics)

	beforeTel := sampleDaemonTelemetry(ctx, daemon, client, "before_tier")
	metrics.observeSample(beforeTel)
	tr.BeforeTelemetry = beforeTel
	tr.Timeline = append(tr.Timeline, beforeTel)

	// Background resource sampler to capture peak active sandboxes, RSS, goroutines, FDs.
	sampCtx, stopSamp := context.WithCancel(ctx)
	var sampWG sync.WaitGroup
	sampWG.Add(1)
	go func() {
		defer sampWG.Done()
		tk := time.NewTicker(2 * time.Second)
		defer tk.Stop()
		for {
			select {
			case <-sampCtx.Done():
				return
			case <-tk.C:
				if daemon.PID() <= 0 {
					continue
				}
				s := sampleDaemonTelemetry(sampCtx, daemon, client, "poll")
				metrics.observeSample(s)
			}
		}
	}()

	var agents []*managedAgentState
	aborted := false

	// Guaranteed cleanup of any remaining agents before daemon shutdown so zero cloud sandboxes leak.
	cleanupRemaining := func() {
		obs.Stop()
		if len(agents) == 0 {
			return
		}
		if daemon.PID() <= 0 {
			// Restart daemon solely to retire leftover sandboxes cleanly through yoke API.
			restartCtx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
			_ = daemon.Start(restartCtx)
			cancel()
		}
		if daemon.PID() <= 0 {
			return
		}
		cleanCtx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		_ = retireAllAgents(cleanCtx, cfg, client, agents, true)
	}

	checkAbort := func() bool {
		if authStop, reason := metrics.isAuthStopped(); authStop {
			aborted = true
			tr.Status = "auth_stopped"
			tr.AbortReason = reason
			return true
		}
		if should, reason := metrics.shouldAbort(n); should {
			aborted = true
			tr.Status = "aborted"
			tr.AbortReason = reason
			return true
		}
		return false
	}

	obsCtx := obs.Start(ctx)

	// Scenario 1: Spawn N agents, 3 turns each with distinct file writes & verified snapshots.
	if cfg.Scenarios[1] && !aborted {
		cfg.logf("[%s] Scenario 1: Spawn %d agents, 3 turns each", tierName, n)
		scRes, spawned := runScenario1(ctx, obsCtx, cfg, daemon, client, metrics, obs, n)
		agents = spawned
		tr.Scenarios = append(tr.Scenarios, scRes)
		tel := sampleDaemonTelemetry(ctx, daemon, client, "after_s1")
		metrics.observeSample(tel)
		tr.Timeline = append(tr.Timeline, tel)
		checkAbort()
	}

	// Scenario 2: Sleep/wake churn (5x per agent).
	if cfg.Scenarios[2] && !aborted && len(agents) > 0 {
		cfg.logf("[%s] Scenario 2: Sleep/wake churn (%dx) across %d agents", tierName, cfg.SleepCycles, len(agents))
		scRes := runScenario2(ctx, cfg, daemon, client, metrics, obs, agents)
		tr.Scenarios = append(tr.Scenarios, scRes)
		tel := sampleDaemonTelemetry(ctx, daemon, client, "after_s2")
		metrics.observeSample(tel)
		tr.Timeline = append(tr.Timeline, tel)
		checkAbort()
	}

	// Scenario 3: Burst of N simultaneous turns across all N agents.
	if cfg.Scenarios[3] && !aborted && len(agents) > 0 {
		cfg.logf("[%s] Scenario 3: Burst of %d simultaneous turns", tierName, len(agents))
		scRes := runScenario3(ctx, cfg, daemon, client, metrics, agents)
		tr.Scenarios = append(tr.Scenarios, scRes)
		tel := sampleDaemonTelemetry(ctx, daemon, client, "after_s3")
		metrics.observeSample(tel)
		tr.Timeline = append(tr.Timeline, tel)
		checkAbort()
	}

	// Scenario 4: Daemon kill -9 mid-turn with N agents active, then restart isolated daemon.
	if cfg.Scenarios[4] && !aborted && len(agents) > 0 {
		cfg.logf("[%s] Scenario 4: Daemon SIGKILL mid-turn + restart recovery", tierName)
		obs.Stop()
		scRes := runScenario4(ctx, cfg, daemon, client, metrics, obs, agents)
		tr.Scenarios = append(tr.Scenarios, scRes)
		tel := sampleDaemonTelemetry(ctx, daemon, client, "after_s4_restart")
		metrics.observeSample(tel)
		tr.Timeline = append(tr.Timeline, tel)
		checkAbort()
	}

	// Scenario 5: Driver subprocess SIGKILL mid-turn -> auto-retry & driver reconnect.
	if cfg.Scenarios[5] && !aborted && len(agents) > 0 {
		cfg.logf("[%s] Scenario 5: Driver subprocess SIGKILL mid-turn + reconnect/auto-retry", tierName)
		scRes := runScenario5(ctx, cfg, daemon, client, metrics, agents)
		tr.Scenarios = append(tr.Scenarios, scRes)
		tel := sampleDaemonTelemetry(ctx, daemon, client, "after_s5")
		metrics.observeSample(tel)
		tr.Timeline = append(tr.Timeline, tel)
		checkAbort()
	}

	// Scenario 8 (opt-in, not part of "all"): daemon restart while agents are parked on a
	// transient driver-lost snapshot block.
	if cfg.Scenarios[8] && !aborted && len(agents) > 0 {
		cfg.logf("[%s] Scenario 8: Daemon restart while parked on transient driver-lost snapshot block", tierName)
		obs.Stop()
		scRes := runScenario8(ctx, cfg, daemon, client, metrics, agents)
		tr.Scenarios = append(tr.Scenarios, scRes)
		tel := sampleDaemonTelemetry(ctx, daemon, client, "after_s8")
		metrics.observeSample(tel)
		tr.Timeline = append(tr.Timeline, tel)
		checkAbort()
	}

	// Scenario 6: Retire all N agents & verify every sandbox is destroyed cleanly.
	obs.Stop()
	if cfg.Scenarios[6] && len(agents) > 0 {
		cfg.logf("[%s] Scenario 6: Retire all %d agents", tierName, len(agents))
		scRes := runScenario6(ctx, cfg, client, metrics, agents)
		tr.Scenarios = append(tr.Scenarios, scRes)
		if !aborted {
			checkAbort()
		}
	} else if len(agents) > 0 {
		cleanupRemaining()
	}

	// Scenario 7: End-to-end wt hook flow (wt-post-create --remote --window, 2 turns,
	// detach/re-attach, wt-pre-remove refusal, promote, wt-pre-remove + clean destroy).
	if cfg.Scenarios[7] && !aborted {
		cfg.logf("[%s] Scenario 7: End-to-end wt flow on cloud agent (private tmux)", tierName)
		scRes := runScenario7(ctx, cfg, daemon, client, metrics)
		tr.Scenarios = append(tr.Scenarios, scRes)
		tel := sampleDaemonTelemetry(ctx, daemon, client, "after_s7")
		metrics.observeSample(tel)
		tr.Timeline = append(tr.Timeline, tel)
		checkAbort()
	}

	stopSamp()
	sampWG.Wait()

	// Settle briefly with zero open SSE streams before measuring final RSS / goroutines / FDs.
	time.Sleep(1500 * time.Millisecond)
	afterTel := sampleDaemonTelemetry(ctx, daemon, client, "after_tier")
	metrics.observeSample(afterTel)
	tr.AfterTelemetry = afterTel
	tr.Timeline = append(tr.Timeline, afterTel)
	tr.Leaks = assessLeaks(beforeTel, afterTel)

	ops, errs, rate, byKind := metrics.snapshotErrorRate()
	tr.TotalOperations = ops
	tr.TotalErrors = errs
	tr.ErrorRate = rate
	tr.ErrorByKind = byKind
	tr.SpawnToReady = summarizeLatencies(metrics.spawnSamples)
	tr.TurnLatency = summarizeLatencies(metrics.turnSamples)
	tr.SnapshotLatency = summarizeLatencies(metrics.snapshotSamples)
	tr.SnapshotBytes = summarizeBytes(metrics.snapshotBytesSamples)
	tr.WakeLatency = summarizeLatencies(metrics.wakeSamples)
	tr.RehydrateLatency = summarizeLatencies(metrics.rehydrateSamples)
	tr.PeakActiveSandbox = metrics.peakSandboxes
	tr.FinalActiveSandbox = afterTel.ActiveSandboxes
	tr.PeakRSSKB = metrics.peakRSSKB
	tr.PeakGoroutines = metrics.peakGoroutines
	tr.PeakOpenFDs = metrics.peakOpenFDs

	if tr.Status == "passed" {
		for _, sc := range tr.Scenarios {
			if sc.Status == "failed" {
				tr.Status = "failed"
				break
			}
		}
	}

	// Optional external post-tier check command (e.g. read-only pod verification).
	if strings.TrimSpace(cfg.PostTierCheckCmd) != "" {
		ok, out := runExternalCheckCmd(ctx, cfg.PostTierCheckCmd)
		tr.PostTierCheckOK = &ok
		tr.PostTierCheckOut = out
		cfg.logf("[%s] post-tier external check ok=%v", tierName, ok)
	}

	tr.FinishedAt = time.Now().UTC()
	tr.DurationMS = float64(tr.FinishedAt.Sub(tr.StartedAt)) / float64(time.Millisecond)
	return tr
}

// Scenario 1: Spawn N agents, 3 turns each with distinct file writes & verified snapshots.
func runScenario1(
	ctx context.Context,
	obsCtx context.Context,
	cfg HarnessConfig,
	daemon *IsolatedDaemon,
	client *api.Client,
	metrics *tierMetrics,
	obs *sseObserverGroup,
	n int,
) (ScenarioResult, []*managedAgentState) {
	start := time.Now()
	res := ScenarioResult{
		Number:      1,
		Name:        "spawn_and_3_turns_verified_snapshots",
		Status:      "passed",
		ErrorByKind: make(map[string]int),
	}
	var mu sync.Mutex
	addErr := func(kind, msg string) {
		metrics.recordError(kind)
		mu.Lock()
		res.Errors++
		res.ErrorByKind[kind]++
		if len(res.Evidence) < 20 {
			res.Evidence = append(res.Evidence, msg)
		}
		mu.Unlock()
	}

	agents := make([]*managedAgentState, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			name := fmt.Sprintf("stress-n%d-a%02d", n, i+1)
			rel1 := fmt.Sprintf("turns/a%02d_s1_t1.txt", i+1)
			val1 := fmt.Sprintf("agent_%02d_s1_t1", i+1)
			m1 := fmt.Sprintf("s1-t1-a%02d", i+1)
			prompt1 := fmt.Sprintf("MARKER:%s WRITE:%s:%s", m1, rel1, val1)

			metrics.recordOp()
			mu.Lock()
			res.Operations++
			mu.Unlock()

			spawnStart := time.Now()
			sp, err := client.SpawnManagedAgent(ctx, api.CreateAgentRequest{
				RegisterExternalAgentReq: store.RegisterExternalAgentReq{
					Name:    name,
					Harness: "claude-code",
				},
				Managed: true,
				SpecRef: "stress-replay",
				WorkDir: daemon.RepoDir,
				Remote:  true,
				Driver:  cfg.DriverName,
				Prompt:  prompt1,
			})
			if err != nil {
				kind := classifyErrorKind(err)
				if kind == "auth_401_403" {
					metrics.markAuthStopped(err.Error())
				}
				addErr(kind, fmt.Sprintf("%s spawn failed: %v", name, err))
				return
			}
			aid := sp.Agent.ID
			obs.MarkSpawnStart(aid, spawnStart)
			obs.Watch(obsCtx, aid)

			st := &managedAgentState{
				Index:          i + 1,
				AgentID:        aid,
				Name:           name,
				CompletedTasks: make(map[string]bool),
			}
			agents[i] = st

			// Hold keepalive so agents do not idle-sleep between turns 1..3.
			if lease, kerr := client.HeartbeatAgentKeepAlive(ctx, aid, api.KeepAliveRequest{
				Owner:      "stress-harness",
				TTLSeconds: 600,
			}); kerr == nil {
				st.KeepAliveLease = lease.LeaseID
			}

			task1, det1, err := waitForTaskCompletion(ctx, client, aid, sp.FoundingTaskID, cfg.TurnTimeout, metrics)
			if err != nil {
				addErr(classifyErrorKind(err), fmt.Sprintf("%s turn 1 failed: %v", name, err))
				return
			}
			metrics.recordTurn(time.Since(spawnStart))
			if b1 := measureAgentSnapshotBytes(daemon.DataDir, aid); b1 > 0 {
				metrics.recordSnapshotBytes(b1)
			}
			st.CompletedTasks[task1.ID] = true
			if task1.SnapshotID == "" {
				addErr("snapshot_failed", fmt.Sprintf("%s turn 1 completed without snapshot_id", name))
				return
			}
			st.LastSnapshotID = task1.SnapshotID
			if det1.Environment != nil {
				st.LastSandboxID = det1.Environment.SandboxID
			}
			st.addExpectedFile(rel1, val1)
			st.addExpectedMarker(m1)

			// Turns 2 and 3.
			for turnNum := 2; turnNum <= 3; turnNum++ {
				if stop, _ := metrics.shouldAbort(n); stop {
					return
				}
				rel := fmt.Sprintf("turns/a%02d_s1_t%d.txt", i+1, turnNum)
				val := fmt.Sprintf("agent_%02d_s1_t%d", i+1, turnNum)
				marker := fmt.Sprintf("s1-t%d-a%02d", turnNum, i+1)
				prompt := fmt.Sprintf("MARKER:%s WRITE:%s:%s", marker, rel, val)

				metrics.recordOp()
				mu.Lock()
				res.Operations++
				mu.Unlock()

				beforeSnapBytes := measureAgentSnapshotBytes(daemon.DataDir, aid)
				tStart := time.Now()
				deliv, derr := client.DeliverAgentInbox(ctx, aid, orchestrator.InboxDeliverRequest{
					SenderID:   "stress-harness",
					Urgency:    "immediate",
					Body:       prompt,
					CreateTask: true,
				})
				if derr != nil {
					addErr(classifyErrorKind(derr), fmt.Sprintf("%s turn %d deliver failed: %v", name, turnNum, derr))
					return
				}
				tk, det, werr := waitForTaskCompletion(ctx, client, aid, deliv.TaskID, cfg.TurnTimeout, metrics)
				if werr != nil {
					addErr(classifyErrorKind(werr), fmt.Sprintf("%s turn %d failed: %v", name, turnNum, werr))
					return
				}
				metrics.recordTurn(time.Since(tStart))
				if delta := measureAgentSnapshotBytes(daemon.DataDir, aid) - beforeSnapBytes; delta >= 0 {
					metrics.recordSnapshotBytes(delta)
				}
				st.CompletedTasks[tk.ID] = true
				if tk.SnapshotID == "" || tk.SnapshotID == st.LastSnapshotID {
					addErr("snapshot_failed", fmt.Sprintf("%s turn %d snapshot unchanged/empty (prev=%q got=%q)", name, turnNum, st.LastSnapshotID, tk.SnapshotID))
					return
				}
				st.LastSnapshotID = tk.SnapshotID
				if det.Environment != nil {
					st.LastSandboxID = det.Environment.SandboxID
				}
				st.addExpectedFile(rel, val)
				st.addExpectedMarker(marker)
			}

			// Verify all 3 distinct files via DiffAgentWorkspaceWithOptions (with patch).
			diffRep, derr := client.DiffAgentWorkspaceWithOptions(ctx, aid, true)
			if derr != nil {
				addErr("snapshot_failed", fmt.Sprintf("%s diff failed: %v", name, derr))
				return
			}
			for _, rel := range st.sortedFilePaths() {
				if !diffContainsFile(diffRep, rel) {
					addErr("file_missing", fmt.Sprintf("%s diff missing expected file %s (snap=%s)", name, rel, diffRep.CandidateSnapshotID))
				}
			}
		}()
	}
	wg.Wait()

	var valid []*managedAgentState
	for _, a := range agents {
		if a != nil {
			valid = append(valid, a)
		}
	}
	if res.Errors > 0 {
		res.Status = "failed"
	}
	res.Notes = append(res.Notes, fmt.Sprintf("spawned=%d/%d, 3 turns + diff verified", len(valid), n))
	res.DurationMS = float64(time.Since(start)) / float64(time.Millisecond)
	return res, valid
}

// Scenario 2: Sleep/wake churn (cfg.SleepCycles x per agent), verifying workspace files and
// conversation continuity survive every single cycle.
func runScenario2(
	ctx context.Context,
	cfg HarnessConfig,
	daemon *IsolatedDaemon,
	client *api.Client,
	metrics *tierMetrics,
	obs *sseObserverGroup,
	agents []*managedAgentState,
) ScenarioResult {
	start := time.Now()
	res := ScenarioResult{
		Number:      2,
		Name:        "sleep_wake_churn_continuity",
		Status:      "passed",
		ErrorByKind: make(map[string]int),
	}
	var mu sync.Mutex
	addErr := func(kind, msg string) {
		metrics.recordError(kind)
		mu.Lock()
		res.Errors++
		res.ErrorByKind[kind]++
		if len(res.Evidence) < 25 {
			res.Evidence = append(res.Evidence, msg)
		}
		mu.Unlock()
	}

	cyclesCompleted := 0
	for cycle := 1; cycle <= cfg.SleepCycles; cycle++ {
		if stop, _ := metrics.shouldAbort(len(agents)); stop {
			res.Status = "aborted"
			break
		}
		// Release keepalives so idle_timeout sleeps every agent and destroys every sandbox.
		for _, a := range agents {
			if a.KeepAliveLease != "" {
				_ = client.ReleaseAgentKeepAlive(ctx, a.AgentID, a.KeepAliveLease)
				a.KeepAliveLease = ""
			}
		}

		// Wait for all agents to sleep cleanly (state == sleeping && sandbox_id == "").
		var sleepWG sync.WaitGroup
		for _, a := range agents {
			a := a
			sleepWG.Add(1)
			go func() {
				defer sleepWG.Done()
				if err := waitForAgentSleeping(ctx, client, a.AgentID, cfg.TurnTimeout); err != nil {
					addErr(classifyErrorKind(err), fmt.Sprintf("cycle %d %s sleep failed: %v", cycle, a.Name, err))
				}
			}()
		}
		sleepWG.Wait()
		if stop, _ := metrics.shouldAbort(len(agents)); stop {
			res.Status = "aborted"
			break
		}

		// Wake all N agents with a turn that verifies all prior workspace files + JSONL history.
		var wakeWG sync.WaitGroup
		for _, a := range agents {
			a := a
			wakeWG.Add(1)
			go func() {
				defer wakeWG.Done()
				metrics.recordOp()
				mu.Lock()
				res.Operations++
				mu.Unlock()

				priorFiles := a.sortedFilePaths()
				priorMarkers := a.markersSnapshot()
				prevSandbox := a.LastSandboxID
				prevSnap := a.LastSnapshotID

				rel := fmt.Sprintf("turns/a%02d_s2_c%d.txt", a.Index, cycle)
				val := fmt.Sprintf("agent_%02d_s2_c%d", a.Index, cycle)
				marker := fmt.Sprintf("s2-c%d-a%02d", cycle, a.Index)
				prompt := fmt.Sprintf("MARKER:%s WRITE:%s:%s CHECK_FILES:%s CHECK_HISTORY",
					marker, rel, val, strings.Join(priorFiles, ","))

				beforeSnapBytes := measureAgentSnapshotBytes(daemon.DataDir, a.AgentID)
				wakeStart := time.Now()
				obs.MarkWakeStart(a.AgentID, wakeStart)
				deliv, derr := client.DeliverAgentInbox(ctx, a.AgentID, orchestrator.InboxDeliverRequest{
					SenderID:   "stress-harness",
					Urgency:    "immediate",
					Body:       prompt,
					CreateTask: true,
				})
				if derr != nil {
					addErr(classifyErrorKind(derr), fmt.Sprintf("cycle %d %s wake deliver failed: %v", cycle, a.Name, derr))
					return
				}

				// Hold keepalive on final cycle so agents stay warm for Scenario 3 burst.
				if cycle == cfg.SleepCycles {
					if lease, kerr := client.HeartbeatAgentKeepAlive(ctx, a.AgentID, api.KeepAliveRequest{
						Owner:      "stress-harness",
						TTLSeconds: 600,
					}); kerr == nil {
						a.KeepAliveLease = lease.LeaseID
					}
				}

				tk, det, werr := waitForTaskCompletion(ctx, client, a.AgentID, deliv.TaskID, cfg.TurnTimeout, metrics)
				if werr != nil {
					addErr(classifyErrorKind(werr), fmt.Sprintf("cycle %d %s wake turn failed: %v", cycle, a.Name, werr))
					return
				}
				metrics.recordTurn(time.Since(wakeStart))
				if delta := measureAgentSnapshotBytes(daemon.DataDir, a.AgentID) - beforeSnapBytes; delta >= 0 {
					metrics.recordSnapshotBytes(delta)
				}
				a.CompletedTasks[tk.ID] = true

				// Verify fresh sandbox ID was provisioned on wake.
				newSB := ""
				if det.Environment != nil {
					newSB = det.Environment.SandboxID
				}
				if newSB != "" && prevSandbox != "" && newSB == prevSandbox {
					addErr("other", fmt.Sprintf("cycle %d %s reused old sandbox %s instead of fresh wake", cycle, a.Name, newSB))
				}
				a.LastSandboxID = newSB

				// Verify new snapshot ID.
				if tk.SnapshotID == "" || tk.SnapshotID == prevSnap {
					addErr("snapshot_failed", fmt.Sprintf("cycle %d %s snapshot did not advance (prev=%q got=%q)", cycle, a.Name, prevSnap, tk.SnapshotID))
				} else {
					a.LastSnapshotID = tk.SnapshotID
				}

				// Verify workspace files survived sleep/wake.
				wantFilesOK := fmt.Sprintf("FILES_OK=%d", len(priorFiles))
				if !strings.Contains(tk.Report, wantFilesOK) || !strings.Contains(tk.Report, "FILES_MISSING=NONE") {
					addErr("file_missing", fmt.Sprintf("cycle %d %s file check mismatch (want %s): report=%q", cycle, a.Name, wantFilesOK, truncateStr(tk.Report, 240)))
				}

				// Verify conversation continuity survived sleep/wake.
				for _, pm := range priorMarkers {
					if !strings.Contains(tk.Report, pm) {
						addErr("continuity_mismatch", fmt.Sprintf("cycle %d %s missing prior marker %q in history: report=%q", cycle, a.Name, pm, truncateStr(tk.Report, 240)))
						break
					}
				}

				a.addExpectedFile(rel, val)
				a.addExpectedMarker(marker)
			}()
		}
		wakeWG.Wait()
		cyclesCompleted = cycle
	}

	if res.Errors > 0 && res.Status == "passed" {
		res.Status = "failed"
	}
	res.Notes = append(res.Notes, fmt.Sprintf("completed %d/%d sleep/wake cycles", cyclesCompleted, cfg.SleepCycles))
	res.DurationMS = float64(time.Since(start)) / float64(time.Millisecond)
	return res
}

// Scenario 3: Burst of N simultaneous turns across all N agents.
func runScenario3(
	ctx context.Context,
	cfg HarnessConfig,
	daemon *IsolatedDaemon,
	client *api.Client,
	metrics *tierMetrics,
	agents []*managedAgentState,
) ScenarioResult {
	start := time.Now()
	res := ScenarioResult{
		Number:      3,
		Name:        "burst_simultaneous_turns",
		Status:      "passed",
		ErrorByKind: make(map[string]int),
	}
	var mu sync.Mutex
	addErr := func(kind, msg string) {
		metrics.recordError(kind)
		mu.Lock()
		res.Errors++
		res.ErrorByKind[kind]++
		if len(res.Evidence) < 20 {
			res.Evidence = append(res.Evidence, msg)
		}
		mu.Unlock()
	}

	// Ensure keepalive is held on all N agents.
	for _, a := range agents {
		if lease, kerr := client.HeartbeatAgentKeepAlive(ctx, a.AgentID, api.KeepAliveRequest{
			LeaseID:    a.KeepAliveLease,
			Owner:      "stress-harness",
			TTLSeconds: 600,
		}); kerr == nil {
			a.KeepAliveLease = lease.LeaseID
		}
	}

	barrier := make(chan struct{})
	var wg sync.WaitGroup
	for _, a := range agents {
		a := a
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-barrier
			metrics.recordOp()
			mu.Lock()
			res.Operations++
			mu.Unlock()

			rel := fmt.Sprintf("turns/a%02d_s3_burst.txt", a.Index)
			val := fmt.Sprintf("agent_%02d_s3_burst", a.Index)
			marker := fmt.Sprintf("s3-burst-a%02d", a.Index)
			prompt := fmt.Sprintf("MARKER:%s WRITE:%s:%s", marker, rel, val)

			beforeSnapBytes := measureAgentSnapshotBytes(daemon.DataDir, a.AgentID)
			tStart := time.Now()
			deliv, derr := client.DeliverAgentInbox(ctx, a.AgentID, orchestrator.InboxDeliverRequest{
				SenderID:   "stress-harness",
				Urgency:    "immediate",
				Body:       prompt,
				CreateTask: true,
			})
			if derr != nil {
				addErr(classifyErrorKind(derr), fmt.Sprintf("%s burst deliver failed: %v", a.Name, derr))
				return
			}
			tk, det, werr := waitForTaskCompletion(ctx, client, a.AgentID, deliv.TaskID, cfg.TurnTimeout, metrics)
			if werr != nil {
				addErr(classifyErrorKind(werr), fmt.Sprintf("%s burst turn failed: %v", a.Name, werr))
				return
			}
			metrics.recordTurn(time.Since(tStart))
			if delta := measureAgentSnapshotBytes(daemon.DataDir, a.AgentID) - beforeSnapBytes; delta >= 0 {
				metrics.recordSnapshotBytes(delta)
			}
			a.CompletedTasks[tk.ID] = true
			if tk.SnapshotID == "" || tk.SnapshotID == a.LastSnapshotID {
				addErr("snapshot_failed", fmt.Sprintf("%s burst snapshot unchanged/empty", a.Name))
				return
			}
			a.LastSnapshotID = tk.SnapshotID
			if det.Environment != nil {
				a.LastSandboxID = det.Environment.SandboxID
			}
			a.addExpectedFile(rel, val)
			a.addExpectedMarker(marker)

			diffRep, derr := client.DiffAgentWorkspace(ctx, a.AgentID)
			if derr != nil || !diffContainsFile(diffRep, rel) {
				addErr("file_missing", fmt.Sprintf("%s burst file %s missing in diff (err=%v)", a.Name, rel, derr))
			}
		}()
	}
	close(barrier)
	wg.Wait()

	if res.Errors > 0 {
		res.Status = "failed"
	}
	res.Notes = append(res.Notes, fmt.Sprintf("burst N=%d simultaneous turns", len(agents)))
	res.DurationMS = float64(time.Since(start)) / float64(time.Millisecond)
	return res
}

// Scenario 4: Daemon kill -9 mid-turn with N agents active, then restart isolated daemon.
// Verifies crash recovery, no lost snapshots, no double-writers, and follow-up turns succeed.
func runScenario4(
	ctx context.Context,
	cfg HarnessConfig,
	daemon *IsolatedDaemon,
	client *api.Client,
	metrics *tierMetrics,
	obs *sseObserverGroup,
	agents []*managedAgentState,
) ScenarioResult {
	start := time.Now()
	res := ScenarioResult{
		Number:      4,
		Name:        "daemon_sigkill_midturn_recovery",
		Status:      "passed",
		ErrorByKind: make(map[string]int),
	}
	var mu sync.Mutex
	addErr := func(kind, msg string) {
		metrics.recordError(kind)
		mu.Lock()
		res.Errors++
		res.ErrorByKind[kind]++
		if len(res.Evidence) < 25 {
			res.Evidence = append(res.Evidence, msg)
		}
		mu.Unlock()
	}

	preCrashFiles := make(map[string][]string, len(agents))
	for _, a := range agents {
		preCrashFiles[a.AgentID] = a.sortedFilePaths()
	}

	// Enqueue mid-turn work with SLEEP_MS:6000 across all N agents simultaneously.
	var submitWG sync.WaitGroup
	for _, a := range agents {
		a := a
		submitWG.Add(1)
		go func() {
			defer submitWG.Done()
			prompt := fmt.Sprintf("MARKER:s4-midturn-a%02d WRITE:turns/a%02d_s4_midturn.txt:midturn SLEEP_MS:6000", a.Index, a.Index)
			_, _ = client.DeliverAgentInbox(ctx, a.AgentID, orchestrator.InboxDeliverRequest{
				SenderID:   "stress-harness",
				Urgency:    "immediate",
				Body:       prompt,
				CreateTask: true,
			})
		}()
	}
	submitWG.Wait()

	// Wait until turns are actively running in-flight before SIGKILL.
	wantActive := len(agents)
	if wantActive > 6 {
		wantActive = 6 // WakeQueue default MaxActive=8; wait for >=6 concurrent active turns
	}
	observedActive := 0
	waitDeadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(waitDeadline) {
		list, err := client.ListAgents(ctx, store.AgentFilter{IncludeRetired: false})
		if err == nil {
			cnt := 0
			for _, ag := range list {
				if ag.State == store.AgentStateActive {
					cnt++
				}
			}
			if cnt > observedActive {
				observedActive = cnt
			}
			if cnt >= wantActive {
				break
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	oldPID := daemon.PID()
	res.Notes = append(res.Notes, fmt.Sprintf("SIGKILL daemon pid=%d with %d/%d agents active", oldPID, observedActive, len(agents)))

	if err := daemon.KillSIGKILL(); err != nil {
		addErr("other", fmt.Sprintf("SIGKILL daemon failed: %v", err))
		res.Status = "failed"
		res.DurationMS = float64(time.Since(start)) / float64(time.Millisecond)
		return res
	}

	// Brief pause then restart isolated daemon on identical DataDir/config/socket.
	time.Sleep(500 * time.Millisecond)
	restartStart := time.Now()
	if err := daemon.Start(ctx); err != nil {
		addErr(classifyErrorKind(err), fmt.Sprintf("restart daemon after SIGKILL failed: %v", err))
		res.Status = "failed"
		res.DurationMS = float64(time.Since(start)) / float64(time.Millisecond)
		return res
	}
	restartDur := time.Since(restartStart)
	res.Notes = append(res.Notes, fmt.Sprintf("restarted pid=%d in %.2fs", daemon.PID(), restartDur.Seconds()))

	// Wait for startup crash recovery (ReconcileRemoteAgentsOnStartup) to settle active agents.
	settleDeadline := time.Now().Add(cfg.RecoveryTimeout)
	for time.Now().Before(settleDeadline) {
		list, err := client.ListAgents(ctx, store.AgentFilter{IncludeRetired: false})
		if err == nil {
			stuckActive := 0
			for _, ag := range list {
				if ag.State == store.AgentStateActive {
					stuckActive++
				}
			}
			if stuckActive == 0 {
				break
			}
		}
		time.Sleep(500 * time.Millisecond)
	}

	// Re-attach SSE observers on the restarted daemon.
	obsCtx := obs.Start(ctx)
	for _, a := range agents {
		obs.Watch(obsCtx, a.AgentID)
	}

	// Verify: (a) no lost snapshots, (b) no double-writers (<=1 running task), (c) follow-up turns succeed.
	var verifyWG sync.WaitGroup
	for _, a := range agents {
		a := a
		verifyWG.Add(1)
		go func() {
			defer verifyWG.Done()
			metrics.recordOp()
			mu.Lock()
			res.Operations++
			mu.Unlock()

			// Check for double-writers (multiple running tasks) on this agent.
			tasks, terr := client.ListTasks(ctx, store.TaskFilter{AgentID: a.AgentID, Limit: 50})
			if terr == nil {
				runningCnt := 0
				for _, t := range tasks {
					if t.Status == store.TaskStatusRunning {
						runningCnt++
					}
				}
				if runningCnt > 1 {
					addErr("other", fmt.Sprintf("%s double-writer detected: %d running tasks after restart", a.Name, runningCnt))
				}
			}

			// Verify pre-crash snapshots survived intact via diff.
			diffRep, derr := client.DiffAgentWorkspace(ctx, a.AgentID)
			if derr != nil {
				addErr("snapshot_failed", fmt.Sprintf("%s post-crash diff failed: %v", a.Name, derr))
			} else {
				for _, rel := range preCrashFiles[a.AgentID] {
					if !diffContainsFile(diffRep, rel) {
						addErr("snapshot_failed", fmt.Sprintf("%s lost pre-crash file %s after SIGKILL (snap=%s)", a.Name, rel, diffRep.CandidateSnapshotID))
						break
					}
				}
			}

			// Submit follow-up turn and verify it succeeds cleanly with a new snapshot.
			rel := fmt.Sprintf("turns/a%02d_s4_followup.txt", a.Index)
			val := fmt.Sprintf("agent_%02d_s4_followup", a.Index)
			marker := fmt.Sprintf("s4-followup-a%02d", a.Index)
			checkList := preCrashFiles[a.AgentID]
			prompt := fmt.Sprintf("MARKER:%s WRITE:%s:%s CHECK_FILES:%s", marker, rel, val, strings.Join(checkList, ","))

			// Re-acquire keepalive on the new daemon instance so agents remain warm for Scenario 5.
			if lease, kerr := client.HeartbeatAgentKeepAlive(ctx, a.AgentID, api.KeepAliveRequest{
				Owner:      "stress-harness",
				TTLSeconds: 600,
			}); kerr == nil {
				a.KeepAliveLease = lease.LeaseID
			}

			tStart := time.Now()
			obs.MarkWakeStart(a.AgentID, tStart)
			deliv, derr := client.DeliverAgentInbox(ctx, a.AgentID, orchestrator.InboxDeliverRequest{
				SenderID:   "stress-harness",
				Urgency:    "immediate",
				Body:       prompt,
				CreateTask: true,
			})
			if derr != nil {
				addErr(classifyErrorKind(derr), fmt.Sprintf("%s s4 follow-up deliver failed: %v", a.Name, derr))
				return
			}
			tk, det, werr := waitForTaskCompletion(ctx, client, a.AgentID, deliv.TaskID, cfg.TurnTimeout, metrics)
			if werr != nil {
				addErr(classifyErrorKind(werr), fmt.Sprintf("%s s4 follow-up turn failed: %v", a.Name, werr))
				return
			}
			metrics.recordTurn(time.Since(tStart))
			a.CompletedTasks[tk.ID] = true
			if tk.SnapshotID == "" {
				addErr("snapshot_failed", fmt.Sprintf("%s s4 follow-up missing snapshot_id", a.Name))
				return
			}
			a.LastSnapshotID = tk.SnapshotID
			if det.Environment != nil {
				a.LastSandboxID = det.Environment.SandboxID
			}
			if !strings.Contains(tk.Report, "FILES_MISSING=NONE") {
				addErr("file_missing", fmt.Sprintf("%s s4 follow-up missing pre-crash files in sandbox: %q", a.Name, truncateStr(tk.Report, 200)))
			}
			a.addExpectedFile(rel, val)
			a.addExpectedMarker(marker)
		}()
	}
	verifyWG.Wait()

	if res.Errors > 0 {
		res.Status = "failed"
	}
	res.DurationMS = float64(time.Since(start)) / float64(time.Millisecond)
	return res
}

// Scenario 5: Driver subprocess SIGKILL mid-turn -> verify automatic driver reconnect
// and auto-retry recover cleanly without manual intervention.
func runScenario5(
	ctx context.Context,
	cfg HarnessConfig,
	daemon *IsolatedDaemon,
	client *api.Client,
	metrics *tierMetrics,
	agents []*managedAgentState,
) ScenarioResult {
	start := time.Now()
	res := ScenarioResult{
		Number:      5,
		Name:        "driver_sigkill_midturn_autoretry",
		Status:      "passed",
		ErrorByKind: make(map[string]int),
	}
	var mu sync.Mutex
	addErr := func(kind, msg string) {
		metrics.recordError(kind)
		mu.Lock()
		res.Errors++
		res.ErrorByKind[kind]++
		if len(res.Evidence) < 25 {
			res.Evidence = append(res.Evidence, msg)
		}
		mu.Unlock()
	}

	drvPID, found := daemon.DriverChildPID()
	if !found || drvPID <= 0 {
		addErr("other", fmt.Sprintf("could not locate driver child PID under daemon pid=%d", daemon.PID()))
		res.Status = "failed"
		res.DurationMS = float64(time.Since(start)) / float64(time.Millisecond)
		return res
	}

	// Start in-flight turns across all N agents with SLEEP_MS:6000.
	var submitWG sync.WaitGroup
	for _, a := range agents {
		a := a
		submitWG.Add(1)
		go func() {
			defer submitWG.Done()
			prompt := fmt.Sprintf("MARKER:s5-midturn-a%02d WRITE:turns/a%02d_s5_midturn.txt:midturn SLEEP_MS:6000", a.Index, a.Index)
			_, _ = client.DeliverAgentInbox(ctx, a.AgentID, orchestrator.InboxDeliverRequest{
				SenderID:   "stress-harness",
				Urgency:    "immediate",
				Body:       prompt,
				CreateTask: true,
			})
		}()
	}
	submitWG.Wait()

	wantActive := len(agents)
	if wantActive > 6 {
		wantActive = 6
	}
	observedActive := 0
	waitDeadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(waitDeadline) {
		list, err := client.ListAgents(ctx, store.AgentFilter{IncludeRetired: false})
		if err == nil {
			cnt := 0
			for _, ag := range list {
				if ag.State == store.AgentStateActive {
					cnt++
				}
			}
			if cnt > observedActive {
				observedActive = cnt
			}
			if cnt >= wantActive {
				break
			}
		}
		time.Sleep(150 * time.Millisecond)
	}

	killAt := time.Now()
	if err := syscall.Kill(drvPID, syscall.SIGKILL); err != nil {
		addErr("other", fmt.Sprintf("SIGKILL driver pid=%d failed: %v", drvPID, err))
		res.Status = "failed"
		res.DurationMS = float64(time.Since(start)) / float64(time.Millisecond)
		return res
	}
	res.Notes = append(res.Notes, fmt.Sprintf("SIGKILL driver pid=%d with %d/%d agents active", drvPID, observedActive, len(agents)))

	// Wait briefly for ErrDriverLost to propagate, then enqueue recovery turns WITHOUT
	// any manual restart/wake so some hit driver_unavailable -> launch_failed -> auto-retry!
	time.Sleep(1 * time.Second)
	recoverTasks := make(map[string]string, len(agents))
	var recMu sync.Mutex
	var recSubWG sync.WaitGroup
	for _, a := range agents {
		a := a
		recSubWG.Add(1)
		go func() {
			defer recSubWG.Done()
			metrics.recordOp()
			mu.Lock()
			res.Operations++
			mu.Unlock()

			rel := fmt.Sprintf("turns/a%02d_s5_recover.txt", a.Index)
			val := fmt.Sprintf("agent_%02d_s5_recover", a.Index)
			marker := fmt.Sprintf("s5-recover-a%02d", a.Index)
			prompt := fmt.Sprintf("MARKER:%s WRITE:%s:%s", marker, rel, val)
			deliv, derr := client.DeliverAgentInbox(ctx, a.AgentID, orchestrator.InboxDeliverRequest{
				SenderID:   "stress-harness",
				Urgency:    "immediate",
				Body:       prompt,
				CreateTask: true,
			})
			if derr != nil {
				addErr(classifyErrorKind(derr), fmt.Sprintf("%s s5 recover deliver failed: %v", a.Name, derr))
				return
			}
			recMu.Lock()
			recoverTasks[a.AgentID] = deliv.TaskID
			recMu.Unlock()
		}()
	}
	recSubWG.Wait()

	// Wait for automatic driver respawn (new PID != drvPID and status == "ok").
	reconnectDeadline := time.Now().Add(cfg.RecoveryTimeout)
	newDrvPID := 0
	driverReconnected := false
	for time.Now().Before(reconnectDeadline) {
		st, serr := client.Status(ctx)
		if serr == nil {
			for _, d := range st.SandboxDrivers {
				if d.Name == cfg.DriverName && d.State == "ok" {
					if pid, ok := daemon.DriverChildPID(); ok && pid > 0 && pid != drvPID {
						newDrvPID = pid
						driverReconnected = true
						break
					}
				}
			}
		}
		if driverReconnected {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if !driverReconnected {
		addErr("driver_lost", fmt.Sprintf("driver did not auto-reconnect within %s after SIGKILL pid=%d", cfg.RecoveryTimeout, drvPID))
	} else {
		res.Notes = append(res.Notes, fmt.Sprintf("driver auto-reconnected pid=%d in %.2fs", newDrvPID, time.Since(killAt).Seconds()))
	}

	// Wait for all N recovery turns to complete automatically via reconnect + auto-retry.
	var waitWG sync.WaitGroup
	for _, a := range agents {
		a := a
		recMu.Lock()
		tid := recoverTasks[a.AgentID]
		recMu.Unlock()
		if tid == "" {
			continue
		}
		waitWG.Add(1)
		go func() {
			defer waitWG.Done()
			rel := fmt.Sprintf("turns/a%02d_s5_recover.txt", a.Index)
			val := fmt.Sprintf("agent_%02d_s5_recover", a.Index)
			marker := fmt.Sprintf("s5-recover-a%02d", a.Index)

			// Give full RecoveryTimeout + TurnTimeout to cover health-probe (15s) + auto-retry backoff (30s) + pod boot.
			tk, det, werr := waitForTaskCompletion(ctx, client, a.AgentID, tid, cfg.RecoveryTimeout+cfg.TurnTimeout, metrics)
			if werr != nil {
				addErr(classifyErrorKind(werr), fmt.Sprintf("%s s5 auto-recovery failed: %v", a.Name, werr))
				return
			}
			a.CompletedTasks[tk.ID] = true
			if tk.SnapshotID == "" {
				addErr("snapshot_failed", fmt.Sprintf("%s s5 recovery missing snapshot_id", a.Name))
				return
			}
			a.LastSnapshotID = tk.SnapshotID
			if det.Environment != nil {
				a.LastSandboxID = det.Environment.SandboxID
			}
			a.addExpectedFile(rel, val)
			a.addExpectedMarker(marker)

			diffRep, derr := client.DiffAgentWorkspace(ctx, a.AgentID)
			if derr != nil || !diffContainsFile(diffRep, rel) {
				addErr("file_missing", fmt.Sprintf("%s s5 recovery file %s missing in diff (err=%v)", a.Name, rel, derr))
			}
		}()
	}
	waitWG.Wait()

	if res.Errors > 0 {
		res.Status = "failed"
	}
	res.DurationMS = float64(time.Since(start)) / float64(time.Millisecond)
	return res
}

// Scenario 6: Retire all N agents and verify every sandbox is destroyed cleanly.
func runScenario6(
	ctx context.Context,
	cfg HarnessConfig,
	client *api.Client,
	metrics *tierMetrics,
	agents []*managedAgentState,
) ScenarioResult {
	start := time.Now()
	res := ScenarioResult{
		Number:      6,
		Name:        "retire_all_verify_zero_sandboxes",
		Status:      "passed",
		ErrorByKind: make(map[string]int),
	}
	var mu sync.Mutex
	addErr := func(kind, msg string) {
		metrics.recordError(kind)
		mu.Lock()
		res.Errors++
		res.ErrorByKind[kind]++
		if len(res.Evidence) < 25 {
			res.Evidence = append(res.Evidence, msg)
		}
		mu.Unlock()
	}

	// Release keepalives first.
	for _, a := range agents {
		if a.KeepAliveLease != "" {
			_ = client.ReleaseAgentKeepAlive(ctx, a.AgentID, a.KeepAliveLease)
			a.KeepAliveLease = ""
		}
	}

	var wg sync.WaitGroup
	for _, a := range agents {
		a := a
		wg.Add(1)
		go func() {
			defer wg.Done()
			metrics.recordOp()
			mu.Lock()
			res.Operations++
			mu.Unlock()

			_, err := client.RetireAgentWithOptions(ctx, a.AgentID, store.RetireCascade, false)
			if err != nil {
				addErr("retire_failed", fmt.Sprintf("%s clean retire failed (%v); retrying with discard_unsnapshotted to prevent leak", a.Name, err))
				_, _ = client.RetireAgentWithOptions(ctx, a.AgentID, store.RetireCascade, true)
			}
		}()
	}
	wg.Wait()

	// Wait for active_sandboxes == 0 and reap_pending_environments == 0.
	deadline := time.Now().Add(90 * time.Second)
	finalActive := -1
	finalReap := -1
	for time.Now().Before(deadline) {
		activeCnt, reapCnt := countActiveSandboxes(ctx, client)
		finalActive = activeCnt
		finalReap = reapCnt
		if activeCnt == 0 && reapCnt == 0 {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if finalActive != 0 || finalReap != 0 {
		addErr("retire_failed", fmt.Sprintf("post-retire leftover state: active_sandboxes=%d reap_pending=%d", finalActive, finalReap))
	}
	res.Notes = append(res.Notes, fmt.Sprintf("retired=%d final_active=%d reap_pending=%d", len(agents), finalActive, finalReap))
	if res.Errors > 0 {
		res.Status = "failed"
	}
	res.DurationMS = float64(time.Since(start)) / float64(time.Millisecond)
	return res
}

// runRealismTier executes a small realism tier (e.g. 2 agents) with a real model through
// an existing configured egress profile. Stops immediately on 401/403 and NEVER reads secret files.
func runRealismTier(ctx context.Context, cfg HarnessConfig) TierReport {
	n := cfg.RealismAgents
	tierName := fmt.Sprintf("realism-n%d", n)
	tr := TierReport{
		TierName:    tierName,
		Concurrency: n,
		Mode:        "realism",
		StartedAt:   time.Now().UTC(),
		Status:      "passed",
		ErrorByKind: make(map[string]int),
	}

	rootDir, err := os.MkdirTemp("", fmt.Sprintf("yoke-stress-%s-realism-*", cfg.RunID))
	if err != nil {
		tr.Status = "failed"
		tr.AbortReason = fmt.Sprintf("mkdirtemp: %v", err)
		tr.FinishedAt = time.Now().UTC()
		return tr
	}
	if !cfg.KeepTemp {
		defer os.RemoveAll(rootDir)
	}

	mergedEnv := make(map[string]string, len(cfg.DriverEnv)+len(cfg.RealismDriverEnv))
	for k, v := range cfg.DriverEnv {
		mergedEnv[k] = v
	}
	for k, v := range cfg.RealismDriverEnv {
		mergedEnv[k] = v
	}

	daemon, err := newIsolatedDaemon(rootDir, daemonConfigSpec{
		YokeBin:                  cfg.YokeBin,
		DriverBin:                cfg.DriverBin,
		DriverName:               cfg.DriverName,
		DriverArgs:               cfg.DriverArgs,
		DriverEnv:                mergedEnv,
		DriverEnvFrom:            cfg.DriverEnvFrom,
		MinIsolation:             cfg.MinIsolation,
		RequireAttestationSource: cfg.RequireAttestationSource,
		IdleTimeout:              cfg.IdleTimeout,
		MaxActive:                cfg.MaxActive,
		AllowLoopbackReplay:      false,
		DefaultClaudeVersion:     cfg.RealismHarnessVersion,
		EgressProfile:            cfg.RealismEgressProfile,
		RealismMode:              true,
		RealismHarness:           cfg.RealismHarness,
		RealismModel:             cfg.RealismModel,
		RealismHarnessVersion:    cfg.RealismHarnessVersion,
		RealismProviderBaseURL:   cfg.RealismProviderBaseURL,
	})
	if err != nil {
		tr.Status = "failed"
		tr.AbortReason = fmt.Sprintf("init realism daemon: %v", err)
		tr.FinishedAt = time.Now().UTC()
		return tr
	}
	defer daemon.Stop()

	if err := daemon.Start(ctx); err != nil {
		tr.AbortReason = fmt.Sprintf("start realism daemon: %v", err)
		if isAuthFailureMessage(strings.ToLower(err.Error())) {
			tr.Status = "auth_stopped"
			tr.ErrorByKind["auth_401_403"]++
		} else {
			tr.Status = "failed"
			tr.ErrorByKind[classifyErrorKind(err)]++
		}
		tr.TotalErrors++
		tr.FinishedAt = time.Now().UTC()
		return tr
	}

	client := daemon.Client()
	metrics := newTierMetrics(cfg.MaxErrorRate)
	obs := newSSEObserverGroup(client, metrics)
	obsCtx := obs.Start(ctx)

	beforeTel := sampleDaemonTelemetry(ctx, daemon, client, "before_realism")
	metrics.observeSample(beforeTel)
	tr.BeforeTelemetry = beforeTel

	sc := ScenarioResult{
		Number:      1,
		Name:        "realism_real_model_turn_and_retire",
		Status:      "passed",
		ErrorByKind: make(map[string]int),
	}
	scStart := time.Now()
	var mu sync.Mutex
	addErr := func(kind, msg string) {
		metrics.recordError(kind)
		mu.Lock()
		sc.Errors++
		sc.ErrorByKind[kind]++
		sc.Evidence = append(sc.Evidence, msg)
		mu.Unlock()
	}

	agents := make([]*managedAgentState, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			name := fmt.Sprintf("realism-a%02d", i+1)
			rel := fmt.Sprintf("realism_%02d.txt", i+1)
			prompt := fmt.Sprintf("Create a file named %s containing strictly the single line OK_REALISM_%02d and then reply DONE.", rel, i+1)

			metrics.recordOp()
			mu.Lock()
			sc.Operations++
			mu.Unlock()

			tStart := time.Now()
			sp, err := client.SpawnManagedAgent(ctx, api.CreateAgentRequest{
				RegisterExternalAgentReq: store.RegisterExternalAgentReq{
					Name:    name,
					Harness: cfg.RealismHarness,
				},
				Managed:       true,
				SpecRef:       "stress-realism",
				WorkDir:       daemon.RepoDir,
				Remote:        true,
				Driver:        cfg.DriverName,
				EgressProfile: cfg.RealismEgressProfile,
				Prompt:        prompt,
			})
			if err != nil {
				kind := classifyErrorKind(err)
				if kind == "auth_401_403" {
					metrics.markAuthStopped(err.Error())
				}
				addErr(kind, fmt.Sprintf("%s spawn failed: %v", name, err))
				return
			}
			aid := sp.Agent.ID
			obs.MarkSpawnStart(aid, tStart)
			obs.Watch(obsCtx, aid)
			agents[i] = &managedAgentState{
				Index:          i + 1,
				AgentID:        aid,
				Name:           name,
				CompletedTasks: make(map[string]bool),
			}

			// Allow extra time on first boot in case pinned npm install runs in container.
			realismTimeout := cfg.TurnTimeout
			if realismTimeout < 6*time.Minute {
				realismTimeout = 6 * time.Minute
			}
			tk, _, werr := waitForTaskCompletion(ctx, client, aid, sp.FoundingTaskID, realismTimeout, metrics)
			if werr != nil {
				kind := classifyErrorKind(werr)
				if kind == "auth_401_403" {
					metrics.markAuthStopped(werr.Error())
				}
				addErr(kind, fmt.Sprintf("%s turn failed: %v", name, werr))
				return
			}
			metrics.recordTurn(time.Since(tStart))
			if b := measureAgentSnapshotBytes(daemon.DataDir, aid); b > 0 {
				metrics.recordSnapshotBytes(b)
			}
			if isAuthFailureMessage(strings.ToLower(tk.Report)) {
				metrics.markAuthStopped(truncateStr(tk.Report, 200))
				addErr("auth_401_403", fmt.Sprintf("%s model returned 401/403: %s", name, truncateStr(tk.Report, 200)))
				return
			}
			diffRep, derr := client.DiffAgentWorkspace(ctx, aid)
			if derr != nil || !diffContainsFile(diffRep, rel) {
				addErr("file_missing", fmt.Sprintf("%s diff missing %s (err=%v report=%q)", name, rel, derr, truncateStr(tk.Report, 200)))
			}
		}()
	}
	wg.Wait()
	metrics.observeSample(sampleDaemonTelemetry(ctx, daemon, client, "after_realism_turns"))
	obs.Stop()

	// Always retire all realism agents cleanly.
	var valid []*managedAgentState
	for _, a := range agents {
		if a != nil {
			valid = append(valid, a)
		}
	}
	if len(valid) > 0 {
		_ = retireAllAgents(ctx, cfg, client, valid, true)
	}

	sc.DurationMS = float64(time.Since(scStart)) / float64(time.Millisecond)
	if sc.Errors > 0 {
		sc.Status = "failed"
	}
	tr.Scenarios = append(tr.Scenarios, sc)

	time.Sleep(1500 * time.Millisecond)
	afterTel := sampleDaemonTelemetry(ctx, daemon, client, "after_realism")
	metrics.observeSample(afterTel)
	tr.AfterTelemetry = afterTel
	tr.Leaks = assessLeaks(beforeTel, afterTel)

	ops, errs, rate, byKind := metrics.snapshotErrorRate()
	tr.TotalOperations = ops
	tr.TotalErrors = errs
	tr.ErrorRate = rate
	tr.ErrorByKind = byKind
	tr.SpawnToReady = summarizeLatencies(metrics.spawnSamples)
	tr.TurnLatency = summarizeLatencies(metrics.turnSamples)
	tr.SnapshotLatency = summarizeLatencies(metrics.snapshotSamples)
	tr.SnapshotBytes = summarizeBytes(metrics.snapshotBytesSamples)
	tr.WakeLatency = summarizeLatencies(metrics.wakeSamples)
	tr.RehydrateLatency = summarizeLatencies(metrics.rehydrateSamples)
	tr.PeakActiveSandbox = metrics.peakSandboxes
	tr.FinalActiveSandbox = afterTel.ActiveSandboxes
	tr.PeakRSSKB = metrics.peakRSSKB
	tr.PeakGoroutines = metrics.peakGoroutines
	tr.PeakOpenFDs = metrics.peakOpenFDs

	if authStop, reason := metrics.isAuthStopped(); authStop {
		tr.Status = "auth_stopped"
		tr.AbortReason = reason
	} else if sc.Errors > 0 {
		tr.Status = "failed"
	}

	if strings.TrimSpace(cfg.PostTierCheckCmd) != "" {
		ok, out := runExternalCheckCmd(ctx, cfg.PostTierCheckCmd)
		tr.PostTierCheckOK = &ok
		tr.PostTierCheckOut = out
	}

	tr.FinishedAt = time.Now().UTC()
	tr.DurationMS = float64(tr.FinishedAt.Sub(tr.StartedAt)) / float64(time.Millisecond)
	return tr
}

func waitForTaskCompletion(
	ctx context.Context,
	client *api.Client,
	agentID, taskID string,
	timeout time.Duration,
	metrics *tierMetrics,
) (store.Task, store.AgentDetail, error) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return store.Task{}, store.AgentDetail{}, ctx.Err()
		}
		if authStop, reason := metrics.isAuthStopped(); authStop {
			return store.Task{}, store.AgentDetail{}, fmt.Errorf("aborted on 401/403: %s", reason)
		}

		det, derr := client.GetAgent(ctx, agentID)
		if derr == nil {
			if det.Agent.Blocked {
				payloadLower := strings.ToLower(det.Agent.BlockedPayloadJSON)
				if isAuthFailureMessage(payloadLower) {
					metrics.markAuthStopped(truncateStr(det.Agent.BlockedPayloadJSON, 240))
					return store.Task{}, det, fmt.Errorf("HTTP 401/403 blocked (%s): %s", det.Agent.BlockedKind, truncateStr(det.Agent.BlockedPayloadJSON, 240))
				}
				// Permanent launch_failed never auto-retries; fail fast instead of burning timeout.
				if det.Agent.BlockedKind == "launch_failed" && strings.Contains(payloadLower, `"permanent":true`) {
					return store.Task{}, det, fmt.Errorf("permanent launch_failed: %s", truncateStr(det.Agent.BlockedPayloadJSON, 240))
				}
				// A transient driver-unavailable snapshot block is recovered automatically after
				// the driver reconnects; keep waiting (the overall timeout still bounds it).
				transientSnapshot := det.Agent.BlockedKind == "snapshot_failed" &&
					strings.Contains(payloadLower, `"transient":true`) &&
					strings.Contains(payloadLower, `"cause":"driver_unavailable"`)
				if (det.Agent.BlockedKind == "snapshot_failed" && !transientSnapshot) || det.Agent.BlockedKind == "untrusted_harness_config" {
					return store.Task{}, det, fmt.Errorf("agent blocked (%s): %s", det.Agent.BlockedKind, truncateStr(det.Agent.BlockedPayloadJSON, 240))
				}
			}
			if det.Environment != nil && isAuthFailureMessage(strings.ToLower(det.Environment.LastError)) {
				metrics.markAuthStopped(truncateStr(det.Environment.LastError, 240))
				return store.Task{}, det, fmt.Errorf("environment auth failure: %s", det.Environment.LastError)
			}
		}

		tasks, terr := client.ListTasks(ctx, store.TaskFilter{AgentID: agentID, Limit: 50})
		if terr == nil {
			for _, t := range tasks {
				if t.ID != taskID {
					continue
				}
				switch t.Status {
				case store.TaskStatusCompleted:
					if derr != nil {
						det, _ = client.GetAgent(ctx, agentID)
					}
					return t, det, nil
				case store.TaskStatusFailed, store.TaskStatusCanceled, store.TaskStatusRejected:
					if isAuthFailureMessage(strings.ToLower(t.Report)) {
						metrics.markAuthStopped(truncateStr(t.Report, 240))
					}
					return t, det, fmt.Errorf("task %s %s (outcome=%s): %s", t.ID, t.Status, t.Outcome, truncateStr(t.Report, 240))
				}
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	det, _ := client.GetAgent(ctx, agentID)
	envInfo := ""
	if det.Environment != nil {
		envInfo = fmt.Sprintf(" env_state=%s sb=%s last_err=%q", det.Environment.State, det.Environment.SandboxID, truncateStr(det.Environment.LastError, 160))
	}
	return store.Task{}, det, fmt.Errorf("timeout after %s waiting for task %s (agent_state=%s blocked=%v kind=%s%s)",
		timeout, taskID, det.Agent.State, det.Agent.Blocked, det.Agent.BlockedKind, envInfo)
}

func waitForAgentSleeping(ctx context.Context, client *api.Client, agentID string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		det, err := client.GetAgent(ctx, agentID)
		if err == nil {
			sbID := ""
			envState := ""
			if det.Environment != nil {
				sbID = strings.TrimSpace(det.Environment.SandboxID)
				envState = det.Environment.State
			}
			if det.Agent.State == store.AgentStateSleeping && (sbID == "" || envState == "suspended") {
				return nil
			}
			if envState == "degraded" && det.Agent.Blocked && det.Agent.BlockedKind == "snapshot_failed" {
				return fmt.Errorf("agent entered degraded snapshot_failed while sleeping: %s", truncateStr(det.Agent.BlockedPayloadJSON, 200))
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	det, _ := client.GetAgent(ctx, agentID)
	sb := ""
	envState := ""
	if det.Environment != nil {
		sb = det.Environment.SandboxID
		envState = det.Environment.State
	}
	return fmt.Errorf("timeout waiting for agent %s sleeping (state=%s env_state=%s sandbox=%q)", agentID, det.Agent.State, envState, sb)
}

func retireAllAgents(ctx context.Context, cfg HarnessConfig, client *api.Client, agents []*managedAgentState, allowDiscardFallback bool) error {
	var wg sync.WaitGroup
	var firstErr error
	var mu sync.Mutex
	for _, a := range agents {
		if a == nil {
			continue
		}
		a := a
		wg.Add(1)
		go func() {
			defer wg.Done()
			if a.KeepAliveLease != "" {
				_ = client.ReleaseAgentKeepAlive(ctx, a.AgentID, a.KeepAliveLease)
				a.KeepAliveLease = ""
			}
			_, err := client.RetireAgentWithOptions(ctx, a.AgentID, store.RetireCascade, false)
			if err != nil && allowDiscardFallback {
				_, err = client.RetireAgentWithOptions(ctx, a.AgentID, store.RetireCascade, true)
			}
			if err != nil {
				mu.Lock()
				if firstErr == nil {
					firstErr = err
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		active, reap := countActiveSandboxes(ctx, client)
		if active == 0 && reap == 0 {
			break
		}
		time.Sleep(400 * time.Millisecond)
	}
	return firstErr
}

func countActiveSandboxes(ctx context.Context, client *api.Client) (active int, reapPending int) {
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if details, err := client.ListManagedAgentDetails(probeCtx, false); err == nil {
		for _, d := range details {
			if d.Environment != nil && d.Environment.Kind == store.EnvKindRemoteSandbox && strings.TrimSpace(d.Environment.SandboxID) != "" {
				active++
			}
		}
	}
	if st, err := client.Status(probeCtx); err == nil {
		reapPending = len(st.ReapPendingEnvironments)
	}
	return active, reapPending
}

func sampleDaemonTelemetry(ctx context.Context, daemon *IsolatedDaemon, client *api.Client, label string) DaemonTelemetry {
	pid := daemon.PID()
	drvPID, _ := daemon.DriverChildPID()
	rssKB, fds, ok := readProcSample(pid)
	tel := DaemonTelemetry{
		Label:        label,
		Timestamp:    time.Now().UTC(),
		DaemonPID:    pid,
		DriverPID:    drvPID,
		RSSKB:        rssKB,
		OpenFDs:      fds,
		ProcSampleOK: ok,
	}
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if st, err := client.Status(probeCtx); err == nil {
		tel.Goroutines = st.Goroutines
		tel.ReapPending = len(st.ReapPendingEnvironments)
	}
	if details, err := client.ListManagedAgentDetails(probeCtx, false); err == nil {
		for _, d := range details {
			if d.Environment != nil && d.Environment.Kind == store.EnvKindRemoteSandbox && strings.TrimSpace(d.Environment.SandboxID) != "" {
				tel.ActiveSandboxes++
			}
		}
	}
	return tel
}

func diffContainsFile(rep workspace.DiffReport, rel string) bool {
	want := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(rel)), "./")
	for _, ch := range rep.Changes {
		got := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(ch.Path)), "./")
		if got == want && ch.Action != "delete" {
			return true
		}
	}
	return false
}

func runExternalCheckCmd(ctx context.Context, cmdStr string) (bool, string) {
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, "sh", "-c", cmdStr)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return false, fmt.Sprintf("exit err: %v\n%s", err, string(out))
	}
	return true, string(out)
}

func truncateStr(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

func parseIntListCSV(raw string) ([]int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		v, err := strconv.Atoi(p)
		if err != nil {
			return nil, fmt.Errorf("invalid integer %q: %w", p, err)
		}
		out = append(out, v)
	}
	return out, nil
}

func parseScenarioSet(raw string) (map[int]bool, error) {
	raw = strings.TrimSpace(strings.ToLower(raw))
	if raw == "" || raw == "all" {
		return map[int]bool{1: true, 2: true, 3: true, 4: true, 5: true, 6: true, 7: true}, nil
	}
	nums, err := parseIntListCSV(raw)
	if err != nil {
		return nil, err
	}
	out := make(map[int]bool, len(nums))
	for _, n := range nums {
		if n < 1 || n > 8 {
			return nil, fmt.Errorf("scenario number %d out of range (1..8)", n)
		}
		out[n] = true
	}
	if len(out) == 0 {
		return nil, errors.New("at least one scenario (1..8) must be selected")
	}
	return out, nil
}
