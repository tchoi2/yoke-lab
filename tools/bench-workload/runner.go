package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/tchoi2/yoke/internal/executor"
)

// RunConfig holds all parameters for a bench-workload run invocation.
type RunConfig struct {
	TargetName           string
	DriverBin            string
	DriverArgs           []string
	ExternalDriver       ExternalDriverConfig
	CorpusPath           string
	TracesDir            string
	MirrorDir            string
	CacheDir             string
	RemoteCacheDir       string
	CredCallURL          string
	Repos                []string
	Phases               []string
	Reps                 int
	Seed                 int64
	Smoke                bool
	DedicatedHost        bool
	AllowDynamicGovernor bool
	Toggles              ToggleSet
	OutPath              string
	BootstrapIters       int
	Probe                HostProbe
	LogOut               io.Writer
}

type cellAccumulator struct {
	mu          sync.Mutex
	repoID      string
	sha         string
	traceSHA256 string
	toolchain   map[string]string
	phase       string
	toggles     ToggleSet
	status      string
	invalidWhy  string
	coldMS      []float64
	warmMS      []float64
	rpcOverMS   []float64
	netIn       int64
	netOut      int64
	diskBytes   int64
	guestPeak   int64
	hostPeak    int64
	gwTTFB      []float64
	gwGapP50    []float64
	gwGapP95    []float64
	gwBPS       []float64
	gwBytes     int64

	sleepTier      string
	sleepResFrom   string
	sleepSuspMS    []float64
	sleepResMS     []float64
	sleepExecMS    []float64
	sleepHeldMem   int64
	sleepHeldDisk  int64
	sleepPlacement string
	sleepStandby   *bool
	sleepGenOK     bool
}

func (a *cellAccumulator) cellID() string {
	return fmt.Sprintf("%s/%s/img=%s/dep=%s/git=%s/build=%s/cred=%s/size=%s/n=%d",
		a.repoID, a.phase, a.toggles.Image, a.toggles.DepCache, a.toggles.Git,
		a.toggles.BuildCache, a.toggles.Cred, a.toggles.Size, a.toggles.Concurrency)
}

func (a *cellAccumulator) finalize(seed int64, bootIters int) CellResult {
	a.mu.Lock()
	defer a.mu.Unlock()

	buckets := SampleBuckets{
		Cold: append([]float64(nil), a.coldMS...),
		Warm: append([]float64(nil), a.warmMS...),
	}
	if buckets.Cold == nil {
		buckets.Cold = []float64{}
	}
	if buckets.Warm == nil {
		buckets.Warm = []float64{}
	}
	all := buckets.AllSamples()
	sum := SummarizeSamples(all, seed, bootIters)

	var rpcP50 float64
	if len(a.rpcOverMS) > 0 {
		s := append([]float64(nil), a.rpcOverMS...)
		sort.Float64s(s)
		rpcP50 = roundTo(PercentileSorted(s, 0.50), 3)
	}

	var gwStats *GatewayStreamStats
	if len(a.gwTTFB) > 0 {
		sTTFB := append([]float64(nil), a.gwTTFB...)
		sG50 := append([]float64(nil), a.gwGapP50...)
		sG95 := append([]float64(nil), a.gwGapP95...)
		sBPS := append([]float64(nil), a.gwBPS...)
		sort.Float64s(sTTFB)
		sort.Float64s(sG50)
		sort.Float64s(sG95)
		sort.Float64s(sBPS)
		gwStats = &GatewayStreamStats{
			TTFBMSP50:          roundTo(PercentileSorted(sTTFB, 0.50), 3),
			InterChunkGapP50MS: roundTo(PercentileSorted(sG50, 0.50), 3),
			InterChunkGapP95MS: roundTo(PercentileSorted(sG95, 0.50), 3),
			ThroughputBPSP50:   roundTo(PercentileSorted(sBPS, 0.50), 1),
			BytesTransferred:   a.gwBytes,
		}
	}

	var sleepStats *SleepWakeMetrics
	if len(a.sleepResMS) > 0 {
		sSusp := append([]float64(nil), a.sleepSuspMS...)
		sRes := append([]float64(nil), a.sleepResMS...)
		sExec := append([]float64(nil), a.sleepExecMS...)
		sort.Float64s(sSusp)
		sort.Float64s(sRes)
		sort.Float64s(sExec)
		sleepStats = &SleepWakeMetrics{
			Tier:              a.sleepTier,
			ResumedFromTier:   a.sleepResFrom,
			SuspendMSP50:      roundTo(PercentileSorted(sSusp, 0.50), 3),
			ResumeMSP50:       roundTo(PercentileSorted(sRes, 0.50), 3),
			FirstExecMSP50:    roundTo(PercentileSorted(sExec, 0.50), 3),
			HeldMemoryBytes:   a.sleepHeldMem,
			HeldDiskBytes:     a.sleepHeldDisk,
			PlacementKey:      a.sleepPlacement,
			StandbySlotUsed:   a.sleepStandby,
			GenerationMatched: a.sleepGenOK,
		}
	}

	status := a.status
	if status == "" {
		if len(all) > 0 {
			status = "ok"
		} else {
			status = "skipped"
		}
	}

	return CellResult{
		CellID:           a.cellID(),
		Repo:             a.repoID,
		SHA:              a.sha,
		TraceSHA256:      a.traceSHA256,
		Toolchain:        a.toolchain,
		Phase:            a.phase,
		Toggles:          a.toggles,
		Status:           status,
		SamplesMS:        buckets,
		Summary:          sum,
		Bytes:            ByteMetrics{NetIn: a.netIn, NetOut: a.netOut, Disk: a.diskBytes},
		RSS:              RSSMetrics{GuestPeakBytes: a.guestPeak, HostPeakBytes: a.hostPeak},
		RPCOverheadMSP50: rpcP50,
		GatewayStream:    gwStats,
		SleepWake:        sleepStats,
		InvalidReason:    a.invalidWhy,
	}
}

// RunBenchmark executes the workload benchmark according to cfg and returns a
// yoke.bench.results/v1 ResultsReport.
func RunBenchmark(ctx context.Context, cfg RunConfig) (*ResultsReport, error) {
	if cfg.LogOut == nil {
		cfg.LogOut = os.Stderr
	}
	if cfg.Probe == nil {
		cfg.Probe = NewDefaultHostProbe()
	}
	if cfg.BootstrapIters <= 0 {
		cfg.BootstrapIters = DefaultBootstrapIters
	}
	cfg.Toggles = normalizeToggleSet(cfg.Toggles)
	if err := validateToggleSet(cfg.Toggles); err != nil {
		return nil, err
	}

	// Load and validate corpus manifest + selected repos.
	manifest, err := LoadCorpusManifest(cfg.CorpusPath)
	if err != nil {
		return nil, err
	}
	selectedRepos, err := selectCorpusRepos(manifest, cfg.Repos)
	if err != nil {
		return nil, err
	}

	requestedPhases := cfg.Phases
	if len(requestedPhases) == 0 {
		requestedPhases = append([]string(nil), DefaultP1Phases...)
	}
	for _, p := range requestedPhases {
		if !ValidPhases[p] {
			return nil, fmt.Errorf("unknown phase %q", p)
		}
	}

	// Quiet-host preflight (Section 6.5): evaluate and enforce fail-closed BEFORE
	// launching any sandbox or mirror infrastructure.
	pfCfg := DefaultPreflightConfig()
	pfCfg.AllowDynamicGovernor = cfg.AllowDynamicGovernor
	snap, err := cfg.Probe.Sample()
	if err != nil {
		return nil, fmt.Errorf("quiet-host preflight sample failed (failing closed): %w", err)
	}
	hostInfo := EvaluatePreflight(snap, pfCfg)
	if err := CheckExecutionModeWithConcurrency(hostInfo.Preflight, cfg.Smoke, cfg.DedicatedHost, len(selectedRepos), cfg.Reps, cfg.Toggles.Concurrency); err != nil {
		return nil, err
	}

	// Load and validate all selected traces up front.
	traces := make(map[string]*Trace, len(selectedRepos))
	needLocalMirror := strings.TrimSpace(cfg.ExternalDriver.MirrorURL) == ""
	for _, r := range selectedRepos {
		tp := manifest.ResolveTracePath(r, cfg.TracesDir)
		tr, err := LoadTraceFile(tp)
		if err != nil {
			return nil, fmt.Errorf("load trace for %q: %w", r.ID, err)
		}
		traces[r.ID] = tr
		if needLocalMirror {
			barePath := MirrorGitBarePath(cfg.MirrorDir, r.ID)
			if _, serr := os.Stat(filepath.Join(barePath, "HEAD")); serr != nil {
				return nil, fmt.Errorf("missing bare git mirror %q for %q (run 'bench-workload prep-mirror --mirror-dir %s --repo %s')",
					barePath, r.ID, cfg.MirrorDir, r.ID)
			}
		}
	}

	targetKind := strings.ToLower(strings.TrimSpace(cfg.TargetName))
	var (
		mirrorSrv *MirrorServer
		fakeModel *FakeModelServer
		gwBroker  *brokerCloser
		target    Target
	)

	if targetKind == "driver" || targetKind == "external" {
		extCfg := cfg.ExternalDriver
		if extCfg.Bin == "" {
			extCfg.Bin = cfg.DriverBin
		}
		if len(extCfg.Args) == 0 && len(cfg.DriverArgs) > 0 {
			extCfg.Args = append([]string(nil), cfg.DriverArgs...)
		}
		if extCfg.MirrorDir == "" {
			extCfg.MirrorDir = cfg.MirrorDir
		}
		if extCfg.CredCallURL == "" {
			extCfg.CredCallURL = cfg.CredCallURL
		}
		target, err = NewExternalDriverTarget(ctx, extCfg)
		if err != nil {
			return nil, err
		}
		defer func() { _ = target.Close() }()
	} else {
		// Start local mirror server, fake model server, and gateway EgressBroker.
		mirrorSrv, err = StartMirrorServer(cfg.MirrorDir)
		if err != nil {
			return nil, err
		}
		defer func() { _ = mirrorSrv.Close() }()

		fakeModel, err = StartFakeModelServer()
		if err != nil {
			return nil, err
		}
		defer func() { _ = fakeModel.Close() }()

		gwDir, gerr := os.MkdirTemp("", "bench-gw-*")
		if gerr != nil {
			return nil, gerr
		}
		defer func() { _ = os.RemoveAll(gwDir) }()
		if err := os.Chmod(gwDir, 0o700); err != nil {
			return nil, err
		}

		gb, gberr := StartGatewayBroker(filepath.Join(gwDir, "gateway.sock"), fakeModel)
		if gberr != nil {
			return nil, gberr
		}
		gwBroker = &brokerCloser{closeFn: gb.Close}
		defer func() { _ = gwBroker.closeFn() }()

		switch targetKind {
		case "fake", "fake-driver":
			target, err = NewFakeTarget(ctx, cfg.DriverBin, cfg.DriverArgs, cfg.CredCallURL, mirrorSrv, fakeModel, gb)
		case "bwrap":
			target, err = NewBwrapTarget(ctx, cfg.CredCallURL, mirrorSrv, fakeModel, gb)
		default:
			return nil, fmt.Errorf("unsupported target %q (want fake, bwrap, or driver)", cfg.TargetName)
		}
		if err != nil {
			return nil, err
		}
		defer func() { _ = target.Close() }()
	}

	// Prepare optional persistent cache root (reused across reps, or across CLI
	// invocations when --cache-dir is provided) for local-cache / tenant-volume / hardlink-store.
	cacheRoot, cleanupCache, err := resolvePersistentCacheRoot(cfg.CacheDir, cfg.Toggles)
	if err != nil {
		return nil, err
	}
	if cleanupCache != nil {
		defer cleanupCache()
	}

	// Expand PH2 into advertised + unadvertised sleep tiers when driver advertises SleepTiers.
	driverInfoInit := target.DriverInfo()
	phases := expandPhasesForDriver(requestedPhases, driverInfoInit)

	// Initialize per-(repo, phase) cell accumulators.
	accMap := make(map[accKey]*cellAccumulator, len(selectedRepos)*len(phases))
	var accOrder []accKey
	for _, r := range selectedRepos {
		tr := traces[r.ID]
		for _, p := range phases {
			k := accKey{repo: r.ID, phase: p}
			accOrder = append(accOrder, k)
			accMap[k] = &cellAccumulator{
				repoID:      r.ID,
				sha:         r.SHA,
				traceSHA256: tr.SHA256,
				toolchain:   r.Toolchain,
				phase:       p,
				toggles:     cfg.Toggles,
			}
		}
	}

	// Build seeded schedule: per repetition wave (rep 1 = cold, reps 2..N = warm),
	// shuffle repo order deterministically using cfg.Seed (Section 6.2).
	rng := rand.New(rand.NewSource(cfg.Seed))
	type runItem struct {
		repo RepoEntry
		rep  int
	}
	var schedule []runItem
	for rep := 1; rep <= cfg.Reps; rep++ {
		perm := rng.Perm(len(selectedRepos))
		for _, idx := range perm {
			schedule = append(schedule, runItem{repo: selectedRepos[idx], rep: rep})
		}
	}

	startedAt := time.Now().UTC()
	runID := fmt.Sprintf("bench-%s-%s", target.Name(), startedAt.Format("20060102T150405Z"))
	var (
		traceSumsMu        sync.Mutex
		traceSums          []TraceRunSum
		aborted            bool
		totalSandboxes     int
		succeededSandboxes int
		peakGuestAll       int64
		peakHostAll        int64
		runWallStart       = time.Now()
	)

	advertisedTiers := make(map[string]bool, len(driverInfoInit.Capabilities.SleepTiers))
	for _, st := range driverInfoInit.Capabilities.SleepTiers {
		advertisedTiers[st] = true
	}

	for itemIdx, item := range schedule {
		if aborted {
			break
		}
		// Section 6.5 item 2: re-check quiet-host preflight between repetitions in matrix mode.
		if itemIdx > 0 && !cfg.Smoke && !cfg.DedicatedHost {
			if _, werr := WaitForQuietHost(ctx, cfg.Probe, pfCfg); werr != nil {
				_, _ = fmt.Fprintf(cfg.LogOut, "bench-workload: aborting matrix run: %v\n", werr)
				aborted = true
				for _, k := range accOrder {
					acc := accMap[k]
					acc.mu.Lock()
					if acc.status == "" {
						acc.status = "aborted"
						acc.invalidWhy = werr.Error()
					}
					acc.mu.Unlock()
				}
				break
			}
		}

		_, _ = fmt.Fprintf(cfg.LogOut, "bench-workload: [%d/%d] target=%s repo=%s rep=%d/%d concurrency=%d\n",
			itemIdx+1, len(schedule), target.Name(), item.repo.ID, item.rep, cfg.Reps, cfg.Toggles.Concurrency)

		var roPaths []string
		if cfg.Toggles.Git == "reference" && target.Name() == "bwrap" && mirrorSrv != nil {
			roPaths = append(roPaths, MirrorGitBarePath(mirrorSrv.MirrorDir(), item.repo.ID))
		}

		// For bwrap with persistent caches, mount a shared persistent HomeDir RW.
		bwrapHomeDir := ""
		if target.Name() == "bwrap" && cacheRoot != "" &&
			(cfg.Toggles.DepCache == "tenant-volume" || cfg.Toggles.BuildCache == "local-cache") {
			bwrapHomeDir = filepath.Join(cacheRoot, "bwrap-home")
			_ = os.MkdirAll(bwrapHomeDir, 0o755)
		}

		concurrency := cfg.Toggles.Concurrency
		var wg sync.WaitGroup
		wg.Add(concurrency)

		for workerIdx := 0; workerIdx < concurrency; workerIdx++ {
			wIdx := workerIdx
			go func() {
				defer wg.Done()

				traceStart := time.Now()
				session, serr := target.NewSession(ctx, SessionConfig{
					Repo:        item.repo,
					RepoID:      item.repo.ID,
					Rep:         item.rep,
					WorkerIndex: wIdx,
					Toggles:     cfg.Toggles,
					ROPaths:     roPaths,
					HomeDir:     bwrapHomeDir,
				})

				traceSumsMu.Lock()
				totalSandboxes++
				traceSumsMu.Unlock()

				if serr != nil {
					if acc := accMap[accKey{repo: item.repo.ID, phase: "PH1"}]; acc != nil {
						acc.mu.Lock()
						acc.status = "invalid"
						acc.invalidWhy = serr.Error()
						acc.mu.Unlock()
					}
					for _, p := range phases {
						if p == "PH1" {
							continue
						}
						if pa := accMap[accKey{repo: item.repo.ID, phase: p}]; pa != nil {
							pa.mu.Lock()
							if pa.status == "" {
								pa.status = "invalid"
								pa.invalidWhy = "prerequisite phase PH1 failed"
							}
							pa.mu.Unlock()
						}
					}
					return
				}
				defer func() {
					if cerr := session.Close(ctx); cerr != nil {
						_, _ = fmt.Fprintf(cfg.LogOut, "bench-workload: warning: close session %s rep=%d w=%d: %v\n", item.repo.ID, item.rep, wIdx, cerr)
					}
				}()

				// Stage frozen lockfile into workspace before PH4 (outside timed phases).
				if lockPath := manifest.ResolveLockfilePath(item.repo); lockPath != "" {
					rawLock, rerr := os.ReadFile(lockPath)
					if rerr != nil {
						markRepoInvalid(accMap, item.repo.ID, phases, fmt.Sprintf("read lockfile %q: %v", lockPath, rerr))
						return
					}
					if _, uerr := session.Executor().Upload(ctx, executor.UploadReq{
						DestPath: ".bench-lock.txt",
						Data:     rawLock,
						Mode:     0o644,
						SHA256:   item.repo.LockfileSHA256,
					}); uerr != nil {
						markRepoInvalid(accMap, item.repo.ID, phases, fmt.Sprintf("upload lockfile for %q: %v", item.repo.ID, uerr))
						return
					}
				}

				vars := map[string]string{
					"WORKDIR":       session.WorkDir(),
					"HOME":          session.HomeDir(),
					"CORPUS_MIRROR": session.MirrorBaseURL(),
				}

				// For --git=worktree, prepare shared clone inside the sandbox before timed PH3
				// so PH3 measures `git worktree add` directly (proposal Section 5.3).
				if cfg.Toggles.Git == "worktree" {
					if werr := prepareSharedWorktreeClone(ctx, session, item.repo, vars); werr != nil {
						markRepoInvalid(accMap, item.repo.ID, phases, fmt.Sprintf("prepare shared worktree clone: %v", werr))
						return
					}
				}

				_, stepsByPhase := traces[item.repo.ID].StepsByPhase()
				var (
					sumPhasesMS float64
					ttfuMS      float64
					failedPhase string
					phaseDursMS = make(map[string]float64, len(phases))
					cacheCtx    = toggleCacheContext{
						targetName:     target.Name(),
						cacheRoot:      cacheRoot,
						remoteCacheDir: strings.TrimSpace(cfg.RemoteCacheDir),
						workDir:        session.WorkDir(),
						homeDir:        session.HomeDir(),
						refBarePath:    session.ReferenceGitBarePath(item.repo.ID),
						explicitCache:  strings.TrimSpace(cfg.CacheDir) != "",
						workerIdx:      wIdx,
						concurrency:    concurrency,
					}
				)

				for _, phase := range phases {
					acc := accMap[accKey{repo: item.repo.ID, phase: phase}]

					// ---- PH1: recorded during session creation ----
					if phase == "PH1" {
						wallMS := session.PH1WallMS()
						execMS := session.PH1ExecMS()
						acc.mu.Lock()
						recordLatencySample(acc, item.rep, wallMS)
						if wallMS >= execMS {
							acc.rpcOverMS = append(acc.rpcOverMS, wallMS-execMS)
						}
						if acc.status != "invalid" {
							acc.status = "ok"
						}
						acc.mu.Unlock()
						phaseDursMS[phase] = wallMS
						sumPhasesMS += wallMS
						continue
					}

					// ---- PH2 / PH2:<tier>: sleep/wake cycle per advertised tier ----
					if phase == "PH2" || strings.HasPrefix(phase, "PH2:") {
						runPH2Phase(ctx, session, acc, driverInfoInit, advertisedTiers, phase, item.rep, &phaseDursMS, &sumPhasesMS, cfg.LogOut)
						continue
					}

					// ---- PH10: credentialed egress call ----
					if phase == "PH10" {
						runPH10Phase(ctx, session, acc, stepsByPhase["PH10"], vars, item.rep, &phaseDursMS, &sumPhasesMS, cfg.LogOut)
						continue
					}

					steps := stepsByPhase[phase]
					if len(steps) == 0 {
						acc.mu.Lock()
						if acc.status == "" {
							acc.status = "skipped"
							acc.invalidWhy = fmt.Sprintf("no %s steps in trace", phase)
						}
						acc.mu.Unlock()
						continue
					}

					if failedPhase != "" && phase != "PH9" {
						acc.mu.Lock()
						acc.status = "invalid"
						if acc.invalidWhy == "" {
							acc.invalidWhy = fmt.Sprintf("prerequisite phase %s failed", failedPhase)
						}
						acc.mu.Unlock()
						continue
					}

					// PH9 on external drivers without a reachable --gateway-url skips cleanly.
					if phase == "PH9" {
						if ok, reason := session.SupportsModelCall(); !ok {
							acc.mu.Lock()
							if acc.status == "" {
								acc.status = "skipped"
								acc.invalidWhy = reason
							}
							acc.mu.Unlock()
							continue
						}
					}

					session.ResetPhaseMetrics()
					diskBefore := session.MeasureWorkspaceDiskBytes(ctx)

					// Expand toggle transforms (may add sparse-checkout step after clone).
					expandedSteps, terr := expandToggleSteps(steps, cfg.Toggles, item.repo, cacheCtx)
					if terr != nil {
						acc.mu.Lock()
						acc.status = "invalid"
						acc.invalidWhy = terr.Error()
						acc.mu.Unlock()
						failedPhase = phase
						continue
					}

					phaseStart := time.Now()
					var (
						execDurTotal time.Duration
						phaseErr     error
						gwProbeRes   *ModelProbeResult
					)

					for stepIdx, st := range expandedSteps {
						stepExecDur, pr, serr := executeTraceStep(ctx, session, st, vars)
						execDurTotal += stepExecDur
						if pr != nil {
							gwProbeRes = pr
						}
						if serr != nil {
							phaseErr = fmt.Errorf("step %d (%s): %w", stepIdx+1, st.Op, serr)
							break
						}
					}

					phaseWall := time.Since(phaseStart)
					phaseWallMS := float64(phaseWall.Microseconds()) / 1000.0
					netIn, netOut, guestPeak, hostPeak := session.SnapshotPhaseMetrics(ctx)
					var diskDelta int64
					if after := session.MeasureWorkspaceDiskBytes(ctx); after > diskBefore {
						diskDelta = after - diskBefore
					}

					traceSumsMu.Lock()
					if guestPeak > peakGuestAll {
						peakGuestAll = guestPeak
					}
					if hostPeak > peakHostAll {
						peakHostAll = hostPeak
					}
					traceSumsMu.Unlock()

					if phaseErr != nil {
						acc.mu.Lock()
						acc.status = "invalid"
						acc.invalidWhy = phaseErr.Error()
						acc.mu.Unlock()
						failedPhase = phase
						_, _ = fmt.Fprintf(cfg.LogOut, "bench-workload: INVALID %s/%s rep=%d w=%d: %v\n", item.repo.ID, phase, item.rep, wIdx, phaseErr)
						continue
					}

					acc.mu.Lock()
					recordLatencySample(acc, item.rep, phaseWallMS)
					execMS := float64(execDurTotal.Microseconds()) / 1000.0
					if phaseWallMS >= execMS {
						acc.rpcOverMS = append(acc.rpcOverMS, phaseWallMS-execMS)
					} else {
						acc.rpcOverMS = append(acc.rpcOverMS, 0)
					}
					acc.netIn += netIn
					acc.netOut += netOut
					acc.diskBytes += diskDelta
					if guestPeak > acc.guestPeak {
						acc.guestPeak = guestPeak
					}
					if hostPeak > acc.hostPeak {
						acc.hostPeak = hostPeak
					}
					if gwProbeRes != nil {
						acc.gwTTFB = append(acc.gwTTFB, gwProbeRes.TTFBMS)
						acc.gwGapP50 = append(acc.gwGapP50, gwProbeRes.InterChunkP50MS)
						acc.gwGapP95 = append(acc.gwGapP95, gwProbeRes.InterChunkP95MS)
						acc.gwBPS = append(acc.gwBPS, gwProbeRes.ThroughputBPS)
						acc.gwBytes += gwProbeRes.Bytes
					}
					if acc.status != "invalid" {
						acc.status = "ok"
					}
					acc.mu.Unlock()
					phaseDursMS[phase] = phaseWallMS
					sumPhasesMS += phaseWallMS
				}

				totalTraceMS := float64(time.Since(traceStart).Microseconds()) / 1000.0
				for _, p := range []string{"PH1", "PH3", "PH4", "PH5", "PH6a"} {
					ttfuMS += phaseDursMS[p]
				}
				overheadMS := totalTraceMS - sumPhasesMS
				if overheadMS < 0 {
					overheadMS = 0
				}

				traceSumsMu.Lock()
				if failedPhase == "" {
					succeededSandboxes++
				}
				traceSums = append(traceSums, TraceRunSum{
					Repo:                item.repo.ID,
					Rep:                 item.rep,
					TotalTraceMS:        roundTo(totalTraceMS, 3),
					SumPhasesMS:         roundTo(sumPhasesMS, 3),
					RunnerOverheadMS:    roundTo(overheadMS, 3),
					TimeToFirstUsefulMS: roundTo(ttfuMS, 3),
				})
				traceSumsMu.Unlock()
			}()
		}
		wg.Wait()
	}

	totalWallMS := float64(time.Since(runWallStart).Microseconds()) / 1000.0
	var throughput float64
	if totalWallMS > 0 {
		throughput = float64(succeededSandboxes) / (totalWallMS / 1000.0)
	}
	concSum := &ConcurrencySummary{
		Concurrency:            cfg.Toggles.Concurrency,
		TotalSandboxes:         totalSandboxes,
		SucceededSandboxes:     succeededSandboxes,
		AggregateWallMS:        roundTo(totalWallMS, 3),
		ThroughputSandboxesSec: roundTo(throughput, 4),
		PeakGuestRSSBytes:      peakGuestAll,
		PeakHostRSSBytes:       peakHostAll,
	}

	cells := make([]CellResult, 0, len(accOrder))
	for i, k := range accOrder {
		cells = append(cells, accMap[k].finalize(cfg.Seed+int64(i*17), cfg.BootstrapIters))
	}

	return &ResultsReport{
		Schema:               ResultsSchemaVersion,
		RunID:                runID,
		StartedAt:            startedAt.Format(time.RFC3339),
		Seed:                 cfg.Seed,
		YokeCommit:           detectGitCommit(),
		Host:                 hostInfo,
		Driver:               target.DriverInfo(),
		CorpusManifestSHA256: manifest.ManifestSHA256,
		SmokeOnly:            cfg.Smoke,
		DedicatedHost:        cfg.DedicatedHost,
		HostCacheState:       "warm",
		ConcurrencySummary:   concSum,
		TraceSummaries:       traceSums,
		Cells:                cells,
	}, nil
}

type brokerCloser struct {
	closeFn func() error
}

func resolvePersistentCacheRoot(explicitDir string, toggles ToggleSet) (string, func(), error) {
	needCache := toggles.DepCache == "tenant-volume" || toggles.BuildCache == "local-cache" ||
		(toggles.DepCache == "hardlink-store" && strings.TrimSpace(explicitDir) != "")
	if !needCache {
		return "", nil, nil
	}
	if d := strings.TrimSpace(explicitDir); d != "" {
		abs, err := filepath.Abs(d)
		if err != nil {
			return "", nil, fmt.Errorf("resolve --cache-dir %q: %w", d, err)
		}
		if err := os.MkdirAll(abs, 0o755); err != nil {
			return "", nil, fmt.Errorf("create --cache-dir %q: %w", abs, err)
		}
		return abs, nil, nil
	}
	tmp, err := os.MkdirTemp("", "bench-cache-*")
	if err != nil {
		return "", nil, err
	}
	return tmp, func() { _ = removeAllWritable(tmp) }, nil
}

func expandPhasesForDriver(requested []string, info DriverInfo) []string {
	var out []string
	seen := make(map[string]bool, len(requested)+3)
	add := func(p string) {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, p := range requested {
		if p == "PH2" && info.Capabilities.SuspendResume && len(info.Capabilities.SleepTiers) > 0 {
			for _, tier := range []string{"hot", "warm", "cold"} {
				add("PH2:" + tier)
			}
			continue
		}
		add(p)
	}
	return out
}

func runPH2Phase(ctx context.Context, session SandboxSession, acc *cellAccumulator, info DriverInfo, advertisedTiers map[string]bool, phase string, rep int, phaseDursMS *map[string]float64, sumPhasesMS *float64, logOut io.Writer) {
	if !info.Capabilities.SuspendResume {
		acc.mu.Lock()
		if acc.status == "" {
			acc.status = "skipped"
			acc.invalidWhy = "driver does not advertise suspend_resume capability"
		}
		acc.mu.Unlock()
		return
	}

	tier := ""
	if strings.HasPrefix(phase, "PH2:") {
		tier = strings.TrimPrefix(phase, "PH2:")
		if !advertisedTiers[tier] {
			acc.mu.Lock()
			if acc.status == "" {
				acc.status = "skipped"
				acc.invalidWhy = fmt.Sprintf("sleep tier %q not advertised by driver", tier)
			}
			acc.mu.Unlock()
			return
		}
	}

	sample, err := session.ExecSleepWake(ctx, tier, 120*time.Second)
	if err != nil {
		acc.mu.Lock()
		acc.status = "invalid"
		acc.invalidWhy = err.Error()
		acc.mu.Unlock()
		_, _ = fmt.Fprintf(logOut, "bench-workload: INVALID %s/%s rep=%d: %v\n", acc.repoID, phase, rep, err)
		return
	}

	acc.mu.Lock()
	recordLatencySample(acc, rep, sample.TotalWakeMS)
	acc.sleepTier = sample.Tier
	acc.sleepResFrom = sample.ResumedFromTier
	acc.sleepSuspMS = append(acc.sleepSuspMS, sample.SuspendMS)
	acc.sleepResMS = append(acc.sleepResMS, sample.ResumeMS)
	acc.sleepExecMS = append(acc.sleepExecMS, sample.FirstExecMS)
	if sample.HeldMemoryBytes > acc.sleepHeldMem {
		acc.sleepHeldMem = sample.HeldMemoryBytes
	}
	if sample.HeldDiskBytes > acc.sleepHeldDisk {
		acc.sleepHeldDisk = sample.HeldDiskBytes
	}
	if sample.PlacementKey != "" {
		acc.sleepPlacement = sample.PlacementKey
	}
	if sample.StandbySlotUsed != nil {
		v := *sample.StandbySlotUsed
		acc.sleepStandby = &v
	}
	acc.sleepGenOK = sample.GenerationMatched
	if acc.status != "invalid" {
		acc.status = "ok"
	}
	acc.mu.Unlock()

	(*phaseDursMS)[phase] = sample.TotalWakeMS
	*sumPhasesMS += sample.TotalWakeMS
}

func runPH10Phase(ctx context.Context, session SandboxSession, acc *cellAccumulator, steps []TraceStep, vars map[string]string, rep int, phaseDursMS *map[string]float64, sumPhasesMS *float64, logOut io.Writer) {
	ok, reason := session.SupportsCredCall()
	if !ok {
		acc.mu.Lock()
		if acc.status == "" {
			acc.status = "skipped"
			acc.invalidWhy = reason
		}
		acc.mu.Unlock()
		return
	}

	route := "cred"
	wantStatus := 200
	timeout := 60 * time.Second
	if len(steps) > 0 {
		if steps[0].Route != "" {
			route = steps[0].Route
		}
		if steps[0].Expect != nil && steps[0].Expect.Status != nil {
			wantStatus = *steps[0].Expect.Status
		}
		if steps[0].TimeoutS > 0 {
			timeout = time.Duration(steps[0].TimeoutS) * time.Second
		}
	}
	_ = vars

	session.ResetPhaseMetrics()
	pr, wall, execDur, err := session.ExecCredCall(ctx, route, timeout)
	netIn, netOut, guestPeak, hostPeak := session.SnapshotPhaseMetrics(ctx)
	if err != nil {
		acc.mu.Lock()
		acc.status = "invalid"
		acc.invalidWhy = err.Error()
		acc.mu.Unlock()
		_, _ = fmt.Fprintf(logOut, "bench-workload: INVALID %s/PH10 rep=%d: %v\n", acc.repoID, rep, err)
		return
	}
	if pr.LeakedCredential {
		acc.mu.Lock()
		acc.status = "invalid"
		acc.invalidWhy = "PH10 credential reflection detected in response"
		acc.mu.Unlock()
		return
	}
	if pr.Status != wantStatus {
		acc.mu.Lock()
		acc.status = "invalid"
		acc.invalidWhy = fmt.Sprintf("PH10 HTTP status=%d, want %d", pr.Status, wantStatus)
		acc.mu.Unlock()
		return
	}

	wallMS := float64(wall.Microseconds()) / 1000.0
	execMS := float64(execDur.Microseconds()) / 1000.0
	acc.mu.Lock()
	recordLatencySample(acc, rep, wallMS)
	if wallMS >= execMS {
		acc.rpcOverMS = append(acc.rpcOverMS, wallMS-execMS)
	}
	acc.netIn += netIn
	acc.netOut += netOut
	if guestPeak > acc.guestPeak {
		acc.guestPeak = guestPeak
	}
	if hostPeak > acc.hostPeak {
		acc.hostPeak = hostPeak
	}
	if acc.status != "invalid" {
		acc.status = "ok"
	}
	acc.mu.Unlock()

	(*phaseDursMS)["PH10"] = wallMS
	*sumPhasesMS += wallMS
}

type accKey struct {
	repo  string
	phase string
}

func markRepoInvalid(accMap map[accKey]*cellAccumulator, repoID string, phases []string, reason string) {
	for _, p := range phases {
		if acc := accMap[accKey{repo: repoID, phase: p}]; acc != nil {
			acc.mu.Lock()
			acc.status = "invalid"
			if acc.invalidWhy == "" {
				acc.invalidWhy = reason
			}
			acc.mu.Unlock()
		}
	}
}

func prepareSharedWorktreeClone(ctx context.Context, session SandboxSession, repo RepoEntry, vars map[string]string) error {
	mirrorURL := ExpandPlaceholders("${CORPUS_MIRROR}/git/"+repo.ID+".git", vars)
	sharedDir := ExpandPlaceholders("${WORKDIR}/.git-shared", vars)
	resp, err := session.Executor().Exec(ctx, executor.ExecReq{
		Argv:    []string{"git", "clone", "--no-checkout", "--branch", "bench-base", mirrorURL, sharedDir},
		Timeout: 600 * time.Second,
	})
	if err != nil || resp.ExitCode != 0 {
		return fmt.Errorf("clone shared worktree base: exit=%d err=%v stderr=%s", resp.ExitCode, err, trimSnippet(resp.Stderr, 240))
	}
	return nil
}

func recordLatencySample(acc *cellAccumulator, rep int, ms float64) {
	v := roundTo(ms, 3)
	if rep == 1 {
		acc.coldMS = append(acc.coldMS, v)
	} else {
		acc.warmMS = append(acc.warmMS, v)
	}
}

type toggleCacheContext struct {
	targetName     string
	cacheRoot      string
	remoteCacheDir string
	workDir        string
	homeDir        string
	refBarePath    string
	explicitCache  bool
	workerIdx      int
	concurrency    int
}

// expandToggleSteps applies all P1 toggle transforms (git, buildcache, depcache) to a
// phase's trace steps. May expand one step into two (e.g. git clone --sparse + sparse-checkout set).
func expandToggleSteps(steps []TraceStep, toggles ToggleSet, repo RepoEntry, cctx toggleCacheContext) ([]TraceStep, error) {
	out := make([]TraceStep, 0, len(steps)+1)
	for _, st := range steps {
		transformed, extra, err := applyToggleTransformsP1(st, toggles, repo, cctx)
		if err != nil {
			return nil, err
		}
		out = append(out, transformed)
		if extra != nil {
			out = append(out, *extra)
		}
	}
	return out, nil
}

func applyToggleTransformsP1(st TraceStep, toggles ToggleSet, repo RepoEntry, cctx toggleCacheContext) (TraceStep, *TraceStep, error) {
	if st.Op != "exec" || len(st.Argv) == 0 {
		return st, nil, nil
	}
	cp := st
	cp.Argv = append([]string(nil), st.Argv...)
	if st.Env != nil {
		cp.Env = make(map[string]string, len(st.Env))
		for k, v := range st.Env {
			cp.Env[k] = v
		}
	}

	var extraStep *TraceStep

	// ---- Git checkout toggle transforms on PH3 git clone (Proposal Section 5.3) ----
	if cp.Phase == "PH3" && len(cp.Argv) >= 2 && cp.Argv[0] == "git" && cp.Argv[1] == "clone" {
		switch toggles.Git {
		case "full":
			// Baseline clone unchanged.
		case "reference":
			if strings.TrimSpace(cctx.refBarePath) == "" {
				return TraceStep{}, nil, fmt.Errorf("--git=reference requires a reachable read-only bare mirror path (unavailable with remote --mirror-url)")
			}
			cp.Argv = append([]string{"git", "clone", "--reference-if-able", cctx.refBarePath}, cp.Argv[2:]...)
		case "partial-sparse":
			if len(repo.SparsePaths) > 0 {
				cp.Argv = append([]string{"git", "clone", "--filter=blob:none", "--sparse"}, cp.Argv[2:]...)
				zero := 0
				sparseArgv := append([]string{"git", "sparse-checkout", "set"}, repo.SparsePaths...)
				extraStep = &TraceStep{
					Phase:    "PH3",
					Op:       "exec",
					Argv:     sparseArgv,
					Cwd:      "${WORKDIR}/repo",
					TimeoutS: 120,
					Expect:   &TraceExpect{ExitCode: &zero},
				}
			} else {
				cp.Argv = append([]string{"git", "clone", "--filter=blob:none"}, cp.Argv[2:]...)
			}
		case "worktree":
			// Uses shared clone prepared in ${WORKDIR}/.git-shared before timed PH3.
			cp.Argv = []string{"git", "-C", "${WORKDIR}/.git-shared", "worktree", "add", "--detach", "${WORKDIR}/repo", "bench-base"}
		}
	}

	// ---- Dependency cache toggle transforms (Proposal Section 5.2) ----
	switch toggles.DepCache {
	case "tenant-volume":
		depBase := resolveDepCacheBase(repo.ID, cctx)
		if depBase != "" {
			if cctx.targetName == "fake" || cctx.targetName == "bwrap" {
				_ = os.MkdirAll(depBase, 0o755)
			}
			rewriteDepCachePaths(&cp, depBase)
		}
	case "hardlink-store":
		if cp.Env == nil {
			cp.Env = make(map[string]string)
		}
		cp.Env["UV_LINK_MODE"] = "hardlink"
		cp.Env["npm_config_package_import_method"] = "hardlink"
		// Co-locate store on the same filesystem as WORKDIR (or explicit --cache-dir if given on fake/bwrap).
		storeBase := "${WORKDIR}/.hardlink-store"
		if cctx.explicitCache && cctx.cacheRoot != "" && cctx.targetName == "fake" {
			storeBase = filepath.Join(cctx.cacheRoot, "hardlink", repo.ID)
			_ = os.MkdirAll(storeBase, 0o755)
		}
		rewriteDepCachePaths(&cp, storeBase)
	}

	// ---- Build cache toggle transforms (Proposal Section 5.4) ----
	if toggles.BuildCache == "local-cache" {
		buildBase := resolveBuildCacheBase(repo.ID, cctx)
		if buildBase != "" {
			if cctx.targetName == "fake" || cctx.targetName == "bwrap" {
				_ = os.MkdirAll(buildBase, 0o755)
			}
			rewriteBuildCachePaths(&cp, buildBase, cctx)
		}
	}

	return cp, extraStep, nil
}

func resolveDepCacheBase(repoID string, cctx toggleCacheContext) string {
	switch cctx.targetName {
	case "fake":
		if cctx.cacheRoot == "" {
			return ""
		}
		return filepath.Join(cctx.cacheRoot, "deps", repoID)
	case "bwrap":
		if cctx.homeDir == "" {
			return ""
		}
		return filepath.Join(cctx.homeDir, ".bench-depcache", repoID)
	case "driver":
		if cctx.remoteCacheDir != "" {
			return strings.TrimRight(cctx.remoteCacheDir, "/") + "/deps/" + repoID
		}
		if cctx.homeDir != "" {
			return strings.TrimRight(cctx.homeDir, "/") + "/.bench-depcache/" + repoID
		}
		return ""
	default:
		return ""
	}
}

func resolveBuildCacheBase(repoID string, cctx toggleCacheContext) string {
	switch cctx.targetName {
	case "fake":
		if cctx.cacheRoot == "" {
			return ""
		}
		return filepath.Join(cctx.cacheRoot, "build", repoID)
	case "bwrap":
		if cctx.homeDir == "" {
			return ""
		}
		return filepath.Join(cctx.homeDir, ".bench-buildcache", repoID)
	case "driver":
		if cctx.remoteCacheDir != "" {
			return strings.TrimRight(cctx.remoteCacheDir, "/") + "/build/" + repoID
		}
		if cctx.homeDir != "" {
			return strings.TrimRight(cctx.homeDir, "/") + "/.bench-buildcache/" + repoID
		}
		return ""
	default:
		return ""
	}
}

func rewriteDepCachePaths(cp *TraceStep, depBase string) {
	if cp.Env != nil {
		if _, ok := cp.Env["GOMODCACHE"]; ok {
			cp.Env["GOMODCACHE"] = depBase + "/gomodcache"
		}
		if _, ok := cp.Env["UV_CACHE_DIR"]; ok {
			cp.Env["UV_CACHE_DIR"] = depBase + "/uv-cache"
		}
		if _, ok := cp.Env["PNPM_STORE_DIR"]; ok {
			cp.Env["PNPM_STORE_DIR"] = depBase + "/pnpm-store"
		}
		if _, ok := cp.Env["CARGO_VENDOR_DIR"]; ok {
			cp.Env["CARGO_VENDOR_DIR"] = depBase + "/cargo-vendor"
		}
		if _, ok := cp.Env["CARGO_HOME"]; ok {
			cp.Env["CARGO_HOME"] = depBase + "/cargo-home"
		}
	}
	for i, arg := range cp.Argv {
		if strings.HasPrefix(arg, `source.vendored-sources.directory=`) {
			cp.Argv[i] = fmt.Sprintf(`source.vendored-sources.directory="%s/cargo-vendor"`, depBase)
		}
	}
}

func rewriteBuildCachePaths(cp *TraceStep, buildBase string, cctx toggleCacheContext) {
	if cp.Env != nil {
		if _, ok := cp.Env["GOCACHE"]; ok {
			cp.Env["GOCACHE"] = buildBase + "/gocache"
		}
		if _, ok := cp.Env["CARGO_TARGET_DIR"]; ok {
			targetDir := buildBase + "/cargo-target"
			if cctx.concurrency > 1 {
				targetDir = fmt.Sprintf("%s/cargo-target-w%d", buildBase, cctx.workerIdx)
			}
			cp.Env["CARGO_TARGET_DIR"] = targetDir
		}
		if _, ok := cp.Env["RUFF_CACHE_DIR"]; ok {
			cp.Env["RUFF_CACHE_DIR"] = buildBase + "/ruff-cache"
		}
	}
	for i := 0; i < len(cp.Argv)-1; i++ {
		if cp.Argv[i] == "--cache-dir" && strings.Contains(cp.Argv[i+1], ".ruff_cache") {
			cp.Argv[i+1] = buildBase + "/ruff-cache"
		}
	}
}

func executeTraceStep(ctx context.Context, session SandboxSession, st TraceStep, vars map[string]string) (time.Duration, *ModelProbeResult, error) {
	timeout := time.Duration(st.TimeoutS) * time.Second
	if timeout <= 0 {
		timeout = 180 * time.Second
	}
	stepCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	ex := session.Executor()

	switch st.Op {
	case "exec":
		argv := make([]string, len(st.Argv))
		for i, a := range st.Argv {
			argv[i] = ExpandPlaceholders(a, vars)
		}
		cwd := ""
		if st.Cwd != "" {
			rel, err := ToWorkspaceRelativePath(st.Cwd)
			if err != nil {
				return 0, nil, err
			}
			cwd = rel
		}
		var env map[string]string
		if len(st.Env) > 0 {
			env = make(map[string]string, len(st.Env))
			for k, v := range st.Env {
				env[k] = ExpandPlaceholders(v, vars)
			}
		}
		resp, err := ex.Exec(stepCtx, executor.ExecReq{
			Argv:    argv,
			Cwd:     cwd,
			Env:     env,
			Timeout: timeout,
		})
		if err != nil {
			return resp.Duration, nil, err
		}
		if err := verifyExecExpect(st.Expect, resp); err != nil {
			return resp.Duration, nil, err
		}
		return resp.Duration, nil, nil

	case "read":
		rel, err := ToWorkspaceRelativePath(st.Path)
		if err != nil {
			return 0, nil, err
		}
		t0 := time.Now()
		_, err = ex.Read(stepCtx, executor.ReadReq{
			Path:   rel,
			Offset: st.Offset,
			Limit:  st.Limit,
		})
		return time.Since(t0), nil, err

	case "write":
		rel, err := ToWorkspaceRelativePath(st.Path)
		if err != nil {
			return 0, nil, err
		}
		t0 := time.Now()
		_, err = ex.Write(stepCtx, executor.WriteReq{
			Path:       rel,
			Data:       []byte(st.Content),
			CreateDirs: true,
		})
		return time.Since(t0), nil, err

	case "edit":
		rel, err := ToWorkspaceRelativePath(st.Path)
		if err != nil {
			return 0, nil, err
		}
		edits := make([]executor.EditOp, len(st.Edits))
		for i, e := range st.Edits {
			edits[i] = executor.EditOp{
				OldText:    e.OldText,
				NewText:    e.NewText,
				ReplaceAll: e.ReplaceAll,
			}
		}
		t0 := time.Now()
		_, err = ex.Edit(stepCtx, executor.EditReq{
			Path:  rel,
			Edits: edits,
		})
		return time.Since(t0), nil, err

	case "upload":
		target := st.DestPath
		if target == "" {
			target = st.Path
		}
		rel, err := ToWorkspaceRelativePath(target)
		if err != nil {
			return 0, nil, err
		}
		t0 := time.Now()
		_, err = ex.Upload(stepCtx, executor.UploadReq{
			DestPath: rel,
			Data:     []byte(st.Content),
		})
		return time.Since(t0), nil, err

	case "download":
		var rels []string
		for _, p := range st.Paths {
			rel, err := ToWorkspaceRelativePath(p)
			if err != nil {
				return 0, nil, err
			}
			rels = append(rels, rel)
		}
		t0 := time.Now()
		_, err := ex.Download(stepCtx, executor.DownloadReq{Paths: rels})
		return time.Since(t0), nil, err

	case "model_call":
		pr, _, execDur, err := session.ExecModelCall(stepCtx, st.Fixture, timeout)
		if err != nil {
			return execDur, nil, err
		}
		if pr.LeakedCredential {
			return execDur, &pr, fmt.Errorf("PH9 credential reflection detected in gateway response")
		}
		if st.Expect != nil && st.Expect.Status != nil && pr.Status != *st.Expect.Status {
			return execDur, &pr, fmt.Errorf("PH9 HTTP status=%d, want %d", pr.Status, *st.Expect.Status)
		}
		if pr.Bytes <= 0 {
			return execDur, &pr, fmt.Errorf("PH9 received zero response bytes")
		}
		return execDur, &pr, nil

	case "cred_call":
		pr, _, execDur, err := session.ExecCredCall(stepCtx, st.Route, timeout)
		if err != nil {
			return execDur, nil, err
		}
		if pr.LeakedCredential {
			return execDur, nil, fmt.Errorf("PH10 credential reflection detected in response")
		}
		if st.Expect != nil && st.Expect.Status != nil && pr.Status != *st.Expect.Status {
			return execDur, nil, fmt.Errorf("PH10 HTTP status=%d, want %d", pr.Status, *st.Expect.Status)
		}
		return execDur, nil, nil

	default:
		return 0, nil, fmt.Errorf("unsupported trace op %q", st.Op)
	}
}

func verifyExecExpect(exp *TraceExpect, resp executor.ExecResp) error {
	if exp == nil {
		return nil
	}
	if exp.ExitCode != nil && resp.ExitCode != *exp.ExitCode {
		return fmt.Errorf("exit_code=%d want %d (stdout=%q stderr=%q)",
			resp.ExitCode, *exp.ExitCode, trimSnippet(resp.Stdout, 240), trimSnippet(resp.Stderr, 240))
	}
	if exp.StdoutContains != "" && !strings.Contains(resp.Stdout, exp.StdoutContains) {
		return fmt.Errorf("stdout missing expected substring %q (got %q)",
			exp.StdoutContains, trimSnippet(resp.Stdout, 240))
	}
	if exp.StdoutEquals != nil && strings.TrimSpace(resp.Stdout) != *exp.StdoutEquals {
		return fmt.Errorf("stdout=%q want %q", trimSnippet(resp.Stdout, 240), *exp.StdoutEquals)
	}
	if exp.StdoutSHA256 != "" {
		sum := sha256.Sum256([]byte(resp.Stdout))
		got := hex.EncodeToString(sum[:])
		if !strings.EqualFold(got, exp.StdoutSHA256) {
			return fmt.Errorf("stdout sha256=%s want %s", got, exp.StdoutSHA256)
		}
	}
	return nil
}

func trimSnippet(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

func selectCorpusRepos(m *CorpusManifest, filter []string) ([]RepoEntry, error) {
	if len(filter) == 0 {
		return append([]RepoEntry(nil), m.Repos...), nil
	}
	var out []RepoEntry
	seen := make(map[string]bool, len(filter))
	for _, raw := range filter {
		id := strings.TrimSpace(raw)
		if id == "" || seen[id] {
			continue
		}
		r, ok := m.FindRepo(id)
		if !ok {
			return nil, fmt.Errorf("repo %q not found in corpus manifest %q", id, m.ManifestPath)
		}
		seen[id] = true
		out = append(out, r)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no valid repos selected")
	}
	return out, nil
}

func normalizeToggleSet(t ToggleSet) ToggleSet {
	def := DefaultToggleSet()
	if strings.TrimSpace(t.Image) == "" {
		t.Image = def.Image
	}
	if strings.TrimSpace(t.DepCache) == "" {
		t.DepCache = def.DepCache
	}
	if strings.TrimSpace(t.Git) == "" {
		t.Git = def.Git
	}
	if strings.TrimSpace(t.BuildCache) == "" {
		t.BuildCache = def.BuildCache
	}
	if strings.TrimSpace(t.Cred) == "" {
		t.Cred = def.Cred
	}
	if strings.TrimSpace(t.Size) == "" {
		t.Size = def.Size
	} else {
		t.Size = strings.ToUpper(strings.TrimSpace(t.Size))
	}
	if t.Concurrency == 0 {
		t.Concurrency = def.Concurrency
	}
	return t
}

func validateToggleSet(t ToggleSet) error {
	switch t.Image {
	case "bare", "toolchain", "harness":
	default:
		return fmt.Errorf("unsupported --image toggle %q (want bare, toolchain, or harness)", t.Image)
	}
	switch t.Git {
	case "full", "reference", "partial-sparse", "worktree":
	default:
		return fmt.Errorf("unsupported --git toggle %q (want full, partial-sparse, worktree, or reference)", t.Git)
	}
	switch t.DepCache {
	case "none", "tenant-volume", "hardlink-store":
	default:
		return fmt.Errorf("unsupported --depcache toggle %q (want none, tenant-volume, or hardlink-store)", t.DepCache)
	}
	switch t.BuildCache {
	case "none", "local-cache":
	default:
		return fmt.Errorf("unsupported --buildcache toggle %q (want none or local-cache)", t.BuildCache)
	}
	switch t.Cred {
	case "header-swap", "short-lived-mint", "local-broker":
	default:
		return fmt.Errorf("unsupported --cred toggle %q (want header-swap, short-lived-mint, or local-broker)", t.Cred)
	}
	if _, err := ResourceLimitsForSize(t.Size); err != nil {
		return err
	}
	if t.Concurrency < 1 {
		return fmt.Errorf("unsupported --concurrency %d (want >= 1)", t.Concurrency)
	}
	return nil
}

func detectGitCommit() string {
	out, err := exec.Command("git", "rev-parse", "--short", "HEAD").Output()
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(out))
}
