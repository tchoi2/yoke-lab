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
	"time"

	"github.com/tchoi2/yoke/internal/executor"
)

// RunConfig holds all parameters for a bench-workload run invocation.
type RunConfig struct {
	TargetName           string
	DriverBin            string
	CorpusPath           string
	TracesDir            string
	MirrorDir            string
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
}

func (a *cellAccumulator) cellID() string {
	return fmt.Sprintf("%s/%s/%s/%s/%s/%s/%s",
		a.repoID, a.phase, a.toggles.Image, a.toggles.DepCache, a.toggles.Git, a.toggles.BuildCache, a.toggles.Size)
}

func (a *cellAccumulator) finalize(seed int64, bootIters int) CellResult {
	buckets := SampleBuckets{
		Cold: a.coldMS,
		Warm: a.warmMS,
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

	phases := cfg.Phases
	if len(phases) == 0 {
		phases = append([]string(nil), DefaultP0Phases...)
	}
	for _, p := range phases {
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
	if err := CheckExecutionMode(hostInfo.Preflight, cfg.Smoke, cfg.DedicatedHost, len(selectedRepos), cfg.Reps); err != nil {
		return nil, err
	}

	// Load and validate all selected traces up front.
	traces := make(map[string]*Trace, len(selectedRepos))
	for _, r := range selectedRepos {
		tp := manifest.ResolveTracePath(r, cfg.TracesDir)
		tr, err := LoadTraceFile(tp)
		if err != nil {
			return nil, fmt.Errorf("load trace for %q: %w", r.ID, err)
		}
		traces[r.ID] = tr
		barePath := MirrorGitBarePath(cfg.MirrorDir, r.ID)
		if _, serr := os.Stat(filepath.Join(barePath, "HEAD")); serr != nil {
			return nil, fmt.Errorf("missing bare git mirror %q for %q (run 'bench-workload prep-mirror --mirror-dir %s --repo %s')",
				barePath, r.ID, cfg.MirrorDir, r.ID)
		}
	}

	// Start local mirror server, fake model server, and gateway EgressBroker.
	mirrorSrv, err := StartMirrorServer(cfg.MirrorDir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = mirrorSrv.Close() }()

	fakeModel, err := StartFakeModelServer()
	if err != nil {
		return nil, err
	}
	defer func() { _ = fakeModel.Close() }()

	gwDir, err := os.MkdirTemp("", "bench-gw-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(gwDir) }()
	if err := os.Chmod(gwDir, 0o700); err != nil {
		return nil, err
	}

	gwBroker, err := StartGatewayBroker(filepath.Join(gwDir, "gateway.sock"), fakeModel)
	if err != nil {
		return nil, err
	}
	defer func() { _ = gwBroker.Close() }()

	// Initialize requested target backend.
	var target Target
	switch strings.ToLower(strings.TrimSpace(cfg.TargetName)) {
	case "fake", "fake-driver":
		target, err = NewFakeTarget(ctx, cfg.DriverBin, mirrorSrv, fakeModel, gwBroker)
	case "bwrap":
		target, err = NewBwrapTarget(ctx, mirrorSrv, fakeModel, gwBroker)
	default:
		return nil, fmt.Errorf("unsupported target %q (want fake or bwrap)", cfg.TargetName)
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = target.Close() }()

	// Prepare optional persistent tenant-volume cache dir if --depcache=tenant-volume.
	var tenantCacheDir string
	if cfg.Toggles.DepCache == "tenant-volume" {
		tenantCacheDir, err = os.MkdirTemp("", "bench-depcache-*")
		if err != nil {
			return nil, err
		}
		defer func() { _ = os.RemoveAll(tenantCacheDir) }()
	}

	// Initialize per-(repo, phase) cell accumulators.
	type accKey struct {
		repo  string
		phase string
	}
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
	var traceSums []TraceRunSum
	aborted := false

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
					if acc.status == "" {
						acc.status = "aborted"
						acc.invalidWhy = werr.Error()
					}
				}
				break
			}
		}

		_, _ = fmt.Fprintf(cfg.LogOut, "bench-workload: [%d/%d] target=%s repo=%s rep=%d/%d\n",
			itemIdx+1, len(schedule), target.Name(), item.repo.ID, item.rep, cfg.Reps)

		var roPaths []string
		if cfg.Toggles.Git == "reference" {
			roPaths = append(roPaths, MirrorGitBarePath(mirrorSrv.MirrorDir(), item.repo.ID))
		}

		traceStart := time.Now()
		session, err := target.NewSession(ctx, SessionConfig{
			RepoID:  item.repo.ID,
			Rep:     item.rep,
			Toggles: cfg.Toggles,
			ROPaths: roPaths,
		})
		if err != nil {
			acc := accMap[accKey{repo: item.repo.ID, phase: "PH1"}]
			if acc != nil {
				acc.status = "invalid"
				acc.invalidWhy = err.Error()
			}
			for _, p := range phases {
				if p == "PH1" {
					continue
				}
				if pa := accMap[accKey{repo: item.repo.ID, phase: p}]; pa != nil && pa.status == "" {
					pa.status = "invalid"
					pa.invalidWhy = "prerequisite phase PH1 failed"
				}
			}
			continue
		}

		// Stage frozen lockfile into workspace before PH4 (outside timed phases).
		if lockPath := manifest.ResolveLockfilePath(item.repo); lockPath != "" {
			rawLock, rerr := os.ReadFile(lockPath)
			if rerr != nil {
				_ = session.Close(ctx)
				return nil, fmt.Errorf("read lockfile %q: %w", lockPath, rerr)
			}
			if _, uerr := session.Executor().Upload(ctx, executor.UploadReq{
				DestPath: ".bench-lock.txt",
				Data:     rawLock,
				Mode:     0o644,
				SHA256:   item.repo.LockfileSHA256,
			}); uerr != nil {
				_ = session.Close(ctx)
				return nil, fmt.Errorf("upload lockfile for %q: %w", item.repo.ID, uerr)
			}
		}

		vars := map[string]string{
			"WORKDIR":       session.WorkDir(),
			"HOME":          session.HomeDir(),
			"CORPUS_MIRROR": session.MirrorBaseURL(),
		}

		_, stepsByPhase := traces[item.repo.ID].StepsByPhase()
		var (
			sumPhasesMS float64
			ttfuMS      float64
			failedPhase string
			phaseDursMS = make(map[string]float64, len(phases))
		)

		for _, phase := range phases {
			acc := accMap[accKey{repo: item.repo.ID, phase: phase}]
			if phase == "PH2" || phase == "PH8" || phase == "PH10" {
				if acc.status == "" {
					acc.status = "skipped"
					acc.invalidWhy = "phase scheduled for P1"
				}
				continue
			}

			if failedPhase != "" && phase != "PH9" {
				acc.status = "invalid"
				if acc.invalidWhy == "" {
					acc.invalidWhy = fmt.Sprintf("prerequisite phase %s failed", failedPhase)
				}
				continue
			}

			if phase == "PH1" {
				wallMS := session.PH1WallMS()
				execMS := session.PH1ExecMS()
				recordLatencySample(acc, item.rep, wallMS)
				if wallMS >= execMS {
					acc.rpcOverMS = append(acc.rpcOverMS, wallMS-execMS)
				}
				acc.status = "ok"
				phaseDursMS[phase] = wallMS
				sumPhasesMS += wallMS
				continue
			}

			steps := stepsByPhase[phase]
			if len(steps) == 0 {
				if acc.status == "" {
					acc.status = "skipped"
				}
				continue
			}

			session.ResetPhaseMetrics()
			var diskBefore int64
			if hwd := session.HostWorkDir(); hwd != "" {
				diskBefore = DirSizeBytes(hwd)
			}

			phaseStart := time.Now()
			var (
				execDurTotal time.Duration
				phaseErr     error
				gwProbeRes   *ModelProbeResult
			)

			for stepIdx, st := range steps {
				st = applyToggleTransforms(st, cfg.Toggles, item.repo, mirrorSrv.MirrorDir(), tenantCacheDir, target.Name())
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
			netIn, netOut, guestPeak, hostPeak := session.SnapshotPhaseMetrics()
			var diskDelta int64
			if hwd := session.HostWorkDir(); hwd != "" {
				after := DirSizeBytes(hwd)
				if after > diskBefore {
					diskDelta = after - diskBefore
				}
			}

			if phaseErr != nil {
				acc.status = "invalid"
				acc.invalidWhy = phaseErr.Error()
				failedPhase = phase
				_, _ = fmt.Fprintf(cfg.LogOut, "bench-workload: INVALID %s/%s rep=%d: %v\n", item.repo.ID, phase, item.rep, phaseErr)
				continue
			}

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
		traceSums = append(traceSums, TraceRunSum{
			Repo:                item.repo.ID,
			Rep:                 item.rep,
			TotalTraceMS:        roundTo(totalTraceMS, 3),
			SumPhasesMS:         roundTo(sumPhasesMS, 3),
			RunnerOverheadMS:    roundTo(overheadMS, 3),
			TimeToFirstUsefulMS: roundTo(ttfuMS, 3),
		})

		if cerr := session.Close(ctx); cerr != nil {
			_, _ = fmt.Fprintf(cfg.LogOut, "bench-workload: warning: close session %s rep=%d: %v\n", item.repo.ID, item.rep, cerr)
		}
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
		TraceSummaries:       traceSums,
		Cells:                cells,
	}, nil
}

func recordLatencySample(acc *cellAccumulator, rep int, ms float64) {
	v := roundTo(ms, 3)
	if rep == 1 {
		acc.coldMS = append(acc.coldMS, v)
	} else {
		acc.warmMS = append(acc.warmMS, v)
	}
}

func applyToggleTransforms(st TraceStep, toggles ToggleSet, repo RepoEntry, mirrorDir, tenantCacheDir, targetName string) TraceStep {
	if st.Op != "exec" || len(st.Argv) == 0 {
		return st
	}
	cp := st
	cp.Argv = append([]string(nil), st.Argv...)
	if st.Env != nil {
		cp.Env = make(map[string]string, len(st.Env))
		for k, v := range st.Env {
			cp.Env[k] = v
		}
	}

	// Git checkout toggle transforms on PH3 git clone.
	if cp.Phase == "PH3" && len(cp.Argv) >= 2 && cp.Argv[0] == "git" && cp.Argv[1] == "clone" {
		switch toggles.Git {
		case "reference":
			barePath := MirrorGitBarePath(mirrorDir, repo.ID)
			injected := append([]string{"git", "clone", "--reference-if-able", barePath}, cp.Argv[2:]...)
			cp.Argv = injected
		case "partial-sparse":
			injected := append([]string{"git", "clone", "--filter=blob:none"}, cp.Argv[2:]...)
			cp.Argv = injected
		}
	}

	// Depcache tenant-volume override for fake target (local persistent dir across reps).
	if toggles.DepCache == "tenant-volume" && tenantCacheDir != "" && targetName == "fake" && cp.Env != nil {
		repoCache := filepath.Join(tenantCacheDir, repo.ID)
		_ = os.MkdirAll(repoCache, 0o755)
		if _, ok := cp.Env["GOMODCACHE"]; ok {
			cp.Env["GOMODCACHE"] = filepath.Join(repoCache, "gomodcache")
		}
		if _, ok := cp.Env["UV_CACHE_DIR"]; ok {
			cp.Env["UV_CACHE_DIR"] = filepath.Join(repoCache, "uv-cache")
		}
	}
	return cp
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

	default:
		return 0, nil, fmt.Errorf("unsupported trace op %q in P0", st.Op)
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

func validateToggleSet(t ToggleSet) error {
	switch t.Git {
	case "full", "reference", "partial-sparse":
	default:
		return fmt.Errorf("unsupported --git toggle %q (want full, reference, or partial-sparse)", t.Git)
	}
	switch t.DepCache {
	case "none", "tenant-volume":
	default:
		return fmt.Errorf("unsupported --depcache toggle %q (want none or tenant-volume)", t.DepCache)
	}
	switch t.BuildCache {
	case "none", "local-cache":
	default:
		return fmt.Errorf("unsupported --buildcache toggle %q (want none or local-cache)", t.BuildCache)
	}
	if _, err := ResourceLimitsForSize(t.Size); err != nil {
		return err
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
