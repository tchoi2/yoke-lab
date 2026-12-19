package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/tchoi2/yoke/internal/sandbox/bwrap"
)

type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ",") }
func (s *stringSliceFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func main() {
	// Must execute first so this binary serves as bwrap's __jail-exec and __jail-bridge
	// entrypoint when launching Linux I2 bubblewrap sandboxes.
	bwrap.MaybeRunJailExec()

	os.Exit(runCLI(os.Args[1:]))
}

func runCLI(args []string) int {
	if len(args) == 0 {
		printUsage()
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch args[0] {
	case "run":
		return cmdRun(ctx, args[1:])
	case "prep-mirror":
		return cmdPrepMirror(ctx, args[1:])
	case "compare":
		return cmdCompare(args[1:])
	case "validate":
		return cmdValidate(args[1:])
	case "-h", "--help", "help":
		printUsage()
		return 0
	default:
		_, _ = fmt.Fprintf(os.Stderr, "bench-workload: unknown subcommand %q\n\n", args[0])
		printUsage()
		return 2
	}
}

func printUsage() {
	_, _ = fmt.Fprintf(os.Stderr, `bench-workload: opt-in workload benchmark suite for yoke sandboxes (Phase P1)

Usage:
  bench-workload prep-mirror [flags]               Prepare local git/gomod/pypi/pnpm/cargo corpus mirror
  bench-workload run [flags]                       Run workload benchmark cells and emit yoke.bench.results/v1 JSON
  bench-workload compare [flags] <base> <cand>     Compare two results JSON files (Mann-Whitney U + Holm-Bonferroni)
  bench-workload validate [flags]                  Validate corpus manifest, lockfile SHA-256s, and JSONL traces
`)
}

func cmdPrepMirror(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("prep-mirror", flag.ContinueOnError)
	corpusPath := fs.String("corpus", "bench/corpus.toml", "Path to corpus manifest TOML")
	mirrorDir := fs.String("mirror-dir", "", "Target directory for local corpus mirror (required)")
	reposFlag := fs.String("repo", "", "Comma-separated repo IDs to mirror (empty = all)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*mirrorDir) == "" {
		_, _ = fmt.Fprintln(os.Stderr, "prep-mirror: --mirror-dir is required")
		return 2
	}
	manifest, err := LoadCorpusManifest(*corpusPath)
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "prep-mirror: %v\n", err)
		return 1
	}
	var filter map[string]bool
	if strings.TrimSpace(*reposFlag) != "" {
		filter = make(map[string]bool)
		for _, tok := range strings.Split(*reposFlag, ",") {
			if s := strings.TrimSpace(tok); s != "" {
				filter[s] = true
			}
		}
	}
	mm, err := PrepMirror(ctx, manifest, *mirrorDir, filter)
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "prep-mirror: %v\n", err)
		return 1
	}
	enc, _ := json.MarshalIndent(mm, "", "  ")
	_, _ = fmt.Fprintln(os.Stdout, string(enc))
	return 0
}

func cmdRun(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	target := fs.String("target", "fake", "Target backend: fake | bwrap | driver")
	driverBin := fs.String("driver-bin", "", "Path to yoke.sandbox.driver/v1 binary (for fake or driver target)")
	driverProfile := fs.String("driver-profile", "", "Named [[sandbox.drivers]] profile from yoke config.toml (for driver target)")
	yokeConfig := fs.String("yoke-config", "", "Optional path to yoke config.toml when using --driver-profile")
	minIsolation := fs.String("min-isolation", "", "Minimum isolation floor for external driver target (I1|I2|I3|I4)")
	egressProfile := fs.String("egress-profile", "", "Optional named egress profile for external driver target")
	delegateCreds := fs.Bool("delegate-egress-credentials", false, "Request delegated egress credentials on external driver target")
	remoteWorkDir := fs.String("remote-work-dir", "", "Optional remote workspace dir hint for external driver target")
	imageRef := fs.String("image-ref", "", "Opaque image reference recorded in results metadata")
	mirrorURL := fs.String("mirror-url", "", "Optional externally reachable mirror base URL for driver target (empty stages archive via fs.upload)")
	gatewayURL := fs.String("gateway-url", "", "Optional reachable model gateway URL for PH9 on external driver target")
	gatewayPlaceholder := fs.String("gateway-placeholder", "", "Optional placeholder token for PH9/PH10 probes")
	credCallURL := fs.String("cred-call-url", "", "Optional URL for PH10 cred_call when driver advertises egress_credential_injection")
	netBytesCmd := fs.String("net-bytes-cmd", "", "Optional read-only command printing '<bytes_in> <bytes_out>' for external driver network accounting")
	nodeLoadCmd := fs.String("node-load-cmd", "", "Optional read-only command sampling external driver node contention")

	var driverArgs, driverEnv, driverEnvFrom stringSliceFlag
	fs.Var(&driverArgs, "driver-arg", "Repeatable argument passed to the sandbox driver binary")
	fs.Var(&driverEnv, "driver-env", "Repeatable KEY=VALUE env override for external driver subprocess (never logged)")
	fs.Var(&driverEnvFrom, "driver-env-from", "Repeatable allowlisted env var name forwarded to external driver subprocess")

	corpusPath := fs.String("corpus", "bench/corpus.toml", "Path to corpus manifest TOML")
	tracesDir := fs.String("traces-dir", "", "Optional override directory for JSONL trace files")
	mirrorDir := fs.String("mirror-dir", "", "Path to prepared local corpus mirror directory (required unless --mirror-url is set)")
	cacheDir := fs.String("cache-dir", "", "Optional persistent host cache directory for local-cache / tenant-volume / hardlink-store toggles")
	remoteCacheDir := fs.String("remote-cache-dir", "", "Optional persistent in-sandbox cache directory on external driver target")
	reposFlag := fs.String("repo", "", "Comma-separated corpus repo IDs (empty = all)")
	phasesFlag := fs.String("phases", strings.Join(DefaultP1Phases, ","), "Comma-separated benchmark phases")
	reps := fs.Int("reps", 0, "Repetitions per cell (default 5; 1 in --smoke mode)")
	seed := fs.Int64("seed", 1234, "Deterministic PRNG seed for schedule shuffling and bootstrap CIs")
	smoke := fs.Bool("smoke", false, "Run a single smoke cell (1 repo x 1 rep); allowed on loaded host")
	dedicatedHost := fs.Bool("dedicated-host", false, "Explicitly authorize full matrix run when quiet-host preflight thresholds are exceeded")
	allowDynGov := fs.Bool("allow-dynamic-governor", false, "Allow non-fixed CPU scaling governor")

	imageToggle := fs.String("image", "toolchain", "Image toggle: bare | toolchain | harness")
	gitToggle := fs.String("git", "full", "Git checkout toggle: full | partial-sparse | worktree | reference")
	depCache := fs.String("depcache", "none", "Dependency cache toggle: none | tenant-volume | hardlink-store")
	buildCache := fs.String("buildcache", "none", "Build cache toggle: none | local-cache")
	credToggle := fs.String("cred", "header-swap", "Credential path toggle: header-swap | short-lived-mint | local-broker")
	sizeProfile := fs.String("size", "M", "Resource profile toggle: S | M | L")
	concurrency := fs.Int("concurrency", 1, "Concurrent identical sandboxes per wave (e.g. 1, 4, 8, 16)")
	outPath := fs.String("out", "", "Output file path for yoke.bench.results/v1 JSON (empty or '-' prints to stdout)")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*mirrorDir) == "" && strings.TrimSpace(*mirrorURL) == "" {
		_, _ = fmt.Fprintln(os.Stderr, "run: --mirror-dir is required (or specify --mirror-url for external driver)")
		return 2
	}

	effReps := *reps
	if effReps <= 0 {
		if *smoke {
			effReps = 1
		} else {
			effReps = 5
		}
	}

	toggles := DefaultToggleSet()
	toggles.Image = strings.ToLower(strings.TrimSpace(*imageToggle))
	toggles.Git = strings.ToLower(strings.TrimSpace(*gitToggle))
	toggles.DepCache = strings.ToLower(strings.TrimSpace(*depCache))
	toggles.BuildCache = strings.ToLower(strings.TrimSpace(*buildCache))
	toggles.Cred = strings.ToLower(strings.TrimSpace(*credToggle))
	toggles.Size = strings.ToUpper(strings.TrimSpace(*sizeProfile))
	toggles.Concurrency = *concurrency

	cfg := RunConfig{
		TargetName: *target,
		DriverBin:  *driverBin,
		DriverArgs: []string(driverArgs),
		ExternalDriver: ExternalDriverConfig{
			ProfileName:               *driverProfile,
			YokeConfigPath:            *yokeConfig,
			Bin:                       *driverBin,
			Args:                      []string(driverArgs),
			Env:                       []string(driverEnv),
			EnvFrom:                   []string(driverEnvFrom),
			MinIsolation:              *minIsolation,
			EgressProfile:             *egressProfile,
			DelegateEgressCredentials: *delegateCreds,
			RemoteWorkDir:             *remoteWorkDir,
			ImageRef:                  *imageRef,
			MirrorURL:                 *mirrorURL,
			MirrorDir:                 *mirrorDir,
			GatewayURL:                *gatewayURL,
			GatewayPlaceholder:        *gatewayPlaceholder,
			CredCallURL:               *credCallURL,
			NetBytesCmd:               *netBytesCmd,
			NodeLoadCmd:               *nodeLoadCmd,
		},
		CorpusPath:           *corpusPath,
		TracesDir:            *tracesDir,
		MirrorDir:            *mirrorDir,
		CacheDir:             *cacheDir,
		RemoteCacheDir:       *remoteCacheDir,
		CredCallURL:          *credCallURL,
		Repos:                splitCSV(*reposFlag),
		Phases:               splitCSV(*phasesFlag),
		Reps:                 effReps,
		Seed:                 *seed,
		Smoke:                *smoke,
		DedicatedHost:        *dedicatedHost,
		AllowDynamicGovernor: *allowDynGov,
		Toggles:              toggles,
		OutPath:              *outPath,
		LogOut:               os.Stderr,
	}

	report, err := RunBenchmark(ctx, cfg)
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "bench-workload run: %v\n", err)
		return 1
	}

	raw, err := marshalPrettyJSON(report)
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "bench-workload run: marshal JSON: %v\n", err)
		return 1
	}

	if *outPath == "" || *outPath == "-" {
		_, _ = os.Stdout.Write(raw)
	} else {
		if err := os.WriteFile(*outPath, raw, 0o644); err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "bench-workload run: write %q: %v\n", *outPath, err)
			return 1
		}
		_, _ = fmt.Fprintf(os.Stderr, "bench-workload: wrote %s (%d cells)\n", *outPath, len(report.Cells))
	}
	return 0
}

func cmdCompare(args []string) int {
	fs := flag.NewFlagSet("compare", flag.ContinueOnError)
	alpha := fs.Float64("alpha", DefaultCompareAlpha, "Family-wise significance level after Holm-Bonferroni correction")
	minEffect := fs.Float64("min-effect", DefaultMinEffect, "Minimum practical relative delta on p50 (e.g. 0.05 = 5%)")
	cvNoisy := fs.Float64("cv-noisy", DefaultCVNoisyThreshold, "CV threshold above which cells are flagged noisy")
	bootIters := fs.Int("bootstrap-iters", DefaultBootstrapIters, "Bootstrap resampling iterations for 95% CIs")
	seed := fs.Int64("seed", 1234, "Deterministic PRNG seed for bootstrap CIs")
	format := fs.String("format", "markdown", "Output format: markdown | json")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	rest := fs.Args()
	if len(rest) != 2 {
		_, _ = fmt.Fprintln(os.Stderr, "compare: usage: bench-workload compare [flags] <baseline.json> <candidate.json>")
		return 2
	}

	base, err := LoadResultsFile(rest[0])
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "compare: %v\n", err)
		return 1
	}
	cand, err := LoadResultsFile(rest[1])
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "compare: %v\n", err)
		return 1
	}
	comp, err := CompareResults(base, cand, CompareOptions{
		Alpha:          *alpha,
		MinEffect:      *minEffect,
		CVNoisy:        *cvNoisy,
		BootstrapIters: *bootIters,
		Seed:           *seed,
	})
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "compare: %v\n", err)
		return 1
	}

	switch strings.ToLower(strings.TrimSpace(*format)) {
	case "markdown", "md":
		_, _ = fmt.Fprint(os.Stdout, FormatCompareMarkdown(comp))
	case "json":
		raw, _ := marshalPrettyJSON(comp)
		_, _ = os.Stdout.Write(raw)
	default:
		_, _ = fmt.Fprintf(os.Stderr, "compare: unsupported --format %q (want markdown or json)\n", *format)
		return 2
	}
	return 0
}

func cmdValidate(args []string) int {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	corpusPath := fs.String("corpus", "bench/corpus.toml", "Path to corpus manifest TOML")
	tracesDir := fs.String("traces-dir", "", "Optional override directory for JSONL trace files")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	manifest, err := LoadCorpusManifest(*corpusPath)
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "validate: %v\n", err)
		return 1
	}
	for _, r := range manifest.Repos {
		tp := manifest.ResolveTracePath(r, *tracesDir)
		tr, err := LoadTraceFile(tp)
		if err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "validate: repo %q trace %q: %v\n", r.ID, tp, err)
			return 1
		}
		_, _ = fmt.Fprintf(os.Stdout, "ok repo=%s sha=%s trace=%s steps=%d trace_sha256=%s\n",
			r.ID, r.SHA[:12], tp, len(tr.Steps), tr.SHA256[:12])
	}
	return 0
}

func marshalPrettyJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func splitCSV(raw string) []string {
	var out []string
	for _, tok := range strings.Split(raw, ",") {
		if s := strings.TrimSpace(tok); s != "" {
			out = append(out, s)
		}
	}
	return out
}
