// Command stress-remote is an opt-in, vendor-neutral Remote Mode B cloud stress-test
// harness for yoke. It launches a completely isolated yoke serve daemon per tier
// (temp HOME, XDG dirs, Unix socket, DataDir, and ephemeral 127.0.0.1:0 listener)
// and executes all 6 lifecycle, concurrency, crash-recovery, and cleanup scenarios
// with hard latency, error-kind, and daemon resource/leak telemetry.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ",") }
func (s *stringSliceFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

type kvMapFlag map[string]string

func (m *kvMapFlag) String() string { return "" }
func (m *kvMapFlag) Set(v string) error {
	k, val, ok := strings.Cut(v, "=")
	if !ok || strings.TrimSpace(k) == "" {
		return fmt.Errorf("expected KEY=VALUE, got %q", v)
	}
	if *m == nil {
		*m = make(map[string]string)
	}
	(*m)[strings.TrimSpace(k)] = val
	return nil
}

func main() {
	os.Exit(runCLI(os.Args[1:]))
}

func runCLI(args []string) int {
	fs := flag.NewFlagSet("stress-remote", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	var (
		runID                  string
		yokeBin                string
		driverBin              string
		driverName             string
		driverArgs             stringSliceFlag
		driverEnv              = kvMapFlag{}
		driverEnvFromCSV       string
		minIso                 string
		requireAttestation     string
		remoteWorkDir          string
		remoteHarnessLoc       string
		tiersCSV               string
		scenariosCSV           string
		sleepCycles            int
		idleTimeout            string
		maxActive              int
		turnTimeout            time.Duration
		recoveryTimeout        time.Duration
		maxErrorRate           float64
		postTierCheckCmd       string
		realismAgents          int
		realismEgressProfile   string
		realismHarness         string
		realismHarnessVersion  string
		realismModel           string
		realismProviderBaseURL string
		realismDriverEnv       = kvMapFlag{}
		reportMDPath           string
		reportJSONPath         string
		keepTemp               bool
	)

	fs.StringVar(&runID, "run-id", os.Getenv("YOKE_STRESS_RUN_ID"), "unique stress run identifier")
	fs.StringVar(&yokeBin, "yoke-bin", os.Getenv("YOKE_STRESS_YOKE_BIN"), "path to yoke binary (auto-built from ./cmd/yoke if empty)")
	fs.StringVar(&driverBin, "driver-bin", os.Getenv("YOKE_STRESS_DRIVER_BIN"), "path to yoke.sandbox.driver/v1 binary (auto-built fake driver if empty)")
	fs.StringVar(&driverName, "driver-name", "stress-remote", "configured sandbox driver name")
	fs.Var(&driverArgs, "driver-arg", "repeatable argument forwarded to driver subprocess")
	fs.Var(&driverEnv, "driver-env", "repeatable KEY=VALUE env var for driver subprocess")
	fs.StringVar(&driverEnvFromCSV, "driver-env-from", os.Getenv("YOKE_STRESS_DRIVER_ENV_FROM"), "comma-separated env var names inherited into driver env_from")
	fs.StringVar(&minIso, "min-isolation", "I3", "minimum isolation tier (I3 or I4)")
	fs.StringVar(&requireAttestation, "require-attestation", "", "optional require_attestation_source (control_plane or driver_probe)")
	fs.StringVar(&remoteWorkDir, "remote-work-dir", "/workspace", "workspace path inside remote sandboxes")
	fs.StringVar(&remoteHarnessLoc, "remote-harness-location", "auto", "fake replay harness location: auto, workspace, or host")
	fs.StringVar(&tiersCSV, "tiers", "5,10,25", "comma-separated concurrency tiers (hard cap 25)")
	fs.StringVar(&scenariosCSV, "scenarios", "all", "comma-separated scenario numbers 1..8 ('all' = 1..7; 8 is opt-in)")
	fs.IntVar(&sleepCycles, "sleep-cycles", 5, "number of sleep/wake cycles per agent in Scenario 2")
	fs.StringVar(&idleTimeout, "idle-timeout", "4s", "isolated daemon sandbox.idle_timeout")
	fs.IntVar(&maxActive, "max-active", 0, "isolated daemon [orchestrator] max_active (0 keeps the daemon default of 8)")
	fs.DurationVar(&turnTimeout, "turn-timeout", 4*time.Minute, "per-turn completion timeout")
	fs.DurationVar(&recoveryTimeout, "recovery-timeout", 3*time.Minute, "crash/driver recovery timeout")
	fs.Float64Var(&maxErrorRate, "max-error-rate", DefaultMaxErrorRate, "abort tier immediately when error rate exceeds this fraction (default 0.10)")
	fs.StringVar(&postTierCheckCmd, "post-tier-check-cmd", os.Getenv("YOKE_STRESS_POST_TIER_CHECK_CMD"), "optional read-only shell command run after each tier")
	fs.IntVar(&realismAgents, "realism-agents", 0, "optional real-model realism tier concurrency (e.g. 2; 0 disables)")
	fs.StringVar(&realismEgressProfile, "realism-egress-profile", os.Getenv("YOKE_STRESS_REALISM_EGRESS_PROFILE"), "egress profile for real-model realism tier")
	fs.StringVar(&realismHarness, "realism-harness", "claude-code", "harness for real-model realism tier")
	fs.StringVar(&realismHarnessVersion, "realism-harness-version", os.Getenv("YOKE_STRESS_REALISM_HARNESS_VERSION"), "pinned harness version for realism tier")
	fs.StringVar(&realismModel, "realism-model", "claude-sonnet-4-6", "model for real-model realism tier")
	fs.StringVar(&realismProviderBaseURL, "realism-provider-base-url", os.Getenv("YOKE_STRESS_REALISM_PROVIDER_BASE_URL"), "provider base URL for real-model realism tier")
	fs.Var(&realismDriverEnv, "realism-driver-env", "repeatable KEY=VALUE extra driver env var for realism tier")
	fs.StringVar(&reportMDPath, "report-md", "", "optional path to write Markdown report")
	fs.StringVar(&reportJSONPath, "report-json", "", "optional path to write JSON report")
	fs.BoolVar(&keepTemp, "keep-temp", false, "retain isolated temporary directories after run")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	tiers, err := parseIntListCSV(tiersCSV)
	if err != nil {
		fmt.Fprintf(os.Stderr, "stress-remote: invalid --tiers: %v\n", err)
		return 2
	}
	scenarios, err := parseScenarioSet(scenariosCSV)
	if err != nil {
		fmt.Fprintf(os.Stderr, "stress-remote: invalid --scenarios: %v\n", err)
		return 2
	}

	var envFrom []string
	if strings.TrimSpace(driverEnvFromCSV) != "" {
		for _, p := range strings.Split(driverEnvFromCSV, ",") {
			if k := strings.TrimSpace(p); k != "" {
				envFrom = append(envFrom, k)
			}
		}
	}

	buildDir, err := os.MkdirTemp("", "yoke-stress-bins-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "stress-remote: mkdirtemp bins: %v\n", err)
		return 1
	}
	defer os.RemoveAll(buildDir)

	if strings.TrimSpace(yokeBin) == "" {
		yokeBin = filepath.Join(buildDir, "yoke")
		fmt.Fprintf(os.Stderr, "stress-remote: building yoke into %s...\n", yokeBin)
		if err := buildGoBinary("./cmd/yoke", yokeBin); err != nil {
			fmt.Fprintf(os.Stderr, "stress-remote: build yoke failed: %v\n", err)
			return 1
		}
	}
	if strings.TrimSpace(driverBin) == "" {
		driverBin = filepath.Join(buildDir, "yoke-fake-sandbox-driver")
		fmt.Fprintf(os.Stderr, "stress-remote: building fake sandbox driver into %s...\n", driverBin)
		if err := buildGoBinary("./cmd/yoke-fake-sandbox-driver", driverBin); err != nil {
			fmt.Fprintf(os.Stderr, "stress-remote: build fake driver failed: %v\n", err)
			return 1
		}
		if len(driverArgs) == 0 {
			driverArgs = append(driverArgs, "--no-suspend")
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cfg := HarnessConfig{
		RunID:                    runID,
		YokeBin:                  yokeBin,
		DriverBin:                driverBin,
		DriverName:               driverName,
		DriverArgs:               driverArgs,
		DriverEnv:                driverEnv,
		DriverEnvFrom:            envFrom,
		MinIsolation:             minIso,
		RequireAttestationSource: requireAttestation,
		RemoteWorkDir:            remoteWorkDir,
		RemoteHarnessLocation:    remoteHarnessLoc,
		Tiers:                    tiers,
		Scenarios:                scenarios,
		SleepCycles:              sleepCycles,
		IdleTimeout:              idleTimeout,
		MaxActive:                maxActive,
		TurnTimeout:              turnTimeout,
		RecoveryTimeout:          recoveryTimeout,
		MaxErrorRate:             maxErrorRate,
		PostTierCheckCmd:         postTierCheckCmd,
		RealismAgents:            realismAgents,
		RealismEgressProfile:     realismEgressProfile,
		RealismHarness:           realismHarness,
		RealismHarnessVersion:    realismHarnessVersion,
		RealismModel:             realismModel,
		RealismProviderBaseURL:   realismProviderBaseURL,
		RealismDriverEnv:         realismDriverEnv,
		KeepTemp:                 keepTemp,
		Logf: func(format string, a ...any) {
			fmt.Fprintf(os.Stderr, "[%s] "+format+"\n", append([]any{time.Now().UTC().Format("15:04:05")}, a...)...)
		},
	}

	rep, err := Run(ctx, cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "stress-remote: run error: %v\n", err)
		return 1
	}

	md := formatMarkdownReport(rep)
	fmt.Fprint(os.Stdout, md)

	if strings.TrimSpace(reportMDPath) != "" {
		if err := os.WriteFile(reportMDPath, []byte(md), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "stress-remote: write report-md failed: %v\n", err)
		}
	}
	if strings.TrimSpace(reportJSONPath) != "" {
		raw, _ := json.MarshalIndent(rep, "", "  ")
		if err := os.WriteFile(reportJSONPath, append(raw, '\n'), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "stress-remote: write report-json failed: %v\n", err)
		}
	}

	for _, t := range rep.Tiers {
		if t.Status != "passed" || len(t.Leaks.SuspectedLeakFlags) > 0 {
			return 1
		}
	}
	return 0
}

func buildGoBinary(pkg, outPath string) error {
	cmd := exec.Command("go", "build", "-o", outPath, pkg)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
