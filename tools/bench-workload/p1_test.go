package main

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/executor"
)

type staticHostProbe struct {
	snap HostMetricsSnapshot
}

func (p staticHostProbe) Sample() (HostMetricsSnapshot, error) {
	return p.snap, nil
}

func quietTestHostProbe() HostProbe {
	return staticHostProbe{
		snap: HostMetricsSnapshot{
			Kernel:        "6.8.0-test",
			CPUModel:      "Test CPU",
			NProc:         16,
			MemBytes:      32 << 30,
			LoadAvg1:      0.32,
			PSICPUAvg10:   0.05,
			PSIIOAvg10:    0.01,
			PSIMemAvg10:   0.00,
			PSIAvailable:  true,
			Governor:      "performance",
			GovernorKnown: true,
		},
	}
}

func buildFakeDriverBinaryForTest(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "yoke-fake-sandbox-driver")
	cmd := exec.Command("go", "build", "-o", bin, "../../cmd/yoke-fake-sandbox-driver")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build yoke-fake-sandbox-driver: %v\n%s", err, string(out))
	}
	return bin
}

// initSyntheticGitMirror creates a tiny local bare git repo with two commits
// (bench-base and bench-pin), a subdirectory sub/ for sparse-checkout tests,
// and an optional mirrorDir layout + corpus.toml + trace.jsonl.
func initSyntheticGitMirror(t *testing.T) (mirrorDir, corpusPath, tracesDir string) {
	t.Helper()
	root := t.TempDir()
	mirrorDir = filepath.Join(root, "mirror")
	bareDir := MirrorGitBarePath(mirrorDir, "git-tiny-demo")
	workDir := filepath.Join(root, "src")
	if err := os.MkdirAll(filepath.Dir(bareDir), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(workDir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(workDir, "docs"), 0o755); err != nil {
		t.Fatal(err)
	}

	runGit := func(dir string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=bench",
			"GIT_AUTHOR_EMAIL=bench@example.invalid",
			"GIT_COMMITTER_NAME=bench",
			"GIT_COMMITTER_EMAIL=bench@example.invalid",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v in %s: %v\n%s", args, dir, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}

	runGit(workDir, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(workDir, "README.md"), []byte("hello demo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "sub", "item.txt"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "docs", "skip.txt"), []byte("unneeded\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(workDir, "add", ".")
	runGit(workDir, "commit", "-m", "base commit")
	baseSHA := runGit(workDir, "rev-parse", "HEAD")

	if err := os.WriteFile(filepath.Join(workDir, "sub", "item.txt"), []byte("v2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(workDir, "add", ".")
	runGit(workDir, "commit", "-m", "pin commit")
	pinSHA := runGit(workDir, "rev-parse", "HEAD")

	runGit(root, "clone", "--bare", workDir, bareDir)
	runGit(bareDir, "update-ref", "refs/heads/bench-base", baseSHA)
	runGit(bareDir, "update-ref", "refs/heads/bench-pin", pinSHA)
	runGit(bareDir, "symbolic-ref", "HEAD", "refs/heads/bench-base")
	if err := EnableGitPartialClone(context.Background(), bareDir); err != nil {
		t.Fatalf("EnableGitPartialClone: %v", err)
	}
	runGit(bareDir, "update-server-info")

	tracesDir = filepath.Join(root, "traces")
	if err := os.MkdirAll(tracesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	traceBody := strings.Join([]string{
		`{"phase":"PH3","op":"exec","argv":["git","clone","--branch","bench-base","${CORPUS_MIRROR}/git/git-tiny-demo.git","${WORKDIR}/repo"],"cwd":"${WORKDIR}","timeout_s":60,"expect":{"exit_code":0}}`,
		`{"phase":"PH3","op":"exec","argv":["git","fetch","origin","bench-pin"],"cwd":"${WORKDIR}/repo","timeout_s":60,"expect":{"exit_code":0}}`,
		fmt.Sprintf(`{"phase":"PH3","op":"exec","argv":["git","checkout","--detach","%s"],"cwd":"${WORKDIR}/repo","timeout_s":60,"expect":{"exit_code":0}}`, pinSHA),
		fmt.Sprintf(`{"phase":"PH3","op":"exec","argv":["git","rev-parse","HEAD"],"cwd":"${WORKDIR}/repo","timeout_s":30,"expect":{"exit_code":0,"stdout_contains":"%s"}}`, pinSHA),
		`{"phase":"PH8","op":"exec","argv":["git","status","--porcelain"],"cwd":"${WORKDIR}/repo","timeout_s":30,"expect":{"exit_code":0,"stdout_equals":""}}`,
		`{"phase":"PH8","op":"exec","argv":["git","init","--bare","${WORKDIR}/.push-target.git"],"cwd":"${WORKDIR}","timeout_s":30,"expect":{"exit_code":0}}`,
		`{"phase":"PH8","op":"exec","argv":["git","remote","add","local-push","${WORKDIR}/.push-target.git"],"cwd":"${WORKDIR}/repo","timeout_s":30,"expect":{"exit_code":0}}`,
		`{"phase":"PH8","op":"read","path":"${WORKDIR}/repo/sub/item.txt","limit":1024}`,
		`{"phase":"PH8","op":"edit","path":"${WORKDIR}/repo/sub/item.txt","edits":[{"old_text":"v2\n","new_text":"v2\nbench-marker\n"}]}`,
		`{"phase":"PH8","op":"exec","argv":["git","add","sub/item.txt"],"cwd":"${WORKDIR}/repo","timeout_s":30,"expect":{"exit_code":0}}`,
		`{"phase":"PH8","op":"exec","argv":["git","-c","user.name=bench","-c","user.email=bench@example.invalid","commit","-m","ph8 commit"],"cwd":"${WORKDIR}/repo","timeout_s":30,"expect":{"exit_code":0}}`,
		`{"phase":"PH8","op":"exec","argv":["git","push","local-push","HEAD:refs/heads/bench-ph8"],"cwd":"${WORKDIR}/repo","timeout_s":30,"expect":{"exit_code":0}}`,
		`{"phase":"PH9","op":"model_call","route":"gateway","fixture":"stream-64k-200ms","timeout_s":30,"expect":{"status":200}}`,
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(tracesDir, "git-tiny-demo.jsonl"), []byte(traceBody), 0o644); err != nil {
		t.Fatal(err)
	}

	corpusPath = filepath.Join(root, "corpus.toml")
	manifestBody := fmt.Sprintf(`
[[repo]]
id           = "git-tiny-demo"
url          = "https://github.com/example/git-tiny-demo"
tag          = "v1.0.0"
sha          = %q
base_sha     = %q
ecosystem    = "git"
tier         = "small"
trace        = "traces/git-tiny-demo.jsonl"
sparse_paths = ["sub"]
toolchain    = { git = "2.40.0" }
`, pinSHA, baseSHA)
	if err := os.WriteFile(corpusPath, []byte(manifestBody), 0o644); err != nil {
		t.Fatal(err)
	}
	return mirrorDir, corpusPath, tracesDir
}

func TestResolveExternalDriverLaunch(t *testing.T) {
	cfgDir := t.TempDir()
	cfgPath := filepath.Join(cfgDir, "config.toml")
	envPath := filepath.Join(cfgDir, "env")
	if err := os.WriteFile(envPath, []byte("BENCH_TEST_DRV_TOKEN=super-secret-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgTOML := `
[[sandbox.drivers]]
name = "demo-drv"
bin = "~/bin/my-driver"
args = ["--profile", "staging"]
min_isolation = "I3"
egress_profile = "staging-net"
allow_delegated_egress_credentials = true
env_from = ["BENCH_TEST_DRV_TOKEN"]

[sandbox.drivers.env]
DEMO_IMAGE = "golang:1.24-bookworm"
`
	if err := os.WriteFile(cfgPath, []byte(cfgTOML), 0o600); err != nil {
		t.Fatal(err)
	}

	launch, err := ResolveExternalDriverLaunch(ExternalDriverConfig{
		ProfileName:    "demo-drv",
		YokeConfigPath: cfgPath,
		Args:           []string{"--extra"},
		Env:            []string{"DEMO_IMAGE=golang:1.25-bookworm", "CUSTOM_KEY=abc"},
	})
	if err != nil {
		t.Fatalf("ResolveExternalDriverLaunch: %v", err)
	}
	if strings.HasPrefix(launch.Bin, "~/") || !strings.HasSuffix(launch.Bin, filepath.Join("bin", "my-driver")) {
		t.Fatalf("expected ~ expanded bin, got %q", launch.Bin)
	}
	if len(launch.Args) != 3 || launch.Args[0] != "--profile" || launch.Args[2] != "--extra" {
		t.Fatalf("unexpected args: %v", launch.Args)
	}
	if launch.MinIsolation != "I3" || launch.EgressProfile != "staging-net" || !launch.DelegateEgressCredentials {
		t.Fatalf("unexpected profile metadata: %+v", launch)
	}

	envMap := make(map[string]string, len(launch.Env))
	for _, kv := range launch.Env {
		if k, v, ok := strings.Cut(kv, "="); ok {
			envMap[k] = v
		}
	}
	if envMap["BENCH_TEST_DRV_TOKEN"] != "super-secret-value" {
		t.Fatalf("expected env_from secret to be resolved into subprocess env")
	}
	if envMap["DEMO_IMAGE"] != "golang:1.25-bookworm" {
		t.Fatalf("CLI --driver-env did not override profile env: got %q", envMap["DEMO_IMAGE"])
	}
	if envMap["CUSTOM_KEY"] != "abc" {
		t.Fatalf("missing CUSTOM_KEY in env")
	}

	// Control-plane authority variables must be rejected without leaking values.
	secretVal := "never-echo-this-token-12345"
	_, err = ResolveExternalDriverLaunch(ExternalDriverConfig{
		Bin: "/bin/true",
		Env: []string{"YOKE_AUTH_TOKEN=" + secretVal},
	})
	if err == nil {
		t.Fatalf("expected control-plane authority env key to be rejected")
	}
	if strings.Contains(err.Error(), secretVal) {
		t.Fatalf("error leaked secret value: %v", err)
	}

	// Missing bin and profile fails closed.
	if _, err := ResolveExternalDriverLaunch(ExternalDriverConfig{}); err == nil {
		t.Fatalf("expected missing bin/profile to fail")
	}
}

func TestExternalDriverTargetEndToEndWithSleepTiersAndMirrorStaging(t *testing.T) {
	fakeBin := buildFakeDriverBinaryForTest(t)
	mirrorDir, corpusPath, tracesDir := initSyntheticGitMirror(t)

	var logBuf bytes.Buffer
	rep, err := RunBenchmark(context.Background(), RunConfig{
		TargetName: "driver",
		ExternalDriver: ExternalDriverConfig{
			Bin: fakeBin,
			Args: []string{
				"--sleep-tiers=hot,cold",
				"--sleep-placement-keys=2",
				"--sleep-memory-bytes=67108864",
			},
			MirrorDir:   mirrorDir,
			ImageRef:    "test-toolchain:1.0",
			NodeLoadCmd: "echo 'node_load=0.12'",
			NetBytesCmd: "echo '1024 2048'",
		},
		CorpusPath:     corpusPath,
		TracesDir:      tracesDir,
		MirrorDir:      mirrorDir,
		Repos:          []string{"git-tiny-demo"},
		Phases:         []string{"PH1", "PH2", "PH3", "PH8", "PH9", "PH10"},
		Reps:           1,
		Seed:           42,
		Smoke:          true,
		Toggles:        DefaultToggleSet(),
		BootstrapIters: 200,
		Probe:          quietTestHostProbe(),
		LogOut:         &logBuf,
	})
	if err != nil {
		t.Fatalf("RunBenchmark(driver): %v\nlogs:\n%s", err, logBuf.String())
	}

	if rep.Driver.ImageRef != "test-toolchain:1.0" {
		t.Fatalf("Driver.ImageRef = %q, want test-toolchain:1.0", rep.Driver.ImageRef)
	}
	if rep.Driver.NodeContention != "sampled" || rep.Driver.NodeLoadSample != "node_load=0.12" {
		t.Fatalf("unexpected node contention metadata: %q / %q", rep.Driver.NodeContention, rep.Driver.NodeLoadSample)
	}
	if rep.Driver.RequestedCPUPct != 400 || rep.Driver.RequestedMemBytes != 8<<30 {
		t.Fatalf("unexpected requested limits: cpu=%d mem=%d", rep.Driver.RequestedCPUPct, rep.Driver.RequestedMemBytes)
	}

	byPhase := make(map[string]CellResult, len(rep.Cells))
	for _, c := range rep.Cells {
		byPhase[c.Phase] = c
	}

	for _, wantOK := range []string{"PH1", "PH2:hot", "PH2:cold", "PH3", "PH8"} {
		c, ok := byPhase[wantOK]
		if !ok {
			t.Fatalf("missing phase %s in report", wantOK)
		}
		if c.Status != "ok" {
			t.Fatalf("phase %s status = %q (reason=%q), want ok\nlogs:\n%s", wantOK, c.Status, c.InvalidReason, logBuf.String())
		}
	}

	hot := byPhase["PH2:hot"]
	if hot.SleepWake == nil || !hot.SleepWake.GenerationMatched || hot.SleepWake.HeldMemoryBytes != 67108864 || hot.SleepWake.PlacementKey == "" {
		t.Fatalf("unexpected PH2:hot SleepWake metrics: %+v", hot.SleepWake)
	}
	cold := byPhase["PH2:cold"]
	if cold.SleepWake == nil || !cold.SleepWake.GenerationMatched || cold.SleepWake.HeldMemoryBytes != 0 {
		t.Fatalf("unexpected PH2:cold SleepWake metrics: %+v", cold.SleepWake)
	}

	// Unadvertised warm tier, unconfigured PH9 gateway, and unadvertised PH10 must skip cleanly.
	for _, wantSkip := range []string{"PH2:warm", "PH9", "PH10"} {
		c, ok := byPhase[wantSkip]
		if !ok {
			t.Fatalf("missing phase %s in report", wantSkip)
		}
		if c.Status != "skipped" {
			t.Fatalf("phase %s status = %q, want skipped", wantSkip, c.Status)
		}
	}
}

type localExecForTest struct {
	workDir string
}

func (l localExecForTest) Exec(ctx context.Context, req executor.ExecReq) (executor.ExecResp, error) {
	t0 := time.Now()
	cmd := exec.CommandContext(ctx, req.Argv[0], req.Argv[1:]...)
	cmd.Dir = l.workDir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	exitCode := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			exitCode = ee.ExitCode()
			err = nil
		}
	}
	return executor.ExecResp{
		ExitCode: exitCode,
		Stdout:   stdout.String(),
		Stderr:   stderr.String(),
		Duration: time.Since(t0),
	}, err
}

func (l localExecForTest) Read(context.Context, executor.ReadReq) (executor.ReadResp, error) {
	return executor.ReadResp{}, executor.ErrNotSupported
}
func (l localExecForTest) Write(context.Context, executor.WriteReq) (executor.WriteResp, error) {
	return executor.WriteResp{}, executor.ErrNotSupported
}
func (l localExecForTest) Edit(context.Context, executor.EditReq) (executor.EditResp, error) {
	return executor.EditResp{}, executor.ErrNotSupported
}
func (l localExecForTest) Upload(context.Context, executor.UploadReq) (executor.UploadResp, error) {
	return executor.UploadResp{}, executor.ErrNotSupported
}
func (l localExecForTest) Download(context.Context, executor.DownloadReq) (executor.DownloadResp, error) {
	return executor.DownloadResp{}, executor.ErrNotSupported
}
func (l localExecForTest) PTYAttach(context.Context, executor.PTYAttachReq) (executor.PTYStream, error) {
	return nil, executor.ErrNotSupported
}

func TestPH10CredProbePassAndLeakFailClosed(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
				http.Error(w, "missing auth", http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/leak":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("leaked=" + BenchGatewayCredPrefix + "real-key"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ex := localExecForTest{workDir: t.TempDir()}

	okRes, _, _, err := execHTTPURLCredProbe(context.Background(), ex, srv.URL+"/ok", BenchGatewayPlaceholder, 15*time.Second)
	if err != nil {
		t.Fatalf("execHTTPURLCredProbe(/ok): %v", err)
	}
	if okRes.Status != 200 || okRes.LeakedCredential {
		t.Fatalf("unexpected /ok cred probe result: %+v", okRes)
	}

	leakRes, _, _, err := execHTTPURLCredProbe(context.Background(), ex, srv.URL+"/leak", BenchGatewayPlaceholder, 15*time.Second)
	if err != nil {
		t.Fatalf("execHTTPURLCredProbe(/leak): %v", err)
	}
	if !leakRes.LeakedCredential {
		t.Fatalf("expected LeakedCredential=true on /leak, got %+v", leakRes)
	}
}

func TestP1ToggleValidationAndTransforms(t *testing.T) {
	// Size profiles (Proposal Section 5.6).
	for _, tc := range []struct {
		size string
		cpu  int
		mem  int64
	}{
		{"S", 200, 4 << 30},
		{"M", 400, 8 << 30},
		{"L", 800, 16 << 30},
	} {
		lim, err := ResourceLimitsForSize(tc.size)
		if err != nil || lim.MaxCPUPercent != tc.cpu || lim.MaxMemoryBytes != tc.mem {
			t.Fatalf("ResourceLimitsForSize(%q) = (%+v, %v), want cpu=%d mem=%d", tc.size, lim, err, tc.cpu, tc.mem)
		}
	}
	if _, err := ResourceLimitsForSize("XL"); err == nil {
		t.Fatalf("expected XL size to be rejected")
	}

	// Valid toggles pass; invalid values fail.
	valid := ToggleSet{
		Image:       "bare",
		DepCache:    "hardlink-store",
		Git:         "partial-sparse",
		BuildCache:  "local-cache",
		Cred:        "short-lived-mint",
		Size:        "L",
		Concurrency: 4,
	}
	if err := validateToggleSet(valid); err != nil {
		t.Fatalf("valid toggle set rejected: %v", err)
	}
	badGit := valid
	badGit.Git = "bogus"
	if err := validateToggleSet(badGit); err == nil {
		t.Fatalf("expected invalid --git to fail")
	}
	badDep := valid
	badDep.DepCache = "pull-through-proxy"
	if err := validateToggleSet(badDep); err == nil {
		t.Fatalf("expected P2-only --depcache to fail")
	}
	badConc := valid
	badConc.Concurrency = 0
	if err := validateToggleSet(badConc); err == nil {
		t.Fatalf("expected concurrency=0 to fail")
	}

	repo := RepoEntry{ID: "demo", SparsePaths: []string{"src", "tests"}}
	cloneStep := TraceStep{
		Phase: "PH3",
		Op:    "exec",
		Argv:  []string{"git", "clone", "--branch", "bench-base", "${CORPUS_MIRROR}/git/demo.git", "${WORKDIR}/repo"},
	}

	// partial-sparse with SparsePaths adds --filter=blob:none --sparse plus sparse-checkout set.
	tSparse := DefaultToggleSet()
	tSparse.Git = "partial-sparse"
	out, err := expandToggleSteps([]TraceStep{cloneStep}, tSparse, repo, toggleCacheContext{})
	if err != nil {
		t.Fatalf("expandToggleSteps(partial-sparse): %v", err)
	}
	if len(out) != 2 {
		t.Fatalf("expected 2 steps for partial-sparse with sparse_paths, got %d", len(out))
	}
	if !strings.Contains(strings.Join(out[0].Argv, " "), "--filter=blob:none --sparse") {
		t.Fatalf("missing partial-sparse flags: %v", out[0].Argv)
	}
	if strings.Join(out[1].Argv, " ") != "git sparse-checkout set src tests" {
		t.Fatalf("unexpected sparse-checkout step: %v", out[1].Argv)
	}

	// worktree rewrites clone to worktree add.
	tWT := DefaultToggleSet()
	tWT.Git = "worktree"
	out, err = expandToggleSteps([]TraceStep{cloneStep}, tWT, repo, toggleCacheContext{})
	if err != nil || len(out) != 1 || !strings.Contains(strings.Join(out[0].Argv, " "), "worktree add --detach") {
		t.Fatalf("unexpected worktree transform: out=%+v err=%v", out, err)
	}

	// reference errors if refBarePath is empty; adds --reference-if-able when present.
	tRef := DefaultToggleSet()
	tRef.Git = "reference"
	if _, err := expandToggleSteps([]TraceStep{cloneStep}, tRef, repo, toggleCacheContext{}); err == nil {
		t.Fatalf("expected --git=reference without bare path to error")
	}
	out, err = expandToggleSteps([]TraceStep{cloneStep}, tRef, repo, toggleCacheContext{refBarePath: "/mirror/demo.git"})
	if err != nil || !strings.Contains(strings.Join(out[0].Argv, " "), "--reference-if-able /mirror/demo.git") {
		t.Fatalf("unexpected reference transform: out=%+v err=%v", out, err)
	}

	// depcache=tenant-volume + buildcache=local-cache rewrite Go/Python/Node/Rust cache vars & args.
	tCache := DefaultToggleSet()
	tCache.DepCache = "tenant-volume"
	tCache.BuildCache = "local-cache"
	tCache.Concurrency = 2
	cacheStep := TraceStep{
		Phase: "PH5",
		Op:    "exec",
		Argv:  []string{"cargo", "build", "--config", `source.vendored-sources.directory="${WORKDIR}/.cargo-vendor"`, "--cache-dir", "${WORKDIR}/.ruff_cache"},
		Env: map[string]string{
			"GOMODCACHE":       "${WORKDIR}/.gomodcache",
			"GOCACHE":          "${WORKDIR}/.gocache",
			"UV_CACHE_DIR":     "${WORKDIR}/.uv-cache",
			"PNPM_STORE_DIR":   "${WORKDIR}/.pnpm-store",
			"CARGO_VENDOR_DIR": "${WORKDIR}/.cargo-vendor",
			"CARGO_HOME":       "${WORKDIR}/.cargo-home",
			"CARGO_TARGET_DIR": "${WORKDIR}/.cargo-target",
		},
	}
	cctx := toggleCacheContext{
		targetName:  "fake",
		cacheRoot:   t.TempDir(),
		workerIdx:   1,
		concurrency: 2,
	}
	out, err = expandToggleSteps([]TraceStep{cacheStep}, tCache, repo, cctx)
	if err != nil {
		t.Fatalf("expandToggleSteps(cache): %v", err)
	}
	env := out[0].Env
	if !strings.HasPrefix(env["GOMODCACHE"], cctx.cacheRoot) ||
		!strings.HasPrefix(env["GOCACHE"], cctx.cacheRoot) ||
		!strings.HasPrefix(env["UV_CACHE_DIR"], cctx.cacheRoot) ||
		!strings.HasPrefix(env["PNPM_STORE_DIR"], cctx.cacheRoot) ||
		!strings.HasSuffix(env["CARGO_TARGET_DIR"], "cargo-target-w1") {
		t.Fatalf("unexpected rewritten cache env: %+v", env)
	}
	if !strings.Contains(strings.Join(out[0].Argv, " "), filepath.Join(cctx.cacheRoot, "deps", "demo", "cargo-vendor")) {
		t.Fatalf("cargo vendored-sources arg not rewritten: %v", out[0].Argv)
	}
	if !strings.Contains(strings.Join(out[0].Argv, " "), filepath.Join(cctx.cacheRoot, "build", "demo", "ruff-cache")) {
		t.Fatalf("ruff --cache-dir arg not rewritten: %v", out[0].Argv)
	}

	// depcache=hardlink-store sets UV_LINK_MODE and pnpm hardlink env.
	tHL := DefaultToggleSet()
	tHL.DepCache = "hardlink-store"
	out, err = expandToggleSteps([]TraceStep{cacheStep}, tHL, repo, toggleCacheContext{targetName: "fake"})
	if err != nil {
		t.Fatalf("expandToggleSteps(hardlink-store): %v", err)
	}
	if out[0].Env["UV_LINK_MODE"] != "hardlink" || out[0].Env["npm_config_package_import_method"] != "hardlink" {
		t.Fatalf("missing hardlink env vars: %+v", out[0].Env)
	}
}

func TestAllGitTogglesAndConcurrencyEndToEndWithRace(t *testing.T) {
	fakeBin := buildFakeDriverBinaryForTest(t)
	mirrorDir, corpusPath, tracesDir := initSyntheticGitMirror(t)

	for _, gitMode := range []string{"full", "partial-sparse", "worktree", "reference"} {
		t.Run("git_"+gitMode, func(t *testing.T) {
			toggles := DefaultToggleSet()
			toggles.Git = gitMode
			var logBuf bytes.Buffer
			rep, err := RunBenchmark(context.Background(), RunConfig{
				TargetName:     "fake",
				DriverBin:      fakeBin,
				CorpusPath:     corpusPath,
				TracesDir:      tracesDir,
				MirrorDir:      mirrorDir,
				Repos:          []string{"git-tiny-demo"},
				Phases:         []string{"PH1", "PH3", "PH8"},
				Reps:           1,
				Seed:           7,
				Smoke:          true,
				Toggles:        toggles,
				BootstrapIters: 200,
				Probe:          quietTestHostProbe(),
				LogOut:         &logBuf,
			})
			if err != nil {
				t.Fatalf("RunBenchmark(git=%s): %v\n%s", gitMode, err, logBuf.String())
			}
			for _, c := range rep.Cells {
				if c.Status != "ok" {
					t.Fatalf("git=%s phase %s status=%q reason=%q", gitMode, c.Phase, c.Status, c.InvalidReason)
				}
			}
		})
	}

	// Parallel concurrency=3 under -race with persistent cache dir.
	t.Run("concurrency_3_race", func(t *testing.T) {
		toggles := DefaultToggleSet()
		toggles.Concurrency = 3
		toggles.DepCache = "tenant-volume"
		toggles.BuildCache = "local-cache"
		cacheDir := filepath.Join(t.TempDir(), "persist-cache")
		var logBuf bytes.Buffer
		rep, err := RunBenchmark(context.Background(), RunConfig{
			TargetName:     "fake",
			DriverBin:      fakeBin,
			CorpusPath:     corpusPath,
			TracesDir:      tracesDir,
			MirrorDir:      mirrorDir,
			CacheDir:       cacheDir,
			Repos:          []string{"git-tiny-demo"},
			Phases:         []string{"PH1", "PH3", "PH8"},
			Reps:           1,
			Seed:           99,
			Smoke:          true,
			Toggles:        toggles,
			BootstrapIters: 200,
			Probe:          quietTestHostProbe(),
			LogOut:         &logBuf,
		})
		if err != nil {
			t.Fatalf("RunBenchmark(concurrency=3): %v\n%s", err, logBuf.String())
		}
		if rep.ConcurrencySummary == nil ||
			rep.ConcurrencySummary.Concurrency != 3 ||
			rep.ConcurrencySummary.TotalSandboxes != 3 ||
			rep.ConcurrencySummary.SucceededSandboxes != 3 ||
			rep.ConcurrencySummary.ThroughputSandboxesSec <= 0 {
			t.Fatalf("unexpected ConcurrencySummary: %+v", rep.ConcurrencySummary)
		}
		for _, c := range rep.Cells {
			if c.Status != "ok" || len(c.SamplesMS.Cold) != 3 {
				t.Fatalf("phase %s status=%q cold_n=%d (want ok, 3)", c.Phase, c.Status, len(c.SamplesMS.Cold))
			}
		}
	})
}

func TestCheckExecutionModeWithConcurrencyFailClosed(t *testing.T) {
	failedPF := PreflightResult{
		LoadAvg1PerCPU: 1.5,
		Passed:         false,
		Reasons:        []string{"loadavg1_per_cpu=1.5000 >= threshold 0.10"},
	}
	passedPF := PreflightResult{Passed: true}

	// Loaded host allows --smoke with concurrency <= MaxSmokeConcurrency (4).
	if err := CheckExecutionModeWithConcurrency(failedPF, true, false, 1, 1, 4); err != nil {
		t.Fatalf("expected smoke with concurrency=4 to be allowed on loaded host, got: %v", err)
	}
	// Loaded host refuses --smoke with concurrency > 4 without --dedicated-host.
	if err := CheckExecutionModeWithConcurrency(failedPF, true, false, 1, 1, 5); err == nil {
		t.Fatalf("expected smoke with concurrency=5 on loaded host to fail closed")
	}
	// --dedicated-host unlocks concurrency > 4 and heavy matrix.
	if err := CheckExecutionModeWithConcurrency(failedPF, false, true, 13, 10, 8); err != nil {
		t.Fatalf("expected --dedicated-host to allow matrix, got: %v", err)
	}
	// Quiet host passes matrix mode without --dedicated-host.
	if err := CheckExecutionModeWithConcurrency(passedPF, false, false, 13, 10, 8); err != nil {
		t.Fatalf("expected quiet host to allow matrix, got: %v", err)
	}
}

func TestCompareResultsTogglesDiffAndPH2Ordering(t *testing.T) {
	baseToggles := DefaultToggleSet()
	candToggles := DefaultToggleSet()
	candToggles.Git = "partial-sparse"
	candToggles.Size = "L"

	makeReport := func(runID string, toggles ToggleSet, p3, hot, cold float64) *ResultsReport {
		return &ResultsReport{
			Schema: ResultsSchemaVersion,
			RunID:  runID,
			Driver: DriverInfo{Name: "fake"},
			Cells: []CellResult{
				{
					CellID:      "r/PH3/" + toggles.Git,
					Repo:        "go-small-cobra",
					SHA:         "e94f6d0dd9a5e5738dca6bce03c4b1207ffbc0ec",
					TraceSHA256: "abc",
					Toolchain:   map[string]string{"go": "1.27.4"},
					Phase:       "PH3",
					Toggles:     toggles,
					Status:      "ok",
					SamplesMS:   SampleBuckets{Cold: []float64{p3}},
				},
				{
					CellID:      "r/PH2:cold/" + toggles.Git,
					Repo:        "go-small-cobra",
					SHA:         "e94f6d0dd9a5e5738dca6bce03c4b1207ffbc0ec",
					TraceSHA256: "abc",
					Toolchain:   map[string]string{"go": "1.27.4"},
					Phase:       "PH2:cold",
					Toggles:     toggles,
					Status:      "ok",
					SamplesMS:   SampleBuckets{Cold: []float64{cold}},
				},
				{
					CellID:      "r/PH2:hot/" + toggles.Git,
					Repo:        "go-small-cobra",
					SHA:         "e94f6d0dd9a5e5738dca6bce03c4b1207ffbc0ec",
					TraceSHA256: "abc",
					Toolchain:   map[string]string{"go": "1.27.4"},
					Phase:       "PH2:hot",
					Toggles:     toggles,
					Status:      "ok",
					SamplesMS:   SampleBuckets{Cold: []float64{hot}},
				},
			},
		}
	}

	base := makeReport("run-base", baseToggles, 500, 10, 80)
	cand := makeReport("run-cand", candToggles, 300, 10, 75)
	cmp, err := CompareResults(base, cand, DefaultCompareOptions())
	if err != nil {
		t.Fatalf("CompareResults: %v", err)
	}
	if len(cmp.TogglesDiff) != 2 {
		t.Fatalf("expected 2 toggle diffs, got %v", cmp.TogglesDiff)
	}
	if len(cmp.Rows) != 3 || cmp.Rows[0].Phase != "PH2:hot" || cmp.Rows[1].Phase != "PH2:cold" || cmp.Rows[2].Phase != "PH3" {
		t.Fatalf("unexpected row order: %+v", cmp.Rows)
	}
	md := FormatCompareMarkdown(cmp)
	if !strings.Contains(md, "git: full -> partial-sparse") || !strings.Contains(md, "size: M -> L") {
		t.Fatalf("markdown missing toggle delta line:\n%s", md)
	}
}

func TestCorpusManifestChangelogValidation(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.toml")
	content := `
[[repo]]
id = "go-small-demo"
url = "https://github.com/spf13/cobra"
sha = "e94f6d0dd9a5e5738dca6bce03c4b1207ffbc0ec"
ecosystem = "go"
tier = "small"

[[changelog]]
date = "2026-12-19"
repo_id = "go-small-demo"
action = "replace-pin"
`
	if err := os.WriteFile(bad, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCorpusManifest(bad); err == nil {
		t.Fatalf("expected changelog entry without reason to fail validation")
	}
}
