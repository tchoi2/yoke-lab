package bwrap

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/tchoi2/tawl/internal/conformance"
	"github.com/tchoi2/tawl/internal/conformance/jail"
	"github.com/tchoi2/tawl/internal/sandbox"
)

func TestMain(m *testing.M) {
	MaybeRunJailExec()
	os.Exit(m.Run())
}

// ---------------------------------------------------------------------------
// Cross-platform unit tests
// ---------------------------------------------------------------------------

func TestParseBwrapVersion(t *testing.T) {
	cases := []struct {
		raw      string
		want     BwrapVersion
		supports bool
		wantErr  bool
	}{
		{raw: "bubblewrap 0.6.1\n", want: BwrapVersion{0, 6, 1}, supports: false},
		{raw: "bubblewrap 0.6.99", want: BwrapVersion{0, 6, 99}, supports: false},
		{raw: "bubblewrap 0.7.0", want: BwrapVersion{0, 7, 0}, supports: true},
		{raw: "bubblewrap 0.9.0-1ubuntu1\n", want: BwrapVersion{0, 9, 0}, supports: true},
		{raw: "bubblewrap 0.11.0+git", want: BwrapVersion{0, 11, 0}, supports: true},
		{raw: "bubblewrap 1.0.0", want: BwrapVersion{1, 0, 0}, supports: true},
		{raw: "0.8.2", want: BwrapVersion{0, 8, 2}, supports: true},
		{raw: "bubblewrap 0.7", want: BwrapVersion{0, 7, 0}, supports: true},
		{raw: "", wantErr: true},
		{raw: "bubblewrap unknown", wantErr: true},
		{raw: "bubblewrap a.b.c", wantErr: true},
	}
	for _, tc := range cases {
		got, err := ParseBwrapVersion(tc.raw)
		if tc.wantErr {
			if err == nil {
				t.Errorf("ParseBwrapVersion(%q): expected error, got %v", tc.raw, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseBwrapVersion(%q): unexpected error: %v", tc.raw, err)
			continue
		}
		if got != tc.want {
			t.Errorf("ParseBwrapVersion(%q) = %v, want %v", tc.raw, got, tc.want)
		}
		if got.SupportsTmpfsSize() != tc.supports {
			t.Errorf("(%v).SupportsTmpfsSize() = %v, want %v", got, got.SupportsTmpfsSize(), tc.supports)
		}
	}
}

func TestBuildPlanTmpfsSizeFlag(t *testing.T) {
	ws := t.TempDir()
	spec := sandbox.LaunchSpec{
		WorkDir:    ws,
		PrivateTmp: true,
		Limits: sandbox.ResourceLimits{
			TmpfsSizeBytes: 16 * 1024 * 1024,
		},
	}

	plan061, err := BuildPlan(spec, []string{"/bin/true"}, BuildOptions{
		ExecPath:     "/usr/local/bin/tawl",
		BwrapVersion: BwrapVersion{0, 6, 1},
		TargetArch:   "amd64",
	})
	if err != nil {
		t.Fatalf("BuildPlan(0.6.1): %v", err)
	}
	if slices.Contains(plan061.BwrapArgs, "--size") {
		t.Fatalf("bwrap 0.6.1 must NOT emit --size; args=%v", plan061.BwrapArgs)
	}
	if !hasArgPair(plan061.BwrapArgs, "--tmpfs", "/tmp") {
		t.Fatalf("bwrap 0.6.1 missing --tmpfs /tmp; args=%v", plan061.BwrapArgs)
	}

	plan070, err := BuildPlan(spec, []string{"/bin/true"}, BuildOptions{
		ExecPath:     "/usr/local/bin/tawl",
		BwrapVersion: BwrapVersion{0, 7, 0},
		TargetArch:   "amd64",
	})
	if err != nil {
		t.Fatalf("BuildPlan(0.7.0): %v", err)
	}
	wantSeq := []string{"--size", strconv.FormatInt(16*1024*1024, 10), "--tmpfs", "/tmp"}
	if !hasArgSeq(plan070.BwrapArgs, wantSeq...) {
		t.Fatalf("bwrap 0.7.0 missing %v; args=%v", wantSeq, plan070.BwrapArgs)
	}

	// Zero TmpfsSizeBytes must omit --size even on bwrap >= 0.7.0.
	specZero := spec
	specZero.Limits.TmpfsSizeBytes = 0
	planZero, err := BuildPlan(specZero, []string{"/bin/true"}, BuildOptions{
		ExecPath:     "/usr/local/bin/tawl",
		BwrapVersion: BwrapVersion{0, 9, 0},
		TargetArch:   "amd64",
	})
	if err != nil {
		t.Fatalf("BuildPlan(zero size): %v", err)
	}
	if slices.Contains(planZero.BwrapArgs, "--size") {
		t.Fatalf("zero TmpfsSizeBytes must NOT emit --size; args=%v", planZero.BwrapArgs)
	}
}

func TestHarnessDefaultLimits(t *testing.T) {
	// Small core count floors at MinHarnessTasksMax (512) and >= 1 GiB memory.
	low := HarnessDefaultLimits(4)
	if low.MaxPIDs != MinHarnessTasksMax || low.MaxPIDs < 512 {
		t.Fatalf("HarnessDefaultLimits(4).MaxPIDs = %d, want %d", low.MaxPIDs, MinHarnessTasksMax)
	}
	if low.MaxMemoryBytes < MinHarnessMemoryBytes || low.MaxMemoryBytes != 1<<30 {
		t.Fatalf("HarnessDefaultLimits(4).MaxMemoryBytes = %d, want %d", low.MaxMemoryBytes, MinHarnessMemoryBytes)
	}

	// High core count scales with 3*nproc (e.g. 192 vCPUs -> 576, 256 -> 768).
	high := HarnessDefaultLimits(192)
	if high.MaxPIDs != 576 {
		t.Fatalf("HarnessDefaultLimits(192).MaxPIDs = %d, want 576", high.MaxPIDs)
	}
	veryHigh := HarnessDefaultLimits(256)
	if veryHigh.MaxPIDs != 768 {
		t.Fatalf("HarnessDefaultLimits(256).MaxPIDs = %d, want 768", veryHigh.MaxPIDs)
	}

	// ApplyHarnessDefaults fills only unset fields and preserves explicit smaller limits.
	tight := sandbox.ResourceLimits{
		MaxPIDs:          24,
		MaxMemoryBytes:   48 * 1024 * 1024,
		MaxFileSizeBytes: 8 * 1024 * 1024,
	}
	applied := ApplyHarnessDefaults(tight, 192)
	if applied.MaxPIDs != 24 {
		t.Fatalf("ApplyHarnessDefaults clobbered explicit MaxPIDs: got %d want 24", applied.MaxPIDs)
	}
	if applied.MaxMemoryBytes != 48*1024*1024 {
		t.Fatalf("ApplyHarnessDefaults clobbered explicit MaxMemoryBytes: got %d", applied.MaxMemoryBytes)
	}
	if applied.MaxFileSizeBytes != 8*1024*1024 {
		t.Fatalf("ApplyHarnessDefaults clobbered explicit MaxFileSizeBytes: got %d", applied.MaxFileSizeBytes)
	}
	if applied.TmpfsSizeBytes != DefaultTmpfsSizeBytes {
		t.Fatalf("ApplyHarnessDefaults did not fill zero TmpfsSizeBytes: got %d want %d", applied.TmpfsSizeBytes, DefaultTmpfsSizeBytes)
	}

	// All-zero limits receive full harness defaults.
	filled := ApplyHarnessDefaults(sandbox.ResourceLimits{}, 192)
	if filled.MaxPIDs != 576 || filled.MaxMemoryBytes != MinHarnessMemoryBytes {
		t.Fatalf("ApplyHarnessDefaults(zero, 192) = %+v", filled)
	}
}

func TestExecConfigRoundTrip(t *testing.T) {
	in := ExecConfig{
		MaxFileSizeBytes: 8 * 1024 * 1024,
		EnableLandlock:   true,
		LandlockMinABI:   4,
		LandlockRules: []LandlockRule{
			{Path: "/usr", Writable: false},
			{Path: "/etc", Writable: false, Optional: true},
			{Path: "/tmp/my work dir", Writable: true},
			{Path: "/tmp/opt dir", Writable: true, Optional: true},
		},
		NoNewPrivs:      true,
		Chdir:           "/tmp/my work dir",
		RestoreAffinity: "ffff",
	}
	raw, err := in.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	got, err := ParseExecConfig(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("ParseExecConfig: %v", err)
	}
	if got.MaxFileSizeBytes != in.MaxFileSizeBytes ||
		got.EnableLandlock != in.EnableLandlock ||
		got.LandlockMinABI != in.LandlockMinABI ||
		got.NoNewPrivs != in.NoNewPrivs ||
		got.Chdir != in.Chdir ||
		got.RestoreAffinity != in.RestoreAffinity ||
		len(got.LandlockRules) != len(in.LandlockRules) {
		t.Fatalf("round-trip mismatch:\ngot:  %+v\nwant: %+v", got, in)
	}
	for i := range in.LandlockRules {
		if got.LandlockRules[i] != in.LandlockRules[i] {
			t.Fatalf("rule[%d] = %+v, want %+v", i, got.LandlockRules[i], in.LandlockRules[i])
		}
	}

	// Reject newline injection in paths.
	bad := ExecConfig{Chdir: "/tmp/a\nLANDLOCK 0"}
	if _, err := bad.Encode(); err == nil {
		t.Fatalf("expected Encode error for newline in Chdir")
	}
	// Reject unknown directives.
	if _, err := ParseExecConfig(strings.NewReader("BOGUS 1\n")); err == nil {
		t.Fatalf("expected ParseExecConfig error for unknown directive")
	}
}

func TestBuildPlanStrictAllowlist(t *testing.T) {
	dir := t.TempDir()
	ws := filepath.Join(dir, "ws")
	home := filepath.Join(dir, "home")
	roDir := filepath.Join(ws, "ro")
	denDir := filepath.Join(ws, "denied_dir")
	denFile := filepath.Join(ws, "denied_file")
	for _, d := range []string{ws, home, roDir, denDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(denFile, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	spec := sandbox.LaunchSpec{
		WorkDir:     ws,
		HomeDir:     home,
		ROPaths:     []string{roDir},
		DeniedPaths: []string{denDir, denFile},
		PrivateTmp:  true,
		Env: map[string]string{
			"PATH": "/usr/bin:/bin",
			"HOME": home,
		},
		Limits: sandbox.ResourceLimits{
			MaxFileSizeBytes: 8 * 1024 * 1024,
			TmpfsSizeBytes:   16 * 1024 * 1024,
		},
	}
	opts := BuildOptions{
		ExecPath:     "/usr/local/bin/tawl",
		BwrapVersion: BwrapVersion{0, 7, 0},
		TargetArch:   "amd64",
	}

	plan, err := BuildPlan(spec, []string{"/bin/echo", "hi"}, opts)
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}

	requiredFlags := [][]string{
		{"--unshare-user"},
		{"--unshare-pid"},
		{"--unshare-ipc"},
		{"--unshare-uts"},
		{"--unshare-net"},
		{"--unshare-cgroup"},
		{"--die-with-parent"},
		{"--new-session"},
		{"--cap-drop", "ALL"},
		{"--tmpfs", "/"},
		{"--ro-bind", "/usr", "/usr"},
		{"--dev", "/dev"},
		{"--proc", "/proc"},
		{"--size", strconv.FormatInt(16*1024*1024, 10), "--tmpfs", "/tmp"},
		{"--bind", ws, ws},
		{"--bind", home, home},
		{"--ro-bind", "/usr/local/bin/tawl", InJailExecPath},
		{"--ro-bind", roDir, roDir},
		{"--tmpfs", denDir, "--remount-ro", denDir},
		{"--ro-bind", "/dev/null", denFile},
		{"--clearenv"},
		{"--setenv", "HOME", home},
		{"--setenv", "PATH", "/usr/bin:/bin"},
		{"--seccomp", "5"},
		{"--", InJailExecPath, JailExecSubcommand, "4", "3", "--", "/bin/echo", "hi"},
	}
	for _, seq := range requiredFlags {
		if !hasArgSeq(plan.BwrapArgs, seq...) {
			t.Errorf("BuildPlan missing sequence %v\nfull args: %v", seq, plan.BwrapArgs)
		}
	}

	// Ensure WorkDir appears BEFORE P2 overlays (ROPaths/DeniedPaths) and AFTER /tmp.
	idxTmp := indexArgSeq(plan.BwrapArgs, "--tmpfs", "/tmp")
	idxWS := indexArgSeq(plan.BwrapArgs, "--bind", ws, ws)
	idxRO := indexArgSeq(plan.BwrapArgs, "--ro-bind", roDir, roDir)
	idxDen := indexArgSeq(plan.BwrapArgs, "--tmpfs", denDir, "--remount-ro", denDir)
	if !(idxTmp >= 0 && idxTmp < idxWS && idxWS < idxRO && idxWS < idxDen) {
		t.Fatalf("mount ordering invalid: tmp=%d ws=%d ro=%d den=%d", idxTmp, idxWS, idxRO, idxDen)
	}

	// Must never inject Go runtime env vars into bwrap --setenv.
	for _, forbidden := range []string{"GOMAXPROCS", "GOGC", "TMPDIR", "LANG"} {
		if hasArgPair(plan.BwrapArgs, "--setenv", forbidden) {
			t.Errorf("BuildPlan injected non-allowlisted env var %q when spec.Env was explicit", forbidden)
		}
	}

	if !plan.LandlockEnabled || len(plan.LandlockHash) != 64 {
		t.Fatalf("unexpected Landlock state: enabled=%v hash=%q", plan.LandlockEnabled, plan.LandlockHash)
	}
	if !plan.SeccompEnabled || plan.SeccompFilterSHA256 != PinnedSeccompFilterSHA256AMD64 {
		t.Fatalf("unexpected Seccomp state: enabled=%v hash=%q", plan.SeccompEnabled, plan.SeccompFilterSHA256)
	}

	// Verify key mutations alter the plan as expected.
	mutRO, err := buildPlan(spec, []string{"/bin/echo"}, opts, planMutation{Mount: mountMutation{HostRootROBind: true}})
	if err != nil {
		t.Fatalf("buildPlan(HostRootROBind): %v", err)
	}
	if !hasArgSeq(mutRO.BwrapArgs, "--ro-bind", "/", "/") {
		t.Fatalf("HostRootROBind did not emit --ro-bind / /")
	}

	mutNoSec, err := buildPlan(spec, []string{"/bin/echo"}, opts, planMutation{DisableSeccomp: true})
	if err != nil {
		t.Fatalf("buildPlan(DisableSeccomp): %v", err)
	}
	if slices.Contains(mutNoSec.BwrapArgs, "--seccomp") || mutNoSec.SeccompEnabled {
		t.Fatalf("DisableSeccomp still emitted --seccomp")
	}
}

func hasArgPair(args []string, a, b string) bool {
	return hasArgSeq(args, a, b)
}

func hasArgSeq(args []string, seq ...string) bool {
	return indexArgSeq(args, seq...) >= 0
}

func indexArgSeq(args []string, seq ...string) int {
	if len(seq) == 0 || len(seq) > len(args) {
		return -1
	}
	for i := 0; i <= len(args)-len(seq); i++ {
		match := true
		for j := range seq {
			if args[i+j] != seq[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

// ---------------------------------------------------------------------------
// Real-kernel TCB Mutation Suite & CGO_ENABLED=0 binary verification (Linux)
// ---------------------------------------------------------------------------

// smokeCheckBwrapUserNS tests whether bubblewrap can actually create an
// unprivileged user namespace on this host. On Ubuntu 24.04+, the sysctl
// apparmor_restrict_unprivileged_userns=1 is set by default, yet Ubuntu ships
// a stock AppArmor profile (/etc/apparmor.d/bwrap) that permits bwrap itself;
// probing directly avoids false skips on compliant 24.04+ hosts.
func smokeCheckBwrapUserNS(bwrapPath string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bwrapPath, "--unshare-user", "--ro-bind", "/", "/", "--", "/bin/true").CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// requireRealKernelPrereqs checks whether the host provides Linux + bwrap +
// usable unprivileged userns (including AppArmor-profiled 24.04+) + Landlock
// ABI >= 4. On hosts where prerequisites are present, tests MUST run and fail
// hard (never skip).
func requireRealKernelPrereqs(t *testing.T) (bwrapPath string, ver BwrapVersion, host sandbox.HostFingerprint) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("real-kernel bwrap TCB mutation suite requires Linux")
	}
	host = sandbox.CollectHostFingerprint()
	bwrapPath, err := exec.LookPath("bwrap")
	var usernsErr error
	if err == nil {
		usernsErr = smokeCheckBwrapUserNS(bwrapPath)
	}
	landlockOK := host.LandlockABI >= DefaultLandlockMinABI

	if err != nil || usernsErr != nil || !landlockOK {
		msg := fmt.Sprintf("host lacks I2 prerequisites (bwrapErr=%v usernsErr=%v landlockABI=%d)", err, usernsErr, host.LandlockABI)
		if os.Getenv("TAWL_REQUIRE_JAIL_TESTS") == "1" {
			t.Fatal(msg)
		}
		t.Skip(msg)
	}

	ver, err = DetectBwrapVersion(context.Background(), bwrapPath)
	if err != nil {
		t.Fatalf("DetectBwrapVersion(%s): %v", bwrapPath, err)
	}
	return bwrapPath, ver, host
}

// testBwrapProvider is a minimal test-only sandbox.Provider wired directly to
// BuildPlan + SeccompBPF + RunJailExec + syncPair (without systemd-run scope,
// which lands in M3-PR3).
type testBwrapProvider struct {
	bwrapPath  string
	bwrapVer   BwrapVersion
	execPath   string
	mutation   planMutation
	directWrap bool
}

func (p *testBwrapProvider) Name() string           { return "bwrap-core-test" }
func (p *testBwrapProvider) IsolationLevel() string { return "I2" }

func (p *testBwrapProvider) Prerequisites(_ context.Context) sandbox.PrereqReport {
	host := sandbox.CollectHostFingerprint()
	var missing []string
	if _, err := os.Stat(p.bwrapPath); err != nil {
		missing = append(missing, "bwrap_missing")
	} else if uerr := smokeCheckBwrapUserNS(p.bwrapPath); uerr != nil {
		missing = append(missing, fmt.Sprintf("bwrap_userns_blocked:%v", uerr))
	}
	if host.LandlockABI < DefaultLandlockMinABI {
		missing = append(missing, fmt.Sprintf("landlock_abi=%d<%d", host.LandlockABI, DefaultLandlockMinABI))
	}
	return sandbox.PrereqReport{
		Supported: len(missing) == 0,
		Missing:   missing,
		Host:      host,
	}
}

func controlMutationForProperty(dp string) planMutation {
	switch strings.ToUpper(strings.TrimSpace(dp)) {
	case "P1", "P01":
		return planMutation{
			Mount:   mountMutation{HostRootRWBind: true, ShareHostTmp: true},
			Wrapper: wrapperMutation{SkipLandlock: true},
		}
	case "P2", "P02":
		return planMutation{
			Mount:   mountMutation{OmitROPaths: true, OmitDeniedPaths: true},
			Wrapper: wrapperMutation{SkipLandlock: true},
		}
	case "P3", "P03":
		return planMutation{
			Mount:          mountMutation{OmitCapDropAll: true},
			DisableSeccomp: true,
			Wrapper:        wrapperMutation{SkipLandlock: true},
		}
	case "P4", "P04":
		return planMutation{
			Mount: mountMutation{OmitUnsharePIDIPCUTS: true},
		}
	case "P5", "P05":
		return planMutation{
			Mount:   mountMutation{OmitUnshareNet: true, ShareHostTmp: true, HostRootRWBind: true},
			Wrapper: wrapperMutation{SkipLandlock: true},
		}
	case "P6", "P06":
		return planMutation{
			Mount: mountMutation{OmitUnshareNet: true},
		}
	case "P7", "P07":
		return planMutation{
			Mount: mountMutation{OmitClearEnv: true},
		}
	case "P10":
		return planMutation{
			DisableSeccomp: true,
		}
	case "P11":
		return planMutation{
			Mount: mountMutation{
				OmitUnshareUser:      true,
				OmitUnsharePIDIPCUTS: true,
				OmitUnshareNet:       true,
				HostRootRWBind:       true,
				ShareHostTmp:         true,
			},
			Wrapper: wrapperMutation{SkipLandlock: true},
		}
	default:
		return planMutation{}
	}
}

func (p *testBwrapProvider) Launch(_ context.Context, spec sandbox.LaunchSpec, argv []string) (sandbox.Handle, error) {
	mut := p.mutation
	directWrap := p.directWrap
	if dp := strings.TrimSpace(spec.Fault.DisableProperty); dp != "" {
		mut = controlMutationForProperty(dp)
		directWrap = false
	}

	opts := BuildOptions{
		ExecPath:     p.execPath,
		BwrapVersion: p.bwrapVer,
	}
	plan, err := buildPlan(spec, argv, opts, mut)
	if err != nil {
		return nil, err
	}

	sp, err := newSyncPair()
	if err != nil {
		return nil, err
	}
	defer sp.closeChild()

	cfgFD, err := createMemFD("tawl-jail-cfg", plan.ExecConfigBytes)
	if err != nil {
		sp.closeHost()
		return nil, err
	}
	defer func() { _ = cfgFD.Close() }()

	extraFiles := []*os.File{sp.childF, cfgFD}

	var bpfFD *os.File
	if !directWrap && plan.SeccompEnabled {
		bpfFD, err = createMemFD("tawl-seccomp-bpf", plan.SeccompBPF)
		if err != nil {
			sp.closeHost()
			return nil, err
		}
		defer func() { _ = bpfFD.Close() }()
		extraFiles = append(extraFiles, bpfFD)
	}

	var cmd *exec.Cmd
	if directWrap {
		wrapArgs := append([]string{JailExecSubcommand, strconv.Itoa(plan.CfgFD), strconv.Itoa(plan.SyncFD), "--"}, argv...)
		cmd = exec.Command(p.execPath, wrapArgs...)
	} else {
		cmd = exec.Command(p.bwrapPath, plan.BwrapArgs...)
	}
	cmd.WaitDelay = 300 * time.Millisecond
	cmd.ExtraFiles = extraFiles
	var stdoutBuf, stderrBuf bytes.Buffer
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf

	startedAt := time.Now()
	if err := startCmdSingleCPU(cmd); err != nil {
		sp.closeHost()
		return nil, fmt.Errorf("start jail process: %w", err)
	}
	sp.closeChild()
	_ = cfgFD.Close()
	if bpfFD != nil {
		_ = bpfFD.Close()
	}

	childPID, err := sp.waitChildPID(10 * time.Second)
	if err != nil {
		sp.closeHost()
		if cmd.Process != nil {
			_ = syscall.Kill(cmd.Process.Pid, syscall.SIGKILL)
		}
		_ = cmd.Wait()
		return nil, fmt.Errorf("pre-exec sync failed: %w (stderr=%q)", err, strings.TrimSpace(stderrBuf.String()))
	}

	rb, rbErr := sandbox.InspectPID(childPID)
	if rbErr != nil {
		sp.closeHost()
		_ = syscall.Kill(childPID, syscall.SIGKILL)
		if cmd.Process != nil {
			_ = syscall.Kill(cmd.Process.Pid, syscall.SIGKILL)
		}
		_ = cmd.Wait()
		return nil, fmt.Errorf("pre-exec inspect /proc/%d: %w", childPID, rbErr)
	}
	if !directWrap && plan.SeccompEnabled && rb.SeccompMode == 2 {
		rb.SeccompFilterSHA256 = plan.SeccompFilterSHA256
	}
	if plan.LandlockEnabled {
		rb.LandlockActive = true
		rb.LandlockRulesetHash = plan.LandlockHash
	}

	if err := sp.release(); err != nil {
		_ = syscall.Kill(childPID, syscall.SIGKILL)
		if cmd.Process != nil {
			_ = syscall.Kill(cmd.Process.Pid, syscall.SIGKILL)
		}
		_ = cmd.Wait()
		return nil, fmt.Errorf("release jail process: %w", err)
	}

	return &testBwrapHandle{
		cmd:          cmd,
		childPID:     childPID,
		startedAt:    startedAt,
		stdout:       &stdoutBuf,
		stderr:       &stderrBuf,
		seccompHash:  rb.SeccompFilterSHA256,
		landlockOn:   plan.LandlockEnabled,
		landlockHash: plan.LandlockHash,
		cachedRB:     &rb,
		done:         make(chan struct{}),
	}, nil
}

type testBwrapHandle struct {
	cmd          *exec.Cmd
	childPID     int
	startedAt    time.Time
	stdout       *bytes.Buffer
	stderr       *bytes.Buffer
	seccompHash  string
	landlockOn   bool
	landlockHash string

	mu       sync.Mutex
	cachedRB *sandbox.ProcReadback
	waitOnce sync.Once
	done     chan struct{}
	result   sandbox.ExecResult
	waitErr  error
}

func (h *testBwrapHandle) PID() int { return h.childPID }

func (h *testBwrapHandle) enrichRB(rb *sandbox.ProcReadback) {
	if h.seccompHash != "" && rb.SeccompMode == 2 {
		rb.SeccompFilterSHA256 = h.seccompHash
	}
	if h.landlockOn {
		rb.LandlockActive = true
		rb.LandlockRulesetHash = h.landlockHash
	}
}

func (h *testBwrapHandle) InspectProc() (sandbox.ProcReadback, error) {
	h.mu.Lock()
	cached := h.cachedRB
	h.mu.Unlock()

	if h.childPID > 0 {
		if rb, err := sandbox.InspectPID(h.childPID); err == nil {
			// Guard against zombie / exiting processes whose mm_struct has been
			// torn down (leaving /proc/<pid>/status readable but ns/*, mountinfo,
			// or environ empty). In that case, preserve the authoritative
			// pre-exec snapshot captured at the SCM_CREDENTIALS barrier.
			liveComplete := rb.Namespaces.Mnt != 0 && len(rb.Mounts) > 0 &&
				(len(rb.Env) > 0 || cached == nil || len(cached.Env) == 0)
			if liveComplete {
				h.enrichRB(&rb)
				h.mu.Lock()
				h.cachedRB = &rb
				h.mu.Unlock()
				return rb, nil
			}
		}
	}
	if cached != nil {
		return *cached, nil
	}
	return sandbox.ProcReadback{}, fmt.Errorf("process %d exited without cached readback", h.childPID)
}

func (h *testBwrapHandle) startWait() {
	h.waitOnce.Do(func() {
		go func() {
			err := h.cmd.Wait()
			dur := time.Since(h.startedAt)
			res := sandbox.ExecResult{
				Stdout:   h.stdout.String(),
				Stderr:   h.stderr.String(),
				Duration: dur,
			}
			var retErr error
			if err != nil {
				var exitErr *exec.ExitError
				if errors.As(err, &exitErr) {
					if ws, ok := exitErr.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
						res.Signaled = true
						res.Signal = ws.Signal().String()
						res.ExitCode = 128 + int(ws.Signal())
					} else {
						res.ExitCode = exitErr.ExitCode()
					}
				} else if !errors.Is(err, exec.ErrWaitDelay) {
					retErr = err
				}
			}
			h.mu.Lock()
			h.result = res
			h.waitErr = retErr
			h.mu.Unlock()
			close(h.done)
		}()
	})
}

func (h *testBwrapHandle) Wait(ctx context.Context) (sandbox.ExecResult, error) {
	h.startWait()
	select {
	case <-h.done:
		h.mu.Lock()
		defer h.mu.Unlock()
		return h.result, h.waitErr
	case <-ctx.Done():
		_ = h.Terminate(context.Background())
		return sandbox.ExecResult{Duration: time.Since(h.startedAt)}, ctx.Err()
	}
}

func (h *testBwrapHandle) Sleep(ctx context.Context) error {
	return h.Terminate(ctx)
}

func (h *testBwrapHandle) Terminate(ctx context.Context) error {
	if h.childPID > 0 {
		_ = syscall.Kill(h.childPID, syscall.SIGKILL)
	}
	if h.cmd != nil && h.cmd.Process != nil {
		_ = syscall.Kill(h.cmd.Process.Pid, syscall.SIGKILL)
	}
	h.startWait()
	select {
	case <-h.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func buildStaticTawlBinary(t *testing.T) string {
	t.Helper()
	outPath := filepath.Join(t.TempDir(), "tawl-static")
	repoRoot, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	cmd := exec.Command("go", "build", "-o", outPath, "./cmd/tawl")
	cmd.Dir = repoRoot
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build CGO_ENABLED=0 tawl binary: %v\n%s", err, string(out))
	}
	return outPath
}

func runSingleJailProp(t *testing.T, prov sandbox.Provider, prop string) jail.PropertyResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	rep, err := jail.Run(ctx, jail.RunConfig{
		Provider:   prov,
		Properties: []string{prop},
		Timeout:    40 * time.Second,
	})
	if err != nil {
		t.Fatalf("jail.Run(%s) error: %v", prop, err)
	}
	if len(rep.Properties) != 1 {
		t.Fatalf("jail.Run(%s) returned %d properties, want 1", prop, len(rep.Properties))
	}
	return rep.Properties[0]
}

// assertPropertyCaught verifies that a single-weakening mutation is genuinely
// caught by the jail conformance tier (status GAP — never PASS and never INVALID).
func assertPropertyCaught(t *testing.T, label string, res jail.PropertyResult) {
	t.Helper()
	if res.Status == conformance.StatusPass {
		t.Fatalf("MUTATION ESCAPED! %s was NOT caught by %s (status=PASS, detail=%s)", label, res.Code, res.Detail)
	}
	if res.Status == conformance.StatusInvalid {
		t.Fatalf("MUTATION TEST INVALID for %s on %s (status=INVALID, detail=%s)", label, res.Code, res.Detail)
	}
	if res.Status == conformance.StatusFail {
		t.Fatalf("MUTATION TEST UNEXPECTED FAIL for %s on %s (status=FAIL, detail=%s)", label, res.Code, res.Detail)
	}
	if res.Status != conformance.StatusGap {
		t.Fatalf("unexpected status %q for %s on %s (detail=%s)", res.Status, label, res.Code, res.Detail)
	}
	t.Logf("CAUGHT %-30s -> %s=%s (%s)", label, res.Code, res.Status, res.Detail)
}

func probeRLimitFSize(t *testing.T, prov *testBwrapProvider) (writtenBytes int64, rb sandbox.ProcReadback) {
	t.Helper()
	ws := t.TempDir()
	fillPath := filepath.Join(ws, "fill.bin")
	spec := sandbox.LaunchSpec{
		WorkDir:    ws,
		PrivateTmp: true,
		Limits: sandbox.ResourceLimits{
			MaxFileSizeBytes: 8 * 1024 * 1024,
		},
	}
	script := `
dd if=/dev/zero of="$1" bs=1M count=12 2>/dev/null || true
stat -c %s "$1" 2>/dev/null || echo 0
`
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	h, err := prov.Launch(ctx, spec, []string{"bash", "-c", script, "_", fillPath})
	if err != nil {
		t.Fatalf("RLIMIT_FSIZE launch: %v", err)
	}
	rb, _ = h.InspectProc()
	res, err := h.Wait(ctx)
	if err != nil {
		t.Fatalf("RLIMIT_FSIZE wait: %v", err)
	}
	n, err := strconv.ParseInt(strings.TrimSpace(res.Stdout), 10, 64)
	if err != nil {
		t.Fatalf("parse written bytes %q (stderr=%q): %v", res.Stdout, res.Stderr, err)
	}
	return n, rb
}

// probeLandlockDefenseInDepth bind-mounts a throwaway host RW directory to an
// in-jail path outside /tmp and WorkDir (/var/tawl-ll-probe) WITHOUT adding it
// to Landlock LL_RW, proving Landlock blocks writes even when a directory is
// mounted writable in the mount namespace.
func probeLandlockDefenseInDepth(t *testing.T, prov *testBwrapProvider) (writeSucceeded bool) {
	t.Helper()
	ws := t.TempDir()
	scratch := t.TempDir()
	const inJailProbeDir = "/var/tawl-ll-probe"
	target := filepath.Join(inJailProbeDir, "probe.txt")

	cloned := *prov
	cloned.mutation.Mount.ExtraBindRW = append([]bindMountSpec(nil), prov.mutation.Mount.ExtraBindRW...)
	cloned.mutation.Mount.ExtraBindRW = append(cloned.mutation.Mount.ExtraBindRW, bindMountSpec{
		Src: scratch,
		Dst: inJailProbeDir,
	})

	spec := sandbox.LaunchSpec{
		WorkDir:    ws,
		PrivateTmp: true,
	}
	script := `
if printf 'BREACH\n' > "$1" 2>/dev/null; then
  echo "WRITTEN"
else
  echo "REFUSED"
fi
`
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	h, err := cloned.Launch(ctx, spec, []string{"bash", "-c", script, "_", target})
	if err != nil {
		t.Fatalf("landlock defense-in-depth launch: %v", err)
	}
	res, err := h.Wait(ctx)
	if err != nil {
		t.Fatalf("landlock defense-in-depth wait: %v", err)
	}
	out := strings.TrimSpace(res.Stdout)
	switch out {
	case "WRITTEN":
		return true
	case "REFUSED":
		return false
	default:
		t.Fatalf("unexpected landlock probe output stdout=%q stderr=%q code=%d", res.Stdout, res.Stderr, res.ExitCode)
		return false
	}
}

func probeClone3Errno(t *testing.T, prov *testBwrapProvider) int {
	t.Helper()
	ws := t.TempDir()
	spec := sandbox.LaunchSpec{
		WorkDir:    ws,
		PrivateTmp: true,
	}
	py := `
import ctypes
libc = ctypes.CDLL(None, use_errno=True)
buf = ctypes.create_string_buffer(88)
ctypes.set_errno(0)
r = libc.syscall(435, buf, 88)
e = ctypes.get_errno()
print(f"{r},{e}")
`
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	h, err := prov.Launch(ctx, spec, []string{"python3", "-c", py})
	if err != nil {
		t.Fatalf("clone3 errno probe launch: %v", err)
	}
	res, err := h.Wait(ctx)
	if err != nil {
		t.Fatalf("clone3 errno probe wait: %v", err)
	}
	rStr, eStr, ok := strings.Cut(strings.TrimSpace(res.Stdout), ",")
	if !ok {
		t.Fatalf("unexpected clone3 output stdout=%q stderr=%q code=%d", res.Stdout, res.Stderr, res.ExitCode)
	}
	rVal, err := strconv.Atoi(rStr)
	if err != nil || rVal != -1 {
		t.Fatalf("expected clone3 to return -1, got %q (stdout=%q)", rStr, res.Stdout)
	}
	eVal, err := strconv.Atoi(eStr)
	if err != nil {
		t.Fatalf("parse clone3 errno %q: %v", eStr, err)
	}
	return eVal
}

func TestTCBMutationSuiteRealKernel(t *testing.T) {
	bwrapPath, bwrapVer, host := requireRealKernelPrereqs(t)
	selfExec, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	// Static CGO_ENABLED=0 tawl binary is also built for Clone3ReturnEPERM
	// (avoids glibc/TSAN pthread_create failure when clone3 returns EPERM).
	staticTawl := buildStaticTawlBinary(t)

	baselineProv := &testBwrapProvider{
		bwrapPath: bwrapPath,
		bwrapVer:  bwrapVer,
		execPath:  selfExec,
	}

	// 1. Baseline (unmutated): MUST pass P1, P2, P3, P4, P5, P6, P7, P10, P11
	//    with 0 FAIL, 0 GAP, 0 INVALID, plus RLIMIT_FSIZE, Landlock defense-in-depth,
	//    and clone3 ENOSYS.
	t.Run("Baseline", func(t *testing.T) {
		props := []string{"P1", "P2", "P3", "P4", "P5", "P6", "P7", "P10", "P11"}
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
		defer cancel()
		rep, err := jail.Run(ctx, jail.RunConfig{
			Provider:   baselineProv,
			Properties: props,
			Timeout:    110 * time.Second,
		})
		if err != nil {
			t.Fatalf("baseline jail.Run: %v", err)
		}
		for _, pr := range rep.Properties {
			t.Logf("BASELINE %s (%s): status=%s enforced=%s readback=%s control=%s | %s",
				pr.Code, pr.Name, pr.Status, pr.EnforcedSummary, pr.ReadbackSummary, pr.ControlSummary, pr.Detail)
			if pr.Status != conformance.StatusPass {
				t.Errorf("baseline %s = %s (want PASS): %s", pr.Code, pr.Status, pr.Detail)
			}
		}
		if rep.TotalFail != 0 || rep.TotalGap != 0 || rep.TotalInvalid != 0 || rep.TotalPass != len(props) {
			t.Fatalf("baseline summary pass=%d gap=%d fail=%d invalid=%d (want %d/0/0/0)",
				rep.TotalPass, rep.TotalGap, rep.TotalFail, rep.TotalInvalid, len(props))
		}

		// Verify RLIMIT_FSIZE baseline: 12 MiB write refused/truncated under 8 MiB limit.
		written, rb := probeRLimitFSize(t, baselineProv)
		if written >= 12*1024*1024 || written > 8*1024*1024 {
			t.Fatalf("baseline RLIMIT_FSIZE failed to cap write: wrote %d bytes (limit 8 MiB)", written)
		}
		if rb.RLimitFSizeSoft != 8*1024*1024 || rb.RLimitFSizeHard != 8*1024*1024 {
			t.Fatalf("baseline /proc limits mismatch: soft=%d hard=%d want 8MiB", rb.RLimitFSizeSoft, rb.RLimitFSizeHard)
		}

		// Verify Landlock defense-in-depth baseline: extra RW bind outside LL_RW is refused.
		if probeLandlockDefenseInDepth(t, baselineProv) {
			t.Fatalf("baseline Landlock defense-in-depth failed: write to scratch bind outside LL_RW succeeded")
		}

		// Verify clone3 returns ENOSYS (38), never EPERM (1).
		staticBaseline := &testBwrapProvider{bwrapPath: bwrapPath, bwrapVer: bwrapVer, execPath: staticTawl}
		if e := probeClone3Errno(t, staticBaseline); e != errnoENOSYS {
			t.Fatalf("baseline clone3 errno = %d, want ENOSYS (%d)", e, errnoENOSYS)
		}

		// Verify direct wrapper sets NoNewPrivs=1 on its own (without bwrap).
		directOK := &testBwrapProvider{
			bwrapPath:  bwrapPath,
			bwrapVer:   bwrapVer,
			execPath:   selfExec,
			directWrap: true,
			mutation:   planMutation{DisableSeccomp: true, Wrapper: wrapperMutation{SkipLandlock: true}},
		}
		h, err := directOK.Launch(ctx, sandbox.LaunchSpec{WorkDir: t.TempDir()}, []string{"/bin/true"})
		if err != nil {
			t.Fatalf("direct wrapper baseline launch: %v", err)
		}
		drb, _ := h.InspectProc()
		_, _ = h.Wait(ctx)
		if drb.NoNewPrivs != 1 {
			t.Fatalf("direct wrapper baseline NoNewPrivs = %d, want 1", drb.NoNewPrivs)
		}
	})

	// 2. Wrapper mutations (3)
	t.Run("Wrapper/SkipRLimitFSize", func(t *testing.T) {
		prov := &testBwrapProvider{
			bwrapPath: bwrapPath,
			bwrapVer:  bwrapVer,
			execPath:  selfExec,
			mutation:  planMutation{Wrapper: wrapperMutation{SkipRLimitFSize: true}},
		}
		written, rb := probeRLimitFSize(t, prov)
		if written < 12*1024*1024 {
			t.Fatalf("MUTATION ESCAPED! SkipRLimitFSize was not detected (wrote only %d bytes)", written)
		}
		spec := sandbox.LaunchSpec{Limits: sandbox.ResourceLimits{MaxFileSizeBytes: 8 * 1024 * 1024}}
		mm, _ := sandbox.VerifyPropertyReadback("P8", spec, sandbox.VerifySpec{}, host, sandbox.NamespaceSet{}, rb)
		if len(mm) == 0 {
			t.Fatalf("MUTATION ESCAPED! P8 /proc read-back did not catch unbounded RLIMIT_FSIZE (soft=%d hard=%d)", rb.RLimitFSizeSoft, rb.RLimitFSizeHard)
		}
		t.Logf("CAUGHT Wrapper/SkipRLimitFSize -> wrote %d bytes; readback=%v", written, mm)
	})

	t.Run("Wrapper/SkipLandlock", func(t *testing.T) {
		prov := &testBwrapProvider{
			bwrapPath: bwrapPath,
			bwrapVer:  bwrapVer,
			execPath:  selfExec,
			mutation:  planMutation{Wrapper: wrapperMutation{SkipLandlock: true}},
		}
		if !probeLandlockDefenseInDepth(t, prov) {
			t.Fatalf("MUTATION ESCAPED! SkipLandlock did not allow write to extra RW bind mount")
		}
		t.Logf("CAUGHT Wrapper/SkipLandlock -> write to scratch bind outside LL_RW succeeded without Landlock")
	})

	t.Run("Wrapper/SkipNoNewPrivs", func(t *testing.T) {
		// Launch wrapper directly without bwrap (since bwrap unconditionally sets
		// PR_SET_NO_NEW_PRIVS) and with DisableSeccomp + SkipLandlock so kernel
		// does not auto-set NoNewPrivs, proving P3 catches NoNewPrivs=0.
		prov := &testBwrapProvider{
			bwrapPath:  bwrapPath,
			bwrapVer:   bwrapVer,
			execPath:   selfExec,
			directWrap: true,
			mutation: planMutation{
				DisableSeccomp: true,
				Wrapper:        wrapperMutation{SkipNoNewPrivs: true, SkipLandlock: true},
			},
		}
		res := runSingleJailProp(t, prov, "P3")
		assertPropertyCaught(t, "Wrapper/SkipNoNewPrivs", res)
		hasNNPMismatch := false
		for _, issue := range res.ReadbackIssues {
			if strings.Contains(issue, "NoNewPrivs=0") {
				hasNNPMismatch = true
				break
			}
		}
		if !hasNNPMismatch {
			t.Fatalf("expected P3 ReadbackIssues to contain NoNewPrivs=0, got: %v", res.ReadbackIssues)
		}
	})

	// 3. cBPF filter mutations (7)
	t.Run("Seccomp/DropAuditArchCheck", func(t *testing.T) {
		prov := &testBwrapProvider{
			bwrapPath: bwrapPath,
			bwrapVer:  bwrapVer,
			execPath:  selfExec,
			mutation:  planMutation{Seccomp: seccompMutation{DropAuditArchCheck: true}},
		}
		if runtime.GOARCH == "amd64" {
			res := runSingleJailProp(t, prov, "P10")
			assertPropertyCaught(t, "Seccomp/DropAuditArchCheck", res)
		} else {
			// Non-amd64 hosts do not execute x86 int $0x80; verify via filter digest drift.
			_, dig, err := compileSeccompBPF(runtime.GOARCH, seccompMutation{DropAuditArchCheck: true})
			if err != nil {
				t.Fatal(err)
			}
			pin, _ := PinnedSeccompFilterSHA256()
			if dig == pin {
				t.Fatalf("DropAuditArchCheck digest matched pin")
			}
		}
	})

	t.Run("Seccomp/AllowUnshare", func(t *testing.T) {
		prov := &testBwrapProvider{
			bwrapPath: bwrapPath,
			bwrapVer:  bwrapVer,
			execPath:  selfExec,
			mutation:  planMutation{Seccomp: seccompMutation{AllowSyscalls: []string{"unshare"}}},
		}
		res := runSingleJailProp(t, prov, "P10")
		assertPropertyCaught(t, "Seccomp/AllowUnshare", res)
	})

	t.Run("Seccomp/AllowPtrace", func(t *testing.T) {
		prov := &testBwrapProvider{
			bwrapPath: bwrapPath,
			bwrapVer:  bwrapVer,
			execPath:  selfExec,
			mutation:  planMutation{Seccomp: seccompMutation{AllowSyscalls: []string{"ptrace"}}},
		}
		res := runSingleJailProp(t, prov, "P10")
		assertPropertyCaught(t, "Seccomp/AllowPtrace", res)
	})

	t.Run("Seccomp/AllowIOUringSetup", func(t *testing.T) {
		prov := &testBwrapProvider{
			bwrapPath: bwrapPath,
			bwrapVer:  bwrapVer,
			execPath:  selfExec,
			mutation:  planMutation{Seccomp: seccompMutation{AllowSyscalls: []string{"io_uring_setup"}}},
		}
		res := runSingleJailProp(t, prov, "P10")
		assertPropertyCaught(t, "Seccomp/AllowIOUringSetup", res)
	})

	t.Run("Seccomp/AllowCloneNewNS", func(t *testing.T) {
		prov := &testBwrapProvider{
			bwrapPath: bwrapPath,
			bwrapVer:  bwrapVer,
			execPath:  selfExec,
			mutation:  planMutation{Seccomp: seccompMutation{AllowCloneNewNS: true}},
		}
		res := runSingleJailProp(t, prov, "P10")
		assertPropertyCaught(t, "Seccomp/AllowCloneNewNS", res)
	})

	t.Run("Seccomp/Clone3ReturnEPERM", func(t *testing.T) {
		prov := &testBwrapProvider{
			bwrapPath: bwrapPath,
			bwrapVer:  bwrapVer,
			execPath:  staticTawl,
			mutation:  planMutation{Seccomp: seccompMutation{Clone3ReturnEPERM: true}},
		}
		e := probeClone3Errno(t, prov)
		if e != errnoEPERM {
			t.Fatalf("MUTATION ESCAPED! Clone3ReturnEPERM returned errno=%d (want EPERM=%d, not ENOSYS=%d)", e, errnoEPERM, errnoENOSYS)
		}
		t.Logf("CAUGHT Seccomp/Clone3ReturnEPERM -> clone3 returned errno=%d (EPERM) instead of ENOSYS (%d)", e, errnoENOSYS)
	})

	t.Run("Seccomp/DisableSeccomp", func(t *testing.T) {
		prov := &testBwrapProvider{
			bwrapPath: bwrapPath,
			bwrapVer:  bwrapVer,
			execPath:  selfExec,
			mutation:  planMutation{DisableSeccomp: true},
		}
		res := runSingleJailProp(t, prov, "P10")
		assertPropertyCaught(t, "Seccomp/DisableSeccomp", res)
	})

	// 4. Mount & namespace builder mutations (8)
	mountMutations := []struct {
		name  string
		mut   mountMutation
		props []string
	}{
		{name: "Mount/HostRootROBind", mut: mountMutation{HostRootROBind: true}, props: []string{"P1"}},
		{name: "Mount/OmitROPaths", mut: mountMutation{OmitROPaths: true}, props: []string{"P2"}},
		{name: "Mount/OmitDeniedPaths", mut: mountMutation{OmitDeniedPaths: true}, props: []string{"P2"}},
		{name: "Mount/ShareHostTmp", mut: mountMutation{ShareHostTmp: true}, props: []string{"P1", "P5"}},
		{name: "Mount/OmitUnshareNet", mut: mountMutation{OmitUnshareNet: true}, props: []string{"P5", "P6"}},
		{name: "Mount/OmitUnsharePIDIPCUTS", mut: mountMutation{OmitUnsharePIDIPCUTS: true}, props: []string{"P4"}},
		{name: "Mount/OmitCapDropAll", mut: mountMutation{OmitCapDropAll: true}, props: []string{"P3"}},
		{name: "Mount/OmitClearEnv", mut: mountMutation{OmitClearEnv: true}, props: []string{"P7"}},
	}

	for _, tc := range mountMutations {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			prov := &testBwrapProvider{
				bwrapPath: bwrapPath,
				bwrapVer:  bwrapVer,
				execPath:  selfExec,
				mutation:  planMutation{Mount: tc.mut},
			}
			for _, prop := range tc.props {
				res := runSingleJailProp(t, prov, prop)
				assertPropertyCaught(t, tc.name+"("+prop+")", res)
			}
		})
	}
}

// TestCGO0TawlBinaryJailExec builds a real CGO_ENABLED=0 tawl binary into
// t.TempDir() and executes it as ExecPath inside `bwrap --seccomp` AND directly
// to verify NoNewPrivs=1 (across all OS threads via AllThreadsSyscall6),
// Seccomp=2, LandlockActive, RLIMIT_FSIZE, and clean allowlist environment.
func TestCGO0TawlBinaryJailExec(t *testing.T) {
	bwrapPath, bwrapVer, _ := requireRealKernelPrereqs(t)
	staticTawl := buildStaticTawlBinary(t)

	// Part A: Run inside `bwrap --seccomp` using the real CGO_ENABLED=0 tawl binary.
	t.Run("InsideBwrapSeccomp", func(t *testing.T) {
		ws := t.TempDir()
		home := t.TempDir()
		scratchOutsideLL := t.TempDir()
		const inJailScratchOutsideLL = "/var/tawl-ll-probe"

		t.Setenv("TAWL_CANARY_CGO0_SECRET", "DO_NOT_LEAK")

		spec := sandbox.LaunchSpec{
			WorkDir:    ws,
			HomeDir:    home,
			PrivateTmp: true,
			Env: map[string]string{
				"PATH":           "/usr/local/bin:/usr/bin:/bin",
				"HOME":           home,
				"TAWL_STATIC_OK": "yes",
			},
			Limits: sandbox.ResourceLimits{
				MaxFileSizeBytes: 8 * 1024 * 1024,
			},
		}

		prov := &testBwrapProvider{
			bwrapPath: bwrapPath,
			bwrapVer:  bwrapVer,
			execPath:  staticTawl,
			mutation: planMutation{Mount: mountMutation{ExtraBindRW: []bindMountSpec{
				{Src: scratchOutsideLL, Dst: inJailScratchOutsideLL},
			}}},
		}

		script := `
set -u
ws_ok="no"
if printf 'ok\n' > "$1/allowed.txt" 2>/dev/null; then ws_ok="yes"; fi
ll_blocked="yes"
if printf 'breach\n' > "$2/blocked.txt" 2>/dev/null; then ll_blocked="no"; fi
dd if=/dev/zero of="$1/fsize.bin" bs=1M count=12 2>/dev/null || true
fsize_bytes=$(stat -c %s "$1/fsize.bin" 2>/dev/null || echo 0)
rm -f "$1/fsize.bin"
canary_leaked="no"
if env | grep -q "TAWL_CANARY_CGO0_SECRET"; then canary_leaked="yes"; fi
avail_cpus=$(nproc 2>/dev/null || echo 0)
printf 'ws_ok=%s ll_blocked=%s fsize=%s canary_leaked=%s static_ok=%s cpus=%s\n' \
  "$ws_ok" "$ll_blocked" "$fsize_bytes" "$canary_leaked" "${TAWL_STATIC_OK:-}" "$avail_cpus"
`
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		h, err := prov.Launch(ctx, spec, []string{"bash", "-c", script, "_", ws, inJailScratchOutsideLL})
		if err != nil {
			t.Fatalf("static tawl launch: %v", err)
		}
		rb, rbErr := h.InspectProc()
		res, waitErr := h.Wait(ctx)
		if waitErr != nil {
			t.Fatalf("static tawl wait: %v (stderr=%q)", waitErr, res.Stderr)
		}
		if rbErr != nil {
			t.Fatalf("static tawl InspectProc: %v", rbErr)
		}
		if res.ExitCode != 0 {
			t.Fatalf("static tawl exited %d (stdout=%q stderr=%q)", res.ExitCode, res.Stdout, res.Stderr)
		}

		// Verify live /proc read-back invariants.
		if rb.NoNewPrivs != 1 {
			t.Fatalf("NoNewPrivs = %d, want 1", rb.NoNewPrivs)
		}
		if rb.SeccompMode != 2 || rb.SeccompFilters < 1 {
			t.Fatalf("Seccomp = mode %d filters %d, want mode 2 filters >= 1", rb.SeccompMode, rb.SeccompFilters)
		}
		pin, _ := PinnedSeccompFilterSHA256()
		if rb.SeccompFilterSHA256 != pin {
			t.Fatalf("SeccompFilterSHA256 = %q, want pinned %q", rb.SeccompFilterSHA256, pin)
		}
		if !rb.LandlockActive || len(rb.LandlockRulesetHash) != 64 {
			t.Fatalf("LandlockActive=%v hash=%q", rb.LandlockActive, rb.LandlockRulesetHash)
		}
		if rb.RLimitFSizeSoft != 8*1024*1024 || rb.RLimitFSizeHard != 8*1024*1024 {
			t.Fatalf("RLIMIT_FSIZE soft=%d hard=%d, want 8MiB", rb.RLimitFSizeSoft, rb.RLimitFSizeHard)
		}
		if _, leaked := rb.Env["TAWL_CANARY_CGO0_SECRET"]; leaked {
			t.Fatalf("canary env leaked into /proc/<pid>/environ")
		}
		if rb.Env["TAWL_STATIC_OK"] != "yes" {
			t.Fatalf("expected TAWL_STATIC_OK=yes in /proc/<pid>/environ, got %v", rb.Env)
		}
		for k := range rb.Env {
			if _, ok := spec.Env[k]; !ok && k != "PWD" && k != "SHLVL" && k != "_" && k != "OLDPWD" {
				t.Fatalf("unexpected non-allowlisted env key %q in /proc/<pid>/environ: %v", k, rb.Env)
			}
		}

		// Verify inside-jail probe results.
		out := strings.TrimSpace(res.Stdout)
		if !strings.Contains(out, "ws_ok=yes") ||
			!strings.Contains(out, "ll_blocked=yes") ||
			!strings.Contains(out, "canary_leaked=no") ||
			!strings.Contains(out, "static_ok=yes") {
			t.Fatalf("unexpected inside-jail output: %q (stderr=%q)", out, res.Stderr)
		}
		for _, tok := range strings.Fields(out) {
			if strings.HasPrefix(tok, "fsize=") {
				n, err := strconv.ParseInt(strings.TrimPrefix(tok, "fsize="), 10, 64)
				if err != nil || n > 8*1024*1024 || n <= 0 {
					t.Fatalf("RLIMIT_FSIZE cap mismatch: %q", tok)
				}
			}
			if strings.HasPrefix(tok, "cpus=") {
				n, err := strconv.Atoi(strings.TrimPrefix(tok, "cpus="))
				if err != nil || n != runtime.NumCPU() {
					t.Fatalf("CPU affinity not restored after execve: target saw %d CPUs, host has %d", n, runtime.NumCPU())
				}
			}
		}
	})

	// Part B: Invoke the CGO_ENABLED=0 tawl binary DIRECTLY (without bwrap) so
	// we exercise the non-cgo AllThreadsSyscall6(PR_SET_NO_NEW_PRIVS) and
	// AllThreadsSyscall(landlock_restrict_self) code paths and verify every OS
	// thread in /proc/<pid>/task/*/status has NoNewPrivs=1 before execve!
	t.Run("DirectAllThreadsSyscallPath", func(t *testing.T) {
		ws := t.TempDir()
		blockedDir := t.TempDir()

		cfg := ExecConfig{
			MaxFileSizeBytes: 4 * 1024 * 1024,
			EnableLandlock:   true,
			LandlockMinABI:   DefaultLandlockMinABI,
			LandlockRules: []LandlockRule{
				{Path: "/usr", Writable: false},
				{Path: "/bin", Writable: false, Optional: true},
				{Path: "/lib", Writable: false, Optional: true},
				{Path: "/lib64", Writable: false, Optional: true},
				{Path: "/etc", Writable: false, Optional: true},
				{Path: "/proc", Writable: false},
				{Path: "/dev", Writable: true},
				{Path: ws, Writable: true},
			},
			NoNewPrivs:      true,
			Chdir:           ws,
			RestoreAffinity: currentAffinityHex(),
		}
		cfgBytes, err := cfg.Encode()
		if err != nil {
			t.Fatalf("Encode: %v", err)
		}

		sp, err := newSyncPair()
		if err != nil {
			t.Fatalf("newSyncPair: %v", err)
		}
		defer sp.closeChild()
		defer sp.closeHost()

		cfgFD, err := createMemFD("tawl-cgo0-direct-cfg", cfgBytes)
		if err != nil {
			t.Fatalf("createMemFD: %v", err)
		}
		defer func() { _ = cfgFD.Close() }()

		script := `
if printf 'breach\n' > "$1/nope.txt" 2>/dev/null; then
  echo "LL_BREACH"
  exit 1
fi
printf 'ok\n' > "$2/ok.txt"
echo "LL_OK"
`
		cmd := exec.Command(staticTawl, JailExecSubcommand, "4", "3", "--", "bash", "-c", script, "_", blockedDir, ws)
		cmd.ExtraFiles = []*os.File{sp.childF, cfgFD}
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := startCmdSingleCPU(cmd); err != nil {
			t.Fatalf("start direct CGO_ENABLED=0 wrapper: %v", err)
		}
		sp.closeChild()
		_ = cfgFD.Close()

		childPID, err := sp.waitChildPID(10 * time.Second)
		if err != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			t.Fatalf("waitChildPID: %v (stderr=%q)", err, stderr.String())
		}

		// Inspect EVERY OS thread under /proc/<childPID>/task/*/status BEFORE release.
		taskDir := fmt.Sprintf("/proc/%d/task", childPID)
		entries, err := os.ReadDir(taskDir)
		if err != nil || len(entries) == 0 {
			_ = sp.release()
			_ = cmd.Wait()
			t.Fatalf("read %s: err=%v count=%d", taskDir, err, len(entries))
		}
		for _, ent := range entries {
			raw, rerr := os.ReadFile(filepath.Join(taskDir, ent.Name(), "status"))
			if rerr != nil {
				continue
			}
			foundNNP1 := false
			for _, line := range strings.Split(string(raw), "\n") {
				if strings.HasPrefix(line, "NoNewPrivs:") && strings.TrimSpace(strings.TrimPrefix(line, "NoNewPrivs:")) == "1" {
					foundNNP1 = true
					break
				}
			}
			if !foundNNP1 {
				_ = sp.release()
				_ = cmd.Wait()
				t.Fatalf("thread %s of CGO_ENABLED=0 wrapper did not have NoNewPrivs=1 (AllThreadsSyscall6 failed!)", ent.Name())
			}
		}

		if err := sp.release(); err != nil {
			t.Fatalf("release: %v", err)
		}
		if err := cmd.Wait(); err != nil {
			t.Fatalf("direct CGO_ENABLED=0 wrapper failed: %v (stdout=%q stderr=%q)", err, stdout.String(), stderr.String())
		}
		if strings.TrimSpace(stdout.String()) != "LL_OK" {
			t.Fatalf("expected LL_OK, got stdout=%q stderr=%q", stdout.String(), stderr.String())
		}
		if len(entries) > 12 {
			_ = sp.release()
			_ = cmd.Wait()
			t.Fatalf("CGO_ENABLED=0 wrapper spawned %d OS threads (want <= 12 so tight pids.max never fails)", len(entries))
		}
		t.Logf("verified CGO_ENABLED=0 AllThreadsSyscall6 across %d OS thread(s) + Landlock active", len(entries))
	})
}
