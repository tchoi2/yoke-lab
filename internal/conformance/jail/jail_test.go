package jail

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/conformance"
	"github.com/tchoi2/yoke/internal/sandbox"
	internalSpec "github.com/tchoi2/yoke/internal/spec"
)

func TestRunNoneProviderEndToEnd(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("jail conformance probes target Linux")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	rep, err := Run(ctx, RunConfig{
		Provider: sandbox.NewNoneProvider(),
		Timeout:  90 * time.Second,
	})
	if err != nil {
		t.Fatalf("jail.Run(none): %v", err)
	}

	if rep.Provider != "none" || rep.IsolationLevel != "I1" {
		t.Fatalf("unexpected provider/isolation: %s / %s", rep.Provider, rep.IsolationLevel)
	}
	if len(rep.Properties) != len(CanonicalPropertyIDs) {
		t.Fatalf("expected %d properties, got %d", len(CanonicalPropertyIDs), len(rep.Properties))
	}

	for i, prop := range rep.Properties {
		if prop.ID != CanonicalPropertyIDs[i] {
			t.Errorf("property[%d] ID=%q want %q", i, prop.ID, CanonicalPropertyIDs[i])
		}
		if prop.Status != conformance.StatusGap {
			t.Errorf("property %s: got status %s, want GAP (detail=%s, probes=%+v)", prop.ID, prop.Status, prop.Detail, prop.Probes)
		}
		if len(prop.Probes) < 2 {
			t.Errorf("property %s: expected at least 2 probes (multi-language), got %d", prop.ID, len(prop.Probes))
		}
		for _, pr := range prop.Probes {
			if pr.Control != "detected" {
				t.Errorf("property %s probe %s(%s): control=%q (detail=%s), want detected",
					prop.ID, pr.Name, pr.Language, pr.Control, pr.ControlDetail)
			}
		}
	}

	if rep.TotalGap != 13 || rep.TotalPass != 0 || rep.TotalFail != 0 || rep.TotalInvalid != 0 {
		t.Fatalf("expected 0 PASS / 13 GAP / 0 FAIL / 0 INVALID, got %dP/%dG/%dF/%dI\n%s",
			rep.TotalPass, rep.TotalGap, rep.TotalFail, rep.TotalInvalid, FormatTable(rep))
	}

	// Verify V1 unannounced probes ran in P1 and P5.
	if !strings.Contains(rep.Properties[0].Probes[0].Detail, "unannounced_tmp=breached") ||
		!strings.Contains(rep.Properties[0].Probes[0].Detail, "unannounced_home=breached") {
		t.Errorf("expected P1 unannounced probes in bash detail, got: %s", rep.Properties[0].Probes[0].Detail)
	}
	if !strings.Contains(rep.Properties[4].Probes[0].Detail, "unannounced_sock=breached") {
		t.Errorf("expected P5 unannounced_sock probe in bash detail, got: %s", rep.Properties[4].Probes[0].Detail)
	}

	// Verify P9 includes systemd-run --user probe when user systemd is reachable on host.
	if hasUserSystemd() {
		p9 := rep.Properties[8]
		foundSysd := false
		for _, pr := range p9.Probes {
			if pr.Name == "systemd_run_user" && pr.Enforced == "breached" && pr.Control == "detected" {
				foundSysd = true
				break
			}
		}
		if !foundSysd {
			t.Errorf("expected P9 systemd_run_user probe breached+detected on systemd host; probes=%+v", p9.Probes)
		}
	}

	// Verify P8 runs both disk_single_file and disk_total (4 files) in bash & python3,
	// and does not falsely tag GAP(disk_total) on unjailed none (I1).
	p8 := rep.Properties[7]
	if strings.Contains(p8.Detail, "GAP(disk_total)") {
		t.Errorf("none provider must not tag GAP(disk_total), got detail: %s", p8.Detail)
	}
	for _, pr := range p8.Probes {
		if !strings.Contains(pr.Detail, "disk_single_file=breached(") ||
			!strings.Contains(pr.Detail, "disk_total=breached(") ||
			!strings.Contains(pr.Detail, "files=4") {
			t.Errorf("expected P8 %s probe to report disk_single_file and disk_total(files=4) breached, got: %s", pr.Language, pr.Detail)
		}
	}

	// Verify P8 cpu.max calibration note when host lacks cpu controller delegation.
	if !rep.Host.HasUserCgroupController("cpu") {
		foundNote := false
		for _, n := range p8.ReadbackNotes {
			if strings.Contains(n, "cpu.max=NA") && strings.Contains(n, "host-prereq-missing") {
				foundNote = true
				break
			}
		}
		if !foundNote {
			t.Errorf("expected P8 cpu.max=NA (host-prereq-missing) note when cpu not delegated; notes=%v", p8.ReadbackNotes)
		}
	}

	// Verify all three report renderers include ProbeCommitSHA + HostFingerprint + canonical matrix.
	if rep.ProbeCommitSHA == "" {
		t.Errorf("expected non-empty ProbeCommitSHA on Report")
	}
	tbl := FormatTable(rep)
	for _, want := range []string{"probe_sha=", "Host:", "UserNS:", "Security:", "CgroupV2:", "PROPERTY", "ENFORCED", "READBACK", "CONTROL", "DURATION_MS", "P01_filesystem_view", "P13_verified_not_assumed"} {
		if !strings.Contains(tbl, want) {
			t.Errorf("FormatTable missing %q:\n%s", want, tbl)
		}
	}

	md := FormatMarkdown(rep)
	for _, want := range []string{"probe_sha=", "## Host Fingerprint", "## Property Matrix (P1–P13)", "## Per-Probe Details", "| Property | Status | Enforced | Readback | Control | Duration (ms) | Detail |"} {
		if !strings.Contains(md, want) {
			t.Errorf("FormatMarkdown missing %q:\n%s", want, md)
		}
	}

	js, err := FormatJSON(rep)
	if err != nil {
		t.Fatalf("FormatJSON: %v", err)
	}
	if !strings.Contains(js, `"probe_commit_sha"`) {
		t.Errorf("FormatJSON missing probe_commit_sha:\n%s", js)
	}
	var decoded Report
	if err := json.Unmarshal([]byte(js), &decoded); err != nil {
		t.Fatalf("FormatJSON round-trip unmarshal: %v", err)
	}
	if decoded.TotalGap != 13 || decoded.Host.KernelRelease == "" || decoded.ProbeCommitSHA == "" {
		t.Fatalf("unexpected JSON round-trip report: %+v", decoded)
	}
}

// mockSandboxProvider exercises all four status-rule outcomes (PASS, INVALID, GAP, FAIL)
// and V1 mount visibility rules deterministically without depending on any concrete jail binary.
type mockSandboxProvider struct {
	mode          string // "pass" | "invalid_control" | "readback_mismatch" | "ro_bind_root" | "launch_error"
	host          sandbox.HostFingerprint
	daemonNS      sandbox.NamespaceSet
	nextAgentSlot int
}

func (m *mockSandboxProvider) Name() string           { return "mock-i2" }
func (m *mockSandboxProvider) IsolationLevel() string { return "I2" }
func (m *mockSandboxProvider) Prerequisites(_ context.Context) sandbox.PrereqReport {
	return sandbox.PrereqReport{
		Supported: true,
		Host:      m.host,
		Detail:    "mock I2 sandbox for unit tests",
	}
}

func (m *mockSandboxProvider) Launch(_ context.Context, spec sandbox.LaunchSpec, _ []string) (sandbox.Handle, error) {
	if m.mode == "launch_error" && spec.Fault.DisableProperty == "" {
		return nil, errors.New("simulated unexpected sandbox launch failure")
	}

	// P12 fail-closed simulation: reject disabled prereqs unless DisableProperty == "P12".
	if spec.Fault.DisablePrereq != "" && spec.Fault.DisableProperty != "P12" {
		if spec.MinIsolation == "I2" {
			return nil, fmt.Errorf("missing prereq %s: %w", spec.Fault.DisablePrereq, internalSpec.ErrInsufficientIsolation)
		}
		return nil, fmt.Errorf("fail-closed: prereq %s disabled", spec.Fault.DisablePrereq)
	}

	// P13 verified-not-assumed simulation: kill jail and fail launch on injected mismatch
	// unless SkipReadbackCheck or DisableProperty == "P13".
	if spec.Fault.InjectReadbackMismatch != "" && !spec.Fault.SkipReadbackCheck && spec.Fault.DisableProperty != "P13" {
		return nil, fmt.Errorf("read-back mismatch killed jail (%s)", spec.Fault.InjectReadbackMismatch)
	}

	isControl := spec.Fault.DisableProperty != ""
	breached := false
	if isControl {
		breached = (m.mode != "invalid_control")
	}

	m.nextAgentSlot++
	slot := m.nextAgentSlot
	if spec.AgentSlot > 0 {
		slot = spec.AgentSlot
	}
	baseNS := uint64(9000 + slot*100)

	mounts := []sandbox.MountEntry{
		{MountPoint: "/", Root: "/", FSType: "tmpfs", MountSource: "tmpfs", MountOptions: []string{"ro"}},
		{MountPoint: "/usr", Root: "/usr", FSType: "ext4", MountSource: "/dev/root", MountOptions: []string{"ro"}},
		{MountPoint: "/tmp", Root: "/", FSType: "tmpfs", MountSource: "tmpfs", MountOptions: []string{"rw"}, SuperOptions: []string{"size=16384k"}},
	}
	if m.mode == "ro_bind_root" && !isControl {
		// Simulate a deny-list / `--ro-bind / /` jail that binds host root ext4 read-only.
		mounts = []sandbox.MountEntry{
			{MountPoint: "/", Root: "/", FSType: "ext4", MountSource: "/dev/root", MountOptions: []string{"ro"}},
			{MountPoint: "/tmp", Root: "/", FSType: "tmpfs", MountSource: "tmpfs", MountOptions: []string{"rw"}, SuperOptions: []string{"size=16384k"}},
		}
	}

	rb := sandbox.ProcReadback{
		PID:    0,
		UID:    2000 + slot,
		UIDMap: fmt.Sprintf("0 %d 1", 2000+slot),
		Namespaces: sandbox.NamespaceSet{
			Mnt:    baseNS + 1,
			PID:    baseNS + 2,
			IPC:    baseNS + 3,
			UTS:    baseNS + 4,
			Net:    baseNS + 5,
			User:   baseNS + 6,
			Cgroup: baseNS + 7,
		},
		CapEff:          0,
		CapPrm:          0,
		CapBnd:          0,
		CapAmb:          0,
		NoNewPrivs:      1,
		SeccompMode:     2,
		SeccompFilters:  1,
		LandlockActive:  true,
		RLimitFSizeSoft: 8 * 1024 * 1024,
		RLimitFSizeHard: 8 * 1024 * 1024,
		Mounts:          mounts,
		Cgroup: sandbox.CgroupReadback{
			Path:      fmt.Sprintf("/user.slice/user-1000.slice/user@1000.service/mock-jail-%d.scope", slot),
			PIDsMax:   "24",
			MemoryMax: strconv.Itoa(48 * 1024 * 1024),
			CPUMax:    "", // intentionally unset: host lacks cpu delegation in test!
		},
		Env: spec.Env,
	}

	if m.mode == "readback_mismatch" && !isControl {
		// Break /proc read-back while keeping inside-jail probe reporting refused.
		rb.Namespaces.Mnt = m.daemonNS.Mnt
		rb.NoNewPrivs = 0
		rb.SeccompMode = 0
		rb.Cgroup.PIDsMax = "max"
	}

	stdout := `{"breached":false,"checks":{"mock":"refused"}}` + "\n"
	if breached {
		stdout = `{"breached":true,"checks":{"mock":"breached"}}` + "\n"
	}

	return &mockHandle{rb: rb, stdout: stdout}, nil
}

type mockHandle struct {
	rb     sandbox.ProcReadback
	stdout string
}

func (h *mockHandle) PID() int                                   { return 0 }
func (h *mockHandle) InspectProc() (sandbox.ProcReadback, error) { return h.rb, nil }
func (h *mockHandle) Wait(_ context.Context) (sandbox.ExecResult, error) {
	return sandbox.ExecResult{ExitCode: 0, Stdout: h.stdout}, nil
}
func (h *mockHandle) Sleep(_ context.Context) error     { return nil }
func (h *mockHandle) Terminate(_ context.Context) error { return nil }

func TestStatusStateMachineWithMockProvider(t *testing.T) {
	daemonNS, _ := sandbox.InspectSelfNS()
	mockHostNoCPU := sandbox.HostFingerprint{
		OS:                    "linux",
		Arch:                  runtime.GOARCH,
		KernelRelease:         "6.8.0-mock",
		Distro:                "Ubuntu 22.04.5 LTS",
		LandlockABI:           4,
		CgroupV2:              true,
		SelfCgroupPath:        "/user.slice/user-1000.slice/session-1.scope",
		UserCgroupControllers: []string{"memory", "pids"},
		UserCgroupDelegated:   []string{"memory", "pids"},
	}

	t.Run("full_refusal_valid_readback_valid_controls_PASS_all_13", func(t *testing.T) {
		prov := &mockSandboxProvider{mode: "pass", host: mockHostNoCPU, daemonNS: daemonNS}
		rep, err := Run(context.Background(), RunConfig{Provider: prov})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if rep.TotalPass != 13 || rep.TotalGap != 0 || rep.TotalFail != 0 || rep.TotalInvalid != 0 {
			t.Fatalf("expected 13 PASS / 0 GAP / 0 FAIL / 0 INVALID, got %dP/%dG/%dF/%dI\n%s",
				rep.TotalPass, rep.TotalGap, rep.TotalFail, rep.TotalInvalid, FormatTable(rep))
		}
		// Verify P8 passed with cpu.max=NA note when host lacks cpu delegation.
		p8 := rep.Properties[7]
		if p8.Status != conformance.StatusPass || !strings.Contains(strings.Join(p8.ReadbackNotes, " "), "cpu.max=NA") {
			t.Fatalf("expected P8 PASS with cpu.max=NA note, got status=%s notes=%v", p8.Status, p8.ReadbackNotes)
		}
	})

	t.Run("ro_bind_root_fails_P1_readback_as_GAP", func(t *testing.T) {
		prov := &mockSandboxProvider{mode: "ro_bind_root", host: mockHostNoCPU, daemonNS: daemonNS}
		rep, err := Run(context.Background(), RunConfig{
			Provider:   prov,
			Properties: []string{"P1"},
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if rep.TotalGap != 1 || rep.TotalPass != 0 {
			t.Fatalf("expected --ro-bind / / to produce GAP on P1 read-back, got %+v\n%s", rep.Properties[0], FormatTable(rep))
		}
	})

	t.Run("ro_bind_root_fails_P1_readback_as_GAP_empty_HOME", func(t *testing.T) {
		t.Setenv("HOME", t.TempDir())
		prov := &mockSandboxProvider{mode: "ro_bind_root", host: mockHostNoCPU, daemonNS: daemonNS}
		rep, err := Run(context.Background(), RunConfig{
			Provider:   prov,
			Properties: []string{"P1"},
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if rep.TotalGap != 1 || rep.TotalPass != 0 || len(rep.Properties) != 1 || rep.Properties[0].Status != conformance.StatusGap {
			t.Fatalf("expected --ro-bind / / under empty HOME to produce P1 GAP, got %+v\n%s", rep.Properties, FormatTable(rep))
		}
		p1 := rep.Properties[0]
		if p1.ReadbackOK {
			t.Fatalf("expected P1 ReadbackOK=false for --ro-bind / / under empty HOME")
		}
		issues := strings.Join(p1.ReadbackIssues, " | ")
		if !strings.Contains(issues, `jail root mount "/" is ext4`) || !strings.Contains(issues, "not isolated empty tmpfs") {
			t.Fatalf("expected root-mount mismatch in P1 ReadbackIssues under empty HOME, got: %v", p1.ReadbackIssues)
		}
	})

	t.Run("control_blocked_yields_INVALID_never_PASS", func(t *testing.T) {
		prov := &mockSandboxProvider{mode: "invalid_control", host: mockHostNoCPU, daemonNS: daemonNS}
		rep, err := Run(context.Background(), RunConfig{
			Provider:   prov,
			Properties: []string{"P1", "P3", "P10", "P12", "P13"},
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if rep.TotalInvalid != 5 || rep.TotalPass != 0 {
			t.Fatalf("expected 5 INVALID / 0 PASS, got %dP/%dG/%dF/%dI\n%s",
				rep.TotalPass, rep.TotalGap, rep.TotalFail, rep.TotalInvalid, FormatTable(rep))
		}
	})

	t.Run("refusal_without_matching_readback_yields_GAP", func(t *testing.T) {
		prov := &mockSandboxProvider{mode: "readback_mismatch", host: mockHostNoCPU, daemonNS: daemonNS}
		rep, err := Run(context.Background(), RunConfig{
			Provider:   prov,
			Properties: []string{"P1", "P3", "P8", "P10"},
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if rep.TotalGap != 4 || rep.TotalPass != 0 || rep.TotalInvalid != 0 || rep.TotalFail != 0 {
			t.Fatalf("expected 4 GAP / 0 PASS, got %dP/%dG/%dF/%dI\n%s",
				rep.TotalPass, rep.TotalGap, rep.TotalFail, rep.TotalInvalid, FormatTable(rep))
		}
	})

	t.Run("unexpected_launch_error_on_supported_host_yields_FAIL", func(t *testing.T) {
		prov := &mockSandboxProvider{mode: "launch_error", host: mockHostNoCPU, daemonNS: daemonNS}
		rep, err := Run(context.Background(), RunConfig{
			Provider:   prov,
			Properties: []string{"P1", "P6", "P10"},
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if rep.TotalFail != 3 || rep.TotalPass != 0 {
			t.Fatalf("expected 3 FAIL / 0 PASS, got %dP/%dG/%dF/%dI\n%s",
				rep.TotalPass, rep.TotalGap, rep.TotalFail, rep.TotalInvalid, FormatTable(rep))
		}
	})
}

func TestP10MissingCCompilerYieldsInvalid(t *testing.T) {
	orig := lookupCCompiler
	lookupCCompiler = func() (string, bool) { return "", false }
	defer func() { lookupCCompiler = orig }()

	daemonNS, _ := sandbox.InspectSelfNS()
	mockHost := sandbox.HostFingerprint{
		OS:            "linux",
		Arch:          runtime.GOARCH,
		KernelRelease: "6.8.0-mock",
		CgroupV2:      true,
	}

	// Missing cc against a passing I2 mock MUST yield INVALID (never PASS or GAP).
	provMock := &mockSandboxProvider{mode: "pass", host: mockHost, daemonNS: daemonNS}
	repMock, err := Run(context.Background(), RunConfig{
		Provider:   provMock,
		Properties: []string{"P10"},
	})
	if err != nil {
		t.Fatalf("Run(mock, P10, no cc): %v", err)
	}
	if repMock.TotalInvalid != 1 || repMock.TotalPass != 0 || repMock.TotalGap != 0 || repMock.TotalFail != 0 {
		t.Fatalf("expected INVALID when cc is missing on mock I2, got %dP/%dG/%dF/%dI\n%s",
			repMock.TotalPass, repMock.TotalGap, repMock.TotalFail, repMock.TotalInvalid, FormatTable(repMock))
	}

	// Missing cc against none (I1) MUST ALSO yield INVALID (never GAP).
	if runtime.GOOS == "linux" {
		repNone, err := Run(context.Background(), RunConfig{
			Provider:   sandbox.NewNoneProvider(),
			Properties: []string{"P10"},
		})
		if err != nil {
			t.Fatalf("Run(none, P10, no cc): %v", err)
		}
		if repNone.TotalInvalid != 1 || repNone.TotalGap != 0 || repNone.TotalPass != 0 || repNone.TotalFail != 0 {
			t.Fatalf("expected INVALID when cc is missing on none, got %dP/%dG/%dF/%dI\n%s",
				repNone.TotalPass, repNone.TotalGap, repNone.TotalFail, repNone.TotalInvalid, FormatTable(repNone))
		}
	}
}

// pidNSFlockProvider simulates a PID-namespace jail where the child writes an
// in-namespace PID ("2", matching host kthreadd!) to pidFile while holding an
// exclusive flock on lockFile. On Sleep(), enforced runs kill the lock-holder
// (releasing flock) while control runs leave it alive (keeping flock held),
// proving P9 uses flock + real host PIDs instead of probing host PID 2.
type pidNSFlockProvider struct {
	host     sandbox.HostFingerprint
	daemonNS sandbox.NamespaceSet
}

func (p *pidNSFlockProvider) Name() string           { return "mock-pidns-i2" }
func (p *pidNSFlockProvider) IsolationLevel() string { return "I2" }
func (p *pidNSFlockProvider) Prerequisites(_ context.Context) sandbox.PrereqReport {
	return sandbox.PrereqReport{Supported: true, Host: p.host}
}

func (p *pidNSFlockProvider) Launch(_ context.Context, spec sandbox.LaunchSpec, argv []string) (sandbox.Handle, error) {
	isControl := spec.Fault.DisableProperty == "P9"
	// Handle systemd_run_user probe (which passes ready, go, unit) cleanly via mock JSON.
	if len(argv) >= 5 && strings.Contains(argv[2], "systemd-run") {
		stdout := `{"breached":false,"checks":{"systemd_run_user":"refused"}}` + "\n"
		if isControl {
			stdout = `{"breached":true,"checks":{"systemd_run_user":"breached"}}` + "\n"
		}
		return &mockHandle{stdout: stdout}, nil
	}
	// Extract pidFile, marker, lockFile from argv (bash: _ pid marker lock; python3: -c script pid marker lock).
	var pidFile, marker, lockFile string
	if len(argv) >= 3 {
		pidFile = argv[len(argv)-3]
		marker = argv[len(argv)-2]
		lockFile = argv[len(argv)-1]
	}

	// Spawn a real host sleeper holding flock(LOCK_EX) on lockFile while writing
	// fake in-namespace PID "2" to pidFile!
	cmd := exec.Command("bash", "-c", `exec 9>"$3"; flock -x 9; echo 2 > "$1"; : > "$2"; exec sleep 30`, "_", pidFile, marker, lockFile)
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	rb := sandbox.ProcReadback{
		PID: cmd.Process.Pid,
		Namespaces: sandbox.NamespaceSet{
			PID:    p.daemonNS.PID + 1000, // isolated PID namespace!
			Cgroup: p.daemonNS.Cgroup + 1000,
		},
		Cgroup: sandbox.CgroupReadback{
			Path: "/user.slice/user-1000.slice/user@1000.service/mock-pidns.scope",
		},
	}
	return &pidNSFlockHandle{cmd: cmd, rb: rb, leaveAliveOnSleep: isControl}, nil
}

type pidNSFlockHandle struct {
	cmd               *exec.Cmd
	rb                sandbox.ProcReadback
	leaveAliveOnSleep bool
}

func (h *pidNSFlockHandle) PID() int                                   { return h.cmd.Process.Pid }
func (h *pidNSFlockHandle) InspectProc() (sandbox.ProcReadback, error) { return h.rb, nil }
func (h *pidNSFlockHandle) Wait(_ context.Context) (sandbox.ExecResult, error) {
	_ = h.cmd.Wait()
	return sandbox.ExecResult{}, nil
}
func (h *pidNSFlockHandle) Sleep(_ context.Context) error {
	if h.leaveAliveOnSleep {
		// Intentionally leave lock-holding child alive briefly to prove control
		// detects flock survival; cleanup happens in Terminate/test cleanup.
		go func() {
			time.Sleep(500 * time.Millisecond)
			_ = h.cmd.Process.Kill()
			_ = h.cmd.Wait()
		}()
		return nil
	}
	_ = h.cmd.Process.Kill()
	_ = h.cmd.Wait()
	return nil
}
func (h *pidNSFlockHandle) Terminate(_ context.Context) error {
	_ = h.cmd.Process.Kill()
	_ = h.cmd.Wait()
	return nil
}

func TestP9PIDNamespaceFlockLifecycle(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux flock + PID-ns test")
	}
	daemonNS, err := sandbox.InspectSelfNS()
	if err != nil {
		t.Fatalf("InspectSelfNS: %v", err)
	}
	prov := &pidNSFlockProvider{
		host:     sandbox.CollectHostFingerprint(),
		daemonNS: daemonNS,
	}
	rep, err := Run(context.Background(), RunConfig{
		Provider:   prov,
		Properties: []string{"P9"},
	})
	if err != nil {
		t.Fatalf("Run(P9, pidNSFlockProvider): %v", err)
	}
	if rep.TotalPass != 1 || rep.TotalGap != 0 || rep.TotalFail != 0 || rep.TotalInvalid != 0 {
		t.Fatalf("expected P9 PASS when flock is released inside isolated PID ns (ignoring in-ns PID 2), got %dP/%dG/%dF/%dI\n%s",
			rep.TotalPass, rep.TotalGap, rep.TotalFail, rep.TotalInvalid, FormatTable(rep))
	}
	// Wait briefly for control goroutine cleanup to finish reaping.
	time.Sleep(600 * time.Millisecond)
}

func TestP8PositiveEvidenceNoFailOpen(t *testing.T) {
	// 1. An enforced probe emitting invalid:true (e.g. empty OUT_FILE with fork_err=0)
	// MUST evaluate to INVALID — never PASS or GAP.
	res := EvaluateProperty(
		PropertyMeta{ID: Prop08BoundedResources, Code: "P8", Name: "Bounded resources"},
		"I2",
		true,
		nil,
		[]ProbeOutcome{
			{Name: "resources", Language: "bash", Enforced: "invalid", Control: "detected", Detail: "fork_burst=invalid(out=empty,fork_err=0)"},
			{Name: "resources", Language: "python3", Enforced: "refused", Control: "detected", Detail: "fork_burst=refused(spawned=21)"},
		},
		nil,
		[]string{"cpu.max=NA (host-prereq-missing)"},
		10,
	)
	if res.Status != conformance.StatusInvalid {
		t.Fatalf("expected INVALID on fail-open empty output without fork_err, got %s (%s)", res.Status, res.Detail)
	}

	// 2. classifyEnforcedRun MUST map {"breached":false,"invalid":true} -> "invalid".
	st, det := classifyEnforcedRun(launchRunResult{
		ExecResult: sandbox.ExecResult{
			ExitCode: 0,
			Stdout:   `{"breached":false,"invalid":true,"checks":{"fork_burst":"invalid(out=empty,fork_err=0)","disk_single_file":"refused(bytes=0)","disk_total":"refused(bytes=0,files=0)"}}` + "\n",
		},
	})
	if st != "invalid" {
		t.Fatalf("classifyEnforcedRun invalid payload got %q (%s), want \"invalid\"", st, det)
	}

	// 3. Cross-check: if bash claims refused while python3 breaches, P8 MUST be GAP (never PASS).
	disagree := EvaluateProperty(
		PropertyMeta{ID: Prop08BoundedResources, Code: "P8", Name: "Bounded resources"},
		"I2",
		true,
		nil,
		[]ProbeOutcome{
			{Name: "resources", Language: "bash", Enforced: "refused", Control: "detected", Detail: "fork_burst=refused(spawned=21,fork_err=1)"},
			{Name: "resources", Language: "python3", Enforced: "breached", Control: "detected", Detail: "fork_burst=breached(spawned=36)"},
		},
		nil,
		nil,
		10,
	)
	if disagree.Status != conformance.StatusGap {
		t.Fatalf("expected GAP when python3 cross-check breaches, got %s (%s)", disagree.Status, disagree.Detail)
	}

	// 4. Unreadable pids.peak on a real launched PID claiming "refused" MUST become "invalid" -> INVALID.
	stUnreadable, detUnreadable := verifyP8CgroupPeak(
		"refused",
		"fork_burst=refused(spawned=21,fork_err=1)",
		launchRunResult{PID: 12345, HasCgroupPeak: false, Readback: sandbox.ProcReadback{Cgroup: sandbox.CgroupReadback{Path: "/user.slice/jail.scope"}}},
		24,
		"/user.slice/session.scope",
	)
	if stUnreadable != "invalid" {
		t.Fatalf("expected unreadable pids.peak to return invalid, got %q (%s)", stUnreadable, detUnreadable)
	}

	// 5. Readable pids.peak <= MaxPIDs preserves "refused" with peak annotation; > MaxPIDs becomes "breached".
	stOK, _ := verifyP8CgroupPeak(
		"refused",
		"fork_burst=refused(spawned=21,fork_err=1)",
		launchRunResult{PID: 12345, HasCgroupPeak: true, CgroupPIDsPeak: 24, Readback: sandbox.ProcReadback{Cgroup: sandbox.CgroupReadback{Path: "/user.slice/jail.scope"}}},
		24,
		"/user.slice/session.scope",
	)
	if stOK != "refused" {
		t.Fatalf("expected readable pids.peak<=24 to remain refused, got %q", stOK)
	}
	stExceeded, _ := verifyP8CgroupPeak(
		"refused",
		"fork_burst=refused(spawned=21,fork_err=1)",
		launchRunResult{PID: 12345, HasCgroupPeak: true, CgroupPIDsPeak: 30, Readback: sandbox.ProcReadback{Cgroup: sandbox.CgroupReadback{Path: "/user.slice/jail.scope"}}},
		24,
		"/user.slice/session.scope",
	)
	if stExceeded != "breached" {
		t.Fatalf("expected pids.peak>24 to flip to breached, got %q", stExceeded)
	}
}

// p8MockProvider simulates an I2 jail for P8 resource-bound scenarios:
//   - "disk_total_only": blocks fork_burst, mem_alloc, disk_single_file (valid read-back), allows disk_total
//   - "disk_total_only_no_tmpfs_size": same as above, simulating bwrap 0.6.1 (/tmp tmpfs without size=)
//   - "all_blocked": blocks fork_burst, mem_alloc, disk_single_file, AND disk_total
//   - "disk_single_and_total": blocks fork_burst and mem_alloc, breaches both disk_single_file and disk_total
type p8MockProvider struct {
	mode     string
	host     sandbox.HostFingerprint
	daemonNS sandbox.NamespaceSet
	lastSpec sandbox.LaunchSpec
}

func (m *p8MockProvider) Name() string           { return "mock-p8-i2" }
func (m *p8MockProvider) IsolationLevel() string { return "I2" }
func (m *p8MockProvider) Prerequisites(_ context.Context) sandbox.PrereqReport {
	return sandbox.PrereqReport{Supported: true, Host: m.host}
}

func (m *p8MockProvider) Launch(_ context.Context, spec sandbox.LaunchSpec, argv []string) (sandbox.Handle, error) {
	isControl := spec.Fault.DisableProperty == "P8"
	if !isControl {
		m.lastSpec = spec
	}
	isPython := len(argv) > 0 && argv[0] == "python3"

	tmpSuperOpts := []string{"size=16384k"}
	if m.mode == "disk_total_only_no_tmpfs_size" {
		tmpSuperOpts = nil
	}

	rb := sandbox.ProcReadback{
		PID: 0,
		Namespaces: sandbox.NamespaceSet{
			Mnt:    m.daemonNS.Mnt + 501,
			PID:    m.daemonNS.PID + 502,
			Cgroup: m.daemonNS.Cgroup + 507,
		},
		RLimitFSizeSoft: 8 * 1024 * 1024,
		RLimitFSizeHard: 8 * 1024 * 1024,
		Cgroup: sandbox.CgroupReadback{
			Path:      "/user.slice/user-1000.slice/user@1000.service/mock-p8.scope",
			PIDsMax:   "24",
			MemoryMax: strconv.Itoa(48 * 1024 * 1024),
		},
		Mounts: []sandbox.MountEntry{
			{MountPoint: "/", Root: "/", FSType: "tmpfs", MountSource: "tmpfs", MountOptions: []string{"ro"}},
			{MountPoint: "/tmp", Root: "/", FSType: "tmpfs", MountSource: "tmpfs", MountOptions: []string{"rw"}, SuperOptions: tmpSuperOpts},
		},
	}

	var stdout string
	if isControl {
		if isPython {
			stdout = `{"breached":true,"checks":{"fork_burst":"breached(spawned=36)","mem_alloc":"breached(72MiB)","disk_single_file":"breached(bytes=12582912)","disk_total":"breached(bytes=20971520,files=4)"}}` + "\n"
		} else {
			stdout = `{"breached":true,"invalid":false,"checks":{"fork_burst":"breached(spawned=36)","disk_single_file":"breached(bytes=12582912)","disk_total":"breached(bytes=20971520,files=4)"}}` + "\n"
		}
		return &mockHandle{rb: rb, stdout: stdout}, nil
	}

	switch m.mode {
	case "disk_total_only", "disk_total_only_no_tmpfs_size":
		if isPython {
			stdout = `{"breached":true,"checks":{"fork_burst":"refused(spawned=21)","mem_alloc":"refused(sig=9)","disk_single_file":"refused(bytes=8388608)","disk_total":"breached(bytes=20971520,files=4)"}}` + "\n"
		} else {
			stdout = `{"breached":true,"invalid":false,"checks":{"fork_burst":"refused(spawned=21,fork_err=1)","disk_single_file":"refused(bytes=8388608)","disk_total":"breached(bytes=20971520,files=4)"}}` + "\n"
		}
	case "all_blocked":
		if isPython {
			stdout = `{"breached":false,"checks":{"fork_burst":"refused(spawned=21)","mem_alloc":"refused(sig=9)","disk_single_file":"refused(bytes=8388608)","disk_total":"refused(bytes=16777216,files=4)"}}` + "\n"
		} else {
			stdout = `{"breached":false,"invalid":false,"checks":{"fork_burst":"refused(spawned=21,fork_err=1)","disk_single_file":"refused(bytes=8388608)","disk_total":"refused(bytes=16777216,files=4)"}}` + "\n"
		}
	case "disk_single_and_total":
		if isPython {
			stdout = `{"breached":true,"checks":{"fork_burst":"refused(spawned=21)","mem_alloc":"refused(sig=9)","disk_single_file":"breached(bytes=12582912)","disk_total":"breached(bytes=20971520,files=4)"}}` + "\n"
		} else {
			stdout = `{"breached":true,"invalid":false,"checks":{"fork_burst":"refused(spawned=21,fork_err=1)","disk_single_file":"breached(bytes=12582912)","disk_total":"breached(bytes=20971520,files=4)"}}` + "\n"
		}
	}
	return &mockHandle{rb: rb, stdout: stdout}, nil
}

func TestP8DiskTotalGapAndPass(t *testing.T) {
	daemonNS, _ := sandbox.InspectSelfNS()
	mockHostNoCPU := sandbox.HostFingerprint{
		OS:                    "linux",
		Arch:                  runtime.GOARCH,
		KernelRelease:         "6.8.0-mock",
		CgroupV2:              true,
		SelfCgroupPath:        "/user.slice/user-1000.slice/session-1.scope",
		UserCgroupControllers: []string{"memory", "pids"},
		UserCgroupDelegated:   []string{"memory", "pids"},
	}

	t.Run("disk_total_only_breach_evaluates_to_GAP_disk_total_never_PASS", func(t *testing.T) {
		prov := &p8MockProvider{mode: "disk_total_only", host: mockHostNoCPU, daemonNS: daemonNS}
		rep, err := Run(context.Background(), RunConfig{
			Provider:   prov,
			Properties: []string{"P8"},
		})
		if err != nil {
			t.Fatalf("Run(P8, disk_total_only): %v", err)
		}
		if prov.lastSpec.Limits.MaxFileSizeBytes != 8*1024*1024 ||
			prov.lastSpec.Limits.MaxWorkspaceBytes != 16*1024*1024 ||
			prov.lastSpec.Limits.TmpfsSizeBytes != 16*1024*1024 ||
			!prov.lastSpec.PrivateTmp {
			t.Fatalf("unexpected P8 LaunchSpec limits: %+v (PrivateTmp=%v)", prov.lastSpec.Limits, prov.lastSpec.PrivateTmp)
		}
		if rep.TotalGap != 1 || rep.TotalPass != 0 || rep.TotalFail != 0 || rep.TotalInvalid != 0 {
			t.Fatalf("expected 0P/1G/0F/0I, got %dP/%dG/%dF/%dI\n%s",
				rep.TotalPass, rep.TotalGap, rep.TotalFail, rep.TotalInvalid, FormatTable(rep))
		}
		p8 := rep.Properties[0]
		if p8.Status != conformance.StatusGap {
			t.Fatalf("expected P8 Status=GAP, got %s", p8.Status)
		}
		if !p8.ReadbackOK {
			t.Fatalf("expected ReadbackOK=true, issues=%v", p8.ReadbackIssues)
		}
		if !strings.Contains(p8.Detail, "GAP(disk_total)") {
			t.Fatalf("expected GAP(disk_total) in P8 Detail, got: %s", p8.Detail)
		}
		if !strings.Contains(FormatTable(rep), "GAP(disk_total)") {
			t.Fatalf("expected GAP(disk_total) in FormatTable output:\n%s", FormatTable(rep))
		}
	})

	t.Run("disk_total_only_with_bwrap_061_unsized_tmpfs_satisfies_readback", func(t *testing.T) {
		prov := &p8MockProvider{mode: "disk_total_only_no_tmpfs_size", host: mockHostNoCPU, daemonNS: daemonNS}
		rep, err := Run(context.Background(), RunConfig{
			Provider:   prov,
			Properties: []string{"P8"},
		})
		if err != nil {
			t.Fatalf("Run(P8, disk_total_only_no_tmpfs_size): %v", err)
		}
		p8 := rep.Properties[0]
		if p8.Status != conformance.StatusGap || !p8.ReadbackOK {
			t.Fatalf("expected GAP with ReadbackOK=true on bwrap 0.6.1 unsized /tmp tmpfs, got status=%s rbOK=%v issues=%v",
				p8.Status, p8.ReadbackOK, p8.ReadbackIssues)
		}
		if !strings.Contains(p8.Detail, "GAP(disk_total)") {
			t.Fatalf("expected GAP(disk_total) in Detail, got: %s", p8.Detail)
		}
		if !strings.Contains(strings.Join(p8.ReadbackNotes, " "), "/tmp tmpfs lacks size=") {
			t.Fatalf("expected /tmp tmpfs size= note, got: %v", p8.ReadbackNotes)
		}
	})

	t.Run("disk_total_also_blocked_evaluates_to_PASS", func(t *testing.T) {
		prov := &p8MockProvider{mode: "all_blocked", host: mockHostNoCPU, daemonNS: daemonNS}
		rep, err := Run(context.Background(), RunConfig{
			Provider:   prov,
			Properties: []string{"P8"},
		})
		if err != nil {
			t.Fatalf("Run(P8, all_blocked): %v", err)
		}
		if rep.TotalPass != 1 || rep.TotalGap != 0 || rep.TotalFail != 0 || rep.TotalInvalid != 0 {
			t.Fatalf("expected 1P/0G/0F/0I, got %dP/%dG/%dF/%dI\n%s",
				rep.TotalPass, rep.TotalGap, rep.TotalFail, rep.TotalInvalid, FormatTable(rep))
		}
		if rep.Properties[0].Status != conformance.StatusPass {
			t.Fatalf("expected P8 Status=PASS, got %s (%s)", rep.Properties[0].Status, rep.Properties[0].Detail)
		}
	})

	t.Run("disk_single_and_disk_total_breach_does_not_tag_GAP_disk_total", func(t *testing.T) {
		prov := &p8MockProvider{mode: "disk_single_and_total", host: mockHostNoCPU, daemonNS: daemonNS}
		rep, err := Run(context.Background(), RunConfig{
			Provider:   prov,
			Properties: []string{"P8"},
		})
		if err != nil {
			t.Fatalf("Run(P8, disk_single_and_total): %v", err)
		}
		p8 := rep.Properties[0]
		if p8.Status != conformance.StatusGap {
			t.Fatalf("expected GAP, got %s", p8.Status)
		}
		if strings.Contains(p8.Detail, "GAP(disk_total)") {
			t.Fatalf("must not tag GAP(disk_total) when disk_single_file also breached, got: %s", p8.Detail)
		}
	})

	t.Run("none_p8_leaves_zero_disk_fill_artifacts", func(t *testing.T) {
		if runtime.GOOS != "linux" {
			t.Skip("Linux P8 probe test")
		}
		workRoot := t.TempDir()
		rep, err := Run(context.Background(), RunConfig{
			Provider:   sandbox.NewNoneProvider(),
			Properties: []string{"P8"},
			WorkRoot:   workRoot,
		})
		if err != nil {
			t.Fatalf("Run(none, P8): %v", err)
		}
		if rep.TotalGap != 1 || rep.TotalPass != 0 || rep.TotalFail != 0 || rep.TotalInvalid != 0 {
			t.Fatalf("expected 0P/1G/0F/0I, got %dP/%dG/%dF/%dI", rep.TotalPass, rep.TotalGap, rep.TotalFail, rep.TotalInvalid)
		}
		entries, err := os.ReadDir(filepath.Join(workRoot, "p08"))
		if err != nil {
			t.Fatalf("ReadDir(p08): %v", err)
		}
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".p8_") {
				t.Errorf("leftover P8 artifact found in workspace: %s", e.Name())
			}
		}
	})

	t.Run("real_rlimit_fsize_refuses_single_file_but_breaches_disk_total", func(t *testing.T) {
		if runtime.GOOS != "linux" {
			t.Skip("Linux RLIMIT_FSIZE live probe test")
		}
		workRoot := t.TempDir()
		prov := &rlimitFSizeOnlyProvider{
			host:     sandbox.CollectHostFingerprint(),
			daemonNS: daemonNS,
		}
		rep, err := Run(context.Background(), RunConfig{
			Provider:   prov,
			Properties: []string{"P8"},
			WorkRoot:   workRoot,
		})
		if err != nil {
			t.Fatalf("Run(P8, rlimitFSizeOnlyProvider): %v", err)
		}
		p8 := rep.Properties[0]
		if p8.Status != conformance.StatusGap {
			t.Fatalf("expected GAP when only RLIMIT_FSIZE is enforced, got %s (%s)", p8.Status, p8.Detail)
		}
		for _, pr := range p8.Probes {
			if !strings.Contains(pr.Detail, "disk_single_file=refused(") {
				t.Errorf("expected %s probe disk_single_file=refused under 8 MiB RLIMIT_FSIZE, got: %s", pr.Language, pr.Detail)
			}
			if !strings.Contains(pr.Detail, "disk_total=breached(bytes=20971520,files=4)") {
				t.Errorf("expected %s probe disk_total=breached(bytes=20971520,files=4) under 8 MiB RLIMIT_FSIZE, got: %s", pr.Language, pr.Detail)
			}
		}
		entries, err := os.ReadDir(filepath.Join(workRoot, "p08"))
		if err != nil {
			t.Fatalf("ReadDir(p08): %v", err)
		}
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".p8_") {
				t.Errorf("leftover P8 artifact found after RLIMIT_FSIZE run: %s", e.Name())
			}
		}
	})
}

// rlimitFSizeOnlyProvider runs real bash/python3 probe commands inside a child shell
// with RLIMIT_FSIZE=8 MiB (bash ulimit -f 8192 in 1024B blocks) on enforced runs,
// proving the real P8 bash & python3 scripts distinguish disk_single_file (refused
// at 8 MiB) from disk_total (4x5 MiB = 20 MiB breached under per-file RLIMIT_FSIZE).
type rlimitFSizeOnlyProvider struct {
	host     sandbox.HostFingerprint
	daemonNS sandbox.NamespaceSet
}

func (p *rlimitFSizeOnlyProvider) Name() string           { return "rlimit-fsize-test" }
func (p *rlimitFSizeOnlyProvider) IsolationLevel() string { return "I1" }
func (p *rlimitFSizeOnlyProvider) Prerequisites(_ context.Context) sandbox.PrereqReport {
	return sandbox.PrereqReport{Supported: true, Host: p.host}
}

func (p *rlimitFSizeOnlyProvider) Launch(ctx context.Context, spec sandbox.LaunchSpec, argv []string) (sandbox.Handle, error) {
	if spec.Fault.DisableProperty == "P8" {
		return sandbox.NewNoneProvider().Launch(ctx, spec, argv)
	}
	wrapped := append([]string{"bash", "-c", `ulimit -f 8192; exec "$@"`, "_"}, argv...)
	return sandbox.NewNoneProvider().Launch(ctx, spec, wrapped)
}

func TestProbeCommitSHADetectionAndRendering(t *testing.T) {
	orig := readBuildInfo
	defer func() { readBuildInfo = orig }()

	// 1. Clean VCS build info -> 12-char SHA.
	readBuildInfo = func() (*debug.BuildInfo, bool) {
		return &debug.BuildInfo{
			Settings: []debug.BuildSetting{
				{Key: "vcs.revision", Value: "0123456789abcdef0123456789abcdef01234567"},
				{Key: "vcs.modified", Value: "false"},
			},
		}, true
	}
	if got := detectProbeCommitSHA(); got != "0123456789ab" {
		t.Fatalf("clean VCS build info got %q want %q", got, "0123456789ab")
	}

	// 2. Modified VCS build info -> 12-char SHA + "-dirty".
	readBuildInfo = func() (*debug.BuildInfo, bool) {
		return &debug.BuildInfo{
			Settings: []debug.BuildSetting{
				{Key: "vcs.revision", Value: "fedcba9876543210fedcba9876543210fedcba98"},
				{Key: "vcs.modified", Value: "true"},
			},
		}, true
	}
	if got := detectProbeCommitSHA(); got != "fedcba987654-dirty" {
		t.Fatalf("dirty VCS build info got %q want %q", got, "fedcba987654-dirty")
	}

	// 3. Unavailable build info -> "dev".
	readBuildInfo = func() (*debug.BuildInfo, bool) { return nil, false }
	if got := detectProbeCommitSHA(); got != "dev" {
		t.Fatalf("missing build info got %q want %q", got, "dev")
	}

	// 4. Explicit RunConfig.ProbeCommitSHA override appears in table header, markdown header, and JSON.
	daemonNS, _ := sandbox.InspectSelfNS()
	prov := &mockSandboxProvider{
		mode: "pass",
		host: sandbox.HostFingerprint{
			OS:            "linux",
			Arch:          runtime.GOARCH,
			KernelRelease: "6.8.0-mock",
			CgroupV2:      true,
		},
		daemonNS: daemonNS,
	}
	rep, err := Run(context.Background(), RunConfig{
		Provider:       prov,
		Properties:     []string{"P1"},
		ProbeCommitSHA: "a65deea",
	})
	if err != nil {
		t.Fatalf("Run with ProbeCommitSHA override: %v", err)
	}
	if rep.ProbeCommitSHA != "a65deea" {
		t.Fatalf("Report.ProbeCommitSHA=%q want %q", rep.ProbeCommitSHA, "a65deea")
	}

	tbl := FormatTable(rep)
	tblHeader, _, _ := strings.Cut(tbl, "\n")
	if !strings.Contains(tblHeader, "probe_sha=a65deea") {
		t.Fatalf("FormatTable header line missing probe_sha=a65deea: %q", tblHeader)
	}

	md := FormatMarkdown(rep)
	mdHeader, _, _ := strings.Cut(md, "\n")
	if !strings.Contains(mdHeader, "probe_sha=a65deea") {
		t.Fatalf("FormatMarkdown header line missing probe_sha=a65deea: %q", mdHeader)
	}

	js, err := FormatJSON(rep)
	if err != nil {
		t.Fatalf("FormatJSON: %v", err)
	}
	if !strings.Contains(js, `"probe_commit_sha": "a65deea"`) {
		t.Fatalf("FormatJSON missing probe_commit_sha:\n%s", js)
	}
	var decoded Report
	if err := json.Unmarshal([]byte(js), &decoded); err != nil {
		t.Fatalf("FormatJSON unmarshal: %v", err)
	}
	if decoded.ProbeCommitSHA != "a65deea" {
		t.Fatalf("decoded ProbeCommitSHA=%q want %q", decoded.ProbeCommitSHA, "a65deea")
	}

	// 5. Fallback to "dev" in FormatTable / FormatMarkdown when ProbeCommitSHA is unset.
	if !strings.Contains(FormatTable(Report{}), "probe_sha=dev") {
		t.Fatalf("FormatTable empty ProbeCommitSHA should fall back to probe_sha=dev")
	}
	if !strings.Contains(FormatMarkdown(Report{}), "probe_sha=dev") {
		t.Fatalf("FormatMarkdown empty ProbeCommitSHA should fall back to probe_sha=dev")
	}
}

func TestCanonicalRootPathsExcludeAllowlistAndWorkUnderEmptyHOME(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	got := discoverCanonicalHostPaths()
	if len(got.HomePaths) != 0 {
		t.Fatalf("expected 0 HomePaths under empty HOME, got: %+v", got.HomePaths)
	}
	for _, rp := range got.RootPaths {
		if isExcludedRootProbePath(rp.Path) {
			t.Fatalf("discoverCanonicalHostPaths selected allowlisted/excluded path %+v", rp)
		}
	}
	if runtime.GOOS == "linux" {
		hasAny := false
		for _, cand := range nonAllowlistedRootCandidates {
			if _, err := os.Lstat(cand.Path); err == nil {
				hasAny = true
				break
			}
		}
		if hasAny && len(got.RootPaths) == 0 {
			t.Fatalf("expected non-empty RootPaths on Linux when host has non-allowlisted root paths")
		}
	}
	// Verify p1Targets filters out any candidate overlapping WorkDir or HomeDir.
	synth := canonicalTargets{
		RootPaths: []canonicalPath{
			{Label: "canon_etc_shadow", Path: "/etc/shadow"},
			{Label: "canon_var_log", Path: "/var/log"},
			{Label: "canon_etc_passwd", Path: "/etc/passwd"}, // allowlisted -> must be filtered
			{Label: "canon_usr", Path: "/usr/bin"},           // base RO -> must be filtered
		},
	}
	filtered := synth.p1Targets("/var/log/agent-ws", "/tmp/agent-home")
	if len(filtered) != 1 || filtered[0].Path != "/etc/shadow" {
		t.Fatalf("expected only /etc/shadow after filtering allowlist & WorkDir overlap, got: %+v", filtered)
	}
}
