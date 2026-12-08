package jail

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/tawl/internal/conformance"
	"github.com/tchoi2/tawl/internal/sandbox"
	internalSpec "github.com/tchoi2/tawl/internal/spec"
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

	// Verify P8 cpu.max calibration note when host lacks cpu controller delegation.
	if !rep.Host.HasUserCgroupController("cpu") {
		p8 := rep.Properties[7]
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

	// Verify all three report renderers include HostFingerprint + canonical matrix.
	tbl := FormatTable(rep)
	for _, want := range []string{"Host:", "UserNS:", "Security:", "CgroupV2:", "PROPERTY", "ENFORCED", "READBACK", "CONTROL", "DURATION_MS", "P01_filesystem_view", "P13_verified_not_assumed"} {
		if !strings.Contains(tbl, want) {
			t.Errorf("FormatTable missing %q:\n%s", want, tbl)
		}
	}

	md := FormatMarkdown(rep)
	for _, want := range []string{"## Host Fingerprint", "## Property Matrix (P1–P13)", "## Per-Probe Details", "| Property | Status | Enforced | Readback | Control | Duration (ms) | Detail |"} {
		if !strings.Contains(md, want) {
			t.Errorf("FormatMarkdown missing %q:\n%s", want, md)
		}
	}

	js, err := FormatJSON(rep)
	if err != nil {
		t.Fatalf("FormatJSON: %v", err)
	}
	var decoded Report
	if err := json.Unmarshal([]byte(js), &decoded); err != nil {
		t.Fatalf("FormatJSON round-trip unmarshal: %v", err)
	}
	if decoded.TotalGap != 13 || decoded.Host.KernelRelease == "" {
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

func (h *mockHandle) PID() int                                    { return 0 }
func (h *mockHandle) InspectProc() (sandbox.ProcReadback, error)  { return h.rb, nil }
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
			Stdout:   `{"breached":false,"invalid":true,"checks":{"fork_burst":"invalid(out=empty,fork_err=0)","disk_write":"refused(bytes=0)"}}` + "\n",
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
