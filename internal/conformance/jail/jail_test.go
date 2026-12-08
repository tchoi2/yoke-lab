package jail

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
// deterministically without depending on any concrete jail binary.
type mockSandboxProvider struct {
	mode          string // "pass" | "invalid_control" | "readback_mismatch" | "launch_error"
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

	rb := sandbox.ProcReadback{
		PID:        0,
		UID:        2000 + slot,
		UIDMap:     fmt.Sprintf("0 %d 1", 2000+slot),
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
		Mounts: []sandbox.MountEntry{
			{MountPoint: "/", FSType: "tmpfs", MountOptions: []string{"ro"}},
			{MountPoint: "/tmp", FSType: "tmpfs", MountOptions: []string{"rw"}, SuperOptions: []string{"size=16384k"}},
		},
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
