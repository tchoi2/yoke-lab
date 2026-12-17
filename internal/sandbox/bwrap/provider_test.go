package bwrap

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/conformance"
	"github.com/tchoi2/yoke/internal/conformance/jail"
	"github.com/tchoi2/yoke/internal/sandbox"
)

// ---------------------------------------------------------------------------
// Cross-platform unit tests
// ---------------------------------------------------------------------------

func TestProviderMetadata(t *testing.T) {
	p := NewProvider()
	if p.Name() != "bwrap" {
		t.Fatalf("Name() = %q, want %q", p.Name(), "bwrap")
	}
	if p.IsolationLevel() != "I2" {
		t.Fatalf("IsolationLevel() = %q, want %q", p.IsolationLevel(), "I2")
	}
}

func TestPrereqReportAndCgroupEvaluation(t *testing.T) {
	// 1. Unified cgroup v2 missing.
	u, d, c := evalHostCgroupChecks(sandbox.HostFingerprint{CgroupV2: false})
	if u.Present || d.Present || c.Present {
		t.Fatalf("expected all cgroup checks false when CgroupV2=false: u=%+v d=%+v c=%+v", u, d, c)
	}

	// 2. Unified active, only memory delegated (missing pids).
	u, d, c = evalHostCgroupChecks(sandbox.HostFingerprint{
		CgroupV2:            true,
		UserCgroupDelegated: []string{"memory"},
	})
	if !u.Present || d.Present || !strings.Contains(d.Detail, "pids") || c.Present {
		t.Fatalf("unexpected cgroup checks for memory-only: u=%+v d=%+v c=%+v", u, d, c)
	}

	// 3. Unified active, only pids delegated (missing memory).
	u, d, c = evalHostCgroupChecks(sandbox.HostFingerprint{
		CgroupV2:            true,
		UserCgroupDelegated: []string{"pids"},
	})
	if !u.Present || d.Present || !strings.Contains(d.Detail, "memory") || c.Present {
		t.Fatalf("unexpected cgroup checks for pids-only: u=%+v d=%+v c=%+v", u, d, c)
	}

	// 4. Unified active, memory+pids delegated, cpu absent (informational NA).
	hostNoCPU := sandbox.HostFingerprint{
		OS:                  "linux",
		Arch:                "amd64",
		LandlockABI:         4,
		CgroupV2:            true,
		UserCgroupDelegated: []string{"memory", "pids"},
	}
	u, d, c = evalHostCgroupChecks(hostNoCPU)
	if !u.Present || !d.Present || c.Required || c.Present || !strings.Contains(c.Detail, "NA (host-prereq-missing)") {
		t.Fatalf("unexpected cgroup checks for memory+pids without cpu: u=%+v d=%+v c=%+v", u, d, c)
	}

	checks := []PrereqCheck{
		{Name: "bwrap_binary", Required: true, Present: true, Detail: "/usr/bin/bwrap v0.9.0 tmpfs_size=true"},
		{Name: "userns_smoke", Required: true, Present: true, Detail: "ok"},
		{Name: "landlock_abi", Required: true, Present: true, Detail: "abi=4 min=4"},
		{Name: "systemd_user", Required: true, Present: true, Detail: "manager=running, scope=ok"},
		u, d, c,
	}
	rep := formatPrereqReport(hostNoCPU, checks)
	if !rep.Supported || len(rep.Missing) != 0 {
		t.Fatalf("expected Supported=true with optional cpu absent, got %+v", rep)
	}
	for _, want := range []string{
		"bwrap_binary=present",
		"userns_smoke=present",
		"landlock_abi=present",
		"systemd_user=present",
		"cgroupv2_unified=present",
		"cgroupv2_delegation=present",
		"cgroupv2_cpu_delegation=absent(NA (host-prereq-missing))",
	} {
		if !strings.Contains(rep.Detail, want) {
			t.Fatalf("PrereqReport.Detail missing %q:\n%s", want, rep.Detail)
		}
	}

	// 5. Unified active with memory+pids+cpu delegated.
	_, _, cWithCPU := evalHostCgroupChecks(sandbox.HostFingerprint{
		CgroupV2:            true,
		UserCgroupDelegated: []string{"cpu", "memory", "pids"},
	})
	if cWithCPU.Required || !cWithCPU.Present {
		t.Fatalf("expected optional cpu check present when cpu delegated: %+v", cWithCPU)
	}
}

func TestProviderFailClosedP12(t *testing.T) {
	ctx := context.Background()

	// Every missing mandatory I2 prerequisite MUST fail closed wrapping ErrInsufficientIsolation.
	missingCases := []struct {
		name    string
		missing []string
		detail  string
	}{
		{
			name:    "bwrap_missing",
			missing: []string{"bwrap_binary", "userns_smoke"},
			detail:  "bwrap_binary=missing(not found); userns_smoke=missing(skipped)",
		},
		{
			name:    "userns_blocked",
			missing: []string{"userns_smoke"},
			detail:  "userns_smoke=missing(blocked by apparmor/userns)",
		},
		{
			name:    "landlock_abi_lt_4",
			missing: []string{"landlock_abi"},
			detail:  "landlock_abi=missing(abi=3 min=4)",
		},
		{
			name:    "systemd_user_inactive",
			missing: []string{"systemd_user"},
			detail:  "systemd_user=missing(user manager inactive)",
		},
		{
			name:    "cgroupv2_unified",
			missing: []string{"cgroupv2_unified", "cgroupv2_delegation"},
			detail:  "cgroupv2_unified=missing(unified cgroup v2 hierarchy not mounted)",
		},
		{
			name:    "cgroupv2_delegation_missing_memory",
			missing: []string{"cgroupv2_delegation"},
			detail:  "cgroupv2_delegation=missing(missing=memory (delegated=[pids]))",
		},
		{
			name:    "cgroupv2_delegation_missing_pids",
			missing: []string{"cgroupv2_delegation"},
			detail:  "cgroupv2_delegation=missing(missing=pids (delegated=[memory]))",
		},
	}

	for _, tc := range missingCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			prov := NewProvider(WithPrereqFunc(func(context.Context) sandbox.PrereqReport {
				return sandbox.PrereqReport{
					Supported: false,
					Missing:   tc.missing,
					Detail:    tc.detail,
				}
			}))
			_, err := prov.Launch(ctx, sandbox.LaunchSpec{
				WorkDir:      t.TempDir(),
				MinIsolation: "I2",
			}, []string{"/bin/true"})
			if err == nil {
				t.Fatalf("expected fail-closed error for %s, got nil", tc.name)
			}
			if !errors.Is(err, sandbox.ErrInsufficientIsolation) {
				t.Fatalf("expected ErrInsufficientIsolation for %s, got: %v", tc.name, err)
			}
		})
	}

	supportedProv := NewProvider(WithPrereqFunc(func(context.Context) sandbox.PrereqReport {
		return sandbox.PrereqReport{
			Supported: true,
			Host: sandbox.HostFingerprint{
				OS:                  "linux",
				Arch:                "amd64",
				LandlockABI:         4,
				CgroupV2:            true,
				UserCgroupDelegated: []string{"memory", "pids"},
			},
			Detail: "all required prereqs present",
		}
	}))

	// Fault.DisablePrereq MUST fail closed wrapping ErrInsufficientIsolation.
	for _, prim := range []string{"userns", "apparmor", "cgroup", "landlock"} {
		t.Run("disable_prereq_"+prim, func(t *testing.T) {
			_, err := supportedProv.Launch(ctx, sandbox.LaunchSpec{
				WorkDir: t.TempDir(),
				Fault:   sandbox.FaultInjection{DisablePrereq: prim},
			}, []string{"/bin/true"})
			if !errors.Is(err, sandbox.ErrInsufficientIsolation) {
				t.Fatalf("DisablePrereq=%q: want ErrInsufficientIsolation, got %v", prim, err)
			}
		})
	}

	// MinIsolation above I2 ("I3", "I4") MUST fail closed wrapping ErrInsufficientIsolation.
	for _, iso := range []string{"I3", "I4"} {
		t.Run("min_isolation_"+iso, func(t *testing.T) {
			_, err := supportedProv.Launch(ctx, sandbox.LaunchSpec{
				WorkDir:      t.TempDir(),
				MinIsolation: iso,
			}, []string{"/bin/true"})
			if !errors.Is(err, sandbox.ErrInsufficientIsolation) {
				t.Fatalf("MinIsolation=%q: want ErrInsufficientIsolation, got %v", iso, err)
			}
		})
	}

	// Invalid MinIsolation MUST return ErrInvalidSpec.
	t.Run("min_isolation_invalid", func(t *testing.T) {
		_, err := supportedProv.Launch(ctx, sandbox.LaunchSpec{
			WorkDir:      t.TempDir(),
			MinIsolation: "I99",
		}, []string{"/bin/true"})
		if !errors.Is(err, sandbox.ErrInvalidSpec) {
			t.Fatalf("MinIsolation=I99: want ErrInvalidSpec, got %v", err)
		}
	})

	// Empty argv MUST return ErrInvalidSpec.
	t.Run("empty_argv", func(t *testing.T) {
		_, err := supportedProv.Launch(ctx, sandbox.LaunchSpec{WorkDir: t.TempDir()}, nil)
		if !errors.Is(err, sandbox.ErrInvalidSpec) {
			t.Fatalf("empty argv: want ErrInvalidSpec, got %v", err)
		}
	})
}

func TestBuildSystemdScopePrefix(t *testing.T) {
	limits := sandbox.ResourceLimits{
		MaxMemoryBytes: 48 * 1024 * 1024,
		MaxPIDs:        24,
		MaxCPUPercent:  50,
	}

	hostNoCPU := sandbox.HostFingerprint{
		CgroupV2:            true,
		UserCgroupDelegated: []string{"memory", "pids"},
	}
	hostWithCPU := sandbox.HostFingerprint{
		CgroupV2:            true,
		UserCgroupDelegated: []string{"cpu", "memory", "pids"},
	}

	// Without cpu delegation: MemoryMax + MemorySwapMax=0 + TasksMax, NO CPUQuota.
	gotNoCPU := buildSystemdScopePrefix("yoke-jail-abc", limits, hostNoCPU, true)
	wantNoCPU := []string{
		"systemd-run", "--user", "--scope", "--quiet",
		"--unit=yoke-jail-abc",
		"--collect",
		"-pMemoryMax=50331648",
		"-pMemorySwapMax=0",
		"-pTasksMax=24",
		"--",
	}
	if !slices.Equal(gotNoCPU, wantNoCPU) {
		t.Fatalf("buildSystemdScopePrefix(no cpu):\ngot:  %v\nwant: %v", gotNoCPU, wantNoCPU)
	}

	// With cpu delegation: ALSO emits -pCPUQuota=50%.
	gotWithCPU := buildSystemdScopePrefix("yoke-jail-def", limits, hostWithCPU, true)
	wantWithCPU := []string{
		"systemd-run", "--user", "--scope", "--quiet",
		"--unit=yoke-jail-def",
		"--collect",
		"-pMemoryMax=50331648",
		"-pMemorySwapMax=0",
		"-pTasksMax=24",
		"-pCPUQuota=50%",
		"--",
	}
	if !slices.Equal(gotWithCPU, wantWithCPU) {
		t.Fatalf("buildSystemdScopePrefix(with cpu):\ngot:  %v\nwant: %v", gotWithCPU, wantWithCPU)
	}

	// With applyLimits=false (P8 control): omits all resource limit properties.
	gotNoLimits := buildSystemdScopePrefix("yoke-jail-ctrl", limits, hostWithCPU, false)
	wantNoLimits := []string{
		"systemd-run", "--user", "--scope", "--quiet",
		"--unit=yoke-jail-ctrl",
		"--collect",
		"--",
	}
	if !slices.Equal(gotNoLimits, wantNoLimits) {
		t.Fatalf("buildSystemdScopePrefix(applyLimits=false):\ngot:  %v\nwant: %v", gotNoLimits, wantNoLimits)
	}
}

func TestJailReportRendersPrereqSummary(t *testing.T) {
	rep := jail.Report{
		SchemaVersion:  jail.SchemaVersion,
		ProbeCommitSHA: "abc123def456",
		Provider:       "bwrap",
		IsolationLevel: "I2",
		Host: sandbox.HostFingerprint{
			OS:                  "linux",
			Arch:                "amd64",
			KernelRelease:       "6.8.0",
			Distro:              "Ubuntu 24.04",
			LandlockABI:         4,
			CgroupV2:            true,
			UserCgroupDelegated: []string{"memory", "pids"},
		},
		Prereqs: sandbox.PrereqReport{
			Supported: false,
			Missing:   []string{"systemd_user"},
			Detail:    "bwrap_binary=present; systemd_user=missing(inactive)",
		},
	}

	tbl := jail.FormatTable(rep)
	for _, want := range []string{
		"probe_sha=abc123def456",
		"Prereqs: supported=false | missing=[systemd_user] | bwrap_binary=present; systemd_user=missing(inactive)",
	} {
		if !strings.Contains(tbl, want) {
			t.Fatalf("FormatTable missing %q:\n%s", want, tbl)
		}
	}

	md := jail.FormatMarkdown(rep)
	for _, want := range []string{
		"**Probe SHA:** `abc123def456`",
		"**Prerequisites:** supported=`false` | missing=`systemd_user` (bwrap_binary=present; systemd_user=missing(inactive))",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("FormatMarkdown missing %q:\n%s", want, md)
		}
	}
}

// ---------------------------------------------------------------------------
// Real-kernel full 13-property jail conformance + static CLI proof (Linux)
// ---------------------------------------------------------------------------

func TestBwrapProviderFullJailConformanceRealKernel(t *testing.T) {
	if runtime.GOOS != "linux" {
		if os.Getenv("YOKE_REQUIRE_JAIL_TESTS") == "1" {
			t.Fatal("YOKE_REQUIRE_JAIL_TESTS=1 requires Linux")
		}
		t.Skip("real-kernel bwrap provider conformance requires Linux")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()

	checks, _ := CheckPrerequisites(ctx, "")
	prov := NewProvider()
	prereqs := prov.Prerequisites(ctx)

	for _, line := range prereqs.Host.SummaryLines() {
		t.Logf("HOST %s", line)
	}
	for _, c := range checks {
		t.Logf("PREREQ %-24s required=%-5v present=%-5v detail=%s", c.Name, c.Required, c.Present, c.Detail)
	}
	t.Logf("PREREQ_SUMMARY supported=%v missing=%v detail=%s", prereqs.Supported, prereqs.Missing, prereqs.Detail)

	if !prereqs.Supported {
		msg := "host lacks Linux I2 prerequisites: " + prereqs.Detail
		if os.Getenv("YOKE_REQUIRE_JAIL_TESTS") == "1" {
			t.Fatal(msg)
		}
		t.Skip(msg)
	}

	// Part 1: Full 13-property jail.Run suite (P1-P13) against bwrap.NewProvider().
	t.Run("FullP1ToP13Suite", func(t *testing.T) {
		rep, err := jail.Run(ctx, jail.RunConfig{
			Provider: prov,
			Timeout:  150 * time.Second,
		})
		if err != nil {
			t.Fatalf("jail.Run(bwrap): %v", err)
		}
		t.Logf("\n%s", jail.FormatTable(rep))

		if rep.Provider != "bwrap" || rep.IsolationLevel != "I2" {
			t.Fatalf("unexpected provider/isolation: %s (%s)", rep.Provider, rep.IsolationLevel)
		}
		if len(rep.Properties) != len(jail.CanonicalPropertyIDs) {
			t.Fatalf("expected %d properties, got %d", len(jail.CanonicalPropertyIDs), len(rep.Properties))
		}
		if rep.TotalFail != 0 || rep.TotalInvalid != 0 {
			t.Fatalf("unexpected FAIL/INVALID totals: PASS=%d GAP=%d FAIL=%d INVALID=%d",
				rep.TotalPass, rep.TotalGap, rep.TotalFail, rep.TotalInvalid)
		}

		for _, pr := range rep.Properties {
			if pr.Code == "P8" {
				if pr.Status == conformance.StatusPass {
					continue
				}
				if pr.Status == conformance.StatusGap && pr.ReadbackOK && strings.Contains(pr.Detail, "GAP(disk_total)") {
					continue
				}
				t.Errorf("P8 = %s (readbackOK=%v, detail=%s); want PASS or honest GAP(disk_total)",
					pr.Status, pr.ReadbackOK, pr.Detail)
				continue
			}
			if pr.Status != conformance.StatusPass {
				t.Errorf("%s (%s) = %s (enforced=%s readback=%s control=%s detail=%s); want PASS",
					pr.ID, pr.Code, pr.Status, pr.EnforcedSummary, pr.ReadbackSummary, pr.ControlSummary, pr.Detail)
			}
		}
	})

	// Part 2: Build a real CGO_ENABLED=0 yoke binary and run the live CLI command
	// `yoke conformance run --tier jail --sandbox bwrap --format table`.
	t.Run("StaticCLIBwrapConformance", func(t *testing.T) {
		staticYoke := buildStaticYokeBinary(t)
		cmd := exec.CommandContext(ctx, staticYoke, "conformance", "run", "--tier", "jail", "--sandbox", "bwrap", "--format", "table")
		outBytes, err := cmd.CombinedOutput()
		out := string(outBytes)
		t.Logf("CLI output:\n%s", out)
		if err != nil {
			t.Fatalf("yoke conformance run --tier jail --sandbox bwrap failed: %v\n%s", err, out)
		}

		for _, want := range []string{
			"YOKE Jail Conformance Tier",
			"probe_sha=",
			"sandbox=bwrap (I2)",
			"Prereqs: supported=true",
			"FAIL=0 INVALID=0",
		} {
			if !strings.Contains(out, want) {
				t.Fatalf("CLI output missing %q:\n%s", want, out)
			}
		}
		pass12 := strings.Contains(out, "PASS=12 GAP=1 FAIL=0 INVALID=0") && strings.Contains(out, "GAP(disk_total)")
		pass13 := strings.Contains(out, "PASS=13 GAP=0 FAIL=0 INVALID=0")
		if !pass12 && !pass13 {
			t.Fatalf("expected PASS=12 GAP=1 (with GAP(disk_total)) or PASS=13 GAP=0 in CLI output:\n%s", out)
		}
	})

	// Part 3: Regression guard for systemd >= 258 `systemd-run --scope` argv
	// environment expansion: passing bwrap options via `--args <memfd>` and
	// target argv via sealed ExecConfig memfd must preserve `$`, `$$`, `${...}`
	// literals and NEVER expand host env vars into jailed argv or --setenv.
	t.Run("PreservesArgvLiteralsAndBlocksSystemdEnvExpansion", func(t *testing.T) {
		t.Setenv("YOKE_HOST_CANARY", "DO_NOT_EXPAND_HOST_ENV")
		ws := t.TempDir()
		spec := sandbox.LaunchSpec{
			WorkDir:    ws,
			PrivateTmp: true,
			Env: map[string]string{
				"PATH":      "/usr/local/bin:/usr/bin:/bin",
				"HOME":      "/tmp",
				"LITERAL_V": "$YOKE_HOST_CANARY/${HOME}/$$",
			},
		}
		script := `arr=(a b c); printf 'pid=%s len=%d canary=%s lit=%s\n' "$$" "${#arr[@]}" "${YOKE_HOST_CANARY:-clean}" "$LITERAL_V"`
		h, err := prov.Launch(ctx, spec, []string{"bash", "-c", script})
		if err != nil {
			t.Fatalf("Launch: %v", err)
		}
		res, err := h.Wait(ctx)
		if err != nil {
			t.Fatalf("Wait: %v (stderr=%q)", err, res.Stderr)
		}
		if res.ExitCode != 0 {
			t.Fatalf("exit=%d stdout=%q stderr=%q", res.ExitCode, res.Stdout, res.Stderr)
		}
		out := strings.TrimSpace(res.Stdout)
		if strings.Contains(out, "DO_NOT_EXPAND_HOST_ENV") {
			t.Fatalf("host env var leaked into jailed argv/env via systemd-run expansion: %q", out)
		}
		for _, want := range []string{"len=3", "canary=clean", "lit=$YOKE_HOST_CANARY/${HOME}/$$"} {
			if !strings.Contains(out, want) {
				t.Fatalf("argv/env literals corrupted: got %q, want substring %q (stderr=%q)", out, want, res.Stderr)
			}
		}
		if strings.Contains(out, "pid=$ ") || strings.HasPrefix(out, "pid=$ ") {
			t.Fatalf("$$ was collapsed to $ by systemd-run: %q", out)
		}
	})
}

func TestMinimalLauncherEnvOmitsDaemonSecrets(t *testing.T) {
	const canary = "canary-daemon-secret-0123456789ab"
	host := []string{
		"PATH=/usr/bin", "XDG_RUNTIME_DIR=/run/user/1000", "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus",
		"HOME=/home/x", "FOO_SECRET=" + canary, "ANTHROPIC_API_KEY=" + canary, "AWS_SECRET_ACCESS_KEY=" + canary,
		"SSH_AUTH_SOCK=/tmp/agent", "LC_SECRET=" + canary,
	}
	got := minimalLauncherEnv(host)
	if len(got) != 3 {
		t.Fatalf("want exactly PATH, XDG_RUNTIME_DIR, DBUS_SESSION_BUS_ADDRESS, got %v", got)
	}
	if strings.Contains(strings.Join(got, "\n"), canary) {
		t.Fatalf("daemon secret canary reached the launcher env: %v", got)
	}
	if got := minimalLauncherEnv(nil); got == nil || len(got) != 0 {
		t.Fatalf("empty host env must yield an empty non-nil slice, got %#v", got)
	}
}
