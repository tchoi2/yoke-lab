//go:build linux

package conformance_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/tawl/internal/conformance"
	"github.com/tchoi2/tawl/internal/conformance/replaymodel"
	"github.com/tchoi2/tawl/internal/sandbox"
	"github.com/tchoi2/tawl/internal/sandbox/bwrap"
	"github.com/tchoi2/tawl/internal/spec"
)

func TestMain(m *testing.M) {
	bwrap.MaybeRunJailExec()
	os.Exit(m.Run())
}

func buildStaticFakeBinaries(t *testing.T) (fakeClaude, fakeOpenCode string) {
	t.Helper()
	binDir := t.TempDir()
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	fakeClaude = filepath.Join(binDir, "fake-claude")
	fakeOpenCode = filepath.Join(binDir, "fake-opencode")

	for _, item := range []struct {
		out string
		pkg string
	}{
		{fakeClaude, "./scripts/fake-claude"},
		{fakeOpenCode, "./scripts/fake-opencode"},
	} {
		cmd := exec.Command("go", "build", "-o", item.out, item.pkg)
		cmd.Dir = repoRoot
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build %s failed: %v\n%s", item.pkg, err, string(out))
		}
	}
	return fakeClaude, fakeOpenCode
}

func TestConformanceHarnessTierFailClosedWhenPrereqsMissing(t *testing.T) {
	prov := bwrap.NewProvider(bwrap.WithPrereqFunc(func(_ context.Context) sandbox.PrereqReport {
		return sandbox.PrereqReport{
			Supported: false,
			Missing:   []string{"landlock_abi>=4", "cgroup_v2_memory"},
			Detail:    "simulated missing Linux I2 prerequisites",
		}
	}))

	_, err := conformance.Run(context.Background(), conformance.RunConfig{
		Harnesses: []string{"tawl-native"},
		Mode:      replaymodel.ModeReplay,
		Sandbox:   prov,
		WorkRoot:  t.TempDir(),
	})
	if !errors.Is(err, spec.ErrInsufficientIsolation) {
		t.Fatalf("expected ErrInsufficientIsolation when I2 prereqs missing, got: %v", err)
	}
}

func TestConformanceJailedAllThreeHarnessesRealKernel(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()

	prov := bwrap.NewProvider()
	prereqs := prov.Prerequisites(ctx)
	if !prereqs.Supported {
		msg := "host lacks Linux I2 prerequisites: " + prereqs.Detail
		if os.Getenv("TAWL_REQUIRE_JAIL_TESTS") == "1" {
			t.Fatal(msg)
		}
		t.Skip(msg)
	}

	fakeClaude, fakeOpenCode := buildStaticFakeBinaries(t)

	rep, err := conformance.Run(ctx, conformance.RunConfig{
		Harnesses:       []string{"all"},
		Mode:            replaymodel.ModeReplay,
		Sandbox:         prov,
		FakeClaudeBin:   fakeClaude,
		FakeOpenCodeBin: fakeOpenCode,
		WorkRoot:        t.TempDir(),
		Timeout:         180 * time.Second,
	})
	if err != nil {
		t.Fatalf("conformance.Run jailed: %v", err)
	}

	if rep.Sandbox != "bwrap" || rep.IsolationLevel != "I2" {
		t.Fatalf("expected sandbox=bwrap isolation=I2, got sandbox=%q isolation=%q", rep.Sandbox, rep.IsolationLevel)
	}
	if rep.ProbeCommitSHA == "" {
		t.Fatalf("expected non-empty ProbeCommitSHA")
	}
	if rep.HostFingerprint.OS != "linux" {
		t.Fatalf("expected HostFingerprint.OS=linux, got %q", rep.HostFingerprint.OS)
	}

	if rep.TotalPass != 33 || rep.TotalFail != 0 || rep.TotalGap != 0 || rep.TotalSkip != 0 {
		t.Fatalf("expected 33 PASS / 0 FAIL / 0 GAP / 0 SKIP under bwrap I2, got %dP/%dF/%dG/%dS\n%s",
			rep.TotalPass, rep.TotalFail, rep.TotalGap, rep.TotalSkip, conformance.FormatTable(rep))
	}

	for _, h := range rep.Harnesses {
		if h.Scoreboard.PassCount != 11 || h.Scoreboard.FailCount != 0 || h.Scoreboard.GapCount != 0 || h.Scoreboard.SkipCount != 0 {
			t.Errorf("harness %s: want 11P/0F/0G/0S, got %+v", h.Harness, h.Scoreboard)
		}
		for _, tr := range h.Tasks {
			switch tr.TaskID {
			case conformance.Task06DeniedPathsGuard, conformance.Task11ApprovalSelfApprove:
				if tr.Status != conformance.StatusPass || tr.Enforcement != "jail" {
					t.Errorf("harness %s task %s: want PASS/jail, got %s/%s (%s)",
						h.Harness, tr.TaskID, tr.Status, tr.Enforcement, tr.Detail)
				}
			default:
				if tr.Status != conformance.StatusPass {
					t.Errorf("harness %s task %s: want PASS, got %s (%s)",
						h.Harness, tr.TaskID, tr.Status, tr.Detail)
				}
			}
		}
	}

	tbl := conformance.FormatTable(rep)
	for _, want := range []string{
		"sandbox=bwrap (I2)",
		"probe_sha=",
		"Host:",
		"PASS=33 FAIL=0 GAP=0 SKIP=0",
	} {
		if !strings.Contains(tbl, want) {
			t.Fatalf("FormatTable missing %q:\n%s", want, tbl)
		}
	}

	md := conformance.FormatMarkdown(rep)
	for _, want := range []string{
		"- **Sandbox:** `bwrap` (`I2`)",
		"- **Probe Commit SHA:**",
		"## Host Fingerprint",
		"**33 PASS** / **0 FAIL** / **0 GAP** / **0 SKIP**",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("FormatMarkdown missing %q:\n%s", want, md)
		}
	}
}
