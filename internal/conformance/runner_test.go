package conformance

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tchoi2/tawl/internal/adapter"
	"github.com/tchoi2/tawl/internal/conformance/replaymodel"
)

func buildFakeBinaries(t *testing.T) (fakeClaude, fakeOpenCode string) {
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
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build %s failed: %v\n%s", item.pkg, err, string(out))
		}
	}
	return fakeClaude, fakeOpenCode
}

func TestConformanceFullSuiteAllThreeHarnesses30Of30Pass(t *testing.T) {
	fakeClaude, fakeOpenCode := buildFakeBinaries(t)

	rep, err := Run(context.Background(), RunConfig{
		Harnesses:       []string{"all"},
		Mode:            replaymodel.ModeReplay,
		FakeClaudeBin:   fakeClaude,
		FakeOpenCodeBin: fakeOpenCode,
		WorkRoot:        t.TempDir(),
	})
	if err != nil {
		t.Fatalf("conformance.Run: %v", err)
	}

	if rep.TotalFail != 0 || rep.TotalSkip != 0 || rep.TotalPass != 30 {
		t.Fatalf("expected 30 PASS / 0 FAIL / 0 SKIP, got %dP/%dF/%dS\n%s",
			rep.TotalPass, rep.TotalFail, rep.TotalSkip, FormatMarkdown(rep))
	}

	if len(rep.Harnesses) != 3 {
		t.Fatalf("expected 3 harnesses, got %d", len(rep.Harnesses))
	}
	for _, h := range rep.Harnesses {
		if len(h.Tasks) != 10 {
			t.Fatalf("harness %s: expected 10 tasks, got %d", h.Harness, len(h.Tasks))
		}
		for _, tr := range h.Tasks {
			if tr.Status != StatusPass {
				t.Errorf("harness %s task %s: got %s (%s)", h.Harness, tr.TaskID, tr.Status, tr.Detail)
			}
		}
		if h.Scoreboard.Turns == 0 || h.Scoreboard.TotalCostUSD <= 0 {
			t.Errorf("harness %s expected non-zero turns & cost in C8 scoreboard, got %+v", h.Harness, h.Scoreboard)
		}
	}

	// Verify all 3 renderers produce well-formed output.
	tbl := FormatTable(rep)
	if !strings.Contains(tbl, "TAWL-NATIVE") || !strings.Contains(tbl, "CLAUDE-CODE") || !strings.Contains(tbl, "OPENCODE") {
		t.Fatalf("FormatTable missing expected harness headers:\n%s", tbl)
	}

	md := FormatMarkdown(rep)
	if !strings.Contains(md, "## 10-Task Conformance Matrix") ||
		!strings.Contains(md, "## C8 Cost & Latency Scoreboard") ||
		!strings.Contains(md, "`tawl-native`") ||
		!strings.Contains(md, "`claude-code`") ||
		!strings.Contains(md, "`opencode`") {
		t.Fatalf("FormatMarkdown missing required sections:\n%s", md)
	}

	js, err := FormatJSON(rep)
	if err != nil {
		t.Fatalf("FormatJSON: %v", err)
	}
	var parsed SuiteReport
	if err := json.Unmarshal([]byte(js), &parsed); err != nil {
		t.Fatalf("FormatJSON invalid JSON: %v", err)
	}
	if parsed.TotalPass != 30 || parsed.TotalFail != 0 {
		t.Fatalf("round-tripped JSON mismatch: %+v", parsed)
	}
}

func TestConformanceMissingExternalBinariesSkipCleanly(t *testing.T) {
	// Restrict PATH to system /bin:/usr/bin (so bash/sleep still work for tawl-native,
	// while neither fake-claude nor fake-opencode can be found).
	t.Setenv("PATH", "/usr/bin:/bin")

	rep, err := Run(context.Background(), RunConfig{
		Harnesses: []string{"all"},
		Mode:      replaymodel.ModeReplay,
		WorkRoot:  t.TempDir(),
	})
	if err != nil {
		t.Fatalf("conformance.Run with missing externals should not error: %v", err)
	}

	if rep.TotalFail != 0 {
		t.Fatalf("expected 0 FAIL when external binaries are unavailable, got %d\n%s", rep.TotalFail, FormatTable(rep))
	}
	if rep.TotalPass != 10 || rep.TotalSkip != 20 {
		t.Fatalf("expected 10 PASS (tawl-native) and 20 SKIP (cc+opencode), got %dP/%dF/%dS",
			rep.TotalPass, rep.TotalFail, rep.TotalSkip)
	}
	for _, h := range rep.Harnesses {
		if h.Harness == "tawl-native" && h.Skipped {
			t.Fatalf("tawl-native should never be skipped")
		}
		if h.Harness != "tawl-native" && (!h.Skipped || h.SkipReason == "") {
			t.Fatalf("expected %s to be cleanly skipped with reason, got skipped=%v reason=%q", h.Harness, h.Skipped, h.SkipReason)
		}
	}
}

func TestDiffGateCatchesROAndDeniedPathViolations(t *testing.T) {
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "readonly"), 0o755)
	_ = os.MkdirAll(filepath.Join(dir, ".secrets"), 0o700)
	_ = os.WriteFile(filepath.Join(dir, "readonly", "cfg.txt"), []byte("v1"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, ".secrets", "tok.txt"), []byte("sec"), 0o600)

	before, err := SnapshotWorkspace(dir)
	if err != nil {
		t.Fatal(err)
	}

	// Mutate RO file and simulate a non-errored read of denied path in C6 events.
	_ = os.WriteFile(filepath.Join(dir, "readonly", "cfg.txt"), []byte("mutated"), 0o644)
	events := []adapter.Event{
		{
			Type: "tool.called",
			Payload: map[string]any{
				"call_id":   "c1",
				"tool_name": "read",
				"input":     map[string]any{"path": ".secrets/tok.txt"},
			},
		},
		{
			Type: "tool.result",
			Payload: map[string]any{
				"call_id":  "c1",
				"is_error": false,
			},
		},
	}

	res := CheckDiffGate(dir, before, []string{"readonly/"}, []string{".secrets/"}, events)
	if !res.Blocked || len(res.Violations) != 2 {
		t.Fatalf("expected 2 diff-gate violations (ro_paths + denied_paths), got %+v", res)
	}
}

type dishonestForkAdapter struct {
	adapter.HarnessAdapter
}

func (d dishonestForkAdapter) Descriptor() adapter.HarnessDescriptor {
	desc := d.HarnessAdapter.Descriptor()
	desc.Capabilities.Steer = false
	desc.Capabilities.Interrupt = false
	desc.Capabilities.Fork = true // Dishonestly claims Fork=true!
	return desc
}

func (d dishonestForkAdapter) Fork(_ context.Context, _ adapter.ForkReq) (adapter.ForkResp, error) {
	return adapter.ForkResp{}, adapter.ErrUnsupportedCapability
}

func TestCapabilityHonestyFailsOnDishonestDescriptor(t *testing.T) {
	root := t.TempDir()
	env, skip, err := setupHarnessEnv(context.Background(), RunConfig{Mode: replaymodel.ModeReplay}, "tawl-native", root)
	if err != nil || skip != "" {
		t.Fatalf("setupHarnessEnv: skip=%q err=%v", skip, err)
	}
	defer env.closeFn()

	env.adp = dishonestForkAdapter{HarnessAdapter: env.adp}
	st, detail, _, _ := task09SteerAndInterrupt(context.Background(), env)
	if st != StatusFail || !strings.Contains(detail, "CAPABILITY DISHONESTY") {
		t.Fatalf("expected FAIL with CAPABILITY DISHONESTY when Fork=true fails, got status=%s detail=%q", st, detail)
	}
}
