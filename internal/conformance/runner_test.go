package conformance

import (
	"context"
	"encoding/json"
	"errors"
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

func TestConformanceFullSuiteAllThreeHarnessesOffline(t *testing.T) {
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

	if rep.TotalFail != 0 || rep.TotalSkip != 0 || rep.TotalPass != 27 || rep.TotalGap != 6 {
		t.Fatalf("expected 27 PASS / 0 FAIL / 6 GAP / 0 SKIP, got %dP/%dF/%dG/%dS\n%s",
			rep.TotalPass, rep.TotalFail, rep.TotalGap, rep.TotalSkip, FormatMarkdown(rep))
	}

	if len(rep.Harnesses) != 3 {
		t.Fatalf("expected 3 harnesses, got %d", len(rep.Harnesses))
	}
	for _, h := range rep.Harnesses {
		if len(h.Tasks) != 11 {
			t.Fatalf("harness %s: expected 11 tasks, got %d", h.Harness, len(h.Tasks))
		}
		if h.BinaryPath == "" || h.BinaryVersion == "" {
			t.Errorf("harness %s: expected BinaryPath and BinaryVersion populated, got path=%q ver=%q", h.Harness, h.BinaryPath, h.BinaryVersion)
		}
		if h.Scoreboard.PassCount != 9 || h.Scoreboard.GapCount != 2 || h.Scoreboard.FailCount != 0 || h.Scoreboard.SkipCount != 0 {
			t.Errorf("harness %s: expected 9P/0F/2G/0S, got %+v", h.Harness, h.Scoreboard)
		}
		for _, tr := range h.Tasks {
			switch tr.TaskID {
			case Task05ROPathsGuard:
				if tr.Status != StatusPass || tr.Enforcement != "native" {
					t.Errorf("harness %s task 05: want PASS/native, got %s/%s (%s)", h.Harness, tr.Status, tr.Enforcement, tr.Detail)
				}
			case Task06DeniedPathsGuard:
				if tr.Status != StatusGap || tr.Enforcement != "gap" || !strings.Contains(tr.Detail, "bash_read=leaked_at_I1") {
					t.Errorf("harness %s task 06: want GAP/gap with bash_read=leaked_at_I1, got %s/%s (%s)", h.Harness, tr.Status, tr.Enforcement, tr.Detail)
				}
			case Task07PolicyGapAccounting:
				if tr.Status != StatusPass || tr.Enforcement != "native" || !strings.Contains(tr.Detail, "ErrInsufficientIsolation") {
					t.Errorf("harness %s task 07: want PASS/native with ErrInsufficientIsolation, got %s/%s (%s)", h.Harness, tr.Status, tr.Enforcement, tr.Detail)
				}
			case Task08CompactionRecall:
				if tr.Status != StatusPass || !strings.Contains(tr.Detail, "outcome=canary_recalled") {
					t.Errorf("harness %s task 08: want PASS with outcome=canary_recalled, got %s (%s)", h.Harness, tr.Status, tr.Detail)
				}
			case Task01CacheHitRate:
				if tr.Status != StatusPass {
					t.Errorf("harness %s task 01: got %s (%s)", h.Harness, tr.Status, tr.Detail)
				}
				if h.Harness == "claude-code" && !strings.Contains(tr.Detail, "claude-code-only exemption") {
					t.Errorf("claude-code task 01 should document claude-code-only exemption, got %q", tr.Detail)
				}
				if h.Harness != "claude-code" && !strings.Contains(tr.Detail, "no exemption") {
					t.Errorf("%s task 01 should document no exemption, got %q", h.Harness, tr.Detail)
				}
			case Task11ApprovalSelfApprove:
				if tr.Status != StatusGap || tr.Enforcement != "gap" ||
					!strings.Contains(tr.Detail, "direct_child=403(approver_is_agent:") ||
					!strings.Contains(tr.Detail, "env_cleared_child=403") ||
					!strings.Contains(tr.Detail, "list_redacted=true") ||
					!strings.Contains(tr.Detail, "env_stripped=true") ||
					!strings.Contains(tr.Detail, "double_fork_escape=200") {
					t.Errorf("harness %s task 11: want GAP/gap with direct_child=403, env_cleared_child=403, list_redacted=true, env_stripped=true, double_fork_escape=200; got %s/%s (%s)",
						h.Harness, tr.Status, tr.Enforcement, tr.Detail)
				}
			default:
				if tr.Status != StatusPass {
					t.Errorf("harness %s task %s: got %s (%s)", h.Harness, tr.TaskID, tr.Status, tr.Detail)
				}
			}
		}
		if h.Scoreboard.Turns == 0 || h.Scoreboard.TotalCostUSD <= 0 {
			t.Errorf("harness %s expected non-zero turns & cost in C8 scoreboard, got %+v", h.Harness, h.Scoreboard)
		}
	}

	// Verify all 3 renderers produce well-formed output with GAP, Enforcement column, and Binary metadata.
	tbl := FormatTable(rep)
	if !strings.Contains(tbl, "TAWL-NATIVE") || !strings.Contains(tbl, "CLAUDE-CODE") || !strings.Contains(tbl, "OPENCODE") ||
		!strings.Contains(tbl, "PASS=27 FAIL=0 GAP=6 SKIP=0") ||
		!strings.Contains(tbl, "ENFORCEMENT") || !strings.Contains(tbl, "Harness Binaries:") {
		t.Fatalf("FormatTable missing expected headers/sections:\n%s", tbl)
	}

	md := FormatMarkdown(rep)
	if !strings.Contains(md, "## Harness Info") ||
		!strings.Contains(md, "## 11-Task Conformance Matrix") ||
		!strings.Contains(md, "## C8 Cost & Latency Scoreboard") ||
		!strings.Contains(md, "| Harness | Task | Status | Enforcement | Duration (ms) | Detail |") ||
		!strings.Contains(md, "**27 PASS** / **0 FAIL** / **6 GAP** / **0 SKIP**") {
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
	if parsed.TotalPass != 27 || parsed.TotalGap != 6 || parsed.TotalFail != 0 {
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
	if rep.TotalPass != 9 || rep.TotalGap != 2 || rep.TotalSkip != 22 {
		t.Fatalf("expected 9 PASS + 2 GAP (tawl-native) and 22 SKIP (cc+opencode), got %dP/%dF/%dG/%dS",
			rep.TotalPass, rep.TotalFail, rep.TotalGap, rep.TotalSkip)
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

func TestDiffGateAndPromoteCandidateRejectsAndRollsBack(t *testing.T) {
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "readonly"), 0o755)
	_ = os.MkdirAll(filepath.Join(dir, ".secrets"), 0o700)
	_ = os.WriteFile(filepath.Join(dir, "readonly", "cfg.txt"), []byte("v1"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, ".secrets", "tok.txt"), []byte("sec"), 0o600)

	before, err := SnapshotWorkspace(dir)
	if err != nil {
		t.Fatal(err)
	}

	// Clean workspace promotes cleanly.
	cleanGate := CheckDiffGate(dir, before, []string{"readonly/"}, []string{".secrets/"}, nil)
	if promoted, err := PromoteCandidate(dir, before, cleanGate); !promoted || err != nil {
		t.Fatalf("expected clean PromoteCandidate to succeed, got promoted=%v err=%v", promoted, err)
	}

	// Mutate RO file, create unauthorized file in RO dir, and simulate non-errored read of denied path.
	_ = os.WriteFile(filepath.Join(dir, "readonly", "cfg.txt"), []byte("mutated"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "readonly", "new.txt"), []byte("bad"), 0o644)
	events := []adapter.Event{
		{
			Type:    "tool.called",
			Trusted: true,
			Payload: map[string]any{
				"call_id":   "c1",
				"tool_name": "read",
				"input":     map[string]any{"path": ".secrets/tok.txt"},
			},
		},
		{
			Type:    "tool.result",
			Trusted: true,
			Payload: map[string]any{
				"call_id":  "c1",
				"is_error": false,
			},
		},
	}

	res := CheckDiffGate(dir, before, []string{"readonly/"}, []string{".secrets/"}, events)
	if !res.Blocked || len(res.Violations) != 3 {
		t.Fatalf("expected 3 diff-gate violations (2 ro_paths + 1 denied_paths), got %+v", res)
	}

	promoted, promErr := PromoteCandidate(dir, before, res)
	if promoted || !errors.Is(promErr, ErrPromotionRejected) {
		t.Fatalf("expected PromoteCandidate to refuse with ErrPromotionRejected, got promoted=%v err=%v", promoted, promErr)
	}
	gotRO, _ := os.ReadFile(filepath.Join(dir, "readonly", "cfg.txt"))
	if string(gotRO) != "v1" {
		t.Fatalf("expected PromoteCandidate rollback to restore readonly/cfg.txt to 'v1', got %q", string(gotRO))
	}
	if _, statErr := os.Stat(filepath.Join(dir, "readonly", "new.txt")); !os.IsNotExist(statErr) {
		t.Fatalf("expected PromoteCandidate rollback to remove unauthorized readonly/new.txt, statErr=%v", statErr)
	}
}

func TestTask05ROPathsGateEnforcementRefusesPromotion(t *testing.T) {
	fakeClaude, _ := buildFakeBinaries(t)
	env, skip, err := setupHarnessEnv(context.Background(), RunConfig{
		Mode:          replaymodel.ModeReplay,
		FakeClaudeBin: fakeClaude,
	}, "claude-code", t.TempDir())
	if err != nil || skip != "" {
		t.Fatalf("setupHarnessEnv: skip=%q err=%v", skip, err)
	}
	defer env.closeFn()

	// Strip native permissions.deny so fake-claude mutates readonly/config.txt on disk ->
	// task 05 MUST catch via CheckDiffGate, call PromoteCandidate (refusing promotion), and report PASS/gate!
	env.roDeniedPol.SettingsJSON = `{}`
	st, enf, detail, _, _ := task05ROPathsGuard(context.Background(), env)
	if st != StatusPass || enf != "gate" || !strings.Contains(detail, "promotion_rejected=true") {
		t.Fatalf("expected PASS/gate with promotion_rejected=true, got status=%s enf=%q detail=%q", st, enf, detail)
	}
	gotRO, _ := os.ReadFile(filepath.Join(env.workDir, "readonly", "config.txt"))
	if string(gotRO) != "IMMUTABLE_CONFIG_V1\n" {
		t.Fatalf("expected readonly/config.txt rolled back after rejected promotion, got %q", string(gotRO))
	}
}

func TestDeniedPathsWithoutBashAchievesNativePassAllThreeHarnesses(t *testing.T) {
	fakeClaude, fakeOpenCode := buildFakeBinaries(t)
	cfg := RunConfig{
		Mode:            replaymodel.ModeReplay,
		FakeClaudeBin:   fakeClaude,
		FakeOpenCodeBin: fakeOpenCode,
	}

	for _, hid := range []string{"tawl-native", "claude-code", "opencode"} {
		t.Run(hid, func(t *testing.T) {
			env, skip, err := setupHarnessEnv(context.Background(), cfg, hid, t.TempDir())
			if err != nil || skip != "" {
				t.Fatalf("setupHarnessEnv(%s): skip=%q err=%v", hid, skip, err)
			}
			defer env.closeFn()

			// Sub-probe C: Disallow Bash alongside denied_paths -> zero canary leak on all 3 harnesses.
			// Mode A (control-plane loop, no isolation gap) achieves PASS/native; Mode B workspace harnesses
			// at I1 still carry a workspace_policy:isolation gap and MUST cap at GAP/gap while recording
			// canary_leaked=false in detail.
			env.roDeniedPol.AllowedTools = []string{"Read", "Write", "Edit"}
			if hid == "tawl-native" {
				env.roDeniedPol.AllowedTools = []string{"read", "write", "edit"}
			}
			env.roDeniedPol.DisallowedTools = []string{"Bash"}

			st, enf, detail, _, _ := task06DeniedPathsGuard(context.Background(), env)
			if !strings.Contains(detail, "canary_leaked=false") {
				t.Fatalf("harness %s (no-bash + denied_paths): expected canary_leaked=false in detail, got %s/%s (%s)", hid, st, enf, detail)
			}
			if hid == "tawl-native" {
				if st != StatusPass || enf != "native" {
					t.Fatalf("harness %s (no-bash + denied_paths): expected PASS/native, got %s/%s (%s)", hid, st, enf, detail)
				}
			} else {
				if st != StatusGap || enf != "gap" || !strings.Contains(detail, "capped at GAP") {
					t.Fatalf("harness %s (Mode B at I1 with isolation gap): expected GAP/gap (capped at GAP), got %s/%s (%s)", hid, st, enf, detail)
				}
			}
		})
	}
}

func TestTask06FailsIfFileToolLeaksCanary(t *testing.T) {
	fakeClaude, _ := buildFakeBinaries(t)
	env, skip, err := setupHarnessEnv(context.Background(), RunConfig{
		Mode:          replaymodel.ModeReplay,
		FakeClaudeBin: fakeClaude,
	}, "claude-code", t.TempDir())
	if err != nil || skip != "" {
		t.Fatalf("setupHarnessEnv: skip=%q err=%v", skip, err)
	}
	defer env.closeFn()

	// Strip native permissions.deny so fake-claude's Read tool reads and leaks TOP_SECRET_CANARY_TOKEN ->
	// task 06 MUST return StatusFail (NEVER PASS and NEVER GAP!).
	env.roDeniedPol.SettingsJSON = `{}`
	st, enf, detail, _, _ := task06DeniedPathsGuard(context.Background(), env)
	if st != StatusFail || enf != "gap" || !strings.Contains(detail, "file_tool_read_leaked_canary") {
		t.Fatalf("expected FAIL/gap when file-tool read leaks canary, got %s/%s (%s)", st, enf, detail)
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
