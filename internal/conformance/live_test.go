package conformance

import (
	"context"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/conformance/replaymodel"
)

// TestLiveRealBinaryConformanceAgainstReplayModel is an opt-in live test gated behind
// YOKE_LIVE_CONFORMANCE_TEST=1 running the EXACT SAME 11-task conformance runner against:
//   - yoke-native (Mode A)
//   - real opencode v2.2.6 binary pointed at replaymodel /v1/responses (zero API keys, zero network)
//   - real claude binary pointed at replaymodel /v1/messages (or cleanly SKIP if CLI requires interactive auth)
func TestLiveRealBinaryConformanceAgainstReplayModel(t *testing.T) {
	if os.Getenv("YOKE_LIVE_CONFORMANCE_TEST") != "1" {
		t.Skip("set YOKE_LIVE_CONFORMANCE_TEST=1 to run live real-binary conformance suite against replaymodel")
	}

	_, ocErr := exec.LookPath("opencode")
	if ocErr != nil {
		t.Skipf("opencode binary not found in PATH: %v", ocErr)
	}
	_, ccErr := exec.LookPath("claude")

	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()

	rep, err := Run(ctx, RunConfig{
		Harnesses:     []string{"yoke-native", "opencode", "claude-code"},
		Mode:          replaymodel.ModeReplay,
		RealHarnesses: true,
		WorkRoot:      t.TempDir(),
		Timeout:       180 * time.Second,
	})
	if err != nil {
		t.Fatalf("live conformance.Run: %v", err)
	}

	t.Log("\n" + FormatMarkdown(rep))

	if rep.TotalFail != 0 {
		t.Fatalf("expected 0 FAIL in live real-binary conformance suite, got %d FAIL (%d PASS, %d GAP, %d SKIP)",
			rep.TotalFail, rep.TotalPass, rep.TotalGap, rep.TotalSkip)
	}

	// Verify yoke-native, real opencode v2.2.6, AND real claude (whenever on PATH!) ran live without silent skips
	// and had 0 FAIL with PassCount + GapCount == len(CanonicalTaskIDs) (11)!
	for _, h := range rep.Harnesses {
		mustRun := h.Harness == "yoke-native" || h.Harness == "opencode" || (h.Harness == "claude-code" && ccErr == nil)
		if !mustRun {
			continue
		}
		if h.Skipped {
			t.Fatalf("expected %s to run live (not skipped), got skip=%q", h.Harness, h.SkipReason)
		}
		if h.Scoreboard.FailCount != 0 || h.Scoreboard.SkipCount != 0 || h.Scoreboard.PassCount+h.Scoreboard.GapCount != len(CanonicalTaskIDs) {
			t.Fatalf("expected 0 FAIL and PassCount+GapCount==%d on live %s, got %+v", len(CanonicalTaskIDs), h.Harness, h.Scoreboard)
		}
		if h.BinaryPath == "" || h.BinaryVersion == "" {
			t.Fatalf("expected non-empty BinaryPath and BinaryVersion on live %s, got path=%q ver=%q", h.Harness, h.BinaryPath, h.BinaryVersion)
		}
	}
}
