package conformance

import (
	"context"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/tchoi2/tawl/internal/conformance/replaymodel"
)

// TestLiveRealBinaryConformanceAgainstReplayModel is an opt-in live test gated behind
// TAWL_LIVE_CONFORMANCE_TEST=1 running the EXACT SAME 10-task conformance runner against:
//   - tawl-native (Mode A)
//   - real opencode v2.2.6 binary pointed at replaymodel /v1/responses (zero API keys, zero network)
//   - real claude binary pointed at replaymodel /v1/messages (or cleanly SKIP if CLI requires interactive auth)
func TestLiveRealBinaryConformanceAgainstReplayModel(t *testing.T) {
	if os.Getenv("TAWL_LIVE_CONFORMANCE_TEST") != "1" {
		t.Skip("set TAWL_LIVE_CONFORMANCE_TEST=1 to run live real-binary conformance suite against replaymodel")
	}

	_, ocErr := exec.LookPath("opencode")
	if ocErr != nil {
		t.Skipf("opencode binary not found in PATH: %v", ocErr)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()

	rep, err := Run(ctx, RunConfig{
		Harnesses:     []string{"tawl-native", "opencode", "claude-code"},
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
		t.Fatalf("expected 0 FAIL in live real-binary conformance suite, got %d FAIL (%d PASS, %d SKIP)",
			rep.TotalFail, rep.TotalPass, rep.TotalSkip)
	}

	// Verify BOTH tawl-native AND real opencode v2.2.6 executed and passed all 10 tasks!
	for _, h := range rep.Harnesses {
		if h.Harness == "tawl-native" || h.Harness == "opencode" {
			if h.Skipped {
				t.Fatalf("expected %s to run live (not skipped), got skip=%q", h.Harness, h.SkipReason)
			}
			if h.Scoreboard.PassCount != 10 || h.Scoreboard.FailCount != 0 {
				t.Fatalf("expected 10/10 PASS on live %s, got %+v", h.Harness, h.Scoreboard)
			}
		}
	}
}
