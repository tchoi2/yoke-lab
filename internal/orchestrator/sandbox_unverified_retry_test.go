package orchestrator

import (
	"errors"
	"fmt"
	"testing"

	"github.com/tchoi2/yoke/internal/sandbox"
)

// A launch refused because the local I2 jail is unverified is retryable (the jail can
// recover without a restart), while a plain insufficient-isolation refusal stays permanent.
func TestClassifyPreTurnErrorSandboxUnverifiedIsRetryable(t *testing.T) {
	unverified := fmt.Errorf("spawn jailed claude worker: bwrap: sandbox prerequisites unverified: %w: %w",
		sandbox.ErrIsolationUnverified, sandbox.ErrInsufficientIsolation)
	cause, permanent := classifyPreTurnError(unverified)
	if permanent || cause != LaunchCauseSandboxUnverified {
		t.Fatalf("unverified jail = (%q, permanent=%v), want (%q, false)", cause, permanent, LaunchCauseSandboxUnverified)
	}
	if !errors.Is(unverified, sandbox.ErrInsufficientIsolation) {
		t.Fatal("unverified refusal must still be an insufficient-isolation (fail-closed) error")
	}

	plain := fmt.Errorf("bwrap provides I1, below required min_isolation I2: %w", sandbox.ErrInsufficientIsolation)
	cause, permanent = classifyPreTurnError(plain)
	if !permanent || cause != LaunchCauseBadSpec {
		t.Fatalf("plain insufficient isolation = (%q, permanent=%v), want (%q, true)", cause, permanent, LaunchCauseBadSpec)
	}
}
