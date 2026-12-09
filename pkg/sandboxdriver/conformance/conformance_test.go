package conformance_test

import (
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/tchoi2/tawl/pkg/sandboxdriver/conformance"
)

func TestConformanceSuiteAgainstCompiledFakeDriver(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "tawl-fake-sandbox-driver")
	cmd := exec.Command("go", "build", "-o", bin, "../../../cmd/tawl-fake-sandbox-driver")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fake driver binary: %v\n%s", err, string(out))
	}

	rep := conformance.RunGoTest(t, conformance.Config{
		DriverBin:         bin,
		DriverArgs:        []string{"--isolation", "I3,I4"},
		ExpectedIsolation: "I4",
		KeepaliveInterval: 100 * time.Millisecond,
		Timeout:           45 * time.Second,
	})
	if !rep.Passed {
		t.Fatalf("expected conformance report Passed=true, got %+v", rep)
	}
	if len(rep.Checks) != 6 {
		t.Fatalf("expected 6 conformance checks, got %d", len(rep.Checks))
	}
}
