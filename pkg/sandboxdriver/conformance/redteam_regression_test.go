package conformance_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/tchoi2/tawl/pkg/sandboxdriver/conformance"
)

// TestRedteam_ConformancePassesDriverThatIgnoresIncludeGitInternals verifies B-2:
// pkg/sandboxdriver/conformance MUST fail against a driver binary that strips
// or ignores FSDownloadReq.IncludeGitInternals.
func TestRedteam_ConformancePassesDriverThatIgnoresIncludeGitInternals(t *testing.T) {
	tmp := t.TempDir()
	mainSrc := `package main

import (
	"context"
	"fmt"
	"os"

	"github.com/tchoi2/tawl/pkg/sandboxdriver"
	"github.com/tchoi2/tawl/pkg/sandboxdriver/fakedriver"
)

type noGitInternalsDriver struct{ *fakedriver.Driver }

func (d *noGitInternalsDriver) FSDownload(ctx context.Context, req sandboxdriver.FSDownloadReq) (sandboxdriver.FSDownloadResp, error) {
	req.IncludeGitInternals = false
	return d.Driver.FSDownload(ctx, req)
}

func main() {
	base, err := fakedriver.New(fakedriver.DefaultConfig())
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	srv := sandboxdriver.NewServer(&noGitInternalsDriver{Driver: base})
	if err := srv.Serve(context.Background(), os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
`
	srcPath := filepath.Join(tmp, "main.go")
	if err := os.WriteFile(srcPath, []byte(mainSrc), 0o600); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(tmp, "broken-driver")
	build := exec.Command("go", "build", "-o", bin, srcPath)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build broken driver: %v\n%s", err, string(out))
	}

	rep, err := conformance.Run(context.Background(), conformance.Config{
		DriverBin:         bin,
		ExpectedIsolation: "I4",
		KeepaliveInterval: 100 * time.Millisecond,
		Timeout:           45 * time.Second,
	})
	if err == nil && rep.Passed {
		t.Fatalf("conformance.Run PASSED (%d/%d checks) against a driver that ignores IncludeGitInternals",
			len(rep.Checks), len(rep.Checks))
	}
	sawFailedGitCheck := false
	for _, chk := range rep.Checks {
		if chk.Name == "git_internals_download" && !chk.Passed {
			sawFailedGitCheck = true
		}
	}
	if !sawFailedGitCheck {
		t.Fatalf("expected git_internals_download check to fail, got checks=%+v err=%v", rep.Checks, err)
	}
}
