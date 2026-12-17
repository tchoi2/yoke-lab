//go:build linux

package bwrap

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/tchoi2/yoke/internal/sandbox"
)

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, errors.New("broken sink") }

// A caller sink that stops accepting bytes (here: a file the caller closed right
// after Launch returned) must never kill the jailed process with SIGPIPE, and the
// stderr it would have received must stay reachable through the diagnostics buffer.
func TestLaunchStdioFailingSinksNeverKillChild(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	_ = w.Close() // closed before the child writes: every write to it fails

	cmd := exec.Command("/bin/sh", "-c", "echo first >&2; sleep 0.2; echo second >&2; echo out; sleep 0.2; echo third >&2")
	ls := configureLaunchStdio(cmd, sandbox.LaunchSpec{Stdout: brokenWriter{}, Stderr: w})
	if err := cmd.Run(); err != nil {
		t.Fatalf("child must exit 0 despite failing sinks, got %v (SIGPIPE regression)", err)
	}
	diag := ls.readDiagStderr()
	for _, want := range []string{"first", "second", "third"} {
		if !strings.Contains(diag, want) {
			t.Errorf("diagnostics lost %q: %q", want, diag)
		}
	}
	msg := ls.sinkFailure()
	if !strings.Contains(msg, "stdout sink failed: broken sink") || !strings.Contains(msg, "stderr sink failed") {
		t.Errorf("sink failure not surfaced: %q", msg)
	}
}

func TestLaunchStdioHealthySinksPassThrough(t *testing.T) {
	var out, errw strings.Builder
	cmd := exec.Command("/bin/sh", "-c", "echo o; echo e >&2")
	ls := configureLaunchStdio(cmd, sandbox.LaunchSpec{Stdout: &out, Stderr: &errw})
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	if out.String() != "o\n" || errw.String() != "e\n" || ls.readDiagStderr() != "e" || ls.sinkFailure() != "" {
		t.Fatalf("out=%q err=%q diag=%q fail=%q", out.String(), errw.String(), ls.readDiagStderr(), ls.sinkFailure())
	}
}
