package opencode

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestPTYCmdTemplateRebuildPreservesExtraFilesAndInstallsOwnCancel(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	defer r.Close()
	defer w.Close()

	callerCancelCalls := 0
	orig := exec.Command("/bin/true", "--flag", "value")
	orig.Dir = "/tmp"
	orig.Env = []string{"A=1"}
	orig.ExtraFiles = []*os.File{r, w}
	orig.WaitDelay = 3 * time.Second
	orig.Cancel = func() error {
		callerCancelCalls++
		return errors.New("old cmd cancel")
	}

	tmpl := snapshotPTYCmd(orig)
	orig.ExtraFiles[0] = nil

	c := tmpl.rebuild(context.Background())
	if c == orig {
		t.Fatalf("rebuild must return a fresh exec.Cmd")
	}
	if c.Path != orig.Path || strings.Join(c.Args, " ") != "/bin/true --flag value" || c.Dir != "/tmp" || len(c.Env) != 1 {
		t.Fatalf("rebuilt command lost basic config: %+v", c)
	}
	if len(c.ExtraFiles) != 2 || c.ExtraFiles[0] != r || c.ExtraFiles[1] != w {
		t.Fatalf("ExtraFiles not preserved: %v", c.ExtraFiles)
	}
	if c.WaitDelay != 3*time.Second || c.SysProcAttr == nil {
		t.Fatalf("WaitDelay/SysProcAttr not installed: %v %v", c.WaitDelay, c.SysProcAttr)
	}
	if c.Cancel == nil {
		t.Fatalf("process-group Cancel must be installed on the rebuilt command")
	}
	// Cancel on the rebuilt, unstarted command must neither panic nor call the old cmd's Cancel.
	if err := c.Cancel(); err != nil {
		t.Fatalf("rebuilt Cancel: %v", err)
	}
	if callerCancelCalls != 0 {
		t.Fatalf("old command's Cancel must not be carried over, called %d times", callerCancelCalls)
	}
}

func TestPTYCmdTemplateRebuildWithoutCallerCancelUsesProcessGroupCancel(t *testing.T) {
	orig := exec.Command("/bin/true")
	configureCmdProcessGroupCancel(orig)
	c := snapshotPTYCmd(orig).rebuild(context.Background())
	if c.Cancel == nil || len(c.ExtraFiles) != 0 {
		t.Fatalf("Cancel=%v ExtraFiles=%v", c.Cancel != nil, c.ExtraFiles)
	}
	if err := c.Cancel(); err != nil {
		t.Fatalf("group Cancel on unstarted cmd: %v", err)
	}
}
