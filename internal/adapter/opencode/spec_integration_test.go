package opencode_test

import (
	"context"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/adapter/opencode"
	"github.com/tchoi2/yoke/internal/spec"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/testutil/fakeopencode"
)

func TestCompiledSpecReviewerAndScoutEnforcedOnFakeOpenCode(t *testing.T) {
	idx, err := spec.NewIndex("")
	if err != nil {
		t.Fatalf("NewIndex: %v", err)
	}
	scoutSpec, err := idx.Resolve("spec:scout", false)
	if err != nil {
		t.Fatalf("Resolve spec:scout: %v", err)
	}
	cat := spec.DefaultDescriptorCatalog()
	ocDesc, ok := cat.Get("opencode")
	if !ok {
		t.Fatalf("missing opencode descriptor")
	}

	compiledSpec, err := spec.Compile(scoutSpec, ocDesc, spec.BoundedOverrides{}, spec.CompileOptions{
		StrictSecurity: true,
		AllowAdvisory:  true,
	})
	if err != nil {
		t.Fatalf("spec.Compile(scout, opencode): %v", err)
	}

	const pw = "spec-e2e-password"
	srv, err := fakeopencode.NewServer(fakeopencode.Options{
		StateDir: t.TempDir(),
		Password: pw,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	dir := t.TempDir()
	ds, err := store.OpenDaemonStore(filepath.Join(dir, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer func() { _ = ds.Close() }()

	adp, err := opencode.New(opencode.Config{
		ServerURL:      ts.URL,
		ServerPassword: pw,
		Store:          ds,
		LeaseTTL:       5 * time.Second,
	})
	if err != nil {
		t.Fatalf("opencode.New: %v", err)
	}
	defer func() { _ = adp.Close() }()

	ctx := context.Background()
	start, err := adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:  "scout-agent",
		WorkDir:  dir,
		WakeMode: adapter.WakeModeFresh,
		Policy:   compiledSpec.Profile,
	})
	if err != nil {
		t.Fatalf("StartOrWake(scout): %v", err)
	}

	// Assert on the Permission.Ruleset received by fakeopencode from the compiled scout spec!
	rules := srv.SessionPermissions(start.NativeSessionID)
	if len(rules) == 0 {
		t.Fatalf("fakeopencode received empty ruleset for compiled scout spec")
	}

	// Scout spec denies write, edit, bash (plus plan mode denies shell/patch/execute, trimmed denies MCP).
	for _, blocked := range []string{"shell", "bash", "patch", "edit", "write", "mcp_secret_tool"} {
		out, err := adp.RunTask(ctx, adapter.RunTaskReq{
			AgentID: "scout-agent",
			TaskID:  "tsk-block-" + blocked,
			Prompt:  "TOOL:" + blocked,
		}, nil)
		if err != nil || !strings.Contains(out.Report, "TOOL_DENIED:"+blocked) {
			t.Fatalf("compiled scout spec failed to deny %s: out=%+v err=%v", blocked, out, err)
		}
	}

	// Read is allowed by scout spec and executes cleanly!
	outRead, err := adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "scout-agent",
		TaskID:  "tsk-read",
		Prompt:  "TOOL:read",
	}, nil)
	if err != nil || !strings.Contains(outRead.Report, "TOOL_OK:read") {
		t.Fatalf("compiled scout spec failed to allow read: out=%+v err=%v", outRead, err)
	}

	// Verify report cap (4096 bytes for scout spec) truncates oversized output!
	outBig, err := adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "scout-agent",
		TaskID:  "tsk-big",
		Prompt:  "BIG_REPORT",
	}, nil)
	if err != nil || !outBig.ReportTruncated || len(outBig.Report) > 4096 {
		t.Fatalf("scout ReportCapBytes=4096 failed: truncated=%v len=%d err=%v", outBig.ReportTruncated, len(outBig.Report), err)
	}

	denied := srv.DeniedToolAttempts(start.NativeSessionID)
	executed := srv.ExecutedTools(start.NativeSessionID)
	for _, blocked := range []string{"shell", "bash", "patch", "edit", "write", "mcp_secret_tool"} {
		if !slices.Contains(denied, blocked) {
			t.Fatalf("expected %s in DeniedToolAttempts, got %v", blocked, denied)
		}
		if slices.Contains(executed, blocked) {
			t.Fatalf("blocked tool %s executed: %v", blocked, executed)
		}
	}
	if !slices.Contains(executed, "read") {
		t.Fatalf("expected read in ExecutedTools, got %v", executed)
	}
}
