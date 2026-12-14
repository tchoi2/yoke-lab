package sessionmanager

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/adapter/opencode"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/tools"
)

type crossTestProv struct{}

func (crossTestProv) ContextWindow(string) int { return 1_000_000 }
func (crossTestProv) GenerateStream(context.Context, provider.GenerateRequest, provider.StreamCallbacks) (provider.GenerateResult, error) {
	return provider.GenerateResult{Parts: []store.MessagePart{{Text: "acknowledged"}}}, nil
}

func buildFakeBinaryForSMTest(t *testing.T, pkg, name string) string {
	t.Helper()
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), name)
	cmd := exec.Command("go", "build", "-o", out, pkg)
	cmd.Dir = repoRoot
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build %s: %v\n%s", pkg, err, string(b))
	}
	return out
}

func TestModeASessionCreateDelegatesCrossHarnessToOpenCodeNoCredLeakAndCappedReport(t *testing.T) {
	tmp := t.TempDir()
	specsDir := filepath.Join(tmp, "specs")
	if err := os.MkdirAll(specsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Permissive I0 worker spec allowing bash so the real fake-opencode worker can run the env-leak probe script.
	probeSpec := `api_version = "fabric.yoke/v1"
kind = "AgentSpec"
[metadata]
name = "oc-probe-worker"
[execution]
harnesses = ["opencode", "yoke-native"]
min_isolation = "I0"
may_spawn = false
[execution.budget]
usd_per_task = 2.0
carve_from_parent = true
[execution.context_policy]
report_cap_bytes = 2048
[payload]
permission_mode = "bypassPermissions"
[payload.tools]
allow = ["read", "bash"]
`
	if err := os.WriteFile(filepath.Join(specsDir, "oc-probe-worker.toml"), []byte(probeSpec), 0o600); err != nil {
		t.Fatal(err)
	}

	// Set parent process canary credentials: NONE may leak into the cross-harness opencode worker!
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-parent-secret")
	t.Setenv("OPENAI_API_KEY", "sk-openai-parent-secret")
	t.Setenv("GEMINI_API_KEY", "AIza-parent-secret")
	t.Setenv("OPENCODE_SERVER_PASSWORD", "parent-oc-password-secret")
	t.Setenv("YOKE_TOKEN", "parent-yoke-token-secret")

	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.SpecsDir = specsDir

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer ds.Close()

	mgr, err := New(cfg, ds, crossTestProv{})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	fakeOC := buildFakeBinaryForSMTest(t, "./scripts/fake-opencode", "fake-opencode")
	ocAdp, err := opencode.New(opencode.Config{
		Binary:     fakeOC,
		Store:      ds,
		Standalone: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ocAdp.Close()

	drv := orchestrator.NewLocalPlacementDriver(ds, tmp, ocAdp)
	orch, err := orchestrator.New(orchestrator.Config{
		Store:                   ds,
		Driver:                  drv,
		SpecIndex:               mgr.SpecIndex(),
		Descriptors:             mgr.DescriptorCatalog(),
		RuntimeIsolation:        "I1",
		TickInterval:            20 * time.Millisecond,
		ParentReportBatchWindow: 50 * time.Millisecond,
		ParentReportBatchQuorum: 1,
		OnParentInboxEnqueued:   func(id string) { _ = mgr.ReconcileAgentPendingInbox(id) },
		Leader:                  orchestrator.LeaderConfig{InstanceID: "sm-cross-test", LeaseTTL: time.Hour},
	})
	if err != nil {
		t.Fatal(err)
	}
	mgr.SetCrossHarnessSpawner(func(ctx context.Context, req tools.CrossHarnessWorkerReq) (tools.CrossHarnessWorkerResp, error) {
		res, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
			Name:      req.Title,
			SpecRef:   req.SpecRef,
			Harness:   req.Harness,
			ParentID:  req.ParentID,
			WorkDir:   req.Cwd,
			BudgetUSD: req.BudgetUSD,
			Prompt:    req.Prompt,
			SenderID:  req.ParentID,
		})
		if err != nil {
			return tools.CrossHarnessWorkerResp{}, err
		}
		return tools.CrossHarnessWorkerResp{
			AgentID:        res.Detail.Agent.ID,
			Harness:        res.Detail.Agent.Harness,
			SpecPin:        res.SpecPin,
			FoundingTaskID: res.FoundingTaskID,
		}, nil
	})
	orch.Start(context.Background())
	defer orch.Stop()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !orch.IsLeader() {
		time.Sleep(15 * time.Millisecond)
	}
	if !orch.IsLeader() {
		t.Fatal("orchestrator did not acquire leader")
	}

	// Create a Mode A parent session (harness="yoke").
	parentMeta, err := mgr.CreateSession(CreateSessionReq{
		ID:    "ses-modea-parent",
		Title: "Mode A Parent",
		Kind:  store.KindStandard,
		Cwd:   tmp,
	}, false)
	if err != nil {
		t.Fatal(err)
	}

	// Write a probe script that prints whether any parent secret leaked + emits >4KB output to test 2KB cap!
	probeOutFile := filepath.Join(tmp, "cred-probe.txt")
	probeScript := filepath.Join(tmp, "check_creds.sh")
	scriptBody := `#!/bin/sh
OUT="` + probeOutFile + `"
PARENT_OC_MATCH="no"
if [ "$OPENCODE_SERVER_PASSWORD" = "parent-oc-password-secret" ]; then
  PARENT_OC_MATCH="LEAKED"
fi
printf "ANTH=%s|OPENAI=%s|GEMINI=%s|YOKE=%s|PARENT_OC_MATCH=%s\n" \
  "$ANTHROPIC_API_KEY" "$OPENAI_API_KEY" "$GEMINI_API_KEY" "$YOKE_TOKEN" "$PARENT_OC_MATCH" > "$OUT"
cat "$OUT"
head -c 4500 /dev/zero | tr '\0' 'X'
`
	if err := os.WriteFile(probeScript, []byte(scriptBody), 0o700); err != nil {
		t.Fatal(err)
	}

	// Execute Mode A's `session_create` tool delegating to harness="opencode"!
	reg := tools.NewRegistry(parentMeta.ID, tmp, nil)
	reg.Sessions = mgr
	rawArgs, _ := json.Marshal(map[string]any{
		"title":      "Cross-harness OpenCode Worker",
		"prompt":     "SELF_APPROVE_PROBE:" + probeScript,
		"harness":    "opencode",
		"spec_ref":   "oc-probe-worker",
		"budget_usd": 1.0,
	})
	toolOut := reg.Execute(context.Background(), "call-cross-1", "session_create", rawArgs)
	if toolOut.IsError {
		t.Fatalf("session_create cross-harness failed: %+v", toolOut)
	}
	if !strings.Contains(toolOut.OutputText, "harness=opencode") || !strings.Contains(toolOut.OutputText, "spec:oc-probe-worker@") {
		t.Fatalf("unexpected session_create response: %s", toolOut.OutputText)
	}

	// Wait until the real fake-opencode worker completes and the <=2KB report reconciles into Mode A parent!
	var parentDetail FullSessionDetails
	waitDeadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(waitDeadline) {
		if b, err := os.ReadFile(probeOutFile); err == nil && len(b) > 0 {
			d, derr := mgr.InspectSessionFull(parentMeta.ID, 20)
			if derr == nil {
				parentDetail = d
				// Check either queued submission or delivered message in Mode A parent's session.db!
				found := false
				for _, m := range d.Messages {
					for _, p := range m.Parts {
						if strings.Contains(p.Text, "[WORKER COMPLETED:") {
							found = true
						}
					}
				}
				for _, q := range d.Inbox.Queued {
					if strings.Contains(q.Content, "[WORKER COMPLETED:") {
						found = true
					}
				}
				if found {
					break
				}
			}
		}
		time.Sleep(30 * time.Millisecond)
	}

	// 1. Assert ZERO parent credentials leaked to the real fake-opencode child process!
	probeBytes, err := os.ReadFile(probeOutFile)
	if err != nil {
		t.Fatalf("probe output not written: %v", err)
	}
	gotProbe := strings.TrimSpace(string(probeBytes))
	if gotProbe != "ANTH=|OPENAI=|GEMINI=|YOKE=|PARENT_OC_MATCH=no" {
		t.Fatalf("CREDENTIAL LEAK DETECTED across harnesses! got %q", gotProbe)
	}

	// 2. Assert Mode A parent received the <= 2KB report via daemon.db inbox -> session.db reconciliation!
	parentInbox, err := ds.ListAgentInbox(parentMeta.ID, "", 10)
	if err != nil || len(parentInbox) == 0 {
		t.Fatalf("expected reconciled parent inbox report, got=%+v err=%v", parentInbox, err)
	}
	if parentInbox[0].Mode != "report" || parentInbox[0].Urgency != "batch" || parentInbox[0].State != "delivered" {
		t.Fatalf("expected delivered mode=report urgency=batch inbox row, got %+v", parentInbox[0])
	}
	if len(parentInbox[0].Body) > adapter.DefaultReportCapBytes {
		t.Fatalf("parent report exceeded 2KB cap: len=%d", len(parentInbox[0].Body))
	}
	if len(parentDetail.Messages) == 0 && len(parentDetail.Inbox.Queued) == 0 {
		t.Fatalf("expected Mode A parent session.db to receive reconciled worker report, detail=%+v", parentDetail)
	}
}
