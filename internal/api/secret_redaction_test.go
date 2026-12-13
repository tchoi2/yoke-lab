package api

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/tawl/internal/store"
)

func TestAPIUniformSecretRedactionAndUntrackedCostSurfacing(t *testing.T) {
	_, cli, mgr := newTestAgentsServer(t)
	ds := mgr.DaemonStore()
	ctx := context.Background()

	const (
		secretPrompt  = "sk-ant-promptSecretToken123456"
		secretReport  = "ghp_reportSecretToken9876543210"
		secretErr     = "Bearer bearerErrSecretToken9999"
		secretLost    = "OPENAI_API_KEY=sk-proj-lostSecret7777"
		secretBlocked = "AKIAIOSFODNN7EXAMPLE"
	)

	now := time.Now().UTC()
	lease, err := ds.AcquireSessionLease(store.LeaderLeaseKey, "orchestrator:test", "orchestrator", 60*time.Second, now)
	if err != nil {
		t.Fatalf("AcquireSessionLease: %v", err)
	}
	fence := store.LeaderFence{LeaseKey: lease.SessionKey, HolderID: lease.HolderID, FenceToken: lease.FenceToken}

	spawned, err := ds.SpawnManagedAgent(fence, store.SpawnManagedAgentReq{
		Agent: store.Agent{
			ID:      "agt_sec_1",
			Name:    "secret-worker",
			Kind:    "worker",
			Harness: "tawl-native",
			Origin:  store.AgentOriginManaged,
			State:   store.AgentStateActive,
		},
		WorkDir:         t.TempDir(),
		EnvironmentKind: store.EnvKindRemoteSandbox,
		DriverName:      "remote-drv",
		IsolationLevel:  "I3",
		AccessMode:      "rw",
	}, now)
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	envID := spawned.Environment.ID

	if err := ds.UpdateEnvironmentBindingFenced(fence, envID, "sb_sec_1", "ref_sec_1", "degraded", "rpc auth failed: "+secretErr, now); err != nil {
		t.Fatalf("UpdateEnvironmentBindingFenced: %v", err)
	}
	if err := ds.MarkEnvironmentWorkLost(fence, envID, "snapshot_failed", "lost while syncing "+secretLost, now); err != nil {
		t.Fatalf("MarkEnvironmentWorkLost: %v", err)
	}
	if err := ds.CommitTurnOutcome(fence, store.CommitTurnOutcomeReq{
		AgentID:             "agt_sec_1",
		State:               store.AgentStateIdleWarm,
		DeltaCostUSD:        0,
		CostUntracked:       true,
		CostUntrackedModel:  "gw/custom-capacity-model",
		CostUntrackedReason: "capacity",
		UsageModel:          "gw/custom-capacity-model",
		UsageSessionID:      "ses_sec_1",
		UsageInputTokens:    1000,
		UsageOutputTokens:   200,
		UsageDedupeKey:      "turn:agt_sec_1:tsk_sec_1",
		Blocked:             true,
		BlockedKind:         "snapshot_failed",
		BlockedPayloadJSON:  `{"error":"aws key ` + secretBlocked + `","api_key":"topsecretvalue"}`,
		BlockedAt:           now,
		Task: &store.Task{
			ID:        "tsk_sec_1",
			AgentID:   "agt_sec_1",
			Prompt:    "use key " + secretPrompt,
			Status:    store.TaskStatusCompleted,
			Outcome:   "completed",
			Report:    "done with token " + secretReport,
			CreatedAt: now.Format(time.RFC3339Nano),
			UpdatedAt: now.Format(time.RFC3339Nano),
		},
	}, now); err != nil {
		t.Fatalf("CommitTurnOutcome: %v", err)
	}

	// 1. GET /v1/agents/{id} scrubs tasks[].prompt, tasks[].report, env.LastError,
	//    work_lost_summary, and blocked_payload_json, AND surfaces cost_untracked + model.
	det, err := cli.GetAgent(ctx, "agt_sec_1")
	if err != nil {
		t.Fatalf("GetAgent: %v", err)
	}
	if len(det.Tasks) != 1 {
		t.Fatalf("expected 1 task in AgentDetail, got %d", len(det.Tasks))
	}
	for name, val := range map[string]string{
		"tasks[0].prompt":      det.Tasks[0].Prompt,
		"tasks[0].report":      det.Tasks[0].Report,
		"env.last_error":       det.Environment.LastError,
		"env.work_lost":        det.Environment.WorkLostSummary,
		"detail.work_lost":     det.WorkLostSummary,
		"blocked_payload_json": det.Agent.BlockedPayloadJSON,
	} {
		for _, raw := range []string{secretPrompt, secretReport, secretErr, "sk-proj-lostSecret7777", secretBlocked, "topsecretvalue"} {
			if strings.Contains(val, raw) {
				t.Fatalf("GET /v1/agents/{id} leaked raw secret %q in %s: %q", raw, name, val)
			}
		}
		if !strings.Contains(val, "[redacted]") {
			t.Fatalf("GET /v1/agents/{id} missing [redacted] marker in %s: %q", name, val)
		}
	}
	if !det.Agent.CostUntracked || len(det.Agent.CostUntrackedModels) != 1 || det.Agent.CostUntrackedModels[0] != "gw/custom-capacity-model" {
		t.Fatalf("GET /v1/agents/{id} missing untracked cost metadata: untracked=%v models=%v", det.Agent.CostUntracked, det.Agent.CostUntrackedModels)
	}

	// 2. GET /v1/tasks scrubs tasks[].prompt and tasks[].report.
	tasks, err := cli.ListTasks(ctx, store.TaskFilter{AgentID: "agt_sec_1"})
	if err != nil {
		t.Fatalf("ListTasks: %v", err)
	}
	if len(tasks) != 1 {
		t.Fatalf("expected 1 task from ListTasks, got %d", len(tasks))
	}
	if strings.Contains(tasks[0].Prompt, secretPrompt) || !strings.Contains(tasks[0].Prompt, "[redacted]") {
		t.Fatalf("GET /v1/tasks prompt not scrubbed: %q", tasks[0].Prompt)
	}
	if strings.Contains(tasks[0].Report, secretReport) || !strings.Contains(tasks[0].Report, "[redacted]") {
		t.Fatalf("GET /v1/tasks report not scrubbed: %q", tasks[0].Report)
	}

	// 3. GET /v1/status surfaces cost_untracked + cost_untracked_models AND scrubs remote errors.
	st, err := cli.Status(ctx)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if !st.CostUntracked || len(st.CostUntrackedModels) != 1 || st.CostUntrackedModels[0] != "gw/custom-capacity-model" {
		t.Fatalf("GET /v1/status missing untracked cost metadata: untracked=%v models=%v", st.CostUntracked, st.CostUntrackedModels)
	}
	for _, re := range st.RemoteEnvironmentErrors {
		if strings.Contains(re.LastError, secretErr) {
			t.Fatalf("GET /v1/status leaked secret in RemoteEnvironmentErrors: %q", re.LastError)
		}
	}
}
