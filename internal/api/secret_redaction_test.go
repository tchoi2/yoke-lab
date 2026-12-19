package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/engine"
	"github.com/tchoi2/yoke/internal/sessionmanager"
	"github.com/tchoi2/yoke/internal/spec"
	"github.com/tchoi2/yoke/internal/store"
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
			Harness: "yoke-native",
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

	// 4. GET /v1/agents/{id}/tree and GET /v1/resolve/{ref} scrub BlockedPayloadJSON.
	tree, err := cli.GetAgentTree(ctx, "agt_sec_1", 5)
	if err != nil {
		t.Fatalf("GetAgentTree: %v", err)
	}
	if strings.Contains(tree.Agent.BlockedPayloadJSON, secretBlocked) || strings.Contains(tree.Agent.BlockedPayloadJSON, "topsecretvalue") || !strings.Contains(tree.Agent.BlockedPayloadJSON, "[redacted]") {
		t.Fatalf("GET /v1/agents/{id}/tree leaked BlockedPayloadJSON: %q", tree.Agent.BlockedPayloadJSON)
	}
	resolved, err := cli.ResolveRef(ctx, "agent:agt_sec_1")
	if err != nil {
		t.Fatalf("ResolveRef: %v", err)
	}
	if resolved.Agent == nil || strings.Contains(resolved.Agent.BlockedPayloadJSON, secretBlocked) || !strings.Contains(resolved.Agent.BlockedPayloadJSON, "[redacted]") {
		t.Fatalf("GET /v1/resolve/{ref} leaked BlockedPayloadJSON: %+v", resolved.Agent)
	}
}

func TestSessionInspectAndEventsSSESecretRedaction(t *testing.T) {
	_, cli, mgr := newTestAgentsServer(t)
	ctx := context.Background()

	const (
		secretMsg    = "sk-ant-sessionMsgSecret123456"
		secretTool   = "ghp_sessionToolSecret9876543210"
		secretOut    = "Bearer sessionOutBearerToken7777"
		secretQueued = "OPENAI_API_KEY=sk-proj-queuedSecret5555"
		secretSSE    = "AKIAIOSFODNN7EXAMPLE"
	)

	workDir := t.TempDir()
	meta, err := mgr.CreateSession(sessionmanager.CreateSessionReq{
		ID:    "ses_sec_inspect",
		Title: "Secret Session",
		Kind:  store.KindStandard,
		Cwd:   workDir,
	}, false)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	// Write transcript messages (text + functionCall + functionResponse) into session.db.
	initInsp, err := cli.InspectSession(ctx, meta.ID, 1)
	if err != nil {
		t.Fatalf("InspectSession init: %v", err)
	}
	sessDB, err := store.OpenSessionStore(initInsp.SessionDBPath)
	if err != nil {
		t.Fatalf("OpenSessionStore: %v", err)
	}
	defer sessDB.Close()

	if _, err := sessDB.AppendMessage("root", "", 1, 1, "assistant", []store.MessagePart{
		{Text: "token is " + secretMsg},
		{FunctionCall: &store.FunctionCall{
			ID:   "call_1",
			Name: "bash",
			Args: json.RawMessage(`{"command":"curl -H 'Authorization: ` + secretOut + `'","api_key":"` + secretTool + `"}`),
		}},
		{FunctionResponse: &store.FunctionResponse{
			ID:       "call_1",
			Name:     "bash",
			Response: map[string]any{"output": "got " + secretTool + " and " + secretOut},
		}},
	}); err != nil {
		t.Fatalf("AppendMessage: %v", err)
	}
	if err := cli.Submit(ctx, meta.ID, store.DeliveryPark, "cli", "parked with "+secretQueued); err != nil {
		t.Fatalf("Submit park: %v", err)
	}

	// 1. GET /v1/sessions/{id} MUST redact messages, tool args/responses, and inbox submissions.
	insp, err := cli.InspectSession(ctx, meta.ID, 20)
	if err != nil {
		t.Fatalf("InspectSession: %v", err)
	}
	rawJSON, _ := json.Marshal(insp)
	rawStr := string(rawJSON)
	for _, rawSecret := range []string{secretMsg, secretTool, secretOut, "sk-proj-queuedSecret5555"} {
		if strings.Contains(rawStr, rawSecret) {
			t.Fatalf("GET /v1/sessions/{id} leaked raw secret %q:\n%s", rawSecret, rawStr)
		}
	}
	if !strings.Contains(rawStr, "[redacted]") {
		t.Fatalf("GET /v1/sessions/{id} missing [redacted] markers:\n%s", rawStr)
	}

	// 2. redactEngineEventForAPI scrubs SSE engine.Event text, tool_args, and source.
	scrubbedEv := redactEngineEventForAPI(engine.Event{
		Type:     engine.EventTextDelta,
		Text:     "leaked aws " + secretSSE + " and " + secretMsg,
		ToolArgs: `{"token":"` + secretTool + `"}`,
		Source:   "bearer " + secretOut,
	})
	for _, rawSecret := range []string{secretSSE, secretMsg, secretTool, secretOut} {
		if strings.Contains(scrubbedEv.Text+scrubbedEv.ToolArgs+scrubbedEv.Source, rawSecret) {
			t.Fatalf("redactEngineEventForAPI leaked %q: %+v", rawSecret, scrubbedEv)
		}
	}
	if !strings.Contains(scrubbedEv.Text, "[redacted]") || !strings.Contains(scrubbedEv.ToolArgs, "[redacted]") {
		t.Fatalf("redactEngineEventForAPI missing [redacted] marker: %+v", scrubbedEv)
	}
}

func TestWriteOrchestratorErrScrubbed_SpecErrors(t *testing.T) {
	const (
		secretAnt    = "sk-ant-api03-SPECERRSECRET999"
		secretAWS    = "AKIAIOSFODNN7EXAMPLE"
		secretBearer = "Bearer specerrbearertoken7777"
	)

	cases := []struct {
		name       string
		sentinel   error
		wantStatus int
	}{
		{"dirty_spec_remote", spec.ErrDirtySpecRemote, http.StatusBadRequest},
		{"override_requires_idle", spec.ErrOverrideRequiresIdle, http.StatusBadRequest},
		{"override_weakens_policy", spec.ErrOverrideWeakensPolicy, http.StatusBadRequest},
		{"security_policy_gap", spec.ErrSecurityPolicyGap, http.StatusBadRequest},
		{"insufficient_isolation", spec.ErrInsufficientIsolation, http.StatusBadRequest},
		{"harness_not_allowed", spec.ErrHarnessNotAllowed, http.StatusBadRequest},
		{"unsupported_remote_harness", spec.ErrUnsupportedRemoteHarness, http.StatusBadRequest},
		{"invalid_spec", spec.ErrInvalidSpec, http.StatusBadRequest},
		{"extends_unsupported", spec.ErrExtendsUnsupported, http.StatusBadRequest},
		{"not_found", spec.ErrNotFound, http.StatusNotFound},
		{"unknown_harness", spec.ErrUnknownHarness, http.StatusNotFound},
		{"ambiguous_hash", spec.ErrAmbiguousHash, http.StatusConflict},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := fmt.Errorf("spec detail %s %s %s: %w", secretAnt, secretAWS, secretBearer, tc.sentinel)
			rec := httptest.NewRecorder()
			writeOrchestratorErrScrubbed(rec, err)
			if rec.Code != tc.wantStatus {
				t.Fatalf("writeOrchestratorErrScrubbed(%s) status=%d want %d body=%s", tc.name, rec.Code, tc.wantStatus, rec.Body.String())
			}
			body := rec.Body.String()
			for _, raw := range []string{secretAnt, secretAWS, "specerrbearertoken7777"} {
				if strings.Contains(body, raw) {
					t.Fatalf("writeOrchestratorErrScrubbed(%s) leaked secret %q in body: %s", tc.name, raw, body)
				}
			}
			if !strings.Contains(body, "[redacted]") {
				t.Fatalf("writeOrchestratorErrScrubbed(%s) missing [redacted] marker in body: %s", tc.name, body)
			}
		})
	}
}
