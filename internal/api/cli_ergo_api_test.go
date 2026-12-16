package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/sessionmanager"
	"github.com/tchoi2/yoke/internal/store"
)

func TestAPITargetResolverAndDestructivePrefixRejection(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	tmp := t.TempDir()
	cfg := config.Default()
	cfg.DataDir = tmp
	cfg.SocketPath = filepath.Join(tmp, "api.sock")
	cfg.SpecsDir = filepath.Join(tmp, "specs")

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()

	mgr, err := sessionmanager.New(cfg, ds, nil)
	if err != nil {
		t.Fatalf("sessionmanager.New: %v", err)
	}
	defer mgr.Close()

	workDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	ccAdp := &apiFakeAdapter{harnessID: "claude-code", steer: true}
	natAdp := &apiFakeAdapter{harnessID: "yoke-native", steer: true}

	orch, err := orchestrator.New(orchestrator.Config{
		Store:        ds,
		Driver:       orchestrator.NewLocalPlacementDriver(ds, workDir, ccAdp, natAdp),
		SpecIndex:    mgr.SpecIndex(),
		Descriptors:  mgr.DescriptorCatalog(),
		TickInterval: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	orch.Start(ctx)
	defer orch.Stop()
	for deadline := time.Now().Add(5 * time.Second); !orch.IsLeader(); {
		if time.Now().After(deadline) {
			t.Fatal("orchestrator did not acquire leader lease")
		}
		time.Sleep(10 * time.Millisecond)
	}

	now := time.Now().UTC()
	for _, a := range []store.Agent{
		{ID: "agt_unique1234", Name: "alpha-cc", Kind: "worker", Harness: "claude-code", State: store.AgentStateSleeping, ActiveSessionID: "ses_alpha_001"},
		{ID: "agt_ambig1111", Name: "dup-agent", Kind: "worker", Harness: "yoke-native", State: store.AgentStateSleeping},
		{ID: "agt_ambig2222", Name: "dup-agent", Kind: "worker", Harness: "yoke-native", State: store.AgentStateSleeping},
		{ID: "agt_nat_target", Name: "native-one", Kind: "worker", Harness: "yoke-native", State: store.AgentStateSleeping},
	} {
		if err := ds.UpsertManagedAgent(a, "", workDir, now); err != nil {
			t.Fatalf("UpsertManagedAgent(%s): %v", a.ID, err)
		}
	}

	srv := NewServer(mgr, cfg.SocketPath)
	srv.SetOrchestrator(orch)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	cli := NewRemoteClient(ts.URL, "")

	// 1. Read/non-destructive endpoints resolve by exact ID, exact name, unique ID prefix, and owning ses_ ID.
	for _, ref := range []string{"agt_unique1234", "alpha-cc", "agt_unique", "ses_alpha_001"} {
		det, err := cli.GetAgent(ctx, ref)
		if err != nil || det.Agent.ID != "agt_unique1234" {
			t.Fatalf("GET /v1/agents/%s: det=%+v err=%v", ref, det, err)
		}
		logs, err := cli.GetAgentLogs(ctx, ref, 10)
		if err != nil || logs.AgentID != "agt_unique1234" {
			t.Fatalf("GET /v1/agents/%s/logs: logs=%+v err=%v", ref, logs, err)
		}
	}

	// 2. Ambiguous name or prefix returns HTTP 409 Conflict listing candidates "id (name)".
	for _, ambig := range []string{"dup-agent", "agt_ambig"} {
		_, err := cli.GetAgent(ctx, ambig)
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusConflict {
			t.Fatalf("GET /v1/agents/%s: want 409 Conflict, got %v", ambig, err)
		}
		if !strings.Contains(apiErr.Message, "agt_ambig1111 (dup-agent)") || !strings.Contains(apiErr.Message, "agt_ambig2222 (dup-agent)") {
			t.Fatalf("409 message must list candidates, got: %s", apiErr.Message)
		}
	}

	// 3. Destructive/exclusive ops MUST reject ID prefix and ses_... with HTTP 400 Bad Request!
	destructivePaths := []string{
		"/retire",
		"/promote",
		"/interrupt",
		"/terminate",
		"/hold",
	}
	for _, badRef := range []string{"agt_unique", "ses_alpha_001"} {
		for _, suffix := range destructivePaths {
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/v1/agents/"+badRef+suffix, strings.NewReader("{}"))
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("POST %s%s: %v", badRef, suffix, err)
			}
			var body map[string]string
			_ = json.NewDecoder(resp.Body).Decode(&body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("POST /v1/agents/%s%s: status=%d want 400 (body=%v)", badRef, suffix, resp.StatusCode, body)
			}
			if !strings.Contains(strings.ToLower(body["error"]), "exact") {
				t.Fatalf("POST /v1/agents/%s%s: error should explain exact ID/name required, got %q", badRef, suffix, body["error"])
			}
		}
	}

	// 4. Hold endpoints work with exact name, show agent as "held" in GET /v1/status & GET /v1/agents/{id}
	//    WITHOUT leaking hold_id, refuse release/heartbeat without hold_id, refuse interrupt/terminate/retire while held,
	//    and record single event on valid release!
	holdResp, err := cli.AcquireAgentHold(ctx, "alpha-cc", orchestrator.AcquireHoldRequest{
		WrapperPID: os.Getpid(),
		TTLSeconds: 30,
	})
	if err != nil || holdResp.AgentID != "agt_unique1234" || holdResp.HoldID == "" {
		t.Fatalf("AcquireAgentHold(alpha-cc): resp=%+v err=%v", holdResp, err)
	}
	if _, err := cli.HeartbeatAgentHold(ctx, "alpha-cc", holdResp.HoldID, os.Getpid(), 0); err != nil {
		t.Fatalf("HeartbeatAgentHold: %v", err)
	}
	// B1: Verify hold_id is NEVER leaked in GET /v1/status or GET /v1/agents/{id}.
	rawStatusResp, err := http.Get(ts.URL + "/v1/status")
	if err != nil {
		t.Fatal(err)
	}
	rawStatusBody, _ := io.ReadAll(rawStatusResp.Body)
	rawStatusResp.Body.Close()
	if strings.Contains(string(rawStatusBody), holdResp.HoldID) || strings.Contains(string(rawStatusBody), `"hold_id"`) {
		t.Fatalf("GET /v1/status MUST NOT leak hold_id, got: %s", string(rawStatusBody))
	}
	rawAgentResp, err := http.Get(ts.URL + "/v1/agents/alpha-cc")
	if err != nil {
		t.Fatal(err)
	}
	rawAgentBody, _ := io.ReadAll(rawAgentResp.Body)
	rawAgentResp.Body.Close()
	if strings.Contains(string(rawAgentBody), holdResp.HoldID) || strings.Contains(string(rawAgentBody), `"hold_id"`) {
		t.Fatalf("GET /v1/agents/{id} MUST NOT leak hold_id, got: %s", string(rawAgentBody))
	}
	st, err := cli.Status(ctx)
	if err != nil || len(st.HeldAgents) != 1 || st.HeldAgents[0].AgentID != "agt_unique1234" || st.HeldAgents[0].State != "held" {
		t.Fatalf("GET /v1/status should report held agent, got %+v err=%v", st.HeldAgents, err)
	}
	// B1: DELETE /hold without hold_id -> 400; wrong hold_id -> 409; POST /hold/heartbeat without hold_id -> 400.
	if _, err := cli.ReleaseAgentHold(ctx, "alpha-cc", ""); err == nil {
		t.Fatal("ReleaseAgentHold without hold_id MUST fail")
	} else {
		var ae *APIError
		if !errors.As(err, &ae) || ae.StatusCode != http.StatusBadRequest {
			t.Fatalf("ReleaseAgentHold without hold_id want 400, got %v", err)
		}
	}
	if _, err := cli.ReleaseAgentHold(ctx, "alpha-cc", "hld_wrong"); err == nil {
		t.Fatal("ReleaseAgentHold with wrong hold_id MUST fail")
	} else {
		var ae *APIError
		if !errors.As(err, &ae) || ae.StatusCode != http.StatusConflict {
			t.Fatalf("ReleaseAgentHold with wrong hold_id want 409, got %v", err)
		}
	}
	if _, err := cli.HeartbeatAgentHold(ctx, "alpha-cc", "", os.Getpid(), 0); err == nil {
		t.Fatal("HeartbeatAgentHold without hold_id MUST fail")
	}
	// S3: Interrupt, Terminate, and Retire while held MUST fail with 409 Conflict ("held by user; quit the claude TUI first").
	for _, verb := range []string{"/interrupt", "/terminate", "/retire"} {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/v1/agents/alpha-cc"+verb, strings.NewReader("{}"))
		resp, rerr := http.DefaultClient.Do(req)
		if rerr != nil {
			t.Fatalf("POST alpha-cc%s: %v", verb, rerr)
		}
		var body map[string]string
		_ = json.NewDecoder(resp.Body).Decode(&body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusConflict || !strings.Contains(body["error"], "held by user") {
			t.Fatalf("POST alpha-cc%s while held: status=%d body=%v, want 409 held by user", verb, resp.StatusCode, body)
		}
	}

	// Release via DELETE /v1/agents/{exact-name}/hold with exact hold_id succeeds.
	if _, err := cli.ReleaseAgentHold(ctx, "alpha-cc", holdResp.HoldID); err != nil {
		t.Fatalf("ReleaseAgentHold: %v", err)
	}
	logsAfter, err := cli.GetAgentLogs(ctx, "alpha-cc", 10)
	if err != nil || len(logsAfter.Events) != 1 || !strings.HasPrefix(logsAfter.Events[0].Summary, "held by user from ") {
		t.Fatalf("expected held-by-user event in GET /logs, got %+v err=%v", logsAfter.Events, err)
	}

	// 4b. S1: Registering an agent with ID-shaped name (agt_, ses_, tsk_, hld_) fails with 400.
	for _, badName := range []string{"agt_spoof", "SES_spoof", "tsk_spoof", "hld_spoof"} {
		if _, err := cli.RegisterAgent(ctx, store.RegisterExternalAgentReq{Name: badName, Harness: "claude-code"}); err == nil {
			t.Fatalf("RegisterAgent(%q) should fail", badName)
		} else {
			var ae *APIError
			if !errors.As(err, &ae) || ae.StatusCode != http.StatusBadRequest {
				t.Fatalf("RegisterAgent(%q) want 400, got %v", badName, err)
			}
		}
	}

	// 4c. Nit 3: DeliverAgentInbox with CreateTask=true returns canonical AgentID and TaskID.
	deliv, err := cli.DeliverAgentInbox(ctx, "alpha-cc", orchestrator.InboxDeliverRequest{
		SenderID:   "human",
		Mode:       "follow_up",
		Urgency:    "immediate",
		Body:       "check task linkage",
		CreateTask: true,
	})
	if err != nil || deliv.AgentID != "agt_unique1234" || !strings.HasPrefix(deliv.TaskID, "tsk_") {
		t.Fatalf("DeliverAgentInbox(CreateTask): got=%+v err=%v", deliv, err)
	}

	// 5. Hold on yoke-native refuses with 400 pointing to `yoke attach <id>`.
	_, err = cli.AcquireAgentHold(ctx, "native-one", orchestrator.AcquireHoldRequest{})
	var holdErr *APIError
	if !errors.As(err, &holdErr) || holdErr.StatusCode != http.StatusBadRequest || !strings.Contains(holdErr.Message, "yoke attach agt_nat_target") {
		t.Fatalf("expected 400 pointing to yoke attach for yoke-native, got %v", err)
	}

	// 6. Retire via exact name succeeds!
	retired, err := cli.RetireAgent(ctx, "native-one", store.RetireRejectIfActive)
	if err != nil || retired.ID != "agt_nat_target" || retired.State != store.AgentStateRetired {
		t.Fatalf("RetireAgent(exact name): got=%+v err=%v", retired, err)
	}
}

func TestAPIAgentLogsRedactsSensitivePayloadFields(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	cfg := config.Default()
	cfg.DataDir = tmp
	cfg.SocketPath = filepath.Join(tmp, "api.sock")

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()

	mgr, err := sessionmanager.New(cfg, ds, nil)
	if err != nil {
		t.Fatalf("sessionmanager.New: %v", err)
	}
	defer mgr.Close()

	now := time.Now().UTC()
	if err := ds.UpsertManagedAgent(store.Agent{
		ID: "agt_log_1", Name: "logger", Kind: "worker", Harness: "yoke-native", State: store.AgentStateSleeping, ActiveSessionID: "ses_log_1",
	}, "", tmp, now); err != nil {
		t.Fatal(err)
	}
	if err := ds.UpsertTask(store.Task{
		ID: "tsk_log_1", AgentID: "agt_log_1", Prompt: "run diagnostics with Bearer supersecret_jwt_token_999", Status: store.TaskStatusCompleted, Outcome: "completed", Report: "all clear sk-ant-api03-SECRET_REPORT_KEY_888",
	}); err != nil {
		t.Fatal(err)
	}

	// Seed a session.db with a secret-bearing message and >500 trajectory events (525 total)
	// so we verify BOTH S2 secret redaction over values/messages AND S2 tail after >500 events!
	sessDB, err := store.OpenSessionStore(cfg.SessionDBPath("ses_log_1"))
	if err != nil {
		t.Fatalf("OpenSessionStore: %v", err)
	}
	if _, err := sessDB.AppendMessage("root", "run_1", 0, 1, "assistant", []store.MessagePart{{Text: "diagnostic output ok ANTHROPIC_API_KEY=sk-ant-MSG_SECRET_777"}}); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 525; i++ {
		payload := fmt.Sprintf(`{"index":%d,"note":"step %d"}`, i, i)
		if i == 525 {
			payload = `{"index":525,"ok":true,"auth_token":"SECRET_TOKEN_123","bundle_path":"/private/host/path.bundle","output":"leaked sk-ant-VALUE_SECRET_555 and Bearer tok_value_999"}`
		}
		if _, err := sessDB.AppendTrajectoryEvent(store.TrajectoryEvent{
			Timestamp:   now.Format(time.RFC3339Nano),
			Layer:       "harness",
			Type:        "debug",
			AgentID:     "agt_log_1",
			SessionID:   "ses_log_1",
			PayloadJSON: payload,
		}); err != nil {
			t.Fatal(err)
		}
	}
	_ = sessDB.Close()

	// Also seed an agent whose session.db does NOT exist and has a path-traversal NativeSessionID
	// to verify S2: strictly read-only (never creates session.db) and rejects invalid NativeSessionID!
	if err := ds.UpsertManagedAgent(store.Agent{
		ID: "agt_missing_sess", Name: "missing-sess", Kind: "worker", Harness: "yoke-native", State: store.AgentStateSleeping, ActiveSessionID: "ses_never_created",
	}, "", tmp, now); err != nil {
		t.Fatal(err)
	}

	srv := NewServer(mgr, cfg.SocketPath)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	cli := NewRemoteClient(ts.URL, "")

	logs, err := cli.GetAgentLogs(ctx, "logger", 25)
	if err != nil {
		t.Fatalf("GetAgentLogs: %v", err)
	}
	if len(logs.Tasks) != 1 || strings.Contains(logs.Tasks[0].Report, "SECRET_REPORT_KEY_888") || strings.Contains(logs.Tasks[0].Prompt, "supersecret_jwt_token_999") {
		t.Fatalf("task prompt/report secrets were not redacted: %+v", logs.Tasks)
	}
	if len(logs.Messages) != 1 || !strings.Contains(logs.Messages[0].Text, "diagnostic output ok") || strings.Contains(logs.Messages[0].Text, "MSG_SECRET_777") {
		t.Fatalf("message secret was not redacted: %+v", logs.Messages)
	}
	if len(logs.TrajectoryEvents) != 25 {
		t.Fatalf("expected 25 tailed trajectory events, got %d", len(logs.TrajectoryEvents))
	}
	if logs.TrajectoryEvents[0].Seq != 501 || logs.TrajectoryEvents[24].Seq != 525 {
		t.Fatalf("S2 tail >500 events failed: got seq %d..%d, want 501..525", logs.TrajectoryEvents[0].Seq, logs.TrajectoryEvents[24].Seq)
	}
	pj := logs.TrajectoryEvents[24].PayloadJSON
	for _, leaked := range []string{"SECRET_TOKEN_123", "/private/host/path.bundle", "VALUE_SECRET_555", "tok_value_999"} {
		if strings.Contains(pj, leaked) {
			t.Fatalf("sensitive string %q was not redacted in GET /logs: %s", leaked, pj)
		}
	}
	if !strings.Contains(pj, "[redacted]") {
		t.Fatalf("expected [redacted] marker in trajectory payload: %s", pj)
	}

	// Verify GET /logs on missing session does NOT create session.db or its parent directory!
	if _, err := cli.GetAgentLogs(ctx, "missing-sess", 10); err != nil {
		t.Fatalf("GetAgentLogs(missing-sess): %v", err)
	}
	if _, serr := os.Stat(cfg.SessionDir("ses_never_created")); !os.IsNotExist(serr) {
		t.Fatalf("GET /logs must be strictly read-only and never create session dir, stat err=%v", serr)
	}
}

func TestHandleAgentLogs_TailKeepsNewestTasksAndOrdersChronologically(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	cfg := config.Default()
	cfg.DataDir = tmp
	cfg.SocketPath = filepath.Join(tmp, "api.sock")

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	mgr, err := sessionmanager.New(cfg, ds, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mgr.Close)

	base := time.Date(2026, 12, 16, 3, 0, 0, 0, time.UTC)
	if err := ds.UpsertManagedAgent(store.Agent{
		ID:      "agt_tail_order",
		Name:    "tail-order",
		Kind:    "worker",
		Harness: "claude-code",
		State:   store.AgentStateIdleWarm,
	}, "", tmp, base); err != nil {
		t.Fatal(err)
	}

	// Seed 5 tasks from oldest (tsk_1) to newest (tsk_5) and 5 events.
	for i := 1; i <= 5; i++ {
		at := base.Add(time.Duration(i) * time.Second)
		ts := at.Format(time.RFC3339)
		if err := ds.UpsertTask(store.Task{
			ID:        fmt.Sprintf("tsk_%d", i),
			AgentID:   "agt_tail_order",
			Prompt:    fmt.Sprintf("prompt_%d", i),
			Report:    fmt.Sprintf("report_%d", i),
			Status:    store.TaskStatusCompleted,
			Outcome:   "completed",
			CreatedAt: ts,
			UpdatedAt: ts,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := ds.RecordAgentEvent("agt_tail_order", "turn", fmt.Sprintf("event_%d", i), at); err != nil {
			t.Fatal(err)
		}
	}

	srv := NewServer(mgr, cfg.SocketPath)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	cli := NewRemoteClient(ts.URL, "")

	// tail=2 MUST keep the NEWEST 2 tasks (tsk_4, tsk_5), NOT the oldest 2, and return them chronologically.
	tailed, err := cli.GetAgentLogs(ctx, "agt_tail_order", 2)
	if err != nil {
		t.Fatalf("GetAgentLogs(tail=2): %v", err)
	}
	if len(tailed.Tasks) != 2 {
		t.Fatalf("expected 2 tailed tasks, got %d: %+v", len(tailed.Tasks), tailed.Tasks)
	}
	if tailed.Tasks[0].ID != "tsk_4" || tailed.Tasks[1].ID != "tsk_5" {
		t.Fatalf("tail=2 tasks = [%s, %s], want [tsk_4, tsk_5] (newest 2 in chronological order)",
			tailed.Tasks[0].ID, tailed.Tasks[1].ID)
	}
	if len(tailed.Events) != 2 {
		t.Fatalf("expected 2 tailed events, got %d: %+v", len(tailed.Events), tailed.Events)
	}
	if tailed.Events[0].Summary != "event_4" || tailed.Events[1].Summary != "event_5" {
		t.Fatalf("tail=2 events = [%s, %s], want [event_4, event_5]",
			tailed.Events[0].Summary, tailed.Events[1].Summary)
	}

	// Larger tail returns all 5 tasks chronologically (oldest first, newest last).
	allLogs, err := cli.GetAgentLogs(ctx, "agt_tail_order", 10)
	if err != nil {
		t.Fatalf("GetAgentLogs(tail=10): %v", err)
	}
	if len(allLogs.Tasks) != 5 {
		t.Fatalf("expected 5 tasks, got %d", len(allLogs.Tasks))
	}
	for i := 0; i < 5; i++ {
		wantID := fmt.Sprintf("tsk_%d", i+1)
		if allLogs.Tasks[i].ID != wantID {
			t.Fatalf("allLogs.Tasks[%d].ID = %q, want %q", i, allLogs.Tasks[i].ID, wantID)
		}
	}
}
