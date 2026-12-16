package tui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/api"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/store"
)

func TestAgentAttachApp_RewindPickerTriggersTimingOverlayAndSanitization(t *testing.T) {
	baseTime := time.Date(2026, 12, 13, 22, 30, 0, 0, time.UTC)
	curTime := baseTime
	var (
		mu          sync.Mutex
		rewindCalls []orchestrator.RewindRequest
		undoCalls   int
	)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/agents/agt_rwd/rewind-points":
			_ = json.NewEncoder(w).Encode(orchestrator.RewindPointsResponse{
				AgentID:         "agt_rwd",
				ActiveSessionID: "ses_1",
				CurrentSnapID:   "snap_2",
				Points: []orchestrator.RewindPoint{
					{
						TurnNumber:       2,
						PromptPreview:    "edit \x1b[31mred\x1b[0m \u202espoof\nline2",
						SnapshotID:       "snap_2",
						SnapshotVerified: true,
						CreatedAt:        baseTime.Add(-30 * time.Second).Format(time.RFC3339Nano),
					},
					{
						TurnNumber:       1,
						PromptPreview:    "initial write a.txt",
						SnapshotID:       "",
						SnapshotVerified: false,
						CreatedAt:        baseTime.Add(-3 * time.Minute).Format(time.RFC3339Nano),
					},
				},
				LatestUndoable: &store.RewindCheckpoint{
					ID:         "rwd_prev",
					AgentID:    "agt_rwd",
					Mode:       "code",
					TargetTurn: 1,
					CreatedAt:  baseTime.Add(-10 * time.Second).Format(time.RFC3339Nano),
				},
				LatestUndone: &store.RewindCheckpoint{
					ID:                "rwd_undone_prev",
					AgentID:           "agt_rwd",
					Mode:              "code",
					TargetTurn:        1,
					PreUndoSnapshotID: "snap_pre_undo_42",
					UndoneAt:          baseTime.Add(-5 * time.Second).Format(time.RFC3339Nano),
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/agents/agt_rwd/rewind":
			var req orchestrator.RewindRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			rewindCalls = append(rewindCalls, req)
			_ = json.NewEncoder(w).Encode(orchestrator.RewindResult{
				AgentID:            "agt_rwd",
				Checkpoint:         store.RewindCheckpoint{ID: "rwd_new", Mode: string(req.Mode), TargetTurn: 2},
				RestoredSnapshotID: "snap_2",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/agents/agt_rwd/rewind/undo":
			undoCalls++
			_ = json.NewEncoder(w).Encode(orchestrator.RewindResult{
				AgentID:    "agt_rwd",
				Checkpoint: store.RewindCheckpoint{ID: "rwd_prev", Mode: "code", TargetTurn: 1},
				Undone:     true,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/agents/agt_rwd":
			_ = json.NewEncoder(w).Encode(store.AgentDetail{
				Agent: store.Agent{ID: "agt_rwd", Name: "rwd-worker", State: store.AgentStateSleeping, Harness: "yoke-native"},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/agents/agt_rwd/logs":
			_ = json.NewEncoder(w).Encode(api.AgentLogsResponse{AgentID: "agt_rwd"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	cli := api.NewRemoteClient(ts.URL, "")
	app := NewAgentAttachApp(cli, store.AgentDetail{
		Agent: store.Agent{ID: "agt_rwd", Name: "rwd-worker", State: store.AgentStateIdleWarm, Harness: "yoke-native"},
	}, nil)
	app.SetNowFunc(func() time.Time { return curTime })
	// Run async callbacks synchronously for deterministic test assertions.
	app.onAsync = func(fn func()) { fn() }

	// 1. Insert -> Esc exits to Normal; immediate single Normal Esc MUST NOT open picker!
	app.HandleKey(KeyEvent{Kind: KeyEsc}) // Insert -> Normal
	if app.Mode() != ModeNormal || app.RewindPickerOpen() {
		t.Fatalf("after Insert->Esc: mode=%s picker=%v", app.Mode(), app.RewindPickerOpen())
	}
	app.HandleKey(KeyEvent{Kind: KeyEsc}) // First Normal Esc at t=0
	if app.RewindPickerOpen() {
		t.Fatalf("single Normal Esc must not open picker")
	}

	// 2. Second Normal Esc after >400ms (450ms) MUST NOT open picker!
	curTime = curTime.Add(450 * time.Millisecond)
	app.HandleKey(KeyEvent{Kind: KeyEsc})
	if app.RewindPickerOpen() {
		t.Fatalf("Normal Esc Esc after 450ms (>400ms) must not open picker")
	}

	// 3. Second Normal Esc within <=400ms (250ms) MUST open picker!
	curTime = curTime.Add(250 * time.Millisecond)
	app.HandleKey(KeyEvent{Kind: KeyEsc})
	if !app.RewindPickerOpen() {
		t.Fatalf("Normal Esc Esc within 250ms (<=400ms) must open picker")
	}

	// 4. Verify rendered picker: newest-first turns, verified/no-snap badges, relative time,
	//    [U] Undo & [R] Redo banners, default cursor on newest turn (N4), AND sanitization!
	frame := app.Render(110, 24)
	if !strings.Contains(frame, "Rewind Picker") || !strings.Contains(frame, "[U] Undo") || !strings.Contains(frame, "[R] Redo") {
		t.Fatalf("picker frame missing title, [U] Undo, or [R] Redo banner:\n%s", frame)
	}
	if !strings.Contains(frame, "▸ "+ansiReset+"turn:2") && !strings.Contains(frame, "▸ turn:2") {
		t.Fatalf("N4: expected default cursor on newest turn (turn:2), not Undo:\n%s", frame)
	}
	idxT2 := strings.Index(frame, "turn:2   ")
	idxT1 := strings.Index(frame, "turn:1   ")
	if idxT2 < 0 || idxT1 < 0 || idxT2 > idxT1 {
		t.Fatalf("expected turns listed newest-first (turn:2 before turn:1), idx2=%d idx1=%d:\n%s", idxT2, idxT1, frame)
	}
	if !strings.Contains(frame, "[snap ✓]") || !strings.Contains(frame, "[no snap]") {
		t.Fatalf("expected verified and unverified snapshot badges in picker:\n%s", frame)
	}
	if !strings.Contains(frame, "30s ago") || !strings.Contains(frame, "3m ago") {
		t.Fatalf("expected relative timestamps in picker:\n%s", frame)
	}
	if strings.Contains(frame, "\x1b[31m") || strings.Contains(frame, "\u202e") {
		t.Fatalf("unsanitized ANSI or bidi control leaked into picker frame: %q", frame)
	}

	// 5. While overlay is open, Esc closes overlay (and a second Esc within 100ms does NOT reopen immediately).
	app.HandleKey(KeyEvent{Kind: KeyEsc})
	if app.RewindPickerOpen() {
		t.Fatalf("Esc must close open rewind picker overlay")
	}
	curTime = curTime.Add(100 * time.Millisecond)
	app.HandleKey(KeyEvent{Kind: KeyEsc})
	if app.RewindPickerOpen() {
		t.Fatalf("single Esc after closing overlay must not re-open picker")
	}

	// 6. Normal-mode 'u' opens picker, mode switching works (1=code, 2=conversation, 3=both, Tab cycles),
	//    and default selection is newest turn (turn:2), so Enter immediately rewinds turn:2 (N4)!
	app.HandleKey(KeyEvent{Kind: KeyRune, Rune: 'u'})
	if !app.RewindPickerOpen() {
		t.Fatalf("Normal-mode 'u' must open rewind picker")
	}
	app.HandleKey(KeyEvent{Kind: KeyRune, Rune: '1'})
	if app.RewindPickerMode() != orchestrator.RewindModeCode {
		t.Fatalf("expected mode=code after '1', got %s", app.RewindPickerMode())
	}
	app.HandleKey(KeyEvent{Kind: KeyTab})
	if app.RewindPickerMode() != orchestrator.RewindModeConversation {
		t.Fatalf("expected mode=conversation after Tab, got %s", app.RewindPickerMode())
	}
	app.HandleKey(KeyEvent{Kind: KeyRune, Rune: '1'}) // back to code
	// N4: Without pressing 'j', Enter MUST rewind the default selected newest turn (turn:2), NOT Undo!
	app.HandleKey(KeyEvent{Kind: KeyEnter})
	if app.RewindPickerOpen() {
		t.Fatalf("picker should close after successful rewind")
	}
	mu.Lock()
	if len(rewindCalls) != 1 || rewindCalls[0].Target != "turn:2" || rewindCalls[0].Mode != orchestrator.RewindModeCode || undoCalls != 0 {
		t.Fatalf("N4: expected default Enter to rewind turn:2 (not undo): rewindCalls=%+v undoCalls=%d", rewindCalls, undoCalls)
	}
	mu.Unlock()

	// 6b. Distinct key 'U' inside picker triggers Undo (N4); distinct key 'R' triggers Redo (S5)!
	app.HandleKey(KeyEvent{Kind: KeyRune, Rune: 'u'})
	if !app.RewindPickerOpen() {
		t.Fatalf("expected picker open on Normal 'u'")
	}
	app.HandleKey(KeyEvent{Kind: KeyRune, Rune: 'U'})
	mu.Lock()
	if undoCalls != 1 {
		t.Fatalf("N4: expected 'U' inside picker to trigger Undo, got undoCalls=%d", undoCalls)
	}
	mu.Unlock()

	app.HandleKey(KeyEvent{Kind: KeyRune, Rune: 'u'})
	app.HandleKey(KeyEvent{Kind: KeyRune, Rune: 'R'})
	mu.Lock()
	if len(rewindCalls) != 2 || rewindCalls[1].Target != "snap:snap_pre_undo_42" || rewindCalls[1].Mode != orchestrator.RewindModeCode {
		t.Fatalf("S5: expected 'R' inside picker to redo to snap:snap_pre_undo_42, got %+v", rewindCalls)
	}
	mu.Unlock()

	// 7. Slash command /rewind opens picker; /rewind undo triggers undo.
	app.HandleKey(KeyEvent{Kind: KeyRune, Rune: 'i'}) // back to Insert
	for _, r := range "/rewind" {
		app.HandleKey(KeyEvent{Kind: KeyRune, Rune: r})
	}
	app.HandleKey(KeyEvent{Kind: KeyEnter})
	if !app.RewindPickerOpen() {
		t.Fatalf("/rewind slash command must open rewind picker")
	}
	app.HandleKey(KeyEvent{Kind: KeyEsc}) // close picker
	app.HandleKey(KeyEvent{Kind: KeyRune, Rune: 'i'})
	for _, r := range "/rewind undo" {
		app.HandleKey(KeyEvent{Kind: KeyRune, Rune: r})
	}
	app.HandleKey(KeyEvent{Kind: KeyEnter})
	mu.Lock()
	if undoCalls != 2 {
		t.Fatalf("expected 2 total undo calls after /rewind undo, got %d", undoCalls)
	}
	mu.Unlock()
}

func TestRewindPickerConversationOnlyUndoRedoHint(t *testing.T) {
	now := time.Date(2026, 12, 14, 1, 0, 0, 0, time.UTC)
	resp := orchestrator.RewindPointsResponse{
		AgentID: "agt_conv",
		LatestUndone: &store.RewindCheckpoint{
			ID:          "rwd_conv_1",
			Mode:        "conversation",
			TargetTurn:  2,
			ToSessionID: "ses_fork_conv_2",
			UndoneAt:    now.Add(-5 * time.Second).Format(time.RFC3339Nano),
		},
	}
	inline := formatRewindPointsInline(resp, now)
	if !strings.Contains(inline, "[redo]") || !strings.Contains(inline, "ses_fork_conv_2") || !strings.Contains(inline, "/rewind turn:2 --conversation") {
		t.Fatalf("Nit3: expected conversation-only redo hint in inline points:\n%s", inline)
	}
	outcome := formatRewindOutcomeLine(orchestrator.RewindResult{
		AgentID: "agt_conv",
		Undone:  true,
		Checkpoint: store.RewindCheckpoint{
			ID:          "rwd_conv_1",
			Mode:        "conversation",
			TargetTurn:  2,
			ToSessionID: "ses_fork_conv_2",
		},
		RestoredSessionID: "ses_orig_1",
	})
	if !strings.Contains(outcome, "pre_undo_session=ses_fork_conv_2") || !strings.Contains(outcome, "/rewind turn:2 --conversation") {
		t.Fatalf("Nit3: expected conversation-only redo hint in outcome line: %s", outcome)
	}

	var gotReq orchestrator.RewindRequest
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/agents/agt_conv/rewind-points":
			_ = json.NewEncoder(w).Encode(resp)
		case r.Method == http.MethodPost && r.URL.Path == "/v1/agents/agt_conv/rewind":
			_ = json.NewDecoder(r.Body).Decode(&gotReq)
			_ = json.NewEncoder(w).Encode(orchestrator.RewindResult{
				AgentID:           "agt_conv",
				Checkpoint:        store.RewindCheckpoint{ID: "rwd_conv_2", Mode: "conversation", TargetTurn: 2},
				RestoredSessionID: "ses_fork_conv_3",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/agents/agt_conv":
			_ = json.NewEncoder(w).Encode(store.AgentDetail{
				Agent: store.Agent{ID: "agt_conv", Name: "conv-worker", State: store.AgentStateSleeping, Harness: "yoke-native"},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/agents/agt_conv/logs":
			_ = json.NewEncoder(w).Encode(api.AgentLogsResponse{AgentID: "agt_conv"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	app := NewAgentAttachApp(api.NewRemoteClient(ts.URL, ""), store.AgentDetail{
		Agent: store.Agent{ID: "agt_conv", Name: "conv-worker", State: store.AgentStateIdleWarm, Harness: "yoke-native"},
	}, nil)
	app.SetNowFunc(func() time.Time { return now })
	app.onAsync = func(fn func()) { fn() }

	app.HandleKey(KeyEvent{Kind: KeyEsc}) // Insert -> Normal
	app.HandleKey(KeyEvent{Kind: KeyRune, Rune: 'u'})
	frame := app.Render(110, 20)
	if !strings.Contains(frame, "[R] Redo") || !strings.Contains(frame, "ses_fork_conv_2") {
		t.Fatalf("Nit3: expected [R] Redo conversation banner in picker:\n%s", frame)
	}
	app.HandleKey(KeyEvent{Kind: KeyRune, Rune: 'R'})
	if gotReq.Target != "turn:2" || gotReq.Mode != orchestrator.RewindModeConversation {
		t.Fatalf("Nit3: expected 'R' key to redo conversation rewind turn:2, got %+v", gotReq)
	}
}

func TestRewindPicker_ReloadsTaskFallbackChronologically(t *testing.T) {
	now := time.Date(2026, 12, 16, 4, 0, 0, 0, time.UTC)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/agents/agt_rwd_ord/rewind-points":
			_ = json.NewEncoder(w).Encode(orchestrator.RewindPointsResponse{
				AgentID: "agt_rwd_ord",
				Points: []orchestrator.RewindPoint{
					{TurnNumber: 2, TaskID: "tsk_2", PromptPreview: "Second turn", CreatedAt: now.Add(-1 * time.Minute).Format(time.RFC3339)},
					{TurnNumber: 1, TaskID: "tsk_1", PromptPreview: "First turn", CreatedAt: now.Add(-2 * time.Minute).Format(time.RFC3339)},
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/agents/agt_rwd_ord/rewind":
			_ = json.NewEncoder(w).Encode(orchestrator.RewindResult{
				AgentID:    "agt_rwd_ord",
				Checkpoint: store.RewindCheckpoint{ID: "rwd_ord_1", Mode: "both", TargetTurn: 2},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/agents/agt_rwd_ord":
			_ = json.NewEncoder(w).Encode(store.AgentDetail{
				Agent: store.Agent{ID: "agt_rwd_ord", Name: "rwd-ord", State: store.AgentStateIdleWarm, Harness: "claude-code"},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/agents/agt_rwd_ord/logs":
			// Deliberately return tasks newest-first to verify LoadHistory sorts chronologically after rewind.
			_ = json.NewEncoder(w).Encode(api.AgentLogsResponse{
				AgentID: "agt_rwd_ord",
				Tasks: []store.Task{
					{ID: "tsk_2", Status: store.TaskStatusCompleted, CreatedAt: "2026-12-16T03:59:00Z", Prompt: "REWIND_TURN_2_P", Report: "REWIND_TURN_2_R"},
					{ID: "tsk_1", Status: store.TaskStatusCompleted, CreatedAt: "2026-12-16T03:58:00Z", Prompt: "REWIND_TURN_1_P", Report: "REWIND_TURN_1_R"},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	app := NewAgentAttachApp(api.NewRemoteClient(ts.URL, ""), store.AgentDetail{
		Agent: store.Agent{ID: "agt_rwd_ord", Name: "rwd-ord", State: store.AgentStateIdleWarm, Harness: "claude-code"},
	}, nil)
	app.SetNowFunc(func() time.Time { return now })
	app.onAsync = func(fn func()) { fn() }

	app.HandleKey(KeyEvent{Kind: KeyEsc}) // Insert -> Normal
	app.HandleKey(KeyEvent{Kind: KeyRune, Rune: 'u'})
	app.HandleKey(KeyEvent{Kind: KeyEnter})

	frame := app.Render(100, 20)
	tokens := []string{"REWIND_TURN_1_P", "REWIND_TURN_1_R", "REWIND_TURN_2_P", "REWIND_TURN_2_R"}
	prev := -1
	for _, tok := range tokens {
		idx := strings.Index(frame, tok)
		if idx < 0 {
			t.Fatalf("post-rewind render missing %q:\n%s", tok, frame)
		}
		if idx <= prev {
			t.Fatalf("post-rewind render out of chronological order at %q (idx=%d <= prev=%d):\n%s", tok, idx, prev, frame)
		}
		prev = idx
	}
}
