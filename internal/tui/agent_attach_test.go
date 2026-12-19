package tui

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/api"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
)

func TestAgentAttachApp_VimModalKeybindingsAndUserLocks(t *testing.T) {
	var (
		mu             sync.Mutex
		steeredBodies  []string
		inboxBodies    []string
		execCommands   []string
		interruptCount int
	)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/agents/agt_1/steer":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			steeredBodies = append(steeredBodies, fmt.Sprint(body["body"]))
			_ = json.NewEncoder(w).Encode(orchestrator.InboxDeliverResult{
				AgentID:          "agt_1",
				Mode:             "steer",
				EffectiveMode:    "steer",
				DeliveredMidTurn: true,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/agents/agt_1/inbox":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			inboxBodies = append(inboxBodies, fmt.Sprint(body["body"]))
			_ = json.NewEncoder(w).Encode(orchestrator.InboxDeliverResult{
				AgentID:       "agt_1",
				Mode:          "follow_up",
				EffectiveMode: "follow_up",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/agents/agt_1/interrupt":
			interruptCount++
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "interrupted"})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/agents/agt_1/exec":
			var req orchestrator.ExecAgentRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			execCommands = append(execCommands, req.Command)
			_ = json.NewEncoder(w).Encode(orchestrator.ExecAgentResult{
				AgentID:           "agt_1",
				ExitCode:          0,
				Stdout:            "exec_out \x1b[31mred\x1b[0m \u202espoof\n",
				ActiveTurnWarning: "Warning: agent turn is currently running in this sandbox",
				SnapshotID:        "snap_exec_1",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/agents/agt_1":
			_ = json.NewEncoder(w).Encode(store.AgentDetail{
				Agent: store.Agent{ID: "agt_1", Name: "worker-1", State: store.AgentStateActive, Harness: "yoke-native"},
				Environment: &store.Environment{
					Kind:           store.EnvKindRemoteSandbox,
					DriverName:     "remote-drv",
					State:          "running",
					LastSnapshotID: "snap_exec_1",
				},
				Mount: &store.WorkspaceMount{IsolationLevel: "I3"},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	cli := api.NewRemoteClient(ts.URL, "")
	det := store.AgentDetail{
		Agent: store.Agent{
			ID:      "agt_1",
			Name:    "worker-1",
			State:   store.AgentStateActive,
			Harness: "yoke-native",
		},
		Environment: &store.Environment{
			Kind:           store.EnvKindRemoteSandbox,
			DriverName:     "remote-drv",
			State:          "running",
			LastSnapshotID: "snap_01",
		},
		Mount: &store.WorkspaceMount{IsolationLevel: "I3"},
	}

	app := NewAgentAttachApp(cli, det, nil)
	app.onAsync = func(fn func()) { fn() }

	// 1. Ctrl-S and Ctrl-P MUST NOT trigger steer or park in Insert mode.
	for _, r := range "draft" {
		app.HandleKey(KeyEvent{Kind: KeyRune, Rune: r})
	}
	if app.HandleKey(KeyEvent{Kind: KeyCtrlS}) || app.HandleKey(KeyEvent{Kind: KeyCtrlP}) {
		t.Fatalf("Ctrl-S/Ctrl-P must not quit or submit")
	}
	if app.ComposerText() != "draft" {
		t.Fatalf("Ctrl-S/Ctrl-P altered composer text: %q", app.ComposerText())
	}

	// 2. Ctrl-C in Insert mode clears non-empty draft (staying Insert), then second Ctrl-C drops to Normal.
	app.HandleKey(KeyEvent{Kind: KeyCtrlC})
	if app.ComposerText() != "" || app.Mode() != ModeInsert {
		t.Fatalf("first Ctrl-C in Insert: text=%q mode=%s", app.ComposerText(), app.Mode())
	}
	app.HandleKey(KeyEvent{Kind: KeyCtrlC})
	if app.Mode() != ModeNormal {
		t.Fatalf("second Ctrl-C in Insert should drop to NORMAL, got %s", app.Mode())
	}

	// 3. Ctrl-C in NORMAL mode interrupts active turn!
	app.HandleKey(KeyEvent{Kind: KeyCtrlC})
	mu.Lock()
	ic := interruptCount
	mu.Unlock()
	if ic != 1 {
		t.Fatalf("Ctrl-C in NORMAL mode interruptCount=%d want 1", ic)
	}

	// 4. 'i' returns to INSERT; typing + Enter while busy steers at next tool boundary!
	app.HandleKey(KeyEvent{Kind: KeyRune, Rune: 'i'})
	if app.Mode() != ModeInsert {
		t.Fatalf("expected INSERT mode after 'i'")
	}
	for _, r := range "check tests first" {
		app.HandleKey(KeyEvent{Kind: KeyRune, Rune: r})
	}
	app.HandleKey(KeyEvent{Kind: KeyEnter})
	mu.Lock()
	if len(steeredBodies) != 1 || steeredBodies[0] != "check tests first" {
		mu.Unlock()
		t.Fatalf("expected busy Enter to steer, got steered=%v inbox=%v", steeredBodies, inboxBodies)
	}
	mu.Unlock()

	// 5. !<cmd> while busy MUST run as separate POST /exec (NOT /steer or /inbox!) and sanitize output!
	for _, r := range "!ls -la" {
		app.HandleKey(KeyEvent{Kind: KeyRune, Rune: r})
	}
	app.HandleKey(KeyEvent{Kind: KeyEnter})
	mu.Lock()
	if len(steeredBodies) != 1 || len(inboxBodies) != 0 {
		mu.Unlock()
		t.Fatalf("!<cmd> must not be sent as steer/inbox: steered=%v inbox=%v", steeredBodies, inboxBodies)
	}
	if len(execCommands) != 1 || execCommands[0] != "ls -la" {
		mu.Unlock()
		t.Fatalf("expected !<cmd> to invoke POST /exec with 'ls -la', got %v", execCommands)
	}
	mu.Unlock()
	renderedAfterExec := app.Render(120, 30)
	if strings.Contains(renderedAfterExec, "\u202e") || !strings.Contains(renderedAfterExec, `\x1b[31mred\x1b[0m`) {
		t.Fatalf("split TUI !<cmd> output must be sanitized:\n%s", renderedAfterExec)
	}

	// 6. When sleeping/idle, Enter sends normal inbox follow_up!
	app.ApplyStreamEvent(orchestrator.AgentStreamEvent{
		Seq:        10,
		Type:       orchestrator.StreamEventLifecycle,
		AgentID:    "agt_1",
		Phase:      orchestrator.PhaseSleeping,
		AgentState: store.AgentStateSleeping,
	})
	for _, r := range "wake up and run" {
		app.HandleKey(KeyEvent{Kind: KeyRune, Rune: r})
	}
	app.HandleKey(KeyEvent{Kind: KeyEnter})
	mu.Lock()
	if len(inboxBodies) != 1 || inboxBodies[0] != "wake up and run" {
		mu.Unlock()
		t.Fatalf("expected idle/sleeping Enter to post inbox, got %v", inboxBodies)
	}
	mu.Unlock()

	// 7. Esc -> Normal -> 'q' detaches cleanly; Ctrl-D also detaches cleanly.
	app.HandleKey(KeyEvent{Kind: KeyEsc})
	if app.Mode() != ModeNormal {
		t.Fatalf("Esc should enter NORMAL mode")
	}
	if !app.HandleKey(KeyEvent{Kind: KeyRune, Rune: 'q'}) {
		t.Fatalf("'q' in NORMAL mode should detach")
	}
	if !app.HandleKey(KeyEvent{Kind: KeyCtrlD}) {
		t.Fatalf("Ctrl-D should detach")
	}

	// 8. Render sanitizes ANSI/OSC and Unicode bidi RLO controls in untrusted content.
	app.ApplyStreamEvent(orchestrator.AgentStreamEvent{
		Seq:     11,
		Type:    orchestrator.StreamEventTextDelta,
		AgentID: "agt_1",
		Text:    "evil\x1b]52;c;YQ==\x07 file_\u202egnp.exe",
	})
	rendered := app.Render(100, 24)
	if strings.Contains(rendered, "\u202e") || strings.Contains(rendered, "\x1b]52;") {
		t.Fatalf("Render leaked unsanitized escape/RLO: %q", rendered)
	}
	if !strings.Contains(rendered, `\u202e`) || !strings.Contains(rendered, `remote:remote-drv I3`) {
		t.Fatalf("Render missing escaped RLO or placement badge: %q", rendered)
	}
}

func TestAttachStartsWithSidebarHiddenAndToggleable(t *testing.T) {
	// 1. Session attach mode (HideSidebar=true) starts with showSidebar == false and FocusChat,
	// and pressing '[' in Normal mode toggles the sidebar open/closed.
	split := NewSplitAppWithOptions("/tmp", nil, true)
	if split.showSidebar {
		t.Fatalf("SplitApp attach mode must start with showSidebar == false")
	}
	if split.focus != FocusChat {
		t.Fatalf("SplitApp attach mode must start focused on FocusChat, got %v", split.focus)
	}
	split.HandleKey(KeyEvent{Kind: KeyRune, Rune: '['})
	if !split.showSidebar {
		t.Fatalf("pressing '[' in Normal mode should toggle sidebar open")
	}
	split.HandleKey(KeyEvent{Kind: KeyRune, Rune: '['})
	if split.showSidebar {
		t.Fatalf("pressing '[' again should hide sidebar")
	}

	// 2. Managed-agent attach starts with showSidebar == false and allows '[' in Normal mode.
	agentApp := NewAgentAttachApp(nil, store.AgentDetail{
		Agent: store.Agent{ID: "agt_sidebar_test", Name: "sb-test", State: store.AgentStateIdleWarm},
	}, nil)
	if agentApp.ShowSidebar() {
		t.Fatalf("AgentAttachApp must start with showSidebar == false")
	}
	beforeRender := agentApp.Render(100, 24)
	if strings.Contains(beforeRender, "Agent Info") {
		t.Fatalf("initial Render must NOT show sidebar before '[' toggle:\n%s", beforeRender)
	}
	agentApp.HandleKey(KeyEvent{Kind: KeyEsc})
	agentApp.HandleKey(KeyEvent{Kind: KeyRune, Rune: '['})
	if !agentApp.ShowSidebar() {
		t.Fatalf("pressing '[' in Normal mode should toggle AgentAttachApp sidebar open")
	}
	openRender := agentApp.Render(100, 24)
	if !strings.Contains(openRender, "Agent Info (press [ to hide)") {
		t.Fatalf("Render after '[' must show Agent Info sidebar:\n%s", openRender)
	}
	agentApp.HandleKey(KeyEvent{Kind: KeyRune, Rune: '['})
	if agentApp.ShowSidebar() {
		t.Fatalf("pressing '[' a second time should hide AgentAttachApp sidebar")
	}
	closedRender := agentApp.Render(100, 24)
	if strings.Contains(closedRender, "Agent Info") {
		t.Fatalf("Render after second '[' must hide sidebar again:\n%s", closedRender)
	}
}

func TestRunManagedAgentAttach_InlineCommandsSanitizationAndKeepAlive(t *testing.T) {
	var (
		mu              sync.Mutex
		keepAliveCalls  int
		keepAliveRel    int
		promoteRef      string
		interruptCalled bool
	)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/agents/my-agent":
			_ = json.NewEncoder(w).Encode(store.AgentDetail{
				Agent: store.Agent{
					ID:           "agt_inline_1",
					Name:         "my-agent",
					State:        store.AgentStateIdleWarm,
					Harness:      "yoke-native",
					TotalCostUSD: 0.0123,
				},
				Environment: &store.Environment{
					Kind:           store.EnvKindRemoteSandbox,
					DriverName:     "drv1",
					State:          "running",
					LastSnapshotID: "snap_99",
				},
				Mount: &store.WorkspaceMount{IsolationLevel: "I3"},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/agents/agt_inline_1":
			_ = json.NewEncoder(w).Encode(store.AgentDetail{
				Agent: store.Agent{
					ID:           "agt_inline_1",
					Name:         "my-agent",
					State:        store.AgentStateIdleWarm,
					Harness:      "yoke-native",
					TotalCostUSD: 0.0123,
				},
				Environment: &store.Environment{
					Kind:           store.EnvKindRemoteSandbox,
					DriverName:     "drv1",
					State:          "running",
					LastSnapshotID: "snap_99",
				},
				Mount: &store.WorkspaceMount{IsolationLevel: "I3"},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/agents/agt_inline_1/logs":
			_ = json.NewEncoder(w).Encode(api.AgentLogsResponse{
				AgentID:        "agt_inline_1",
				Name:           "my-agent",
				State:          store.AgentStateIdleWarm,
				LifecyclePhase: orchestrator.PhaseIdleWarm,
				Messages: []api.AgentLogMessage{
					{ID: 1, Role: "model", Text: "prior \x1b[31mred\x1b[0m \u202espoof.sh"},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/agents/agt_inline_1/events":
			w.Header().Set("Content-Type", "text/event-stream")
			flusher, _ := w.(http.Flusher)
			ev, _ := json.Marshal(orchestrator.AgentStreamEvent{
				Seq:        1,
				Type:       orchestrator.StreamEventLifecycle,
				AgentID:    "agt_inline_1",
				Phase:      orchestrator.PhaseIdleWarm,
				AgentState: store.AgentStateIdleWarm,
			})
			_, _ = fmt.Fprintf(w, "id: 1\nevent: agent\ndata: %s\n\n", ev)
			if flusher != nil {
				flusher.Flush()
			}
			<-r.Context().Done()
		case r.Method == http.MethodGet && r.URL.Path == "/v1/agents/agt_inline_1/diff":
			_ = json.NewEncoder(w).Encode(workspace.DiffReport{
				WorkspaceID:         "ws_1",
				BaseSnapshotID:      "snap_0",
				CandidateSnapshotID: "snap_99",
				Changes:             []workspace.FileChange{{Action: "add", Path: "bad_\u202egnp.exe"}},
				Patch:               "+line with \x1b]52;c;YQ==\x07 and \u2066iso\u2069\n",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/agents/agt_inline_1/promote":
			var req api.PromoteAgentRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			promoteRef = req.Branch
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(workspace.ExportResult{
				WorkspaceID: "ws_1",
				TargetRef:   "refs/heads/" + req.Branch,
				CommitOID:   "abc123",
				Format:      workspace.ExportFormatBranch,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/agents/agt_inline_1/interrupt":
			mu.Lock()
			interruptCalled = true
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "interrupted"})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/agents/agt_inline_1/keepalive":
			mu.Lock()
			keepAliveCalls++
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(orchestrator.KeepAliveLease{
				AgentID:    "agt_inline_1",
				LeaseID:    "kal_test_1",
				TTLSeconds: 60,
			})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/agents/agt_inline_1/keepalive":
			mu.Lock()
			keepAliveRel++
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"released": true})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/agents/agt_inline_1/exec":
			var req orchestrator.ExecAgentRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			_ = json.NewEncoder(w).Encode(orchestrator.ExecAgentResult{
				AgentID:    "agt_inline_1",
				ExitCode:   0,
				Stdout:     "inline_exec_ok \x1b[32mgreen\x1b[0m \x1b]52;c;YQ==\x07 \u202erlo\n",
				SnapshotID: "snap_inline_exec",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	cli := api.NewRemoteClient(ts.URL, "")
	inBuf := bytes.NewBufferString("/status\n/diff\n/promote feat/test-out\n/interrupt\n/keepalive on\n!ls -la\n/detach\n")
	var outBuf bytes.Buffer

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := RunManagedAgentAttach(ctx, cli, ManagedAgentAttachOptions{
		Target: "my-agent",
		Inline: true,
		In:     inBuf,
		Out:    &outBuf,
	}); err != nil {
		t.Fatalf("RunManagedAgentAttach: %v", err)
	}

	out := outBuf.String()
	// Verify history + diff sanitized (zero raw RLO, isolate, or OSC 52)!
	for _, rawBad := range []string{"\u202e", "\u2066", "\u2069", "\x1b]52;"} {
		if strings.Contains(out, rawBad) {
			t.Fatalf("inline attach output leaked raw control %q:\n%s", rawBad, out)
		}
	}
	for _, want := range []string{
		`prior \x1b[31mred\x1b[0m \u202espoof.sh`,
		`bad_\u202egnp.exe`,
		`\u2066iso\u2069`,
		"Promoted workspace ws_1 -> refs/heads/feat/test-out",
		"Interrupted active turn on agt_inline_1",
		"KeepAlive ON (lease kal_test_1",
		"$ ls -la",
		`inline_exec_ok \x1b[32mgreen\x1b[0m \x1b]52;c;YQ==\x07 \u202erlo`,
		"Detached from my-agent (agt_inline_1); agent continues running in yoke serve",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("inline attach output missing %q:\n%s", want, out)
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if promoteRef != "feat/test-out" || !interruptCalled || keepAliveCalls < 1 || keepAliveRel < 1 {
		t.Fatalf("unexpected side effects: promote=%q interrupt=%v ka=%d kaRel=%d", promoteRef, interruptCalled, keepAliveCalls, keepAliveRel)
	}
}

func TestRunManagedAgentAttach_InlineGapResyncPrintsMarkerAndTail(t *testing.T) {
	var (
		mu        sync.Mutex
		logsCalls int
		sseCalls  int
	)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/agents/agt_gap_1":
			_ = json.NewEncoder(w).Encode(store.AgentDetail{
				Agent: store.Agent{ID: "agt_gap_1", Name: "gap-agent", State: store.AgentStateIdleWarm, Harness: "yoke-native"},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/agents/agt_gap_1/logs":
			mu.Lock()
			logsCalls++
			callNum := logsCalls
			mu.Unlock()
			msgs := []api.AgentLogMessage{}
			if callNum >= 2 {
				msgs = []api.AgentLogMessage{{ID: 9, Role: "model", Text: "recovered_tail_message_\u202eok"}}
			}
			_ = json.NewEncoder(w).Encode(api.AgentLogsResponse{
				AgentID:        "agt_gap_1",
				Name:           "gap-agent",
				State:          store.AgentStateIdleWarm,
				LifecyclePhase: orchestrator.PhaseIdleWarm,
				StreamEpoch:    "ep_new",
				LastStreamSeq:  400,
				Messages:       msgs,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/agents/agt_gap_1/events":
			w.Header().Set("Content-Type", "text/event-stream")
			flusher, _ := w.(http.Flusher)
			mu.Lock()
			sseCalls++
			c := sseCalls
			mu.Unlock()
			if c == 1 {
				// Emit an evicted gap marker (simulating missed events 10..400)!
				ev, _ := json.Marshal(orchestrator.AgentStreamEvent{
					Epoch:          "ep_new",
					Seq:            400,
					Type:           orchestrator.StreamEventGap,
					AgentID:        "agt_gap_1",
					Reason:         orchestrator.GapReasonEvicted,
					MissedAfterSeq: 10,
					CurrentSeq:     400,
				})
				_, _ = fmt.Fprintf(w, "id: ep_new:400\nevent: agent\ndata: %s\n\n", ev)
				if flusher != nil {
					flusher.Flush()
				}
			}
			<-r.Context().Done()
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	cli := api.NewRemoteClient(ts.URL, "")
	pr, pw := newPipePair(t)
	var outBuf bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- RunManagedAgentAttach(ctx, cli, ManagedAgentAttachOptions{
			Target: "agt_gap_1",
			Inline: true,
			In:     pr,
			Out:    &outBuf,
		})
	}()

	// Wait briefly for SSE gap handling & /logs refetch to complete, then detach cleanly.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := logsCalls
		mu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	_, _ = pw.Write([]byte("/detach\n"))
	_ = pw.Close()

	if err := <-done; err != nil {
		t.Fatalf("RunManagedAgentAttach: %v", err)
	}
	out := outBuf.String()
	if !strings.Contains(out, "390 events missed (reason=evicted)") {
		t.Fatalf("expected visible evicted gap marker in inline output:\n%s", out)
	}
	if !strings.Contains(out, `recovered_tail_message_\u202eok`) {
		t.Fatalf("expected refetched sanitized tail message printed in inline output:\n%s", out)
	}
	if strings.Contains(out, "\u202e") {
		t.Fatalf("inline gap resync leaked raw RLO control")
	}
}

func TestAgentAttachApp_CtrlCCancelsRunningExecWithoutInterruptingTurn(t *testing.T) {
	var (
		mu             sync.Mutex
		interruptCount int
		execStarted    = make(chan struct{}, 1)
		execCancelled  = make(chan struct{}, 1)
	)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/agents/agt_1/interrupt":
			mu.Lock()
			interruptCount++
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "interrupted"})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/agents/agt_1/exec":
			_, _ = io.Copy(io.Discard, r.Body)
			select {
			case execStarted <- struct{}{}:
			default:
			}
			<-r.Context().Done()
			select {
			case execCancelled <- struct{}{}:
			default:
			}
			w.WriteHeader(http.StatusRequestTimeout)
		default:
			http.NotFound(w, r)
		}
	}))
	defer func() {
		ts.CloseClientConnections()
		ts.Close()
	}()

	cli := api.NewRemoteClient(ts.URL, "")
	det := store.AgentDetail{
		Agent: store.Agent{ID: "agt_1", Name: "worker-1", State: store.AgentStateActive, Harness: "yoke-native"},
	}
	app := NewAgentAttachApp(cli, det, nil)
	var wg sync.WaitGroup
	app.onAsync = func(fn func()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			fn()
		}()
	}

	// Launch a long-running !<cmd> while agent turn is active.
	for _, r := range "!sleep 60" {
		app.HandleKey(KeyEvent{Kind: KeyRune, Rune: r})
	}
	app.HandleKey(KeyEvent{Kind: KeyEnter})

	select {
	case <-execStarted:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for !<cmd> exec request to start")
	}

	// Switch to NORMAL mode and press Ctrl-C: MUST cancel !<cmd> and MUST NOT call /interrupt!
	app.HandleKey(KeyEvent{Kind: KeyEsc})
	if app.Mode() != ModeNormal {
		t.Fatalf("expected NORMAL mode")
	}
	app.HandleKey(KeyEvent{Kind: KeyCtrlC})

	select {
	case <-execCancelled:
	case <-time.After(3 * time.Second):
		t.Fatalf("Ctrl-C did not cancel running !<cmd> context")
	}
	wg.Wait()

	mu.Lock()
	ic := interruptCount
	mu.Unlock()
	if ic != 0 {
		t.Fatalf("Ctrl-C while !<cmd> running must NOT interrupt active agent turn (interruptCount=%d)", ic)
	}
	rendered := app.Render(100, 24)
	if !strings.Contains(rendered, "Exec cancelled") {
		t.Fatalf("expected 'Exec cancelled' in rendered output:\n%s", rendered)
	}

	// Now that no !<cmd> is running, Ctrl-C in NORMAL mode MUST still interrupt the active turn!
	app.HandleKey(KeyEvent{Kind: KeyCtrlC})
	wg.Wait()
	mu.Lock()
	ic = interruptCount
	mu.Unlock()
	if ic != 1 {
		t.Fatalf("Ctrl-C in NORMAL mode with no active !<cmd> should interrupt turn (interruptCount=%d)", ic)
	}
}

func newPipePair(t *testing.T) (*bytesPipeReader, *bytesPipeWriter) {
	t.Helper()
	pr, pw := newSyncPipe()
	return pr, pw
}

type bytesPipeReader struct{ r *syncPipe }
type bytesPipeWriter struct{ w *syncPipe }
type syncPipe struct {
	mu     sync.Mutex
	cond   *sync.Cond
	buf    bytes.Buffer
	closed bool
}

func newSyncPipe() (*bytesPipeReader, *bytesPipeWriter) {
	p := &syncPipe{}
	p.cond = sync.NewCond(&p.mu)
	return &bytesPipeReader{r: p}, &bytesPipeWriter{w: p}
}

func (r *bytesPipeReader) Read(p []byte) (int, error) {
	r.r.mu.Lock()
	defer r.r.mu.Unlock()
	for r.r.buf.Len() == 0 && !r.r.closed {
		r.r.cond.Wait()
	}
	if r.r.buf.Len() == 0 && r.r.closed {
		return 0, io.EOF
	}
	return r.r.buf.Read(p)
}

func (w *bytesPipeWriter) Write(p []byte) (int, error) {
	w.w.mu.Lock()
	defer w.w.mu.Unlock()
	n, err := w.w.buf.Write(p)
	w.w.cond.Broadcast()
	return n, err
}

func (w *bytesPipeWriter) Close() error {
	w.w.mu.Lock()
	defer w.w.mu.Unlock()
	w.w.closed = true
	w.w.cond.Broadcast()
	return nil
}

func TestAgentAttachApp_ForwardsExpectedTurnOnInterruptAndCtrlC(t *testing.T) {
	var (
		mu            sync.Mutex
		expectedTurns []int
		detailTurnSeq = 4
	)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/agents/agt_turn/interrupt":
			var req api.InterruptAgentRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			expectedTurns = append(expectedTurns, req.ExpectedTurn)
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "interrupted"})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/agents/agt_turn":
			_ = json.NewEncoder(w).Encode(store.AgentDetail{
				Agent:          store.Agent{ID: "agt_turn", Name: "turn-worker", State: store.AgentStateActive, Harness: "yoke-native"},
				CurrentTurnSeq: detailTurnSeq,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	cli := api.NewRemoteClient(ts.URL, "")
	det := store.AgentDetail{
		Agent:          store.Agent{ID: "agt_turn", Name: "turn-worker", State: store.AgentStateActive, Harness: "yoke-native"},
		CurrentTurnSeq: 2,
	}
	app := NewAgentAttachApp(cli, det, nil)
	app.onAsync = func(fn func()) { fn() }

	if app.TurnSeq() != 2 {
		t.Fatalf("initial TurnSeq() = %d, want 2", app.TurnSeq())
	}

	// 1. Ctrl-C in NORMAL mode sends expected_turn=2 (from GetAgent CurrentTurnSeq).
	app.HandleKey(KeyEvent{Kind: KeyEsc})
	app.HandleKey(KeyEvent{Kind: KeyCtrlC})

	// 2. SSE event advances turn_seq -> 3; /interrupt in INSERT mode sends expected_turn=3.
	app.ApplyStreamEvent(orchestrator.AgentStreamEvent{
		Epoch:   "ep1",
		Seq:     5,
		Type:    orchestrator.StreamEventRunStart,
		AgentID: "agt_turn",
		TurnSeq: 3,
	})
	if app.TurnSeq() != 3 {
		t.Fatalf("after SSE TurnSeq() = %d, want 3", app.TurnSeq())
	}
	app.HandleKey(KeyEvent{Kind: KeyRune, Rune: 'i'})
	for _, r := range "/interrupt" {
		app.HandleKey(KeyEvent{Kind: KeyRune, Rune: r})
	}
	app.HandleKey(KeyEvent{Kind: KeyEnter})

	// 3. After /interrupt refreshed detail (CurrentTurnSeq=4), Ctrl-C sends expected_turn=4.
	if app.TurnSeq() != 4 {
		t.Fatalf("after GetAgent refresh TurnSeq() = %d, want 4", app.TurnSeq())
	}
	app.HandleKey(KeyEvent{Kind: KeyEsc})
	app.HandleKey(KeyEvent{Kind: KeyCtrlC})

	mu.Lock()
	got := append([]int(nil), expectedTurns...)
	mu.Unlock()
	want := []int{2, 3, 4}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Fatalf("interrupt expected_turn sequence = %v, want %v", got, want)
	}
}

func TestAgentAttachApp_CtrlC409ResyncsTurnSeq(t *testing.T) {
	var (
		mu       sync.Mutex
		attempts []int
	)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/agents/agt_409/interrupt":
			var req api.InterruptAgentRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			attempts = append(attempts, req.ExpectedTurn)
			if req.ExpectedTurn != 2 {
				w.WriteHeader(http.StatusConflict)
				_ = json.NewEncoder(w).Encode(map[string]string{
					"error": "interrupt expected_turn does not match active turn: expected_turn=1 does not match active turn 2",
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "interrupted"})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/agents/agt_409":
			_ = json.NewEncoder(w).Encode(store.AgentDetail{
				Agent:          store.Agent{ID: "agt_409", Name: "conflict-worker", State: store.AgentStateActive, Harness: "yoke-native"},
				CurrentTurnSeq: 2,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	cli := api.NewRemoteClient(ts.URL, "")
	app := NewAgentAttachApp(cli, store.AgentDetail{
		Agent:          store.Agent{ID: "agt_409", Name: "conflict-worker", State: store.AgentStateActive, Harness: "yoke-native"},
		CurrentTurnSeq: 1,
	}, nil)
	app.onAsync = func(fn func()) { fn() }

	// First Ctrl-C sends stale expected_turn=1 -> gets 409 -> refreshes GetAgent -> TurnSeq becomes 2!
	app.HandleKey(KeyEvent{Kind: KeyEsc})
	app.HandleKey(KeyEvent{Kind: KeyCtrlC})
	if app.TurnSeq() != 2 {
		t.Fatalf("TurnSeq after 409 conflict refresh = %d, want 2", app.TurnSeq())
	}
	rendered := app.Render(120, 24)
	if !strings.Contains(rendered, "expected_turn") {
		t.Fatalf("expected 409 mismatch toast after stale Ctrl-C:\n%s", rendered)
	}

	// Second Ctrl-C now sends expected_turn=2 -> succeeds with 200 OK!
	app.HandleKey(KeyEvent{Kind: KeyCtrlC})
	mu.Lock()
	got := append([]int(nil), attempts...)
	mu.Unlock()
	if len(got) != 2 || got[0] != 1 || got[1] != 2 {
		t.Fatalf("interrupt attempts = %v, want [1 2]", got)
	}
}

func TestAgentAttach_RawTTYFrameCRLFAndDeduplication(t *testing.T) {
	raw := formatRawTTYFrame("line1\nline2\r\nline3")
	if raw != "line1\r\nline2\r\nline3" {
		t.Fatalf("formatRawTTYFrame = %q, want CRLF without doubled CR", raw)
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] == '\n' && (i == 0 || raw[i-1] != '\r') {
			t.Fatalf("found bare LF at index %d in %q", i, raw)
		}
	}

	var buf bytes.Buffer
	w := &rawTTYFrameWriter{out: &buf}
	wrote, err := w.WriteFrame("a\nb", 80, 24, false)
	if err != nil || !wrote {
		t.Fatalf("first WriteFrame: wrote=%v err=%v", wrote, err)
	}
	firstLen := buf.Len()
	if firstLen == 0 || buf.String() != "a\r\nb" {
		t.Fatalf("first buffer = %q, want %q", buf.String(), "a\r\nb")
	}

	// Identical consecutive frame (e.g. 250ms idle tick) must write 0 bytes.
	wrote, err = w.WriteFrame("a\nb", 80, 24, false)
	if err != nil || wrote || buf.Len() != firstLen {
		t.Fatalf("duplicate WriteFrame: wrote=%v err=%v len=%d want %d", wrote, err, buf.Len(), firstLen)
	}

	// Force redraw (e.g. SIGWINCH) writes even when content matches.
	wrote, err = w.WriteFrame("a\nb", 80, 24, true)
	if err != nil || !wrote || buf.Len() != 2*firstLen {
		t.Fatalf("forced WriteFrame: wrote=%v err=%v len=%d want %d", wrote, err, buf.Len(), 2*firstLen)
	}

	// Changed content writes immediately.
	wrote, err = w.WriteFrame("a\nc", 80, 24, false)
	if err != nil || !wrote {
		t.Fatalf("changed WriteFrame: wrote=%v err=%v", wrote, err)
	}
}

func TestAgentAttach_RenderExactRowCountWithMultilineErrorAndStatus(t *testing.T) {
	detail := store.AgentDetail{
		Agent: store.Agent{
			ID:      "agt_flicker_test",
			Name:    "demo\nname",
			State:   store.AgentStateIdleWarm,
			Harness: "yoke-native",
		},
		Environment: &store.Environment{
			ID:             "env_1",
			Kind:           store.EnvKindRemoteSandbox,
			DriverName:     "remote",
			State:          "running",
			LastSnapshotID: "snap_1234",
			LastError:      "line one of error\nline two of error\nline three",
		},
	}
	app := NewAgentAttachApp(nil, detail, nil)
	app.mu.Lock()
	app.liveStatus = "running tool\nwith newline"
	app.toastMsg = "toast\nwith newline"
	app.toastExpiresAt = time.Now().Add(5 * time.Second)
	app.composerRunes = []rune("draft\nline2")
	app.mu.Unlock()

	for _, dims := range [][2]int{{80, 24}, {120, 35}, {30, 8}} {
		cols, rows := dims[0], dims[1]
		frame := app.Render(cols, rows)
		gotNewlines := strings.Count(frame, "\n")
		if gotNewlines != rows-1 {
			t.Fatalf("Render(%d,%d) emitted %d newlines (%d lines), want %d newlines (%d exact rows)",
				cols, rows, gotNewlines, gotNewlines+1, rows-1, rows)
		}
		raw := formatRawTTYFrame(frame)
		if strings.Count(raw, "\r\n") != rows-1 {
			t.Fatalf("formatRawTTYFrame(%d,%d) CRLF count = %d, want %d", cols, rows, strings.Count(raw, "\r\n"), rows-1)
		}
	}
}

func TestLoadHistory_TaskFallbackChronologicalOrder(t *testing.T) {
	detail := store.AgentDetail{
		Agent: store.Agent{
			ID:      "agt_remote_modeb",
			Name:    "remote-demo",
			State:   store.AgentStateIdleWarm,
			Harness: "claude-code",
		},
	}
	app := NewAgentAttachApp(nil, detail, nil)

	// Feed tasks in newest-first API order (with empty Messages, as on remote Mode B agents).
	// Include identical CreatedAt tie-breaking and a failed task.
	app.LoadHistory(api.AgentLogsResponse{
		AgentID:        "agt_remote_modeb",
		Name:           "remote-demo",
		State:          store.AgentStateIdleWarm,
		LifecyclePhase: orchestrator.PhaseIdleWarm,
		Tasks: []store.Task{
			{
				ID:        "tsk_3",
				Status:    store.TaskStatusCompleted,
				CreatedAt: "2026-12-16T03:00:03Z",
				Prompt:    "TURN_3_PROMPT",
				Report:    "TURN_3_REPORT",
			},
			{
				ID:        "tsk_2b",
				Status:    store.TaskStatusFailed,
				CreatedAt: "2026-12-16T03:00:02Z",
				Prompt:    "TURN_2B_PROMPT",
				Report:    "TURN_2B_ERROR",
			},
			{
				ID:        "tsk_2a",
				Status:    store.TaskStatusCompleted,
				CreatedAt: "2026-12-16T03:00:02Z",
				Prompt:    "TURN_2A_PROMPT",
				Report:    "TURN_2A_REPORT",
			},
			{
				ID:        "tsk_1",
				Status:    store.TaskStatusCompleted,
				CreatedAt: "2026-12-16T03:00:01Z",
				Prompt:    "TURN_1_PROMPT",
				Report:    "TURN_1_REPORT",
			},
		},
	})

	app.mu.Lock()
	entries := append([]agentAttachEntry(nil), app.entries...)
	app.mu.Unlock()

	want := []agentAttachEntry{
		{Kind: "user", Text: "TURN_1_PROMPT"},
		{Kind: "assistant", Text: "TURN_1_REPORT"},
		{Kind: "user", Text: "TURN_2A_PROMPT"},
		{Kind: "assistant", Text: "TURN_2A_REPORT"},
		{Kind: "user", Text: "TURN_2B_PROMPT"},
		{Kind: "error", Text: "TURN_2B_ERROR"},
		{Kind: "user", Text: "TURN_3_PROMPT"},
		{Kind: "assistant", Text: "TURN_3_REPORT"},
	}
	if len(entries) != len(want) {
		t.Fatalf("LoadHistory entries len=%d, want %d: %+v", len(entries), len(want), entries)
	}
	for i := range want {
		if entries[i] != want[i] {
			t.Fatalf("entry[%d] = %+v, want %+v", i, entries[i], want[i])
		}
	}

	// Render in a tall viewport: oldest at top, newest at bottom right above composer.
	fullFrame := app.Render(100, 20)
	positions := []string{"TURN_1_PROMPT", "TURN_1_REPORT", "TURN_2A_PROMPT", "TURN_2B_ERROR", "TURN_3_PROMPT", "TURN_3_REPORT"}
	lastIdx := -1
	for _, tok := range positions {
		idx := strings.Index(fullFrame, tok)
		if idx < 0 {
			t.Fatalf("fullFrame missing %q:\n%s", tok, fullFrame)
		}
		if idx <= lastIdx {
			t.Fatalf("fullFrame out of chronological order at %q (idx=%d <= prev=%d):\n%s", tok, idx, lastIdx, fullFrame)
		}
		lastIdx = idx
	}

	// Render in a constrained viewport (viewH = 8 - 4 = 4 rows):
	// the newest turn MUST stay visible right above the input box while oldest scrolls off top.
	compactFrame := app.Render(100, 8)
	if !strings.Contains(compactFrame, "TURN_3_PROMPT") || !strings.Contains(compactFrame, "TURN_3_REPORT") {
		t.Fatalf("compact viewport must display newest turn (TURN_3) above input box:\n%s", compactFrame)
	}
	if strings.Contains(compactFrame, "TURN_1_PROMPT") {
		t.Fatalf("compact viewport should scroll oldest turn (TURN_1) off top:\n%s", compactFrame)
	}
}

func TestRunManagedAgentAttach_InlineTaskFallbackAndGapResyncChronologicalOrder(t *testing.T) {
	var (
		mu        sync.Mutex
		logsCalls int
		sseCalls  int
	)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/agents/agt_inline_tasks":
			_ = json.NewEncoder(w).Encode(store.AgentDetail{
				Agent: store.Agent{ID: "agt_inline_tasks", Name: "inline-tasks", State: store.AgentStateIdleWarm, Harness: "claude-code"},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/agents/agt_inline_tasks/logs":
			mu.Lock()
			logsCalls++
			callNum := logsCalls
			mu.Unlock()
			// Deliberately return tasks in newest-first order to prove inline catchup
			// and gap-resync sort chronologically independent of API order.
			tasks := []store.Task{
				{ID: "tsk_3", Status: store.TaskStatusCompleted, CreatedAt: "2026-12-16T03:00:03Z", Prompt: "INIT_P3", Report: "INIT_R3"},
				{ID: "tsk_2", Status: store.TaskStatusCompleted, CreatedAt: "2026-12-16T03:00:02Z", Prompt: "INIT_P2", Report: "INIT_R2"},
				{ID: "tsk_1", Status: store.TaskStatusCompleted, CreatedAt: "2026-12-16T03:00:01Z", Prompt: "INIT_P1", Report: "INIT_R1"},
			}
			if callNum >= 2 {
				tasks = []store.Task{
					{ID: "tsk_5", Status: store.TaskStatusCompleted, CreatedAt: "2026-12-16T03:00:05Z", Prompt: "RESYNC_P5", Report: "RESYNC_R5"},
					{ID: "tsk_4", Status: store.TaskStatusCompleted, CreatedAt: "2026-12-16T03:00:04Z", Prompt: "RESYNC_P4", Report: "RESYNC_R4"},
				}
			}
			_ = json.NewEncoder(w).Encode(api.AgentLogsResponse{
				AgentID:        "agt_inline_tasks",
				Name:           "inline-tasks",
				State:          store.AgentStateIdleWarm,
				LifecyclePhase: orchestrator.PhaseIdleWarm,
				StreamEpoch:    "ep_inline",
				LastStreamSeq:  100,
				Tasks:          tasks,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/agents/agt_inline_tasks/events":
			w.Header().Set("Content-Type", "text/event-stream")
			flusher, _ := w.(http.Flusher)
			mu.Lock()
			sseCalls++
			c := sseCalls
			mu.Unlock()
			if c == 1 {
				ev, _ := json.Marshal(orchestrator.AgentStreamEvent{
					Epoch:          "ep_inline",
					Seq:            200,
					Type:           orchestrator.StreamEventGap,
					AgentID:        "agt_inline_tasks",
					Reason:         orchestrator.GapReasonEvicted,
					MissedAfterSeq: 100,
					CurrentSeq:     200,
				})
				_, _ = fmt.Fprintf(w, "id: ep_inline:200\nevent: agent\ndata: %s\n\n", ev)
				if flusher != nil {
					flusher.Flush()
				}
			}
			<-r.Context().Done()
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	cli := api.NewRemoteClient(ts.URL, "")
	pr, pw := newPipePair(t)
	var outBuf bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- RunManagedAgentAttach(ctx, cli, ManagedAgentAttachOptions{
			Target: "agt_inline_tasks",
			Inline: true,
			In:     pr,
			Out:    &outBuf,
		})
	}()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := logsCalls
		mu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	_, _ = pw.Write([]byte("/detach\n"))
	_ = pw.Close()

	if err := <-done; err != nil {
		t.Fatalf("RunManagedAgentAttach: %v", err)
	}

	out := outBuf.String()
	orderedTokens := []string{
		"INIT_P1", "INIT_R1",
		"INIT_P2", "INIT_R2",
		"INIT_P3", "INIT_R3",
		"RESYNC_P4", "RESYNC_R4",
		"RESYNC_P5", "RESYNC_R5",
	}
	prev := -1
	for _, tok := range orderedTokens {
		idx := strings.Index(out, tok)
		if idx < 0 {
			t.Fatalf("inline output missing %q:\n%s", tok, out)
		}
		if idx <= prev {
			t.Fatalf("inline output out of chronological order at %q (idx=%d <= prev=%d):\n%s", tok, idx, prev, out)
		}
		prev = idx
	}
}

func TestAgentAttach_SharedCommandTableAndDoubleSlashEscape(t *testing.T) {
	var (
		mu       sync.Mutex
		inboxReq []string
	)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/agents/agt_cmd_esc/inbox":
			var req struct {
				Body string `json:"body"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			inboxReq = append(inboxReq, req.Body)
			mu.Unlock()
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "queued"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	cli := api.NewRemoteClient(ts.URL, "")
	det := store.AgentDetail{
		Agent: store.Agent{ID: "agt_cmd_esc", Name: "esc-worker", State: store.AgentStateIdleWarm, Harness: "yoke-native"},
	}
	app := NewAgentAttachApp(cli, det, nil)
	app.onAsync = func(fn func()) { fn() }

	typeLine := func(s string) {
		for _, r := range s {
			app.HandleKey(KeyEvent{Kind: KeyRune, Rune: r})
		}
		app.HandleKey(KeyEvent{Kind: KeyEnter})
	}

	// Unknown slash command must NEVER reach /inbox.
	typeLine("/bogus")
	// /help renders canonical shared help text (including //<text> escape).
	typeLine("/help")
	// //foo unescapes to literal "/foo" and posts to /inbox.
	typeLine("//foo")

	mu.Lock()
	got := append([]string(nil), inboxReq...)
	mu.Unlock()
	if len(got) != 1 || got[0] != "/foo" {
		t.Fatalf("inbox bodies = %v, want [\"/foo\"]", got)
	}
	frame := app.Render(120, 40)
	if !strings.Contains(frame, "Unknown command") {
		t.Fatalf("expected unknown command notice in TUI render:\n%s", frame)
	}
	if !strings.Contains(frame, "//<text>") {
		t.Fatalf("expected shared //<text> help entry in TUI render:\n%s", frame)
	}
}
