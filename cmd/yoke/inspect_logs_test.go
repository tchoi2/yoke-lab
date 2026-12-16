package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/api"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/sessionmanager"
	"github.com/tchoi2/yoke/internal/store"
)

func TestWriteAgentInspectConciseDefaultVsVerboseAndColor(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	fullSHA256 := strings.Repeat("ab", 32) // 64-char lowercase hex OID
	shortSHA := fullSHA256[:12]

	detail := store.AgentDetail{
		Agent: store.Agent{
			ID:                  "agt_polish_1",
			Name:                "polish-worker",
			Kind:                "worker",
			Harness:             "yoke-native",
			Origin:              store.AgentOriginManaged,
			StateSource:         store.StateSourceSupervised,
			State:               store.AgentStateIdleWarm,
			ActiveSessionID:     "ses_internal_99",
			TotalCostUSD:        0,
			CostUntracked:       true,
			CostUntrackedModels: []string{"gw/custom-vl"},
		},
		Mount: &store.WorkspaceMount{
			WorkspaceID:    "ws_agt_polish_1",
			EnvironmentID:  "env_agt_polish_1",
			IsolationLevel: "I3",
			AccessMode:     "rw",
		},
		Environment: &store.Environment{
			ID:             "env_agt_polish_1",
			WorkspaceID:    "ws_agt_polish_1",
			Kind:           store.EnvKindRemoteSandbox,
			DriverName:     "remote-drv",
			SandboxID:      "sb_polish_1",
			RemoteRef:      "ref_internal_1",
			LastSnapshotID: "snap_01",
			EgressProfile:  "restricted",
			RepoRef:        fullSHA256,
			State:          "running",
		},
		Tasks: []store.Task{
			{
				ID:        "tsk_1",
				AgentID:   "agt_polish_1",
				Status:    store.TaskStatusCompleted,
				Prompt:    "Analyze the repository layout and report all failing tests cleanly",
				CreatedAt: now.Add(-2 * time.Minute).Format(time.RFC3339Nano),
			},
		},
	}

	// 1. Default non-verbose, non-TTY: concise short SHA, relative time, prompt preview, untracked cost, no internal IDs, no ANSI.
	var defBuf bytes.Buffer
	writeAgentInspectWithOptions(&defBuf, detail, agentInspectOptions{
		Verbose: false,
		Color:   false,
		Now:     now,
	})
	defOut := defBuf.String()
	for _, want := range []string{
		"Agent:   agt_polish_1 (polish-worker)",
		"Cost: untracked (gw/custom-vl)",
		"Environment: kind=remote_sandbox state=running",
		"Isolation:     I3 (rw)",
		"Repo ref:      " + shortSHA,
		"tsk_1 [completed] 2m ago  Analyze the repository layout",
	} {
		if !strings.Contains(defOut, want) {
			t.Fatalf("default inspect missing %q:\n%s", want, defOut)
		}
	}
	for _, hidden := range []string{
		"ws_agt_polish_1",
		"env_agt_polish_1",
		"ref_internal_1",
		"ses_internal_99",
		fullSHA256,
		"\x1b[",
	} {
		if strings.Contains(defOut, hidden) {
			t.Fatalf("default inspect should NOT contain %q:\n%s", hidden, defOut)
		}
	}

	// 2. Verbose mode: full internal IDs, full 64-char SHA, full RFC3339 timestamp, Mount line.
	var verbBuf bytes.Buffer
	writeAgentInspectWithOptions(&verbBuf, detail, agentInspectOptions{
		Verbose: true,
		Color:   false,
		Now:     now,
	})
	verbOut := verbBuf.String()
	for _, want := range []string{
		"Session: ses_internal_99",
		"Environment: env_agt_polish_1 kind=remote_sandbox state=running",
		"Remote ref:    ref_internal_1",
		"Workspace:     ws_agt_polish_1",
		"Repo ref:      " + fullSHA256,
		"Mount:   ws=ws_agt_polish_1 env=env_agt_polish_1 isolation=I3 mode=rw",
		now.Add(-2 * time.Minute).Format(time.RFC3339Nano),
	} {
		if !strings.Contains(verbOut, want) {
			t.Fatalf("verbose inspect missing %q:\n%s", want, verbOut)
		}
	}

	// 3. Color badge only when Color=true; NO_COLOR suppresses shouldUseColor.
	var colBuf bytes.Buffer
	writeAgentInspectWithOptions(&colBuf, detail, agentInspectOptions{
		Verbose: false,
		Color:   true,
		Now:     now,
	})
	if !strings.Contains(colBuf.String(), "\x1b[36midle_warm\x1b[0m") {
		t.Fatalf("expected colored state badge when Color=true, got:\n%q", colBuf.String())
	}
	t.Setenv("NO_COLOR", "1")
	if shouldUseColor(&colBuf) {
		t.Fatal("shouldUseColor must return false for non-TTY buffer and when NO_COLOR is set")
	}
}

func TestFormatCostDisplayAndStatusUntrackedVisibility(t *testing.T) {
	if got := formatCostDisplay(0.0, false, nil, false, nil); got != "$0.0000" {
		t.Fatalf("tracked $0 = %q, want $0.0000", got)
	}
	if got := formatCostDisplay(0.0, true, []string{"gw/cap-model"}, false, nil); got != "capacity-billed ($0) (gw/cap-model)" {
		t.Fatalf("capacity $0 = %q", got)
	}
	if got := formatCostDisplay(0.1234, true, []string{"gw/cap-model"}, false, nil); got != "$0.1234 + capacity-billed (gw/cap-model)" {
		t.Fatalf("mixed tracked + capacity = %q", got)
	}
	if got := formatCostDisplay(0.0, false, nil, true, []string{"gw/unknown-model"}); got != "untracked (gw/unknown-model)" {
		t.Fatalf("untracked $0 = %q", got)
	}
	if got := formatCostDisplay(0.1234, false, nil, true, []string{"gw/unknown-model"}); got != "$0.1234 + untracked (gw/unknown-model)" {
		t.Fatalf("mixed tracked + untracked = %q", got)
	}

	var capStatusBuf bytes.Buffer
	writeStatusText(&capStatusBuf, sessionmanager.ManagerStatus{
		TodaySpendUSD:      0.0,
		CostCapacityBilled: true,
		CostCapacityModels: []string{"gw/capacity-coder"},
	})
	if !strings.Contains(capStatusBuf.String(), "Today spend:     capacity-billed ($0) (gw/capacity-coder)") {
		t.Fatalf("yoke status did not surface capacity-billed spend clearly:\n%s", capStatusBuf.String())
	}
	if strings.Contains(capStatusBuf.String(), "untracked") {
		t.Fatalf("capacity-billed status must NOT say untracked:\n%s", capStatusBuf.String())
	}

	var statusBuf bytes.Buffer
	writeStatusText(&statusBuf, sessionmanager.ManagerStatus{
		TodaySpendUSD:       0.0,
		CostUntracked:       true,
		CostUntrackedModels: []string{"gw/custom-self-hosted-vl"},
	})
	if !strings.Contains(statusBuf.String(), "Today spend:     untracked (gw/custom-self-hosted-vl)") {
		t.Fatalf("yoke status did not surface untracked spend clearly:\n%s", statusBuf.String())
	}
}

func TestWriteAgentLogsMultilineDefaultVsCompactAndSanitization(t *testing.T) {
	logs := api.AgentLogsResponse{
		AgentID: "agt_log_1",
		Name:    "log-worker",
		State:   store.AgentStateIdleWarm,
		Harness: "yoke-native",
		Tasks: []store.Task{
			{
				ID:        "tsk_ml_1",
				Status:    store.TaskStatusCompleted,
				Outcome:   "completed",
				CreatedAt: "2026-12-13T12:00:00Z",
				Prompt:    "Line one prompt\nLine two prompt",
				Report:    "## Summary\n\n- item 1\n- item 2 \x1b[31mred\x1b[0m \u202espoof \u200bzw",
			},
		},
		Messages: []api.AgentLogMessage{
			{
				ID:        1,
				Role:      "assistant",
				CreatedAt: "2026-12-13T12:00:05Z",
				Text:      "Paragraph A\n\nParagraph B\x1b]52;c;abc\x07\u2028sep",
			},
		},
	}

	// Default mode preserves newlines & paragraphs cleanly indented, while sanitizing ESC/OSC/bidi/zero-width/U+2028.
	var defBuf bytes.Buffer
	writeAgentLogsWithOptions(&defBuf, logs, false)
	defOut := defBuf.String()
	for _, want := range []string{
		"    Report:\n      ## Summary\n\n      - item 1\n      - item 2 ",
		`\x1b[31mred\x1b[0m`,
		`\u202espoof`,
		`\u200bzw`,
		"  [2026-12-13T12:00:05Z] assistant:\n    Paragraph A\n\n    Paragraph B",
		`\x1b]52;c;abc\x07`,
		`\u2028sep`,
	} {
		if !strings.Contains(defOut, want) {
			t.Fatalf("default multiline logs missing %q:\n%s", want, defOut)
		}
	}
	for _, rawCtrl := range []string{"\x1b", "\x07", "\u202e", "\u200b", "\u2028"} {
		if strings.Contains(defOut, rawCtrl) {
			t.Fatalf("default multiline logs leaked raw control %q:\n%q", rawCtrl, defOut)
		}
	}

	// Compact mode collapses newlines onto 1 line.
	var compBuf bytes.Buffer
	writeAgentLogsWithOptions(&compBuf, logs, true)
	compOut := compBuf.String()
	if !strings.Contains(compOut, "    Report: ## Summary  - item 1 - item 2 ") {
		t.Fatalf("compact logs did not collapse multiline report onto 1 line:\n%s", compOut)
	}
	if !strings.Contains(compOut, "  [2026-12-13T12:00:05Z] assistant: Paragraph A  Paragraph B") {
		t.Fatalf("compact logs did not collapse multiline transcript message:\n%s", compOut)
	}
}

func TestDegradedAgeSurfacedInStatusAndInspect(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	degradedAt := now.Add(-4 * time.Minute).Format(time.RFC3339Nano)

	// 1. yoke status surfaces "degraded (for <age>)" for degraded remote environments.
	var statusBuf bytes.Buffer
	writeStatusText(&statusBuf, sessionmanager.ManagerStatus{
		RemoteEnvironmentErrors: []sessionmanager.RemoteEnvironmentError{
			{
				AgentID:       "agt_deg_1",
				AgentName:     "deg-worker",
				DriverName:    "remote-drv",
				SandboxID:     "sb_deg_1",
				EnvState:      "degraded",
				LastError:     "async snapshot failed: simulated outage",
				DegradedSince: degradedAt,
			},
		},
	})
	statusOut := statusBuf.String()
	if !strings.Contains(statusOut, "degraded (for 4m)") {
		t.Fatalf("yoke status missing degraded age 'degraded (for 4m)':\n%s", statusOut)
	}
	if !strings.Contains(statusOut, "async snapshot failed: simulated outage") {
		t.Fatalf("yoke status missing last_error:\n%s", statusOut)
	}

	// 2. yoke agents inspect surfaces "state=degraded (for 4m)" and last error.
	var inspectBuf bytes.Buffer
	writeAgentInspectWithOptions(&inspectBuf, store.AgentDetail{
		Agent: store.Agent{
			ID:      "agt_deg_1",
			Name:    "deg-worker",
			Kind:    "worker",
			Harness: "yoke-native",
			State:   store.AgentStateIdleWarm,
		},
		Environment: &store.Environment{
			ID:            "env_deg_1",
			WorkspaceID:   "ws_deg_1",
			Kind:          store.EnvKindRemoteSandbox,
			DriverName:    "remote-drv",
			SandboxID:     "sb_deg_1",
			State:         "degraded",
			LastError:     "async snapshot failed: simulated outage",
			DegradedSince: degradedAt,
		},
	}, agentInspectOptions{
		Verbose: false,
		Color:   false,
		Now:     now,
	})
	inspectOut := inspectBuf.String()
	if !strings.Contains(inspectOut, "state=degraded (for 4m)") {
		t.Fatalf("yoke agents inspect missing 'state=degraded (for 4m)':\n%s", inspectOut)
	}
	if !strings.Contains(inspectOut, "Last error:    async snapshot failed: simulated outage") {
		t.Fatalf("yoke agents inspect missing Last error:\n%s", inspectOut)
	}
}

func TestWriteAgentInspectAutoRetryFormatting(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

	// 1. Scheduled auto-retry in the future -> "auto-retry k/5, next in Ns".
	var scheduledBuf bytes.Buffer
	writeAgentInspectWithOptions(&scheduledBuf, store.AgentDetail{
		Agent: store.Agent{
			ID:          "agt_retry_1",
			Name:        "retry-worker",
			Kind:        "worker",
			Harness:     "yoke-native",
			State:       store.AgentStateSleeping,
			Blocked:     true,
			BlockedKind: "launch_failed",
			BlockedAt:   now.Add(-20 * time.Second).Format(time.RFC3339Nano),
		},
		AutoRetry: &store.AgentAutoRetry{
			Attempts:    2,
			MaxAttempts: 5,
			NextRetryAt: now.Add(45 * time.Second).Format(time.RFC3339Nano),
			Cause:       "driver_unavailable",
			DriverName:  "cloud",
		},
	}, agentInspectOptions{Now: now})
	if got := scheduledBuf.String(); !strings.Contains(got, "auto-retry 2/5, next in 45s") {
		t.Fatalf("expected 'auto-retry 2/5, next in 45s' in inspect output:\n%s", got)
	}

	// 2. Ready/imminent (nextRetryAt <= now) -> "auto-retry k/5" without negative countdown.
	var readyBuf bytes.Buffer
	writeAgentInspectWithOptions(&readyBuf, store.AgentDetail{
		Agent: store.Agent{
			ID:          "agt_retry_2",
			Name:        "retry-worker-2",
			Kind:        "worker",
			Harness:     "yoke-native",
			State:       store.AgentStateSleeping,
			Blocked:     true,
			BlockedKind: "launch_failed",
		},
		AutoRetry: &store.AgentAutoRetry{
			Attempts:    1,
			MaxAttempts: 5,
			NextRetryAt: now.Add(-2 * time.Second).Format(time.RFC3339Nano),
			Cause:       "transient",
		},
	}, agentInspectOptions{Now: now})
	readyOut := readyBuf.String()
	if !strings.Contains(readyOut, "auto-retry 1/5") || strings.Contains(readyOut, "next in") {
		t.Fatalf("expected 'auto-retry 1/5' without countdown when ready/imminent:\n%s", readyOut)
	}

	// 3. Exhausted (no nextRetryAt) -> "auto-retry 5/5".
	var exhaustedBuf bytes.Buffer
	writeAgentInspectWithOptions(&exhaustedBuf, store.AgentDetail{
		Agent: store.Agent{
			ID:          "agt_retry_3",
			Name:        "retry-worker-3",
			Kind:        "worker",
			Harness:     "yoke-native",
			State:       store.AgentStateSleeping,
			Blocked:     true,
			BlockedKind: "launch_failed",
		},
		AutoRetry: &store.AgentAutoRetry{
			Attempts:    5,
			MaxAttempts: 5,
			Cause:       "driver_unavailable",
		},
	}, agentInspectOptions{Now: now})
	if got := exhaustedBuf.String(); !strings.Contains(got, "auto-retry 5/5") || strings.Contains(got, "next in") {
		t.Fatalf("expected 'auto-retry 5/5' when exhausted:\n%s", got)
	}
}

func TestCLISanitizeViewAndSessionOutputs(t *testing.T) {
	evil := "\x1b[31mevil\x1b]52;c;YQ==\x07\u202espoof\u200bzw\u2028ls\ufeff"

	// 1. writeResolvedRefText sanitizes agent/workspace/session names & paths.
	var refBuf bytes.Buffer
	writeResolvedRefText(&refBuf, store.ResolvedRef{
		Ref:       "agent:" + evil,
		Canonical: "agent:" + evil,
		Kind:      "agent",
		ID:        "agt_1",
		Agent:     &store.Agent{ID: "agt_1", Name: evil, State: store.AgentStateIdle, Harness: "yoke-native"},
		Workspace: &store.Workspace{ID: "ws_1", Name: evil, RootPath: "/tmp/" + evil},
		Session:   &store.SessionIndexRow{SessionMeta: store.SessionMeta{ID: "ses_1", Title: evil, Cwd: "/tmp/" + evil}, ActiveStatus: "idle"},
	})
	refOut := refBuf.String()
	for _, raw := range []string{"\x1b", "\x07", "\u202e", "\u200b", "\u2028", "\ufeff"} {
		if strings.Contains(refOut, raw) {
			t.Fatalf("writeResolvedRefText leaked raw control %q:\n%q", raw, refOut)
		}
	}
	if !strings.Contains(refOut, `\x1b[31m`) || !strings.Contains(refOut, `\u202e`) || !strings.Contains(refOut, `\ufeff`) {
		t.Fatalf("writeResolvedRefText missing escaped controls:\n%s", refOut)
	}

	// 2. writeSessionsTable sanitizes session title and worktree branch.
	var sessBuf bytes.Buffer
	writeSessionsTable(&sessBuf, "host1", []store.SessionIndexRow{
		{
			SessionMeta:  store.SessionMeta{ID: "ses_evil", Title: evil, WorktreeBranch: "feat/" + evil, Kind: store.KindStandard},
			ActiveStatus: "idle",
		},
	}, nil, false)
	sessOut := sessBuf.String()
	for _, raw := range []string{"\x1b", "\x07", "\u202e", "\u200b", "\u2028", "\ufeff"} {
		if strings.Contains(sessOut, raw) {
			t.Fatalf("writeSessionsTable leaked raw control %q:\n%q", raw, sessOut)
		}
	}

	// 3. writeAgentSpawn sanitizes spec/driver/egress/repoRef/workspace fields.
	var spawnBuf bytes.Buffer
	writeAgentSpawn(&spawnBuf, api.SpawnManagedAgentResponse{
		AgentDetail: store.AgentDetail{
			Agent: store.Agent{ID: "agt_sp", Name: evil, State: store.AgentStateSleeping, Harness: "yoke-native"},
			Environment: &store.Environment{
				DriverName:    "drv-" + evil,
				EgressProfile: "eg-" + evil,
				RepoRef:       "ref-" + evil,
				WorkspaceID:   "ws-" + evil,
			},
		},
		SpecPin: "spec-" + evil,
	})
	spawnOut := spawnBuf.String()
	for _, raw := range []string{"\x1b", "\x07", "\u202e", "\u200b", "\u2028", "\ufeff"} {
		if strings.Contains(spawnOut, raw) {
			t.Fatalf("writeAgentSpawn leaked raw control %q:\n%q", raw, spawnOut)
		}
	}
}

func TestWriteAgentLogs_ChronologicalOrderFromNewestFirstInput(t *testing.T) {
	// Deliberately supply tasks and events in newest-first order to confirm
	// writeAgentLogsWithOptions sorts chronologically without relying on API order.
	logs := api.AgentLogsResponse{
		AgentID: "agt_order_cli",
		Name:    "order-worker",
		State:   store.AgentStateIdleWarm,
		Harness: "claude-code",
		Events: []store.AgentEvent{
			{ID: 3, Kind: "turn", Summary: "EV_3", CreatedAt: "2026-12-16T03:00:03Z"},
			{ID: 2, Kind: "turn", Summary: "EV_2", CreatedAt: "2026-12-16T03:00:02Z"},
			{ID: 1, Kind: "turn", Summary: "EV_1", CreatedAt: "2026-12-16T03:00:01Z"},
		},
		Tasks: []store.Task{
			{ID: "tsk_3", Status: store.TaskStatusCompleted, CreatedAt: "2026-12-16T03:00:03Z", Prompt: "CLI_P3", Report: "CLI_R3"},
			{ID: "tsk_2", Status: store.TaskStatusCompleted, CreatedAt: "2026-12-16T03:00:02Z", Prompt: "CLI_P2", Report: "CLI_R2"},
			{ID: "tsk_1", Status: store.TaskStatusCompleted, CreatedAt: "2026-12-16T03:00:01Z", Prompt: "CLI_P1", Report: "CLI_R1"},
		},
	}

	for _, compact := range []bool{false, true} {
		var buf bytes.Buffer
		writeAgentLogsWithOptions(&buf, logs, compact)
		out := buf.String()

		for _, seq := range [][]string{
			{"EV_1", "EV_2", "EV_3"},
			{"CLI_P1", "CLI_R1", "CLI_P2", "CLI_R2", "CLI_P3", "CLI_R3"},
		} {
			prev := -1
			for _, tok := range seq {
				idx := strings.Index(out, tok)
				if idx < 0 {
					t.Fatalf("compact=%v missing %q:\n%s", compact, tok, out)
				}
				if idx <= prev {
					t.Fatalf("compact=%v out of chronological order at %q (idx=%d <= prev=%d):\n%s", compact, tok, idx, prev, out)
				}
				prev = idx
			}
		}
	}
}

func TestCLI_AgentsLogsTailKeepsNewestNInChronologicalOrder(t *testing.T) {
	tmp := t.TempDir()
	cfg := config.Default()
	cfg.DataDir = tmp
	cfg.SocketPath = filepath.Join(tmp, "api.sock")

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	mgr, err := sessionmanager.New(cfg, ds, nil)
	if err != nil {
		t.Fatalf("sessionmanager.New: %v", err)
	}
	t.Cleanup(mgr.Close)

	base := time.Date(2026, 12, 16, 3, 0, 0, 0, time.UTC)
	if err := ds.UpsertManagedAgent(store.Agent{
		ID:      "agt_cli_tail",
		Name:    "cli-tail-worker",
		Kind:    "worker",
		Harness: "claude-code",
		State:   store.AgentStateIdleWarm,
	}, "", tmp, base); err != nil {
		t.Fatalf("UpsertManagedAgent: %v", err)
	}

	for i := 1; i <= 5; i++ {
		ts := fmt.Sprintf("2026-12-16T03:00:0%dZ", i)
		if err := ds.UpsertTask(store.Task{
			ID:        fmt.Sprintf("tsk_cli_%d", i),
			AgentID:   "agt_cli_tail",
			Prompt:    fmt.Sprintf("TAIL_PROMPT_%d", i),
			Report:    fmt.Sprintf("TAIL_REPORT_%d", i),
			Status:    store.TaskStatusCompleted,
			Outcome:   "completed",
			CreatedAt: ts,
			UpdatedAt: ts,
		}); err != nil {
			t.Fatalf("UpsertTask(%d): %v", i, err)
		}
	}

	srv := api.NewServer(mgr, cfg.SocketPath)
	t.Cleanup(func() { _ = srv.Close() })
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	t.Setenv("HOME", tmp)
	t.Setenv("YOKE_HOME", tmp)
	t.Setenv("YOKE_SERVER", ts.URL)
	t.Setenv("YOKE_AUTH_TOKEN", "test-cli-token")

	// 1. Human-readable CLI output with --tail 2 keeps ONLY newest 2 tasks (4 and 5) in chronological order.
	so, _, err := captureStdoutStderr(t, func() error {
		return run([]string{"agents", "logs", "cli-tail-worker", "--tail", "2"})
	})
	if err != nil {
		t.Fatalf("yoke agents logs --tail 2: %v", err)
	}
	for _, excluded := range []string{"tsk_cli_1", "tsk_cli_2", "tsk_cli_3", "TAIL_PROMPT_1", "TAIL_PROMPT_2", "TAIL_PROMPT_3"} {
		if strings.Contains(so, excluded) {
			t.Fatalf("yoke agents logs --tail 2 unexpectedly included older task %q:\n%s", excluded, so)
		}
	}
	wantOrder := []string{"tsk_cli_4", "TAIL_PROMPT_4", "TAIL_REPORT_4", "tsk_cli_5", "TAIL_PROMPT_5", "TAIL_REPORT_5"}
	prev := -1
	for _, tok := range wantOrder {
		idx := strings.Index(so, tok)
		if idx < 0 {
			t.Fatalf("yoke agents logs --tail 2 missing %q:\n%s", tok, so)
		}
		if idx <= prev {
			t.Fatalf("yoke agents logs --tail 2 out of chronological order at %q (idx=%d <= prev=%d):\n%s", tok, idx, prev, so)
		}
		prev = idx
	}

	// 2. JSON output with --tail 2 returns ONLY newest 2 tasks in chronological order.
	jsonOut, _, err := captureStdoutStderr(t, func() error {
		return run([]string{"agents", "logs", "cli-tail-worker", "--tail", "2", "--json"})
	})
	if err != nil {
		t.Fatalf("yoke agents logs --tail 2 --json: %v", err)
	}
	var parsed api.AgentLogsResponse
	if err := json.Unmarshal([]byte(jsonOut), &parsed); err != nil {
		t.Fatalf("unmarshal logs --json: %v\n%s", err, jsonOut)
	}
	if len(parsed.Tasks) != 2 || parsed.Tasks[0].ID != "tsk_cli_4" || parsed.Tasks[1].ID != "tsk_cli_5" {
		t.Fatalf("logs --tail 2 --json tasks = %+v, want [tsk_cli_4, tsk_cli_5]", parsed.Tasks)
	}
}
