package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/api"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/store"
)

func TestRunAgentsRewindCLI(t *testing.T) {
	now := time.Now().UTC()
	var (
		gotRewindReq orchestrator.RewindRequest
		gotUndoReq   orchestrator.UndoRewindRequest
	)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/agents/agt_cli_1/rewind-points":
			_ = json.NewEncoder(w).Encode(orchestrator.RewindPointsResponse{
				AgentID:         "agt_cli_1",
				ActiveSessionID: "ses_1",
				CurrentSnapID:   "snap_2",
				Points: []orchestrator.RewindPoint{
					{TurnNumber: 2, PromptPreview: "second \x1b[31mturn\x1b[0m", SnapshotID: "snap_2", SnapshotVerified: true, CreatedAt: now.Add(-10 * time.Second).Format(time.RFC3339Nano)},
					{TurnNumber: 1, PromptPreview: "first turn", SnapshotID: "snap_1", SnapshotVerified: true, CreatedAt: now.Add(-2 * time.Minute).Format(time.RFC3339Nano)},
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/agents/agt_cli_1/rewind":
			_ = json.NewDecoder(r.Body).Decode(&gotRewindReq)
			_ = json.NewEncoder(w).Encode(orchestrator.RewindResult{
				AgentID:            "agt_cli_1",
				Checkpoint:         store.RewindCheckpoint{ID: "rwd_1", Mode: string(gotRewindReq.Mode), TargetTurn: 1},
				RestoredSnapshotID: "snap_1",
				RecycledSandboxID:  "sb_old",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/agents/agt_cli_1/rewind/undo":
			_ = json.NewDecoder(r.Body).Decode(&gotUndoReq)
			_ = json.NewEncoder(w).Encode(orchestrator.RewindResult{
				AgentID:            "agt_cli_1",
				Checkpoint:         store.RewindCheckpoint{ID: "rwd_1", Mode: "code", TargetTurn: 1},
				Undone:             true,
				RestoredSnapshotID: "snap_2",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	cli := api.NewRemoteClient(ts.URL, "")
	ctx := context.Background()

	// 1. Default (no --to) lists checkpoints and sanitizes ANSI escapes!
	var buf bytes.Buffer
	if err := runAgentsRewind(ctx, cli, []string{"agt_cli_1"}, &buf); err != nil {
		t.Fatalf("list rewind points: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "turn:2") || !strings.Contains(out, "turn:1") || !strings.Contains(out, "verified") {
		t.Fatalf("unexpected list output:\n%s", out)
	}
	if strings.Contains(out, "\x1b[31m") {
		t.Fatalf("ANSI escape leaked into CLI rewind list output: %q", out)
	}

	// 2. --to turn:1 --code --discard-unsnapshotted
	buf.Reset()
	if err := runAgentsRewind(ctx, cli, []string{"agt_cli_1", "--to", "turn:1", "--code", "--discard-unsnapshotted"}, &buf); err != nil {
		t.Fatalf("rewind --code: %v", err)
	}
	if gotRewindReq.Target != "turn:1" || gotRewindReq.Mode != orchestrator.RewindModeCode || !gotRewindReq.DiscardUnsnapshotted {
		t.Fatalf("unexpected rewind request: %+v", gotRewindReq)
	}
	if !strings.Contains(buf.String(), "snap_1") || !strings.Contains(buf.String(), "sb_old") {
		t.Fatalf("unexpected rewind output:\n%s", buf.String())
	}

	// 3. --undo
	buf.Reset()
	if err := runAgentsRewind(ctx, cli, []string{"agt_cli_1", "--undo"}, &buf); err != nil {
		t.Fatalf("rewind --undo: %v", err)
	}
	if !strings.Contains(buf.String(), "Undid rewind rwd_1") || !strings.Contains(buf.String(), "snap_2") {
		t.Fatalf("unexpected undo output:\n%s", buf.String())
	}

	// 4. Conflicting mode flags rejected.
	if err := runAgentsRewind(ctx, cli, []string{"agt_cli_1", "--to", "turn:1", "--code", "--conversation"}, &buf); err == nil {
		t.Fatalf("expected error for conflicting --code and --conversation flags")
	}

	// 5. Nit 3: Conversation-only undo surfaces redo hint using stored to_session_id!
	buf.Reset()
	writeAgentRewindPoints(&buf, orchestrator.RewindPointsResponse{
		AgentID: "agt_cli_1",
		LatestUndone: &store.RewindCheckpoint{
			ID:          "rwd_conv_1",
			Mode:        "conversation",
			TargetTurn:  2,
			ToSessionID: "ses_fork_conv_2",
			UndoneAt:    now.Add(-5 * time.Second).Format(time.RFC3339Nano),
		},
	}, now)
	if !strings.Contains(buf.String(), "Redo available") || !strings.Contains(buf.String(), "ses_fork_conv_2") || !strings.Contains(buf.String(), "--to turn:2 --conversation") {
		t.Fatalf("Nit3: expected conversation-only undo redo hint in list output:\n%s", buf.String())
	}

	buf.Reset()
	writeAgentRewindResult(&buf, orchestrator.RewindResult{
		AgentID: "agt_cli_1",
		Undone:  true,
		Checkpoint: store.RewindCheckpoint{
			ID:          "rwd_conv_1",
			Mode:        "conversation",
			TargetTurn:  2,
			ToSessionID: "ses_fork_conv_2",
		},
		RestoredSessionID: "ses_orig_1",
	})
	if !strings.Contains(buf.String(), "ses_fork_conv_2") || !strings.Contains(buf.String(), "--to turn:2 --conversation") {
		t.Fatalf("Nit3: expected conversation-only undo redo hint in undo result:\n%s", buf.String())
	}
}
