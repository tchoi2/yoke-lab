package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/adapter/claudecode"
	"github.com/tchoi2/yoke/internal/adapter/native"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/executor"
	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/sandbox/remote"
	"github.com/tchoi2/yoke/internal/spec"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
)

var (
	rewindFakeDriverOnce sync.Once
	rewindFakeDriverBin  string
	rewindFakeDriverErr  error
)

func buildRewindFakeDriverBin(t *testing.T) string {
	t.Helper()
	rewindFakeDriverOnce.Do(func() {
		dir, err := os.MkdirTemp("", "yoke-rewind-fakedriver-*")
		if err != nil {
			rewindFakeDriverErr = err
			return
		}
		bin := filepath.Join(dir, "yoke-fake-sandbox-driver")
		cmd := exec.Command("go", "build", "-o", bin, "../../cmd/yoke-fake-sandbox-driver")
		if out, err := cmd.CombinedOutput(); err != nil {
			rewindFakeDriverErr = fmt.Errorf("build fake driver: %w\n%s", err, string(out))
			return
		}
		rewindFakeDriverBin = bin
	})
	if rewindFakeDriverErr != nil {
		t.Fatalf("%v", rewindFakeDriverErr)
	}
	return rewindFakeDriverBin
}

func initRewindGitRepo(t *testing.T) string {
	t.Helper()
	repo := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=tester",
			"GIT_AUTHOR_EMAIL=tester@example.invalid",
			"GIT_COMMITTER_NAME=tester",
			"GIT_COMMITTER_EMAIL=tester@example.invalid",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-b", "main")
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("baseline\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", ".")
	runGit("commit", "-m", "initial")
	return repo
}

func initRewindSpecIndex(t *testing.T, specs map[string]string) *spec.Index {
	t.Helper()
	specsRepo := filepath.Join(t.TempDir(), "specs")
	if err := os.MkdirAll(specsRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = specsRepo
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=tester",
			"GIT_AUTHOR_EMAIL=tester@example.invalid",
			"GIT_COMMITTER_NAME=tester",
			"GIT_COMMITTER_EMAIL=tester@example.invalid",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-b", "main")
	for name, body := range specs {
		if err := os.WriteFile(filepath.Join(specsRepo, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	runGit("add", ".")
	runGit("commit", "-m", "commit specs")
	idx, err := spec.NewIndex(specsRepo)
	if err != nil {
		t.Fatalf("spec.NewIndex: %v", err)
	}
	return idx
}

func waitRewindLeader(t *testing.T, o *Orchestrator, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if o.IsLeader() && o.Leader().IsReady() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("orchestrator did not acquire ready leadership within %s", timeout)
}

// rewindScriptedProvider drives real native.Adapter turns (including tool calls to `write`
// and recording the exact conversation history each turn saw so we can prove transcript fork/undo!).
type rewindScriptedProvider struct {
	mu           sync.Mutex
	seenHistory  [][]string
	toolCallsByQ map[string]struct {
		path    string
		content string
		reply   string
	}
}

func (p *rewindScriptedProvider) ContextWindow(string) int { return 200000 }

func (p *rewindScriptedProvider) GenerateStream(_ context.Context, req provider.GenerateRequest, cb provider.StreamCallbacks) (provider.GenerateResult, error) {
	// Collect user/model texts from req.Messages for transcript verification.
	var texts []string
	var lastUser string
	hasToolRespInLast := false
	// Check if the LAST message in req.Messages is a tool response; if so, finish the turn.
	if len(req.Messages) > 0 {
		lastMsg := req.Messages[len(req.Messages)-1]
		for _, pt := range lastMsg.Parts {
			if pt.FunctionResponse != nil {
				hasToolRespInLast = true
			}
		}
	}
	for _, m := range req.Messages {
		for _, pt := range m.Parts {
			if pt.Text != "" {
				texts = append(texts, m.Role+":"+pt.Text)
				if m.Role == "user" {
					lastUser = pt.Text
				}
			}
		}
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	// If the last message was a tool response, finish the turn with our scripted reply.
	if hasToolRespInLast {
		reply := "done"
		for q, spec := range p.toolCallsByQ {
			if strings.Contains(lastUser, q) {
				reply = spec.reply
				break
			}
		}
		if cb.OnTextDelta != nil {
			cb.OnTextDelta(reply)
		}
		return provider.GenerateResult{
			Parts:        []store.MessagePart{{Text: reply}},
			InputTokens:  10,
			OutputTokens: 5,
		}, nil
	}

	p.seenHistory = append(p.seenHistory, texts)

	for q, spec := range p.toolCallsByQ {
		if strings.Contains(lastUser, q) {
			if spec.path != "" {
				rawArgs, _ := json.Marshal(map[string]any{
					"path":    spec.path,
					"content": spec.content,
				})
				return provider.GenerateResult{
					Parts: []store.MessagePart{{
						FunctionCall: &store.FunctionCall{
							ID:   "call_" + q,
							Name: "write",
							Args: rawArgs,
						},
					}},
					InputTokens:  10,
					OutputTokens: 5,
				}, nil
			}
			if cb.OnTextDelta != nil {
				cb.OnTextDelta(spec.reply)
			}
			return provider.GenerateResult{
				Parts:        []store.MessagePart{{Text: spec.reply}},
				InputTokens:  10,
				OutputTokens: 5,
			}, nil
		}
	}

	reply := "echo:" + lastUser
	if cb.OnTextDelta != nil {
		cb.OnTextDelta(reply)
	}
	return provider.GenerateResult{
		Parts:        []store.MessagePart{{Text: reply}},
		InputTokens:  10,
		OutputTokens: 5,
	}, nil
}

func (p *rewindScriptedProvider) lastSeenHistory() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.seenHistory) == 0 {
		return nil
	}
	cp := make([]string, len(p.seenHistory[len(p.seenHistory)-1]))
	copy(cp, p.seenHistory[len(p.seenHistory)-1])
	return cp
}

func waitForCompletedTurnCount(t *testing.T, o *Orchestrator, agentID string, want int, timeout time.Duration) {
	t.Helper()
	// Poll lightweight SQLite state instead of calling ListRewindPoints (which acquires
	// the local workspace lock and invokes git verify subprocesses) on every 25ms tick.
	// Only run ListRewindPoints once the recorded checkpoints, agent state, and inFlight
	// flag all show the requested turns have settled.
	settled := func() (bool, error) {
		if o.isInFlight(agentID) {
			return false, nil
		}
		agt, gerr := o.cfg.Store.GetAgent(agentID)
		if gerr != nil || agt.State == store.AgentStateActive {
			return false, gerr
		}
		cps, cerr := o.cfg.Store.ListTurnCheckpoints(agentID, agt.ActiveSessionID, 50)
		if cerr != nil || len(cps) < want {
			return false, cerr
		}
		pts, perr := o.ListRewindPoints(context.Background(), agentID, 50)
		if perr != nil || len(pts.Points) < want {
			return false, perr
		}
		return !o.isInFlight(agentID), nil
	}

	deadline := time.Now().Add(timeout)
	var lastErr error
	for {
		ok, err := settled()
		if ok {
			return
		}
		lastErr = err
		if !time.Now().Before(deadline) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	agt, _ := o.cfg.Store.GetAgent(agentID)
	cps, _ := o.cfg.Store.ListTurnCheckpoints(agentID, agt.ActiveSessionID, 50)
	pts, ptsErr := o.ListRewindPoints(context.Background(), agentID, 50)
	queued, _ := o.cfg.Store.CountQueuedInbox(agentID)
	lastTaskSummary := "none"
	if det, derr := o.cfg.Store.GetAgentDetail(agentID); derr == nil && len(det.Tasks) > 0 {
		lt := det.Tasks[0]
		lastTaskSummary = fmt.Sprintf("id=%s status=%s outcome=%s", lt.ID, lt.Status, lt.Outcome)
	}
	t.Fatalf("timed out waiting for %d completed turns on %s (points=%d checkpoints=%d state=%s inFlight=%v queuedInbox=%d lastTask=[%s] lastErr=%v ptsErr=%v)",
		want, agentID, len(pts.Points), len(cps), agt.State, o.isInFlight(agentID), queued, lastTaskSummary, lastErr, ptsErr)
}

func setupLocalRewindOrchestrator(t *testing.T, prov provider.Provider) (*Orchestrator, *store.DaemonStore, string, string) {
	t.Helper()
	tmp := t.TempDir()
	repo := initRewindGitRepo(t)
	dstore, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = dstore.Close() })

	baseCfg := config.Default()
	baseCfg.DataDir = filepath.Join(tmp, "data")
	baseCfg.Model = "scripted-model"
	baseCfg.Normalize()

	natAdp, err := native.New(native.Config{
		Store:       dstore,
		Provider:    prov,
		BaseConfig:  baseCfg,
		SessionsDir: filepath.Join(tmp, "sessions"),
	})
	if err != nil {
		t.Fatalf("native.New: %v", err)
	}
	t.Cleanup(func() { _ = natAdp.Close() })

	wsStore := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		RootDir:         filepath.Join(tmp, "worktrees"),
		PrivateStoreDir: filepath.Join(tmp, "ws-objects"),
		FenceValidator:  workspace.NewStoreFenceValidator(dstore),
	})
	t.Cleanup(func() { _ = wsStore.Close(context.Background()) })

	specsIdx := initRewindSpecIndex(t, map[string]string{
		"local-worker.toml": `api_version = "fabric.yoke/v1"
kind = "AgentSpec"

[metadata]
name = "local-worker"
description = "Local Mode A worker"

[execution]
harnesses = ["yoke-native"]
min_isolation = "I1"

[payload]
model = "scripted-model"
permission_mode = "bypassPermissions"
`,
	})

	drv := NewLocalPlacementDriver(dstore, repo, natAdp)
	orch, err := New(Config{
		Store:          dstore,
		Driver:         drv,
		WorkspaceStore: wsStore,
		SpecIndex:      specsIdx,
		Provider:       prov,
		TickInterval:   25 * time.Millisecond,
		Leader: LeaderConfig{
			InstanceID:    "leader-local-rewind",
			LeaseTTL:      10 * time.Second,
			RenewInterval: 2 * time.Second,
		},
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	orch.Start(ctx)
	t.Cleanup(func() {
		cancel()
		orch.Stop()
	})
	waitRewindLeader(t, orch, 3*time.Second)

	res, err := orch.SpawnManagedAgent(context.Background(), SpawnRequest{
		Name:    "local-rwd-agent",
		SpecRef: "local-worker",
		Harness: "yoke-native",
		WorkDir: repo,
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	return orch, dstore, res.Detail.Agent.ID, repo
}

func TestRewindAndUndoRoundTripCodeConversationAndBoth(t *testing.T) {
	ParallelTest(t)
	ctx := context.Background()
	prov := &rewindScriptedProvider{
		toolCallsByQ: map[string]struct {
			path    string
			content string
			reply   string
		}{
			"TURN_ONE":   {path: "a.txt", content: "turn-1-content\n", reply: "wrote turn 1"},
			"TURN_TWO":   {path: "a.txt", content: "turn-2-content\n", reply: "wrote turn 2"},
			"TURN_THREE": {reply: "observed history"},
		},
	}
	orch, dstore, agentID, repo := setupLocalRewindOrchestrator(t, prov)

	// Turn 1: writes a.txt = "turn-1-content"
	if _, err := orch.DeliverInbox(ctx, InboxDeliverRequest{AgentID: agentID, Body: "TURN_ONE write a.txt"}); err != nil {
		t.Fatalf("Turn 1 deliver: %v", err)
	}
	waitForCompletedTurnCount(t, orch, agentID, 1, 10*time.Second)

	// Turn 2: edits a.txt = "turn-2-content"
	if _, err := orch.DeliverInbox(ctx, InboxDeliverRequest{AgentID: agentID, Body: "TURN_TWO edit a.txt"}); err != nil {
		t.Fatalf("Turn 2 deliver: %v", err)
	}
	waitForCompletedTurnCount(t, orch, agentID, 2, 10*time.Second)

	pts, err := orch.ListRewindPoints(ctx, agentID, 10)
	if err != nil {
		t.Fatalf("ListRewindPoints: %v", err)
	}
	if len(pts.Points) != 2 || pts.Points[0].TurnNumber != 2 || pts.Points[1].TurnNumber != 1 {
		t.Fatalf("expected 2 points newest-first [2,1], got %+v", pts.Points)
	}
	if !pts.Points[0].SnapshotVerified || !pts.Points[1].SnapshotVerified {
		t.Fatalf("expected both turn boundaries to have verified snapshots: %+v", pts.Points)
	}

	readFile := func() string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(repo, "a.txt"))
		if err != nil {
			t.Fatalf("read a.txt: %v", err)
		}
		return string(b)
	}
	if got := readFile(); got != "turn-2-content\n" {
		t.Fatalf("after turn 2, a.txt = %q", got)
	}

	// 1. CODE REWIND + UNDO
	origAgt, _ := dstore.GetAgent(agentID)
	origSession := origAgt.ActiveSessionID

	codeRes, err := orch.RewindAgent(ctx, RewindRequest{AgentID: agentID, Target: "turn:1", Mode: RewindModeCode})
	if err != nil {
		t.Fatalf("Code rewind: %v", err)
	}
	if codeRes.RestoredSnapshotID != pts.Points[1].SnapshotID {
		t.Fatalf("code rewind snapshot = %q, want %q", codeRes.RestoredSnapshotID, pts.Points[1].SnapshotID)
	}
	if got := readFile(); got != "turn-1-content\n" {
		t.Fatalf("a.txt after Code rewind = %q, want turn-1-content", got)
	}
	if agt, _ := dstore.GetAgent(agentID); agt.ActiveSessionID != origSession {
		t.Fatalf("Code rewind must not change session: got %q want %q", agt.ActiveSessionID, origSession)
	}
	if _, err := orch.UndoRewindAgent(ctx, UndoRewindRequest{AgentID: agentID}); err != nil {
		t.Fatalf("Undo Code rewind: %v", err)
	}
	if got := readFile(); got != "turn-2-content\n" {
		t.Fatalf("a.txt after Code undo = %q, want turn-2-content", got)
	}

	// 2. CONVERSATION REWIND + UNDO (proves harness resumes from fork without Turn 2, then Undo restores Turn 2!)
	convRes, err := orch.RewindAgent(ctx, RewindRequest{AgentID: agentID, Target: "turn:1", Mode: RewindModeConversation})
	if err != nil {
		t.Fatalf("Conversation rewind: %v", err)
	}
	if convRes.RestoredSessionID == "" || convRes.RestoredSessionID == origSession {
		t.Fatalf("expected new forked session id, got %q (orig=%q)", convRes.RestoredSessionID, origSession)
	}
	// Workspace must remain untouched in Conversation-only mode!
	if got := readFile(); got != "turn-2-content\n" {
		t.Fatalf("Conversation rewind must keep a.txt = turn-2-content, got %q", got)
	}
	// Run a follow-up turn on the forked session: provider MUST see Turn 1 and MUST NOT see Turn 2!
	if _, err := orch.DeliverInbox(ctx, InboxDeliverRequest{AgentID: agentID, Body: "TURN_THREE on fork"}); err != nil {
		t.Fatalf("Turn 3 deliver: %v", err)
	}
	waitForCompletedTurnCount(t, orch, agentID, 2, 10*time.Second)
	histFork := strings.Join(prov.lastSeenHistory(), "\n")
	if !strings.Contains(histFork, "TURN_ONE") || strings.Contains(histFork, "TURN_TWO") {
		t.Fatalf("forked session history should contain TURN_ONE and exclude TURN_TWO, got:\n%s", histFork)
	}
	// Undo conversation rewind -> active session returns to origSession (which still has TURN_TWO!).
	if _, err := orch.UndoRewindAgent(ctx, UndoRewindRequest{AgentID: agentID}); err != nil {
		t.Fatalf("Undo Conversation rewind: %v", err)
	}
	if agt, _ := dstore.GetAgent(agentID); agt.ActiveSessionID != origSession {
		t.Fatalf("Undo Conversation rewind did not restore orig session %q (got %q)", origSession, agt.ActiveSessionID)
	}

	// 3. BOTH REWIND + UNDO (round-trips BOTH file AND transcript!)
	bothRes, err := orch.RewindAgent(ctx, RewindRequest{AgentID: agentID, Target: "turn:1", Mode: RewindModeBoth})
	if err != nil {
		t.Fatalf("Both rewind: %v", err)
	}
	if got := readFile(); got != "turn-1-content\n" {
		t.Fatalf("a.txt after Both rewind = %q, want turn-1-content", got)
	}
	if bothRes.RestoredSessionID == origSession {
		t.Fatalf("Both rewind must switch to forked session")
	}
	if _, err := orch.UndoRewindAgent(ctx, UndoRewindRequest{AgentID: agentID}); err != nil {
		t.Fatalf("Undo Both rewind: %v", err)
	}
	if got := readFile(); got != "turn-2-content\n" {
		t.Fatalf("a.txt after Both undo = %q, want turn-2-content", got)
	}
	if agt, _ := dstore.GetAgent(agentID); agt.ActiveSessionID != origSession {
		t.Fatalf("Undo Both did not restore orig session %q (got %q)", origSession, agt.ActiveSessionID)
	}
	// Send another probe turn on restored origSession -> provider MUST see TURN_TWO again!
	if _, err := orch.DeliverInbox(ctx, InboxDeliverRequest{AgentID: agentID, Body: "TURN_THREE after undo"}); err != nil {
		t.Fatalf("Probe turn after undo: %v", err)
	}
	waitForCompletedTurnCount(t, orch, agentID, 3, 10*time.Second)
	histRestored := strings.Join(prov.lastSeenHistory(), "\n")
	if !strings.Contains(histRestored, "TURN_ONE") || !strings.Contains(histRestored, "TURN_TWO") {
		t.Fatalf("restored session after Both undo must contain TURN_ONE and TURN_TWO, got:\n%s", histRestored)
	}
}

func TestRewindBothAtomicityRollsBackCodeOnConversationFailure(t *testing.T) {
	ctx := context.Background()
	prov := &rewindScriptedProvider{
		toolCallsByQ: map[string]struct {
			path    string
			content string
			reply   string
		}{
			"TURN_ONE": {path: "a.txt", content: "turn-1-content\n", reply: "ok1"},
			"TURN_TWO": {path: "a.txt", content: "turn-2-content\n", reply: "ok2"},
		},
	}
	orch, dstore, agentID, repo := setupLocalRewindOrchestrator(t, prov)

	if _, err := orch.DeliverInbox(ctx, InboxDeliverRequest{AgentID: agentID, Body: "TURN_ONE"}); err != nil {
		t.Fatal(err)
	}
	waitForCompletedTurnCount(t, orch, agentID, 1, 10*time.Second)
	if _, err := orch.DeliverInbox(ctx, InboxDeliverRequest{AgentID: agentID, Body: "TURN_TWO"}); err != nil {
		t.Fatal(err)
	}
	waitForCompletedTurnCount(t, orch, agentID, 2, 10*time.Second)

	// Force Step 2 (Conversation fork) to fail during Both rewind.
	orch.testFailConversationForkHook = func(string) error {
		return errors.New("injected conversation fork failure")
	}
	_, err := orch.RewindAgent(ctx, RewindRequest{AgentID: agentID, Target: "turn:1", Mode: RewindModeBoth})
	if err == nil || !strings.Contains(err.Error(), "injected conversation fork failure") {
		t.Fatalf("expected injected conversation fork failure, got %v", err)
	}

	// Code restore MUST have been rolled back to turn-2-content!
	raw, rerr := os.ReadFile(filepath.Join(repo, "a.txt"))
	if rerr != nil || string(raw) != "turn-2-content\n" {
		t.Fatalf("atomicity violated: a.txt = %q (%v), want turn-2-content", string(raw), rerr)
	}
	// No rewind checkpoint should have been recorded.
	if _, hasUndo, uerr := dstore.GetLatestUndoableRewind(agentID); uerr != nil || hasUndo {
		t.Fatalf("expected no undoable rewind checkpoint after failed Both, hasUndo=%v err=%v", hasUndo, uerr)
	}
}

func TestRewindRefusedWhileTurnExecShellActiveOrHeldOrRetired(t *testing.T) {
	ParallelTest(t)
	ctx := context.Background()
	prov := &rewindScriptedProvider{
		toolCallsByQ: map[string]struct {
			path    string
			content string
			reply   string
		}{
			"TURN_ONE": {path: "a.txt", content: "v1\n", reply: "ok1"},
		},
	}
	orch, dstore, agentID, _ := setupLocalRewindOrchestrator(t, prov)

	if _, err := orch.DeliverInbox(ctx, InboxDeliverRequest{AgentID: agentID, Body: "TURN_ONE"}); err != nil {
		t.Fatal(err)
	}
	waitForCompletedTurnCount(t, orch, agentID, 1, 10*time.Second)

	// Active turn (inFlight) -> refused across all modes.
	orch.mu.Lock()
	orch.inFlight[agentID] = struct{}{}
	orch.mu.Unlock()
	for _, m := range []RewindMode{RewindModeCode, RewindModeConversation, RewindModeBoth} {
		if _, err := orch.RewindAgent(ctx, RewindRequest{AgentID: agentID, Target: "turn:1", Mode: m}); !errors.Is(err, ErrRewindActive) {
			t.Fatalf("mode %s while turn active: want ErrRewindActive, got %v", m, err)
		}
	}
	orch.mu.Lock()
	delete(orch.inFlight, agentID)
	orch.activeExecs[agentID] = 1
	orch.mu.Unlock()
	if _, err := orch.RewindAgent(ctx, RewindRequest{AgentID: agentID, Target: "turn:1", Mode: RewindModeCode}); !errors.Is(err, ErrRewindActive) {
		t.Fatalf("while exec active: want ErrRewindActive, got %v", err)
	}

	orch.mu.Lock()
	delete(orch.activeExecs, agentID)
	orch.activeShells[agentID] = map[string]*AgentShell{"sh_1": {ID: "sh_1"}}
	orch.mu.Unlock()
	if _, err := orch.RewindAgent(ctx, RewindRequest{AgentID: agentID, Target: "turn:1", Mode: RewindModeCode}); !errors.Is(err, ErrRewindActive) {
		t.Fatalf("while shell active: want ErrRewindActive, got %v", err)
	}
	orch.mu.Lock()
	delete(orch.activeShells, agentID)
	orch.mu.Unlock()

	// Held -> refused with ErrAgentHeld.
	orch.mu.Lock()
	orch.held[agentID] = struct{}{}
	orch.mu.Unlock()
	if _, err := orch.RewindAgent(ctx, RewindRequest{AgentID: agentID, Target: "turn:1", Mode: RewindModeCode}); !errors.Is(err, store.ErrAgentHeld) {
		t.Fatalf("while held: want ErrAgentHeld, got %v", err)
	}
	orch.mu.Lock()
	delete(orch.held, agentID)
	orch.mu.Unlock()

	// Retired -> refused with ErrConflict.
	if _, err := orch.RetireAgent(ctx, agentID, store.RetireRejectIfActive); err != nil {
		t.Fatalf("RetireAgent: %v", err)
	}
	if _, err := orch.RewindAgent(ctx, RewindRequest{AgentID: agentID, Target: "turn:1", Mode: RewindModeCode}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("while retired: want ErrConflict, got %v", err)
	}
	_ = dstore
}

func setupRemoteRewindOrchestrator(t *testing.T, prov provider.Provider) (*Orchestrator, *store.DaemonStore, *remote.Provider, string) {
	return setupRemoteRewindOrchestratorWithDriverArgs(t, prov, nil)
}

func setupRemoteRewindOrchestratorWithDriverArgs(t *testing.T, prov provider.Provider, driverArgs []string) (*Orchestrator, *store.DaemonStore, *remote.Provider, string) {
	t.Helper()
	tmp := t.TempDir()
	repo := initRewindGitRepo(t)
	dstore, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = dstore.Close() })

	baseCfg := config.Default()
	baseCfg.DataDir = filepath.Join(tmp, "data")
	baseCfg.Model = "scripted-model"
	baseCfg.Normalize()

	natAdp, err := native.New(native.Config{
		Store:       dstore,
		Provider:    prov,
		BaseConfig:  baseCfg,
		SessionsDir: filepath.Join(tmp, "sessions"),
	})
	if err != nil {
		t.Fatalf("native.New: %v", err)
	}
	t.Cleanup(func() { _ = natAdp.Close() })

	fakeBin := buildRewindFakeDriverBin(t)
	remProv, err := remote.NewProvider(remote.Config{
		Name:         "fake-remote",
		DriverBin:    fakeBin,
		DriverArgs:   driverArgs,
		MinIsolation: "I3",
	})
	if err != nil {
		t.Fatalf("remote.NewProvider: %v", err)
	}
	t.Cleanup(func() { _ = remProv.Close() })

	bStore := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ShadowRootDir:   filepath.Join(tmp, "shadow"),
		PrivateStoreDir: filepath.Join(tmp, "remote-obj"),
		FenceValidator:  workspace.NewStoreFenceValidator(dstore),
	})
	bStore.SetPersistSnapshots(true)
	t.Cleanup(func() { _ = bStore.Close(context.Background()) })

	specsIdx := initRewindSpecIndex(t, map[string]string{
		"remote-worker.toml": `api_version = "fabric.yoke/v1"
kind = "AgentSpec"

[metadata]
name = "remote-worker"
description = "Remote Mode A worker for rewind tests"

[execution]
harnesses = ["yoke-native"]
min_isolation = "I3"

[payload]
model = "scripted-model"
permission_mode = "bypassPermissions"
`,
	})

	drv := NewLocalPlacementDriver(dstore, repo, natAdp)
	orch, err := New(Config{
		Store:                    dstore,
		Driver:                   drv,
		BundleStore:              bStore,
		SpecIndex:                specsIdx,
		Provider:                 prov,
		MemoryRootDir:            filepath.Join(tmp, "memory"),
		DisableRemoteIdleTimeout: true,
		TickInterval:             25 * time.Millisecond,
		RemoteDrivers: []RemoteDriverConfig{{
			Name:         "fake-remote",
			Provider:     remProv,
			MinIsolation: "I3",
		}},
		DefaultRemoteDriver: "fake-remote",
		Leader: LeaderConfig{
			InstanceID:    "leader-remote-rewind",
			LeaseTTL:      10 * time.Second,
			RenewInterval: 2 * time.Second,
		},
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	orch.Start(ctx)
	t.Cleanup(func() {
		cancel()
		orch.Stop()
	})
	waitRewindLeader(t, orch, 3*time.Second)

	res, err := orch.SpawnManagedAgent(context.Background(), SpawnRequest{
		Name:       "remote-rwd-agent",
		SpecRef:    "remote-worker",
		Harness:    "yoke-native",
		WorkDir:    repo,
		Remote:     true,
		DriverName: "fake-remote",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent remote: %v", err)
	}
	return orch, dstore, remProv, res.Detail.Agent.ID
}

func TestRemoteRewindCodeAndUndoRoundTrip(t *testing.T) {
	ParallelTest(t)
	ctx := context.Background()
	prov := &rewindScriptedProvider{
		toolCallsByQ: map[string]struct {
			path    string
			content string
			reply   string
		}{
			"TURN_ONE": {path: "a.txt", content: "turn-1-remote\n", reply: "wrote 1"},
			"TURN_TWO": {path: "a.txt", content: "turn-2-remote\n", reply: "wrote 2"},
		},
	}
	orch, _, _, agentID := setupRemoteRewindOrchestrator(t, prov)

	if _, err := orch.DeliverInbox(ctx, InboxDeliverRequest{AgentID: agentID, Body: "TURN_ONE"}); err != nil {
		t.Fatal(err)
	}
	waitForCompletedTurnCount(t, orch, agentID, 1, 20*time.Second)

	if _, err := orch.DeliverInbox(ctx, InboxDeliverRequest{AgentID: agentID, Body: "TURN_TWO"}); err != nil {
		t.Fatal(err)
	}
	waitForCompletedTurnCount(t, orch, agentID, 2, 20*time.Second)

	origSbID := orch.LiveRemoteSandboxID(agentID)
	if origSbID == "" {
		t.Fatalf("expected live remote sandbox after turn 2")
	}

	// Rewind Code to turn:1 -> recycles sandbox, diff shows turn-1-remote, next exec rehydrates turn-1-remote!
	rwdRes, err := orch.RewindAgent(ctx, RewindRequest{AgentID: agentID, Target: "turn:1", Mode: RewindModeCode})
	if err != nil {
		t.Fatalf("Remote Code rewind: %v", err)
	}
	if rwdRes.RecycledSandboxID != origSbID {
		t.Fatalf("expected recycled sandbox %q, got %q", origSbID, rwdRes.RecycledSandboxID)
	}
	if orch.LiveRemoteSandboxID(agentID) != "" {
		t.Fatalf("expected sandbox destroyed/sleeping after remote rewind")
	}

	diff1, err := orch.DiffAgentWorkspaceWithOptions(ctx, agentID, DiffWorkspaceOptions{IncludePatch: true})
	if err != nil {
		t.Fatalf("Diff after rewind: %v", err)
	}
	if !strings.Contains(diff1.Patch, "turn-1-remote") || strings.Contains(diff1.Patch, "turn-2-remote") {
		t.Fatalf("diff after rewind should show turn-1-remote only, got:\n%s", diff1.Patch)
	}

	exec1, err := orch.ExecAgent(ctx, ExecAgentRequest{AgentID: agentID, Command: "cat a.txt"})
	if err != nil {
		t.Fatalf("Exec after rewind: %v", err)
	}
	if strings.TrimSpace(exec1.Stdout) != "turn-1-remote" {
		t.Fatalf("rehydrated a.txt = %q, want turn-1-remote", exec1.Stdout)
	}

	// Undo -> recycles sandbox, diff & next exec show turn-2-remote is back!
	if _, err := orch.UndoRewindAgent(ctx, UndoRewindRequest{AgentID: agentID}); err != nil {
		t.Fatalf("Undo remote rewind: %v", err)
	}
	diff2, err := orch.DiffAgentWorkspaceWithOptions(ctx, agentID, DiffWorkspaceOptions{IncludePatch: true})
	if err != nil {
		t.Fatalf("Diff after undo: %v", err)
	}
	if !strings.Contains(diff2.Patch, "turn-2-remote") {
		t.Fatalf("diff after undo should restore turn-2-remote, got:\n%s", diff2.Patch)
	}
	exec2, err := orch.ExecAgent(ctx, ExecAgentRequest{AgentID: agentID, Command: "cat a.txt"})
	if err != nil {
		t.Fatalf("Exec after undo: %v", err)
	}
	if strings.TrimSpace(exec2.Stdout) != "turn-2-remote" {
		t.Fatalf("a.txt after undo = %q, want turn-2-remote", exec2.Stdout)
	}
}

// verifyRemoteRewindPreSnapshotInvariant proves a remote sandbox is NEVER destroyed on rewind
// when the mandatory pre-rewind snapshot fails (unless --discard-unsnapshotted is passed).
// Returns nil iff the invariant holds.
func verifyRemoteRewindPreSnapshotInvariant(t *testing.T, enableMutant bool) error {
	t.Helper()
	ctx := context.Background()
	prov := &rewindScriptedProvider{
		toolCallsByQ: map[string]struct {
			path    string
			content string
			reply   string
		}{
			"TURN_ONE": {path: "a.txt", content: "turn-1\n", reply: "ok1"},
			"TURN_TWO": {path: "a.txt", content: "turn-2\n", reply: "ok2"},
		},
	}
	orch, dstore, remProv, agentID := setupRemoteRewindOrchestrator(t, prov)

	if _, err := orch.DeliverInbox(ctx, InboxDeliverRequest{AgentID: agentID, Body: "TURN_ONE"}); err != nil {
		return fmt.Errorf("turn 1: %w", err)
	}
	waitForCompletedTurnCount(t, orch, agentID, 1, 20*time.Second)
	if _, err := orch.DeliverInbox(ctx, InboxDeliverRequest{AgentID: agentID, Body: "TURN_TWO"}); err != nil {
		return fmt.Errorf("turn 2: %w", err)
	}
	waitForCompletedTurnCount(t, orch, agentID, 2, 20*time.Second)

	origSbID := orch.LiveRemoteSandboxID(agentID)
	if origSbID == "" {
		return errors.New("expected live remote sandbox before rewind")
	}

	// Simulate pre-rewind snapshot failure.
	orch.testPreRewindSnapshotHook = func(context.Context, string) error {
		return errors.New("simulated pre-rewind snapshot failure")
	}
	orch.testMutantSkipPreRewindSnapshot = enableMutant

	_, err := orch.RewindAgent(ctx, RewindRequest{
		AgentID: agentID,
		Target:  "turn:1",
		Mode:    RewindModeCode,
	})
	if err == nil {
		return errors.New("INVARIANT VIOLATION: RewindAgent succeeded despite failing pre-rewind snapshot")
	}
	if !errors.Is(err, ErrUnsnapshottedWork) || !strings.Contains(err.Error(), "--discard-unsnapshotted") {
		return fmt.Errorf("INVARIANT VIOLATION: expected ErrUnsnapshottedWork mentioning --discard-unsnapshotted, got %v", err)
	}
	if got := orch.LiveRemoteSandboxID(agentID); got != origSbID {
		return fmt.Errorf("INVARIANT VIOLATION: live sandbox %q was destroyed (now %q) without verified snapshot", origSbID, got)
	}
	if _, perr := remProv.PollStatus(ctx, origSbID); perr != nil {
		return fmt.Errorf("INVARIANT VIOLATION: remote sandbox %q no longer alive on driver: %v", origSbID, perr)
	}

	// Now verify explicit --discard-unsnapshotted succeeds AND durably records work_lost!
	res, err := orch.RewindAgent(ctx, RewindRequest{
		AgentID:              agentID,
		Target:               "turn:1",
		Mode:                 RewindModeCode,
		DiscardUnsnapshotted: true,
	})
	if err != nil {
		return fmt.Errorf("RewindAgent --discard-unsnapshotted failed: %w", err)
	}
	if !res.WorkLostRecorded {
		return errors.New("expected WorkLostRecorded=true on --discard-unsnapshotted")
	}
	env, gerr := dstore.GetAgentEnvironment(agentID)
	if gerr != nil || !env.WorkLost {
		return fmt.Errorf("expected persisted env.WorkLost=true, got env=%+v err=%v", env, gerr)
	}
	return nil
}

func TestRemoteRewindNeverDestroysWithoutVerifiedSnapshotAndMutantControl(t *testing.T) {
	// 1. Normal code MUST satisfy the invariant.
	if err := verifyRemoteRewindPreSnapshotInvariant(t, false); err != nil {
		t.Fatalf("normal remote rewind invariant failed: %v", err)
	}
	// 2. Mutant (skipping pre-rewind snapshot) MUST be caught (fail the invariant check)!
	if err := verifyRemoteRewindPreSnapshotInvariant(t, true); err == nil {
		t.Fatalf("MUTANT SURVIVED: skipping pre-rewind snapshot was NOT caught by safety test")
	} else {
		t.Logf("mutant caught as expected: %v", err)
	}
}

// verifyB1DiscardOnTransientPollError verifies B1 + SF1 + Nit 1:
// With --discard-unsnapshotted while PollStatus returns a transient error (disposition=ReapPending)
// and snapshot_pending=true:
//  1. work_lost MUST be durably recorded (and returned as WorkLostRecorded=true) while
//     snapshot_pending MUST STAY SET (SF1) so the reaper tries SnapshotThenDestroy if the sandbox returns.
//  2. The sandbox MUST NOT be directly destroyed (verified on the driver!); instead the environment
//     is marked reap_pending (returning ErrRemoteReapPending) for the background reaper.
func verifyB1DiscardOnTransientPollError(t *testing.T, enableMutant bool) error {
	t.Helper()
	ctx := context.Background()
	prov := &rewindScriptedProvider{
		toolCallsByQ: map[string]struct {
			path    string
			content string
			reply   string
		}{
			"TURN_ONE": {path: "a.txt", content: "turn-1\n", reply: "ok1"},
		},
	}
	orch, dstore, remProv, agentID := setupRemoteRewindOrchestratorWithDriverArgs(
		t, prov, []string{"--isolation", "I3", "--no-suspend", "--fault-status-error"},
	)

	if _, err := orch.DeliverInbox(ctx, InboxDeliverRequest{AgentID: agentID, Body: "TURN_ONE"}); err != nil {
		return fmt.Errorf("turn 1: %w", err)
	}
	waitForCompletedTurnCount(t, orch, agentID, 1, 20*time.Second)

	envBefore, err := dstore.GetAgentEnvironment(agentID)
	if err != nil {
		return fmt.Errorf("GetAgentEnvironment: %w", err)
	}
	fence, ok := orch.Leader().Fence()
	if !ok {
		return errors.New("leader fence unavailable")
	}
	if err := dstore.SetEnvironmentSnapshotPendingFenced(fence, envBefore.ID, true, time.Now().UTC()); err != nil {
		return fmt.Errorf("SetEnvironmentSnapshotPendingFenced: %w", err)
	}

	orch.testMutantB1DiscardBypassesWorkLostAndReapPending = enableMutant
	res, rerr := orch.RewindAgent(ctx, RewindRequest{
		AgentID:              agentID,
		Target:               "turn:1",
		Mode:                 RewindModeCode,
		DiscardUnsnapshotted: true,
	})
	envAfter, gerr := dstore.GetAgentEnvironment(agentID)
	if gerr != nil {
		return fmt.Errorf("GetAgentEnvironment after rewind: %w", gerr)
	}
	if !errors.Is(rerr, ErrRemoteReapPending) {
		return fmt.Errorf("B1 VIOLATION: expected ErrRemoteReapPending (sandbox not directly destroyed), got err=%v env_state=%q", rerr, envAfter.State)
	}
	if !res.WorkLostRecorded {
		return fmt.Errorf("B1/BB VIOLATION: expected res.WorkLostRecorded=true on error result, got %+v", res)
	}
	if !envAfter.WorkLost {
		return fmt.Errorf("B1 VIOLATION: expected env.WorkLost=true after discard on transient poll error, got env=%+v", envAfter)
	}
	if !envAfter.SnapshotPending {
		return fmt.Errorf("SF1 VIOLATION: expected env.SnapshotPending=true kept for reaper SnapshotThenDestroy, got env=%+v", envAfter)
	}
	if envAfter.State != "reap_pending" {
		return fmt.Errorf("B1 VIOLATION: expected env.State=reap_pending, got %q", envAfter.State)
	}
	if envAfter.SandboxID != envBefore.SandboxID {
		return fmt.Errorf("B1 VIOLATION: expected env.SandboxID=%q preserved, got %q", envBefore.SandboxID, envAfter.SandboxID)
	}
	// Nit 1: assert the sandbox still actually exists on the remote driver!
	ex, eerr := remProv.Executor(envBefore.SandboxID)
	if eerr != nil {
		return fmt.Errorf("Nit1 VIOLATION: expected sandbox %q still accessible on driver, Executor err=%v", envBefore.SandboxID, eerr)
	}
	readResp, readErr := ex.Read(ctx, executor.ReadReq{Path: "a.txt"})
	if readErr != nil || !strings.Contains(string(readResp.Data), "turn-1") {
		return fmt.Errorf("Nit1 VIOLATION: expected sandbox %q still alive with a.txt, got data=%q err=%v", envBefore.SandboxID, string(readResp.Data), readErr)
	}
	return nil
}

func TestB1RemoteRewindDiscardOnTransientPollErrorAndMutantControl(t *testing.T) {
	if err := verifyB1DiscardOnTransientPollError(t, false); err != nil {
		t.Fatalf("B1 normal check failed: %v", err)
	}
	if err := verifyB1DiscardOnTransientPollError(t, true); err == nil {
		t.Fatalf("B1 MUTANT SURVIVED: mutant bypassing work_lost & reap_pending was NOT caught")
	} else {
		t.Logf("B1 mutant caught as expected: %v", err)
	}
}

// verifyS1MidRewindInboxTurnIsolation verifies S1:
// An inbox turn arriving while a rewind is in progress MUST NOT be claimed by markInFlight
// on the old session during rewind; once rewind finishes, the turn runs on the newly forked
// session (leaving the old session completely unmodified).
func verifyS1MidRewindInboxTurnIsolation(t *testing.T, enableMutant bool) error {
	t.Helper()
	ctx := context.Background()
	prov := &rewindScriptedProvider{
		toolCallsByQ: map[string]struct {
			path    string
			content string
			reply   string
		}{
			"TURN_ONE":        {path: "a.txt", content: "turn-1\n", reply: "ok1"},
			"TURN_TWO":        {path: "a.txt", content: "turn-2\n", reply: "ok2"},
			"MID_REWIND_TURN": {path: "c.txt", content: "mid-turn\n", reply: "ok-mid"},
		},
	}
	orch, dstore, agentID, _ := setupLocalRewindOrchestrator(t, prov)

	for i, body := range []string{"TURN_ONE", "TURN_TWO"} {
		if _, err := orch.DeliverInbox(ctx, InboxDeliverRequest{AgentID: agentID, Body: body}); err != nil {
			return fmt.Errorf("deliver %s: %w", body, err)
		}
		waitForCompletedTurnCount(t, orch, agentID, i+1, 15*time.Second)
	}
	origAgt, err := dstore.GetAgent(agentID)
	if err != nil {
		return err
	}
	origSess := origAgt.ActiveSessionID

	var startedMidRewind atomic.Bool
	orch.testMutantS1SkipRewindReservation = enableMutant
	orch.testRewindMidpointHook = func(aid string) {
		// Enqueue a turn and explicitly run a reconciler tick right in the middle of RewindAgent!
		if _, derr := orch.DeliverInbox(ctx, InboxDeliverRequest{AgentID: aid, Body: "MID_REWIND_TURN"}); derr != nil {
			return
		}
		_ = orch.ReconcileOnce(ctx)
		if orch.isInFlight(aid) {
			startedMidRewind.Store(true)
		}
	}

	res, err := orch.RewindAgent(ctx, RewindRequest{
		AgentID: agentID,
		Target:  "turn:1",
		Mode:    RewindModeBoth,
	})
	if err != nil {
		return fmt.Errorf("RewindAgent Both: %w", err)
	}
	if startedMidRewind.Load() {
		return errors.New("S1 VIOLATION: queued inbox turn was claimed in-flight mid-rewind on old session")
	}

	// Wait for MID_REWIND_TURN (which arrived mid-rewind) to execute now that rewind released!
	waitForCompletedTurnCount(t, orch, agentID, 2, 15*time.Second)

	hist := strings.Join(prov.lastSeenHistory(), " | ")
	if !strings.Contains(hist, "TURN_ONE") || !strings.Contains(hist, "MID_REWIND_TURN") || strings.Contains(hist, "TURN_TWO") {
		return fmt.Errorf("S1 VIOLATION: MID_REWIND_TURN did not run cleanly on forked session (history=%q)", hist)
	}
	// Verify original session still has ONLY its 2 original turn checkpoints (unmodified!).
	origPts, err := dstore.ListTurnCheckpoints(agentID, origSess, 10)
	if err != nil {
		return err
	}
	if len(origPts) != 2 {
		return fmt.Errorf("S1 VIOLATION: original session %q was modified (expected 2 turns, got %d)", origSess, len(origPts))
	}
	if res.RestoredSessionID == "" || res.RestoredSessionID == origSess {
		return fmt.Errorf("expected forked session != origSess (%s), got %s", origSess, res.RestoredSessionID)
	}
	return nil
}

func TestS1InboxTurnArrivingMidRewindWaitsAndRunsOnForkedSessionAndMutantControl(t *testing.T) {
	if err := verifyS1MidRewindInboxTurnIsolation(t, false); err != nil {
		t.Fatalf("S1 normal check failed: %v", err)
	}
	if err := verifyS1MidRewindInboxTurnIsolation(t, true); err == nil {
		t.Fatalf("S1 MUTANT SURVIVED: skipping o.rewinding reservation was NOT caught")
	} else {
		t.Logf("S1 mutant caught as expected: %v", err)
	}
}

// s2FakeClaudeCodeAdapter exposes the exact claudecode.Descriptor() capabilities (Fork=true,
// ForkAtTurn=false) so we can prove S2 refuses default Both rewind up front BEFORE any snapshot
// or sandbox recycle!
type s2FakeClaudeCodeAdapter struct {
	mu       sync.Mutex
	repoPath string
}

func (a *s2FakeClaudeCodeAdapter) Descriptor() adapter.HarnessDescriptor {
	return claudecode.Descriptor()
}
func (a *s2FakeClaudeCodeAdapter) StartOrWake(_ context.Context, req adapter.StartOrWakeReq) (adapter.StartOrWakeResp, error) {
	sid := req.NativeSessionID
	if sid == "" {
		sid = req.SessionID
	}
	return adapter.StartOrWakeResp{NativeSessionID: sid, SessionKey: "cc:" + sid}, nil
}
func (a *s2FakeClaudeCodeAdapter) RunTask(_ context.Context, _ adapter.RunTaskReq, _ adapter.EventSink) (adapter.TaskOutcome, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	_ = os.WriteFile(filepath.Join(a.repoPath, "a.txt"), []byte("cc-turn-1\n"), 0o644)
	return adapter.TaskOutcome{Status: adapter.TaskCompleted, Report: "cc done"}, nil
}
func (a *s2FakeClaudeCodeAdapter) Deliver(context.Context, adapter.DeliverReq) error { return nil }
func (a *s2FakeClaudeCodeAdapter) Interrupt(context.Context, string, int) error      { return nil }
func (a *s2FakeClaudeCodeAdapter) CancelTask(context.Context, string, string) error  { return nil }
func (a *s2FakeClaudeCodeAdapter) Terminate(context.Context, string) error           { return nil }
func (a *s2FakeClaudeCodeAdapter) Sleep(context.Context, string) error               { return nil }
func (a *s2FakeClaudeCodeAdapter) AttachPTY(context.Context, adapter.AttachPTYReq) error {
	return adapter.ErrUnsupportedCapability
}
func (a *s2FakeClaudeCodeAdapter) Fork(_ context.Context, req adapter.ForkReq) (adapter.ForkResp, error) {
	if req.AtTurn > 0 {
		return adapter.ForkResp{}, adapter.ErrUnsupportedCapability
	}
	return adapter.ForkResp{NativeSessionID: req.TargetNativeID}, nil
}
func (a *s2FakeClaudeCodeAdapter) RespondPermission(context.Context, adapter.PermissionDecision) error {
	return nil
}

func TestS2ClaudeCodeBothRewindRefusedBeforeAnyRecycle(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	repo := initRewindGitRepo(t)
	dstore, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = dstore.Close() })

	wsStore := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		RootDir:         filepath.Join(tmp, "worktrees"),
		PrivateStoreDir: filepath.Join(tmp, "ws-obj"),
		FenceValidator:  workspace.NewStoreFenceValidator(dstore),
	})
	t.Cleanup(func() { _ = wsStore.Close(context.Background()) })

	ccAdp := &s2FakeClaudeCodeAdapter{repoPath: repo}
	drv := NewLocalPlacementDriver(dstore, repo, ccAdp)
	orch, err := New(Config{
		Store:          dstore,
		Driver:         drv,
		WorkspaceStore: wsStore,
		TickInterval:   25 * time.Millisecond,
		Leader: LeaderConfig{
			InstanceID:    "leader-s2-cc",
			LeaseTTL:      10 * time.Second,
			RenewInterval: 2 * time.Second,
		},
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	runCtx, cancel := context.WithCancel(context.Background())
	orch.Start(runCtx)
	t.Cleanup(func() {
		cancel()
		orch.Stop()
	})
	waitRewindLeader(t, orch, 3*time.Second)

	fence, _ := orch.Leader().Fence()
	det, err := dstore.SpawnManagedAgent(fence, store.SpawnManagedAgentReq{
		Agent: store.Agent{
			ID:      "agt_s2_claudecode",
			Name:    "s2-cc-worker",
			Kind:    "worker",
			Harness: "claude-code",
			State:   store.AgentStateSleeping,
		},
		WorkDir: repo,
	}, time.Now().UTC())
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	agentID := det.Agent.ID

	if _, err := orch.DeliverInbox(ctx, InboxDeliverRequest{AgentID: agentID, Body: "cc turn 1"}); err != nil {
		t.Fatalf("DeliverInbox: %v", err)
	}
	waitForCompletedTurnCount(t, orch, agentID, 1, 15*time.Second)

	// Install a trap on pre-rewind snapshot: S2 MUST refuse BEFORE any snapshot/mutation/recycle!
	var snapshotAttempted atomic.Bool
	orch.testPreRewindSnapshotHook = func(context.Context, string) error {
		snapshotAttempted.Store(true)
		return errors.New("should never be called when capability check fails up front")
	}

	_, err = orch.RewindAgent(ctx, RewindRequest{
		AgentID: agentID,
		Target:  "turn:1", // default mode for turn:N is Both
	})
	if err == nil {
		t.Fatalf("S2: expected claude-code Both rewind to be refused up front")
	}
	if !errors.Is(err, adapter.ErrUnsupportedCapability) {
		t.Fatalf("S2: expected ErrUnsupportedCapability, got %v", err)
	}
	if !strings.Contains(err.Error(), "conversation rewind not supported for claude-code; use --code") {
		t.Fatalf("S2: expected clear guidance message, got %q", err.Error())
	}
	if snapshotAttempted.Load() {
		t.Fatalf("S2: pre-rewind snapshot/mutation ran despite unsupported ForkAtTurn capability")
	}
}

func TestS4RewindAndUndoPersistFailureCompensatesMutations(t *testing.T) {
	ctx := context.Background()
	prov := &rewindScriptedProvider{
		toolCallsByQ: map[string]struct {
			path    string
			content string
			reply   string
		}{
			"TURN_ONE": {path: "a.txt", content: "turn-1-s4\n", reply: "ok1"},
			"TURN_TWO": {path: "a.txt", content: "turn-2-s4\n", reply: "ok2"},
		},
	}
	orch, dstore, agentID, repo := setupLocalRewindOrchestrator(t, prov)

	for i, body := range []string{"TURN_ONE", "TURN_TWO"} {
		if _, err := orch.DeliverInbox(ctx, InboxDeliverRequest{AgentID: agentID, Body: body}); err != nil {
			t.Fatal(err)
		}
		waitForCompletedTurnCount(t, orch, agentID, i+1, 15*time.Second)
	}
	origAgt, _ := dstore.GetAgent(agentID)
	origSess := origAgt.ActiveSessionID

	// 1. Inject RecordRewindCheckpoint failure -> Both rewind MUST roll back code AND session!
	orch.testFailRewindPersistHook = func(string) error {
		return errors.New("simulated DB disk full on RecordRewindCheckpoint")
	}
	if _, err := orch.RewindAgent(ctx, RewindRequest{
		AgentID: agentID,
		Target:  "turn:1",
		Mode:    RewindModeBoth,
	}); err == nil {
		t.Fatalf("expected error when RecordRewindCheckpoint fails")
	}
	orch.testFailRewindPersistHook = nil

	if raw, _ := os.ReadFile(filepath.Join(repo, "a.txt")); string(raw) != "turn-2-s4\n" {
		t.Fatalf("S4: expected a.txt rolled back to turn-2-s4 after RecordRewindCheckpoint failure, got %q", string(raw))
	}
	afterFailAgt, _ := dstore.GetAgent(agentID)
	if afterFailAgt.ActiveSessionID != origSess {
		t.Fatalf("S4: expected active session rolled back to %q, got %q", origSess, afterFailAgt.ActiveSessionID)
	}

	// 2. Perform real Both rewind, then inject MarkRewindUndone failure -> Undo MUST roll back code AND session!
	rwdRes, err := orch.RewindAgent(ctx, RewindRequest{
		AgentID: agentID,
		Target:  "turn:1",
		Mode:    RewindModeBoth,
	})
	if err != nil {
		t.Fatalf("RewindAgent Both: %v", err)
	}
	forkedSess := rwdRes.RestoredSessionID

	orch.testFailMarkUndoneHook = func(string) error {
		return errors.New("simulated DB error on MarkRewindUndone")
	}
	if _, err := orch.UndoRewindAgent(ctx, UndoRewindRequest{AgentID: agentID}); err == nil {
		t.Fatalf("expected error when MarkRewindUndone fails")
	}
	orch.testFailMarkUndoneHook = nil

	if raw, _ := os.ReadFile(filepath.Join(repo, "a.txt")); string(raw) != "turn-1-s4\n" {
		t.Fatalf("S4: expected a.txt rolled back to turn-1-s4 after MarkRewindUndone failure, got %q", string(raw))
	}
	afterUndoFailAgt, _ := dstore.GetAgent(agentID)
	if afterUndoFailAgt.ActiveSessionID != forkedSess {
		t.Fatalf("S4: expected active session rolled back to forked %q, got %q", forkedSess, afterUndoFailAgt.ActiveSessionID)
	}
	if _, ok, _ := dstore.GetLatestUndoableRewind(agentID); !ok {
		t.Fatalf("S4: rewind checkpoint should still be undoable after failed MarkRewindUndone")
	}
}

func TestS5UndoPersistsPreUndoSnapshotForRedoAndN6Warning(t *testing.T) {
	ctx := context.Background()
	prov := &rewindScriptedProvider{
		toolCallsByQ: map[string]struct {
			path    string
			content string
			reply   string
		}{
			"TURN_ONE": {path: "a.txt", content: "turn-1-s5\n", reply: "ok1"},
			"TURN_TWO": {path: "a.txt", content: "turn-2-s5\n", reply: "ok2"},
		},
	}
	orch, _, agentID, repo := setupLocalRewindOrchestrator(t, prov)

	for i, body := range []string{"TURN_ONE", "TURN_TWO"} {
		if _, err := orch.DeliverInbox(ctx, InboxDeliverRequest{AgentID: agentID, Body: body}); err != nil {
			t.Fatal(err)
		}
		waitForCompletedTurnCount(t, orch, agentID, i+1, 15*time.Second)
	}

	// Rewind to turn 1, edit a.txt to "turn-1-plus-edit\n", then Undo back to turn 2.
	if _, err := orch.RewindAgent(ctx, RewindRequest{
		AgentID: agentID,
		Target:  "turn:1",
		Mode:    RewindModeCode,
	}); err != nil {
		t.Fatalf("Rewind to turn 1: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("turn-1-plus-edit\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	undoRes, err := orch.UndoRewindAgent(ctx, UndoRewindRequest{AgentID: agentID})
	if err != nil {
		t.Fatalf("UndoRewindAgent: %v", err)
	}
	if undoRes.PreUndoSnapshotID == "" || undoRes.Checkpoint.PreUndoSnapshotID != undoRes.PreUndoSnapshotID {
		t.Fatalf("S5: expected PreUndoSnapshotID persisted on undo, got %+v", undoRes)
	}
	if raw, _ := os.ReadFile(filepath.Join(repo, "a.txt")); string(raw) != "turn-2-s5\n" {
		t.Fatalf("a.txt after undo = %q, want turn-2-s5", string(raw))
	}

	// ListRewindPoints MUST surface LatestUndone with PreUndoSnapshotID for picker/CLI redo.
	pts, err := orch.ListRewindPoints(ctx, agentID, 10)
	if err != nil {
		t.Fatalf("ListRewindPoints: %v", err)
	}
	if pts.LatestUndone == nil || pts.LatestUndone.PreUndoSnapshotID != undoRes.PreUndoSnapshotID {
		t.Fatalf("S5: expected LatestUndone with PreUndoSnapshotID=%q, got %+v", undoRes.PreUndoSnapshotID, pts.LatestUndone)
	}

	// Redo: rewind back to snap:<PreUndoSnapshotID> restores "turn-1-plus-edit\n"!
	if _, err := orch.RewindAgent(ctx, RewindRequest{
		AgentID: agentID,
		Target:  "snap:" + undoRes.PreUndoSnapshotID,
		Mode:    RewindModeCode,
	}); err != nil {
		t.Fatalf("S5 redo to pre-undo snapshot: %v", err)
	}
	if raw, _ := os.ReadFile(filepath.Join(repo, "a.txt")); string(raw) != "turn-1-plus-edit\n" {
		t.Fatalf("S5: a.txt after redo = %q, want turn-1-plus-edit", string(raw))
	}

	// N6: When --discard-unsnapshotted falls back to older LastSnapshotID, Warnings is populated!
	orch.testPreRewindSnapshotHook = func(context.Context, string) error {
		return errors.New("injected pre-rewind snapshot failure")
	}
	discRes, err := orch.RewindAgent(ctx, RewindRequest{
		AgentID:              agentID,
		Target:               "turn:1",
		Mode:                 RewindModeCode,
		DiscardUnsnapshotted: true,
	})
	orch.testPreRewindSnapshotHook = nil
	if err != nil {
		t.Fatalf("N6 discard rewind: %v", err)
	}
	if len(discRes.Warnings) == 0 || !strings.Contains(strings.Join(discRes.Warnings, " "), "falls back to older snapshot") {
		t.Fatalf("N6: expected fallback snapshot warning on --discard-unsnapshotted, got %+v", discRes.Warnings)
	}
}

// verifyBBCompensationPreservesWorkLost verifies BB across BOTH compensation paths
// (Both-mode conversation fork failure AND checkpoint persist failure) after --discard-unsnapshotted
// destroys the live sandbox:
//   - env.WorkLost MUST remain true with kind="rewind_discard_unsnapshotted"
//   - the returned RewindResult MUST carry WorkLostRecorded=true alongside the error.
func verifyBBCompensationPreservesWorkLost(t *testing.T, path string, enableMutant bool) error {
	t.Helper()
	ctx := context.Background()
	prov := &rewindScriptedProvider{
		toolCallsByQ: map[string]struct {
			path    string
			content string
			reply   string
		}{
			"TURN_ONE": {path: "a.txt", content: "turn-1\n", reply: "ok1"},
			"TURN_TWO": {path: "a.txt", content: "turn-2\n", reply: "ok2"},
		},
	}
	orch, dstore, _, agentID := setupRemoteRewindOrchestratorWithDriverArgs(
		t, prov, []string{"--isolation", "I3", "--no-suspend"},
	)
	for i, body := range []string{"TURN_ONE", "TURN_TWO"} {
		if _, err := orch.DeliverInbox(ctx, InboxDeliverRequest{AgentID: agentID, Body: body}); err != nil {
			return fmt.Errorf("turn %d: %w", i+1, err)
		}
		waitForCompletedTurnCount(t, orch, agentID, i+1, 20*time.Second)
	}
	envBefore, err := dstore.GetAgentEnvironment(agentID)
	if err != nil {
		return fmt.Errorf("GetAgentEnvironment before: %w", err)
	}

	orch.testMutantBBRollbackClearsWorkLost = enableMutant
	orch.testPreRewindSnapshotHook = func(context.Context, string) error {
		return errors.New("injected pre-rewind snapshot failure")
	}
	req := RewindRequest{
		AgentID:              agentID,
		Target:               "turn:1",
		DiscardUnsnapshotted: true,
	}
	switch path {
	case "both_fork_fail":
		req.Mode = RewindModeBoth
		orch.testFailConversationForkHook = func(string) error {
			return errors.New("injected conversation fork failure")
		}
	case "persist_fail":
		req.Mode = RewindModeCode
		orch.testFailRewindPersistHook = func(string) error {
			return errors.New("injected persist checkpoint failure")
		}
	default:
		return fmt.Errorf("unknown BB test path %q", path)
	}

	res, rerr := orch.RewindAgent(ctx, req)
	if rerr == nil {
		return fmt.Errorf("path=%s: expected rewind error", path)
	}
	envAfter, gerr := dstore.GetAgentEnvironment(agentID)
	if gerr != nil {
		return fmt.Errorf("GetAgentEnvironment after: %w", gerr)
	}
	if !res.WorkLostRecorded {
		return fmt.Errorf("BB VIOLATION (path=%s): expected res.WorkLostRecorded=true on error result, got %+v", path, res)
	}
	if !envAfter.WorkLost || envAfter.WorkLostKind != "rewind_discard_unsnapshotted" {
		return fmt.Errorf("BB VIOLATION (path=%s): compensation erased work_lost after sandbox destroy: env=%+v", path, envAfter)
	}
	if envAfter.LastSnapshotID != envBefore.LastSnapshotID {
		return fmt.Errorf("path=%s: expected LastSnapshotID rolled back to %q, got %q", path, envBefore.LastSnapshotID, envAfter.LastSnapshotID)
	}
	return nil
}

func TestBBCompensationPreservesWorkLostAndMutantControl(t *testing.T) {
	for _, path := range []string{"both_fork_fail", "persist_fail"} {
		if err := verifyBBCompensationPreservesWorkLost(t, path, false); err != nil {
			t.Fatalf("BB normal check (%s) failed: %v", path, err)
		}
		if err := verifyBBCompensationPreservesWorkLost(t, path, true); err == nil {
			t.Fatalf("BB MUTANT SURVIVED (%s): rollback clearing work_lost was NOT caught", path)
		} else {
			t.Logf("BB mutant (%s) caught as expected: %v", path, err)
		}
	}
}

// TestSF2TransientVerifyFailureDoesNotMarkWorkLost verifies SF2:
// Without --discard-unsnapshotted, a clean remote env whose sandbox is gone MUST fail the
// rewind cleanly (without recording crash_unsnapshotted work_lost) when LastSnapshotID
// verification fails with a transient error; whereas a definite missing/corrupt verification
// failure (ErrSnapshotNotFound) DOES record crash_unsnapshotted work_lost.
func TestSF2TransientVerifyFailureDoesNotMarkWorkLost(t *testing.T) {
	ctx := context.Background()
	prov := &rewindScriptedProvider{
		toolCallsByQ: map[string]struct {
			path    string
			content string
			reply   string
		}{
			"TURN_ONE": {path: "a.txt", content: "turn-1\n", reply: "ok1"},
			"TURN_TWO": {path: "a.txt", content: "turn-2\n", reply: "ok2"},
		},
	}
	orch, dstore, remProv, agentID := setupRemoteRewindOrchestrator(t, prov)
	for i, body := range []string{"TURN_ONE", "TURN_TWO"} {
		if _, err := orch.DeliverInbox(ctx, InboxDeliverRequest{AgentID: agentID, Body: body}); err != nil {
			t.Fatalf("turn %d: %v", i+1, err)
		}
		waitForCompletedTurnCount(t, orch, agentID, i+1, 20*time.Second)
	}

	// Simulate a persisted sandbox reference whose remote sandbox is already gone (not_found)
	// on a clean (non-pending, non-degraded) environment.
	sbID := orch.LiveRemoteSandboxID(agentID)
	if sbID == "" {
		t.Fatalf("expected live remote sandbox")
	}
	if err := remProv.DestroySandbox(ctx, sbID); err != nil {
		t.Fatalf("DestroySandbox: %v", err)
	}
	// Clear in-memory live handle and pin the dead sandbox_id on the clean env row so
	// applyRemoteCodeRestoreLocked hits AttachSandbox -> not_found + LastSnapshotID verify!
	orch.mu.Lock()
	delete(orch.remoteSandboxes, agentID)
	delete(orch.sandboxToAgent, "fake-remote:"+sbID)
	orch.mu.Unlock()
	envBefore, err := dstore.GetAgentEnvironment(agentID)
	if err != nil {
		t.Fatalf("GetAgentEnvironment: %v", err)
	}
	fence, ok := orch.Leader().Fence()
	if !ok {
		t.Fatalf("leader fence unavailable")
	}
	if err := dstore.UpdateEnvironmentBindingFenced(fence, envBefore.ID, "sb_gone_sf2", "remote://fake-remote/sb_gone_sf2", "running", "", time.Now().UTC()); err != nil {
		t.Fatalf("UpdateEnvironmentBindingFenced: %v", err)
	}

	// 1. Transient verify error -> rewind MUST fail AND env.WorkLost MUST stay false!
	transientErr := errors.New("transient disk i/o timeout")
	orch.testVerifyCurrentSnapHook = func(context.Context, string, string) error {
		return transientErr
	}
	res, err := orch.RewindAgent(ctx, RewindRequest{
		AgentID: agentID,
		Target:  "turn:1",
		Mode:    RewindModeCode,
	})
	if !errors.Is(err, transientErr) {
		t.Fatalf("SF2 VIOLATION: expected transient verify error, got res=%+v err=%v", res, err)
	}
	envAfterTransient, gerr := dstore.GetAgentEnvironment(agentID)
	if gerr != nil {
		t.Fatalf("GetAgentEnvironment: %v", gerr)
	}
	if envAfterTransient.WorkLost || envAfterTransient.WorkLostKind != "" {
		t.Fatalf("SF2 VIOLATION: transient verify failure spuriously recorded work_lost: %+v", envAfterTransient)
	}

	// 2. Definite verify error (ErrSnapshotNotFound) -> DOES record crash_unsnapshotted!
	orch.testVerifyCurrentSnapHook = func(context.Context, string, string) error {
		return fmt.Errorf("%w: corrupt blob", workspace.ErrSnapshotNotFound)
	}
	res2, err2 := orch.RewindAgent(ctx, RewindRequest{
		AgentID: agentID,
		Target:  "turn:1",
		Mode:    RewindModeCode,
	})
	orch.testVerifyCurrentSnapHook = nil
	if err2 != nil {
		t.Fatalf("expected rewind with definite missing current snapshot on dead sandbox to succeed and record crash_unsnapshotted, got err=%v", err2)
	}
	if !res2.WorkLostRecorded {
		t.Fatalf("expected WorkLostRecorded=true on definite snapshot corruption, got %+v", res2)
	}
	envAfterDefinite, gerr := dstore.GetAgentEnvironment(agentID)
	if gerr != nil {
		t.Fatalf("GetAgentEnvironment: %v", gerr)
	}
	if !envAfterDefinite.WorkLost || envAfterDefinite.WorkLostKind != "crash_unsnapshotted" {
		t.Fatalf("expected work_lost=true kind=crash_unsnapshotted on definite corruption, got %+v", envAfterDefinite)
	}
}

// TestBAStartupRecoversLeftoverLocalRewindBackups verifies BA item 4:
// On startup/leader acquisition, leftover `.yoke-rewind-backup-*` dirs in local agent worktrees
// are automatically recovered (or reported loudly in durable agent events when files collide).
func TestBAStartupRecoversLeftoverLocalRewindBackups(t *testing.T) {
	ParallelTest(t)
	orch, dstore, agentID, repo := setupLocalRewindOrchestrator(t, &rewindScriptedProvider{})

	// Drop a leftover backup dir with one missing file (auto-recovered) and verify durable event!
	backupDir := filepath.Join(repo, ".yoke-rewind-backup-crash1")
	if err := os.MkdirAll(backupDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(backupDir, "recovered.txt"), []byte("saved-by-startup\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	orch.reconcileLocalRewindBackupsOnStartup(time.Now().UTC())

	raw, err := os.ReadFile(filepath.Join(repo, "recovered.txt"))
	if err != nil || string(raw) != "saved-by-startup\n" {
		t.Fatalf("expected recovered.txt restored on startup, got %q err=%v", string(raw), err)
	}
	if _, err := os.Stat(backupDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected empty recovered backup dir removed, stat err=%v", err)
	}
	events, err := dstore.ListAgentEvents(agentID, 10)
	if err != nil {
		t.Fatalf("ListAgentEvents: %v", err)
	}
	found := false
	for _, ev := range events {
		if ev.Kind == "rewind.backup_recovered" && strings.Contains(ev.Summary, backupDir) {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected durable rewind.backup_recovered agent event, got %+v", events)
	}
}

// TestNit2PrewarmRemoteAgentRefusesWhileRewinding verifies Nit 2:
// PrewarmRemoteAgent MUST check o.rewinding and refuse with ErrRewindActive while a rewind is active.
func TestNit2PrewarmRemoteAgentRefusesWhileRewinding(t *testing.T) {
	ParallelTest(t)
	ctx := context.Background()
	orch, _, _, agentID := setupRemoteRewindOrchestrator(t, &rewindScriptedProvider{})

	if err := orch.tryReserveRewind(agentID); err != nil {
		t.Fatalf("tryReserveRewind: %v", err)
	}
	defer orch.releaseRewind(agentID)

	if _, err := orch.PrewarmRemoteAgent(ctx, agentID); !errors.Is(err, ErrRewindActive) {
		t.Fatalf("Nit2 VIOLATION: PrewarmRemoteAgent while rewinding: want ErrRewindActive, got %v", err)
	}
}
