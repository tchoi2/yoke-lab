package sessionmanager

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tchoi2/tawl/internal/config"
	"github.com/tchoi2/tawl/internal/provider"
	"github.com/tchoi2/tawl/internal/store"
)

type mockProvider struct {
	calls atomic.Int32
	fn    func(req provider.GenerateRequest) provider.GenerateResult
}

func (m *mockProvider) ContextWindow(model string) int { return 200_000 }

func (m *mockProvider) GenerateStream(ctx context.Context, req provider.GenerateRequest, cb provider.StreamCallbacks) (provider.GenerateResult, error) {
	m.calls.Add(1)
	res := m.fn(req)
	for _, p := range res.Parts {
		if !p.Thought && p.Text != "" && cb.OnTextDelta != nil {
			cb.OnTextDelta(p.Text)
		}
	}
	return res, nil
}

func TestWorktreeWorkerNoticeHeartbeatAndNoDeadlock(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TAWL_HOME", tmp)
	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.ToolLimit = 1 // Deliberately 1 to prove spawn_agent does NOT deadlock leaf tool_limit!
	cfg.PerSessionConcurrency = 2

	// Create a real git repo for worker worktree test
	repoDir := filepath.Join(tmp, "app")
	_ = os.MkdirAll(repoDir, 0o755)
	_ = os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("# App\n"), 0o644)
	_ = exec.Command("git", "-C", repoDir, "init", "-b", "main").Run()
	_ = exec.Command("git", "-C", repoDir, "config", "user.email", "test@tawl.local").Run()
	_ = exec.Command("git", "-C", repoDir, "config", "user.name", "TAWL Test").Run()
	_ = exec.Command("git", "-C", repoDir, "add", ".").Run()
	_ = exec.Command("git", "-C", repoDir, "commit", "-m", "init").Run()

	mp := &mockProvider{
		fn: func(req provider.GenerateRequest) provider.GenerateResult {
			last := req.Messages[len(req.Messages)-1]
			lastText := ""
			hasToolResp := false
			for _, p := range last.Parts {
				if p.FunctionResponse != nil {
					hasToolResp = true
				}
				lastText += p.Text
			}

			// Subagent call -> uses leaf tool `read` while parent is inside `spawn_agent` (deadlock test when ToolLimit=1!)
			if strings.Contains(req.SystemPrompt, "focused TAWL subagent") {
				if !hasToolResp {
					return provider.GenerateResult{
						Parts:       []store.MessagePart{{FunctionCall: &store.FunctionCall{ID: "sub_read", Name: "read", Args: json.RawMessage(`{"path":"README.md"}`)}}},
						InputTokens: 50, OutputTokens: 10, CostUSD: 0.001,
					}
				}
				return provider.GenerateResult{
					Parts:       []store.MessagePart{{Text: "Subagent verified README"}},
					InputTokens: 60, OutputTokens: 10, CostUSD: 0.001,
				}
			}

			if strings.Contains(lastText, "HEARTBEAT_QUIET_TEST") {
				return provider.GenerateResult{
					Parts:       []store.MessagePart{{Text: "HEARTBEAT_OK"}},
					InputTokens: 100, OutputTokens: 5, CostUSD: 0.001,
				}
			}
			if strings.Contains(lastText, "RUN_WORKER_TASK") && !hasToolResp {
				return provider.GenerateResult{
					Parts:       []store.MessagePart{{FunctionCall: &store.FunctionCall{ID: "sp1", Name: "spawn_agent", Args: json.RawMessage(`{"role":"researcher","prompt":"check readme"}`)}}},
					InputTokens: 100, OutputTokens: 20, CostUSD: 0.001,
				}
			}
			return provider.GenerateResult{
				Parts:       []store.MessagePart{{Text: "Done cleanly."}},
				InputTokens: 100, OutputTokens: 10, CostUSD: 0.001,
			}
		},
	}

	dstore, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer dstore.Close()

	mgr, err := New(cfg, dstore, mp)
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	// 1. Stamp chief-of-staff session
	cosDir := filepath.Join(tmp, "cos")
	cosMeta, err := mgr.CreateSession(CreateSessionReq{
		ID:       "cos",
		Title:    "Chief of Staff",
		Template: "chief-of-staff",
		Cwd:      cosDir,
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	if !cosMeta.Pinned {
		t.Fatal("expected chief-of-staff (cos) session to be pinned by default")
	}
	cosDetails, err := mgr.InspectSessionFull("cos", 10)
	if err != nil {
		t.Fatal(err)
	}
	if cosDetails.Config.MaxToolRounds != 1024 || cosDetails.Config.MaxDepth != 3 || cosDetails.Config.MaxAgents != 4 || cosDetails.Config.MaxLeafTools != 8 {
		t.Fatalf("unexpected default per-session limits: %+v", cosDetails.Config)
	}
	if _, err := os.Stat(filepath.Join(cosDir, "HEARTBEAT.md")); err != nil {
		t.Fatalf("chief-of-staff template missing HEARTBEAT.md: %v", err)
	}

	// 2. Empty check.sh -> 0 LLM calls!
	beforeCalls := mp.calls.Load()
	mgr.TriggerScheduleNow(store.Schedule{
		ID:         "sch_empty",
		SessionID:  cosMeta.ID,
		Name:       "empty-check",
		EverySec:   300,
		CheckCmd:   "true", // empty stdout
		TargetMode: "fresh",
		Enabled:    true,
	})
	if mp.calls.Load() != beforeCalls {
		t.Fatalf("expected 0 LLM calls on empty check.sh, got %d -> %d", beforeCalls, mp.calls.Load())
	}

	// 3. --target fresh returning HEARTBEAT_OK -> auto-archives & sends 0 messages to CoS!
	mgr.TriggerScheduleNow(store.Schedule{
		ID:         "sch_hb_ok",
		SessionID:  cosMeta.ID,
		Name:       "hb-ok",
		EverySec:   300,
		TargetMode: "fresh",
		Prompt:     "HEARTBEAT_QUIET_TEST",
		Enabled:    true,
	})
	time.Sleep(250 * time.Millisecond)
	_, cosMsgs, _ := mgr.InspectSession("cos", 10)
	if len(cosMsgs) != 0 {
		t.Fatalf("expected 0 messages in CoS after HEARTBEAT_OK, got %d", len(cosMsgs))
	}

	// 4. Spawn coding worker with git worktree + nested spawn_agent (under ToolLimit=1) -> delivers [WORKER COMPLETED] notice to CoS!
	wrkMeta, err := mgr.CreateSession(CreateSessionReq{
		ID:              "wrk-1",
		Title:           "Auth Fix",
		Kind:            store.KindWorker,
		ParentSessionID: "cos",
		Cwd:             repoDir,
		Worktree:        true,
		InitialPrompt:   "RUN_WORKER_TASK",
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	if wrkMeta.WorktreeBranch != "tawl/wrk-1" || wrkMeta.Cwd == repoDir {
		t.Fatalf("expected isolated git worktree, got %+v", wrkMeta)
	}

	// Wait for worker completion notice to process in CoS
	deadline := time.Now().Add(5 * time.Second)
	notified := false
	for time.Now().Before(deadline) {
		_, msgs, _ := mgr.InspectSession("cos", 10)
		for _, m := range msgs {
			for _, p := range m.Parts {
				if strings.Contains(p.Text, "[WORKER COMPLETED: wrk-1") {
					notified = true
				}
			}
		}
		if notified {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !notified {
		t.Fatal("CoS never received [WORKER COMPLETED] notice from worker")
	}

	// 5. Archiving clean worker prunes its worktree directory cleanly
	if err := mgr.ArchiveSession("wrk-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(wrkMeta.WorktreePath); !os.IsNotExist(err) {
		t.Fatalf("expected clean worktree %s to be pruned on archive", wrkMeta.WorktreePath)
	}

	// 6. Test idle auto-archive (-archive-after default 720h = 30d): archives settled unpinned idle sessions, preserves pinned CoS!
	idleMeta, err := mgr.CreateSession(CreateSessionReq{
		ID:           "stale-idle",
		Title:        "Stale Adhoc Session",
		Cwd:          tmp,
		MaxDepth:     2,
		MaxAgents:    2,
		MaxLeafTools: 4,
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	if n := mgr.RunIdleAutoArchive(time.Now().UTC().Add(721 * time.Hour)); n != 1 {
		t.Fatalf("expected 1 stale unpinned session auto-archived after 721h, got %d", n)
	}
	staleIdx, _ := dstore.GetSessionIndex(idleMeta.ID)
	cosIdx, _ := dstore.GetSessionIndex("cos")
	if !staleIdx.Archived || cosIdx.Archived {
		t.Fatalf("expected stale-idle archived and pinned cos preserved: stale=%+v cos=%+v", staleIdx, cosIdx)
	}
}

func TestParentModelInheritanceAndExplicitModelOverride(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TAWL_HOME", tmp)
	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")

	var subModels []string
	var subEfforts []string
	var mu sync.Mutex

	mp := &mockProvider{
		fn: func(req provider.GenerateRequest) provider.GenerateResult {
			mu.Lock()
			subModels = append(subModels, req.Model)
			subEfforts = append(subEfforts, req.Effort)
			mu.Unlock()
			return provider.GenerateResult{
				Parts:       []store.MessagePart{{Text: "ok"}},
				InputTokens: 20, OutputTokens: 5,
			}
		},
	}

	dstore, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer dstore.Close()

	mgr, err := New(cfg, dstore, mp)
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	// Create Chief of Staff running on OpenAI GPT-5.4 (xhigh)
	parentMeta, err := mgr.CreateSession(CreateSessionReq{
		ID:       "cos-oai",
		Title:    "CoS OpenAI",
		Template: "chief-of-staff",
		Cwd:      filepath.Join(tmp, "cos-oai"),
		Model:    "openai/gpt-5.4",
		Effort:   "xhigh",
	}, false)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Child worker WITHOUT model/effort -> MUST inherit parent's openai/gpt-5.4 + xhigh!
	wrkInherited, err := mgr.CreateWorkerSession(context.Background(), parentMeta.ID, "Inherit Worker", tmp, "task 1", "", "", "", false)
	if err != nil {
		t.Fatal(err)
	}
	detInh, err := mgr.InspectSessionFull(wrkInherited.ID, 5)
	if err != nil {
		t.Fatal(err)
	}
	if detInh.Config.Model != "openai/gpt-5.4" || detInh.Config.Effort != "xhigh" {
		t.Fatalf("expected child worker to inherit parent model=openai/gpt-5.4 effort=xhigh, got model=%s effort=%s", detInh.Config.Model, detInh.Config.Effort)
	}

	// 2. Child worker WITH explicit model override (even shorthand "claude-opus-4-6") -> MUST use anthropic/claude-opus-4-6 + medium!
	wrkOverride, err := mgr.CreateWorkerSession(context.Background(), parentMeta.ID, "Claude Worker", tmp, "task 2", "", "claude-opus-4-6", "medium", false)
	if err != nil {
		t.Fatal(err)
	}
	detOvr, err := mgr.InspectSessionFull(wrkOverride.ID, 5)
	if err != nil {
		t.Fatal(err)
	}
	if detOvr.Config.Model != "anthropic/claude-opus-4-6" || detOvr.Config.Effort != "medium" {
		t.Fatalf("expected overridden worker model=anthropic/claude-opus-4-6 effort=medium, got model=%s effort=%s", detOvr.Config.Model, detOvr.Config.Effort)
	}

	// 3. In-session subagents: default inherits parent (openai/gpt-5.4 + xhigh), explicit uses local/qwen3-coder + minimal!
	parentAct, err := mgr.ensureActor(parentMeta.ID)
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	subModels, subEfforts = nil, nil
	mu.Unlock()

	if _, err := parentAct.eng.RunSubagentAtDepth(context.Background(), "root", 1, "researcher", "check a", "", "", true); err != nil {
		t.Fatal(err)
	}
	if _, err := parentAct.eng.RunSubagentAtDepth(context.Background(), "root", 1, "coder", "check b", "qwen3-coder", "minimal", true); err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(subModels) < 2 {
		t.Fatalf("expected at least 2 subagent calls, got %v", subModels)
	}
	// Find the two subagent calls (ignoring any background worker turns if still finishing)
	sawInheritedSub, sawOverriddenSub := false, false
	for i := range subModels {
		if subModels[i] == "openai/gpt-5.4" && subEfforts[i] == "xhigh" {
			sawInheritedSub = true
		}
		if subModels[i] == "local/qwen3-coder" && subEfforts[i] == "minimal" {
			sawOverriddenSub = true
		}
	}
	if !sawInheritedSub || !sawOverriddenSub {
		t.Fatalf("subagent model inheritance/override mismatch: models=%v efforts=%v", subModels, subEfforts)
	}
}
