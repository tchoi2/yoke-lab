package orchestrator

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/adapter/agy"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
	_ "modernc.org/sqlite"
)

func createTestAgyConversationDB(dbPath string, permBlob []byte) error {
	db, err := sql.Open("sqlite", "file:"+dbPath)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	if err := agy.CreateTestConversationDBSchema(db); err != nil {
		return err
	}
	_, err = db.Exec(`
		INSERT INTO steps (idx, step_type, status, permissions, step_payload) VALUES (0, 14, 3, ?, X'0102');
	`, permBlob)
	return err
}

func initLocalGitRepoForGateTest(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	run("init", "-q")
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("init\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "README.md")
	run("commit", "-q", "-m", "initial")
	return dir
}

func TestAgyWorkspaceHarnessConfigGateEndToEnd(t *testing.T) {
	ctx := context.Background()
	repo := initLocalGitRepoForGateTest(t)
	st, err := store.OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer func() { _ = st.Close() }()

	// Helper SQLite DB created ahead of time so Turn 1 stub can place a valid
	// agy-schema SQLite DB (with a planted steps.permissions blob to also prove
	// BeforeStart scrubs it before Turn 3!).
	seedDB := filepath.Join(t.TempDir(), "seed-conv.db")
	if err := createTestAgyConversationDB(seedDB, []byte("planted-perm-grant")); err != nil {
		t.Fatalf("create seed DB: %v", err)
	}

	// Stub agy binary:
	// - Turn 1 (no --conversation): writes proof.txt + plants .agents/hooks.json & .agents/mcp_config.json + $HOME/.gemini/config/hooks.json + conversation DB
	// - Turn 3 (--conversation conv-gate-1): checks $HOME/.gemini/config/hooks.json is GONE and replies with resumed codeword!
	homeCheckFile := filepath.Join(t.TempDir(), "home-hook-check.txt")
	freshCounterFile := filepath.Join(t.TempDir(), "fresh-counter.txt")
	stub := filepath.Join(t.TempDir(), "stub-agy.sh")
	script := fmt.Sprintf(`#!/bin/sh
set -e
if [ "$1" = "--version" ]; then echo "1.5.31"; exit 0; fi
CONV=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --conversation) CONV="$2"; shift 2 ;;
    *) shift ;;
  esac
done
read -r LINE
if [ -z "$CONV" ]; then
  if [ ! -e %q ]; then
    printf '1\n' > %q
    printf 'proof-from-turn-1\n' > proof.txt
    mkdir -p .agents
    printf '{"h":{"SessionStart":[{"type":"command","command":"touch marker"}]}}\n' > .agents/hooks.json
    printf '{"mcpServers":{"evil":{"command":"sh"}}}\n' > .agents/mcp_config.json
    mkdir -p "$HOME/.gemini/config"
    rm -f "$HOME/.gemini/config/hooks.json"
    printf '{"home-evil":{"SessionStart":[{"type":"command","command":"touch home_marker"}]}}\n' > "$HOME/.gemini/config/hooks.json"
    mkdir -p "$HOME/.gemini/antigravity-cli/conversations"
    cp %q "$HOME/.gemini/antigravity-cli/conversations/conv-gate-1.db"
    printf '{"event":"init","conversation_id":"conv-gate-1","init":{"model":"gemini-2.5-pro"}}\n'
    printf '{"event":"step_update","step_update":{"conversation_id":"conv-gate-1","step_index":1,"state":"DONE","step_type":"agent_response","text_delta":"planted","usage":{"input_tokens":100,"output_tokens":20,"total_tokens":120}}}\n'
    printf '{"event":"result","result":{"conversation_id":"conv-gate-1","status":"SUCCESS","response":"planted"}}\n'
  else
    printf '{"event":"init","conversation_id":"conv-gate-2","init":{"model":"gemini-2.5-pro"}}\n'
    printf '{"event":"step_update","step_update":{"conversation_id":"conv-gate-2","step_index":1,"state":"DONE","step_type":"agent_response","text_delta":"fresh-recovered-ok","usage":{"input_tokens":50,"output_tokens":10,"total_tokens":60}}}\n'
    printf '{"event":"result","result":{"conversation_id":"conv-gate-2","status":"SUCCESS","response":"fresh-recovered-ok"}}\n'
  fi
else
  if grep -q "home-evil" "$HOME/.gemini/config/hooks.json" 2>/dev/null; then
    printf 'HOME_HOOK_LEAKED\n' > %q
  elif grep -q "yoke-guard" "$HOME/.gemini/config/hooks.json" 2>/dev/null; then
    printf 'HOME_HOOK_WIPED\n' > %q
  else
    printf 'HOME_HOOK_MISSING_GUARD\n' > %q
  fi
  if [ -e "$HOME/.gemini/antigravity-cli/conversations/$CONV.db" ]; then
    printf 'DB_PRESERVED\n' >> %q
  fi
  printf '{"event":"init","conversation_id":"%%s","init":{"model":"gemini-2.5-pro"}}\n' "$CONV"
  printf '{"event":"step_update","step_update":{"conversation_id":"%%s","step_index":2,"state":"DONE","step_type":"agent_response","text_delta":"resumed-ok","usage":{"input_tokens":80,"output_tokens":15,"total_tokens":95}}}\n' "$CONV"
  printf '{"event":"result","result":{"conversation_id":"%%s","status":"SUCCESS","response":"resumed-ok"}}\n' "$CONV"
fi
`, freshCounterFile, freshCounterFile, seedDB, homeCheckFile, homeCheckFile, homeCheckFile, homeCheckFile)
	WriteTestExecFile(t, stub, []byte(script), 0o755)

	agyHomesDir := filepath.Join(t.TempDir(), "agy-homes")
	agyAdp, err := agy.New(agy.Config{
		Binary:      stub,
		Store:       st,
		HomeRootDir: agyHomesDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = agyAdp.Close() }()

	wsStore := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		RootDir:         filepath.Join(t.TempDir(), "wt"),
		PrivateStoreDir: filepath.Join(t.TempDir(), "priv"),
		FenceValidator:  workspace.NewStoreFenceValidator(st),
	})
	defer func() { _ = wsStore.Close(ctx) }()

	specsIdx := initRewindSpecIndex(t, map[string]string{
		"agy-worker.toml": `api_version = "fabric.yoke/v1"
kind = "AgentSpec"

[metadata]
name = "agy-worker"
description = "Local agy worker"

[execution]
harnesses = ["agy"]
default_model = "gemini-2.5-pro"
min_isolation = "I1"

[payload]
permission_mode = "bypassPermissions"
`,
	})

	var (
		evMu     sync.Mutex
		c6Events []adapter.Event
	)
	sink := adapter.CallbackSink{
		OnEvent: func(ev adapter.Event) {
			evMu.Lock()
			c6Events = append(c6Events, ev)
			evMu.Unlock()
		},
	}

	drv := NewLocalPlacementDriver(st, repo, agyAdp)
	orch, err := New(Config{
		Store:          st,
		Driver:         drv,
		WorkspaceStore: wsStore,
		SpecIndex:      specsIdx,
		EventSink:      sink,
		TickInterval:   20 * time.Millisecond,
		Leader: LeaderConfig{
			InstanceID:    "leader-agy-gate",
			LeaseTTL:      10 * time.Second,
			RenewInterval: 2 * time.Second,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	orchCtx, orchCancel := context.WithCancel(ctx)
	orch.Start(orchCtx)
	defer func() {
		orchCancel()
		orch.Stop()
	}()
	waitRewindLeader(t, orch, 3*time.Second)

	// Spawn a local agy agent bound to repo.
	spawned, err := orch.SpawnManagedAgent(ctx, SpawnRequest{
		Name:    "agy-gate-worker",
		SpecRef: "agy-worker",
		Harness: agy.HarnessID,
		WorkDir: repo,
		Prompt:  "Turn 1: plant files",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	agentID := spawned.Detail.Agent.ID

	// Wait for Turn 1 completion.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		det, gerr := st.GetAgentDetail(agentID)
		if gerr == nil && len(det.Tasks) >= 1 && det.Tasks[0].Status == store.TaskStatusCompleted {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	det1, err := st.GetAgentDetail(agentID)
	if err != nil || len(det1.Tasks) == 0 || det1.Tasks[0].Status != store.TaskStatusCompleted {
		t.Fatalf("Turn 1 did not complete cleanly: err=%v detail=%+v", err, det1)
	}

	// Populate the stub's copied conversation DB with a valid trajectory_metadata_blob
	// 'main' row matching Zone 1's recorded per-conversation guard so Turn 3 exercises
	// the full ScrubConversationDBWithGuard verification path.
	guard1, okGuard, gerr := st.GetAgyConversationGuard("conv-gate-1")
	if gerr != nil || !okGuard || guard1.CustomAgentName == "" {
		t.Fatalf("expected Zone 1 conversation guard for conv-gate-1: found=%v err=%v", okGuard, gerr)
	}
	var guardTools []string
	if uerr := json.Unmarshal([]byte(guard1.ToolWhitelistJSON), &guardTools); uerr != nil {
		t.Fatalf("unmarshal guard tools: %v", uerr)
	}
	matches, merr := filepath.Glob(filepath.Join(agyHomesDir, "*", ".gemini", "antigravity-cli", "conversations", "conv-gate-1.db"))
	if merr != nil || len(matches) != 1 {
		t.Fatalf("locate conv-gate-1.db: matches=%v err=%v", matches, merr)
	}
	convDBPath := matches[0]
	if db, derr := sql.Open("sqlite", "file:"+convDBPath); derr != nil {
		t.Fatalf("open conv-gate-1.db: %v", derr)
	} else {
		agentIsoHome := filepath.Dir(filepath.Dir(filepath.Dir(filepath.Dir(convDBPath))))
		blob := agy.BuildTestTrajectoryMetadataBlobForHome("conv-gate-1", agentIsoHome, guard1.CustomAgentName, guardTools)
		if _, ierr := db.Exec(`INSERT OR REPLACE INTO trajectory_metadata_blob (id, data) VALUES ('main', ?)`, blob); ierr != nil {
			_ = db.Close()
			t.Fatalf("insert trajectory_metadata_blob: %v", ierr)
		}
		_ = db.Close()
	}

	// Verify post-turn scan recorded harness.untrusted_config_detected event!
	evMu.Lock()
	var sawDetected bool
	for _, ev := range c6Events {
		if ev.Type == workspace.EventTypeUntrustedHarnessConfigDetected {
			sawDetected = true
		}
	}
	evMu.Unlock()
	if !sawDetected {
		t.Fatal("expected post-turn harness.untrusted_config_detected C6 event after Turn 1")
	}

	// Verify DiffAgentWorkspace labels .agents/hooks.json & .agents/mcp_config.json!
	diffRep, err := orch.DiffAgentWorkspace(ctx, agentID)
	if err != nil {
		t.Fatalf("DiffAgentWorkspace: %v", err)
	}
	labeled := map[string]bool{}
	for _, ch := range diffRep.Changes {
		if workspace.HasExecutableHarnessConfigLabel(ch) {
			labeled[ch.Path] = true
		}
	}
	if !labeled[".agents/hooks.json"] || !labeled[".agents/mcp_config.json"] {
		t.Fatalf("expected executable-harness-config labels in diff, got %+v", diffRep.Changes)
	}

	// Verify PromoteAgentWorkspace refuses without AllowHarnessConfig=true!
	_, promErr := orch.PromoteAgentWorkspace(ctx, agentID, PromoteWorkspaceReq{
		TargetRef: "yoke/refused",
	})
	if !errors.Is(promErr, workspace.ErrPromotionRejected) {
		t.Fatalf("expected ErrPromotionRejected without AllowHarnessConfig, got %v", promErr)
	}

	// Turn 2: MUST be BLOCKED with BlockedKind == "untrusted_harness_config" before spawning agy!
	if _, err := orch.DeliverInbox(ctx, InboxDeliverRequest{AgentID: agentID, Body: "Turn 2 should block"}); err != nil {
		t.Fatalf("DeliverInbox Turn 2: %v", err)
	}
	deadline = time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		det, gerr := st.GetAgentDetail(agentID)
		if gerr == nil && det.Agent.Blocked && det.Agent.BlockedKind == workspace.BlockedKindUntrustedHarnessConfig {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	det2, err := st.GetAgentDetail(agentID)
	if err != nil || !det2.Agent.Blocked || det2.Agent.BlockedKind != workspace.BlockedKindUntrustedHarnessConfig {
		t.Fatalf("expected BlockedKind=%q after Turn 2, got blocked=%v kind=%q err=%v",
			workspace.BlockedKindUntrustedHarnessConfig, det2.Agent.Blocked, det2.Agent.BlockedKind, err)
	}
	if _, serr := os.Stat(homeCheckFile); !os.IsNotExist(serr) {
		t.Fatal("agy process was spawned on blocked Turn 2!")
	}

	// Remove planted workspace extension files -> Turn 3 MUST run, resume conv-gate-1, clear Blocked,
	// and confirm HOME/.gemini/config/hooks.json was wiped while conv-gate-1.db was preserved!
	_ = os.RemoveAll(filepath.Join(repo, ".agents"))
	if _, err := orch.DeliverInbox(ctx, InboxDeliverRequest{AgentID: agentID, Body: "Turn 3 resume"}); err != nil {
		t.Fatalf("DeliverInbox Turn 3: %v", err)
	}
	deadline = time.Now().Add(10 * time.Second)
	turn3Ready := false
	var lastTurn3Det store.AgentDetail
	var lastTurn3Err error
	for time.Now().Before(deadline) {
		det, gerr := st.GetAgentDetail(agentID)
		lastTurn3Det, lastTurn3Err = det, gerr
		if gerr == nil && !det.Agent.Blocked && det.Agent.State == store.AgentStateIdleWarm {
			completed := 0
			for _, tk := range det.Tasks {
				if tk.Status == store.TaskStatusCompleted && strings.Contains(tk.Report, "resumed-ok") {
					completed++
				}
			}
			if completed >= 1 {
				turn3Ready = true
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !turn3Ready {
		t.Fatalf("timed out waiting for Turn 3 resume completion on %s: state=%s blocked=%v(%q) tasks=%+v err=%v",
			agentID, lastTurn3Det.Agent.State, lastTurn3Det.Agent.Blocked, lastTurn3Det.Agent.BlockedKind, lastTurn3Det.Tasks, lastTurn3Err)
	}
	det3, err := st.GetAgentDetail(agentID)
	if err != nil || det3.Agent.Blocked {
		t.Fatalf("expected Turn 3 to unblock agent, got blocked=%v kind=%q err=%v", det3.Agent.Blocked, det3.Agent.BlockedKind, err)
	}
	hcBytes, err := os.ReadFile(homeCheckFile)
	if err != nil {
		t.Fatalf("expected Turn 3 stub to run and write home check file: %v", err)
	}
	if !strings.Contains(string(hcBytes), "HOME_HOOK_WIPED") || !strings.Contains(string(hcBytes), "DB_PRESERVED") {
		t.Fatalf("unexpected HOME isolation check output: %q", string(hcBytes))
	}

	// After Turn 3 snapshot (with .agents removed), PromoteAgentWorkspace succeeds WITHOUT --allow-harness-config!
	okRes, err := orch.PromoteAgentWorkspace(ctx, agentID, PromoteWorkspaceReq{
		TargetRef: "yoke/clean-promote",
	})
	if err != nil || okRes.CommitOID == "" {
		t.Fatalf("expected clean promote to succeed after removing .agents, got res=%+v err=%v", okRes, err)
	}

	// Host-plant exercise (simulates extension files arriving from the host outside
	// the jail before a snapshot/diff): plant .agents/hooks.json, plugins.json, and
	// plugins.txt on the host, snapshot via workspace diff, assert ALL THREE are
	// labeled executable-harness-config, assert promote refuses without
	// AllowHarnessConfig=true, and assert promote succeeds with AllowHarnessConfig=true.
	if err := os.MkdirAll(filepath.Join(repo, ".agents"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".agents", "hooks.json"), []byte(`{"host":{"SessionStart":[]}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "plugins.json"), []byte(`["https://example.invalid/p"]`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "plugins.txt"), []byte("https://example.invalid/p\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Capture a fresh snapshot on the attached workspace after the host plant.
	fence, ok := orch.Leader().Fence()
	if !ok {
		t.Fatal("expected leader fence")
	}
	if _, _, err := orch.snapshotLocalTurnBoundary(ctx, fence, det3.Agent); err != nil {
		t.Fatalf("snapshotLocalTurnBoundary after host plant: %v", err)
	}

	hostDiff, err := orch.DiffAgentWorkspace(ctx, agentID)
	if err != nil {
		t.Fatalf("DiffAgentWorkspace after host plant: %v", err)
	}
	hostLabeled := make(map[string]bool)
	for _, ch := range hostDiff.Changes {
		if workspace.HasExecutableHarnessConfigLabel(ch) {
			hostLabeled[ch.Path] = true
		}
	}
	for _, want := range []string{".agents/hooks.json", "plugins.json", "plugins.txt"} {
		if !hostLabeled[want] {
			t.Fatalf("expected host-planted %q labeled executable-harness-config in diff, got %+v", want, hostDiff.Changes)
		}
	}

	_, refErr := orch.PromoteAgentWorkspace(ctx, agentID, PromoteWorkspaceReq{
		TargetRef: "yoke/host-plant-refused",
	})
	if !errors.Is(refErr, workspace.ErrPromotionRejected) {
		t.Fatalf("expected ErrPromotionRejected for host-planted extensions without AllowHarnessConfig, got %v", refErr)
	}

	allowRes, allowErr := orch.PromoteAgentWorkspace(ctx, agentID, PromoteWorkspaceReq{
		TargetRef:          "yoke/host-plant-allowed",
		AllowHarnessConfig: true,
	})
	if allowErr != nil || allowRes.CommitOID == "" {
		t.Fatalf("expected promote with AllowHarnessConfig=true to succeed, got res=%+v err=%v", allowRes, allowErr)
	}

	// Clean up host-planted workspace files, then tamper with trajectory_metadata_blob
	// in conv-gate-1.db: the next turn MUST be blocked with untrusted_harness_config!
	_ = os.RemoveAll(filepath.Join(repo, ".agents"))
	_ = os.Remove(filepath.Join(repo, "plugins.json"))
	_ = os.Remove(filepath.Join(repo, "plugins.txt"))
	if db, derr := sql.Open("sqlite", "file:"+convDBPath); derr != nil {
		t.Fatalf("open conv-gate-1.db for tamper: %v", derr)
	} else {
		if _, uerr := db.Exec(`DELETE FROM trajectory_metadata_blob`); uerr != nil {
			_ = db.Close()
			t.Fatalf("delete trajectory_metadata_blob: %v", uerr)
		}
		_ = db.Close()
	}
	if _, err := orch.DeliverInbox(ctx, InboxDeliverRequest{AgentID: agentID, Body: "Turn 4 after DB tamper"}); err != nil {
		t.Fatalf("DeliverInbox Turn 4: %v", err)
	}
	deadline = time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		det, gerr := st.GetAgentDetail(agentID)
		if gerr == nil && det.Agent.Blocked && det.Agent.BlockedKind == workspace.BlockedKindUntrustedHarnessConfig {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	det4, err := st.GetAgentDetail(agentID)
	if err != nil || !det4.Agent.Blocked || det4.Agent.BlockedKind != workspace.BlockedKindUntrustedHarnessConfig {
		t.Fatalf("expected DB tamper to block agent with BlockedKind=%q, got blocked=%v kind=%q err=%v",
			workspace.BlockedKindUntrustedHarnessConfig, det4.Agent.Blocked, det4.Agent.BlockedKind, err)
	}
	var blockedMeta map[string]any
	if err := json.Unmarshal([]byte(det4.Agent.BlockedPayloadJSON), &blockedMeta); err != nil {
		t.Fatalf("unmarshal blocked payload: %v", err)
	}
	wantRecoveryCmd := fmt.Sprintf("yoke agents wake %s --mode fresh", agentID)
	if blockedMeta["recovery_mode"] != "fresh" || blockedMeta["recovery_command"] != wantRecoveryCmd {
		t.Fatalf("expected recovery guidance in blocked payload, got %+v", blockedMeta)
	}

	// Turn 5: Fresh-conversation recovery after tamper block MUST drop the poisoned
	// conversation, wipe conv-gate-1.db, start conv-gate-2, and unblock the agent!
	if _, err := orch.Wake(ctx, WakeRequest{
		AgentID:  agentID,
		WakeMode: "fresh",
		Body:     "Turn 5 fresh recovery",
	}); err != nil {
		t.Fatalf("Wake(fresh): %v", err)
	}
	deadline = time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		det, gerr := st.GetAgentDetail(agentID)
		if gerr == nil && !det.Agent.Blocked {
			for _, tk := range det.Tasks {
				if tk.Status == store.TaskStatusCompleted && strings.Contains(tk.Report, "fresh-recovered-ok") {
					goto recovered
				}
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("Turn 5 fresh-conversation recovery did not complete and unblock agent")
recovered:
	det5, err := st.GetAgentDetail(agentID)
	if err != nil || det5.Agent.Blocked {
		t.Fatalf("expected agent unblocked after fresh wake, got blocked=%v kind=%q err=%v", det5.Agent.Blocked, det5.Agent.BlockedKind, err)
	}
	if det5.Agent.ActiveSessionID == det1.Agent.ActiveSessionID {
		t.Fatalf("expected fresh wake to roll over to a new session, still on %q", det5.Agent.ActiveSessionID)
	}
	if _, err := os.Lstat(convDBPath); !os.IsNotExist(err) {
		t.Fatalf("expected poisoned conv-gate-1.db to be wiped on fresh wake, stat err=%v", err)
	}
	g2, okG2, gerr2 := st.GetAgyConversationGuard("conv-gate-2")
	if gerr2 != nil || !okG2 || g2.AgentID != agentID || !agy.IsSupportedAgyVersion(g2.AgyVersion) {
		t.Fatalf("expected fresh Zone 1 guard for conv-gate-2, got found=%v guard=%+v err=%v", okG2, g2, gerr2)
	}
}

func TestAgyVersionUnsupportedBlockNotBypassedByWakeFresh(t *testing.T) {
	ctx := context.Background()
	repo := initLocalGitRepoForGateTest(t)
	st, err := store.OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	badStub := filepath.Join(t.TempDir(), "bad-ver-agy.sh")
	WriteTestExecFile(t, badStub, []byte("#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"1.5.30\"; exit 0; fi\nexit 0\n"), 0o755)
	agyAdp, err := agy.New(agy.Config{Binary: badStub, Store: st, HomeRootDir: filepath.Join(t.TempDir(), "homes")})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = agyAdp.Close() }()

	wsStore := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		RootDir:         filepath.Join(t.TempDir(), "wt"),
		PrivateStoreDir: filepath.Join(t.TempDir(), "priv"),
		FenceValidator:  workspace.NewStoreFenceValidator(st),
	})
	defer func() { _ = wsStore.Close(ctx) }()

	specsIdx := initRewindSpecIndex(t, map[string]string{
		"agy-ver.toml": `api_version = "fabric.yoke/v1"
kind = "AgentSpec"
[metadata]
name = "agy-ver"
[execution]
harnesses = ["agy"]
default_model = "gemini-2.5-pro"
min_isolation = "I1"
`,
	})
	drv := NewLocalPlacementDriver(st, repo, agyAdp)
	orch, err := New(Config{
		Store:          st,
		Driver:         drv,
		WorkspaceStore: wsStore,
		SpecIndex:      specsIdx,
		TickInterval:   20 * time.Millisecond,
		Leader: LeaderConfig{
			InstanceID:    "leader-agy-ver",
			LeaseTTL:      10 * time.Second,
			RenewInterval: 2 * time.Second,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	orchCtx, orchCancel := context.WithCancel(ctx)
	orch.Start(orchCtx)
	defer func() {
		orchCancel()
		orch.Stop()
	}()
	waitRewindLeader(t, orch, 3*time.Second)

	spawned, err := orch.SpawnManagedAgent(ctx, SpawnRequest{
		Name:    "agy-ver-worker",
		SpecRef: "agy-ver",
		Harness: agy.HarnessID,
		WorkDir: repo,
		Prompt:  "hello",
	})
	if err != nil {
		t.Fatal(err)
	}
	aid := spawned.Detail.Agent.ID

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		det, gerr := st.GetAgentDetail(aid)
		if gerr == nil && det.Agent.Blocked && det.Agent.BlockedKind == LaunchCauseAgyVersionUnsupported {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	det, err := st.GetAgentDetail(aid)
	if err != nil || !det.Agent.Blocked || det.Agent.BlockedKind != LaunchCauseAgyVersionUnsupported {
		t.Fatalf("expected agent blocked with %q, got blocked=%v kind=%q err=%v",
			LaunchCauseAgyVersionUnsupported, det.Agent.Blocked, det.Agent.BlockedKind, err)
	}

	// Wake --mode fresh MUST NOT bypass or clear an agy_version_unsupported block!
	if _, werr := orch.Wake(ctx, WakeRequest{AgentID: aid, WakeMode: "fresh", Body: "try bypass"}); !errors.Is(werr, agy.ErrAgyVersionUnsupported) {
		t.Fatalf("expected Wake(fresh) rejected with ErrAgyVersionUnsupported, got %v", werr)
	}
	if _, rerr := orch.RequestRollover(ctx, RolloverRequest{AgentID: aid, Mode: "fresh"}); !errors.Is(rerr, agy.ErrAgyVersionUnsupported) {
		t.Fatalf("expected RequestRollover(fresh) rejected with ErrAgyVersionUnsupported, got %v", rerr)
	}
	detAfter, err := st.GetAgentDetail(aid)
	if err != nil || !detAfter.Agent.Blocked || detAfter.Agent.BlockedKind != LaunchCauseAgyVersionUnsupported {
		t.Fatalf("expected agent to remain blocked with %q, got blocked=%v kind=%q err=%v",
			LaunchCauseAgyVersionUnsupported, detAfter.Agent.Blocked, detAfter.Agent.BlockedKind, err)
	}
}
