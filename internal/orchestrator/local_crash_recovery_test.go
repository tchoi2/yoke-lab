package orchestrator

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/authz"
	"github.com/tchoi2/yoke/internal/sandbox/remote"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
)

type crashRecoveryStubAdapter struct {
	mu          sync.Mutex
	workDirs    map[string]string
	awake       map[string]bool
	interrupted map[string]chan struct{}
	onRunTask   func(ctx context.Context, req adapter.RunTaskReq, workDir string, interruptCh <-chan struct{}) (adapter.TaskOutcome, error)
}

func newCrashRecoveryStubAdapter(onRun func(ctx context.Context, req adapter.RunTaskReq, workDir string, interruptCh <-chan struct{}) (adapter.TaskOutcome, error)) *crashRecoveryStubAdapter {
	return &crashRecoveryStubAdapter{
		workDirs:    make(map[string]string),
		awake:       make(map[string]bool),
		interrupted: make(map[string]chan struct{}),
		onRunTask:   onRun,
	}
}

func (a *crashRecoveryStubAdapter) Descriptor() adapter.HarnessDescriptor {
	return adapter.HarnessDescriptor{
		HarnessID:    "yoke-native",
		Capabilities: adapter.Capabilities{},
	}
}

func (a *crashRecoveryStubAdapter) StartOrWake(_ context.Context, req adapter.StartOrWakeReq) (adapter.StartOrWakeResp, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.workDirs[req.AgentID] = req.WorkDir
	a.awake[req.AgentID] = true
	if _, ok := a.interrupted[req.AgentID]; !ok {
		a.interrupted[req.AgentID] = make(chan struct{}, 1)
	}
	nsid := strings.TrimSpace(req.NativeSessionID)
	if nsid == "" {
		nsid = "ns_" + req.SessionID
	}
	return adapter.StartOrWakeResp{NativeSessionID: nsid}, nil
}

func (a *crashRecoveryStubAdapter) Deliver(_ context.Context, _ adapter.DeliverReq) error {
	return adapter.ErrUnsupportedCapability
}

func (a *crashRecoveryStubAdapter) RunTask(ctx context.Context, req adapter.RunTaskReq, _ adapter.EventSink) (adapter.TaskOutcome, error) {
	a.mu.Lock()
	wd := a.workDirs[req.AgentID]
	ch := a.interrupted[req.AgentID]
	// Drain any stale interrupt signal from a prior turn.
	select {
	case <-ch:
	default:
	}
	a.mu.Unlock()
	if a.onRunTask != nil {
		return a.onRunTask(ctx, req, wd, ch)
	}
	return adapter.TaskOutcome{Status: adapter.TaskCompleted, Report: "ok"}, nil
}

func (a *crashRecoveryStubAdapter) Interrupt(_ context.Context, agentID string, _ int) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.awake[agentID] {
		return adapter.ErrNotAwake
	}
	if ch, ok := a.interrupted[agentID]; ok {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	return nil
}

func (a *crashRecoveryStubAdapter) CancelTask(ctx context.Context, agentID, _ string) error {
	return a.Interrupt(ctx, agentID, 0)
}

func (a *crashRecoveryStubAdapter) Sleep(_ context.Context, agentID string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.awake, agentID)
	return nil
}

func (a *crashRecoveryStubAdapter) Terminate(ctx context.Context, agentID string) error {
	return a.Sleep(ctx, agentID)
}

func (a *crashRecoveryStubAdapter) RespondPermission(_ context.Context, _ adapter.PermissionDecision) error {
	return nil
}

func (a *crashRecoveryStubAdapter) Fork(_ context.Context, _ adapter.ForkReq) (adapter.ForkResp, error) {
	return adapter.ForkResp{}, adapter.ErrUnsupportedCapability
}

func (a *crashRecoveryStubAdapter) AttachPTY(_ context.Context, _ adapter.AttachPTYReq) error {
	return adapter.ErrUnsupportedCapability
}

func initLocalCrashGitRepo(t *testing.T) string {
	t.Helper()
	repo := filepath.Join(t.TempDir(), "local-repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(),
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=/dev/null",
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
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("base\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "README.md")
	runGit("commit", "-m", "initial")
	return repo
}

func TestLocalAgentCrashRecovery_RehydratesWorkspaceDiffPromoteQueuedTurnAndControl(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "daemon.db")
	privDir := filepath.Join(tmp, "workspace-objects")
	repo := initLocalCrashGitRepo(t)

	ds, err := store.OpenDaemonStore(dbPath)
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer func() { _ = ds.Close() }()

	// --- Daemon 1: materialize local workspace, start Turn 1, write uncommitted file, and "crash" mid-turn ---
	ws1 := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		PrivateStoreDir: privDir,
		FenceValidator:  workspace.NewStoreFenceValidator(ds),
	})
	ws1.SetPersistSnapshots(true)

	turn1Entered := make(chan struct{})
	turn1Release := make(chan struct{})
	adp1 := newCrashRecoveryStubAdapter(func(runCtx context.Context, _ adapter.RunTaskReq, workDir string, _ <-chan struct{}) (adapter.TaskOutcome, error) {
		if err := os.WriteFile(filepath.Join(workDir, "uncommitted.txt"), []byte("turn 1 partial work\n"), 0o644); err != nil {
			return adapter.TaskOutcome{Status: adapter.TaskFailed}, err
		}
		close(turn1Entered)
		select {
		case <-turn1Release:
			return adapter.TaskOutcome{Status: adapter.TaskCompleted, Report: "late"}, nil
		case <-runCtx.Done():
			return adapter.TaskOutcome{Status: adapter.TaskCanceled}, runCtx.Err()
		}
	})

	drv1 := NewLocalPlacementDriver(ds, repo, adp1)
	orch1, err := New(Config{
		Store:          ds,
		Driver:         drv1,
		WorkspaceStore: ws1,
		TickInterval:   20 * time.Millisecond,
		Leader: LeaderConfig{
			InstanceID:    "daemon-1",
			LeaseTTL:      2 * time.Second,
			RenewInterval: 500 * time.Millisecond,
		},
	})
	if err != nil {
		t.Fatalf("New orch1: %v", err)
	}
	orch1.Start(ctx)
	waitUntil(t, 3*time.Second, func() bool { return orch1.Leader().IsReady() }, "orch1 leader ready")

	fence1, ok := orch1.Leader().Fence()
	if !ok {
		t.Fatal("expected orch1 fence")
	}
	det, err := ds.SpawnManagedAgent(fence1, store.SpawnManagedAgentReq{
		Agent: store.Agent{
			ID:      "agt_local_crash",
			Name:    "local-crash",
			Kind:    "worker",
			Harness: "yoke-native",
			State:   store.AgentStateSleeping,
		},
		WorkDir:         repo,
		EnvironmentKind: store.EnvKindLocalDir,
		IsolationLevel:  "I2",
		InitialPrompt:   "turn 1 write file",
		FoundingTask: &store.Task{
			ID:     "tsk_turn_1",
			Prompt: "turn 1 write file",
			Status: store.TaskStatusQueued,
		},
	}, time.Now().UTC())
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	orch1.Notify()

	select {
	case <-turn1Entered:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Turn 1 to write uncommitted file")
	}

	// Verify agent is active and Turn 1 is durably running in DB.
	preDet, err := ds.GetAgentDetail(det.Agent.ID)
	if err != nil || preDet.Agent.State != store.AgentStateActive {
		t.Fatalf("expected active state mid-turn, got %+v err=%v", preDet.Agent, err)
	}
	t1Pre, err := ds.GetTask("tsk_turn_1")
	if err != nil || t1Pre.Status != store.TaskStatusRunning {
		t.Fatalf("expected tsk_turn_1 running mid-turn, got %+v err=%v", t1Pre, err)
	}

	// Enqueue Turn 2 BEFORE crash (while Turn 1 is still active!).
	turn2Deliv, err := orch1.DeliverInbox(ctx, InboxDeliverRequest{
		AgentID:    det.Agent.ID,
		SenderID:   "user",
		Mode:       "follow_up",
		Urgency:    "immediate",
		Body:       "turn 2 queued before crash",
		CreateTask: true,
	})
	if err != nil || turn2Deliv.TaskID == "" {
		t.Fatalf("DeliverInbox(turn 2): res=%+v err=%v", turn2Deliv, err)
	}

	// Seed prior-epoch daemon headless leases using harness-prefixed keys (yoke-native:ses_*,
	// future-harness:ses_*, legacy native-*) PLUS an unrelated external headless lease and a
	// pty lease to verify epoch-based reaping deletes EVERY prior-epoch daemon headless lease
	// without key enumeration while preserving external and pty leases.
	nativePrefixedKey := "yoke-native:" + det.Agent.ActiveSessionID
	futureHarnessKey := "future-harness:" + det.Agent.ActiveSessionID
	if _, err := ds.AcquireSessionLeaseWithRole(nativePrefixedKey, store.FormatDaemonHeadlessHolderID(fence1, det.Agent.ID, "adp"), "headless", "worker", time.Hour, time.Now().UTC()); err != nil {
		t.Fatalf("seed yoke-native prefixed lease: %v", err)
	}
	if _, err := ds.AcquireSessionLeaseWithRole(futureHarnessKey, "native-legacy-dead-uuid", "headless", "worker", time.Hour, time.Now().UTC()); err != nil {
		t.Fatalf("seed legacy native lease: %v", err)
	}
	if _, err := ds.AcquireSessionLeaseWithRole("ext:unrelated", "ext-1", "headless", "worker", time.Hour, time.Now().UTC()); err != nil {
		t.Fatalf("seed external headless lease: %v", err)
	}
	if _, err := ds.AcquireSessionLease("pty:unrelated", "pty-holder", "pty", time.Hour, time.Now().UTC()); err != nil {
		t.Fatalf("seed pty lease: %v", err)
	}

	// Simulate abrupt daemon crash: cancel orch1 context (Stop releases leader, but leaves agent active
	// because executeTurn returns early on ctx.Err() != nil without calling CommitTurnOutcome!),
	// then re-seed stale turn lease & expire leader lease so Daemon 2 takes over immediately.
	orch1.Stop()
	_ = ws1.Close(ctx)
	if _, err := ds.AcquireSessionLeaseWithRole("turn:"+det.Agent.ID, store.FormatDaemonHeadlessHolderID(fence1, det.Agent.ID, "turn"), "headless", "worker", time.Hour, time.Now().UTC()); err != nil {
		t.Fatalf("re-seed stale turn lease: %v", err)
	}
	if err := ds.ExpireStaleLeaderLease(); err != nil {
		t.Fatalf("ExpireStaleLeaderLease: %v", err)
	}

	// Confirm the agent is indeed wedged in AgentStateActive before Daemon 2 starts.
	wedged, err := ds.GetAgent(det.Agent.ID)
	if err != nil || wedged.State != store.AgentStateActive {
		t.Fatalf("expected crash-left AgentStateActive, got %+v err=%v", wedged, err)
	}

	// --- Daemon 2: fresh WorkspaceStore + Orchestrator against the SAME daemon.db & PrivateStoreDir ---
	ws2 := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		PrivateStoreDir: privDir,
		FenceValidator:  workspace.NewStoreFenceValidator(ds),
	})
	ws2.SetPersistSnapshots(true)
	defer func() { _ = ws2.Close(ctx) }()

	var (
		runMu          sync.Mutex
		ranPrompts     []string
		turn3Started   = make(chan struct{})
		turn3Interrupt = make(chan struct{}, 1)
	)
	adp2 := newCrashRecoveryStubAdapter(func(_ context.Context, req adapter.RunTaskReq, workDir string, intCh <-chan struct{}) (adapter.TaskOutcome, error) {
		body := ""
		if len(req.InboxBatch) > 0 {
			body = req.InboxBatch[0].Body
		}
		runMu.Lock()
		ranPrompts = append(ranPrompts, body)
		runMu.Unlock()
		if strings.Contains(body, "INTERRUPT_ME") {
			close(turn3Started)
			select {
			case <-intCh:
				turn3Interrupt <- struct{}{}
				return adapter.TaskOutcome{Status: adapter.TaskCanceled, Report: "interrupted cleanly"}, nil
			case <-time.After(5 * time.Second):
				return adapter.TaskOutcome{Status: adapter.TaskFailed, Error: "interrupt timeout"}, nil
			}
		}
		if strings.Contains(body, "turn 2") {
			_ = os.WriteFile(filepath.Join(workDir, "turn2.txt"), []byte("turn 2 done\n"), 0o644)
		}
		return adapter.TaskOutcome{Status: adapter.TaskCompleted, Report: "done: " + body}, nil
	})
	drv2 := NewLocalPlacementDriver(ds, repo, adp2)
	orch2, err := New(Config{
		Store:          ds,
		Driver:         drv2,
		WorkspaceStore: ws2,
		TickInterval:   20 * time.Millisecond,
		Leader: LeaderConfig{
			InstanceID:    "daemon-2",
			LeaseTTL:      5 * time.Second,
			RenewInterval: time.Second,
		},
	})
	if err != nil {
		t.Fatalf("New orch2: %v", err)
	}
	defer orch2.Stop()

	// Step 1: Acquire leadership (OnAcquire enqueues fast; post-ready background worker reconciles).
	acquired, err := orch2.Leader().TryAcquire(time.Now().UTC())
	if err != nil || !acquired {
		t.Fatalf("orch2 TryAcquire: acquired=%v err=%v", acquired, err)
	}
	if err := orch2.WaitLocalRecoveryPass(ctx); err != nil {
		t.Fatalf("WaitLocalRecoveryPass: %v", err)
	}

	// Assert 1: Agent reconciled cleanly out of active -> sleeping, Turn 1 marked failed/interrupted,
	// recovery snapshot captured, stale headless leases released, unrelated pty lease untouched!
	recDet, err := ds.GetAgentDetail(det.Agent.ID)
	if err != nil {
		t.Fatalf("GetAgentDetail after recovery: %v", err)
	}
	if recDet.Agent.State != store.AgentStateSleeping {
		t.Fatalf("expected agent state sleeping after crash recovery, got %q", recDet.Agent.State)
	}
	if recDet.WorkLost {
		t.Fatalf("unexpected work_lost=true on healthy recovery: %q", recDet.WorkLostSummary)
	}
	t1After, err := ds.GetTask("tsk_turn_1")
	if err != nil {
		t.Fatalf("GetTask(tsk_turn_1): %v", err)
	}
	if t1After.Status != store.TaskStatusFailed || t1After.Outcome != "interrupted" || !strings.Contains(t1After.Report, "daemon_restarted_mid_turn") {
		t.Fatalf("expected tsk_turn_1 failed/interrupted with daemon_restarted_mid_turn, got %+v", t1After)
	}
	if recDet.Environment == nil || recDet.Environment.LastSnapshotID == "" || recDet.Environment.LastSnapshotID == preDet.Environment.LastSnapshotID {
		t.Fatalf("expected new recovery snapshot on env, before=%q after=%+v", preDet.Environment.LastSnapshotID, recDet.Environment)
	}
	if t1After.SnapshotID != recDet.Environment.LastSnapshotID {
		t.Fatalf("expected tsk_turn_1 snapshot_id=%q to match recovery snapshot %q", t1After.SnapshotID, recDet.Environment.LastSnapshotID)
	}
	if _, lerr := ds.GetSessionLease("turn:" + det.Agent.ID); !errors.Is(lerr, store.ErrNotFound) {
		t.Fatalf("expected stale turn headless lease deleted, got err=%v", lerr)
	}
	if _, lerr := ds.GetSessionLease(nativePrefixedKey); !errors.Is(lerr, store.ErrNotFound) {
		t.Fatalf("expected stale yoke-native prefixed headless lease deleted, got err=%v", lerr)
	}
	if _, lerr := ds.GetSessionLease(futureHarnessKey); !errors.Is(lerr, store.ErrNotFound) {
		t.Fatalf("expected stale legacy native headless lease deleted, got err=%v", lerr)
	}
	if extLease, lerr := ds.GetSessionLease("ext:unrelated"); lerr != nil || extLease.HolderID != "ext-1" {
		t.Fatalf("expected non-daemon external lease preserved, got lease=%+v err=%v", extLease, lerr)
	}
	if ptyLease, lerr := ds.GetSessionLease("pty:unrelated"); lerr != nil || ptyLease.Mode != "pty" {
		t.Fatalf("expected unrelated pty lease preserved, got lease=%+v err=%v", ptyLease, lerr)
	}

	// Assert 2: DiffAgentWorkspace IMMEDIATELY after restart (BEFORE running Turn 2!) shows Turn 1's uncommitted file!
	diffRep, err := orch2.DiffAgentWorkspaceWithOptions(ctx, det.Agent.ID, DiffWorkspaceOptions{IncludePatch: true})
	if err != nil {
		t.Fatalf("DiffAgentWorkspaceWithOptions immediately after restart: %v", err)
	}
	if diffRep.Blocked || len(diffRep.Changes) != 1 || diffRep.Changes[0].Path != "uncommitted.txt" {
		t.Fatalf("expected diff showing uncommitted.txt, got %+v", diffRep)
	}
	if !strings.Contains(diffRep.Patch, "+turn 1 partial work") {
		t.Fatalf("expected patch containing turn 1 partial work, got:\n%s", diffRep.Patch)
	}

	// Assert 3: PromoteAgentWorkspace works against the recovered snapshot!
	promRes, err := orch2.PromoteAgentWorkspace(ctx, det.Agent.ID, PromoteWorkspaceReq{
		TargetRef:     "yoke/recovered-turn1",
		Format:        workspace.ExportFormatBranch,
		CommitMessage: "promote crash-recovered turn 1",
	})
	if err != nil || promRes.CommitOID == "" {
		t.Fatalf("PromoteAgentWorkspace: res=%+v err=%v", promRes, err)
	}
	if pe, perr := ds.GetAgentEnvironment(det.Agent.ID); perr != nil || pe.LastPromotedSnapshotID == "" || pe.LastPromotedSnapshotID != promRes.CandidateSnapshotID {
		t.Fatalf("local promote must record last_promoted_snapshot_id=%q, got env=%+v err=%v", promRes.CandidateSnapshotID, pe, perr)
	}
	showOut, err := exec.Command("git", "-C", repo, "show", "yoke/recovered-turn1:uncommitted.txt").CombinedOutput()
	if err != nil || strings.TrimSpace(string(showOut)) != "turn 1 partial work" {
		t.Fatalf("expected promoted branch to contain uncommitted.txt, got %q err=%v", string(showOut), err)
	}

	// Assert 4: Start orch2 reconciler loop -> pre-crash queued Turn 2 runs and completes cleanly!
	orch2.Start(ctx)
	waitUntil(t, 5*time.Second, func() bool {
		tk, gerr := ds.GetTask(turn2Deliv.TaskID)
		return gerr == nil && tk.Status == store.TaskStatusCompleted
	}, "queued Turn 2 completed")

	// Assert 5: Interrupt and Wake work normally on the recovered agent!
	turn3Deliv, err := orch2.DeliverInbox(ctx, InboxDeliverRequest{
		AgentID:    det.Agent.ID,
		SenderID:   "user",
		Mode:       "follow_up",
		Urgency:    "immediate",
		Body:       "INTERRUPT_ME",
		CreateTask: true,
	})
	if err != nil {
		t.Fatalf("DeliverInbox(turn 3): %v", err)
	}
	select {
	case <-turn3Started:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Turn 3 to start")
	}
	if err := orch2.Interrupt(ctx, det.Agent.ID, 0); err != nil {
		t.Fatalf("Interrupt on recovered agent: %v", err)
	}
	select {
	case <-turn3Interrupt:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for Turn 3 interrupt delivery")
	}
	waitUntil(t, 5*time.Second, func() bool {
		tk, gerr := ds.GetTask(turn3Deliv.TaskID)
		return gerr == nil && tk.Status == store.TaskStatusFailed && tk.Outcome == "interrupted"
	}, "Turn 3 marked interrupted")

	if _, err := orch2.Wake(ctx, WakeRequest{AgentID: det.Agent.ID, Body: "post-interrupt wake"}); err != nil {
		t.Fatalf("Wake on recovered agent: %v", err)
	}
	waitUntil(t, 5*time.Second, func() bool {
		runMu.Lock()
		defer runMu.Unlock()
		for _, p := range ranPrompts {
			if p == "post-interrupt wake" {
				return true
			}
		}
		return false
	}, "Wake turn ran cleanly on recovered agent")
}

func TestLocalAgentCrashRecovery_FailClosedRecordsWorkLost(t *testing.T) {
	cases := []struct {
		name           string
		expectWorkLost bool
		expectStalled  bool
		failLegacyHook bool
		corrupt        func(t *testing.T, privDir, privateGitDir, wsID, repo string)
	}{
		{
			name:           "deleted_worktree_dir",
			expectWorkLost: true,
			corrupt: func(t *testing.T, _, _, _, repo string) {
				if err := os.RemoveAll(repo); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name:           "unreadable_worktree_non_dir",
			expectWorkLost: true,
			corrupt: func(t *testing.T, _, _, _, repo string) {
				if err := os.RemoveAll(repo); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(repo, []byte("not-a-dir"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name:           "missing_private_store_intact_worktree_recovers",
			expectWorkLost: false,
			corrupt: func(t *testing.T, _, privateGitDir, _, repo string) {
				if err := os.WriteFile(filepath.Join(repo, "intact.txt"), []byte("still here\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				if err := os.RemoveAll(privateGitDir); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name:           "corrupt_manifest_json_intact_worktree_recovers",
			expectWorkLost: false,
			corrupt: func(t *testing.T, privDir, _, wsID, repo string) {
				if err := os.WriteFile(filepath.Join(repo, "intact.txt"), []byte("still here\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(privDir, wsID+".manifest.json"), []byte("{not-valid-json"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name:           "legacy_attach_fails_falls_back_to_plain_materialize",
			expectWorkLost: false,
			failLegacyHook: true,
			corrupt: func(t *testing.T, privDir, privateGitDir, wsID, repo string) {
				if err := os.WriteFile(filepath.Join(repo, "intact.txt"), []byte("fallback keeps work\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				_ = os.Remove(filepath.Join(privDir, wsID+".manifest.json"))
				_ = os.RemoveAll(privateGitDir)
			},
		},
		{
			name:           "intact_worktree_both_attach_fail_stalls_never_work_lost",
			expectWorkLost: false,
			expectStalled:  true,
			corrupt: func(t *testing.T, privDir, privateGitDir, wsID, repo string) {
				if err := os.WriteFile(filepath.Join(repo, "intact.txt"), []byte("precious edit\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				// Corrupt .git/HEAD while keeping the worktree directory & files intact and readable.
				if err := os.WriteFile(filepath.Join(repo, ".git", "HEAD"), []byte("corrupt-head-bytes\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				_ = os.Remove(filepath.Join(privDir, wsID+".manifest.json"))
				_ = os.RemoveAll(privateGitDir)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			tmp := t.TempDir()
			dbPath := filepath.Join(tmp, "daemon.db")
			privDir := filepath.Join(tmp, "workspace-objects")
			repo := initLocalCrashGitRepo(t)

			ds, err := store.OpenDaemonStore(dbPath)
			if err != nil {
				t.Fatalf("OpenDaemonStore: %v", err)
			}
			defer func() { _ = ds.Close() }()

			// Acquire leader 1, spawn local agent, attach workspace, mark active + running task.
			lease1, err := ds.AcquireSessionLease(store.LeaderLeaseKey, "orch-1", "orchestrator", time.Minute, time.Now().UTC())
			if err != nil {
				t.Fatal(err)
			}
			fence1 := store.LeaderFence{LeaseKey: store.LeaderLeaseKey, HolderID: lease1.HolderID, FenceToken: lease1.FenceToken}
			det, err := ds.SpawnManagedAgent(fence1, store.SpawnManagedAgentReq{
				Agent: store.Agent{
					ID:      "agt_wl_" + tc.name,
					Name:    "wl-" + tc.name,
					Kind:    "worker",
					Harness: "yoke-native",
					State:   store.AgentStateSleeping,
				},
				WorkDir:         repo,
				EnvironmentKind: store.EnvKindLocalDir,
				IsolationLevel:  "I2",
			}, time.Now().UTC())
			if err != nil {
				t.Fatalf("SpawnManagedAgent: %v", err)
			}

			ws1 := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
				PrivateStoreDir: privDir,
				FenceValidator:  workspace.NewStoreFenceValidator(ds),
			})
			ws1.SetPersistSnapshots(true)
			mh, err := ws1.Materialize(ctx, workspace.MaterializeReq{
				WorkspaceID:    det.Environment.WorkspaceID,
				EnvID:          det.Environment.ID,
				RepoPath:       repo,
				WorktreePath:   repo,
				AttachExisting: true,
				Policy:         workspace.PathPolicy{RWPaths: []string{"**"}},
				Fence:          workspace.FromLeaderFence(fence1),
			})
			if err != nil {
				t.Fatalf("Materialize: %v", err)
			}
			if err := ds.UpdateEnvironmentLastSnapshot(fence1, det.Environment.ID, mh.BaseSnapshotID, time.Now().UTC()); err != nil {
				t.Fatalf("UpdateEnvironmentLastSnapshot: %v", err)
			}
			if err := ds.TransitionAgentState(fence1, det.Agent.ID, store.AgentStateActive, "", nil, time.Now().UTC()); err != nil {
				t.Fatalf("TransitionAgentState: %v", err)
			}
			if err := ds.StartTurnTasksFenced(fence1, []store.Task{{
				ID:      "tsk_wl_" + tc.name,
				AgentID: det.Agent.ID,
				Prompt:  "dirty work",
				Status:  store.TaskStatusRunning,
			}}, time.Now().UTC()); err != nil {
				t.Fatalf("StartTurnTasksFenced: %v", err)
			}
			_ = ws1.Close(ctx)
			_ = ds.ExpireStaleLeaderLease()

			// Corrupt/delete on disk before restart!
			tc.corrupt(t, privDir, mh.PrivateGitDir, det.Environment.WorkspaceID, repo)

			// Capture trusted C6 events emitted during crash recovery.
			var (
				evMu   sync.Mutex
				events []adapter.Event
			)
			sink := adapter.CallbackSink{OnEvent: func(ev adapter.Event) {
				evMu.Lock()
				events = append(events, ev)
				evMu.Unlock()
			}}

			ws2 := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
				PrivateStoreDir: privDir,
				FenceValidator:  workspace.NewStoreFenceValidator(ds),
			})
			ws2.SetPersistSnapshots(true)
			defer func() { _ = ws2.Close(ctx) }()

			drv2 := NewLocalPlacementDriver(ds, tmp, newCrashRecoveryStubAdapter(nil))
			orch2, err := New(Config{
				Store:          ds,
				Driver:         drv2,
				WorkspaceStore: ws2,
				EventSink:      sink,
				Leader:         LeaderConfig{InstanceID: "orch-2", LeaseTTL: time.Minute},
			})
			if err != nil {
				t.Fatalf("New orch2: %v", err)
			}
			defer orch2.Stop()

			if tc.failLegacyHook {
				orch2.testLocalRecoverySnapshotHook = func(context.Context, string, string) error {
					return errors.New("simulated tree-only attach failure")
				}
			}
			if tc.expectStalled {
				orch2.testLocalRecoveryBaseBackoff = 15 * time.Millisecond
				orch2.testLocalRecoveryMaxBackoff = 40 * time.Millisecond
			}

			ok, err := orch2.Leader().TryAcquire(time.Now().UTC())
			if err != nil || !ok {
				t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
			}

			if tc.expectStalled {
				waitUntil(t, 8*time.Second, func() bool {
					d, gerr := ds.GetAgentDetail(det.Agent.ID)
					return gerr == nil && d.Agent.Blocked && d.Agent.BlockedKind == BlockedKindCrashRecoveryStalled
				}, "intact worktree with failing attach to stall without work_lost")
				afterDet, err := ds.GetAgentDetail(det.Agent.ID)
				if err != nil {
					t.Fatalf("GetAgentDetail: %v", err)
				}
				if afterDet.WorkLost || (afterDet.Environment != nil && afterDet.Environment.WorkLost) {
					t.Fatalf("BUG: intact readable worktree recorded false work_lost: %+v", afterDet.Environment)
				}
				raw, rerr := os.ReadFile(filepath.Join(repo, "intact.txt"))
				if rerr != nil || string(raw) != "precious edit\n" {
					t.Fatalf("intact worktree file must stay untouched, got %q err=%v", string(raw), rerr)
				}
				return
			}

			if err := orch2.WaitLocalRecoveryPass(ctx); err != nil {
				t.Fatalf("WaitLocalRecoveryPass: %v", err)
			}

			afterDet, err := ds.GetAgentDetail(det.Agent.ID)
			if err != nil {
				t.Fatalf("GetAgentDetail: %v", err)
			}
			if afterDet.Agent.State != store.AgentStateSleeping {
				t.Fatalf("expected sleeping after recovery, got %q", afterDet.Agent.State)
			}
			tkAfter, err := ds.GetTask("tsk_wl_" + tc.name)
			if err != nil || tkAfter.Status != store.TaskStatusFailed || tkAfter.Outcome != "interrupted" {
				t.Fatalf("expected task failed/interrupted, got %+v err=%v", tkAfter, err)
			}

			if !tc.expectWorkLost {
				if afterDet.WorkLost || (afterDet.Environment != nil && afterDet.Environment.WorkLost) {
					t.Fatalf("BUG: intact readable worktree recorded false work_lost: %+v", afterDet.Environment)
				}
				if afterDet.Environment == nil || strings.TrimSpace(afterDet.Environment.LastSnapshotID) == "" {
					t.Fatalf("expected verified recovery snapshot on intact worktree, got env=%+v", afterDet.Environment)
				}
				if !tc.failLegacyHook {
					diffRep, derr := orch2.DiffAgentWorkspace(ctx, det.Agent.ID)
					if derr != nil || diffRep.Blocked || len(diffRep.Changes) != 1 || diffRep.Changes[0].Path != "intact.txt" {
						t.Fatalf("expected diff preserving intact.txt, got rep=%+v err=%v", diffRep, derr)
					}
				}
				return
			}

			if !afterDet.WorkLost || afterDet.Environment == nil || !afterDet.Environment.WorkLost {
				t.Fatalf("expected WorkLost=true recorded on environment, got detail.WorkLost=%v env=%+v", afterDet.WorkLost, afterDet.Environment)
			}
			if afterDet.Environment.WorkLostKind != WorkLostKindWorktreeMissing {
				t.Fatalf("expected WorkLostKind=%q for missing/replaced worktree, got %q", WorkLostKindWorktreeMissing, afterDet.Environment.WorkLostKind)
			}
			agentEvs, err := ds.ListAgentEvents(det.Agent.ID, 10)
			if err != nil {
				t.Fatalf("ListAgentEvents: %v", err)
			}
			foundWorkLostEvent := false
			for _, ev := range agentEvs {
				if ev.Kind == "work_lost" {
					foundWorkLostEvent = true
					break
				}
			}
			if !foundWorkLostEvent {
				t.Fatalf("expected explicit work_lost agent event in daemon.db, got %+v", agentEvs)
			}
			notices, err := ds.ListWorkLostNotices(det.Agent.ID, 10)
			if err != nil || len(notices) == 0 {
				t.Fatalf("expected work_lost notice in ListWorkLostNotices, got notices=%+v err=%v", notices, err)
			}
			if notices[0].Kind != WorkLostKindWorktreeMissing {
				t.Fatalf("expected WorkLostNotice.Kind=%q, got %q", WorkLostKindWorktreeMissing, notices[0].Kind)
			}
			evMu.Lock()
			foundC6 := false
			for _, ev := range events {
				if ev.Type == "local.reconcile_work_lost" && ev.Trusted {
					if kind, _ := ev.Payload["work_lost_kind"].(string); kind != WorkLostKindWorktreeMissing {
						t.Fatalf("expected C6 local.reconcile_work_lost work_lost_kind=%q, got %#v", WorkLostKindWorktreeMissing, ev.Payload["work_lost_kind"])
					}
					foundC6 = true
					break
				}
			}
			evMu.Unlock()
			if !foundC6 {
				t.Fatalf("expected trusted C6 local.reconcile_work_lost event, got %+v", events)
			}
		})
	}
}

func TestLocalCrashRecoveryStoreMethods_EnforceLeaderFence(t *testing.T) {
	ds, err := store.OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ds.Close() }()

	now := time.Now().UTC()
	lease, err := ds.AcquireSessionLease(store.LeaderLeaseKey, "live-leader", "orchestrator", time.Minute, now)
	if err != nil {
		t.Fatal(err)
	}
	staleFence := store.LeaderFence{
		LeaseKey:   store.LeaderLeaseKey,
		HolderID:   "stale-leader",
		FenceToken: lease.FenceToken,
	}

	if err := ds.StartTurnTasksFenced(staleFence, []store.Task{{
		ID:      "tsk_stale",
		AgentID: "agt_stale",
		Prompt:  "p",
		Status:  store.TaskStatusRunning,
	}}, now); !errors.Is(err, store.ErrLeaseLost) {
		t.Fatalf("StartTurnTasksFenced with stale fence: got %v, want ErrLeaseLost", err)
	}

	if _, err := ds.ReconcileLocalAgentOnStartup(staleFence, store.ReconcileLocalAgentStartupReq{
		AgentID:           "agt_stale",
		InterruptedReason: localCrashInterruptedReason,
	}, now); !errors.Is(err, store.ErrLeaseLost) {
		t.Fatalf("ReconcileLocalAgentOnStartup with stale fence: got %v, want ErrLeaseLost", err)
	}
}

type leaseHeldTestAdapter struct {
	crashRecoveryStubAdapter
	failUntilAttempt int32 // <0 means always fail with ErrLeaseHeld
	attempts         atomic.Int32
}

func (a *leaseHeldTestAdapter) StartOrWake(ctx context.Context, req adapter.StartOrWakeReq) (adapter.StartOrWakeResp, error) {
	n := a.attempts.Add(1)
	if a.failUntilAttempt < 0 || n <= a.failUntilAttempt {
		return adapter.StartOrWakeResp{}, fmt.Errorf("acquire session lease: %w", store.ErrLeaseHeld)
	}
	return a.crashRecoveryStubAdapter.StartOrWake(ctx, req)
}

func TestPreTurnLeaseHeld_RetriesUpToTTLAndSucceedsOrFailsCleanly(t *testing.T) {
	t.Run("released_within_ttl_succeeds_past_max_reschedule_attempts", func(t *testing.T) {
		ctx := context.Background()
		ds, err := store.OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ds.Close() }()

		// Fail 5 times (> MaxRescheduleAttempts=2!) with ErrLeaseHeld, then succeed within LeaseTTL!
		adp := &leaseHeldTestAdapter{
			crashRecoveryStubAdapter: *newCrashRecoveryStubAdapter(nil),
			failUntilAttempt:         5,
		}
		drv := NewLocalPlacementDriver(ds, t.TempDir(), adp)
		orch, err := New(Config{
			Store:                 ds,
			Driver:                drv,
			TickInterval:          15 * time.Millisecond,
			RescheduleBaseDelay:   25 * time.Millisecond,
			MaxRescheduleAttempts: 2,
			LeaseTTL:              2 * time.Second,
			Leader:                LeaderConfig{InstanceID: "lease-retry-ok", LeaseTTL: time.Minute},
		})
		if err != nil {
			t.Fatal(err)
		}
		orch.Start(ctx)
		defer orch.Stop()
		waitUntil(t, 3*time.Second, func() bool { return orch.Leader().IsReady() }, "leader ready")

		fence, _ := orch.Leader().Fence()
		det, err := ds.SpawnManagedAgent(fence, store.SpawnManagedAgentReq{
			Agent: store.Agent{
				ID:      "agt_lease_retry_ok",
				Name:    "lease-retry-ok",
				Kind:    "worker",
				Harness: "yoke-native",
				State:   store.AgentStateSleeping,
			},
			WorkDir:         t.TempDir(),
			EnvironmentKind: store.EnvKindLocalDir,
			InitialPrompt:   "run once lease released",
			FoundingTask:    &store.Task{ID: "tsk_lease_ok", Prompt: "run once lease released", Status: store.TaskStatusQueued},
		}, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		orch.Notify()

		waitUntil(t, 5*time.Second, func() bool {
			tk, gerr := ds.GetTask("tsk_lease_ok")
			return gerr == nil && tk.Status == store.TaskStatusCompleted
		}, "task completed after lease released within LeaseTTL")

		after, err := ds.GetAgent(det.Agent.ID)
		if err != nil {
			t.Fatal(err)
		}
		if after.Blocked {
			t.Fatalf("expected agent not blocked after transient lease release, got blocked=%v kind=%q", after.Blocked, after.BlockedKind)
		}
		if got := adp.attempts.Load(); got != 6 {
			t.Fatalf("expected 6 StartOrWake attempts (5 ErrLeaseHeld + 1 success), got %d", got)
		}
	})

	t.Run("held_past_ttl_fails_cleanly_with_lease_held_cause", func(t *testing.T) {
		ctx := context.Background()
		ds, err := store.OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ds.Close() }()

		adp := &leaseHeldTestAdapter{
			crashRecoveryStubAdapter: *newCrashRecoveryStubAdapter(nil),
			failUntilAttempt:         -1, // held forever
		}
		drv := NewLocalPlacementDriver(ds, t.TempDir(), adp)
		orch, err := New(Config{
			Store:                 ds,
			Driver:                drv,
			TickInterval:          15 * time.Millisecond,
			RescheduleBaseDelay:   30 * time.Millisecond,
			MaxRescheduleAttempts: 2,
			LeaseTTL:              220 * time.Millisecond,
			Leader:                LeaderConfig{InstanceID: "lease-retry-timeout", LeaseTTL: time.Minute},
		})
		if err != nil {
			t.Fatal(err)
		}
		orch.Start(ctx)
		defer orch.Stop()
		waitUntil(t, 3*time.Second, func() bool { return orch.Leader().IsReady() }, "leader ready")

		fence, _ := orch.Leader().Fence()
		det, err := ds.SpawnManagedAgent(fence, store.SpawnManagedAgentReq{
			Agent: store.Agent{
				ID:      "agt_lease_retry_fail",
				Name:    "lease-retry-fail",
				Kind:    "worker",
				Harness: "yoke-native",
				State:   store.AgentStateSleeping,
			},
			WorkDir:         t.TempDir(),
			EnvironmentKind: store.EnvKindLocalDir,
			InitialPrompt:   "blocked past ttl",
		}, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		orch.Notify()

		waitUntil(t, 5*time.Second, func() bool {
			a, gerr := ds.GetAgent(det.Agent.ID)
			return gerr == nil && a.Blocked && a.BlockedKind == "launch_failed"
		}, "agent cleanly blocked launch_failed past LeaseTTL")

		after, err := ds.GetAgent(det.Agent.ID)
		if err != nil {
			t.Fatal(err)
		}
		var payload launchFailedPayload
		if err := json.Unmarshal([]byte(after.BlockedPayloadJSON), &payload); err != nil {
			t.Fatalf("decode blocked payload %q: %v", after.BlockedPayloadJSON, err)
		}
		if payload.Permanent || payload.Cause != LaunchCauseLeaseHeld {
			t.Fatalf("expected transient cause=%q, got %+v", LaunchCauseLeaseHeld, payload)
		}
		if got := adp.attempts.Load(); got < 3 {
			t.Fatalf("expected multiple retries across LeaseTTL window before failing, got %d attempts", got)
		}
		if queued, qerr := ds.CountQueuedInbox(det.Agent.ID); qerr != nil || queued == 0 {
			t.Fatalf("expected queued inbox item preserved on transient lease_held timeout, queued=%d err=%v", queued, qerr)
		}
	})
}

// seedCrashedLocalAgent creates a local git-backed managed agent with a persisted
// workspace manifest, an uncommitted file in its worktree, state=active, and a running task.
func seedCrashedLocalAgent(
	t *testing.T,
	ds *store.DaemonStore,
	wsStore *workspace.GitWorktreeStore,
	fence store.LeaderFence,
	agentID, uncommittedFile, uncommittedBody string,
) (store.AgentDetail, string) {
	t.Helper()
	ctx := context.Background()
	repo := initLocalCrashGitRepo(t)
	now := time.Now().UTC()
	det, err := ds.SpawnManagedAgent(fence, store.SpawnManagedAgentReq{
		Agent: store.Agent{
			ID:      agentID,
			Name:    agentID,
			Kind:    "worker",
			Harness: "yoke-native",
			State:   store.AgentStateSleeping,
		},
		WorkDir:         repo,
		EnvironmentKind: store.EnvKindLocalDir,
		IsolationLevel:  "I2",
	}, now)
	if err != nil {
		t.Fatalf("SpawnManagedAgent(%s): %v", agentID, err)
	}
	mh, err := wsStore.Materialize(ctx, workspace.MaterializeReq{
		WorkspaceID:    det.Environment.WorkspaceID,
		EnvID:          det.Environment.ID,
		RepoPath:       repo,
		WorktreePath:   repo,
		AttachExisting: true,
		Policy:         workspace.PathPolicy{RWPaths: []string{"**"}},
		Fence:          workspace.FromLeaderFence(fence),
	})
	if err != nil {
		t.Fatalf("Materialize(%s): %v", agentID, err)
	}
	if err := ds.UpdateEnvironmentLastSnapshot(fence, det.Environment.ID, mh.BaseSnapshotID, now); err != nil {
		t.Fatalf("UpdateEnvironmentLastSnapshot(%s): %v", agentID, err)
	}
	if err := os.WriteFile(filepath.Join(repo, uncommittedFile), []byte(uncommittedBody), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ds.TransitionAgentState(fence, det.Agent.ID, store.AgentStateActive, "", nil, now); err != nil {
		t.Fatalf("TransitionAgentState(%s): %v", agentID, err)
	}
	if err := ds.StartTurnTasksFenced(fence, []store.Task{{
		ID:      "tsk_" + agentID,
		AgentID: det.Agent.ID,
		Prompt:  "mid-turn work",
		Status:  store.TaskStatusRunning,
	}}, now); err != nil {
		t.Fatalf("StartTurnTasksFenced(%s): %v", agentID, err)
	}
	return det, repo
}

func TestLocalAgentCrashRecovery_PerAgentDeadlineAndTimeoutRetriesWithoutWorkLost(t *testing.T) {
	t.Run("per_agent_independent_deadlines", func(t *testing.T) {
		ctx := context.Background()
		tmp := t.TempDir()
		privDir := filepath.Join(tmp, "workspace-objects")
		ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ds.Close() }()

		l1, err := ds.AcquireSessionLease(store.LeaderLeaseKey, "orchestrator:d1", "orchestrator", time.Minute, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		f1 := store.LeaderFence{LeaseKey: store.LeaderLeaseKey, HolderID: l1.HolderID, FenceToken: l1.FenceToken}
		ws1 := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
			PrivateStoreDir: privDir,
			FenceValidator:  workspace.NewStoreFenceValidator(ds),
		})
		ws1.SetPersistSnapshots(true)

		agentIDs := []string{"agt_s1_a", "agt_s1_b", "agt_s1_c"}
		for _, id := range agentIDs {
			seedCrashedLocalAgent(t, ds, ws1, f1, id, id+".txt", "edits for "+id+"\n")
		}
		_ = ws1.Close(ctx)
		_ = ds.ExpireStaleLeaderLease()

		ws2 := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
			PrivateStoreDir: privDir,
			FenceValidator:  workspace.NewStoreFenceValidator(ds),
		})
		ws2.SetPersistSnapshots(true)
		defer func() { _ = ws2.Close(ctx) }()

		orch2, err := New(Config{
			Store:          ds,
			Driver:         NewLocalPlacementDriver(ds, tmp, newCrashRecoveryStubAdapter(nil)),
			WorkspaceStore: ws2,
			Leader:         LeaderConfig{InstanceID: "d2", LeaseTTL: time.Minute},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer orch2.Stop()

		// Each agent gets its own 3s budget while sleeping 1.2s per agent (total sleep 3.6s > 3s).
		// Under a shared 3s deadline, the 3rd agent would time out; with independent per-agent deadlines all 3 succeed!
		orch2.testLocalRecoveryTimeout = 3 * time.Second
		orch2.testLocalRecoverySnapshotHook = func(hctx context.Context, _, _ string) error {
			select {
			case <-time.After(1200 * time.Millisecond):
				return nil
			case <-hctx.Done():
				return hctx.Err()
			}
		}

		acqStart := time.Now()
		if ok, err := orch2.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
			t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
		}
		if acqElapsed := time.Since(acqStart); acqElapsed > 1*time.Second {
			t.Fatalf("expected fast OnAcquire (off snapshot hot path), took %s", acqElapsed)
		}
		if err := orch2.WaitLocalRecoveryPass(ctx); err != nil {
			t.Fatalf("WaitLocalRecoveryPass: %v", err)
		}

		for _, id := range agentIDs {
			det, gerr := ds.GetAgentDetail(id)
			if gerr != nil {
				t.Fatalf("GetAgentDetail(%s): %v", id, gerr)
			}
			if det.Agent.State != store.AgentStateSleeping {
				t.Fatalf("agent %s state=%q want sleeping", id, det.Agent.State)
			}
			if det.WorkLost {
				t.Fatalf("agent %s unexpectedly recorded work_lost: %q", id, det.WorkLostSummary)
			}
			diffRep, derr := orch2.DiffAgentWorkspace(ctx, id)
			if derr != nil || diffRep.Blocked || len(diffRep.Changes) != 1 || diffRep.Changes[0].Path != id+".txt" {
				t.Fatalf("DiffAgentWorkspace(%s): rep=%+v err=%v", id, diffRep, derr)
			}
		}
	})

	t.Run("timeout_never_records_work_lost_and_retries_cleanly", func(t *testing.T) {
		ctx := context.Background()
		tmp := t.TempDir()
		privDir := filepath.Join(tmp, "workspace-objects")
		ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ds.Close() }()

		l1, err := ds.AcquireSessionLease(store.LeaderLeaseKey, "orchestrator:d1", "orchestrator", time.Minute, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		f1 := store.LeaderFence{LeaseKey: store.LeaderLeaseKey, HolderID: l1.HolderID, FenceToken: l1.FenceToken}
		ws1 := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
			PrivateStoreDir: privDir,
			FenceValidator:  workspace.NewStoreFenceValidator(ds),
		})
		ws1.SetPersistSnapshots(true)
		seedCrashedLocalAgent(t, ds, ws1, f1, "agt_s1_timeout", "slow.txt", "still safe on disk\n")
		_ = ws1.Close(ctx)
		_ = ds.ExpireStaleLeaderLease()

		ws2 := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
			PrivateStoreDir: privDir,
			FenceValidator:  workspace.NewStoreFenceValidator(ds),
		})
		ws2.SetPersistSnapshots(true)
		defer func() { _ = ws2.Close(ctx) }()

		orch2, err := New(Config{
			Store:          ds,
			Driver:         NewLocalPlacementDriver(ds, tmp, newCrashRecoveryStubAdapter(nil)),
			WorkspaceStore: ws2,
			Leader:         LeaderConfig{InstanceID: "d2", LeaseTTL: time.Minute},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer orch2.Stop()

		var calls atomic.Int32
		retryGate := make(chan struct{})
		orch2.testLocalRecoveryTimeout = 150 * time.Millisecond
		orch2.testLocalRecoveryBaseBackoff = 40 * time.Millisecond
		orch2.testLocalRecoveryMaxBackoff = 80 * time.Millisecond
		orch2.testLocalRecoverySnapshotHook = func(hctx context.Context, _, _ string) error {
			if calls.Add(1) == 1 {
				// First pass exceeds per-agent deadline -> context.DeadlineExceeded.
				<-hctx.Done()
				return hctx.Err()
			}
			<-retryGate
			return nil
		}

		if ok, err := orch2.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
			t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
		}
		if err := orch2.WaitLocalRecoveryPass(ctx); err != nil {
			t.Fatalf("WaitLocalRecoveryPass: %v", err)
		}

		// After initial timeout: MUST NOT record work_lost; agent stays unreconciled and pending retry!
		midDet, err := ds.GetAgentDetail("agt_s1_timeout")
		if err != nil {
			t.Fatal(err)
		}
		if midDet.WorkLost || (midDet.Environment != nil && midDet.Environment.WorkLost) {
			t.Fatalf("BUG: DeadlineExceeded recorded false work_lost: %+v", midDet.Environment)
		}
		if evs, _ := ds.ListAgentEvents("agt_s1_timeout", 10); len(evs) != 0 {
			for _, ev := range evs {
				if ev.Kind == "work_lost" {
					t.Fatalf("BUG: DeadlineExceeded recorded work_lost agent event: %+v", ev)
				}
			}
		}
		if !orch2.HasPendingLocalRecovery() {
			t.Fatalf("expected HasPendingLocalRecovery()=true after DeadlineExceeded")
		}
		if midDet.Agent.State != store.AgentStateActive {
			t.Fatalf("expected agent left unreconciled (active) for retry after DeadlineExceeded, got %q", midDet.Agent.State)
		}

		// Background worker retries cleanly after backoff with a fresh deadline and succeeds!
		orch2.testLocalRecoveryTimeout = 5 * time.Second
		close(retryGate)
		waitUntil(t, 5*time.Second, func() bool {
			d, gerr := ds.GetAgentDetail("agt_s1_timeout")
			return gerr == nil && d.Agent.State == store.AgentStateSleeping && !orch2.HasPendingLocalRecovery()
		}, "background recovery retry to succeed")
		finalDet, err := ds.GetAgentDetail("agt_s1_timeout")
		if err != nil {
			t.Fatal(err)
		}
		if finalDet.Agent.State != store.AgentStateSleeping || finalDet.WorkLost {
			t.Fatalf("expected clean sleeping recovery without work_lost, got state=%q work_lost=%v", finalDet.Agent.State, finalDet.WorkLost)
		}
		diffRep, err := orch2.DiffAgentWorkspace(ctx, "agt_s1_timeout")
		if err != nil || diffRep.Blocked || len(diffRep.Changes) != 1 || diffRep.Changes[0].Path != "slow.txt" {
			t.Fatalf("expected diff showing slow.txt after retry, got rep=%+v err=%v", diffRep, err)
		}
	})
}

func TestLocalAgentCrashRecovery_ContinuesOnPerAgentErrorAndAbortsOnLeaseLost(t *testing.T) {
	t.Run("non_lease_error_continues_to_remaining_agents", func(t *testing.T) {
		ctx := context.Background()
		tmp := t.TempDir()
		privDir := filepath.Join(tmp, "workspace-objects")
		ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ds.Close() }()

		l1, err := ds.AcquireSessionLease(store.LeaderLeaseKey, "orchestrator:d1", "orchestrator", time.Minute, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		f1 := store.LeaderFence{LeaseKey: store.LeaderLeaseKey, HolderID: l1.HolderID, FenceToken: l1.FenceToken}
		ws1 := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
			PrivateStoreDir: privDir,
			FenceValidator:  workspace.NewStoreFenceValidator(ds),
		})
		ws1.SetPersistSnapshots(true)
		seedCrashedLocalAgent(t, ds, ws1, f1, "agt_s2_first", "f1.txt", "one\n")
		seedCrashedLocalAgent(t, ds, ws1, f1, "agt_s2_second", "f2.txt", "two\n")
		_ = ws1.Close(ctx)
		_ = ds.ExpireStaleLeaderLease()

		ws2 := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
			PrivateStoreDir: privDir,
			FenceValidator:  workspace.NewStoreFenceValidator(ds),
		})
		ws2.SetPersistSnapshots(true)
		defer func() { _ = ws2.Close(ctx) }()

		orch2, err := New(Config{
			Store:          ds,
			Driver:         NewLocalPlacementDriver(ds, tmp, newCrashRecoveryStubAdapter(nil)),
			WorkspaceStore: ws2,
			Leader:         LeaderConfig{InstanceID: "d2", LeaseTTL: time.Minute},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer orch2.Stop()

		var failFirst atomic.Bool
		failFirst.Store(true)
		var failedID atomic.Value
		orch2.testLocalRecoveryBaseBackoff = 40 * time.Millisecond
		orch2.testLocalRecoveryMaxBackoff = 80 * time.Millisecond
		orch2.testLocalReconcileStoreErrHook = func(agentID string) error {
			if failFirst.Load() {
				if failedID.Load() == nil {
					failedID.Store(agentID)
				}
				if failedID.Load().(string) == agentID {
					return errors.New("transient sqlite busy")
				}
			}
			return nil
		}

		if ok, err := orch2.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
			t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
		}
		if err := orch2.WaitLocalRecoveryPass(ctx); err != nil {
			t.Fatalf("WaitLocalRecoveryPass: %v", err)
		}

		firstID, _ := failedID.Load().(string)
		if firstID == "" {
			t.Fatalf("expected hook to intercept first agent")
		}
		otherID := "agt_s2_second"
		if firstID == otherID {
			otherID = "agt_s2_first"
		}

		// The remaining agent MUST have recovered in the same recovery pass despite the first agent failing!
		aFirst, _ := ds.GetAgent(firstID)
		aOther, _ := ds.GetAgent(otherID)
		if aOther.State != store.AgentStateSleeping {
			t.Fatalf("expected %s recovered to sleeping despite %s error, got %q", otherID, firstID, aOther.State)
		}
		if aFirst.State != store.AgentStateActive {
			t.Fatalf("expected %s still active pending retry, got %q", firstID, aFirst.State)
		}

		// Once transient error clears, the background recovery worker recovers the first agent cleanly too.
		failFirst.Store(false)
		waitUntil(t, 5*time.Second, func() bool {
			a, gerr := ds.GetAgent(firstID)
			return gerr == nil && a.State == store.AgentStateSleeping
		}, "first agent recovery after transient error clears")
	})

	t.Run("lease_lost_aborts_immediately", func(t *testing.T) {
		ctx := context.Background()
		tmp := t.TempDir()
		privDir := filepath.Join(tmp, "workspace-objects")
		ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ds.Close() }()

		l1, err := ds.AcquireSessionLease(store.LeaderLeaseKey, "orchestrator:d1", "orchestrator", time.Minute, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		f1 := store.LeaderFence{LeaseKey: store.LeaderLeaseKey, HolderID: l1.HolderID, FenceToken: l1.FenceToken}
		ws1 := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
			PrivateStoreDir: privDir,
			FenceValidator:  workspace.NewStoreFenceValidator(ds),
		})
		ws1.SetPersistSnapshots(true)
		seedCrashedLocalAgent(t, ds, ws1, f1, "agt_ll_first", "l1.txt", "one\n")
		seedCrashedLocalAgent(t, ds, ws1, f1, "agt_ll_second", "l2.txt", "two\n")
		_ = ws1.Close(ctx)
		_ = ds.ExpireStaleLeaderLease()

		ws2 := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
			PrivateStoreDir: privDir,
			FenceValidator:  workspace.NewStoreFenceValidator(ds),
		})
		ws2.SetPersistSnapshots(true)
		defer func() { _ = ws2.Close(ctx) }()

		orch2, err := New(Config{
			Store:          ds,
			Driver:         NewLocalPlacementDriver(ds, tmp, newCrashRecoveryStubAdapter(nil)),
			WorkspaceStore: ws2,
			Leader:         LeaderConfig{InstanceID: "d2", LeaseTTL: time.Minute},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer orch2.Stop()

		var hookCalls atomic.Int32
		orch2.testLocalReconcileStoreErrHook = func(agentID string) error {
			hookCalls.Add(1)
			return store.ErrLeaseLost
		}

		if ok, err := orch2.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
			t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
		}
		if err := orch2.WaitLocalRecoveryPass(ctx); err != nil {
			t.Fatalf("WaitLocalRecoveryPass: %v", err)
		}
		if orch2.IsLeader() {
			t.Fatalf("expected orch2 to drop leadership after ErrLeaseLost")
		}
		if got := hookCalls.Load(); got != 1 {
			t.Fatalf("expected ErrLeaseLost to abort loop after 1st agent, got %d hook calls", got)
		}
		a1, _ := ds.GetAgent("agt_ll_first")
		a2, _ := ds.GetAgent("agt_ll_second")
		if a1.State != store.AgentStateActive || a2.State != store.AgentStateActive {
			t.Fatalf("expected both agents untouched (active) after ErrLeaseLost on 1st agent, got first=%q second=%q", a1.State, a2.State)
		}
	})
}

func TestLocalAgentCrashRecovery_LegacyUpgradeWithoutManifestRecoversCleanly(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	privDir := filepath.Join(tmp, "workspace-objects")
	repo := initLocalCrashGitRepo(t)
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ds.Close() }()

	// Simulate an agent created by a pre-persistence daemon: DB has LastSnapshotID != "",
	// agent is state=active with a running task and an uncommitted file in the git worktree,
	// and ZERO <wsID>.manifest.json file exists in privDir!
	now := time.Now().UTC()
	l1, err := ds.AcquireSessionLease(store.LeaderLeaseKey, "orchestrator:legacy-d1", "orchestrator", time.Minute, now)
	if err != nil {
		t.Fatal(err)
	}
	f1 := store.LeaderFence{LeaseKey: store.LeaderLeaseKey, HolderID: l1.HolderID, FenceToken: l1.FenceToken}
	det, err := ds.SpawnManagedAgent(f1, store.SpawnManagedAgentReq{
		Agent: store.Agent{
			ID:      "agt_legacy_upgrade",
			Name:    "legacy-upgrade",
			Kind:    "worker",
			Harness: "yoke-native",
			State:   store.AgentStateSleeping,
		},
		WorkDir:         repo,
		EnvironmentKind: store.EnvKindLocalDir,
		IsolationLevel:  "I2",
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := ds.UpdateEnvironmentLastSnapshot(f1, det.Environment.ID, "snap_pre_upgrade_in_memory_only", now); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "legacy_uncommitted.txt"), []byte("survives upgrade crash\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ds.TransitionAgentState(f1, det.Agent.ID, store.AgentStateActive, "", nil, now); err != nil {
		t.Fatal(err)
	}
	if err := ds.StartTurnTasksFenced(f1, []store.Task{{
		ID:      "tsk_legacy_midturn",
		AgentID: det.Agent.ID,
		Prompt:  "legacy turn",
		Status:  store.TaskStatusRunning,
	}}, now); err != nil {
		t.Fatal(err)
	}
	_ = ds.ExpireStaleLeaderLease()

	// Confirm zero manifest exists on disk before restart.
	manifestPath := filepath.Join(privDir, det.Environment.WorkspaceID+".manifest.json")
	if _, statErr := os.Stat(manifestPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected no manifest on disk before restart, statErr=%v", statErr)
	}

	// Restart upgraded daemon with persistence enabled!
	ws2 := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		PrivateStoreDir: privDir,
		FenceValidator:  workspace.NewStoreFenceValidator(ds),
	})
	ws2.SetPersistSnapshots(true)
	defer func() { _ = ws2.Close(ctx) }()

	orch2, err := New(Config{
		Store:          ds,
		Driver:         NewLocalPlacementDriver(ds, tmp, newCrashRecoveryStubAdapter(nil)),
		WorkspaceStore: ws2,
		Leader:         LeaderConfig{InstanceID: "upgraded-d2", LeaseTTL: time.Minute},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer orch2.Stop()

	if ok, err := orch2.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
		t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
	}
	if err := orch2.WaitLocalRecoveryPass(ctx); err != nil {
		t.Fatalf("WaitLocalRecoveryPass: %v", err)
	}

	afterDet, err := ds.GetAgentDetail(det.Agent.ID)
	if err != nil {
		t.Fatal(err)
	}
	if afterDet.Agent.State != store.AgentStateSleeping {
		t.Fatalf("expected agent state sleeping, got %q", afterDet.Agent.State)
	}
	if afterDet.WorkLost || (afterDet.Environment != nil && afterDet.Environment.WorkLost) {
		t.Fatalf("BUG: legacy pre-upgrade workspace recorded false work_lost: %+v", afterDet.Environment)
	}
	if evs, _ := ds.ListAgentEvents(det.Agent.ID, 10); len(evs) > 0 {
		for _, ev := range evs {
			if ev.Kind == "work_lost" {
				t.Fatalf("BUG: legacy upgrade recorded work_lost agent event: %+v", ev)
			}
		}
	}
	tk, err := ds.GetTask("tsk_legacy_midturn")
	if err != nil || tk.Status != store.TaskStatusFailed || tk.Outcome != "interrupted" {
		t.Fatalf("expected interrupted task, got %+v err=%v", tk, err)
	}

	// Diff and Promote MUST immediately see legacy_uncommitted.txt!
	diffRep, err := orch2.DiffAgentWorkspaceWithOptions(ctx, det.Agent.ID, DiffWorkspaceOptions{IncludePatch: true})
	if err != nil {
		t.Fatalf("DiffAgentWorkspaceWithOptions after legacy upgrade recovery: %v", err)
	}
	if diffRep.Blocked || len(diffRep.Changes) != 1 || diffRep.Changes[0].Path != "legacy_uncommitted.txt" {
		t.Fatalf("expected diff showing legacy_uncommitted.txt, got %+v", diffRep)
	}
	if !strings.Contains(diffRep.Patch, "+survives upgrade crash") {
		t.Fatalf("expected patch showing uncommitted content, got:\n%s", diffRep.Patch)
	}
	promRes, err := orch2.PromoteAgentWorkspace(ctx, det.Agent.ID, PromoteWorkspaceReq{
		TargetRef:     "yoke/legacy-recovered",
		Format:        workspace.ExportFormatBranch,
		CommitMessage: "promote legacy crash recovery",
	})
	if err != nil || promRes.CommitOID == "" {
		t.Fatalf("PromoteAgentWorkspace after legacy upgrade recovery: res=%+v err=%v", promRes, err)
	}
	showOut, err := exec.Command("git", "-C", repo, "show", "yoke/legacy-recovered:legacy_uncommitted.txt").CombinedOutput()
	if err != nil || strings.TrimSpace(string(showOut)) != "survives upgrade crash" {
		t.Fatalf("expected promoted branch to contain legacy_uncommitted.txt, got %q err=%v", string(showOut), err)
	}
}

func setupCrashRecoveryOrchForTest(t *testing.T, ids []string, leaderTTL time.Duration) (*store.DaemonStore, *Orchestrator, map[string]string) {
	t.Helper()
	ctx := context.Background()
	tmp := t.TempDir()
	privDir := filepath.Join(tmp, "workspace-objects")
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	l1, err := ds.AcquireSessionLease(store.LeaderLeaseKey, "orchestrator:d1", "orchestrator", time.Minute, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	f1 := store.LeaderFence{LeaseKey: store.LeaderLeaseKey, HolderID: l1.HolderID, FenceToken: l1.FenceToken}
	ws1 := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		PrivateStoreDir: privDir,
		FenceValidator:  workspace.NewStoreFenceValidator(ds),
	})
	ws1.SetPersistSnapshots(true)
	repos := make(map[string]string, len(ids))
	for _, id := range ids {
		_, repo := seedCrashedLocalAgent(t, ds, ws1, f1, id, id+".txt", "edits for "+id+"\n")
		repos[id] = repo
	}
	_ = ws1.Close(ctx)
	_ = ds.ExpireStaleLeaderLease()

	ws2 := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		PrivateStoreDir: privDir,
		FenceValidator:  workspace.NewStoreFenceValidator(ds),
	})
	ws2.SetPersistSnapshots(true)
	t.Cleanup(func() { _ = ws2.Close(ctx) })

	o, err := New(Config{
		Store:          ds,
		Driver:         NewLocalPlacementDriver(ds, tmp, newCrashRecoveryStubAdapter(nil)),
		WorkspaceStore: ws2,
		TickInterval:   25 * time.Millisecond,
		Leader: LeaderConfig{
			InstanceID:    "d2",
			LeaseTTL:      leaderTTL,
			RenewInterval: leaderTTL / 4,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(o.Stop)
	return ds, o, repos
}

// Regression test: OnAcquire MUST remain fast & bounded (off snapshot I/O) so leader renewal
// runs continuously during slow multi-agent recovery, AND if a leader lease ever expires
// mid-recovery, ErrStaleFence / ErrLeaseLost MUST abort cleanly and NEVER record false work_lost.
func TestLocalAgentCrashRecovery_LeaderExpiryNeverRecordsFalseWorkLost(t *testing.T) {
	t.Run("start_renews_leader_across_slow_background_recovery", func(t *testing.T) {
		ctx := context.Background()
		ids := []string{"agt_le_a", "agt_le_b", "agt_le_c"}
		// Leader TTL is 2s, while 3 agents x 1.1s snapshot = 3.3s > 2s.
		// Because OnAcquire is fast and Start() renews leadership concurrently with the
		// dedicated background recovery worker, ALL 3 agents recover cleanly with work_lost=false!
		ds, o, _ := setupCrashRecoveryOrchForTest(t, ids, 2*time.Second)
		o.testLocalRecoveryTimeout = 4 * time.Second
		o.testLocalRecoverySnapshotHook = func(hctx context.Context, _, _ string) error {
			select {
			case <-time.After(1100 * time.Millisecond):
				return nil
			case <-hctx.Done():
				return hctx.Err()
			}
		}

		o.Start(ctx)
		waitUntil(t, 12*time.Second, func() bool {
			for _, id := range ids {
				det, gerr := ds.GetAgentDetail(id)
				if gerr != nil || det.Agent.State != store.AgentStateSleeping {
					return false
				}
			}
			return true
		}, "all 3 slow local agents to recover under active leader renewal")

		for _, id := range ids {
			det, err := ds.GetAgentDetail(id)
			if err != nil {
				t.Fatalf("GetAgentDetail(%s): %v", id, err)
			}
			if det.WorkLost || (det.Environment != nil && det.Environment.WorkLost) {
				t.Fatalf("agent %s unexpectedly recorded work_lost: %q", id, det.WorkLostSummary)
			}
			diffRep, derr := o.DiffAgentWorkspace(ctx, id)
			if derr != nil || diffRep.Blocked || len(diffRep.Changes) != 1 || diffRep.Changes[0].Path != id+".txt" {
				t.Fatalf("DiffAgentWorkspace(%s): rep=%+v err=%v", id, diffRep, derr)
			}
		}
	})

	t.Run("expired_leader_lease_aborts_without_false_work_lost", func(t *testing.T) {
		ctx := context.Background()
		ids := []string{"agt_exp_a", "agt_exp_b", "agt_exp_c"}
		// Scaled: leader TTL 2s, NO Start() renewal loop so lease genuinely expires mid-recovery!
		// OnAcquire MUST return fast, and once the lease expires ErrStaleFence / ErrLeaseLost
		// MUST drop leadership and abort cleanly with ZERO false work_lost!
		ds, o, _ := setupCrashRecoveryOrchForTest(t, ids, 2*time.Second)
		o.testLocalRecoveryTimeout = 3 * time.Second
		o.testLocalRecoverySnapshotHook = func(hctx context.Context, _, _ string) error {
			select {
			case <-time.After(1200 * time.Millisecond):
				return nil
			case <-hctx.Done():
				return hctx.Err()
			}
		}

		acqStart := time.Now()
		if ok, err := o.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
			t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
		}
		if acqDur := time.Since(acqStart); acqDur > 1*time.Second {
			t.Fatalf("OnAcquire blocked for %s (must stay fast & bounded under leader LeaseTTL)", acqDur)
		}
		if err := o.WaitLocalRecoveryPass(ctx); err != nil {
			t.Fatalf("WaitLocalRecoveryPass: %v", err)
		}
		if o.IsLeader() {
			t.Fatalf("expected leadership dropped after leader lease expired mid-recovery")
		}
		for _, id := range ids {
			det, err := ds.GetAgentDetail(id)
			if err != nil {
				t.Fatalf("GetAgentDetail(%s): %v", id, err)
			}
			if det.WorkLost || (det.Environment != nil && det.Environment.WorkLost) {
				t.Fatalf("BUG: %s recorded false work_lost after leader lease expired: %q", id, det.WorkLostSummary)
			}
		}
	})
}

// Regression test: persistent recovery timeouts run off ReconcileOnce with exponential backoff,
// escalate after 5 consecutive timeouts to blocked_kind="crash_recovery_stalled" (work_lost=false,
// worktree untouched), and recover cleanly via Wake{ForceRecover: true}.
func TestLocalAgentCrashRecovery_PersistentTimeoutStallsAndForceRecoverRetries(t *testing.T) {
	ctx := context.Background()
	ds, o, repos := setupCrashRecoveryOrchForTest(t, []string{"agt_stall"}, time.Minute)
	var (
		calls       atomic.Int32
		shouldBlock atomic.Bool
	)
	shouldBlock.Store(true)
	o.testLocalRecoveryTimeout = 100 * time.Millisecond
	o.testLocalRecoveryBaseBackoff = 25 * time.Millisecond
	o.testLocalRecoveryMaxBackoff = 100 * time.Millisecond
	o.testLocalRecoverySnapshotHook = func(hctx context.Context, _, _ string) error {
		calls.Add(1)
		if shouldBlock.Load() {
			<-hctx.Done()
			return hctx.Err()
		}
		return nil
	}

	if ok, err := o.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
		t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
	}

	// ReconcileOnce MUST stay fast & non-blocking even while background recovery is timing out!
	for i := 0; i < 3; i++ {
		st := time.Now()
		if err := o.ReconcileOnce(ctx); err != nil {
			t.Fatalf("ReconcileOnce tick %d: %v", i, err)
		}
		if dur := time.Since(st); dur > 80*time.Millisecond {
			t.Fatalf("ReconcileOnce tick %d blocked for %s (must never run slow local recovery synchronously)", i, dur)
		}
	}

	// Wait for 5 consecutive timeouts -> durable crash_recovery_stalled hold (no infinite retry loop!).
	waitUntil(t, 8*time.Second, func() bool {
		det, gerr := ds.GetAgentDetail("agt_stall")
		return gerr == nil && det.Agent.Blocked && det.Agent.BlockedKind == BlockedKindCrashRecoveryStalled
	}, "agent to transition to blocked_kind=crash_recovery_stalled after 5 consecutive timeouts")

	time.Sleep(250 * time.Millisecond)
	if got := calls.Load(); got != localRecoveryMaxConsecutiveTimeouts {
		t.Fatalf("expected recovery worker to stop after exactly %d consecutive timeouts, got %d calls", localRecoveryMaxConsecutiveTimeouts, got)
	}
	if o.HasPendingLocalRecovery() {
		t.Fatalf("expected HasPendingLocalRecovery()=false once stalled")
	}

	stalledDet, err := ds.GetAgentDetail("agt_stall")
	if err != nil {
		t.Fatal(err)
	}
	if stalledDet.WorkLost || (stalledDet.Environment != nil && stalledDet.Environment.WorkLost) {
		t.Fatalf("BUG: crash_recovery_stalled recorded false work_lost: %+v", stalledDet.Environment)
	}
	// Verify durable crash_recovery_stalled agent event and untouched worktree file!
	evs, err := ds.ListAgentEvents("agt_stall", 20)
	if err != nil {
		t.Fatal(err)
	}
	foundStalledEvent := false
	for _, ev := range evs {
		if ev.Kind == "work_lost" {
			t.Fatalf("unexpected work_lost event on stalled agent: %+v", ev)
		}
		if ev.Kind == BlockedKindCrashRecoveryStalled {
			foundStalledEvent = true
		}
	}
	if !foundStalledEvent {
		t.Fatalf("expected durable %q agent event, got %+v", BlockedKindCrashRecoveryStalled, evs)
	}
	rawFile, err := os.ReadFile(filepath.Join(repos["agt_stall"], "agt_stall.txt"))
	if err != nil || string(rawFile) != "edits for agt_stall\n" {
		t.Fatalf("worktree file must remain untouched while stalled, got %q err=%v", string(rawFile), err)
	}

	// Plain Wake (without ForceRecover) MUST be rejected with conflict pointing at --force-recover!
	if _, werr := o.Wake(ctx, WakeRequest{AgentID: "agt_stall"}); !errors.Is(werr, store.ErrConflict) || !strings.Contains(werr.Error(), "--force-recover") {
		t.Fatalf("expected plain Wake on stalled agent to fail with ErrConflict naming --force-recover, got %v", werr)
	}

	// Clear slow fault and trigger `yoke agents wake --force-recover`!
	shouldBlock.Store(false)
	o.testLocalRecoveryTimeout = 5 * time.Second
	wres, err := o.Wake(ctx, WakeRequest{AgentID: "agt_stall", ForceRecover: true})
	if err != nil || wres.Status != "recovery_scheduled" {
		t.Fatalf("Wake(ForceRecover=true): res=%+v err=%v", wres, err)
	}
	if err := o.WaitLocalRecoveryPass(ctx); err != nil {
		t.Fatalf("WaitLocalRecoveryPass after ForceRecover: %v", err)
	}

	recDet, err := ds.GetAgentDetail("agt_stall")
	if err != nil {
		t.Fatal(err)
	}
	if recDet.Agent.State != store.AgentStateSleeping || recDet.Agent.Blocked || recDet.Agent.BlockedKind != "" || recDet.WorkLost {
		t.Fatalf("expected clean sleeping unblocked recovery after ForceRecover, got state=%q blocked=%v kind=%q work_lost=%v",
			recDet.Agent.State, recDet.Agent.Blocked, recDet.Agent.BlockedKind, recDet.WorkLost)
	}
	diffRep, err := o.DiffAgentWorkspace(ctx, "agt_stall")
	if err != nil || diffRep.Blocked || len(diffRep.Changes) != 1 || diffRep.Changes[0].Path != "agt_stall.txt" {
		t.Fatalf("expected diff showing agt_stall.txt after ForceRecover, got rep=%+v err=%v", diffRep, err)
	}
}

func TestLocalAgentCrashRecovery_RetireDeletesLeaseHeldSince(t *testing.T) {
	ctx := context.Background()
	_, o, _ := setupCrashRecoveryOrchForTest(t, []string{"agt_ret_clean"}, time.Minute)
	if ok, err := o.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
		t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
	}
	if err := o.WaitLocalRecoveryPass(ctx); err != nil {
		t.Fatalf("WaitLocalRecoveryPass: %v", err)
	}
	o.mu.Lock()
	o.leaseHeldSince["agt_ret_clean"] = time.Now().UTC()
	o.mu.Unlock()

	if _, err := o.RetireAgent(ctx, "agt_ret_clean", store.RetireRejectIfActive); err != nil {
		t.Fatalf("RetireAgent: %v", err)
	}
	o.mu.Lock()
	_, stillPresent := o.leaseHeldSince["agt_ret_clean"]
	o.mu.Unlock()
	if stillPresent {
		t.Fatalf("expected RetireAgent to delete leaseHeldSince[agt_ret_clean]")
	}
}

// Regression test: background recovery worker MUST NOT race ReconcileOnce (even for a
// crash-left rescheduling agent with a due reschedule timer), and Wake/Exec/Shell/Rewind
// MUST be refused with ErrCrashRecoveryInProgress while recovery is pending.
func TestLocalAgentCrashRecovery_WorkerNeverRacesReconcileOnceWakeExecShellRewind(t *testing.T) {
	ctx := context.Background()
	id := "agt_no_race"
	ds, o, _ := setupCrashRecoveryOrchForTest(t, []string{id}, time.Minute)

	tl, err := ds.AcquireSessionLease(store.LeaderLeaseKey, "orchestrator:seed", "orchestrator", time.Minute, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	f := store.LeaderFence{LeaseKey: store.LeaderLeaseKey, HolderID: tl.HolderID, FenceToken: tl.FenceToken}
	now := time.Now().UTC()
	if err := ds.TransitionAgentState(f, id, store.AgentStateRescheduling, "", nil, now); err != nil {
		t.Fatal(err)
	}
	if err := ds.ScheduleWakeTimer(f, id, "wake", "reschedule:"+id, "{}", now.Add(-time.Second), now); err != nil {
		t.Fatal(err)
	}
	if _, err := ds.EnqueueInboxAndScheduleWake(store.EnqueueInboxReq{
		AgentID: id, Mode: "follow_up", Urgency: "immediate", Body: "queued-after-recovery",
	}, now); err != nil {
		t.Fatal(err)
	}
	_ = ds.ExpireStaleLeaderLease()

	inHookCh := make(chan struct{})
	releaseHookCh := make(chan struct{})
	var sawInFlightDuringRecovery atomic.Bool
	o.testLocalRecoveryTimeout = 10 * time.Second
	o.testLocalRecoverySnapshotHook = func(hctx context.Context, _, _ string) error {
		close(inHookCh)
		ticker := time.NewTicker(15 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-releaseHookCh:
				return nil
			case <-hctx.Done():
				return hctx.Err()
			case <-ticker.C:
				if o.isInFlight(id) {
					sawInFlightDuringRecovery.Store(true)
				}
			}
		}
	}

	o.Start(ctx)
	select {
	case <-inHookCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for background recovery worker to enter snapshot hook")
	}

	// Let several ReconcileOnce ticks fire while recovery is in progress.
	time.Sleep(250 * time.Millisecond)
	if sawInFlightDuringRecovery.Load() || o.isInFlight(id) {
		t.Fatalf("ReconcileOnce spawned a turn (inFlight) for %s while background crash recovery was in progress", id)
	}

	// N2: Due reschedule timer for the pending-recovery agent MUST remain unclaimed (not prematurely fired)!
	// Verify ClaimDueTimersExcluding skips id while leaving its due timer intact in SQLite.
	if fence, ok := o.Leader().Fence(); ok {
		claimedExcl, cerr := ds.ClaimDueTimersExcluding(fence, 64, []string{id}, time.Now().UTC())
		if cerr != nil {
			t.Fatalf("ClaimDueTimersExcluding: %v", cerr)
		}
		for _, tm := range claimedExcl {
			if tm.AgentID == id {
				t.Fatalf("ClaimDueTimersExcluding unexpectedly claimed timer for pending-recovery agent %s: %+v", id, tm)
			}
		}
	}

	// N4: Enqueue-only paths (plain Wake without --force-recover, Send/Steer, Rollover) MUST ACCEPT while recovery is pending!
	if wres, werr := o.Wake(ctx, WakeRequest{AgentID: id, Body: "queued wake while recovering"}); werr != nil || wres.Status != "accepted" {
		t.Fatalf("plain Wake (enqueue-only) during recovery should accept, got res=%+v err=%v", wres, werr)
	}

	// S4 + N4: Immediate-action paths (Exec, Shell, Rewind, Hold, KeepAlive, Prewarm, Terminate, ForceRecover)
	// MUST all fail fast with ErrCrashRecoveryInProgress!
	if _, eerr := o.ExecAgent(ctx, ExecAgentRequest{AgentID: id, Command: "true"}); !errors.Is(eerr, ErrCrashRecoveryInProgress) {
		t.Fatalf("ExecAgent during recovery: want ErrCrashRecoveryInProgress, got %v", eerr)
	}
	if _, serr := o.OpenAgentShell(ctx, OpenShellRequest{AgentID: id}, ShellCallbacks{}); !errors.Is(serr, ErrCrashRecoveryInProgress) {
		t.Fatalf("OpenAgentShell during recovery: want ErrCrashRecoveryInProgress, got %v", serr)
	}
	if _, rerr := o.RewindAgent(ctx, RewindRequest{AgentID: id, Target: "1", Mode: "files"}); !errors.Is(rerr, ErrCrashRecoveryInProgress) {
		t.Fatalf("RewindAgent during recovery: want ErrCrashRecoveryInProgress, got %v", rerr)
	}
	if _, herr := o.AcquireAgentHold(ctx, AcquireHoldRequest{AgentID: id, WrapperPID: os.Getpid()}); !errors.Is(herr, ErrCrashRecoveryInProgress) {
		t.Fatalf("AcquireAgentHold during recovery: want ErrCrashRecoveryInProgress, got %v", herr)
	}
	if terr := o.Terminate(ctx, id); !errors.Is(terr, ErrCrashRecoveryInProgress) {
		t.Fatalf("Terminate during recovery: want ErrCrashRecoveryInProgress, got %v", terr)
	}
	if _, kerr := o.AcquireOrRenewKeepAlive(id, "", "test", 60); !errors.Is(kerr, ErrCrashRecoveryInProgress) {
		t.Fatalf("AcquireOrRenewKeepAlive during recovery: want ErrCrashRecoveryInProgress, got %v", kerr)
	}
	if _, perr := o.PrewarmRemoteAgent(ctx, id); !errors.Is(perr, ErrCrashRecoveryInProgress) {
		t.Fatalf("PrewarmRemoteAgent during recovery: want ErrCrashRecoveryInProgress, got %v", perr)
	}
	if _, ferr := o.Wake(ctx, WakeRequest{AgentID: id, ForceRecover: true}); !errors.Is(ferr, ErrCrashRecoveryInProgress) {
		t.Fatalf("ForceRecover while recovery already pending: want ErrCrashRecoveryInProgress, got %v", ferr)
	}

	// Release recovery hook -> recovery completes cleanly, THEN the queued inbox item drains & runs!
	close(releaseHookCh)
	waitUntil(t, 8*time.Second, func() bool {
		if o.HasPendingLocalRecovery() {
			return false
		}
		cnt, cerr := ds.CountQueuedInbox(id)
		return cerr == nil && cnt == 0 && !o.isInFlight(id)
	}, "recovery to finish and queued inbox turn to complete cleanly")

	if sawInFlightDuringRecovery.Load() {
		t.Fatalf("ReconcileOnce raced with background recovery worker for %s", id)
	}
	det, err := ds.GetAgentDetail(id)
	if err != nil {
		t.Fatal(err)
	}
	if det.WorkLost {
		t.Fatalf("unexpected work_lost=%v (%s)", det.WorkLost, det.WorkLostSummary)
	}
}

func runOrchTestGit(t *testing.T, dir string, stdin string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	if dir != "" {
		cmd.Dir = dir
	}
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	cmd.Env = append(os.Environ(),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_AUTHOR_NAME=tester",
		"GIT_AUTHOR_EMAIL=tester@example.invalid",
		"GIT_COMMITTER_NAME=tester",
		"GIT_COMMITTER_EMAIL=tester@example.invalid",
		"GIT_ALLOW_PROTOCOL=file",
		"GIT_PROTOCOL_FROM_USER=1",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func TestLocalAgentCrashRecovery_RepoShapeMatrixZeroWorkLost(t *testing.T) {
	ctx := context.Background()
	shapes := []struct {
		name      string
		buildRepo func(t *testing.T) string
	}{
		{
			name: "zero_padded_filemode",
			buildRepo: func(t *testing.T) string {
				repo := initLocalCrashGitRepo(t)
				blob := runOrchTestGit(t, repo, "hello\n", "hash-object", "-w", "--stdin")
				oidBytes, err := hex.DecodeString(blob)
				if err != nil {
					t.Fatal(err)
				}
				rawTree := append([]byte("0100644 old.txt\x00"), oidBytes...)
				tf := filepath.Join(t.TempDir(), "tree.raw")
				if err := os.WriteFile(tf, rawTree, 0o644); err != nil {
					t.Fatal(err)
				}
				tree := runOrchTestGit(t, repo, "", "hash-object", "-t", "tree", "-w", "--literally", tf)
				commit := runOrchTestGit(t, repo, "", "commit-tree", tree, "-m", "legacy-zp")
				runOrchTestGit(t, repo, "", "reset", "-q", "--hard", commit)
				if err := os.WriteFile(filepath.Join(repo, "edit.txt"), []byte("work\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				return repo
			},
		},
		{
			name: "partial_clone_missing_blobs",
			buildRepo: func(t *testing.T) string {
				src := initLocalCrashGitRepo(t)
				runOrchTestGit(t, src, "", "config", "uploadpack.allowFilter", "true")
				if err := os.WriteFile(filepath.Join(src, "big.bin"), []byte(strings.Repeat("z", 5000)), 0o644); err != nil {
					t.Fatal(err)
				}
				runOrchTestGit(t, src, "", "add", "big.bin")
				runOrchTestGit(t, src, "", "commit", "-qm", "big")
				dst := filepath.Join(t.TempDir(), "partial")
				runOrchTestGit(t, t.TempDir(), "", "clone", "-q", "--filter=blob:none", "--no-checkout", "file://"+src, dst)
				runOrchTestGit(t, dst, "", "-c", "core.sparseCheckout=false", "checkout", "-q", "HEAD", "--", "README.md")
				if err := os.WriteFile(filepath.Join(dst, "edit.txt"), []byte("work\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				_ = os.RemoveAll(src)
				return dst
			},
		},
		{
			name: "sha256",
			buildRepo: func(t *testing.T) string {
				if err := workspace.CheckHostGitSupportsFormat(ctx, workspace.ObjectFormatSHA256); err != nil {
					t.Skip(err)
				}
				repo := filepath.Join(t.TempDir(), "repo-sha256")
				if err := os.MkdirAll(repo, 0o755); err != nil {
					t.Fatal(err)
				}
				runOrchTestGit(t, repo, "", "init", "-q", "--object-format", workspace.ObjectFormatSHA256)
				if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("init\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				runOrchTestGit(t, repo, "", "add", "README.md")
				runOrchTestGit(t, repo, "", "commit", "-qm", "init")
				if err := os.WriteFile(filepath.Join(repo, "edit.txt"), []byte("work\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				return repo
			},
		},
		{
			name: "alternates",
			buildRepo: func(t *testing.T) string {
				src := initLocalCrashGitRepo(t)
				dst := filepath.Join(t.TempDir(), "shared")
				runOrchTestGit(t, t.TempDir(), "", "clone", "-q", "--shared", src, dst)
				if err := os.WriteFile(filepath.Join(dst, "edit.txt"), []byte("work\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				return dst
			},
		},
	}

	for _, tc := range shapes {
		t.Run(tc.name, func(t *testing.T) {
			repo := tc.buildRepo(t)
			tmp := t.TempDir()
			privDir := filepath.Join(tmp, "workspace-objects")
			ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = ds.Close() }()

			now := time.Now().UTC()
			l1, err := ds.AcquireSessionLease(store.LeaderLeaseKey, "orchestrator:d1", "orchestrator", time.Minute, now)
			if err != nil {
				t.Fatal(err)
			}
			f1 := store.LeaderFence{LeaseKey: store.LeaderLeaseKey, HolderID: l1.HolderID, FenceToken: l1.FenceToken}
			det, err := ds.SpawnManagedAgent(f1, store.SpawnManagedAgentReq{
				Agent: store.Agent{
					ID: "agt_shape_" + tc.name, Name: "shape-" + tc.name, Kind: "worker", Harness: "yoke-native", State: store.AgentStateSleeping,
				},
				WorkDir:         repo,
				EnvironmentKind: store.EnvKindLocalDir,
				IsolationLevel:  "I2",
			}, now)
			if err != nil {
				t.Fatal(err)
			}
			// Simulate pre-manifest legacy upgrade crash: LastSnapshotID set in DB, NO manifest on disk.
			if err := ds.UpdateEnvironmentLastSnapshot(f1, det.Environment.ID, "snap_legacy_shape", now); err != nil {
				t.Fatal(err)
			}
			if err := ds.TransitionAgentState(f1, det.Agent.ID, store.AgentStateActive, "", nil, now); err != nil {
				t.Fatal(err)
			}
			if err := ds.StartTurnTasksFenced(f1, []store.Task{{
				ID: "tsk_shape_" + tc.name, AgentID: det.Agent.ID, Prompt: "shape work", Status: store.TaskStatusRunning,
			}}, now); err != nil {
				t.Fatal(err)
			}
			_ = ds.ExpireStaleLeaderLease()

			ws2 := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
				PrivateStoreDir: privDir,
				FenceValidator:  workspace.NewStoreFenceValidator(ds),
			})
			ws2.SetPersistSnapshots(true)
			defer func() { _ = ws2.Close(ctx) }()

			orch2, err := New(Config{
				Store:          ds,
				Driver:         NewLocalPlacementDriver(ds, tmp, newCrashRecoveryStubAdapter(nil)),
				WorkspaceStore: ws2,
				Leader:         LeaderConfig{InstanceID: "d2", LeaseTTL: time.Minute},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer orch2.Stop()

			if ok, err := orch2.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
				t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
			}
			if err := orch2.WaitLocalRecoveryPass(ctx); err != nil {
				t.Fatalf("WaitLocalRecoveryPass: %v", err)
			}

			afterDet, err := ds.GetAgentDetail(det.Agent.ID)
			if err != nil {
				t.Fatal(err)
			}
			if afterDet.Agent.State != store.AgentStateSleeping {
				t.Fatalf("shape %s: expected state=sleeping, got %q (blocked=%v kind=%q)", tc.name, afterDet.Agent.State, afterDet.Agent.Blocked, afterDet.Agent.BlockedKind)
			}
			if afterDet.WorkLost || (afterDet.Environment != nil && afterDet.Environment.WorkLost) {
				t.Fatalf("shape %s: unexpected work_lost=true (%q)", tc.name, afterDet.WorkLostSummary)
			}
			if afterDet.Environment == nil || strings.TrimSpace(afterDet.Environment.LastSnapshotID) == "" || afterDet.Environment.LastSnapshotID == "snap_legacy_shape" {
				t.Fatalf("shape %s: expected new verified recovery snapshot, got env=%+v", tc.name, afterDet.Environment)
			}
		})
	}
}

func TestLocalAgentCrashRecovery_StaleFenceMarkLostDoesNotDropNewLeader(t *testing.T) {
	tmp := t.TempDir()
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ds.Close() }()

	o, err := New(Config{
		Store:  ds,
		Driver: NewLocalPlacementDriver(ds, tmp, newCrashRecoveryStubAdapter(nil)),
		Leader: LeaderConfig{InstanceID: "d-fence", LeaseTTL: time.Minute},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer o.Stop()

	if ok, err := o.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
		t.Fatalf("TryAcquire 1: ok=%v err=%v", ok, err)
	}
	f1, ok := o.Leader().Fence()
	if !ok {
		t.Fatal("expected fence 1")
	}
	o.Leader().MarkLost()
	if err := ds.ExpireStaleLeaderLease(); err != nil {
		t.Fatalf("ExpireStaleLeaderLease: %v", err)
	}
	if ok, err := o.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
		t.Fatalf("TryAcquire 2: ok=%v err=%v", ok, err)
	}
	f2, ok := o.Leader().Fence()
	if !ok || f2.FenceToken <= f1.FenceToken {
		t.Fatalf("expected strictly higher fence token on re-acquire, got f1=%+v f2=%+v", f1, f2)
	}

	// A stale worker observing ErrLeaseLost from epoch f1 MUST NOT drop newly acquired epoch f2!
	o.checkLeaseLostForFence(f1, store.ErrLeaseLost)
	if !o.IsLeader() {
		t.Fatalf("BUG: stale fence %d spuriously dropped active leader fence %d", f1.FenceToken, f2.FenceToken)
	}

	// A matching fence error from active epoch f2 MUST drop leadership cleanly.
	o.checkLeaseLostForFence(f2, store.ErrLeaseLost)
	if o.IsLeader() {
		t.Fatalf("expected matching fence %d ErrLeaseLost to drop leadership", f2.FenceToken)
	}
}

func TestLocalAgentCrashRecovery_UnsupportedLayoutSkipsSnapshotAndRunsQueuedTurn(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name         string
		priorSnapID  string
		setupWorkdir func(t *testing.T) string
	}{
		{
			name:        "venv_escaping_symlink",
			priorSnapID: "",
			setupWorkdir: func(t *testing.T) string {
				repo := initLocalCrashGitRepo(t)
				if err := os.MkdirAll(filepath.Join(repo, ".venv", "bin"), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("/usr/bin/python3", filepath.Join(repo, ".venv", "bin", "python")); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(repo, "work.txt"), []byte("mid-turn edits\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				return repo
			},
		},
		{
			name:        "initialized_submodule_with_prior_snapshot",
			priorSnapID: "snap_prev_baseline",
			setupWorkdir: func(t *testing.T) string {
				sub := initLocalCrashGitRepo(t)
				repo := initLocalCrashGitRepo(t)
				runOrchTestGit(t, repo, "", "-c", "protocol.file.allow=always", "submodule", "add", "-q", sub, "sub")
				runOrchTestGit(t, repo, "", "commit", "-qm", "add-sub")
				if err := os.WriteFile(filepath.Join(repo, "work.txt"), []byte("submodule edits\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				return repo
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			repo := tc.setupWorkdir(t)
			ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = ds.Close() }()

			now := time.Now().UTC()
			l1, err := ds.AcquireSessionLease(store.LeaderLeaseKey, "orchestrator:d1", "orchestrator", time.Minute, now)
			if err != nil {
				t.Fatal(err)
			}
			f1 := store.LeaderFence{LeaseKey: store.LeaderLeaseKey, HolderID: l1.HolderID, FenceToken: l1.FenceToken}
			id := "agt_layout_" + tc.name
			det, err := ds.SpawnManagedAgent(f1, store.SpawnManagedAgentReq{
				Agent:           store.Agent{ID: id, Name: id, Kind: "worker", Harness: "yoke-native", State: store.AgentStateSleeping},
				WorkDir:         repo,
				EnvironmentKind: store.EnvKindLocalDir,
				IsolationLevel:  "I2",
			}, now)
			if err != nil {
				t.Fatal(err)
			}
			if tc.priorSnapID != "" {
				if err := ds.UpdateEnvironmentLastSnapshot(f1, det.Environment.ID, tc.priorSnapID, now); err != nil {
					t.Fatal(err)
				}
			}
			if err := ds.TransitionAgentState(f1, id, store.AgentStateActive, "", nil, now); err != nil {
				t.Fatal(err)
			}
			if err := ds.StartTurnTasksFenced(f1, []store.Task{{ID: "tsk_mid_" + tc.name, AgentID: id, Prompt: "mid", Status: store.TaskStatusRunning}}, now); err != nil {
				t.Fatal(err)
			}
			if _, err := ds.EnqueueInboxAndScheduleWake(store.EnqueueInboxReq{
				AgentID: id, Mode: "follow_up", Urgency: "immediate", Body: "next turn after unsupported layout",
			}, now); err != nil {
				t.Fatal(err)
			}
			_ = ds.ExpireStaleLeaderLease()

			var ranNextTurn atomic.Bool
			adp := newCrashRecoveryStubAdapter(func(_ context.Context, req adapter.RunTaskReq, _ string, _ <-chan struct{}) (adapter.TaskOutcome, error) {
				if strings.Contains(req.Prompt, "next turn after unsupported layout") {
					ranNextTurn.Store(true)
				}
				for _, m := range req.InboxBatch {
					if strings.Contains(m.Body, "next turn after unsupported layout") {
						ranNextTurn.Store(true)
					}
				}
				return adapter.TaskOutcome{Status: adapter.TaskCompleted, Report: "next turn ok"}, nil
			})
			ws := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
				PrivateStoreDir: filepath.Join(tmp, "workspace-objects"),
				FenceValidator:  workspace.NewStoreFenceValidator(ds),
			})
			ws.SetPersistSnapshots(true)
			defer func() { _ = ws.Close(ctx) }()

			o, err := New(Config{
				Store:          ds,
				Driver:         NewLocalPlacementDriver(ds, tmp, adp),
				WorkspaceStore: ws,
				TickInterval:   20 * time.Millisecond,
				Leader:         LeaderConfig{InstanceID: "d2", LeaseTTL: time.Minute},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer o.Stop()
			o.testLocalRecoveryBaseBackoff = 15 * time.Millisecond
			o.testLocalRecoveryMaxBackoff = 30 * time.Millisecond
			var attempts atomic.Int32
			o.testLocalRecoverySnapshotHook = func(_ context.Context, _, _ string) error {
				attempts.Add(1)
				return nil
			}

			o.Start(ctx)
			waitUntil(t, 10*time.Second, func() bool {
				return ranNextTurn.Load() && !o.HasPendingLocalRecovery() && !o.isInFlight(id)
			}, "unsupported-layout agent to recover after 2 matching deterministic attempts and run queued turn")

			if got := attempts.Load(); got < 2 {
				t.Fatalf("expected at least 2 consecutive matching deterministic attempts before skipping snapshot, got %d", got)
			}

			afterDet, err := ds.GetAgentDetail(id)
			if err != nil {
				t.Fatal(err)
			}
			if afterDet.WorkLost || (afterDet.Environment != nil && afterDet.Environment.WorkLost) {
				t.Fatalf("unexpected work_lost=%v (%q)", afterDet.WorkLost, afterDet.WorkLostSummary)
			}
			if afterDet.Agent.Blocked && afterDet.Agent.BlockedKind == BlockedKindCrashRecoveryStalled {
				t.Fatalf("unsupported layout must NOT stall; got blocked_kind=%q", afterDet.Agent.BlockedKind)
			}
			tk, err := ds.GetTask("tsk_mid_" + tc.name)
			if err != nil || tk.Status != store.TaskStatusFailed || tk.Outcome != "interrupted" {
				t.Fatalf("expected interrupted task failed/interrupted, got %+v err=%v", tk, err)
			}
			evs, err := ds.ListAgentEvents(id, 20)
			if err != nil {
				t.Fatal(err)
			}
			foundSkip := false
			for _, ev := range evs {
				if ev.Kind == "crash_recovered" && strings.Contains(ev.Summary, "snapshot skipped: unsupported layout:") {
					foundSkip = true
					if tc.priorSnapID != "" && !strings.Contains(ev.Summary, "may be stale") {
						t.Fatalf("expected stale-baseline note in crash_recovered event when prior snapshot existed, got %q", ev.Summary)
					}
				}
			}
			if !foundSkip {
				t.Fatalf("expected durable crash_recovered event noting skipped snapshot, got %+v", evs)
			}
		})
	}
}

func TestLocalAgentCrashRecovery_ForceRecoverSkipSnapshotAndAuthz(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	repo := initLocalCrashGitRepo(t)
	if err := os.WriteFile(filepath.Join(repo, "keep.txt"), []byte("keep me\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Corrupt .git/HEAD so attach fails deterministically (not ErrUnsafeRestore) -> stalls after 5 attempts.
	if err := os.WriteFile(filepath.Join(repo, ".git", "HEAD"), []byte("corrupt-head\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ds.Close() }()

	now := time.Now().UTC()
	l1, err := ds.AcquireSessionLease(store.LeaderLeaseKey, "orchestrator:d1", "orchestrator", time.Minute, now)
	if err != nil {
		t.Fatal(err)
	}
	f1 := store.LeaderFence{LeaseKey: store.LeaderLeaseKey, HolderID: l1.HolderID, FenceToken: l1.FenceToken}
	id := "agt_skip_snap"
	det, err := ds.SpawnManagedAgent(f1, store.SpawnManagedAgentReq{
		Agent:           store.Agent{ID: id, Name: id, Kind: "worker", Harness: "yoke-native", State: store.AgentStateSleeping},
		WorkDir:         repo,
		EnvironmentKind: store.EnvKindLocalDir,
		IsolationLevel:  "I2",
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := ds.UpdateEnvironmentLastSnapshot(f1, det.Environment.ID, "snap_old_1", now); err != nil {
		t.Fatal(err)
	}
	if err := ds.TransitionAgentState(f1, id, store.AgentStateActive, "", nil, now); err != nil {
		t.Fatal(err)
	}
	if err := ds.StartTurnTasksFenced(f1, []store.Task{{ID: "tsk_skip_1", AgentID: id, Prompt: "p", Status: store.TaskStatusRunning}}, now); err != nil {
		t.Fatal(err)
	}
	if _, err := ds.EnqueueInboxAndScheduleWake(store.EnqueueInboxReq{
		AgentID: id, Mode: "follow_up", Urgency: "immediate", Body: "queued after skip-snapshot",
	}, now); err != nil {
		t.Fatal(err)
	}
	_ = ds.ExpireStaleLeaderLease()

	var ranQueued atomic.Bool
	adp := newCrashRecoveryStubAdapter(func(_ context.Context, req adapter.RunTaskReq, _ string, _ <-chan struct{}) (adapter.TaskOutcome, error) {
		if strings.Contains(req.Prompt, "queued after skip-snapshot") {
			ranQueued.Store(true)
		}
		for _, m := range req.InboxBatch {
			if strings.Contains(m.Body, "queued after skip-snapshot") {
				ranQueued.Store(true)
			}
		}
		return adapter.TaskOutcome{Status: adapter.TaskCompleted, Report: "ok"}, nil
	})
	ws := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		PrivateStoreDir: filepath.Join(tmp, "workspace-objects"),
		FenceValidator:  workspace.NewStoreFenceValidator(ds),
	})
	ws.SetPersistSnapshots(true)
	defer func() { _ = ws.Close(ctx) }()

	o, err := New(Config{
		Store:          ds,
		Driver:         NewLocalPlacementDriver(ds, tmp, adp),
		WorkspaceStore: ws,
		TickInterval:   20 * time.Millisecond,
		Leader:         LeaderConfig{InstanceID: "d2", LeaseTTL: time.Minute},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer o.Stop()
	o.testLocalRecoveryBaseBackoff = 15 * time.Millisecond
	o.testLocalRecoveryMaxBackoff = 30 * time.Millisecond

	o.Start(ctx)
	waitUntil(t, 10*time.Second, func() bool {
		d, gerr := ds.GetAgentDetail(id)
		return gerr == nil && d.Agent.Blocked && d.Agent.BlockedKind == BlockedKindCrashRecoveryStalled && !o.HasPendingLocalRecovery()
	}, "agent to stall after 5 failures")

	// N5: Verify payload uses "consecutive_failures" and parseStalledFailureCount reads both new & legacy keys.
	stalledDet, _ := ds.GetAgentDetail(id)
	if !strings.Contains(stalledDet.Agent.BlockedPayloadJSON, `"consecutive_failures":5`) {
		t.Fatalf("expected consecutive_failures:5 in BlockedPayloadJSON, got %s", stalledDet.Agent.BlockedPayloadJSON)
	}
	if parseStalledFailureCount(stalledDet.Agent.BlockedPayloadJSON) != 5 {
		t.Fatalf("parseStalledFailureCount(new) != 5")
	}
	if parseStalledFailureCount(`{"consecutive_timeouts":3}`) != 3 {
		t.Fatalf("parseStalledFailureCount(legacy) != 3")
	}

	// SkipSnapshot without ForceRecover must fail.
	if _, err := o.Wake(ctx, WakeRequest{AgentID: id, SkipSnapshot: true}); err == nil {
		t.Fatalf("expected SkipSnapshot without ForceRecover to fail")
	}

	// Agent principal MUST be rejected with authz.ErrForbidden (403)!
	if _, err := o.Wake(ctx, WakeRequest{AgentID: id, SenderPrincipal: "agent:agt_caller", ForceRecover: true}); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("expected agent:* ForceRecover to fail with authz.ErrForbidden, got %v", err)
	}
	if _, err := o.Wake(ctx, WakeRequest{AgentID: id, SenderPrincipal: "agent:agt_caller", ForceRecover: true, SkipSnapshot: true}); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("expected agent:* ForceRecover+SkipSnapshot to fail with authz.ErrForbidden, got %v", err)
	}

	// Human principal calling Wake{ForceRecover: true, SkipSnapshot: true} recovers cleanly without snapshot!
	res, err := o.Wake(ctx, WakeRequest{
		AgentID:         id,
		SenderPrincipal: authz.DaemonOwner(),
		ForceRecover:    true,
		SkipSnapshot:    true,
	})
	if err != nil || res.Status != "recovery_scheduled" {
		t.Fatalf("human ForceRecover+SkipSnapshot: res=%+v err=%v", res, err)
	}
	if err := o.WaitLocalRecoveryPass(ctx); err != nil {
		t.Fatalf("WaitLocalRecoveryPass: %v", err)
	}
	waitUntil(t, 6*time.Second, func() bool {
		return ranQueued.Load() && !o.HasPendingLocalRecovery() && !o.isInFlight(id)
	}, "skip-snapshot recovery to complete and queued turn to run")

	finalDet, _ := ds.GetAgentDetail(id)
	if finalDet.WorkLost || finalDet.Agent.Blocked {
		t.Fatalf("expected clean unblocked recovery with work_lost=false, got blocked=%v work_lost=%v", finalDet.Agent.Blocked, finalDet.WorkLost)
	}
	if raw, rerr := os.ReadFile(filepath.Join(repo, "keep.txt")); rerr != nil || string(raw) != "keep me\n" {
		t.Fatalf("worktree file must remain intact, got %q err=%v", string(raw), rerr)
	}
	evs, _ := ds.ListAgentEvents(id, 20)
	foundOpSkip := false
	foundForceRetry := false
	for _, ev := range evs {
		if ev.Kind == "crash_recovery_force_retry" {
			foundForceRetry = true
			if ev.ActorPrincipal != authz.DaemonOwner() {
				t.Fatalf("expected crash_recovery_force_retry actor=%q, got %q", authz.DaemonOwner(), ev.ActorPrincipal)
			}
		}
		if ev.Kind == "crash_recovered" && strings.Contains(ev.Summary, "operator --skip-snapshot") {
			foundOpSkip = true
			if ev.ActorPrincipal != authz.DaemonOwner() {
				t.Fatalf("expected crash_recovered actor=%q, got %q", authz.DaemonOwner(), ev.ActorPrincipal)
			}
		}
	}
	if !foundForceRetry || !foundOpSkip {
		t.Fatalf("expected crash_recovery_force_retry and operator --skip-snapshot crash_recovered events, got %+v", evs)
	}
}

func TestLocalAgentCrashRecovery_ClassifyWorktreeAccess_TransientVsWorkLost(t *testing.T) {
	t.Run("missing_worktree_under_readable_parent_same_dev_is_work_lost", func(t *testing.T) {
		parent := t.TempDir()
		dev, ok := store.StatPathDev(parent)
		if !ok || dev == 0 {
			t.Skip("st_dev unavailable on this platform")
		}
		missing := filepath.Join(parent, "deleted-repo")
		wl, err := classifyWorktreeAccessWithDev(missing, dev, store.StatPathDev)
		if !wl || err == nil {
			t.Fatalf("expected workLost=true for ENOENT under readable parent on same st_dev, got wl=%v err=%v", wl, err)
		}
	})

	t.Run("deleted_with_parent_same_dev_is_work_lost", func(t *testing.T) {
		root := t.TempDir()
		dev, ok := store.StatPathDev(root)
		if !ok || dev == 0 {
			t.Skip("st_dev unavailable on this platform")
		}
		missing := filepath.Join(root, "deleted-parent", "deleted-repo")
		wl, err := classifyWorktreeAccessWithDev(missing, dev, store.StatPathDev)
		if !wl || err == nil {
			t.Fatalf("expected workLost=true when deleted together with parent on same st_dev, got wl=%v err=%v", wl, err)
		}
	})

	t.Run("empty_mountpoint_different_dev_is_transient_never_work_lost", func(t *testing.T) {
		mountPoint := t.TempDir()
		missing := filepath.Join(mountPoint, "worktrees", "repo")
		wl, err := classifyWorktreeAccessWithDev(missing, 424242, func(string) (uint64, bool) {
			return 999999, true
		})
		if wl || err == nil {
			t.Fatalf("expected workLost=false (transient) when nearest ancestor st_dev differs, got wl=%v err=%v", wl, err)
		}
	})

	t.Run("legacy_zero_recorded_dev_is_transient_never_work_lost", func(t *testing.T) {
		parent := t.TempDir()
		missing := filepath.Join(parent, "legacy-repo")
		wl, err := classifyWorktreeAccessWithDev(missing, 0, store.StatPathDev)
		if wl || err == nil {
			t.Fatalf("expected workLost=false (transient) when recorded st_dev == 0, got wl=%v err=%v", wl, err)
		}
	})

	t.Run("eacces_on_parent_or_worktree_is_transient_never_work_lost", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root ignores chmod 0000")
		}
		parent := filepath.Join(t.TempDir(), "locked-parent")
		wt := filepath.Join(parent, "repo")
		if err := os.MkdirAll(wt, 0o755); err != nil {
			t.Fatal(err)
		}
		dev, _ := store.StatPathDev(wt)
		if err := os.Chmod(wt, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(wt, 0o755) })
		wl, err := classifyWorktreeAccessWithDev(wt, dev, store.StatPathDev)
		if wl || err == nil {
			t.Fatalf("expected EACCES on worktree to be transient (workLost=false), got wl=%v err=%v", wl, err)
		}
		_ = os.Chmod(wt, 0o755)
		if err := os.Chmod(parent, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(parent, 0o755) })
		wl2, err2 := classifyWorktreeAccessWithDev(wt, dev, store.StatPathDev)
		if wl2 || err2 == nil {
			t.Fatalf("expected EACCES on parent dir to be transient (workLost=false), got wl=%v err=%v", wl2, err2)
		}
	})

	t.Run("emfile_is_transient_never_work_lost", func(t *testing.T) {
		ctx := context.Background()
		ds, o, repos := setupCrashRecoveryOrchForTest(t, []string{"agt_emfile"}, time.Minute)
		id := "agt_emfile"
		if ok, err := o.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
			t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
		}
		if err := o.WaitLocalRecoveryPass(ctx); err != nil {
			t.Fatal(err)
		}
		fence, _ := o.Leader().Fence()
		det, err := ds.GetAgentDetail(id)
		if err != nil {
			t.Fatal(err)
		}

		var old syscall.Rlimit
		if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &old); err != nil {
			t.Skip(err)
		}
		lim := old
		lim.Cur = 256
		if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &lim); err != nil {
			t.Skip(err)
		}
		var held []*os.File
		for {
			f, oerr := os.Open(os.DevNull)
			if oerr != nil {
				break
			}
			held = append(held, f)
		}
		out := o.recoverLocalWorkspaceOnCrash(ctx, fence, det, *det.Environment)
		for _, f := range held {
			_ = f.Close()
		}
		_ = syscall.Setrlimit(syscall.RLIMIT_NOFILE, &old)

		if _, serr := os.Stat(filepath.Join(repos[id], id+".txt")); serr != nil {
			t.Fatalf("worktree should remain intact: %v", serr)
		}
		if out.workLost {
			t.Fatalf("BUG: transient EMFILE recorded work_lost=true: %s", out.workLostSummary)
		}
		if out.transientErr == nil {
			t.Fatalf("expected transientErr under EMFILE")
		}
	})
}

type hookListAgentsStore struct {
	*store.DaemonStore
	armed atomic.Bool
	hook  func()
}

func (s *hookListAgentsStore) ListAgents(f store.AgentFilter) ([]store.Agent, error) {
	out, err := s.DaemonStore.ListAgents(f)
	if s.armed.Load() {
		buf := make([]byte, 8192)
		n := runtime.Stack(buf, false)
		if strings.Contains(string(buf[:n]), "enqueueCrashLeftLocalAgentsOnAcquire") {
			s.armed.Store(false)
			s.hook()
		}
	}
	return out, err
}

func TestLocalAgentCrashRecovery_ForceRecoverDuringOnAcquireNotDropped(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	repo := initLocalCrashGitRepo(t)
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ds.Close() }()

	now := time.Now().UTC()
	l1, err := ds.AcquireSessionLease(store.LeaderLeaseKey, "orchestrator:d1", "orchestrator", time.Minute, now)
	if err != nil {
		t.Fatal(err)
	}
	f1 := store.LeaderFence{LeaseKey: store.LeaderLeaseKey, HolderID: l1.HolderID, FenceToken: l1.FenceToken}
	id := "agt_force_race"
	if _, err := ds.SpawnManagedAgent(f1, store.SpawnManagedAgentReq{
		Agent:           store.Agent{ID: id, Name: id, Kind: "worker", Harness: "yoke-native", State: store.AgentStateSleeping},
		WorkDir:         repo,
		EnvironmentKind: store.EnvKindLocalDir,
		IsolationLevel:  "I2",
	}, now); err != nil {
		t.Fatal(err)
	}
	if err := ds.TransitionAgentState(f1, id, store.AgentStateActive, "", nil, now); err != nil {
		t.Fatal(err)
	}
	if err := ds.StartTurnTasksFenced(f1, []store.Task{{ID: "tsk_fr", AgentID: id, Prompt: "p", Status: store.TaskStatusRunning}}, now); err != nil {
		t.Fatal(err)
	}
	if err := ds.MarkLocalAgentCrashRecoveryStalledFenced(f1, id, "stalled", "{}", now); err != nil {
		t.Fatal(err)
	}
	_ = ds.ExpireStaleLeaderLease()

	hs := &hookListAgentsStore{DaemonStore: ds}
	ws := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		PrivateStoreDir: filepath.Join(tmp, "workspace-objects"),
		FenceValidator:  workspace.NewStoreFenceValidator(hs),
	})
	ws.SetPersistSnapshots(true)
	defer func() { _ = ws.Close(ctx) }()

	o, err := New(Config{
		Store:          hs,
		Driver:         NewLocalPlacementDriver(hs, tmp, newCrashRecoveryStubAdapter(nil)),
		WorkspaceStore: ws,
		TickInterval:   25 * time.Millisecond,
		Leader:         LeaderConfig{InstanceID: "d2", LeaseTTL: time.Minute},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer o.Stop()

	var duringAcquireErr atomic.Value
	hs.hook = func() {
		_, ferr := o.ForceRecoverLocalAgent(id)
		if ferr != nil {
			duringAcquireErr.Store(ferr)
		}
	}
	hs.armed.Store(true)

	o.Start(ctx)
	waitUntil(t, 10*time.Second, func() bool { return o.Leader().IsReady() }, "leader ready")

	gotErr, _ := duringAcquireErr.Load().(error)
	if !errors.Is(gotErr, ErrLeaderNotReady) {
		t.Fatalf("expected ForceRecoverLocalAgent during OnAcquire to return ErrLeaderNotReady, got %v", gotErr)
	}
	// Agent MUST still be cleanly stalled (not wedged unblocked/active/un-queued), and ForceRecover after ready succeeds!
	midDet, _ := ds.GetAgentDetail(id)
	if !midDet.Agent.Blocked || midDet.Agent.BlockedKind != BlockedKindCrashRecoveryStalled {
		t.Fatalf("expected agent still cleanly stalled after rejected OnAcquire ForceRecover, got state=%s blocked=%v kind=%q",
			midDet.Agent.State, midDet.Agent.Blocked, midDet.Agent.BlockedKind)
	}

	if ok, err := o.ForceRecoverLocalAgent(id); err != nil || !ok {
		t.Fatalf("ForceRecoverLocalAgent after ready: ok=%v err=%v", ok, err)
	}
	if err := o.WaitLocalRecoveryPass(ctx); err != nil {
		t.Fatal(err)
	}
	afterDet, _ := ds.GetAgentDetail(id)
	if afterDet.Agent.State != store.AgentStateSleeping || afterDet.Agent.Blocked {
		t.Fatalf("expected clean sleeping recovery after ready ForceRecover, got state=%s blocked=%v", afterDet.Agent.State, afterDet.Agent.Blocked)
	}
}

func TestLocalAgentCrashRecovery_RetireDuringRecoveryNoSleepingOrChannelLeak(t *testing.T) {
	ctx := context.Background()
	ds, o, _ := setupCrashRecoveryOrchForTest(t, []string{"agt_ret_mid"}, time.Minute)
	id := "agt_ret_mid"

	var inHook atomic.Bool
	release := make(chan struct{})
	o.testLocalRecoveryTimeout = 20 * time.Second
	o.testLocalRecoverySnapshotHook = func(hctx context.Context, _, _ string) error {
		inHook.Store(true)
		select {
		case <-release:
			return nil
		case <-hctx.Done():
			return hctx.Err()
		}
	}

	o.Start(ctx)
	waitUntil(t, 10*time.Second, inHook.Load, "recovery in snapshot hook")

	// Retire MUST NOT block on recovery and succeeds immediately.
	if _, err := o.RetireAgent(ctx, id, store.RetireRejectIfActive); err != nil {
		t.Fatalf("RetireAgent during recovery: %v", err)
	}
	close(release)
	waitUntil(t, 10*time.Second, func() bool { return !o.HasPendingLocalRecovery() }, "recovery pass to finish")
	time.Sleep(150 * time.Millisecond)

	a, err := ds.GetAgent(id)
	if err != nil {
		t.Fatal(err)
	}
	if a.State != store.AgentStateRetired {
		t.Fatalf("expected agent state retired, got %q", a.State)
	}
	if o.HasAgentEventChannel(id) {
		t.Fatalf("BUG: recovery finishing after retire recreated deleted event channel for %s", id)
	}
	if ph := o.CurrentLifecyclePhase(id); ph == PhaseSleeping {
		t.Fatalf("BUG: recovery finishing after retire emitted PhaseSleeping for retired agent %s", id)
	}
}

func TestExecAgent_RewindingEarlyReturnUnlocksAgentMu(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ds.Close() }()

	o, err := New(Config{
		Store:  ds,
		Driver: NewLocalPlacementDriver(ds, tmp, newCrashRecoveryStubAdapter(nil)),
		Leader: LeaderConfig{InstanceID: "d-exec-n6", LeaseTTL: time.Minute},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer o.Stop()
	o.remoteDrivers = map[string]*remoteDriverEntry{
		"fake-remote": {cfg: RemoteDriverConfig{Name: "fake-remote", Provider: &remote.Provider{}}},
	}

	if ok, err := o.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
		t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
	}
	fence, _ := o.Leader().Fence()
	id := "agt_exec_n6"
	if _, err := ds.SpawnManagedAgent(fence, store.SpawnManagedAgentReq{
		Agent:           store.Agent{ID: id, Name: id, Kind: "worker", Harness: "yoke-native", State: store.AgentStateSleeping},
		WorkDir:         tmp,
		EnvironmentKind: store.EnvKindRemoteSandbox,
		DriverName:      "fake-remote",
		IsolationLevel:  "I3",
	}, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}

	// Simulate o.rewinding[id] being set in the narrow window after validateShellExecTarget
	// succeeds under agentMu and right before ExecAgent locks o.mu.
	o.testBeforeExecRewindCheckHook = func(aid string) {
		o.mu.Lock()
		o.rewinding[aid] = struct{}{}
		o.mu.Unlock()
	}

	if _, err := o.ExecAgent(ctx, ExecAgentRequest{AgentID: id, Command: "echo hi"}); !errors.Is(err, ErrRewindActive) {
		t.Fatalf("expected ErrRewindActive, got %v", err)
	}

	// Regression assertion (N6): agentMu MUST have been unlocked on the early return!
	lockCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	agentMu := o.agentReconcileLock(id)
	if err := agentMu.LockContext(lockCtx); err != nil {
		t.Fatalf("DEADLOCK: ExecAgent leaked agentMu on rewinding early return: %v", err)
	}
	agentMu.Unlock()
}

func TestLocalAgentCrashRecovery_WorktreeDevAndSkipSnapshotAudit(t *testing.T) {
	ctx := context.Background()

	seedCrashLeftNested := func(t *testing.T, id string) (dbPath string, ds *store.DaemonStore, worktreesRoot, parentDir, wtDir string, envID string) {
		t.Helper()
		tmp := t.TempDir()
		worktreesRoot = filepath.Join(tmp, "worktrees")
		parentDir = filepath.Join(worktreesRoot, "repo-group")
		wtDir = filepath.Join(parentDir, id)
		if err := os.MkdirAll(wtDir, 0o755); err != nil {
			t.Fatal(err)
		}
		runOrchTestGit(t, wtDir, "", "init", "-q")
		runOrchTestGit(t, wtDir, "", "config", "user.email", "t@example.invalid")
		runOrchTestGit(t, wtDir, "", "config", "user.name", "t")
		if err := os.WriteFile(filepath.Join(wtDir, "README.md"), []byte("init\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runOrchTestGit(t, wtDir, "", "add", "README.md")
		runOrchTestGit(t, wtDir, "", "commit", "-qm", "init")

		dbPath = filepath.Join(tmp, "daemon.db")
		var err error
		ds, err = store.OpenDaemonStore(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ds.Close() })

		now := time.Now().UTC()
		l1, err := ds.AcquireSessionLease(store.LeaderLeaseKey, "orchestrator:d1", "orchestrator", time.Minute, now)
		if err != nil {
			t.Fatal(err)
		}
		f1 := store.LeaderFence{LeaseKey: store.LeaderLeaseKey, HolderID: l1.HolderID, FenceToken: l1.FenceToken}
		det, err := ds.SpawnManagedAgent(f1, store.SpawnManagedAgentReq{
			Agent:           store.Agent{ID: id, Name: id, Kind: "worker", Harness: "yoke-native", State: store.AgentStateSleeping},
			WorkDir:         wtDir,
			EnvironmentKind: store.EnvKindLocalDir,
			IsolationLevel:  "I2",
		}, now)
		if err != nil {
			t.Fatal(err)
		}
		if det.Environment == nil || det.Environment.RootDev == 0 {
			t.Fatalf("expected SpawnManagedAgent to record non-zero RootDev, got %+v", det.Environment)
		}
		envID = det.Environment.ID
		if err := ds.TransitionAgentState(f1, id, store.AgentStateActive, "", nil, now); err != nil {
			t.Fatal(err)
		}
		if err := ds.StartTurnTasksFenced(f1, []store.Task{{ID: "tsk_" + id, AgentID: id, Prompt: "mid", Status: store.TaskStatusRunning}}, now); err != nil {
			t.Fatal(err)
		}
		_ = ds.ExpireStaleLeaderLease()
		return dbPath, ds, worktreesRoot, parentDir, wtDir, envID
	}

	t.Run("deleted_with_parent_same_dev_records_work_lost", func(t *testing.T) {
		id := "agt_del_parent"
		_, ds, _, parentDir, _, _ := seedCrashLeftNested(t, id)
		// Delete BOTH the worktree AND its enclosing parent dir on the same filesystem!
		if err := os.RemoveAll(parentDir); err != nil {
			t.Fatal(err)
		}
		tmp := t.TempDir()
		ws := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
			PrivateStoreDir: filepath.Join(tmp, "objs"),
			FenceValidator:  workspace.NewStoreFenceValidator(ds),
		})
		ws.SetPersistSnapshots(true)
		defer func() { _ = ws.Close(ctx) }()

		o, err := New(Config{
			Store:          ds,
			Driver:         NewLocalPlacementDriver(ds, tmp, newCrashRecoveryStubAdapter(nil)),
			WorkspaceStore: ws,
			TickInterval:   20 * time.Millisecond,
			Leader:         LeaderConfig{InstanceID: "d2", LeaseTTL: time.Minute},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer o.Stop()
		o.Start(ctx)
		waitUntil(t, 8*time.Second, func() bool {
			d, gerr := ds.GetAgentDetail(id)
			return gerr == nil && d.Agent.State == store.AgentStateSleeping && !o.HasPendingLocalRecovery()
		}, "deleted-with-parent agent to finish crash recovery")

		det, err := ds.GetAgentDetail(id)
		if err != nil {
			t.Fatal(err)
		}
		if !det.WorkLost || det.Environment == nil || !det.Environment.WorkLost {
			t.Fatalf("expected work_lost=true when deleted together with parent on same st_dev, got det=%+v env=%+v", det.WorkLost, det.Environment)
		}
		if det.Environment.WorkLostKind != WorkLostKindWorktreeMissing {
			t.Fatalf("expected WorkLostKind=%q when deleted with parent on same st_dev, got %q", WorkLostKindWorktreeMissing, det.Environment.WorkLostKind)
		}
	})

	t.Run("empty_mountpoint_different_dev_stalls_never_work_lost", func(t *testing.T) {
		id := "agt_unmounted"
		_, ds, _, parentDir, _, _ := seedCrashLeftNested(t, id)
		det0, _ := ds.GetAgentDetail(id)
		recordedDev := det0.Environment.RootDev
		if err := os.RemoveAll(parentDir); err != nil {
			t.Fatal(err)
		}
		tmp := t.TempDir()
		ws := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
			PrivateStoreDir: filepath.Join(tmp, "objs"),
			FenceValidator:  workspace.NewStoreFenceValidator(ds),
		})
		ws.SetPersistSnapshots(true)
		defer func() { _ = ws.Close(ctx) }()

		o, err := New(Config{
			Store:          ds,
			Driver:         NewLocalPlacementDriver(ds, tmp, newCrashRecoveryStubAdapter(nil)),
			WorkspaceStore: ws,
			TickInterval:   20 * time.Millisecond,
			Leader:         LeaderConfig{InstanceID: "d2", LeaseTTL: time.Minute},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer o.Stop()
		o.testLocalRecoveryBaseBackoff = 15 * time.Millisecond
		o.testLocalRecoveryMaxBackoff = 30 * time.Millisecond
		// Simulate an empty unmounted mountpoint sitting on a different st_dev than recordedDev!
		o.testStatDevFn = func(string) (uint64, bool) { return recordedDev + 999, true }

		o.Start(ctx)
		waitUntil(t, 10*time.Second, func() bool {
			d, gerr := ds.GetAgentDetail(id)
			return gerr == nil && d.Agent.Blocked && d.Agent.BlockedKind == BlockedKindCrashRecoveryStalled && !o.HasPendingLocalRecovery()
		}, "unmounted mountpoint agent to stall without work_lost")

		det, _ := ds.GetAgentDetail(id)
		if det.WorkLost || (det.Environment != nil && det.Environment.WorkLost) {
			t.Fatalf("BUG: different st_dev unmounted mountpoint recorded false work_lost: %+v", det.Environment)
		}
	})

	t.Run("legacy_zero_root_dev_stalls_then_skip_snapshot_confirms_work_lost_and_principal", func(t *testing.T) {
		id := "agt_legacy_nodev"
		dbPath, ds, _, parentDir, _, envID := seedCrashLeftNested(t, id)
		// Simulate pre-migration legacy DB row with root_dev = 0 and no manifest on disk.
		rawDB, err := sql.Open("sqlite", dbPath+"?_pragma=busy_timeout(5000)")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := rawDB.Exec(`UPDATE environments SET root_dev = 0 WHERE id = ?`, envID); err != nil {
			_ = rawDB.Close()
			t.Fatal(err)
		}
		_ = rawDB.Close()
		if err := os.RemoveAll(parentDir); err != nil {
			t.Fatal(err)
		}

		tmp := t.TempDir()
		ws := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
			PrivateStoreDir: filepath.Join(tmp, "objs"),
			FenceValidator:  workspace.NewStoreFenceValidator(ds),
		})
		ws.SetPersistSnapshots(true)
		defer func() { _ = ws.Close(ctx) }()

		o, err := New(Config{
			Store:          ds,
			Driver:         NewLocalPlacementDriver(ds, tmp, newCrashRecoveryStubAdapter(nil)),
			WorkspaceStore: ws,
			TickInterval:   20 * time.Millisecond,
			Leader:         LeaderConfig{InstanceID: "d2", LeaseTTL: time.Minute},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer o.Stop()
		o.testLocalRecoveryBaseBackoff = 15 * time.Millisecond
		o.testLocalRecoveryMaxBackoff = 30 * time.Millisecond

		o.Start(ctx)
		waitUntil(t, 10*time.Second, func() bool {
			d, gerr := ds.GetAgentDetail(id)
			return gerr == nil && d.Agent.Blocked && d.Agent.BlockedKind == BlockedKindCrashRecoveryStalled && !o.HasPendingLocalRecovery()
		}, "legacy root_dev==0 missing worktree to stall safely without work_lost")

		stalledDet, _ := ds.GetAgentDetail(id)
		if stalledDet.WorkLost {
			t.Fatalf("BUG: legacy row with root_dev==0 recorded automatic work_lost instead of stalling")
		}

		// Operator explicitly runs `--force-recover --skip-snapshot` on the missing worktree:
		// MUST record work_lost=true with kind="worktree_missing_operator_confirmed" and attribute
		// both crash_recovery_force_retry and work_lost events to the human principal!
		operator := "human:ops-alice"
		res, err := o.Wake(ctx, WakeRequest{
			AgentID:         id,
			SenderPrincipal: operator,
			ForceRecover:    true,
			SkipSnapshot:    true,
		})
		if err != nil || res.Status != "recovery_scheduled" {
			t.Fatalf("Wake(--force-recover --skip-snapshot): res=%+v err=%v", res, err)
		}
		waitUntil(t, 8*time.Second, func() bool {
			d, gerr := ds.GetAgentDetail(id)
			return gerr == nil && d.Agent.State == store.AgentStateSleeping && !d.Agent.Blocked && !o.HasPendingLocalRecovery()
		}, "operator-confirmed skip-snapshot recovery to complete")

		finalDet, err := ds.GetAgentDetail(id)
		if err != nil {
			t.Fatal(err)
		}
		if !finalDet.WorkLost || finalDet.Environment == nil || finalDet.Environment.WorkLostKind != "worktree_missing_operator_confirmed" {
			t.Fatalf("expected work_lost=true kind=worktree_missing_operator_confirmed, got workLost=%v env=%+v", finalDet.WorkLost, finalDet.Environment)
		}
		evs, err := ds.ListAgentEvents(id, 20)
		if err != nil {
			t.Fatal(err)
		}
		var sawForceRetry, sawWorkLost bool
		for _, ev := range evs {
			if ev.Kind == "crash_recovery_force_retry" && ev.ActorPrincipal == operator {
				sawForceRetry = true
			}
			if ev.Kind == "work_lost" && ev.ActorPrincipal == operator {
				sawWorkLost = true
			}
		}
		if !sawForceRetry || !sawWorkLost {
			t.Fatalf("expected both crash_recovery_force_retry and work_lost events attributed to %q, got %+v", operator, evs)
		}
	})
}

func TestLocalAgentCrashRecovery_TransientFIFORecoversWithRealSnapshotOnAttempt2(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	repo := initLocalCrashGitRepo(t)
	if err := os.WriteFile(filepath.Join(repo, "keep.txt"), []byte("real uncommitted work\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fifoPath := filepath.Join(repo, "orphan.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Skipf("mkfifo unsupported: %v", err)
	}

	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ds.Close() }()

	now := time.Now().UTC()
	l1, err := ds.AcquireSessionLease(store.LeaderLeaseKey, "orchestrator:d1", "orchestrator", time.Minute, now)
	if err != nil {
		t.Fatal(err)
	}
	f1 := store.LeaderFence{LeaseKey: store.LeaderLeaseKey, HolderID: l1.HolderID, FenceToken: l1.FenceToken}
	id := "agt_transient_fifo"
	if _, err := ds.SpawnManagedAgent(f1, store.SpawnManagedAgentReq{
		Agent:           store.Agent{ID: id, Name: id, Kind: "worker", Harness: "yoke-native", State: store.AgentStateSleeping},
		WorkDir:         repo,
		EnvironmentKind: store.EnvKindLocalDir,
		IsolationLevel:  "I2",
	}, now); err != nil {
		t.Fatal(err)
	}
	if err := ds.TransitionAgentState(f1, id, store.AgentStateActive, "", nil, now); err != nil {
		t.Fatal(err)
	}
	if err := ds.StartTurnTasksFenced(f1, []store.Task{{ID: "tsk_fifo_1", AgentID: id, Prompt: "mid", Status: store.TaskStatusRunning}}, now); err != nil {
		t.Fatal(err)
	}
	_ = ds.ExpireStaleLeaderLease()

	ws := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		PrivateStoreDir: filepath.Join(tmp, "objs"),
		FenceValidator:  workspace.NewStoreFenceValidator(ds),
	})
	ws.SetPersistSnapshots(true)
	defer func() { _ = ws.Close(ctx) }()

	o, err := New(Config{
		Store:          ds,
		Driver:         NewLocalPlacementDriver(ds, tmp, newCrashRecoveryStubAdapter(nil)),
		WorkspaceStore: ws,
		TickInterval:   20 * time.Millisecond,
		Leader:         LeaderConfig{InstanceID: "d2", LeaseTTL: time.Minute},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer o.Stop()
	o.testLocalRecoveryBaseBackoff = 20 * time.Millisecond
	o.testLocalRecoveryMaxBackoff = 40 * time.Millisecond

	// On attempt 1, the FIFO is still on disk (triggers ErrUnsafeRestore -> worker waits one backoff
	// instead of skipping snapshot immediately). Before attempt 2 runs, remove the transient FIFO!
	var attempt atomic.Int32
	o.testLocalRecoverySnapshotHook = func(_ context.Context, _, _ string) error {
		n := attempt.Add(1)
		if n == 2 {
			_ = os.Remove(fifoPath)
		}
		return nil
	}

	o.Start(ctx)
	waitUntil(t, 10*time.Second, func() bool {
		d, gerr := ds.GetAgentDetail(id)
		return gerr == nil && d.Agent.State == store.AgentStateSleeping && !o.HasPendingLocalRecovery()
	}, "transient-FIFO agent to recover with real snapshot on attempt 2")

	if got := attempt.Load(); got != 2 {
		t.Fatalf("expected exactly 2 attempts (attempt 1 FIFO, attempt 2 real snapshot), got %d", got)
	}
	det, err := ds.GetAgentDetail(id)
	if err != nil {
		t.Fatal(err)
	}
	if det.WorkLost || det.Environment == nil || det.Environment.LastSnapshotID == "" {
		t.Fatalf("expected real verified recovery snapshot with work_lost=false, got workLost=%v env=%+v", det.WorkLost, det.Environment)
	}
	evs, _ := ds.ListAgentEvents(id, 20)
	for _, ev := range evs {
		if strings.Contains(ev.Summary, "snapshot skipped") {
			t.Fatalf("expected REAL snapshot on attempt 2, NOT snapshot skipped: %+v", ev)
		}
	}
	diffRes, err := o.DiffAgentWorkspace(ctx, id)
	if err != nil || diffRes.Blocked || len(diffRes.Changes) != 1 || diffRes.Changes[0].Path != "keep.txt" {
		t.Fatalf("expected recovered snapshot diff showing keep.txt, got rep=%+v err=%v", diffRes, err)
	}
}

func TestLocalAgentCrashRecovery_WorkLostKindDistinguishesWorktreeMissingVsSnapshotFailure(t *testing.T) {
	// 1. Deleted/missing worktree outcomes resolve to "worktree_missing".
	if got := resolveLocalRecoveryWorkLostKind(localWorkspaceRecoveryOutcome{
		workLost:     true,
		workLostKind: WorkLostKindWorktreeMissing,
	}); got != "worktree_missing" {
		t.Fatalf("missing worktree kind = %q, want worktree_missing", got)
	}

	// 2. Operator --skip-snapshot missing worktree resolves to "worktree_missing_operator_confirmed".
	if got := resolveLocalRecoveryWorkLostKind(localWorkspaceRecoveryOutcome{
		workLost:     true,
		workLostKind: WorkLostKindWorktreeMissingOperatorConfirmed,
	}); got != "worktree_missing_operator_confirmed" {
		t.Fatalf("operator skip-snapshot kind = %q, want worktree_missing_operator_confirmed", got)
	}

	// 3. Snapshot-failure work_lost outcome (empty workLostKind) still resolves to
	//    "crash_recovery_snapshot_failed" and persists that exact kind in daemon.db.
	snapFailKind := resolveLocalRecoveryWorkLostKind(localWorkspaceRecoveryOutcome{
		workLost:        true,
		workLostSummary: "local_crash_recovery: snapshot failed",
	})
	if snapFailKind != "crash_recovery_snapshot_failed" {
		t.Fatalf("snapshot-failure fallback kind = %q, want crash_recovery_snapshot_failed", snapFailKind)
	}

	ds, err := store.OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ds.Close() }()

	now := time.Now().UTC()
	lease, err := ds.AcquireSessionLease(store.LeaderLeaseKey, "orch-kind", "orchestrator", time.Minute, now)
	if err != nil {
		t.Fatal(err)
	}
	fence := store.LeaderFence{LeaseKey: store.LeaderLeaseKey, HolderID: lease.HolderID, FenceToken: lease.FenceToken}
	repo := initLocalCrashGitRepo(t)
	det, err := ds.SpawnManagedAgent(fence, store.SpawnManagedAgentReq{
		Agent: store.Agent{
			ID:      "agt_snap_fail_kind",
			Name:    "snap-fail-kind",
			Kind:    "worker",
			Harness: "yoke-native",
			State:   store.AgentStateSleeping,
		},
		WorkDir:         repo,
		EnvironmentKind: store.EnvKindLocalDir,
		IsolationLevel:  "I2",
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := ds.TransitionAgentState(fence, det.Agent.ID, store.AgentStateActive, "", nil, now); err != nil {
		t.Fatal(err)
	}
	if _, err := ds.ReconcileLocalAgentOnStartup(fence, store.ReconcileLocalAgentStartupReq{
		AgentID:           det.Agent.ID,
		EnvID:             det.Environment.ID,
		InterruptedReason: localCrashInterruptedReason,
		WorkLost:          true,
		WorkLostKind:      snapFailKind,
		WorkLostSummary:   "local_crash_recovery: snapshot failed",
		EventKind:         "work_lost",
		EventSummary:      "local_crash_recovery: snapshot failed",
	}, now); err != nil {
		t.Fatalf("ReconcileLocalAgentOnStartup: %v", err)
	}
	after, err := ds.GetAgentDetail(det.Agent.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !after.WorkLost || after.Environment == nil || after.Environment.WorkLostKind != "crash_recovery_snapshot_failed" {
		t.Fatalf("expected persisted WorkLostKind=crash_recovery_snapshot_failed, got detail.WorkLost=%v env=%+v", after.WorkLost, after.Environment)
	}
}

func TestLocalRetireWorkspaceCleanup_ActiveColdRestartSiblingAndShared(t *testing.T) {
	ctx := context.Background()

	listEntriesForWS := func(t *testing.T, privDir, wsID string) []string {
		t.Helper()
		entries, err := os.ReadDir(privDir)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			t.Fatalf("ReadDir(%s): %v", privDir, err)
		}
		var matches []string
		for _, e := range entries {
			name := e.Name()
			if name == wsID+".manifest.json" ||
				strings.HasPrefix(name, wsID+".manifest.json.tmp.") ||
				(strings.HasPrefix(name, wsID+"-") && !strings.Contains(name[len(wsID)+1:], "-")) {
				matches = append(matches, name)
			}
		}
		return matches
	}

	t.Run("active_then_retired_cleans_store_preserves_worktree_and_siblings", func(t *testing.T) {
		tmp := t.TempDir()
		ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ds.Close() }()

		privDir := filepath.Join(tmp, "workspace-objects")
		ws := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
			PrivateStoreDir: privDir,
			FenceValidator:  workspace.NewStoreFenceValidator(ds),
		})
		ws.SetPersistSnapshots(true)
		defer func() { _ = ws.Close(ctx) }()

		adp := newControlFakeAdapter("yoke-native", true)
		o, err := New(Config{
			Store:          ds,
			Driver:         NewLocalPlacementDriver(ds, tmp, adp),
			WorkspaceStore: ws,
			Leader:         LeaderConfig{InstanceID: "retire-local-active", LeaseTTL: time.Minute},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer o.Stop()
		if ok, err := o.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
			t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
		}
		fence, _ := o.Leader().Fence()
		now := time.Now().UTC()

		repoParent := initLocalCrashGitRepo(t)
		repoChild := initLocalCrashGitRepo(t)
		repoSibling := initLocalCrashGitRepo(t)

		limits := store.SpawnGuardrailLimits{ParentMaySpawn: true, MaxSpawnsPerMin: 20}
		detParent, err := ds.SpawnManagedAgent(fence, store.SpawnManagedAgentReq{
			Agent:           store.Agent{ID: "agt_loc_parent", Name: "loc-parent", Kind: "worker", Harness: "yoke-native", State: store.AgentStateSleeping},
			WorkDir:         repoParent,
			EnvironmentKind: store.EnvKindLocalDir,
			IsolationLevel:  "I2",
			Guardrails:      limits,
		}, now)
		if err != nil {
			t.Fatal(err)
		}
		detChild, err := ds.SpawnManagedAgent(fence, store.SpawnManagedAgentReq{
			Agent:           store.Agent{ID: "agt_loc_child", Name: "loc-child", Kind: "worker", Harness: "yoke-native", State: store.AgentStateSleeping},
			ParentID:        detParent.Agent.ID,
			WorkDir:         repoChild,
			EnvironmentKind: store.EnvKindLocalDir,
			IsolationLevel:  "I2",
			Guardrails:      limits,
		}, now)
		if err != nil {
			t.Fatal(err)
		}
		detSibling, err := ds.SpawnManagedAgent(fence, store.SpawnManagedAgentReq{
			Agent:           store.Agent{ID: "agt_loc_sibling", Name: "loc-sibling", Kind: "worker", Harness: "yoke-native", State: store.AgentStateSleeping},
			WorkDir:         repoSibling,
			EnvironmentKind: store.EnvKindLocalDir,
			IsolationLevel:  "I2",
		}, now)
		if err != nil {
			t.Fatal(err)
		}

		// Attach and persist all three local workspaces into Zone 1 private store.
		for _, a := range []store.Agent{detParent.Agent, detChild.Agent, detSibling.Agent} {
			if _, ok := o.ensureLocalWorkspaceAttached(ctx, fence, a); !ok {
				t.Fatalf("ensureLocalWorkspaceAttached(%s) failed", a.ID)
			}
		}
		// Mark parent awake to simulate an active local agent before retirement.
		o.mu.Lock()
		o.awake[detParent.Agent.ID] = awakeHandle{harness: "yoke-native", activeTaskID: "tsk_parent_active"}
		o.mu.Unlock()

		// 1. Failed retire (active child rejected) MUST NOT clean up parent or child stores.
		if _, err := o.RetireAgent(ctx, detParent.Agent.ID, store.RetireRejectIfActive); !errors.Is(err, store.ErrActiveChildren) {
			t.Fatalf("expected ErrActiveChildren, got %v", err)
		}
		if got := listEntriesForWS(t, privDir, detParent.Environment.WorkspaceID); len(got) != 2 {
			t.Fatalf("parent persisted store/manifest must survive failed retire, got %v", got)
		}
		if got := listEntriesForWS(t, privDir, detChild.Environment.WorkspaceID); len(got) != 2 {
			t.Fatalf("child persisted store/manifest must survive failed retire, got %v", got)
		}

		// 2. Cascade retire commits -> parent & child stores/manifests removed; worktrees & sibling preserved!
		if _, err := o.RetireAgent(ctx, detParent.Agent.ID, store.RetireCascade); err != nil {
			t.Fatalf("RetireAgent(cascade): %v", err)
		}
		if got := listEntriesForWS(t, privDir, detParent.Environment.WorkspaceID); len(got) != 0 {
			t.Fatalf("expected zero leftover files for retired parent ws %s, got %v", detParent.Environment.WorkspaceID, got)
		}
		if got := listEntriesForWS(t, privDir, detChild.Environment.WorkspaceID); len(got) != 0 {
			t.Fatalf("expected zero leftover files for retired child ws %s, got %v", detChild.Environment.WorkspaceID, got)
		}
		if _, err := os.Stat(filepath.Join(repoParent, "README.md")); err != nil {
			t.Fatalf("local parent git worktree must remain intact on disk: %v", err)
		}
		if _, err := os.Stat(filepath.Join(repoChild, "README.md")); err != nil {
			t.Fatalf("local child git worktree must remain intact on disk: %v", err)
		}
		if got := listEntriesForWS(t, privDir, detSibling.Environment.WorkspaceID); len(got) != 2 {
			t.Fatalf("sibling persisted store/manifest must remain untouched, got %v", got)
		}
		if _, err := ws.Snapshot(ctx, workspace.SnapshotReq{
			WorkspaceID: detSibling.Environment.WorkspaceID,
			Fence:       workspace.FromLeaderFence(fence),
		}); err != nil {
			t.Fatalf("sibling workspace must remain functional after peer retire: %v", err)
		}
	})

	t.Run("cold_restart_retire_cleans_persisted_store_without_rehydrate", func(t *testing.T) {
		tmp := t.TempDir()
		ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ds.Close() }()

		privDir := filepath.Join(tmp, "workspace-objects")
		repoRetire := initLocalCrashGitRepo(t)
		repoKeep := initLocalCrashGitRepo(t)

		// Daemon 1: spawn two local agents, attach workspaces, persist to disk, and shut down.
		lease1, err := ds.AcquireSessionLease(store.LeaderLeaseKey, "orch-d1", "orchestrator", time.Minute, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		fence1 := store.LeaderFence{LeaseKey: store.LeaderLeaseKey, HolderID: lease1.HolderID, FenceToken: lease1.FenceToken}
		now := time.Now().UTC()

		detRetire, err := ds.SpawnManagedAgent(fence1, store.SpawnManagedAgentReq{
			Agent:           store.Agent{ID: "agt_cold_retire", Name: "cold-retire", Kind: "worker", Harness: "yoke-native", State: store.AgentStateSleeping},
			WorkDir:         repoRetire,
			EnvironmentKind: store.EnvKindLocalDir,
			IsolationLevel:  "I2",
		}, now)
		if err != nil {
			t.Fatal(err)
		}
		detKeep, err := ds.SpawnManagedAgent(fence1, store.SpawnManagedAgentReq{
			Agent:           store.Agent{ID: "agt_cold_keep", Name: "cold-keep", Kind: "worker", Harness: "yoke-native", State: store.AgentStateSleeping},
			WorkDir:         repoKeep,
			EnvironmentKind: store.EnvKindLocalDir,
			IsolationLevel:  "I2",
		}, now)
		if err != nil {
			t.Fatal(err)
		}

		ws1 := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
			PrivateStoreDir: privDir,
			FenceValidator:  workspace.NewStoreFenceValidator(ds),
		})
		ws1.SetPersistSnapshots(true)
		for _, pair := range []struct {
			det  store.AgentDetail
			repo string
		}{{detRetire, repoRetire}, {detKeep, repoKeep}} {
			mh, merr := ws1.Materialize(ctx, workspace.MaterializeReq{
				WorkspaceID:    pair.det.Environment.WorkspaceID,
				EnvID:          pair.det.Environment.ID,
				RepoPath:       pair.repo,
				WorktreePath:   pair.repo,
				AttachExisting: true,
				Policy:         workspace.PathPolicy{RWPaths: []string{"**"}},
				Fence:          workspace.FromLeaderFence(fence1),
			})
			if merr != nil {
				t.Fatalf("Materialize(%s): %v", pair.det.Agent.ID, merr)
			}
			if uerr := ds.UpdateEnvironmentLastSnapshot(fence1, pair.det.Environment.ID, mh.BaseSnapshotID, now); uerr != nil {
				t.Fatal(uerr)
			}
		}
		if err := ws1.Close(ctx); err != nil {
			t.Fatalf("ws1.Close: %v", err)
		}
		_ = ds.ExpireStaleLeaderLease()

		// Confirm both persisted stores survived ws1.Close().
		if got := listEntriesForWS(t, privDir, detRetire.Environment.WorkspaceID); len(got) != 2 {
			t.Fatalf("expected persisted store+manifest for agt_cold_retire after Close, got %v", got)
		}
		if got := listEntriesForWS(t, privDir, detKeep.Environment.WorkspaceID); len(got) != 2 {
			t.Fatalf("expected persisted store+manifest for agt_cold_keep after Close, got %v", got)
		}

		// Daemon 2: fresh cold GitWorktreeStore (nothing loaded in memory); retire agt_cold_retire immediately.
		ws2 := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
			PrivateStoreDir: privDir,
			FenceValidator:  workspace.NewStoreFenceValidator(ds),
		})
		ws2.SetPersistSnapshots(true)
		defer func() { _ = ws2.Close(ctx) }()

		o2, err := New(Config{
			Store:          ds,
			Driver:         NewLocalPlacementDriver(ds, tmp, newControlFakeAdapter("yoke-native", true)),
			WorkspaceStore: ws2,
			Leader:         LeaderConfig{InstanceID: "orch-d2", LeaseTTL: time.Minute},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer o2.Stop()
		if ok, err := o2.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
			t.Fatalf("o2 TryAcquire: ok=%v err=%v", ok, err)
		}
		// Retire immediately on the fresh cold store with zero prior rehydration or turns.
		if _, err := o2.RetireAgent(ctx, detRetire.Agent.ID, store.RetireRejectIfActive); err != nil {
			t.Fatalf("RetireAgent(cold): %v", err)
		}
		if ws2.HasWorkspace(detRetire.Environment.WorkspaceID) {
			t.Fatalf("expected %s absent from workspace store after cold RetireAgent", detRetire.Environment.WorkspaceID)
		}

		if got := listEntriesForWS(t, privDir, detRetire.Environment.WorkspaceID); len(got) != 0 {
			t.Fatalf("expected zero leftover files for cold-retired ws %s, got %v", detRetire.Environment.WorkspaceID, got)
		}
		if _, err := os.Stat(filepath.Join(repoRetire, "README.md")); err != nil {
			t.Fatalf("attached local git worktree must remain intact after cold retire: %v", err)
		}
		if got := listEntriesForWS(t, privDir, detKeep.Environment.WorkspaceID); len(got) != 2 {
			t.Fatalf("sleeping sibling persisted store+manifest must remain untouched, got %v", got)
		}
		if err := ws2.RehydrateWorkspace(detKeep.Environment.WorkspaceID); err != nil {
			t.Fatalf("sibling RehydrateWorkspace failed after peer cold retire: %v", err)
		}
		// Idempotent repeat cleanup returns nil.
		if err := ws2.Cleanup(ctx, detRetire.Environment.WorkspaceID); err != nil {
			t.Fatalf("repeat Cleanup must be idempotent, got %v", err)
		}
	})

	t.Run("shared_workspace_preserved_until_last_agent_retires", func(t *testing.T) {
		tmp := t.TempDir()
		ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ds.Close() }()

		privDir := filepath.Join(tmp, "workspace-objects")
		ws := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
			PrivateStoreDir: privDir,
			FenceValidator:  workspace.NewStoreFenceValidator(ds),
		})
		ws.SetPersistSnapshots(true)
		defer func() { _ = ws.Close(ctx) }()

		o, err := New(Config{
			Store:          ds,
			Driver:         NewLocalPlacementDriver(ds, tmp, newControlFakeAdapter("yoke-native", true)),
			WorkspaceStore: ws,
			Leader:         LeaderConfig{InstanceID: "retire-shared-ws", LeaseTTL: time.Minute},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer o.Stop()
		if ok, err := o.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
			t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
		}
		fence, _ := o.Leader().Fence()
		now := time.Now().UTC()

		sharedRepo := initLocalCrashGitRepo(t)
		wsRec, _, err := ds.EnsureWorktreeWorkspace(sharedRepo, "shared-wt", "main", now)
		if err != nil {
			t.Fatal(err)
		}

		detA, err := ds.SpawnManagedAgent(fence, store.SpawnManagedAgentReq{
			Agent:           store.Agent{ID: "agt_shared_a", Name: "shared-a", Kind: "worker", Harness: "yoke-native", State: store.AgentStateSleeping},
			WorkspaceID:     wsRec.ID,
			WorkDir:         sharedRepo,
			EnvironmentKind: store.EnvKindLocalDir,
			IsolationLevel:  "I2",
		}, now)
		if err != nil {
			t.Fatal(err)
		}
		detB, err := ds.SpawnManagedAgent(fence, store.SpawnManagedAgentReq{
			Agent:           store.Agent{ID: "agt_shared_b", Name: "shared-b", Kind: "worker", Harness: "yoke-native", State: store.AgentStateSleeping},
			WorkspaceID:     wsRec.ID,
			WorkDir:         sharedRepo,
			EnvironmentKind: store.EnvKindLocalDir,
			IsolationLevel:  "I2",
		}, now)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := o.ensureLocalWorkspaceAttached(ctx, fence, detA.Agent); !ok {
			t.Fatalf("ensureLocalWorkspaceAttached(shared) failed")
		}
		if got := listEntriesForWS(t, privDir, wsRec.ID); len(got) != 2 {
			t.Fatalf("expected persisted store+manifest for shared ws %s, got %v", wsRec.ID, got)
		}

		// Retiring only agent A MUST preserve the shared private store + manifest for agent B.
		if _, err := o.RetireAgent(ctx, detA.Agent.ID, store.RetireRejectIfActive); err != nil {
			t.Fatalf("RetireAgent(A): %v", err)
		}
		if got := listEntriesForWS(t, privDir, wsRec.ID); len(got) != 2 {
			t.Fatalf("shared workspace store must stay intact while sibling B is non-retired, got %v", got)
		}

		// Retiring agent B (the last non-retired agent on wsRec.ID) MUST clean up the store + manifest!
		if _, err := o.RetireAgent(ctx, detB.Agent.ID, store.RetireRejectIfActive); err != nil {
			t.Fatalf("RetireAgent(B): %v", err)
		}
		if got := listEntriesForWS(t, privDir, wsRec.ID); len(got) != 0 {
			t.Fatalf("expected shared workspace store removed after last agent retired, got %v", got)
		}
		if _, err := os.Stat(filepath.Join(sharedRepo, "README.md")); err != nil {
			t.Fatalf("shared local git worktree must remain intact on disk: %v", err)
		}
	})

	t.Run("toctou_concurrent_spawn_attach_snapshot_survives_retire_cleanup", func(t *testing.T) {
		tmp := t.TempDir()
		ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ds.Close() }()

		privDir := filepath.Join(tmp, "workspace-objects")
		ws := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
			PrivateStoreDir: privDir,
			FenceValidator:  workspace.NewStoreFenceValidator(ds),
		})
		ws.SetPersistSnapshots(true)
		defer func() { _ = ws.Close(ctx) }()

		o, err := New(Config{
			Store:          ds,
			Driver:         NewLocalPlacementDriver(ds, tmp, newControlFakeAdapter("yoke-native", true)),
			WorkspaceStore: ws,
			Leader:         LeaderConfig{InstanceID: "retire-toctou", LeaseTTL: time.Minute},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer o.Stop()
		if ok, err := o.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
			t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
		}
		fence, _ := o.Leader().Fence()
		now := time.Now().UTC()

		sharedRepo := initLocalCrashGitRepo(t)
		wsRec, _, err := ds.EnsureWorktreeWorkspace(sharedRepo, "toctou-wt", "main", now)
		if err != nil {
			t.Fatal(err)
		}

		// Spawn and attach agent A on the shared worktree workspace.
		detA, err := ds.SpawnManagedAgent(fence, store.SpawnManagedAgentReq{
			Agent:           store.Agent{ID: "agt_toctou_a", Name: "toctou-a", Kind: "worker", Harness: "yoke-native", State: store.AgentStateSleeping},
			WorkspaceID:     wsRec.ID,
			WorkDir:         sharedRepo,
			EnvironmentKind: store.EnvKindLocalDir,
			IsolationLevel:  "I2",
		}, now)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := o.ensureLocalWorkspaceAttached(ctx, fence, detA.Agent); !ok {
			t.Fatalf("ensureLocalWorkspaceAttached(A) failed")
		}

		var (
			detB   store.AgentDetail
			bSnap  workspace.Snapshot
			bErr   error
			bDone  = make(chan struct{})
			hooked atomic.Bool
		)
		// Deterministically interleave right AFTER A's workspaceHasNonRetiredAgent check returns
		// false and BEFORE A's WorkspaceStore.Cleanup runs: spawn B into the same workspace and
		// attempt B's attach+snapshot concurrently. With localWorkspaceLock(wsID), B MUST block
		// until A finishes Cleanup, then materialize a fresh store and snapshot cleanly.
		o.testAfterWorkspaceHasNonRetiredCheckHook = func(gotWSID string) {
			if gotWSID != wsRec.ID || !hooked.CompareAndSwap(false, true) {
				return
			}
			var serr error
			detB, serr = ds.SpawnManagedAgent(fence, store.SpawnManagedAgentReq{
				Agent:           store.Agent{ID: "agt_toctou_b", Name: "toctou-b", Kind: "worker", Harness: "yoke-native", State: store.AgentStateSleeping},
				WorkspaceID:     wsRec.ID,
				WorkDir:         sharedRepo,
				EnvironmentKind: store.EnvKindLocalDir,
				IsolationLevel:  "I2",
			}, time.Now().UTC())
			if serr != nil {
				bErr = serr
				close(bDone)
				return
			}
			if werr := os.WriteFile(filepath.Join(sharedRepo, "b-work.txt"), []byte("agent B edit\n"), 0o644); werr != nil {
				bErr = werr
				close(bDone)
				return
			}
			go func() {
				defer close(bDone)
				bSnap, _, bErr = o.snapshotLocalTurnBoundary(ctx, fence, detB.Agent)
			}()
			// B's snapshotLocalTurnBoundary MUST stay serialized behind A's localWorkspaceLock
			// rather than mounting/snapshotting into A's about-to-be-deleted store!
			select {
			case <-bDone:
				bErr = fmt.Errorf("TOCTOU BUG: agent B finished attach/snapshot before agent A released localWorkspaceLock")
			case <-time.After(60 * time.Millisecond):
			}
		}

		if _, err := o.RetireAgent(ctx, detA.Agent.ID, store.RetireRejectIfActive); err != nil {
			t.Fatalf("RetireAgent(A): %v", err)
		}
		if !hooked.Load() {
			t.Fatalf("expected testAfterWorkspaceHasNonRetiredCheckHook to fire for %s", wsRec.ID)
		}
		<-bDone
		if bErr != nil {
			t.Fatalf("agent B snapshotLocalTurnBoundary failed: %v", bErr)
		}
		if strings.TrimSpace(bSnap.SnapshotID) == "" {
			t.Fatalf("expected non-empty snapshot ID for agent B")
		}
		if err := ws.VerifySnapshot(ctx, wsRec.ID, bSnap.SnapshotID); err != nil {
			t.Fatalf("BUG: agent B's snapshot %s did not survive agent A's retire cleanup: %v", bSnap.SnapshotID, err)
		}
		if got := listEntriesForWS(t, privDir, wsRec.ID); len(got) != 2 {
			t.Fatalf("expected agent B's persisted store+manifest intact on disk, got %v", got)
		}
		diffRep, err := o.DiffAgentWorkspace(ctx, detB.Agent.ID)
		if err != nil || diffRep.Blocked {
			t.Fatalf("expected DiffAgentWorkspace(B) to succeed cleanly, got rep=%+v err=%v", diffRep, err)
		}
	})
}

func waitUntil(t *testing.T, timeout time.Duration, cond func() bool, desc string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out after %v waiting for %s", timeout, desc)
}

var _ = fmt.Sprintf
