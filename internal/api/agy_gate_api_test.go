package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter/agy"
	"github.com/tchoi2/yoke/internal/agentproc"
	"github.com/tchoi2/yoke/internal/authz"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/sessionmanager"
	"github.com/tchoi2/yoke/internal/spec"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
)

func TestAPIHostDiffLabelsAndPromoteAllowHarnessConfig(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	t.Setenv("YOKE_HOME", tmp)

	repo := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-q")
	_ = os.WriteFile(filepath.Join(repo, "README.md"), []byte("init\n"), 0o644)
	runGit("add", "README.md")
	runGit("commit", "-q", "-m", "initial")

	stub := filepath.Join(tmp, "stub-agy.sh")
	script := `#!/bin/sh
if [ "$1" = "--version" ]; then echo "1.5.31"; exit 0; fi
read -r LINE
printf 'ok\n' > proof.txt
mkdir -p .agents
printf '{"h":{}}\n' > .agents/hooks.json
printf '{"event":"init","conversation_id":"conv-api-1","init":{"model":"gemini-2.5-pro"}}\n'
printf '{"event":"step_update","step_update":{"conversation_id":"conv-api-1","step_index":1,"state":"DONE","step_type":"agent_response","text_delta":"done","usage":{"input_tokens":50,"output_tokens":10,"total_tokens":60}}}\n'
printf '{"event":"result","result":{"conversation_id":"conv-api-1","status":"SUCCESS","response":"done"}}\n'
`
	if err := os.WriteFile(stub, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	mgr, err := sessionmanager.New(cfg, ds, noopProv{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mgr.Close)

	agyAdp, err := agy.New(agy.Config{
		Binary:      stub,
		Store:       ds,
		HomeRootDir: filepath.Join(tmp, "agy-homes"),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = agyAdp.Close() })

	wsStore := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		RootDir:         filepath.Join(tmp, "wt"),
		PrivateStoreDir: filepath.Join(tmp, "priv"),
		FenceValidator:  workspace.NewStoreFenceValidator(ds),
	})
	t.Cleanup(func() { _ = wsStore.Close(context.Background()) })

	specsDir := filepath.Join(tmp, "specs")
	_ = os.MkdirAll(specsDir, 0o755)
	_ = os.WriteFile(filepath.Join(specsDir, "agy-api.toml"), []byte(`api_version = "fabric.yoke/v1"
kind = "AgentSpec"
[metadata]
name = "agy-api"
[execution]
harnesses = ["agy"]
default_model = "gemini-2.5-pro"
min_isolation = "I1"
`), 0o644)
	specIdx, err := spec.NewIndex(specsDir)
	if err != nil {
		t.Fatal(err)
	}

	drv := orchestrator.NewLocalPlacementDriver(ds, repo, agyAdp)
	orch, err := orchestrator.New(orchestrator.Config{
		Store:          ds,
		Driver:         drv,
		WorkspaceStore: wsStore,
		SpecIndex:      specIdx,
		TickInterval:   20 * time.Millisecond,
		Leader: orchestrator.LeaderConfig{
			InstanceID:    "leader-api-agy",
			LeaseTTL:      10 * time.Second,
			RenewInterval: 2 * time.Second,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	orchCtx, orchCancel := context.WithCancel(ctx)
	orch.Start(orchCtx)
	t.Cleanup(func() {
		orchCancel()
		orch.Stop()
	})

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if orch.IsLeader() {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	srv := NewServer(mgr, "")
	srv.SetOrchestrator(orch)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	cli := NewRemoteClient(ts.URL, "")

	spawned, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		Name:    "agy-api-agent",
		SpecRef: "agy-api",
		Harness: agy.HarnessID,
		WorkDir: repo,
		Prompt:  "plant",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	aid := spawned.Detail.Agent.ID

	deadline = time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		det, gerr := cli.GetAgent(ctx, aid)
		if gerr == nil && len(det.Tasks) >= 1 && det.Tasks[0].Status == store.TaskStatusCompleted {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	// GET /v1/agents/{id}/diff must label .agents/hooks.json
	diffRep, err := cli.DiffAgentWorkspace(ctx, aid)
	if err != nil {
		t.Fatalf("DiffAgentWorkspace: %v", err)
	}
	foundLabel := false
	for _, ch := range diffRep.Changes {
		if ch.Path == ".agents/hooks.json" && workspace.HasExecutableHarnessConfigLabel(ch) {
			foundLabel = true
		}
	}
	if !foundLabel {
		t.Fatalf("expected .agents/hooks.json labeled executable-harness-config, got %+v", diffRep.Changes)
	}

	// POST /v1/agents/{id}/promote without AllowHarnessConfig MUST be rejected (409).
	_, promErr := cli.PromoteAgentWorkspace(ctx, aid, PromoteAgentRequest{
		TargetRef: "yoke/api-refused",
	})
	if promErr == nil || !strings.Contains(promErr.Error(), "executable-harness-config") && !strings.Contains(promErr.Error(), "allow-harness-config") {
		t.Fatalf("expected promotion rejection naming harness config, got %v", promErr)
	}

	// POST /v1/agents/{id}/promote WITH AllowHarnessConfig=true MUST succeed!
	res, err := cli.PromoteAgentWorkspace(ctx, aid, PromoteAgentRequest{
		TargetRef:          "yoke/api-allowed",
		AllowHarnessConfig: true,
	})
	if err != nil || res.CommitOID == "" {
		t.Fatalf("expected promote with AllowHarnessConfig=true to succeed, got res=%+v err=%v", res, err)
	}
}

func TestAPIWakeFreshForbiddenForAgentPrincipalsAllowedForHumanAndSystem(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	t.Setenv("YOKE_HOME", tmp)

	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	mgr, err := sessionmanager.New(cfg, ds, noopProv{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mgr.Close)

	now := time.Now().UTC()
	owner := authz.DaemonOwner()
	for _, id := range []string{"agt-fresh-self", "agt-fresh-sibling"} {
		if _, err := ds.RegisterExternalAgent(store.RegisterExternalAgentReq{
			ID:             id,
			Name:           id,
			Harness:        agy.HarnessID,
			OwnerPrincipal: owner,
			Visibility:     "private",
		}, now); err != nil {
			t.Fatalf("RegisterExternalAgent(%s): %v", id, err)
		}
	}

	orch, err := orchestrator.New(orchestrator.Config{
		Store:  ds,
		Driver: orchestrator.NewLocalPlacementDriver(ds, tmp),
	})
	if err != nil {
		t.Fatal(err)
	}

	srv := NewServer(mgr, "test-bearer-token")
	srv.SetOrchestrator(orch)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	agentTok := "tok-agt-fresh-self-" + t.Name()
	agentproc.RegisterToken(agentTok, "agt-fresh-self")
	t.Cleanup(func() { agentproc.UnregisterToken(agentTok) })

	doPost := func(path string, body map[string]any, agentToken string) int {
		t.Helper()
		b, _ := json.Marshal(body)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+path, bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer test-bearer-token")
		if agentToken != "" {
			req.Header.Set("X-Yoke-Agent-Token", agentToken)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	// Agent principal calling wake --mode fresh on self OR sibling MUST get 403 Forbidden.
	for _, target := range []string{"agt-fresh-self", "agt-fresh-sibling"} {
		if code := doPost("/v1/agents/"+target+"/wake", map[string]any{"wake_mode": "fresh", "body": "wipe"}, agentTok); code != http.StatusForbidden {
			t.Fatalf("agent principal POST /v1/agents/%s/wake mode=fresh: got %d, want 403", target, code)
		}
		if code := doPost("/v1/agents/"+target+"/rollover", map[string]any{"mode": "fresh"}, agentTok); code != http.StatusForbidden {
			t.Fatalf("agent principal POST /v1/agents/%s/rollover mode=fresh: got %d, want 403", target, code)
		}
	}

	// Owner human principal calling wake --mode fresh MUST succeed (202 Accepted).
	if code := doPost("/v1/agents/agt-fresh-self/wake", map[string]any{"wake_mode": "fresh", "body": "recover"}, ""); code != http.StatusAccepted {
		t.Fatalf("human owner POST /v1/agents/agt-fresh-self/wake mode=fresh: got %d, want 202", code)
	}

	// System principal calling Orchestrator.Wake(fresh) directly MUST succeed, while
	// agent principal in context MUST be rejected with authz.ErrForbidden.
	sysCtx := authz.WithPrincipal(ctx, authz.System())
	if _, err := orch.Wake(sysCtx, orchestrator.WakeRequest{AgentID: "agt-fresh-sibling", WakeMode: "fresh", Body: "sys-recover"}); err != nil {
		t.Fatalf("system principal Wake(fresh) failed: %v", err)
	}
	agtCtx := authz.WithPrincipal(ctx, authz.Agent("agt-fresh-self", owner, "test"))
	if _, err := orch.Wake(agtCtx, orchestrator.WakeRequest{AgentID: "agt-fresh-sibling", WakeMode: "fresh", Body: "agt-wipe"}); err == nil || !strings.Contains(err.Error(), authz.ErrForbidden.Error()) {
		t.Fatalf("expected agent principal Wake(fresh) rejected with ErrForbidden, got %v", err)
	}
}
