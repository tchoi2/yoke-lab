package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/api"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/sessionmanager"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/viewprofile"
)

func newViewTestServer(t *testing.T) (*httptest.Server, *api.Client, *sessionmanager.Manager, *store.DaemonStore) {
	t.Helper()
	tmp := t.TempDir()
	t.Setenv("YOKE_HOME", tmp)

	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	mgr, err := sessionmanager.New(cfg, ds, cliNoopProv{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mgr.Close)

	srv := api.NewServer(mgr, "")
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	return ts, api.NewRemoteClient(ts.URL, ""), mgr, ds
}

func TestViewCLILSInspectAndOpenDryRun(t *testing.T) {
	ts, cli, mgr, ds := newViewTestServer(t)
	ctx := context.Background()
	workDir := t.TempDir()
	viewsDir := t.TempDir()

	if _, err := mgr.CreateSession(sessionmanager.CreateSessionReq{
		ID:    "lead-cli",
		Title: "Lead CLI",
		Kind:  store.KindStandard,
		Cwd:   workDir,
	}, false); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.CreateSession(sessionmanager.CreateSessionReq{
		ID:              "child-cli",
		Title:           "Child CLI",
		Kind:            store.KindWorker,
		ParentSessionID: "lead-cli",
		Cwd:             workDir,
	}, false); err != nil {
		t.Fatal(err)
	}
	if err := cli.AddAgentTag(ctx, "lead-cli", "team/views", "Views tag"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Format(time.RFC3339)
	if err := ds.UpsertTask(store.Task{
		ID:        "tsk-cli-1",
		AgentID:   "lead-cli",
		SessionID: "lead-cli",
		Prompt:    "check view CLI output",
		Status:    store.TaskStatusRunning,
		CreatedAt: now,
		UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	cfg := config.Default()
	cfg.ViewProfilesDir = viewsDir
	cfg.Server = ts.URL

	// 1. `yoke view ls` table and JSON.
	var lsBuf bytes.Buffer
	if err := runViewCommand(ctx, cfg, []string{"ls"}, &lsBuf, cli, "/bin/yoke"); err != nil {
		t.Fatalf("view ls: %v", err)
	}
	for _, name := range []string{"infra", "supervisor", "ui", "builtin"} {
		if !strings.Contains(lsBuf.String(), name) {
			t.Fatalf("view ls missing %q:\n%s", name, lsBuf.String())
		}
	}

	var jsonLS bytes.Buffer
	if err := runViewCommand(ctx, cfg, []string{"profiles", "--format", "json"}, &jsonLS, cli, "/bin/yoke"); err != nil {
		t.Fatalf("view profiles --format json: %v", err)
	}
	var items []viewProfileListItem
	if err := json.Unmarshal(jsonLS.Bytes(), &items); err != nil || len(items) != 3 {
		t.Fatalf("unexpected profiles JSON: len=%d err=%v out=%s", len(items), err, jsonLS.String())
	}

	// 2. `yoke view inspect supervisor` YAML and JSON.
	var inspYAML bytes.Buffer
	if err := runViewCommand(ctx, cfg, []string{"inspect", "supervisor"}, &inspYAML, cli, "/bin/yoke"); err != nil {
		t.Fatalf("view inspect supervisor: %v", err)
	}
	if !strings.Contains(inspYAML.String(), "kind: ViewProfile") || !strings.Contains(inspYAML.String(), "agents.tree") {
		t.Fatalf("unexpected inspect YAML:\n%s", inspYAML.String())
	}

	var inspJSON bytes.Buffer
	if err := runViewCommand(ctx, cfg, []string{"inspect", "supervisor", "--format", "json"}, &inspJSON, cli, "/bin/yoke"); err != nil {
		t.Fatalf("view inspect --format json: %v", err)
	}
	var indexed viewprofile.IndexedProfile
	if err := json.Unmarshal(inspJSON.Bytes(), &indexed); err != nil || indexed.Name != "supervisor" || len(indexed.Profile.Panes) != 5 {
		t.Fatalf("unexpected inspect JSON: %+v err=%v", indexed, err)
	}

	// 3. `yoke view open supervisor agent:lead-cli --dry-run --format json`.
	var dryJSON bytes.Buffer
	if err := runViewCommand(ctx, cfg, []string{"open", "supervisor", "agent:lead-cli", "--dry-run", "--format", "json", "--session", "demo-sup"}, &dryJSON, cli, "/bin/yoke"); err != nil {
		t.Fatalf("view open --dry-run: %v", err)
	}
	var plan viewprofile.RenderPlan
	if err := json.Unmarshal(dryJSON.Bytes(), &plan); err != nil {
		t.Fatalf("unmarshal dry-run plan: %v\n%s", err, dryJSON.String())
	}
	if plan.SessionName != "demo-sup" || plan.Target.AgentID != "lead-cli" || plan.Target.WorkDir != workDir || len(plan.ActivePanes()) != 5 {
		t.Fatalf("unexpected render plan: %+v", plan)
	}

	// 4. `yoke view open ui --agent none --dry-run`.
	var agentlessBuf bytes.Buffer
	if err := runViewCommand(ctx, cfg, []string{"open", "ui", "--agent", "none", "--dry-run"}, &agentlessBuf, cli, "/bin/yoke"); err != nil {
		t.Fatalf("view open --agent none --dry-run: %v", err)
	}
	if !strings.Contains(agentlessBuf.String(), "agentless=true") || !strings.Contains(agentlessBuf.String(), "[SKIPPED:") {
		t.Fatalf("unexpected agentless dry-run output:\n%s", agentlessBuf.String())
	}

	// 5. `yoke view read` across all 8 read-only C5 views.
	readCases := []struct {
		args []string
		want string
	}{
		{[]string{"read", "agents.inspect", "--agent", "lead-cli", "--once"}, "Agent:   lead-cli"},
		{[]string{"read", "agents.tree", "--agent", "lead-cli", "--once"}, "child-cli"},
		{[]string{"read", "agents.list", "--tag", "team/views", "--once"}, "lead-cli"},
		{[]string{"read", "sessions.inspect", "--session", "lead-cli", "--once"}, "Session: lead-cli"},
		{[]string{"read", "sessions.events", "--session", "lead-cli", "--once"}, "sessions.events"},
		{[]string{"read", "tasks.list", "--agent", "lead-cli", "--once"}, "tsk-cli-1"},
		{[]string{"read", "status", "--once"}, "Active sessions:"},
		{[]string{"read", "resolve", "--ref", "agent:lead-cli", "--once"}, "Canonical: agent:lead-cli"},
	}
	for _, rc := range readCases {
		var buf bytes.Buffer
		if err := runViewCommand(ctx, cfg, rc.args, &buf, cli, "/bin/yoke"); err != nil {
			t.Fatalf("view %v failed: %v", rc.args, err)
		}
		if !strings.Contains(buf.String(), rc.want) {
			t.Fatalf("view %v output missing %q:\n%s", rc.args, rc.want, buf.String())
		}
	}

	// 6. Reject forbidden read views and forbidden shell-exec commands fail-closed.
	if err := runViewCommand(ctx, cfg, []string{"read", "approvals.resolve", "--once"}, &lsBuf, cli, "/bin/yoke"); err == nil {
		t.Fatal("expected error for forbidden view read approvals.resolve")
	}
	if err := runViewShellExec([]string{"--", "yoke", "approvals", "resolve", "abc", "--decision", "allow"}); err == nil {
		t.Fatal("expected error for forbidden shell-exec approval command")
	}

	// 7. Invalid user YAML override fails closed in CLI.
	if err := os.WriteFile(filepath.Join(viewsDir, "bad.yaml"), []byte("metadata:\n  name: bad\npanes:\n  - id: x\n    kind: shell\n    env:\n      YOKE_AUTH_TOKEN: secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runViewCommand(ctx, cfg, []string{"ls"}, &lsBuf, cli, "/bin/yoke"); err == nil {
		t.Fatal("expected error when override dir contains profile with secret env")
	}
}

func TestStatusAndInspectSurfaceRemoteLastError(t *testing.T) {
	var statusBuf bytes.Buffer
	writeStatusText(&statusBuf, sessionmanager.ManagerStatus{
		RemoteEnvironmentErrors: []sessionmanager.RemoteEnvironmentError{
			{
				AgentID:    "agt_err_1",
				AgentState: "sleeping",
				EnvID:      "env_err_1",
				EnvState:   "error",
				DriverName: "remote-cloud",
				LastError:  "invalid git ref: refs/heads/missing",
			},
		},
	})
	out := statusBuf.String()
	if !strings.Contains(out, "Remote environment errors (1):") ||
		!strings.Contains(out, "agt_err_1") ||
		!strings.Contains(out, "state=error") ||
		!strings.Contains(out, "invalid git ref: refs/heads/missing") {
		t.Fatalf("status output did not surface remote last_error:\n%s", out)
	}

	var inspectBuf bytes.Buffer
	writeAgentInspect(&inspectBuf, store.AgentDetail{
		Agent: store.Agent{
			ID:          "agt_err_1",
			Name:        "worker-1",
			Kind:        "worker",
			Harness:     "yoke-native",
			State:       store.AgentStateSleeping,
			Blocked:     true,
			BlockedKind: "launch_failed",
		},
		Environment: &store.Environment{
			ID:         "env_err_1",
			Kind:       store.EnvKindRemoteSandbox,
			DriverName: "remote-cloud",
			State:      "error",
			LastError:  "invalid git ref: refs/heads/missing",
		},
	})
	insp := inspectBuf.String()
	if !strings.Contains(insp, "state=error [ERROR]") ||
		!strings.Contains(insp, "Last error:    invalid git ref: refs/heads/missing") ||
		!strings.Contains(insp, "Blocked: launch_failed") {
		t.Fatalf("inspect output did not surface error state and last_error:\n%s", insp)
	}
}
