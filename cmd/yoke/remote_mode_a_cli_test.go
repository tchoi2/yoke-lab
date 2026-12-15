package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tchoi2/yoke/internal/api"
	"github.com/tchoi2/yoke/internal/sessionmanager"
	"github.com/tchoi2/yoke/internal/spec"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
)

func captureStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	os.Stdout = w
	outCh := make(chan string, 1)
	go func() {
		var buf bytes.Buffer
		_, _ = io.Copy(&buf, r)
		outCh <- buf.String()
	}()
	runErr := fn()
	_ = w.Close()
	os.Stdout = orig
	out := <-outCh
	_ = r.Close()
	return out, runErr
}

func TestCmdAgentsSpawnDiffPromoteInspectAndStatus(t *testing.T) {
	var gotSpawn api.CreateAgentRequest
	var gotPromote api.PromoteAgentRequest
	blockPromote := false

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/agents":
			_ = json.NewDecoder(r.Body).Decode(&gotSpawn)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(api.SpawnManagedAgentResponse{
				AgentDetail: store.AgentDetail{
					Agent: store.Agent{
						ID:      "agt_remote_cli",
						Name:    gotSpawn.Name,
						Harness: "yoke-native",
						Origin:  store.AgentOriginManaged,
						State:   store.AgentStateSleeping,
					},
					Mount: &store.WorkspaceMount{
						WorkspaceID:    "ws_agt_remote_cli",
						EnvironmentID:  "env_1",
						IsolationLevel: "I3",
						AccessMode:     "rw",
					},
					Environment: &store.Environment{
						ID:            "env_1",
						WorkspaceID:   "ws_agt_remote_cli",
						Kind:          store.EnvKindRemoteSandbox,
						DriverName:    gotSpawn.Driver,
						EgressProfile: gotSpawn.EgressProfile,
						RepoRef:       gotSpawn.RepoRef,
						State:         "sleeping",
					},
				},
				SpecPin: "spec:worker@abc123",
				CompiledPolicy: spec.CompiledPolicy{
					Warnings: []string{"allow_unenforced_denied_paths=true opt-in active"},
				},
				FoundingTaskID: "tsk_1",
			})

		case r.Method == http.MethodGet && r.URL.Path == "/v1/agents/agt_remote_cli/diff":
			_ = json.NewEncoder(w).Encode(workspace.DiffReport{
				WorkspaceID:         "ws_agt_remote_cli",
				BaseSnapshotID:      "snap_base",
				CandidateSnapshotID: "snap_cand",
				Changes: []workspace.FileChange{
					{Action: "add", Path: "new.go"},
					{Action: "modify", Path: "README.md"},
					{Action: "delete", Path: "old.txt"},
					{Action: "rename", OldPath: "a.go", Path: "b.go"},
				},
				Blocked: true,
				Violations: []workspace.Violation{
					{Path: "secrets/key.pem", Policy: "denied_paths", Action: "add", Detail: "matches denied_paths"},
				},
			})

		case r.Method == http.MethodPost && r.URL.Path == "/v1/agents/agt_remote_cli/promote":
			_ = json.NewDecoder(r.Body).Decode(&gotPromote)
			if blockPromote {
				w.WriteHeader(http.StatusConflict)
				_ = json.NewEncoder(w).Encode(api.PromoteErrorResponse{
					Error:   "workspace promotion rejected by diff-gate: 1 violation(s)",
					Code:    "promotion_rejected",
					Blocked: true,
					Violations: []workspace.Violation{
						{Path: "secrets/key.pem", Policy: "denied_paths", Action: "add", Detail: "denied_paths match"},
					},
				})
				return
			}
			bundleOut := ""
			if gotPromote.Format == workspace.ExportFormatBundle {
				if gotPromote.BundlePath != "" {
					bundleOut = "/var/lib/yoke/exports/" + gotPromote.BundlePath
				} else {
					bundleOut = "/var/lib/yoke/exports/agt_remote_cli-auto.bundle"
				}
			}
			_ = json.NewEncoder(w).Encode(workspace.ExportResult{
				WorkspaceID:         "ws_agt_remote_cli",
				BaseSnapshotID:      "snap_base",
				CandidateSnapshotID: "snap_cand",
				CommitOID:           "deadbeef1234",
				TargetRef:           "refs/heads/" + gotPromote.TargetRef,
				Format:              gotPromote.Format,
				BundlePath:          bundleOut,
				Diff: workspace.DiffReport{
					Changes: []workspace.FileChange{{Action: "add", Path: "new.go"}},
				},
			})

		case r.Method == http.MethodGet && r.URL.Path == "/v1/agents/agt_remote_cli":
			_ = json.NewEncoder(w).Encode(store.AgentDetail{
				Agent: store.Agent{
					ID:          "agt_remote_cli",
					Name:        "Remote CLI",
					Kind:        "worker",
					Harness:     "yoke-native",
					Origin:      store.AgentOriginManaged,
					StateSource: store.StateSourceSupervised,
					State:       store.AgentStateIdleWarm,
					Blocked:     true,
					BlockedKind: "snapshot_failed",
				},
				Mount: &store.WorkspaceMount{
					WorkspaceID:    "ws_agt_remote_cli",
					EnvironmentID:  "env_1",
					IsolationLevel: "I3",
					AccessMode:     "rw",
				},
				Environment: &store.Environment{
					ID:             "env_1",
					WorkspaceID:    "ws_agt_remote_cli",
					Kind:           store.EnvKindRemoteSandbox,
					DriverName:     "remote-gvisor",
					SandboxID:      "sb_42",
					RemoteRef:      "ref_42",
					EgressProfile:  "restricted",
					RepoRef:        "main",
					LastSnapshotID: "snap_99",
					State:          "degraded",
					LastError:      "snapshot timeout",
				},
				WorkLost:        true,
				WorkLostSummary: "terminate_snapshot_failed (sandbox=sb_41): rpc timeout",
			})

		case r.Method == http.MethodGet && r.URL.Path == "/v1/agents/agt_reap_cli":
			_ = json.NewEncoder(w).Encode(store.AgentDetail{
				Agent: store.Agent{
					ID:      "agt_reap_cli",
					Name:    "Retired Pending",
					Kind:    "worker",
					Harness: "yoke-native",
					Origin:  store.AgentOriginManaged,
					State:   store.AgentStateRetired,
				},
				Environment: &store.Environment{
					ID:         "env_reap",
					Kind:       store.EnvKindRemoteSandbox,
					DriverName: "remote-gvisor",
					SandboxID:  "sb_stuck",
					RemoteRef:  "ref_stuck",
					State:      "reap_pending",
					LastError:  "destroy rpc failed",
				},
			})

		case r.Method == http.MethodGet && r.URL.Path == "/v1/status":
			_ = json.NewEncoder(w).Encode(sessionmanager.ManagerStatus{
				ActiveSessions: 2,
				ModelLimit:     8,
				APIModelShare:  5,
				ToolLimit:      16,
				SandboxDrivers: []sessionmanager.SandboxDriverStatus{
					{Name: "drv-a", State: "unconnected", MinIsolation: "I3"},
					{Name: "drv-b", State: "ok", MinIsolation: "I3", MaxIsolation: "I4"},
					{Name: "drv-c", State: "error", MinIsolation: "I3", Error: "handshake failed"},
				},
				ReapPendingEnvironments: []sessionmanager.ReapPendingEnvironment{
					{
						AgentID:    "agt_reap_cli",
						AgentState: "retired",
						EnvID:      "env_reap",
						DriverName: "remote-gvisor",
						SandboxID:  "sb_stuck",
						RemoteRef:  "ref_stuck",
						LastError:  "destroy rpc failed",
					},
				},
				WorkLostCount: 1,
				WorkLostNotices: []store.WorkLostNotice{
					{
						AgentID:   "agt_remote_cli",
						Kind:      "terminate_snapshot_failed",
						SandboxID: "sb_41",
						Error:     "rpc timeout",
						CreatedAt: "2026-12-12T23:00:00Z",
					},
				},
			})

		default:
			http.Error(w, "unexpected "+r.Method+" "+r.URL.Path, http.StatusNotFound)
		}
	}))
	defer ts.Close()

	tmp := t.TempDir()
	workDir := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", tmp)
	t.Setenv("YOKE_HOME", tmp)
	t.Setenv("YOKE_SERVER", ts.URL)
	t.Setenv("YOKE_AUTH_TOKEN", "test-cli-token")

	// 1. yoke agents spawn (human-readable + --json)
	out, err := captureStdout(t, func() error {
		return run([]string{
			"agents", "spawn",
			"--spec", "worker",
			"--name", "Remote CLI",
			"--work-dir", workDir,
			"--prompt", "do work",
			"--harness", "yoke-native",
			"--isolation", "I3",
			"--driver", "remote-gvisor",
			"--egress-profile", "restricted",
			"--repo-ref", "main",
			"--parent", "lead-1",
		})
	})
	if err != nil {
		t.Fatalf("agents spawn failed: %v", err)
	}
	if !gotSpawn.Managed || gotSpawn.SpecRef != "worker" || gotSpawn.Driver != "remote-gvisor" ||
		gotSpawn.EgressProfile != "restricted" || gotSpawn.RepoRef != "main" ||
		gotSpawn.IsolationLevel != "I3" || gotSpawn.WorkDir != workDir || gotSpawn.ParentID != "lead-1" {
		t.Fatalf("unexpected spawn request: %+v", gotSpawn)
	}
	for _, want := range []string{"agt_remote_cli", "driver=remote-gvisor", "isolation=I3", "Warning:", "allow_unenforced_denied_paths=true"} {
		if !strings.Contains(out, want) {
			t.Fatalf("spawn output missing %q:\n%s", want, out)
		}
	}

	jsonOut, err := captureStdout(t, func() error {
		return run([]string{"agents", "spawn", "--spec", "worker", "--work-dir", workDir, "--driver", "remote-gvisor", "--json"})
	})
	if err != nil {
		t.Fatalf("agents spawn --json failed: %v", err)
	}
	var parsedSpawn api.SpawnManagedAgentResponse
	if err := json.Unmarshal([]byte(jsonOut), &parsedSpawn); err != nil || parsedSpawn.Agent.ID != "agt_remote_cli" {
		t.Fatalf("invalid spawn --json output: err=%v out=%s", err, jsonOut)
	}

	// 2. yoke agents diff (human-readable + --json)
	diffOut, err := captureStdout(t, func() error {
		return run([]string{"agents", "diff", "agt_remote_cli"})
	})
	if err != nil {
		t.Fatalf("agents diff failed: %v", err)
	}
	for _, want := range []string{"A  new.go", "M  README.md", "D  old.txt", "R  a.go -> b.go", "Blocked: true", "[denied_paths] add secrets/key.pem"} {
		if !strings.Contains(diffOut, want) {
			t.Fatalf("diff output missing %q:\n%s", want, diffOut)
		}
	}
	diffJSON, err := captureStdout(t, func() error {
		return run([]string{"agents", "diff", "agt_remote_cli", "--json"})
	})
	if err != nil {
		t.Fatalf("agents diff --json failed: %v", err)
	}
	var parsedDiff workspace.DiffReport
	if err := json.Unmarshal([]byte(diffJSON), &parsedDiff); err != nil || !parsedDiff.Blocked || len(parsedDiff.Changes) != 4 {
		t.Fatalf("invalid diff --json output: err=%v out=%s", err, diffJSON)
	}

	// 3. yoke agents promote (human-readable + --json + blocked violation diagnostics)
	promOut, err := captureStdout(t, func() error {
		return run([]string{"agents", "promote", "agt_remote_cli", "--ref", "feat/promoted", "-m", "promote changes"})
	})
	if err != nil {
		t.Fatalf("agents promote failed: %v", err)
	}
	if gotPromote.TargetRef != "feat/promoted" || gotPromote.CommitMessage != "promote changes" {
		t.Fatalf("unexpected promote request: %+v", gotPromote)
	}
	for _, want := range []string{"refs/heads/feat/promoted", "deadbeef1234", "1 file(s)"} {
		if !strings.Contains(promOut, want) {
			t.Fatalf("promote output missing %q:\n%s", want, promOut)
		}
	}

	promJSON, err := captureStdout(t, func() error {
		return run([]string{"agents", "promote", "agt_remote_cli", "--branch", "feat/promoted", "--json"})
	})
	if err != nil {
		t.Fatalf("agents promote --json failed: %v", err)
	}
	var parsedProm workspace.ExportResult
	if err := json.Unmarshal([]byte(promJSON), &parsedProm); err != nil || parsedProm.CommitOID != "deadbeef1234" {
		t.Fatalf("invalid promote --json output: err=%v out=%s", err, promJSON)
	}

	// Bundle promote with omitted --bundle-path sends "" and prints server-chosen path; bare name stays bare.
	autoBndOut, err := captureStdout(t, func() error {
		return run([]string{"agents", "promote", "agt_remote_cli", "--format", "bundle"})
	})
	if err != nil {
		t.Fatalf("agents promote --format bundle (auto) failed: %v", err)
	}
	if gotPromote.BundlePath != "" || !strings.Contains(autoBndOut, "/var/lib/yoke/exports/agt_remote_cli-auto.bundle") {
		t.Fatalf("unexpected auto bundle promote: req=%+v out=%s", gotPromote, autoBndOut)
	}
	bareBndOut, err := captureStdout(t, func() error {
		return run([]string{"agents", "promote", "agt_remote_cli", "--format", "bundle", "--bundle-path", "my.bundle"})
	})
	if err != nil {
		t.Fatalf("agents promote --format bundle (bare) failed: %v", err)
	}
	if gotPromote.BundlePath != "my.bundle" || !strings.Contains(bareBndOut, "/var/lib/yoke/exports/my.bundle") {
		t.Fatalf("unexpected bare bundle promote: req=%+v out=%s", gotPromote, bareBndOut)
	}

	blockPromote = true
	_, promBlockedErr := captureStdout(t, func() error {
		return run([]string{"agents", "promote", "agt_remote_cli", "--ref", "feat/blocked"})
	})
	if promBlockedErr == nil || !strings.Contains(promBlockedErr.Error(), "[denied_paths] add secrets/key.pem") {
		t.Fatalf("expected clear Layer 4 violation diagnostics on blocked promote, got %v", promBlockedErr)
	}

	// 4. yoke agents inspect (degraded + work_lost + reap_pending + --verbose + --json)
	inspOut, err := captureStdout(t, func() error {
		return run([]string{"agents", "inspect", "agt_remote_cli"})
	})
	if err != nil {
		t.Fatalf("agents inspect failed: %v", err)
	}
	for _, want := range []string{
		"kind=remote_sandbox", "degraded [WARNING]", "Driver:        remote-gvisor",
		"Sandbox:       sb_42", "Last snapshot: snap_99", "Last error:    snapshot timeout",
		"WARNING: work_lost=true", "terminate_snapshot_failed",
	} {
		if !strings.Contains(inspOut, want) {
			t.Fatalf("inspect output missing %q:\n%s", want, inspOut)
		}
	}
	for _, hidden := range []string{"Workspace:     ws_agt_remote_cli", "Remote ref:    ref_42"} {
		if strings.Contains(inspOut, hidden) {
			t.Fatalf("default inspect output should hide internal detail %q unless --verbose:\n%s", hidden, inspOut)
		}
	}

	inspVerboseOut, err := captureStdout(t, func() error {
		return run([]string{"agents", "inspect", "agt_remote_cli", "--verbose"})
	})
	if err != nil {
		t.Fatalf("agents inspect --verbose failed: %v", err)
	}
	for _, want := range []string{
		"Remote ref:    ref_42", "Workspace:     ws_agt_remote_cli",
	} {
		if !strings.Contains(inspVerboseOut, want) {
			t.Fatalf("inspect --verbose output missing %q:\n%s", want, inspVerboseOut)
		}
	}

	reapInspOut, err := captureStdout(t, func() error {
		return run([]string{"agents", "inspect", "agt_reap_cli"})
	})
	if err != nil {
		t.Fatalf("agents inspect (reap_pending) failed: %v", err)
	}
	for _, want := range []string{"reap_pending [WARNING: awaiting sandbox teardown]", "sb_stuck", "destroy rpc failed"} {
		if !strings.Contains(reapInspOut, want) {
			t.Fatalf("reap_pending inspect output missing %q:\n%s", want, reapInspOut)
		}
	}

	inspJSON, err := captureStdout(t, func() error {
		return run([]string{"agents", "inspect", "agt_remote_cli", "--json"})
	})
	if err != nil {
		t.Fatalf("agents inspect --json failed: %v", err)
	}
	var parsedDetail store.AgentDetail
	if err := json.Unmarshal([]byte(inspJSON), &parsedDetail); err != nil || !parsedDetail.WorkLost || parsedDetail.Environment == nil {
		t.Fatalf("invalid inspect --json output: err=%v out=%s", err, inspJSON)
	}

	// 5. yoke status (human-readable + --json)
	statusOut, err := captureStdout(t, func() error {
		return run([]string{"status"})
	})
	if err != nil {
		t.Fatalf("yoke status failed: %v", err)
	}
	for _, want := range []string{
		"Sandbox drivers:",
		"drv-a", "state=unconnected",
		"drv-b", "state=ok", "isolation=I3..I4",
		"drv-c", "state=error", "handshake failed",
		"Reap-pending environments (1):",
		"agent=agt_reap_cli (retired)", "sandbox=sb_stuck", "destroy rpc failed",
		"Work-lost notices (1):",
		"agent=agt_remote_cli", "kind=terminate_snapshot_failed", "sb_41",
	} {
		if !strings.Contains(statusOut, want) {
			t.Fatalf("yoke status output missing %q:\n%s", want, statusOut)
		}
	}

	statusJSON, err := captureStdout(t, func() error {
		return run([]string{"status", "--json"})
	})
	if err != nil {
		t.Fatalf("yoke status --json failed: %v", err)
	}
	var parsedSt sessionmanager.ManagerStatus
	if err := json.Unmarshal([]byte(statusJSON), &parsedSt); err != nil ||
		len(parsedSt.SandboxDrivers) != 3 || len(parsedSt.ReapPendingEnvironments) != 1 || parsedSt.WorkLostCount != 1 {
		t.Fatalf("invalid status --json output: err=%v out=%s", err, statusJSON)
	}
}
