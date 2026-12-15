package orchestrator

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/executor"
	"github.com/tchoi2/yoke/internal/workspace"
)

type localHostExecForPolicyTest struct {
	executor.WorkspaceExecutor
}

func (localHostExecForPolicyTest) Exec(ctx context.Context, req executor.ExecReq) (executor.ExecResp, error) {
	cmd := exec.CommandContext(ctx, req.Argv[0], req.Argv[1:]...)
	var stdout, stderr []byte
	out, err := cmd.Output()
	stdout = out
	code := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
			stderr = ee.Stderr
		} else {
			return executor.ExecResp{}, err
		}
	}
	return executor.ExecResp{Stdout: string(stdout), Stderr: string(stderr), ExitCode: code}, nil
}

func TestPrepareRemoteOpencodeTurn_EmptyBaselineAndSymlinkSidecarsFailClosed(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	homeDir := filepath.Join(base, "home")
	fakeBin := filepath.Join(base, "opencode")
	binBytes := []byte("#!/bin/sh\necho opencode v2.2.6\n")
	if err := os.WriteFile(fakeBin, binBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(binBytes)
	binSHA := hex.EncodeToString(sum[:])

	// 1. Empty expectedBinSHA256 MUST fail closed with ErrRemoteHarnessBinaryIntegrity!
	cfgDir1 := filepath.Join(base, "opencode-cfg-empty-sha")
	if _, err := prepareRemoteOpencodeTurn(ctx, localHostExecForPolicyTest{}, homeDir, cfgDir1, []byte(`{}`), fakeBin, ""); !errors.Is(err, ErrRemoteHarnessBinaryIntegrity) {
		t.Fatalf("expected ErrRemoteHarnessBinaryIntegrity on empty baseline sha256, got %v", err)
	}

	// 2. Symlinked opencode.db-wal and opencode.db-shm MUST fail closed in BOTH
	//    prepareRemoteOpencodeTurn AND scrubRemoteOpencodeDBOnly!
	outside := filepath.Join(base, "outside.txt")
	if err := os.WriteFile(outside, []byte("SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	ocData := filepath.Join(homeDir, "data", "opencode")
	if err := os.MkdirAll(ocData, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, sidecar := range []string{"opencode.db-wal", "opencode.db-shm"} {
		t.Run("symlink_"+sidecar, func(t *testing.T) {
			linkPath := filepath.Join(ocData, sidecar)
			_ = os.Remove(linkPath)
			if err := os.Symlink(outside, linkPath); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = os.Remove(linkPath) }()

			cfgDir := filepath.Join(base, "opencode-cfg-"+sidecar)
			if _, err := prepareRemoteOpencodeTurn(ctx, localHostExecForPolicyTest{}, homeDir, cfgDir, []byte(`{}`), fakeBin, binSHA); !errors.Is(err, ErrRemoteOpencodeDBScrubFailed) {
				t.Fatalf("prepareRemoteOpencodeTurn must fail closed on symlinked %s, got %v", sidecar, err)
			}
			if _, _, err := scrubRemoteOpencodeDBOnly(ctx, localHostExecForPolicyTest{}, homeDir); !errors.Is(err, ErrRemoteOpencodeDBScrubFailed) {
				t.Fatalf("scrubRemoteOpencodeDBOnly must fail closed on symlinked %s, got %v", sidecar, err)
			}
		})
	}
}

func TestRemoteModeB_HarnessHomeFiltersDedicatedPerHarness(t *testing.T) {
	cases := []struct {
		harness string
		want    workspace.HarnessHomeFilter
	}{
		{harness: "claude-code", want: workspace.HarnessHomeFilterClaudeCode},
		{harness: "Claude-Code", want: workspace.HarnessHomeFilterClaudeCode},
		{harness: "opencode", want: workspace.HarnessHomeFilterOpencode},
		{harness: "OpenCode", want: workspace.HarnessHomeFilterOpencode},
	}
	for _, tc := range cases {
		t.Run(tc.harness, func(t *testing.T) {
			got := harnessHomeFilterForHarness(tc.harness)
			if got != tc.want {
				t.Fatalf("harnessHomeFilterForHarness(%q) = %q, want %q", tc.harness, got, tc.want)
			}
			if got == workspace.HarnessHomeFilterDefault {
				t.Fatalf("harness %q must not fall back to HarnessHomeFilterDefault", tc.harness)
			}
			if opts := harnessHomeOptionsForHarness(tc.harness); len(opts) == 0 {
				t.Fatalf("harnessHomeOptionsForHarness(%q) returned empty options", tc.harness)
			}
		})
	}
}

func TestIsRemotePolicyTighter(t *testing.T) {
	base := buildRemotePolicyPosture(adapter.PolicyProfile{
		PermissionMode:  "bypassPermissions",
		DisallowedTools: []string{"WebFetch"},
		SettingsJSON:    `{"workspace_policy":{"rw_paths":["**"],"ro_paths":["docs"],"denied_paths":["secrets"]}}`,
		MCPConfigJSON:   `{"mcpServers":{"git":{},"linear":{}}}`,
	}, nil)

	cases := []struct {
		name      string
		next      adapter.PolicyProfile
		wantTight bool
	}{
		{
			name: "identical_policy_not_tighter",
			next: adapter.PolicyProfile{
				PermissionMode:  "bypassPermissions",
				DisallowedTools: []string{"WebFetch"},
				SettingsJSON:    `{"workspace_policy":{"rw_paths":["**"],"ro_paths":["docs"],"denied_paths":["secrets"]}}`,
				MCPConfigJSON:   `{"mcpServers":{"git":{},"linear":{}}}`,
			},
			wantTight: false,
		},
		{
			name: "looser_policy_removing_deny_not_tighter",
			next: adapter.PolicyProfile{
				PermissionMode: "bypassPermissions",
				SettingsJSON:   `{"workspace_policy":{"rw_paths":["**"]}}`,
				MCPConfigJSON:  `{"mcpServers":{"git":{},"linear":{},"extra":{}}}`,
			},
			wantTight: false,
		},
		{
			name: "plan_mode_enabled_is_tighter",
			next: adapter.PolicyProfile{
				PermissionMode:  "plan",
				DisallowedTools: []string{"WebFetch"},
				SettingsJSON:    `{"workspace_policy":{"rw_paths":["**"],"ro_paths":["docs"],"denied_paths":["secrets"]}}`,
				MCPConfigJSON:   `{"mcpServers":{"git":{},"linear":{}}}`,
			},
			wantTight: true,
		},
		{
			name: "newly_denied_bash_is_tighter",
			next: adapter.PolicyProfile{
				PermissionMode:  "bypassPermissions",
				DisallowedTools: []string{"WebFetch", "Bash"},
				SettingsJSON:    `{"workspace_policy":{"rw_paths":["**"],"ro_paths":["docs"],"denied_paths":["secrets"]}}`,
				MCPConfigJSON:   `{"mcpServers":{"git":{},"linear":{}}}`,
			},
			wantTight: true,
		},
		{
			name: "allowlist_introduced_is_tighter",
			next: adapter.PolicyProfile{
				PermissionMode:  "bypassPermissions",
				AllowedTools:    []string{"Read", "Grep"},
				DisallowedTools: []string{"WebFetch"},
				SettingsJSON:    `{"workspace_policy":{"rw_paths":["**"],"ro_paths":["docs"],"denied_paths":["secrets"]}}`,
				MCPConfigJSON:   `{"mcpServers":{"git":{},"linear":{}}}`,
			},
			wantTight: true,
		},
		{
			name: "newly_denied_path_is_tighter",
			next: adapter.PolicyProfile{
				PermissionMode:  "bypassPermissions",
				DisallowedTools: []string{"WebFetch"},
				SettingsJSON:    `{"workspace_policy":{"rw_paths":["**"],"ro_paths":["docs"],"denied_paths":["secrets","keys"]}}`,
				MCPConfigJSON:   `{"mcpServers":{"git":{},"linear":{}}}`,
			},
			wantTight: true,
		},
		{
			name: "newly_ro_path_is_tighter",
			next: adapter.PolicyProfile{
				PermissionMode:  "bypassPermissions",
				DisallowedTools: []string{"WebFetch"},
				SettingsJSON:    `{"workspace_policy":{"rw_paths":["**"],"ro_paths":["docs","vendor"],"denied_paths":["secrets"]}}`,
				MCPConfigJSON:   `{"mcpServers":{"git":{},"linear":{}}}`,
			},
			wantTight: true,
		},
		{
			name: "narrowed_rw_paths_is_tighter",
			next: adapter.PolicyProfile{
				PermissionMode:  "bypassPermissions",
				DisallowedTools: []string{"WebFetch"},
				SettingsJSON:    `{"workspace_policy":{"rw_paths":["src/**"],"ro_paths":["docs"],"denied_paths":["secrets"]}}`,
				MCPConfigJSON:   `{"mcpServers":{"git":{},"linear":{}}}`,
			},
			wantTight: true,
		},
		{
			name: "mcp_server_removed_is_tighter",
			next: adapter.PolicyProfile{
				PermissionMode:  "bypassPermissions",
				DisallowedTools: []string{"WebFetch"},
				SettingsJSON:    `{"workspace_policy":{"rw_paths":["**"],"ro_paths":["docs"],"denied_paths":["secrets"]}}`,
				MCPConfigJSON:   `{"mcpServers":{"git":{}}}`,
			},
			wantTight: true,
		},
		{
			name: "trimmed_enabled_is_tighter",
			next: adapter.PolicyProfile{
				PermissionMode:  "bypassPermissions",
				DisallowedTools: []string{"WebFetch"},
				SettingsJSON:    `{"workspace_policy":{"rw_paths":["**"],"ro_paths":["docs"],"denied_paths":["secrets"]}}`,
				MCPConfigJSON:   `{"mcpServers":{"git":{},"linear":{}}}`,
				Trimmed:         true,
			},
			wantTight: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			next := buildRemotePolicyPosture(tc.next, nil)
			if got := isRemotePolicyTighter(base, next); got != tc.wantTight {
				t.Fatalf("isRemotePolicyTighter(%s) = %v, want %v", tc.name, got, tc.wantTight)
			}
		})
	}
}
