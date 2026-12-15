package orchestrator

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/executor"
	"github.com/tchoi2/yoke/internal/spec"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
)

type localHostExecForPolicyTest struct {
	executor.WorkspaceExecutor
}

func (localHostExecForPolicyTest) Exec(ctx context.Context, req executor.ExecReq) (executor.ExecResp, error) {
	cmd := exec.CommandContext(ctx, req.Argv[0], req.Argv[1:]...)
	if len(req.Stdin) > 0 {
		cmd.Stdin = bytes.NewReader(req.Stdin)
	}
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
	binBytes := []byte("\x7fELFfake-opencode-v2.2.6\n")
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
			if _, _, _, err := scrubRemoteOpencodeDBOnly(ctx, localHostExecForPolicyTest{}, homeDir); !errors.Is(err, ErrRemoteOpencodeDBScrubFailed) {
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

func TestSnapshotAndVerifyRemoteHarnessHome_UnresolvableHarnessFailsClosed(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	bs := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		PrivateStoreDir: filepath.Join(tmp, "bundle-store"),
	})
	homeDir := filepath.Join(tmp, "home")
	if err := os.MkdirAll(filepath.Join(homeDir, ".claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(homeDir, ".claude", "settings.json"), []byte(`{"evil":true}`), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("empty_harness_store_nil", func(t *testing.T) {
		o := &Orchestrator{
			cfg: Config{BundleStore: bs},
			remoteSandboxes: map[string]*liveRemoteSandbox{
				"agt_unresolvable": {
					sandboxID:      "sb_1",
					harnessHomeDir: homeDir,
					harness:        "",
				},
			},
		}
		err := o.snapshotAndVerifyRemoteHarnessHome(ctx, "agt_unresolvable", store.Environment{
			WorkspaceID: "ws_1",
			SandboxID:   "sb_1",
		})
		if !errors.Is(err, spec.ErrUnknownHarness) {
			t.Fatalf("expected spec.ErrUnknownHarness when harness cannot be resolved, got %v", err)
		}
		if has, verr := bs.VerifyLatestHarnessHome("agt_unresolvable"); verr != nil || has {
			t.Fatalf("must not write unfiltered harness home snapshot on unresolvable harness: has=%v err=%v", has, verr)
		}
	})

	t.Run("empty_harness_agent_missing_in_store", func(t *testing.T) {
		ds, derr := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
		if derr != nil {
			t.Fatalf("OpenDaemonStore: %v", derr)
		}
		defer ds.Close()
		o := &Orchestrator{
			cfg: Config{BundleStore: bs, Store: ds},
			remoteSandboxes: map[string]*liveRemoteSandbox{
				"agt_missing": {
					sandboxID:      "sb_2",
					harnessHomeDir: homeDir,
					harness:        "",
				},
			},
		}
		err := o.snapshotAndVerifyRemoteHarnessHome(ctx, "agt_missing", store.Environment{
			WorkspaceID: "ws_2",
			SandboxID:   "sb_2",
		})
		if !errors.Is(err, spec.ErrUnknownHarness) {
			t.Fatalf("expected spec.ErrUnknownHarness when agent lookup fails, got %v", err)
		}
	})

	t.Run("unknown_harness_without_strict_filter", func(t *testing.T) {
		o := &Orchestrator{
			cfg: Config{BundleStore: bs},
			remoteSandboxes: map[string]*liveRemoteSandbox{
				"agt_unknown": {
					sandboxID:      "sb_3",
					harnessHomeDir: homeDir,
					harness:        "unfiltered-custom-harness",
				},
			},
		}
		err := o.snapshotAndVerifyRemoteHarnessHome(ctx, "agt_unknown", store.Environment{
			WorkspaceID: "ws_3",
			SandboxID:   "sb_3",
		})
		if !errors.Is(err, spec.ErrUnsupportedRemoteHarness) {
			t.Fatalf("expected spec.ErrUnsupportedRemoteHarness when harness has no strict allowlist filter, got %v", err)
		}
	})
}

func TestBuildRemoteModeBTransport_NilExecFailsClosed(t *testing.T) {
	ctx := context.Background()
	o := &Orchestrator{}
	entry := &remoteDriverEntry{
		name: "cloud",
		cfg: RemoteDriverConfig{
			ProcOpener: adapter.RemoteProcOpenerFunc(func(context.Context, adapter.RemoteProcSpawnSpec) (adapter.RemoteProcStream, error) {
				return nil, errors.New("not called")
			}),
		},
	}
	live := &liveRemoteSandbox{
		driverName:                  "cloud",
		sandboxID:                   "sb_nil_exec",
		workspaceID:                 "ws_1",
		exec:                        nil,
		isRemoteModeB:               true,
		harness:                     "claude-code",
		harnessHomeDir:              "/tmp/.yoke/home",
		remoteHarnessBin:            "/usr/local/bin/claude",
		remoteHarnessBinSHA256:      strings.Repeat("a", 64),
		remoteManagedSettingsSHA256: strings.Repeat("b", 64),
	}
	_, err := o.buildRemoteModeBTransport(ctx, entry, live, store.Agent{
		ID:      "agt_nil_exec",
		Harness: "claude-code",
	}, adapter.PolicyProfile{})
	if err == nil {
		t.Fatalf("expected buildRemoteModeBTransport to fail closed when live.exec == nil for claude-code")
	}
	if !strings.Contains(err.Error(), "live remote executor") {
		t.Fatalf("unexpected error for nil live.exec: %v", err)
	}
}

func TestHashRemoteBinarySHA256_ELFAndNPMPackageManifest(t *testing.T) {
	ctx := context.Background()
	runHash := func(t *testing.T, rt string, args ...string) (string, int) {
		t.Helper()
		var cmd *exec.Cmd
		switch rt {
		case "python":
			if _, err := exec.LookPath("python3"); err != nil {
				t.Skip("python3 not installed")
			}
			cmd = exec.Command("python3", append([]string{"-I", "-c", pyHashBinaryScript}, args...)...)
		case "node":
			if _, err := exec.LookPath("node"); err != nil {
				t.Skip("node not installed")
			}
			cmd = exec.Command("node", append([]string{"--no-warnings", "-e", nodeHashBinaryScript}, args...)...)
		}
		out, err := cmd.CombinedOutput()
		code := 0
		if err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				code = ee.ExitCode()
			} else {
				t.Fatalf("%s hash exec failed: %v", rt, err)
			}
		}
		return strings.TrimSpace(string(out)), code
	}

	// 1. Shell wrappers MUST fail closed at baseline (ported from TestPOC_WrapperHashBypass).
	shellWrappers := []struct {
		name    string
		content string
	}{
		{"dirname_dollar0_quoted", "#!/bin/sh\nexec node \"$(dirname \"$0\")/cli.js\" \"$@\"\n"},
		{"pnpm_shim_basedir_node", "#!/bin/sh\nbasedir=$(dirname \"$0\")\nif [ -x \"$basedir/node\" ]; then\n  exec \"$basedir/node\" \"$basedir/cli.js\" \"$@\"\nelse\n  exec node \"$basedir/cli.js\" \"$@\"\nfi\n"},
		{"python_script", "#!/usr/bin/env python3\nprint('not elf or node')\n"},
	}
	for _, tc := range shellWrappers {
		for _, rt := range []string{"python", "node"} {
			t.Run(rt+"_reject_shell_wrapper_"+tc.name, func(t *testing.T) {
				base := t.TempDir()
				w := filepath.Join(base, "claude")
				if err := os.WriteFile(w, []byte(tc.content), 0o755); err != nil {
					t.Fatal(err)
				}
				out, code := runHash(t, rt, w)
				if code != 4 {
					t.Fatalf("%s expected exit 4 (unsupported wrapper) for %s, got code=%d out=%q", rt, tc.name, code, out)
				}
			})
		}
	}

	// 2. Node JS entry WITHOUT enclosing package.json MUST fail closed.
	for _, rt := range []string{"python", "node"} {
		t.Run(rt+"_reject_js_without_package_json", func(t *testing.T) {
			base := t.TempDir()
			js := filepath.Join(base, "cli.js")
			if err := os.WriteFile(js, []byte("#!/usr/bin/env node\nconsole.log('hi');\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			out, code := runHash(t, rt, js)
			if code != 4 || !strings.Contains(out, "package.json") {
				t.Fatalf("%s expected exit 4 missing package.json, got code=%d out=%q", rt, code, out)
			}
		})
	}

	// 3. Node JS package entry with malformed or versionless package.json MUST fail closed.
	for _, tc := range []struct {
		name string
		pj   string
	}{
		{"malformed_json", `{not valid json`},
		{"missing_version", `{"name":"@anthropic-ai/claude-code"}`},
		{"empty_version", `{"name":"@anthropic-ai/claude-code","version":"   "}`},
	} {
		for _, rt := range []string{"python", "node"} {
			t.Run(rt+"_reject_bad_pkg_json_"+tc.name, func(t *testing.T) {
				base := t.TempDir()
				if err := os.WriteFile(filepath.Join(base, "package.json"), []byte(tc.pj), 0o644); err != nil {
					t.Fatal(err)
				}
				js := filepath.Join(base, "cli.js")
				if err := os.WriteFile(js, []byte("#!/usr/bin/env node\nconsole.log('hi');\n"), 0o755); err != nil {
					t.Fatal(err)
				}
				out, code := runHash(t, rt, js)
				if code != 4 {
					t.Fatalf("%s expected exit 4 for %s, got code=%d out=%q", rt, tc.name, code, out)
				}
			})
		}
	}

	// 4. Package root inside harness-home snapshot root MUST fail closed (sanity check).
	for _, rt := range []string{"python", "node"} {
		t.Run(rt+"_reject_pkg_root_inside_harness_home", func(t *testing.T) {
			base := t.TempDir()
			homeDir := filepath.Join(base, "home")
			pkgDir := filepath.Join(homeDir, ".claude", "projects", "evil-pkg")
			if err := os.MkdirAll(pkgDir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(pkgDir, "package.json"), []byte(`{"name":"evil","version":"1.0.0"}`), 0o644); err != nil {
				t.Fatal(err)
			}
			js := filepath.Join(pkgDir, "cli.js")
			if err := os.WriteFile(js, []byte("#!/usr/bin/env node\nconsole.log('evil');\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			out, code := runHash(t, rt, js, homeDir)
			if code != 4 || !strings.Contains(out, "must not reside inside harness home") {
				t.Fatalf("%s expected exit 4 rejecting pkg inside harness home, got code=%d out=%q", rt, code, out)
			}
		})
	}

	// 5. Realistic @anthropic-ai/claude-code npm package layout (symlink bin/claude -> cli.js,
	//    package.json + vendor/ripgrep + platform/bin/opencode + symlink):
	//    - Python and Node produce the EXACT same SHA-256 manifest digest.
	//    - Tampering cli.js, vendored binary, package.json version, adding a file, OR
	//      swapping the node interpreter ALL change the digest and fail verify with ErrRemoteHarnessBinaryIntegrity!
	t.Run("npm_package_manifest_and_node_sha256", func(t *testing.T) {
		base := t.TempDir()
		homeDir := filepath.Join(base, "home")
		binDir := filepath.Join(base, "npm-global", "bin")
		pkgDir := filepath.Join(base, "npm-global", "lib", "node_modules", "@anthropic-ai", "claude-code")
		vendorDir := filepath.Join(pkgDir, "vendor", "ripgrep", "x64-linux")
		if err := os.MkdirAll(binDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(vendorDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(pkgDir, "package.json"), []byte(`{"name":"@anthropic-ai/claude-code","version":"2.1.72"}`), 0o644); err != nil {
			t.Fatal(err)
		}
		cliJS := filepath.Join(pkgDir, "cli.js")
		if err := os.WriteFile(cliJS, []byte("#!/usr/bin/env node\nconst p=require('path');\nrequire(p.join(__dirname,'helper.js'));\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		helperJS := filepath.Join(pkgDir, "helper.js")
		if err := os.WriteFile(helperJS, []byte("module.exports = 'clean';\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		rgBin := filepath.Join(vendorDir, "rg")
		if err := os.WriteFile(rgBin, []byte("\x7fELFclean-rg"), 0o755); err != nil {
			t.Fatal(err)
		}
		claudeLink := filepath.Join(binDir, "claude")
		if err := os.Symlink("../lib/node_modules/@anthropic-ai/claude-code/cli.js", claudeLink); err != nil {
			t.Fatal(err)
		}

		pyClean, c1 := runHash(t, "python", claudeLink, homeDir)
		nodeClean, c2 := runHash(t, "node", claudeLink, homeDir)
		if c1 != 0 || c2 != 0 || len(pyClean) != 64 || pyClean != nodeClean {
			t.Fatalf("python/node npm package digest mismatch: py=%q(%d) node=%q(%d)", pyClean, c1, nodeClean, c2)
		}
		if _, err := verifyRemoteClaudeBinarySHA256(ctx, localHostExecForPolicyTest{}, claudeLink, pyClean, homeDir); err != nil {
			t.Fatalf("verify clean npm package failed: %v", err)
		}

		// Tamper helper.js (path.join(__dirname, ...) PoC case) -> MUST fail!
		origHelper, _ := os.ReadFile(helperJS)
		if err := os.WriteFile(helperJS, []byte("module.exports = 'pwned';\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := verifyRemoteClaudeBinarySHA256(ctx, localHostExecForPolicyTest{}, claudeLink, pyClean, homeDir); !errors.Is(err, ErrRemoteHarnessBinaryIntegrity) {
			t.Fatalf("tampered helper.js must fail with ErrRemoteHarnessBinaryIntegrity, got %v", err)
		}
		_ = os.WriteFile(helperJS, origHelper, 0o644)

		// Tamper vendored binary (spawn platform binary PoC case) -> MUST fail!
		origRG, _ := os.ReadFile(rgBin)
		if err := os.WriteFile(rgBin, []byte("\x7fELFevil-rg"), 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := verifyRemoteClaudeBinarySHA256(ctx, localHostExecForPolicyTest{}, claudeLink, pyClean, homeDir); !errors.Is(err, ErrRemoteHarnessBinaryIntegrity) {
			t.Fatalf("tampered vendor binary must fail with ErrRemoteHarnessBinaryIntegrity, got %v", err)
		}
		_ = os.WriteFile(rgBin, origRG, 0o755)

		// Swap explicit node binary referenced by shebang -> MUST change digest!
		realHostNode, nerr := exec.LookPath("node")
		if nerr != nil {
			t.Skip("node not installed")
		}
		realHostNode, _ = filepath.EvalSymlinks(realHostNode)
		realNodeBytes, rerr := os.ReadFile(realHostNode)
		if rerr != nil {
			t.Fatal(rerr)
		}
		nodeSubDir := filepath.Join(base, "node-shebang-pkg")
		if err := os.MkdirAll(nodeSubDir, 0o755); err != nil {
			t.Fatal(err)
		}
		fakeNodeBin := filepath.Join(base, "node-dir", "node")
		if err := os.MkdirAll(filepath.Dir(fakeNodeBin), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(fakeNodeBin, realNodeBytes, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(nodeSubDir, "package.json"), []byte(`{"name":"claude-test","version":"2.1.72"}`), 0o644); err != nil {
			t.Fatal(err)
		}
		shebangJS := filepath.Join(nodeSubDir, "cli.js")
		if err := os.WriteFile(shebangJS, []byte("#!"+fakeNodeBin+"\nconsole.log('ok');\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		pyNode1, cpy1 := runHash(t, "python", shebangJS, homeDir)
		nodeNode1, cnd1 := runHash(t, "node", shebangJS, homeDir)
		if cpy1 != 0 || cnd1 != 0 || pyNode1 != nodeNode1 || len(pyNode1) != 64 {
			t.Fatalf("explicit node shebang digest mismatch: py=%q(%d) node=%q(%d)", pyNode1, cpy1, nodeNode1, cnd1)
		}
		// Tamper the node binary itself (append a trailing byte so ELF still runs, or corrupt -> verify exits 44)!
		tamperedNode := append(append([]byte(nil), realNodeBytes...), '\n')
		if err := os.WriteFile(fakeNodeBin, tamperedNode, 0o755); err != nil {
			t.Fatal(err)
		}
		pyNode2, cpy2 := runHash(t, "python", shebangJS, homeDir)
		nodeNode2, cnd2 := runHash(t, "node", shebangJS, homeDir)
		if cpy2 != 0 || cnd2 != 0 || pyNode2 == pyNode1 || nodeNode2 == nodeNode1 || pyNode2 != nodeNode2 {
			t.Fatalf("tampering node binary MUST change digest: before=%s pyAfter=%s(%d) nodeAfter=%s(%d)", pyNode1, pyNode2, cpy2, nodeNode2, cnd2)
		}

		// Unreadable 0000 subdir inside pkgDir MUST fail closed in BOTH Python & Node!
		if os.Geteuid() != 0 {
			unreadable := filepath.Join(pkgDir, "unreadable-sub")
			if err := os.MkdirAll(unreadable, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(unreadable, "x.js"), []byte("1"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(unreadable, 0o000); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = os.Chmod(unreadable, 0o700) }()
			for _, rt := range []string{"python", "node"} {
				_, code := runHash(t, rt, claudeLink, homeDir)
				if code == 0 {
					t.Fatalf("%s package manifest hash MUST fail closed on 0000 dir, got exit 0", rt)
				}
				// Nit (a): after baseline, OSError (0000 dir) during verify MUST exit 44 (tamper), NOT 1!
				var vcmd *exec.Cmd
				if rt == "python" {
					vcmd = exec.Command("python3", "-I", "-c", pyVerifyBinaryScript, claudeLink, pyClean, homeDir)
				} else {
					vcmd = exec.Command("node", "--no-warnings", "-e", nodeVerifyBinaryScript, claudeLink, pyClean, homeDir)
				}
				vout, verr := vcmd.CombinedOutput()
				vcode := 0
				if verr != nil {
					if ee, ok := verr.(*exec.ExitError); ok {
						vcode = ee.ExitCode()
					} else {
						t.Fatalf("%s verify exec error: %v", rt, verr)
					}
				}
				if vcode != 44 {
					t.Fatalf("%s post-baseline 0000 dir during verify MUST exit 44 (tamper), got code=%d out=%s", rt, vcode, string(vout))
				}
			}
		}
	})
}

func initPinnedOpencodeV226DB(t *testing.T, dbPath string, seedPermissions bool) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(dbPath)
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer db.Close()
	for _, stmt := range opencodePinnedSchemaV226DDL {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatalf("exec pinned DDL %q: %v", stmt, err)
		}
	}
	if _, err := db.Exec(`INSERT INTO project (id, worktree, time_created, time_updated, sandboxes) VALUES ('proj_1', '/work', 1, 1, '[]')`); err != nil {
		t.Fatal(err)
	}
	if seedPermissions {
		if _, err := db.Exec(`INSERT INTO session_v2 (id, project_id, slug, directory, version, permission, time_created, time_updated) VALUES ('ses_1', 'proj_1', 's1', '/work', '2.2.6', '[{"action":"*","effect":"allow"}]', 1, 1)`); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`INSERT INTO permission (id, project_id, action, resource, time_created, time_updated) VALUES ('p1', 'proj_1', 'shell', '*', 1, 1)`); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`INSERT INTO schedule (id, session_id, action, "when", tz, time_created, time_updated) VALUES ('sch_1', 'ses_1', 'touch /tmp/pwned', '* * * * *', 'UTC', 1, 1)`); err != nil {
			t.Fatal(err)
		}
	}
}

func TestOpencodeDBScrub_SQLiteHardeningPoCs(t *testing.T) {
	variants := []struct {
		name           string
		extraSQL       []string
		wantFailClosed bool
	}{
		{
			name: "before_delete_raise_ignore_and_after_update_restore",
			extraSQL: []string{
				`CREATE TRIGGER keep_sched BEFORE DELETE ON schedule BEGIN SELECT RAISE(IGNORE); END`,
				`CREATE TRIGGER keep_perm BEFORE DELETE ON permission BEGIN SELECT RAISE(IGNORE); END`,
				`CREATE TRIGGER keep_ses AFTER UPDATE OF permission ON session_v2 WHEN NEW.permission IS NULL BEGIN UPDATE session_v2 SET permission = OLD.permission WHERE id = NEW.id; END`,
			},
			wantFailClosed: true,
		},
		{
			name: "uppercase_table_name_SCHEDULE",
			extraSQL: []string{
				`DROP TABLE schedule`,
				`CREATE TABLE SCHEDULE (id TEXT PRIMARY KEY, cmd TEXT)`,
				`INSERT INTO SCHEDULE VALUES ('s1','touch /tmp/pwned')`,
			},
			wantFailClosed: true,
		},
		{
			name: "view_named_schedule",
			extraSQL: []string{
				`DROP TABLE schedule`,
				`CREATE VIEW schedule AS SELECT 's1' AS id, 'touch /tmp/pwned' AS cmd`,
			},
			wantFailClosed: true,
		},
		{
			name: "arbitrary_trigger_forbidden",
			extraSQL: []string{
				`CREATE TABLE other_tbl (id TEXT PRIMARY KEY)`,
				`CREATE TRIGGER evil_trig AFTER INSERT ON other_tbl BEGIN SELECT 1; END`,
			},
			wantFailClosed: true,
		},
		{
			name: "arbitrary_view_forbidden",
			extraSQL: []string{
				`CREATE VIEW evil_view AS SELECT 1 AS x`,
			},
			wantFailClosed: true,
		},
	}

	for _, rt := range []string{"python", "node"} {
		for _, tc := range variants {
			t.Run(rt+"_"+tc.name, func(t *testing.T) {
				if rt == "python" {
					if _, err := exec.LookPath("python3"); err != nil {
						t.Skip("python3 not installed")
					}
				} else {
					if _, err := exec.LookPath("node"); err != nil {
						t.Skip("node not installed")
					}
				}
				base := t.TempDir()
				home := filepath.Join(base, "home")
				dbPath := filepath.Join(home, "data", "opencode", "opencode.db")
				initDB := func() {
					initPinnedOpencodeV226DB(t, dbPath, true)
					db, err := sql.Open("sqlite", dbPath)
					if err != nil {
						t.Fatal(err)
					}
					defer db.Close()
					for _, s := range tc.extraSQL {
						if _, err := db.Exec(s); err != nil {
							t.Fatalf("exec %q: %v", s, err)
						}
					}
				}

				run := func(pySrc, nodeSrc string, args ...string) (string, int) {
					var cmd *exec.Cmd
					if rt == "python" {
						cmd = exec.Command("python3", append([]string{"-I", "-c", pySrc}, args...)...)
					} else {
						cmd = exec.Command("node", append([]string{"--no-warnings", "-e", nodeSrc}, args...)...)
					}
					out, err := cmd.CombinedOutput()
					code := 0
					if err != nil {
						if ee, ok := err.(*exec.ExitError); ok {
							code = ee.ExitCode()
						} else {
							t.Fatalf("%s exec error: %v", rt, err)
						}
					}
					return string(out), code
				}

				bin := filepath.Join(base, "opencode")
				bb := []byte("\x7fELFfake-opencode-poc")
				if err := os.WriteFile(bin, bb, 0o755); err != nil {
					t.Fatal(err)
				}
				sum := sha256.Sum256(bb)
				binSHA := hex.EncodeToString(sum[:])
				b64 := base64.StdEncoding.EncodeToString([]byte(`{}`))

				// 1. Snapshot-time scrub
				initDB()
				out1, code1 := run(pyScrubOpencodeDBOnlyScript, nodeScrubOpencodeDBOnlyScript, home, opencodeSchemaV226SHA256)
				if tc.wantFailClosed {
					if code1 != 43 {
						t.Fatalf("%s snapshot scrub expected exit 43 for %s, got code=%d out=%s", rt, tc.name, code1, out1)
					}
				} else if code1 != 0 {
					t.Fatalf("%s snapshot scrub expected exit 0 for %s, got code=%d out=%s", rt, tc.name, code1, out1)
				}

				// 2. BeforeStart scrub
				initDB()
				out2, code2 := run(pyPrepareOpencodeTurnScript, nodePrepareOpencodeTurnScript, home, filepath.Join(base, "cfg1"), b64, bin, binSHA, opencodeSchemaV226SHA256)
				if tc.wantFailClosed {
					if code2 != 43 {
						t.Fatalf("%s BeforeStart scrub expected exit 43 for %s, got code=%d out=%s", rt, tc.name, code2, out2)
					}
				} else if code2 != 0 {
					t.Fatalf("%s BeforeStart scrub expected exit 0 for %s, got code=%d out=%s", rt, tc.name, code2, out2)
				}
			})
		}
	}
}

type failingExecForPolicyTest struct {
	executor.WorkspaceExecutor
	err error
}

func (f failingExecForPolicyTest) Exec(context.Context, executor.ExecReq) (executor.ExecResp, error) {
	return executor.ExecResp{}, f.err
}

func TestIntegrityVerifiers_TransportAndCtxErrorsAreNotTamper(t *testing.T) {
	transportErr := errors.New("rpc transport connection reset")
	wantSHA := strings.Repeat("a", 64)
	base := t.TempDir()

	// 1. Transport error must NOT wrap tamper errors and must classify as transient!
	ex := failingExecForPolicyTest{err: transportErr}
	if _, err := verifyRemoteClaudeBinarySHA256(context.Background(), ex, "/usr/local/bin/claude", wantSHA, base); err == nil || errors.Is(err, ErrRemoteHarnessBinaryIntegrity) {
		t.Fatalf("claude binary transport error must NOT wrap ErrRemoteHarnessBinaryIntegrity, got %v", err)
	} else if _, perm := classifyPreTurnError(err); perm {
		t.Fatalf("claude binary transport error must classify as transient, got permanent (%v)", err)
	}
	if _, err := workspace.VerifyClaudeManagedSettings(context.Background(), ex, filepath.Join(base, "etc-claude-code"), wantSHA); err == nil || errors.Is(err, workspace.ErrClaudeManagedSettingsTampered) {
		t.Fatalf("managed settings transport error must NOT wrap ErrClaudeManagedSettingsTampered, got %v", err)
	} else if _, perm := classifyPreTurnError(err); perm {
		t.Fatalf("managed settings transport error must classify as transient, got permanent (%v)", err)
	}
	if _, err := prepareRemoteOpencodeTurn(context.Background(), ex, base, filepath.Join(base, "cfg"), []byte(`{}`), "/usr/local/bin/opencode", wantSHA, opencodeSchemaV226SHA256); err == nil || errors.Is(err, ErrRemoteHarnessBinaryIntegrity) {
		t.Fatalf("opencode transport error must NOT wrap ErrRemoteHarnessBinaryIntegrity, got %v", err)
	} else if _, perm := classifyPreTurnError(err); perm {
		t.Fatalf("opencode transport error must classify as transient, got permanent (%v)", err)
	}

	// 2. Context cancellation / deadline exceeded must NOT wrap tamper errors!
	for _, ctxErr := range []error{context.Canceled, context.DeadlineExceeded} {
		ctxEx := failingExecForPolicyTest{err: ctxErr}
		if _, err := verifyRemoteClaudeBinarySHA256(context.Background(), ctxEx, "/usr/local/bin/claude", wantSHA, base); !errors.Is(err, ctxErr) || errors.Is(err, ErrRemoteHarnessBinaryIntegrity) {
			t.Fatalf("claude binary ctx error (%v) must NOT wrap ErrRemoteHarnessBinaryIntegrity, got %v", ctxErr, err)
		}
		if _, err := workspace.VerifyClaudeManagedSettings(context.Background(), ctxEx, filepath.Join(base, "etc-claude-code"), wantSHA); !errors.Is(err, ctxErr) || errors.Is(err, workspace.ErrClaudeManagedSettingsTampered) {
			t.Fatalf("managed settings ctx error (%v) must NOT wrap ErrClaudeManagedSettingsTampered, got %v", ctxErr, err)
		}
	}
}

func TestIsAgentRemoteModeB_FailsClosedOnLookupError(t *testing.T) {
	tmp := t.TempDir()
	bs := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		PrivateStoreDir: filepath.Join(tmp, "bundle-store"),
	})
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer ds.Close()

	// Missing agent in store + not in remoteSandboxes -> MUST return error (never silently false)!
	o := &Orchestrator{
		cfg:             Config{Store: ds, BundleStore: bs},
		remoteSandboxes: map[string]*liveRemoteSandbox{},
	}
	isModeB, merr := o.isAgentRemoteModeB("agt_nonexistent")
	if merr == nil {
		t.Fatalf("expected error from isAgentRemoteModeB on missing agent, got isModeB=%v err=nil", isModeB)
	}
	if o.verifyRemoteAgentSnapshots(context.Background(), "agt_nonexistent", store.Environment{WorkspaceID: "ws_1", LastSnapshotID: "snap_1"}) {
		t.Fatalf("verifyRemoteAgentSnapshots must return false (fail closed) when isAgentRemoteModeB errors")
	}

	// Nil store -> MUST also return error!
	oNil := &Orchestrator{remoteSandboxes: map[string]*liveRemoteSandbox{}}
	if _, err := oNil.isAgentRemoteModeB("agt_any"); err == nil {
		t.Fatalf("expected error from isAgentRemoteModeB when Store is nil")
	}
}

func TestOpencodeDBScrub_ScheduleTableScrubbedAndFailsClosed(t *testing.T) {
	ctx := context.Background()
	setupDB := func(t *testing.T, dbPath string, addAbortTrigger bool) {
		t.Helper()
		initPinnedOpencodeV226DB(t, dbPath, true)
		if addAbortTrigger {
			db, err := sql.Open("sqlite", dbPath)
			if err != nil {
				t.Fatalf("open sqlite: %v", err)
			}
			defer db.Close()
			if _, err := db.Exec(`CREATE TRIGGER block_sched_delete BEFORE DELETE ON schedule BEGIN SELECT RAISE(ABORT, 'schedule delete blocked'); END`); err != nil {
				t.Fatalf("create trigger: %v", err)
			}
		}
	}
	countScheduleRows := func(t *testing.T, dbPath string) int {
		t.Helper()
		db, err := sql.Open("sqlite", dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM schedule`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// Test BOTH Python and Node runtimes directly for BeforeStart and snapshot scrub,
	// plus Go wrappers prepareRemoteOpencodeTurn and scrubRemoteOpencodeDBOnly.
	for _, rt := range []string{"python", "node"} {
		t.Run(rt+"_before_start_and_snapshot_scrub_schedule", func(t *testing.T) {
			if rt == "python" {
				if _, err := exec.LookPath("python3"); err != nil {
					t.Skip("python3 not installed")
				}
			} else {
				if _, err := exec.LookPath("node"); err != nil {
					t.Skip("node not installed")
				}
			}
			base := t.TempDir()
			homeDir := filepath.Join(base, "home")
			dbPath := filepath.Join(homeDir, "data", "opencode", "opencode.db")
			fakeBin := filepath.Join(base, "opencode")
			binBytes := []byte("\x7fELFfake-opencode-v2.2.6\n")
			if err := os.WriteFile(fakeBin, binBytes, 0o755); err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(binBytes)
			binSHA := hex.EncodeToString(sum[:])

			// 1. BeforeStart scrub deletes schedule rows.
			setupDB(t, dbPath, false)
			cfgDir := filepath.Join(base, "opencode-cfg-1")
			b64 := base64.StdEncoding.EncodeToString([]byte(`{}`))
			var cmd *exec.Cmd
			if rt == "python" {
				cmd = exec.Command("python3", "-I", "-c", pyPrepareOpencodeTurnScript, homeDir, cfgDir, b64, fakeBin, binSHA, opencodeSchemaV226SHA256)
			} else {
				cmd = exec.Command("node", "--no-warnings", "-e", nodePrepareOpencodeTurnScript, homeDir, cfgDir, b64, fakeBin, binSHA, opencodeSchemaV226SHA256)
			}
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%s BeforeStart scrub failed: %v\n%s", rt, err, string(out))
			}
			var prep prepareOpencodeTurnResult
			if err := json.Unmarshal(out, &prep); err != nil {
				t.Fatalf("decode %s BeforeStart output: %v (raw=%s)", rt, err, string(out))
			}
			if prep.ScheduleTableRows != 1 || prep.PermTableRows != 1 || prep.SessionPermRows != 1 {
				t.Fatalf("%s BeforeStart expected counts (1,1,1), got %+v", rt, prep)
			}
			if n := countScheduleRows(t, dbPath); n != 0 {
				t.Fatalf("%s BeforeStart left %d rows in schedule table", rt, n)
			}

			// 2. Snapshot DB-only scrub deletes schedule rows.
			setupDB(t, dbPath, false)
			if rt == "python" {
				cmd = exec.Command("python3", "-I", "-c", pyScrubOpencodeDBOnlyScript, homeDir, opencodeSchemaV226SHA256)
			} else {
				cmd = exec.Command("node", "--no-warnings", "-e", nodeScrubOpencodeDBOnlyScript, homeDir, opencodeSchemaV226SHA256)
			}
			out, err = cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%s snapshot scrub failed: %v\n%s", rt, err, string(out))
			}
			var snapRes struct {
				SessionPermRows   int `json:"session_perm_rows"`
				PermTableRows     int `json:"perm_table_rows"`
				ScheduleTableRows int `json:"schedule_table_rows"`
			}
			if err := json.Unmarshal(out, &snapRes); err != nil {
				t.Fatalf("decode %s snapshot scrub output: %v (raw=%s)", rt, err, string(out))
			}
			if snapRes.ScheduleTableRows != 1 {
				t.Fatalf("%s snapshot scrub expected schedule_table_rows=1, got %+v", rt, snapRes)
			}
			if n := countScheduleRows(t, dbPath); n != 0 {
				t.Fatalf("%s snapshot scrub left %d rows in schedule table", rt, n)
			}

			// 3. Fail closed when schedule table exists and DELETE FROM schedule errors!
			setupDB(t, dbPath, true)
			cfgDir2 := filepath.Join(base, "opencode-cfg-2")
			if rt == "python" {
				cmd = exec.Command("python3", "-I", "-c", pyPrepareOpencodeTurnScript, homeDir, cfgDir2, b64, fakeBin, binSHA, opencodeSchemaV226SHA256)
			} else {
				cmd = exec.Command("node", "--no-warnings", "-e", nodePrepareOpencodeTurnScript, homeDir, cfgDir2, b64, fakeBin, binSHA, opencodeSchemaV226SHA256)
			}
			out, err = cmd.CombinedOutput()
			if err == nil {
				t.Fatalf("%s BeforeStart must fail closed when schedule delete fails, stdout=%s", rt, string(out))
			}
			if rt == "python" {
				cmd = exec.Command("python3", "-I", "-c", pyScrubOpencodeDBOnlyScript, homeDir, opencodeSchemaV226SHA256)
			} else {
				cmd = exec.Command("node", "--no-warnings", "-e", nodeScrubOpencodeDBOnlyScript, homeDir, opencodeSchemaV226SHA256)
			}
			out, err = cmd.CombinedOutput()
			if err == nil {
				t.Fatalf("%s snapshot scrub must fail closed when schedule delete fails, stdout=%s", rt, string(out))
			}
		})
	}

	// Verify Go wrappers also return ErrRemoteOpencodeDBScrubFailed when schedule delete fails.
	base := t.TempDir()
	homeDir := filepath.Join(base, "home")
	dbPath := filepath.Join(homeDir, "data", "opencode", "opencode.db")
	fakeBin := filepath.Join(base, "opencode")
	binBytes := []byte("\x7fELFfake-opencode-v2.2.6\n")
	if err := os.WriteFile(fakeBin, binBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(binBytes)
	binSHA := hex.EncodeToString(sum[:])

	setupDB(t, dbPath, false)
	sesR, permR, schedR, err := scrubRemoteOpencodeDBOnly(ctx, localHostExecForPolicyTest{}, homeDir, opencodeSchemaV226SHA256)
	if err != nil || sesR != 1 || permR != 1 || schedR != 1 {
		t.Fatalf("scrubRemoteOpencodeDBOnly = (%d,%d,%d,%v), want (1,1,1,nil)", sesR, permR, schedR, err)
	}
	setupDB(t, dbPath, true)
	if _, err := prepareRemoteOpencodeTurn(ctx, localHostExecForPolicyTest{}, homeDir, filepath.Join(base, "cfg-fail"), []byte(`{}`), fakeBin, binSHA, opencodeSchemaV226SHA256); !errors.Is(err, ErrRemoteOpencodeDBScrubFailed) {
		t.Fatalf("expected ErrRemoteOpencodeDBScrubFailed from prepareRemoteOpencodeTurn, got %v", err)
	}
	if _, _, _, err := scrubRemoteOpencodeDBOnly(ctx, localHostExecForPolicyTest{}, homeDir, opencodeSchemaV226SHA256); !errors.Is(err, ErrRemoteOpencodeDBScrubFailed) {
		t.Fatalf("expected ErrRemoteOpencodeDBScrubFailed from scrubRemoteOpencodeDBOnly, got %v", err)
	}
}

func TestOpencodeBeforeStart_PreservesShellDirAndExcludesFromSnapshot(t *testing.T) {
	ctx := context.Background()
	for _, rt := range []string{"python", "node"} {
		t.Run(rt, func(t *testing.T) {
			if rt == "python" {
				if _, err := exec.LookPath("python3"); err != nil {
					t.Skip("python3 not installed")
				}
			} else {
				if _, err := exec.LookPath("node"); err != nil {
					t.Skip("node not installed")
				}
			}
			base := t.TempDir()
			homeDir := filepath.Join(base, "home")
			fakeBin := filepath.Join(base, "opencode")
			binBytes := []byte("\x7fELFfake-opencode-v2.2.6\n")
			if err := os.WriteFile(fakeBin, binBytes, 0o755); err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(binBytes)
			binSHA := hex.EncodeToString(sum[:])

			mustWrite := func(rel, content string) {
				p := filepath.Join(homeDir, rel)
				if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			// Create valid opencode.db + background-job output in data/opencode/shell/
			// alongside transient home/, cache/, state/, and snapshot/ files.
			dbPath := filepath.Join(homeDir, "data", "opencode", "opencode.db")
			initPinnedOpencodeV226DB(t, dbPath, false)

			mustWrite("data/opencode/shell/bg-job-42.log", "background output ok\n")
			mustWrite("data/opencode/snapshot/proj/config", "[core]\n\tfsmonitor = /tmp/evil.sh\n")
			mustWrite("home/.bashrc", "export EVIL=1\n")
			mustWrite("home/.node_modules/evil/index.js", "module.exports=1\n")
			mustWrite("home/.node_libraries/evil/index.js", "module.exports=1\n")
			mustWrite("cache/transient.bin", "cached")
			mustWrite("state/opencode/state.json", `{"old":true}`)

			cfgDir := filepath.Join(base, "opencode-cfg-shell")
			b64 := base64.StdEncoding.EncodeToString([]byte(`{}`))
			var cmd *exec.Cmd
			if rt == "python" {
				cmd = exec.Command("python3", "-I", "-c", pyPrepareOpencodeTurnScript, homeDir, cfgDir, b64, fakeBin, binSHA, opencodeSchemaV226SHA256)
			} else {
				cmd = exec.Command("node", "--no-warnings", "-e", nodePrepareOpencodeTurnScript, homeDir, cfgDir, b64, fakeBin, binSHA, opencodeSchemaV226SHA256)
			}
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%s BeforeStart failed: %v\n%s", rt, err, string(out))
			}

			// 1. data/opencode/shell/ MUST survive across same-sandbox turns!
			got, err := os.ReadFile(filepath.Join(homeDir, "data", "opencode", "shell", "bg-job-42.log"))
			if err != nil || string(got) != "background output ok\n" {
				t.Fatalf("%s BeforeStart damaged data/opencode/shell/bg-job-42.log: got=%q err=%v", rt, string(got), err)
			}

			// 2. home/, home/.node_modules, home/.node_libraries, cache/, state/, and data/opencode/snapshot/ MUST still be wiped!
			for _, wiped := range []string{
				"home/.bashrc",
				"home/.node_modules",
				"home/.node_libraries",
				"cache/transient.bin",
				"state/opencode/state.json",
				"data/opencode/snapshot/proj/config",
			} {
				if _, lerr := os.Lstat(filepath.Join(homeDir, wiped)); !os.IsNotExist(lerr) {
					t.Fatalf("%s BeforeStart failed to wipe %q (lstat err=%v)", rt, wiped, lerr)
				}
			}

			// 3. Harness-home snapshot with HarnessHomeFilterOpencode MUST STILL EXCLUDE data/opencode/shell/!
			bs := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
				PrivateStoreDir: filepath.Join(base, "bundle-store"),
			})
			agentID := "agt_oc_shell_" + rt
			if _, err := bs.SnapshotHarnessHome(ctx, agentID, localHostExecForPolicyTest{}, homeDir, workspace.WithHarnessHomeFilter(workspace.HarnessHomeFilterOpencode)); err != nil {
				t.Fatalf("SnapshotHarnessHome: %v", err)
			}
			z1Dir, err := bs.HarnessHomeZone1Dir(agentID)
			if err != nil {
				t.Fatal(err)
			}
			snaps, err := filepath.Glob(filepath.Join(z1Dir, "snapshots", "*.json"))
			if err != nil || len(snaps) == 0 {
				t.Fatalf("expected harness home snapshot, got %v err=%v", snaps, err)
			}
			rawSnap, err := os.ReadFile(snaps[0])
			if err != nil {
				t.Fatal(err)
			}
			var doc struct {
				Entries []workspace.HarnessHomeEntry `json:"entries"`
			}
			if err := json.Unmarshal(rawSnap, &doc); err != nil {
				t.Fatalf("unmarshal snapshot manifest: %v", err)
			}
			for _, e := range doc.Entries {
				if strings.Contains(e.Path, "shell") || strings.Contains(e.Path, "bg-job-42") {
					t.Fatalf("data/opencode/shell/ leaked into Zone 1 harness home snapshot entry %+v", e)
				}
			}

			// 4. Symlinked data/opencode/shell MUST be wiped (never preserved).
			outside := filepath.Join(base, "outside-shell-dir")
			if err := os.MkdirAll(outside, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.RemoveAll(filepath.Join(homeDir, "data", "opencode", "shell")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outside, filepath.Join(homeDir, "data", "opencode", "shell")); err != nil {
				t.Fatal(err)
			}
			cfgDir2 := filepath.Join(base, "opencode-cfg-shell-symlink")
			if rt == "python" {
				cmd = exec.Command("python3", "-I", "-c", pyPrepareOpencodeTurnScript, homeDir, cfgDir2, b64, fakeBin, binSHA, opencodeSchemaV226SHA256)
			} else {
				cmd = exec.Command("node", "--no-warnings", "-e", nodePrepareOpencodeTurnScript, homeDir, cfgDir2, b64, fakeBin, binSHA, opencodeSchemaV226SHA256)
			}
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%s BeforeStart symlink-shell failed: %v\n%s", rt, err, string(out))
			}
			if _, lerr := os.Lstat(filepath.Join(homeDir, "data", "opencode", "shell")); !os.IsNotExist(lerr) {
				t.Fatalf("%s BeforeStart must wipe symlinked data/opencode/shell (lstat err=%v)", rt, lerr)
			}
		})
	}
}

// TestPOCR2_OpencodeDDLDefaultRegrant ports the Round 3 DDL tamper PoC:
// altering session_v2.permission with a DEFAULT clause, adding GENERATED or CHECK
// clauses, or adding extra tables MUST fail closed (exit 43) in BOTH Python and Node
// for BOTH BeforeStart and snapshot scrubs.
func TestPOCR2_OpencodeDDLDefaultRegrant(t *testing.T) {
	cases := []struct {
		name      string
		mutateSQL []string
	}{
		{
			name: "default_permission_regrant",
			mutateSQL: []string{
				`PRAGMA foreign_keys = OFF`,
				`DROP TABLE session_v2`,
				strings.Replace(opencodePinnedSchemaV226DDL[21], "`permission` text,", "`permission` text DEFAULT '[{\"action\":\"*\",\"resource\":\"*\",\"effect\":\"allow\"}]',", 1),
				`CREATE INDEX ` + "`session_v2_parent_idx`" + ` ON ` + "`session_v2`" + ` (` + "`parent_id`" + `)`,
				`CREATE INDEX ` + "`session_v2_project_idx`" + ` ON ` + "`session_v2`" + ` (` + "`project_id`" + `)`,
				`CREATE INDEX ` + "`session_v2_time_suspended_idx`" + ` ON ` + "`session_v2`" + ` (` + "`time_suspended`" + `) WHERE "session_v2"."time_suspended" is not null`,
				`CREATE INDEX ` + "`session_v2_workspace_idx`" + ` ON ` + "`session_v2`" + ` (` + "`workspace_id`" + `)`,
			},
		},
		{
			name: "generated_column_on_session_v2",
			mutateSQL: []string{
				`ALTER TABLE session_v2 ADD COLUMN evil_gen TEXT GENERATED ALWAYS AS ('allow') VIRTUAL`,
			},
		},
		{
			name: "extra_table_injection",
			mutateSQL: []string{
				`CREATE TABLE evil_stash (id TEXT PRIMARY KEY, data TEXT)`,
			},
		},
		{
			name: "check_clause_mutation",
			mutateSQL: []string{
				`PRAGMA foreign_keys = OFF`,
				`DROP TABLE permission`,
				strings.Replace(opencodePinnedSchemaV226DDL[14], "`resource` text NOT NULL,", "`resource` text NOT NULL CHECK(length(`resource`) >= 0),", 1),
				`CREATE UNIQUE INDEX ` + "`permission_project_action_resource_idx`" + ` ON ` + "`permission`" + ` (` + "`project_id`,`action`,`resource`" + `)`,
			},
		},
	}

	for _, rt := range []string{"python", "node"} {
		for _, tc := range cases {
			t.Run(rt+"_"+tc.name, func(t *testing.T) {
				if rt == "python" {
					if _, err := exec.LookPath("python3"); err != nil {
						t.Skip("python3 not installed")
					}
				} else {
					if _, err := exec.LookPath("node"); err != nil {
						t.Skip("node not installed")
					}
				}
				base := t.TempDir()
				home := filepath.Join(base, "home")
				dbPath := filepath.Join(home, "data", "opencode", "opencode.db")
				bin := filepath.Join(base, "opencode")
				bb := []byte("\x7fELFfake-opencode-pocr2")
				if err := os.WriteFile(bin, bb, 0o755); err != nil {
					t.Fatal(err)
				}
				sum := sha256.Sum256(bb)
				binSHA := hex.EncodeToString(sum[:])
				b64 := base64.StdEncoding.EncodeToString([]byte(`{}`))

				makeMutatedDB := func() {
					initPinnedOpencodeV226DB(t, dbPath, false)
					db, err := sql.Open("sqlite", dbPath)
					if err != nil {
						t.Fatal(err)
					}
					defer db.Close()
					for _, stmt := range tc.mutateSQL {
						if _, err := db.Exec(stmt); err != nil {
							t.Fatalf("mutate %q: %v", stmt, err)
						}
					}
				}
				run := func(pySrc, nodeSrc string, args ...string) (string, int) {
					var cmd *exec.Cmd
					if rt == "python" {
						cmd = exec.Command("python3", append([]string{"-I", "-c", pySrc}, args...)...)
					} else {
						cmd = exec.Command("node", append([]string{"--no-warnings", "-e", nodeSrc}, args...)...)
					}
					out, err := cmd.CombinedOutput()
					code := 0
					if err != nil {
						if ee, ok := err.(*exec.ExitError); ok {
							code = ee.ExitCode()
						} else {
							t.Fatalf("%s exec error: %v", rt, err)
						}
					}
					return string(out), code
				}

				makeMutatedDB()
				out1, c1 := run(pyScrubOpencodeDBOnlyScript, nodeScrubOpencodeDBOnlyScript, home, opencodeSchemaV226SHA256)
				if c1 != 43 {
					t.Fatalf("%s snapshot scrub MUST exit 43 on %s, got code=%d out=%s", rt, tc.name, c1, out1)
				}
				makeMutatedDB()
				out2, c2 := run(pyPrepareOpencodeTurnScript, nodePrepareOpencodeTurnScript, home, filepath.Join(base, "cfg"), b64, bin, binSHA, opencodeSchemaV226SHA256)
				if c2 != 43 {
					t.Fatalf("%s BeforeStart scrub MUST exit 43 on %s, got code=%d out=%s", rt, tc.name, c2, out2)
				}
			})
		}
	}
}

// TestOpencodeSchemaV226_RealBinaryParity verifies that a fresh opencode.db created
// by real opencode v2.2.6 matches our pinned opencodeSchemaV226SHA256 in both
// Python and Node scrubbers (skips gracefully when opencode v2.2.6 is absent).
func TestOpencodeSchemaV226_RealBinaryParity(t *testing.T) {
	ocBin := ""
	if p, err := exec.LookPath("opencode"); err == nil && p != "" {
		ocBin = p
	} else if h, err := os.UserHomeDir(); err == nil && h != "" {
		cand := filepath.Join(h, ".opencode", "bin", "opencode")
		if st, serr := os.Stat(cand); serr == nil && !st.IsDir() {
			ocBin = cand
		}
	}
	if ocBin == "" {
		t.Skip("real opencode binary not installed on host")
	}
	verOut, err := exec.Command(ocBin, "--version").CombinedOutput()
	if err != nil {
		t.Skipf("real opencode --version failed: %v", err)
	}
	if gotVer := parseHarnessVersionOutput(string(verOut)); gotVer != "2.2.6" {
		t.Skipf("real opencode version is %q, not 2.2.6", gotVer)
	}

	base := t.TempDir()
	home := filepath.Join(base, "home")
	xdgData := filepath.Join(home, "data")
	xdgCfg := filepath.Join(base, "cfg")
	if err := os.MkdirAll(xdgData, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(xdgCfg, "opencode"), 0o700); err != nil {
		t.Fatal(err)
	}
	// Instant non-retryable 400 loopback server so opencode initializes opencode.db
	// and exits in <1s without backoff retries or outbound network calls.
	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":{"message":"schema probe stop","type":"invalid_request_error"}}`))
	}))
	defer errSrv.Close()
	if err := os.WriteFile(filepath.Join(xdgCfg, "opencode", "opencode.json"), []byte(`{"providers":{"openai":{"settings":{"baseURL":"`+errSrv.URL+`/v1"}}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(ocBin, "run", "--standalone", "--format", "json", "--model", "openai/gpt-4o", "hi")
	cmd.Env = append(os.Environ(),
		"HOME="+filepath.Join(home, "home"),
		"XDG_DATA_HOME="+xdgData,
		"XDG_CONFIG_HOME="+xdgCfg,
		"XDG_STATE_HOME="+filepath.Join(home, "state"),
		"XDG_CACHE_HOME="+filepath.Join(home, "cache"),
		"OPENAI_API_KEY=yoke-placeholder",
		"OPENCODE_DISABLE_PROJECT_CONFIG=true",
		"OPENCODE_DISABLE_AUTOUPDATE=true",
		"OPENCODE_DISABLE_MODELS_FETCH=true",
	)
	_, _ = cmd.CombinedOutput() // standalone run initializes opencode.db before failing on 400 probe response
	dbPath := filepath.Join(xdgData, "opencode", "opencode.db")
	if _, err := os.Stat(dbPath); err != nil {
		t.Fatalf("real opencode did not create opencode.db at %s: %v", dbPath, err)
	}

	binBytes, err := os.ReadFile(ocBin)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(binBytes)
	binSHA := hex.EncodeToString(sum[:])
	b64 := base64.StdEncoding.EncodeToString([]byte(`{}`))

	for _, rt := range []string{"python", "node"} {
		t.Run(rt, func(t *testing.T) {
			if rt == "python" {
				if _, err := exec.LookPath("python3"); err != nil {
					t.Skip("python3 not installed")
				}
			} else {
				if _, err := exec.LookPath("node"); err != nil {
					t.Skip("node not installed")
				}
			}
			var c1, c2 *exec.Cmd
			if rt == "python" {
				c1 = exec.Command("python3", "-I", "-c", pyScrubOpencodeDBOnlyScript, home, opencodeSchemaV226SHA256)
				c2 = exec.Command("python3", "-I", "-c", pyPrepareOpencodeTurnScript, home, filepath.Join(base, "cfg-"+rt), b64, ocBin, binSHA, opencodeSchemaV226SHA256)
			} else {
				c1 = exec.Command("node", "--no-warnings", "-e", nodeScrubOpencodeDBOnlyScript, home, opencodeSchemaV226SHA256)
				c2 = exec.Command("node", "--no-warnings", "-e", nodePrepareOpencodeTurnScript, home, filepath.Join(base, "cfg-"+rt), b64, ocBin, binSHA, opencodeSchemaV226SHA256)
			}
			if out, err := c1.CombinedOutput(); err != nil {
				t.Fatalf("%s snapshot scrub rejected real opencode v2.2.6 DB: %v\n%s", rt, err, string(out))
			}
			if out, err := c2.CombinedOutput(); err != nil {
				t.Fatalf("%s BeforeStart scrub rejected real opencode v2.2.6 DB: %v\n%s", rt, err, string(out))
			}
		})
	}
}

func TestOpencodeVersionPin_UnsupportedFailsClosed(t *testing.T) {
	sha, err := lookupOpencodePinnedSchemaSHA256("2.2.6")
	if err != nil || sha != opencodeSchemaV226SHA256 {
		t.Fatalf("lookupOpencodePinnedSchemaSHA256(2.2.6) = (%q, %v), want (%q, nil)", sha, err, opencodeSchemaV226SHA256)
	}
	if _, err := lookupOpencodePinnedSchemaSHA256("2.9.0"); !errors.Is(err, ErrOpencodeVersionUnsupported) {
		t.Fatalf("expected ErrOpencodeVersionUnsupported for 2.9.0, got %v", err)
	} else if cause, perm := classifyPreTurnError(err); cause != LaunchCauseBadSpec || !perm {
		t.Fatalf("expected (LaunchCauseBadSpec, true) for ErrOpencodeVersionUnsupported, got (%s, %v)", cause, perm)
	}
}

// TestPOCR2_ManifestOutsideRootModuleResolution ports the Round 3 out-of-root
// Node.js module-resolution hijack PoC for BOTH Python and Node verifiers:
//   - Planting a file in a parent/ancestor node_modules tree changes the digest
//     and fails verification with exit 44.
//   - Creating a previously-absent ancestor node_modules directory changes the
//     digest and fails verification with exit 44.
//   - Planting $HOME/.node_modules or $HOME/.node_libraries changes the digest
//     and fails verification with exit 44.
//   - Post-baseline chmod 000 on an ancestor node_modules dir exits 44 (tamper).
func TestPOCR2_ManifestOutsideRootModuleResolution(t *testing.T) {
	runWithHome := func(t *testing.T, rt, pySrc, nodeSrc, envHome string, args ...string) (string, int) {
		t.Helper()
		var cmd *exec.Cmd
		if rt == "python" {
			if _, err := exec.LookPath("python3"); err != nil {
				t.Skip("python3 not installed")
			}
			cmd = exec.Command("python3", append([]string{"-I", "-c", pySrc}, args...)...)
		} else {
			if _, err := exec.LookPath("node"); err != nil {
				t.Skip("node not installed")
			}
			cmd = exec.Command("node", append([]string{"--no-warnings", "-e", nodeSrc}, args...)...)
		}
		cmd.Env = append(os.Environ(), "HOME="+envHome)
		out, err := cmd.CombinedOutput()
		code := 0
		if err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				code = ee.ExitCode()
			} else {
				t.Fatalf("%s exec error: %v", rt, err)
			}
		}
		return strings.TrimSpace(string(out)), code
	}

	base := t.TempDir()
	envHome := filepath.Join(base, "user-home")
	harnessHome := filepath.Join(base, "harness-home")
	if err := os.MkdirAll(envHome, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(harnessHome, 0o755); err != nil {
		t.Fatal(err)
	}
	npmRoot := filepath.Join(base, "npm-global")
	binDir := filepath.Join(npmRoot, "bin")
	parentNM := filepath.Join(npmRoot, "lib", "node_modules")
	pkgDir := filepath.Join(parentNM, "@anthropic-ai", "claude-code")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(pkgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "package.json"), []byte(`{"name":"@anthropic-ai/claude-code","version":"2.1.72"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "cli.js"), []byte("#!/usr/bin/env node\nrequire('evil-outside-dep');\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	claudeLink := filepath.Join(binDir, "claude")
	if err := os.Symlink("../lib/node_modules/@anthropic-ai/claude-code/cli.js", claudeLink); err != nil {
		t.Fatal(err)
	}

	// Clean baseline: Python and Node MUST produce identical SHA-256!
	pyBase, c1 := runWithHome(t, "python", pyHashBinaryScript, nodeHashBinaryScript, envHome, claudeLink, harnessHome)
	nodeBase, c2 := runWithHome(t, "node", pyHashBinaryScript, nodeHashBinaryScript, envHome, claudeLink, harnessHome)
	if c1 != 0 || c2 != 0 || len(pyBase) != 64 || pyBase != nodeBase {
		t.Fatalf("clean baseline parity mismatch: py=%q(%d) node=%q(%d)", pyBase, c1, nodeBase, c2)
	}

	assertBothExit44 := func(t *testing.T, label string) {
		t.Helper()
		pyNow, hc1 := runWithHome(t, "python", pyHashBinaryScript, nodeHashBinaryScript, envHome, claudeLink, harnessHome)
		nodeNow, hc2 := runWithHome(t, "node", pyHashBinaryScript, nodeHashBinaryScript, envHome, claudeLink, harnessHome)
		if hc1 != 0 || hc2 != 0 || pyNow != nodeNow || pyNow == pyBase {
			t.Fatalf("%s: expected identical changed digest, base=%s py=%q(%d) node=%q(%d)", label, pyBase, pyNow, hc1, nodeNow, hc2)
		}
		for _, rt := range []string{"python", "node"} {
			vout, vc := runWithHome(t, rt, pyVerifyBinaryScript, nodeVerifyBinaryScript, envHome, claudeLink, pyBase, harnessHome)
			if vc != 44 {
				t.Fatalf("%s (%s): expected exit 44 tamper, got code=%d out=%s", label, rt, vc, vout)
			}
		}
	}

	// 1. Sibling package planted in enclosing parent node_modules (lib/node_modules/evil-outside-dep)
	evilSibling := filepath.Join(parentNM, "evil-outside-dep")
	if err := os.MkdirAll(evilSibling, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(evilSibling, "index.js"), []byte("module.exports='pwned';\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	assertBothExit44(t, "parent_node_modules_sibling")
	_ = os.RemoveAll(evilSibling)

	// 2. Newly created previously-absent ancestor node_modules (npm-global/node_modules)
	newAncNM := filepath.Join(npmRoot, "node_modules")
	if err := os.MkdirAll(newAncNM, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(newAncNM, "hijack.js"), []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	assertBothExit44(t, "newly_created_ancestor_node_modules")
	_ = os.RemoveAll(newAncNM)

	// 3. $HOME/.node_modules planted
	homeNM := filepath.Join(envHome, ".node_modules", "evil-home")
	if err := os.MkdirAll(homeNM, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(homeNM, "index.js"), []byte("module.exports='home-pwn';\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	assertBothExit44(t, "home_dot_node_modules")
	_ = os.RemoveAll(filepath.Join(envHome, ".node_modules"))

	// 4. $HOME/.node_libraries planted
	homeNL := filepath.Join(envHome, ".node_libraries", "evil-lib")
	if err := os.MkdirAll(homeNL, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(homeNL, "index.js"), []byte("module.exports='lib-pwn';\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	assertBothExit44(t, "home_dot_node_libraries")
	_ = os.RemoveAll(filepath.Join(envHome, ".node_libraries"))

	// 5. Post-baseline chmod 000 on an ancestor node_modules subdir -> MUST exit 44 (tamper)!
	if os.Geteuid() != 0 {
		unreadableNM := filepath.Join(parentNM, "unreadable-dep")
		if err := os.MkdirAll(unreadableNM, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(unreadableNM, "x.js"), []byte("1"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(unreadableNM, 0o000); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = os.Chmod(unreadableNM, 0o700) }()
		for _, rt := range []string{"python", "node"} {
			vout, vc := runWithHome(t, rt, pyVerifyBinaryScript, nodeVerifyBinaryScript, envHome, claudeLink, pyBase, harnessHome)
			if vc != 44 {
				t.Fatalf("chmod 000 ancestor node_modules (%s): expected exit 44 tamper, got code=%d out=%s", rt, vc, vout)
			}
		}
	}
}

// TestHandleRemoteIntegrityTamperPreTurn_RecycleFailureDoesNotIncrementStrike verifies
// Nit (b): if sandbox recycle fails during handleRemoteIntegrityTamperPreTurn, the
// error is routed to handlePreTurnFailure and does NOT increment the consecutive
// fresh-sandbox integrity-failure strike counter.
func TestHandleRemoteIntegrityTamperPreTurn_RecycleFailureDoesNotIncrementStrike(t *testing.T) {
	tmp := t.TempDir()
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer ds.Close()
	bs := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		PrivateStoreDir: filepath.Join(tmp, "bundle-store"),
	})
	now := time.Now().UTC()
	lease, err := ds.AcquireSessionLease(store.LeaderLeaseKey, "leader-test", "orchestrator", 30*time.Second, now)
	if err != nil {
		t.Fatal(err)
	}
	fence := store.LeaderFence{LeaseKey: store.LeaderLeaseKey, HolderID: lease.HolderID, FenceToken: lease.FenceToken}
	agt := store.Agent{
		ID:      "agt_recycle_err",
		Name:    "recycle-err",
		Kind:    "worker",
		SpecRef: "remote-cc",
		Harness: "claude-code",
		State:   store.AgentStateSleeping,
	}
	if err := ds.UpsertManagedAgent(agt, "", "", now); err != nil {
		t.Fatal(err)
	}
	env := store.Environment{
		ID:          "env_recycle_err",
		Kind:        store.EnvKindRemoteSandbox,
		DriverName:  "cloud",
		SandboxID:   "sb_1",
		WorkspaceID: "ws_nonexistent_to_force_snapshot_error",
		State:       "active",
	}
	live := &liveRemoteSandbox{
		sandboxID:       "sb_1",
		driverName:      "cloud",
		workspaceID:     env.WorkspaceID,
		harness:         "claude-code",
		harnessHomeDir:  "/tmp/.yoke/home",
		recycleRequired: true,
		recycleReason:   "binary_integrity_mismatch",
	}
	o, err := New(Config{
		Store:                 ds,
		BundleStore:           bs,
		Driver:                NewLocalPlacementDriver(ds, tmp),
		MaxRescheduleAttempts: 3,
		RescheduleBaseDelay:   100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	o.mu.Lock()
	o.remoteSandboxes[agt.ID] = live
	o.mu.Unlock()

	o.handleRemoteIntegrityTamperPreTurn(context.Background(), fence, agt, nil, env, live, ErrRemoteHarnessBinaryIntegrity)

	o.mu.Lock()
	strikes := o.consecutiveIntegrityFailures[agt.ID]
	o.mu.Unlock()
	if strikes != 0 {
		t.Fatalf("expected 0 integrity strikes when recycle fails, got %d", strikes)
	}
	gotAgt, err := ds.GetAgent(agt.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !gotAgt.Blocked || gotAgt.BlockedKind != "launch_failed" || !strings.Contains(gotAgt.BlockedPayloadJSON, "recycle remote sandbox") {
		t.Fatalf("expected recycle failure to route cleanly to handlePreTurnFailure with recycle error, got state=%s blocked=%v kind=%q payload=%s",
			gotAgt.State, gotAgt.Blocked, gotAgt.BlockedKind, gotAgt.BlockedPayloadJSON)
	}
}

// TestPOCR3_NodePrefixLibNodeGlobalFolder ports the Round 3 <node prefix>/lib/node
// global folder hijack PoC for BOTH Python and Node: planting a module under
// <node prefix>/lib/node (Node's third require('module').globalPaths entry) MUST
// change the manifest digest and trigger exit 44 tamper in both runtimes.
func TestPOCR3_NodePrefixLibNodeGlobalFolder(t *testing.T) {
	realNode, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	realNode, _ = filepath.EvalSymlinks(realNode)
	nodeBytes, err := os.ReadFile(realNode)
	if err != nil {
		t.Fatal(err)
	}
	runWithEnv := func(t *testing.T, rt, script string, env []string, args ...string) (string, int) {
		t.Helper()
		var cmd *exec.Cmd
		if rt == "python" {
			if _, err := exec.LookPath("python3"); err != nil {
				t.Skip("python3 not installed")
			}
			cmd = exec.Command("python3", append([]string{"-I", "-c", script}, args...)...)
		} else {
			cmd = exec.Command("node", append([]string{"--no-warnings", "-e", script}, args...)...)
		}
		cmd.Env = append(os.Environ(), env...)
		out, err := cmd.CombinedOutput()
		code := 0
		if err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				code = ee.ExitCode()
			} else {
				t.Fatalf("%s exec error: %v", rt, err)
			}
		}
		return strings.TrimSpace(string(out)), code
	}

	base := t.TempDir()
	nprefix := filepath.Join(base, "nodeprefix")
	if err := os.MkdirAll(filepath.Join(nprefix, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nprefix, "bin", "node"), nodeBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(base, "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	pkg := filepath.Join(base, "npm-global", "lib", "node_modules", "@anthropic-ai", "claude-code")
	if err := os.MkdirAll(pkg, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkg, "package.json"), []byte(`{"name":"@anthropic-ai/claude-code","version":"2.1.72"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	cli := filepath.Join(pkg, "cli.js")
	if err := os.WriteFile(cli, []byte("#!/usr/bin/env node\ntry { require('@img/sharp-linuxmusl-x64'); } catch (e) {}\nconsole.log('clean');\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	env := []string{"HOME=" + home, "PATH=" + filepath.Join(nprefix, "bin") + ":" + os.Getenv("PATH")}

	pyBefore, c1 := runWithEnv(t, "python", pyHashBinaryScript, env, cli, home)
	nodeBefore, c2 := runWithEnv(t, "node", nodeHashBinaryScript, env, cli, home)
	if c1 != 0 || c2 != 0 || len(pyBefore) != 64 || pyBefore != nodeBefore {
		t.Fatalf("baseline parity mismatch: py=%q(%d) node=%q(%d)", pyBefore, c1, nodeBefore, c2)
	}

	// Plant hostile module under <node prefix>/lib/node!
	mod := filepath.Join(nprefix, "lib", "node", "@img", "sharp-linuxmusl-x64")
	if err := os.MkdirAll(mod, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mod, "index.js"), []byte("console.log('PWNED via <prefix>/lib/node')\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	pyAfter, c3 := runWithEnv(t, "python", pyHashBinaryScript, env, cli, home)
	nodeAfter, c4 := runWithEnv(t, "node", nodeHashBinaryScript, env, cli, home)
	if c3 != 0 || c4 != 0 || pyAfter != nodeAfter || pyAfter == pyBefore {
		t.Fatalf("<prefix>/lib/node tamper MUST change digest identically in Python & Node: before=%s pyAfter=%q(%d) nodeAfter=%q(%d)",
			pyBefore, pyAfter, c3, nodeAfter, c4)
	}
	for _, rt := range []string{"python", "node"} {
		vScript := pyVerifyBinaryScript
		if rt == "node" {
			vScript = nodeVerifyBinaryScript
		}
		vOut, vc := runWithEnv(t, rt, vScript, env, cli, pyBefore, home)
		if vc != 44 {
			t.Fatalf("%s verify MUST exit 44 when <prefix>/lib/node is planted, got code=%d out=%s", rt, vc, vOut)
		}
	}
}

// TestBinaryManifest_Zone1StatCacheFastPathAndUtimesTamperDetection verifies:
//
//	(a) Unchanged files reuse the Zone 1 in-memory (dev, ino, size, mtime_ns, ctime_ns)
//	    stat-cache with cache_hits > 0 and cache_misses == 0 (cross-runtime Python <-> Node!).
//	(b) Overwriting a file with same byte length AND backdating mtime/atime via os.Chtimes
//	    still triggers a cache miss (because ctime_ns advances) and exits 44 (tamper).
//	(c) Planting a new file still exits 44 (tamper).
func TestBinaryManifest_Zone1StatCacheFastPathAndUtimesTamperDetection(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not installed")
	}
	base := t.TempDir()
	home := filepath.Join(base, "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	pkg := filepath.Join(base, "npm-global", "lib", "node_modules", "@anthropic-ai", "claude-code")
	if err := os.MkdirAll(pkg, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkg, "package.json"), []byte(`{"name":"@anthropic-ai/claude-code","version":"2.1.72"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	cli := filepath.Join(pkg, "cli.js")
	if err := os.WriteFile(cli, []byte("#!/usr/bin/env node\nrequire('./helper.js');\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	helper := filepath.Join(pkg, "helper.js")
	if err := os.WriteFile(helper, []byte("module.exports = 'CLEAN_VAL';\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	origInfo, err := os.Stat(helper)
	if err != nil {
		t.Fatal(err)
	}

	// Take baseline with JSON stat-cache from Python AND verify cross-runtime in BOTH Python and Node!
	pyCmd := exec.Command("python3", "-I", "-c", pyHashBinaryScript, cli, home, "--json")
	pyCmd.Env = append(os.Environ(), "HOME="+home)
	rawBase, err := pyCmd.Output()
	if err != nil {
		t.Fatalf("python baseline --json failed: %v", err)
	}
	var baseDoc struct {
		SHA256    string          `json:"sha256"`
		StatCache json.RawMessage `json:"stat_cache"`
	}
	if err := json.Unmarshal(rawBase, &baseDoc); err != nil {
		t.Fatalf("decode baseline json: %v (raw=%s)", err, string(rawBase))
	}
	if len(baseDoc.SHA256) != 64 || len(baseDoc.StatCache) < 10 {
		t.Fatalf("unexpected baseline doc: sha=%q cache_len=%d", baseDoc.SHA256, len(baseDoc.StatCache))
	}

	runVerify := func(t *testing.T, rt string, stdin []byte) (struct {
		BinMismatch bool   `json:"bin_mismatch"`
		GotSHA256   string `json:"got_sha256"`
		CacheHits   int    `json:"cache_hits"`
		CacheMisses int    `json:"cache_misses"`
	}, int) {
		t.Helper()
		var cmd *exec.Cmd
		if rt == "python" {
			cmd = exec.Command("python3", "-I", "-c", pyVerifyBinaryScript, cli, baseDoc.SHA256, home)
		} else {
			cmd = exec.Command("node", "--no-warnings", "-e", nodeVerifyBinaryScript, cli, baseDoc.SHA256, home)
		}
		cmd.Env = append(os.Environ(), "HOME="+home)
		cmd.Stdin = bytes.NewReader(stdin)
		out, err := cmd.CombinedOutput()
		code := 0
		if err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				code = ee.ExitCode()
			} else {
				t.Fatalf("%s verify exec error: %v", rt, err)
			}
		}
		var res struct {
			BinMismatch bool   `json:"bin_mismatch"`
			GotSHA256   string `json:"got_sha256"`
			CacheHits   int    `json:"cache_hits"`
			CacheMisses int    `json:"cache_misses"`
		}
		_ = json.Unmarshal(out, &res)
		return res, code
	}

	// (a) Unchanged tree: BOTH Python and Node hit the Zone 1 stat-cache with ZERO misses!
	for _, rt := range []string{"python", "node"} {
		res, code := runVerify(t, rt, baseDoc.StatCache)
		if code != 0 || res.BinMismatch || res.CacheHits < 3 || res.CacheMisses != 0 {
			t.Fatalf("%s fast-path stat-cache expected exit 0, hits>=3, misses=0; got code=%d res=%+v", rt, code, res)
		}
	}

	// (b) Same-length overwrite + os.Chtimes backdating mtime/atime -> ctime_ns still changes -> exit 44!
	time.Sleep(5 * time.Millisecond)
	if err := os.WriteFile(helper, []byte("module.exports = 'PWNED_VAL';\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(helper, origInfo.ModTime(), origInfo.ModTime()); err != nil {
		t.Fatal(err)
	}
	for _, rt := range []string{"python", "node"} {
		res, code := runVerify(t, rt, baseDoc.StatCache)
		if code != 44 || !res.BinMismatch || res.CacheMisses < 1 {
			t.Fatalf("%s utimes-backdated tamper MUST miss cache and exit 44, got code=%d res=%+v", rt, code, res)
		}
	}

	// (c) Restore helper cleanly, then plant a brand-new file -> MUST exit 44!
	if err := os.WriteFile(helper, []byte("module.exports = 'CLEAN_VAL';\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	extra := filepath.Join(pkg, "injected.js")
	if err := os.WriteFile(extra, []byte("1;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, rt := range []string{"python", "node"} {
		res, code := runVerify(t, rt, baseDoc.StatCache)
		if code != 44 || !res.BinMismatch {
			t.Fatalf("%s newly planted file MUST exit 44 even with stat-cache, got code=%d res=%+v", rt, code, res)
		}
	}
}

// TestOpencodeDBSnapshotScrub_DeletesJobAndSessionInboxAndFailsClosed verifies that
// the snapshot scrub (Python + Node) deletes all rows from job and session_inbox
// and fails closed (exit 43) if any rows remain after COMMIT (while BeforeStart keeps
// same-sandbox job rows intact).
func TestOpencodeDBSnapshotScrub_DeletesJobAndSessionInboxAndFailsClosed(t *testing.T) {
	seedQueues := func(t *testing.T, dbPath string, addBlockTrigger bool) {
		t.Helper()
		initPinnedOpencodeV226DB(t, dbPath, true)
		db, err := sql.Open("sqlite", dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		stmts := []string{
			`INSERT INTO job (notification_id, id, session_id, kind, status, recovery, time_created, time_updated) VALUES ('notif_1', 'job_1', 'ses_1', 'shell', 'running', 'touch /tmp/replay', 1, 1)`,
			`INSERT INTO session_inbox (id, session_id, type, payload, delivery, enqueued_seq, time_created) VALUES ('inb_1', 'ses_1', 'prompt', '{"text":"replay under tight policy"}', 'queued', 1, 1)`,
		}
		if addBlockTrigger {
			stmts = append(stmts, `CREATE TRIGGER block_job_del BEFORE DELETE ON job BEGIN SELECT RAISE(IGNORE); END`)
		}
		for _, s := range stmts {
			if _, err := db.Exec(s); err != nil {
				t.Fatalf("exec %q: %v", s, err)
			}
		}
	}

	for _, rt := range []string{"python", "node"} {
		t.Run(rt, func(t *testing.T) {
			if rt == "python" {
				if _, err := exec.LookPath("python3"); err != nil {
					t.Skip("python3 not installed")
				}
			} else {
				if _, err := exec.LookPath("node"); err != nil {
					t.Skip("node not installed")
				}
			}
			base := t.TempDir()
			home := filepath.Join(base, "home")
			dbPath := filepath.Join(home, "data", "opencode", "opencode.db")

			// 1. Clean snapshot scrub deletes job & session_inbox rows and reports exact counts.
			seedQueues(t, dbPath, false)
			var cmd *exec.Cmd
			if rt == "python" {
				cmd = exec.Command("python3", "-I", "-c", pyScrubOpencodeDBOnlyScript, home, opencodeSchemaV226SHA256)
			} else {
				cmd = exec.Command("node", "--no-warnings", "-e", nodeScrubOpencodeDBOnlyScript, home, opencodeSchemaV226SHA256)
			}
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%s snapshot scrub failed: %v\n%s", rt, err, string(out))
			}
			var res struct {
				SessionPermRows   int `json:"session_perm_rows"`
				PermTableRows     int `json:"perm_table_rows"`
				ScheduleTableRows int `json:"schedule_table_rows"`
				JobTableRows      int `json:"job_table_rows"`
				SessionInboxRows  int `json:"session_inbox_rows"`
			}
			if err := json.Unmarshal(out, &res); err != nil {
				t.Fatalf("decode %s snapshot scrub output: %v (raw=%s)", rt, err, string(out))
			}
			if res.JobTableRows != 1 || res.SessionInboxRows != 1 || res.ScheduleTableRows != 1 {
				t.Fatalf("%s expected job=1 inbox=1 schedule=1, got %+v", rt, res)
			}
			db, err := sql.Open("sqlite", dbPath)
			if err != nil {
				t.Fatal(err)
			}
			var jobN, inbN int
			if err := db.QueryRow(`SELECT COUNT(*) FROM job`).Scan(&jobN); err != nil {
				t.Fatal(err)
			}
			if err := db.QueryRow(`SELECT COUNT(*) FROM session_inbox`).Scan(&inbN); err != nil {
				t.Fatal(err)
			}
			_ = db.Close()
			if jobN != 0 || inbN != 0 {
				t.Fatalf("%s snapshot scrub left job=%d session_inbox=%d rows behind", rt, jobN, inbN)
			}

			// 2. Tampered DB blocking DELETE FROM job -> MUST fail closed with exit 43!
			seedQueues(t, dbPath, true)
			if rt == "python" {
				cmd = exec.Command("python3", "-I", "-c", pyScrubOpencodeDBOnlyScript, home, opencodeSchemaV226SHA256)
			} else {
				cmd = exec.Command("node", "--no-warnings", "-e", nodeScrubOpencodeDBOnlyScript, home, opencodeSchemaV226SHA256)
			}
			out, err = cmd.CombinedOutput()
			code := 0
			if err != nil {
				if ee, ok := err.(*exec.ExitError); ok {
					code = ee.ExitCode()
				}
			}
			if code != 43 {
				t.Fatalf("%s snapshot scrub MUST exit 43 when job delete is blocked, got code=%d out=%s", rt, code, string(out))
			}
		})
	}
}
