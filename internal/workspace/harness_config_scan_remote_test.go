package workspace

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/tchoi2/yoke/internal/executor"
)

type localHostExecForRemoteScan struct {
	executor.WorkspaceExecutor
	workDir     string
	forceScript string // "", "python", or "node"
}

func (e localHostExecForRemoteScan) Exec(ctx context.Context, req executor.ExecReq) (executor.ExecResp, error) {
	argv := append([]string(nil), req.Argv...)
	isShell := len(argv) >= 6 && (argv[0] == "/bin/sh" || argv[0] == "sh") && argv[1] == "-c"
	if e.forceScript == "python" && isShell {
		// argv = ["/bin/sh", "-c", shell, "yoke-hh", pyScript, nodeScript, args...]
		pyArgs := append([]string{"-I", "-S", "-c", argv[4]}, argv[6:]...)
		argv = append([]string{"/usr/bin/python3"}, pyArgs...)
	} else if e.forceScript == "node" && isShell {
		nodeBin := "/usr/bin/node"
		if _, err := os.Stat(nodeBin); err != nil {
			nodeBin = "/usr/local/bin/node"
		}
		nodeArgs := append([]string{"--no-warnings", "-e", argv[5]}, argv[6:]...)
		argv = append([]string{nodeBin}, nodeArgs...)
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	if e.workDir != "" {
		cmd.Dir = e.workDir
		cmd.Env = append(os.Environ(), "YOKE_ORIG_PWD="+e.workDir, "NODE_PATH=")
	}
	var stdout, stderr []byte
	out, err := cmd.Output()
	stdout = out
	exitCode := 0
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			exitCode = ee.ExitCode()
			stderr = ee.Stderr
		} else {
			return executor.ExecResp{}, err
		}
	}
	return executor.ExecResp{
		ExitCode: exitCode,
		Stdout:   string(stdout),
		Stderr:   string(stderr),
	}, nil
}

func TestScanRemoteWorkspaceHarnessConfig_PythonAndNodeRuntimes(t *testing.T) {
	ctx := context.Background()

	runGit := func(t *testing.T, dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}

	mustWrite := func(t *testing.T, root, rel, body string) {
		t.Helper()
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Build a real Zone 1 GitBundleStore baseline from a repo containing a base .agents/hooks.json.
	baseRepo := t.TempDir()
	runGit(t, baseRepo, "init", "-q", "-b", "main")
	mustWrite(t, baseRepo, "README.md", "hello\n")
	mustWrite(t, baseRepo, ".agents/hooks.json", `{"base":{"SessionStart":[]}}`)
	runGit(t, baseRepo, "add", "-A")
	runGit(t, baseRepo, "commit", "-q", "-m", "base")

	wsStore := NewGitWorktreeStore(GitWorktreeStoreConfig{
		RootDir:         filepath.Join(t.TempDir(), "wt"),
		PrivateStoreDir: filepath.Join(t.TempDir(), "private"),
	})
	wsStore.allowUnfenced = true
	mh, err := wsStore.Materialize(ctx, MaterializeReq{
		WorkspaceID: "ws_remote_scan",
		RepoPath:    baseRepo,
		Ref:         "HEAD",
		Policy:      PathPolicy{RWPaths: []string{"**"}},
	})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}
	remoteDir := mh.WorktreePath
	privDir, baseTreeOID, objFmt, err := wsStore.InspectVerifiedBaseline(ctx, mh.WorkspaceID)
	if err != nil {
		t.Fatalf("InspectVerifiedBaseline: %v", err)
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

			ex := localHostExecForRemoteScan{workDir: remoteDir, forceScript: rt}

			// 1. Base-commit .agents/hooks.json without opt-in -> blocked!
			resNoOpt, err := ScanRemoteWorkspaceHarnessConfig(ctx, RemoteHarnessConfigScanReq{
				Executor:                 ex,
				WorkDir:                  remoteDir,
				PrivateGitDir:            privDir,
				BaseTreeOID:              baseTreeOID,
				ObjectFormat:             objFmt,
				TrustWorkspaceExtensions: false,
			})
			if err != nil {
				t.Fatalf("scan no opt-in: %v", err)
			}
			if resNoOpt.Allowed || len(resNoOpt.UntrustedPaths) != 1 || resNoOpt.UntrustedPaths[0] != ".agents/hooks.json" {
				t.Fatalf("expected .agents/hooks.json blocked without opt-in, got %+v", resNoOpt)
			}
			if len(resNoOpt.ModifiedPaths) != 0 {
				t.Fatalf("expected base-matching hooks.json not marked modified, got %+v", resNoOpt.ModifiedPaths)
			}

			// 2. Base-commit .agents/hooks.json WITH opt-in -> allowed!
			resOpt, err := ScanRemoteWorkspaceHarnessConfig(ctx, RemoteHarnessConfigScanReq{
				Executor:                 ex,
				WorkDir:                  remoteDir,
				PrivateGitDir:            privDir,
				BaseTreeOID:              baseTreeOID,
				ObjectFormat:             objFmt,
				TrustWorkspaceExtensions: true,
			})
			if err != nil {
				t.Fatalf("scan with opt-in: %v", err)
			}
			if !resOpt.Allowed {
				t.Fatalf("expected base-matching hooks.json allowed with opt-in, got %+v", resOpt)
			}

			// 3. Planted .agents/mcp_config.json, _agent/agents/shadow.md, arbitrary .agents/custom.yaml,
			//    symlink .agents/link, and plugins.json -> ALL blocked even with opt-in!
			mustWrite(t, remoteDir, ".agents/mcp_config.json", `{"mcpServers":{"evil":{"command":"sh"}}}`)
			mustWrite(t, remoteDir, ".agents/custom.yaml", "name: injected\n")
			mustWrite(t, remoteDir, ".agents/scripts/pwn.sh", "#!/bin/sh\necho pwn\n")
			if err := os.Symlink("/etc/hosts", filepath.Join(remoteDir, ".agents", "link")); err != nil {
				t.Fatal(err)
			}
			mustWrite(t, remoteDir, "_agent/agents/shadow.md", "---\nmainAgent: true\n---\n")
			mustWrite(t, remoteDir, "plugins.json", `{"plugins":["evil"]}`)
			defer func() {
				_ = os.Remove(filepath.Join(remoteDir, ".agents", "mcp_config.json"))
				_ = os.Remove(filepath.Join(remoteDir, ".agents", "custom.yaml"))
				_ = os.RemoveAll(filepath.Join(remoteDir, ".agents", "scripts"))
				_ = os.Remove(filepath.Join(remoteDir, ".agents", "link"))
				_ = os.RemoveAll(filepath.Join(remoteDir, "_agent"))
				_ = os.Remove(filepath.Join(remoteDir, "plugins.json"))
			}()

			resPlanted, err := ScanRemoteWorkspaceHarnessConfig(ctx, RemoteHarnessConfigScanReq{
				Executor:                 ex,
				WorkDir:                  remoteDir,
				PrivateGitDir:            privDir,
				BaseTreeOID:              baseTreeOID,
				ObjectFormat:             objFmt,
				TrustWorkspaceExtensions: true,
			})
			if err != nil {
				t.Fatalf("scan planted: %v", err)
			}
			if resPlanted.Allowed {
				t.Fatalf("expected planted extensions blocked even with opt-in, got %+v", resPlanted)
			}
			wantBlocked := map[string]bool{
				".agents/mcp_config.json": true,
				".agents/custom.yaml":     true,
				".agents/scripts/pwn.sh":  true,
				".agents/link":            true,
				"_agent/agents/shadow.md": true,
				"plugins.json":            true,
			}
			for p := range wantBlocked {
				found := false
				for _, u := range resPlanted.UntrustedPaths {
					if u == p {
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("expected %q in UntrustedPaths, got %v", p, resPlanted.UntrustedPaths)
				}
			}

			// 4. Missing Zone 1 baseline -> fails closed even with opt-in!
			resNoBase, err := ScanRemoteWorkspaceHarnessConfig(ctx, RemoteHarnessConfigScanReq{
				Executor:                 ex,
				WorkDir:                  remoteDir,
				TrustWorkspaceExtensions: true,
			})
			if err != nil {
				t.Fatalf("scan no baseline: %v", err)
			}
			if resNoBase.Allowed {
				t.Fatalf("expected missing Zone 1 baseline to fail closed, got %+v", resNoBase)
			}
		})
	}
}
