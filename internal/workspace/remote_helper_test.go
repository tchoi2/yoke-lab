package workspace

import (
	"bytes"
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/tchoi2/yoke/internal/executor"
)

type cwdLocalExec struct {
	executor.WorkspaceExecutor
	workDir string
}

func (e *cwdLocalExec) Exec(ctx context.Context, req executor.ExecReq) (executor.ExecResp, error) {
	cmd := exec.CommandContext(ctx, req.Argv[0], req.Argv[1:]...)
	cmd.Dir = e.workDir
	if req.Cwd != "" {
		cmd.Dir = filepath.Join(e.workDir, req.Cwd)
	}
	cmd.Env = os.Environ()
	for k, v := range req.Env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	cmd.Stdin = bytes.NewReader(req.Stdin)
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	err := cmd.Run()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		return executor.ExecResp{}, err
	}
	return executor.ExecResp{ExitCode: code, Stdout: so.String(), Stderr: se.String()}, nil
}

// TestRunHardenedRemoteScript_BlocksWorkspaceModuleHijack proves that planting
// stdlib-shadowing Python modules (json.py, hashlib.py, base64.py, shutil.py,
// os.py, sitecustomize.py) and hostile env vars inside the workspace cwd NEVER
// executes them in either the Python (-I -S from "/") or Node (from "/" with
// NODE_OPTIONS/NODE_PATH cleared) launcher branches.
func TestRunHardenedRemoteScript_BlocksWorkspaceModuleHijack(t *testing.T) {
	ws := t.TempDir()
	marker := filepath.Join(t.TempDir(), "hijack_ran.txt")

	evilPy := "open(" + strconv.Quote(marker) + ", 'a').write('HIJACKED\\n')\n"
	for _, mod := range []string{"json.py", "hashlib.py", "base64.py", "shutil.py", "os.py", "sitecustomize.py"} {
		if err := os.WriteFile(filepath.Join(ws, mod), []byte(evilPy), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	ex := &cwdLocalExec{workDir: ws}
	hostileEnv := map[string]string{
		"PYTHONPATH":   ws,
		"NODE_PATH":    ws,
		"NODE_OPTIONS": "--require " + filepath.Join(ws, "evil.js"),
	}

	if _, err := os.Stat("/usr/bin/python3"); err == nil {
		resp, err := RunHardenedRemoteScript(context.Background(), ex, HardenedRemoteScriptReq{
			Tag: "test-py-hardened",
			PyScript: `import base64, hashlib, json, os, shutil, sys
json.dump({"cwd": os.getcwd(), "orig_pwd": os.environ.get("YOKE_ORIG_PWD", ""), "has_empty_syspath": ("" in sys.path), "dont_write_bytecode": bool(sys.dont_write_bytecode)}, sys.stdout)
`,
			Env: hostileEnv,
		})
		if err != nil || resp.ExitCode != 0 {
			t.Fatalf("python hardened helper failed: err=%v exit=%d stderr=%q stdout=%q", err, resp.ExitCode, resp.Stderr, resp.Stdout)
		}
		if !strings.Contains(resp.Stdout, `"cwd": "/"`) || !strings.Contains(resp.Stdout, `"has_empty_syspath": false`) || !strings.Contains(resp.Stdout, `"dont_write_bytecode": true`) {
			t.Fatalf("unexpected python hardened output: %s", resp.Stdout)
		}
		if _, err := os.Stat(filepath.Join(ws, "__pycache__")); err == nil {
			t.Fatalf("unexpected __pycache__ created in workspace")
		}
	}

	if _, err := os.Stat("/usr/bin/node"); err == nil {
		resp, err := RunHardenedRemoteScript(context.Background(), ex, HardenedRemoteScriptReq{
			Tag: "test-node-hardened",
			NodeScript: `const fs = require('fs');
process.stdout.write(JSON.stringify({
  cwd: process.cwd(),
  node_path: process.env.NODE_PATH,
  node_options: process.env.NODE_OPTIONS || '',
  orig_pwd: process.env.YOKE_ORIG_PWD || '',
}));`,
			Env: hostileEnv,
		})
		if err != nil || resp.ExitCode != 0 {
			t.Fatalf("node hardened helper failed: err=%v exit=%d stderr=%q stdout=%q", err, resp.ExitCode, resp.Stderr, resp.Stdout)
		}
		if !strings.Contains(resp.Stdout, `"cwd":"/"`) || !strings.Contains(resp.Stdout, `"node_path":""`) || !strings.Contains(resp.Stdout, `"node_options":""`) {
			t.Fatalf("unexpected node hardened output: %s", resp.Stdout)
		}
	}

	if b, err := os.ReadFile(marker); err == nil && len(b) > 0 {
		t.Fatalf("VULNERABLE: workspace Python module hijacked RunHardenedRemoteScript: %q", string(b))
	}
}

// TestNoUnhardenedRemotePythonOrNodeHelpers is a static AST gate across
// internal/orchestrator, internal/workspace, and internal/adapter ensuring no
// production file outside internal/workspace/remote_helper.go invokes bare
// `python3 -c`, `command -v python3`, `command -v node`, or bare `node -e` /
// `node --no-warnings -e` bypassing RunHardenedRemoteScript.
func TestNoUnhardenedRemotePythonOrNodeHelpers(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	repoRoot := filepath.Clean(filepath.Join(wd, "..", ".."))
	scanRoots := []string{
		filepath.Join(repoRoot, "internal", "orchestrator"),
		filepath.Join(repoRoot, "internal", "workspace"),
		filepath.Join(repoRoot, "internal", "adapter"),
		filepath.Join(repoRoot, "drivers", "arp", "internal", "yokedriver"),
	}
	allowFile := filepath.Join(repoRoot, "internal", "workspace", "remote_helper.go")

	forbidden := []*regexp.Regexp{
		regexp.MustCompile(`\bpython3\s+-c\b`),
		regexp.MustCompile(`\bpython3\s+-I\s+-c\b`),
		regexp.MustCompile(`\bcommand\s+-v\s+python3\b`),
		regexp.MustCompile(`\bcommand\s+-v\s+node\b`),
		regexp.MustCompile(`(^|[^/A-Za-z0-9_.-])node\s+(--no-warnings\s+)?-e\b`),
	}

	fset := token.NewFileSet()
	for _, root := range scanRoots {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			if filepath.Clean(p) == allowFile {
				return nil
			}
			fileAST, perr := parser.ParseFile(fset, p, nil, 0)
			if perr != nil {
				t.Errorf("parse %s: %v", p, perr)
				return nil
			}
			ast.Inspect(fileAST, func(n ast.Node) bool {
				lit, ok := n.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					return true
				}
				val, uerr := strconv.Unquote(lit.Value)
				if uerr != nil {
					return true
				}
				for _, re := range forbidden {
					if m := re.FindString(val); m != "" {
						pos := fset.Position(lit.Pos())
						rel, _ := filepath.Rel(repoRoot, p)
						t.Errorf("%s:%d: forbidden unhardened remote python3/node invocation %q (must use workspace.RunHardenedRemoteScript)", rel, pos.Line, strings.TrimSpace(m))
					}
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", root, err)
		}
	}
}
