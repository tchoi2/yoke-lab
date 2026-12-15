package workspace

import (
	"context"
	"fmt"
	"maps"
	"strings"
	"time"

	"github.com/tchoi2/yoke/internal/executor"
)

// HardenedRemoteScriptReq configures executing an in-sandbox Python 3 or Node
// helper script safely via RunHardenedRemoteScript.
type HardenedRemoteScriptReq struct {
	// Tag is passed as $0 to /bin/sh -c for diagnostics (default "yoke-helper").
	Tag string
	// PyScript is executed via trusted absolute /usr/bin/python3 -I -S -B -c
	// (or /usr/local/bin/python3 -I -S -B -c) with cwd pinned to "/".
	PyScript string
	// NodeScript is an optional fallback executed via trusted absolute
	// /usr/local/bin/node or /usr/bin/node --no-warnings -e with cwd pinned to "/".
	NodeScript string
	// Args are passed as positional parameters to the script.
	Args []string
	// Stdin is optional standard input bytes.
	Stdin []byte
	// Env is optional additional environment variables. Any PYTHON* or
	// NODE_OPTIONS/NODE_PATH variables are always unset before exec.
	Env map[string]string
	// Timeout bounds command execution (default 30s).
	Timeout time.Duration
	// MaxOutputBytes caps combined stdout/stderr (0 uses executor default).
	MaxOutputBytes int
}

// hardenedRemoteDispatchShell pins cwd to "/" (saving the original workspace
// cwd in YOKE_ORIG_PWD for callers that need to resolve a relative path),
// unsets Python/Node import-hijack environment variables, and dispatches
// strictly to trusted absolute interpreter paths (NEVER PATH lookup):
//   - Python 3 runs with `-I -S -B` (isolated mode: no cwd on sys.path, ignores
//     PYTHON* env vars and user site; no-site: skips sitecustomize.py/.pth;
//     no-bytecode: never writes __pycache__/*.pyc files).
//   - Node runs with `--no-warnings` from "/" with NODE_PATH/NODE_OPTIONS unset.
const hardenedRemoteDispatchShell = `orig_pwd=$(pwd -P 2>/dev/null || pwd)
cd / || exit 126
export YOKE_ORIG_PWD="$orig_pwd"
unset PYTHONPATH PYTHONHOME PYTHONSTARTUP PYTHONUSERBASE PYTHONINSPECT PYTHONWARNINGS PYTHONOPTIMIZE PYTHONNOUSERSITE NODE_OPTIONS NODE_PATH
export NODE_PATH=""
export PYTHONDONTWRITEBYTECODE=1
if [ -n "$1" ] && [ -x /usr/bin/python3 ]; then
  py="$1"; shift; shift
  exec /usr/bin/python3 -I -S -B -c "$py" "$@"
elif [ -n "$1" ] && [ -x /usr/local/bin/python3 ]; then
  py="$1"; shift; shift
  exec /usr/local/bin/python3 -I -S -B -c "$py" "$@"
elif [ -n "$2" ] && [ -x /usr/local/bin/node ]; then
  shift; js="$1"; shift
  exec /usr/local/bin/node --no-warnings -e "$js" "$@"
elif [ -n "$2" ] && [ -x /usr/bin/node ]; then
  shift; js="$1"; shift
  exec /usr/bin/node --no-warnings -e "$js" "$@"
else
  echo "neither python3 nor node found at trusted absolute paths inside sandbox" >&2
  exit 127
fi`

// RunHardenedRemoteScript executes an in-sandbox Python 3 or Node helper script
// without exposing the interpreter to workspace-planted modules (such as
// json.py, hashlib.py, sitecustomize.py, or workspace node_modules) or PATH
// spoofing. All remote Mode B / workspace in-sandbox Python and Node helper
// invocations MUST go through this launcher.
func RunHardenedRemoteScript(
	ctx context.Context,
	execClient executor.WorkspaceExecutor,
	req HardenedRemoteScriptReq,
) (executor.ExecResp, error) {
	if execClient == nil {
		return executor.ExecResp{}, fmt.Errorf("run hardened remote script: remote executor is required")
	}
	if req.PyScript == "" && req.NodeScript == "" {
		return executor.ExecResp{}, fmt.Errorf("run hardened remote script: at least one of PyScript or NodeScript is required")
	}
	tag := strings.TrimSpace(req.Tag)
	if tag == "" {
		tag = "yoke-helper"
	}
	timeout := req.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	argv := make([]string, 0, 6+len(req.Args))
	argv = append(argv, "/bin/sh", "-c", hardenedRemoteDispatchShell, tag, req.PyScript, req.NodeScript)
	argv = append(argv, req.Args...)

	var env map[string]string
	if len(req.Env) > 0 {
		env = make(map[string]string, len(req.Env))
		maps.Copy(env, req.Env)
		for _, bad := range []string{
			"PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "PYTHONUSERBASE",
			"PYTHONINSPECT", "PYTHONWARNINGS", "PYTHONOPTIMIZE", "PYTHONNOUSERSITE",
			"NODE_OPTIONS", "NODE_PATH",
		} {
			delete(env, bad)
		}
	}

	return execClient.Exec(ctx, executor.ExecReq{
		Argv:           argv,
		Env:            env,
		Stdin:          req.Stdin,
		Timeout:        timeout,
		MaxOutputBytes: req.MaxOutputBytes,
	})
}
