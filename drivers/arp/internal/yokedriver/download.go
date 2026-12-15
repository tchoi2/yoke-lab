package yokedriver

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"strconv"
	"strings"
	"time"

	scalesandbox "github.com/scaleapi/agent-resource-plane/packages/scale-sandbox-sdk-go"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

const (
	defaultMaxDownloadBytes   int64 = 32 * 1024 * 1024
	maxWalkManifestBytes      int64 = 56 * 1024 * 1024
	gitBundleTimeout                = 60 * time.Second
	workspaceWalkTimeout            = 120 * time.Second
	tempDeleteTimeout               = 5 * time.Second
	internalCmdMaxOutputBytes       = 64 * 1024
	tempFileHexBytes                = 12
	exitCodeCommandNotFound         = 127
	maxK8sLabelValueLen             = 63
)

// pythonWalkScript walks a sandbox workspace TOCTOU-free using directory file
// descriptors (dir_fd) and O_NOFOLLOW without following symlinks, captures
// regular files (with SHA-256 even for empty files), symlinks (with raw readlink
// targets), directories (including explicitly requested empty directories with
// their mode), special files, and optional .git internals, writing the resulting
// JSON manifest to outPath so no workspace bytes touch sandboxd stdout.
const pythonWalkScript = `
import base64, errno, hashlib, json, os, stat, sys

work_dir = sys.argv[1]
out_path = sys.argv[2]
inc_git = sys.argv[3] == "1"
max_bytes = int(sys.argv[4])
req_paths = (json.loads(sys.stdin.read()) if sys.argv[5] == "@stdin" else json.loads(sys.argv[5])) or []
ignore_dirs = json.loads(sys.argv[6]) or []
manifest_only = (len(sys.argv) > 7 and sys.argv[7] == "1")
max_entries = int(sys.argv[8]) if len(sys.argv) > 8 else 0

CHUNK_SIZE = 65536
O_DIR_NOFOLLOW = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
O_FILE_NOFOLLOW = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)

entries = []
seen = set()
total_bytes = 0
truncated = False

def fail(code, msg):
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump({"error_code": code, "error": msg}, f)
    sys.exit(0)

def is_ignored(rel):
    parts = rel.split("/")
    for ig in ignore_dirs:
        ig = ig.strip("/")
        if not ig:
            continue
        if "/" in ig:
            if rel == ig or rel.startswith(ig + "/"):
                return True
        else:
            if ig in parts:
                return True
    return False

def open_dir_nofollow(parent_fd, name, rel_path, allow_missing=False):
    try:
        return os.open(name, O_DIR_NOFOLLOW, dir_fd=parent_fd)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            fail("path_violation", f"symlink or non-directory component: {rel_path}")
        if allow_missing and exc.errno == errno.ENOENT:
            return None
        if exc.errno == errno.ENOENT:
            fail("not_found", f"path not found: {rel_path}")
        fail("io_error", f"open dir {rel_path}: {exc}")

def read_regular_file(parent_fd, name, rel_path, expected_st):
    global truncated
    if max_bytes > 0 and expected_st.st_size > max_bytes - total_bytes:
        truncated = True
        return None, None
    try:
        fd = os.open(name, O_FILE_NOFOLLOW, dir_fd=parent_fd)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            fail("path_violation", f"symlink swapped during read: {rel_path}")
        if exc.errno == errno.ENOENT:
            return "missing", None
        fail("io_error", f"open {rel_path}: {exc}")
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            fail("path_violation", f"non-regular file swapped during read: {rel_path}")
        if max_bytes > 0 and fst.st_size > max_bytes - total_bytes:
            truncated = True
            return None, None
        chunks = []
        read_so_far = 0
        limit = (max_bytes - total_bytes + 1) if max_bytes > 0 else -1
        while True:
            if limit >= 0:
                want = limit - read_so_far
                if want <= 0:
                    break
                buf = os.read(fd, min(want, CHUNK_SIZE))
            else:
                buf = os.read(fd, CHUNK_SIZE)
            if not buf:
                break
            chunks.append(buf)
            read_so_far += len(buf)
        data = b"".join(chunks)
        fmode = stat.S_IMODE(fst.st_mode)
    except OSError as exc:
        fail("io_error", f"read {rel_path}: {exc}")
    finally:
        os.close(fd)
    if max_bytes > 0 and total_bytes + len(data) > max_bytes:
        truncated = True
        return None, None
    return data, fmode

def hash_regular_file(parent_fd, name, rel_path):
    try:
        fd = os.open(name, O_FILE_NOFOLLOW, dir_fd=parent_fd)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            fail("path_violation", f"symlink swapped during read: {rel_path}")
        if exc.errno == errno.ENOENT:
            return "missing", 0, 0
        fail("io_error", f"open {rel_path}: {exc}")
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            fail("path_violation", f"non-regular file swapped during read: {rel_path}")
        h = hashlib.sha256()
        read_so_far = 0
        while True:
            buf = os.read(fd, CHUNK_SIZE)
            if not buf:
                break
            h.update(buf)
            read_so_far += len(buf)
        fmode = stat.S_IMODE(fst.st_mode)
    except OSError as exc:
        fail("io_error", f"read {rel_path}: {exc}")
    finally:
        os.close(fd)
    return h.hexdigest(), read_so_far, fmode

def emit_entry(parent_fd, name, rel_path, allow_file_read=True):
    global total_bytes, truncated
    if rel_path in seen:
        return None
    if max_entries > 0 and len(entries) >= max_entries:
        truncated = True
        return "truncated"
    try:
        st = os.lstat(name, dir_fd=parent_fd)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            fail("path_violation", f"symlink loop: {rel_path}")
        fail("io_error", f"lstat {rel_path}: {exc}")
    mode = stat.S_IMODE(st.st_mode)
    if stat.S_ISLNK(st.st_mode):
        try:
            target = os.readlink(name, dir_fd=parent_fd)
        except FileNotFoundError:
            return None
        except OSError as exc:
            fail("io_error", f"readlink {rel_path}: {exc}")
        size = len(target.encode("utf-8", "surrogateescape"))
        if not manifest_only and max_bytes > 0 and total_bytes + size > max_bytes:
            truncated = True
            return "truncated"
        total_bytes += size
        seen.add(rel_path)
        ent = {
            "path": rel_path,
            "kind": "symlink",
            "mode": mode,
            "symlink_target": target,
        }
        if manifest_only:
            ent["size"] = size
        entries.append(ent)
        return "symlink"
    elif stat.S_ISDIR(st.st_mode):
        seen.add(rel_path)
        entries.append({
            "path": rel_path,
            "kind": "dir",
            "mode": mode,
        })
        return "dir"
    elif stat.S_ISREG(st.st_mode):
        if not allow_file_read:
            seen.add(rel_path)
            entries.append({"path": rel_path, "kind": "file", "mode": mode})
            return "file"
        if manifest_only:
            digest, fsize, fmode = hash_regular_file(parent_fd, name, rel_path)
            if digest == "missing":
                return None
            seen.add(rel_path)
            entries.append({
                "path": rel_path,
                "kind": "file",
                "mode": fmode,
                "size": fsize,
                "sha256": digest,
            })
            return "file"
        data, fmode = read_regular_file(parent_fd, name, rel_path, st)
        if data == "missing":
            return None
        if data is None:
            return "truncated"
        total_bytes += len(data)
        digest = hashlib.sha256(data).hexdigest()
        seen.add(rel_path)
        entries.append({
            "path": rel_path,
            "kind": "file",
            "mode": fmode,
            "data_b64": base64.b64encode(data).decode("ascii") if data else "",
            "sha256": digest,
        })
        return "file"
    else:
        seen.add(rel_path)
        entries.append({
            "path": rel_path,
            "kind": "other",
            "mode": mode,
        })
        return "other"

def walk_tree(dir_fd, base_rel, root_rel):
    global truncated
    try:
        names = sorted(os.listdir(dir_fd))
    except FileNotFoundError:
        return
    except OSError as exc:
        fail("io_error", f"listdir {base_rel or '.'}: {exc}")
    for name in names:
        if truncated:
            return
        rel = name if not base_rel else base_rel + "/" + name
        # Skip exact ".git" at the walked root (handled separately by walk_git_internals).
        # Case/NTFS/HFS+ variants (e.g. ".GIT", ".git.") are intentionally NOT skipped.
        if name == ".git" and base_rel == root_rel:
            continue
        if is_ignored(rel):
            continue
        kind = emit_entry(dir_fd, name, rel)
        if kind == "truncated":
            return
        if kind == "dir":
            child_fd = open_dir_nofollow(dir_fd, name, rel, allow_missing=True)
            if child_fd is None:
                continue
            try:
                walk_tree(child_fd, rel, root_rel)
            finally:
                os.close(child_fd)

def walk_git_subdir(sub_fd, sub_rel):
    global truncated
    try:
        names = sorted(os.listdir(sub_fd))
    except FileNotFoundError:
        return
    except OSError as exc:
        fail("io_error", f"listdir {sub_rel}: {exc}")
    for name in names:
        if truncated:
            return
        rel = sub_rel + "/" + name
        kind = emit_entry(sub_fd, name, rel)
        if kind == "truncated":
            return
        if kind == "dir":
            child_fd = open_dir_nofollow(sub_fd, name, rel, allow_missing=True)
            if child_fd is None:
                continue
            try:
                walk_git_subdir(child_fd, rel)
            finally:
                os.close(child_fd)

def open_git_target_parent(git_fd, rel):
    parts = rel.split("/")
    cur_fd = git_fd
    opened = []
    try:
        for p in parts[:-1]:
            try:
                nxt = os.open(p, O_DIR_NOFOLLOW, dir_fd=cur_fd)
            except OSError:
                for fd in opened:
                    os.close(fd)
                return None, None, []
            opened.append(nxt)
            cur_fd = nxt
        return cur_fd, parts[-1], opened
    except Exception:
        for fd in opened:
            os.close(fd)
        raise

def walk_git_internals(root_dir_fd, root_prefix):
    global truncated
    dot_git_rel = ".git" if not root_prefix else root_prefix + "/.git"
    kind = emit_entry(root_dir_fd, ".git", dot_git_rel)
    if kind != "dir" or truncated:
        return
    git_fd = open_dir_nofollow(root_dir_fd, ".git", dot_git_rel, allow_missing=True)
    if git_fd is None:
        return
    try:
        fixed_targets = [
            "HEAD",
            "packed-refs",
            "shallow",
            "config",
            "config.worktree",
            "commondir",
            "gitdir",
            "objects",
            "objects/info",
            "objects/info/alternates",
            "objects/info/http-alternates",
            "worktrees",
        ]
        for rel in fixed_targets:
            if truncated:
                return
            parent_fd, leaf, opened = open_git_target_parent(git_fd, rel)
            if parent_fd is None:
                continue
            try:
                emit_entry(parent_fd, leaf, dot_git_rel + "/" + rel)
            finally:
                for fd in opened:
                    os.close(fd)

        recursive_subdirs = ["hooks", "info", "refs", "reftable", "modules"]
        for sub in recursive_subdirs:
            if truncated:
                return
            sub_rel = dot_git_rel + "/" + sub
            skind = emit_entry(git_fd, sub, sub_rel)
            if skind == "dir" and not truncated:
                sub_fd = open_dir_nofollow(git_fd, sub, sub_rel, allow_missing=True)
                if sub_fd is None:
                    continue
                try:
                    walk_git_subdir(sub_fd, sub_rel)
                finally:
                    os.close(sub_fd)
    finally:
        os.close(git_fd)

try:
    root_fd = os.open(work_dir, os.O_RDONLY | os.O_DIRECTORY)
except OSError as exc:
    fail("io_error", f"open workspace {work_dir}: {exc}")

try:
    if not req_paths:
        walk_tree(root_fd, "", "")
        if inc_git and not truncated:
            walk_git_internals(root_fd, "")
    else:
        for rp in req_paths:
            if truncated:
                break
            if rp == "." or rp == "":
                walk_tree(root_fd, "", "")
                if inc_git and not truncated:
                    walk_git_internals(root_fd, "")
                continue
            parts = [p for p in rp.split("/") if p and p != "."]
            if not parts:
                walk_tree(root_fd, "", "")
                if inc_git and not truncated:
                    walk_git_internals(root_fd, "")
                continue
            parent_fd = root_fd
            opened = []
            try:
                for p in parts[:-1]:
                    nxt = open_dir_nofollow(parent_fd, p, rp)
                    opened.append(nxt)
                    parent_fd = nxt
                leaf = parts[-1]
                try:
                    os.lstat(leaf, dir_fd=parent_fd)
                except FileNotFoundError:
                    fail("not_found", f"path not found: {rp}")
                kind = emit_entry(parent_fd, leaf, rp)
                if kind == "dir" and not truncated:
                    dir_fd = open_dir_nofollow(parent_fd, leaf, rp)
                    try:
                        walk_tree(dir_fd, rp, rp)
                        if inc_git and not truncated:
                            walk_git_internals(dir_fd, rp)
                    finally:
                        os.close(dir_fd)
            finally:
                for fd in opened:
                    os.close(fd)
finally:
    os.close(root_fd)

entries.sort(key=lambda e: e["path"])
with open(out_path, "w", encoding="utf-8") as f:
    json.dump({"entries": entries, "truncated": truncated}, f, separators=(",", ":"))
`

type walkManifest struct {
	Entries   []sandboxdriver.DownloadEntry `json:"entries"`
	Truncated bool                          `json:"truncated"`
	ErrorCode string                        `json:"error_code,omitempty"`
	Error     string                        `json:"error,omitempty"`
}

type walkMetadataManifest struct {
	Entries   []sandboxdriver.ManifestEntry `json:"entries"`
	Truncated bool                          `json:"truncated"`
	ErrorCode string                        `json:"error_code,omitempty"`
	Error     string                        `json:"error,omitempty"`
}

func (d *ARPDriver) downloadGitBundle(ctx context.Context, sb *trackedSandbox, req sandboxdriver.FSDownloadReq, maxBytes int64) (sandboxdriver.FSDownloadResp, error) {
	baseRef, err := ValidateGitBaseRef(req.BaseRef)
	if err != nil {
		return sandboxdriver.FSDownloadResp{}, err
	}

	tmpBundle := fmt.Sprintf("/tmp/yoke-dl-%s.bundle", randomHex(tempFileHexBytes))
	defer func() {
		delCtx, cancel := context.WithTimeout(context.Background(), tempDeleteTimeout)
		defer cancel()
		_ = sb.dp.Delete(delCtx, tmpBundle, false)
	}()

	argv := []string{
		"git",
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.fsmonitor=false",
		"-c", "protocol.ext.allow=never",
		"bundle", "create", tmpBundle, baseRef,
	}
	gitEnv := map[string]string{
		"GIT_CONFIG_NOSYSTEM":    "1",
		"GIT_CONFIG_GLOBAL":      "/dev/null",
		"GIT_NO_REPLACE_OBJECTS": "1",
		"GIT_GRAFT_FILE":         "/dev/null",
		"GIT_TERMINAL_PROMPT":    "0",
	}

	res, err := sb.dp.Exec(ctx, scalesandbox.ExecRequest{
		Argv:           argv,
		Env:            gitEnv,
		WorkingDir:     sb.workDir,
		Timeout:        gitBundleTimeout,
		MaxOutputBytes: internalCmdMaxOutputBytes,
	})
	if err != nil {
		return sandboxdriver.FSDownloadResp{}, fmt.Errorf("git bundle create: %w", mapConnectError(err))
	}
	if res.ExitCode != 0 {
		return sandboxdriver.FSDownloadResp{}, fmt.Errorf("git bundle create exited %d: %s", res.ExitCode, strings.TrimSpace(string(res.Stderr)))
	}

	data, truncated, err := downloadFileBounded(ctx, sb.dp, tmpBundle, maxBytes)
	if err != nil {
		return sandboxdriver.FSDownloadResp{}, fmt.Errorf("download git bundle: %w", err)
	}
	if truncated {
		return sandboxdriver.FSDownloadResp{Truncated: true}, nil
	}

	sum := sha256.Sum256(data)
	return sandboxdriver.FSDownloadResp{
		DataB64:   base64.StdEncoding.EncodeToString(data),
		SHA256:    hex.EncodeToString(sum[:]),
		Truncated: false,
	}, nil
}

// hardenedPythonWalkShell pins cwd to "/", clears Python import-hijack env vars,
// disables bytecode writes, and executes Python 3 strictly via trusted absolute
// interpreter paths with `-I -S -B` (isolated, no-site, no-bytecode) so
// workspace-planted modules (base64.py, json.py, os.py, sitecustomize.py, etc.)
// can never hijack driver workspace walks.
const hardenedPythonWalkShell = `cd / || exit 126
unset PYTHONPATH PYTHONHOME PYTHONSTARTUP PYTHONUSERBASE PYTHONINSPECT PYTHONWARNINGS PYTHONOPTIMIZE PYTHONNOUSERSITE
export PYTHONDONTWRITEBYTECODE=1
py="$1"; shift
if [ -x /usr/bin/python3 ]; then
  exec /usr/bin/python3 -I -S -B -c "$py" "$@"
elif [ -x /usr/local/bin/python3 ]; then
  exec /usr/local/bin/python3 -I -S -B -c "$py" "$@"
else
  echo "python3 not found at trusted absolute paths" >&2
  exit 127
fi`

func hardenedPythonWalkArgv(script string, args ...string) []string {
	argv := make([]string, 0, 5+len(args))
	argv = append(argv, "/bin/sh", "-c", hardenedPythonWalkShell, "yoke-arp-walk", script)
	argv = append(argv, args...)
	return argv
}

func (d *ARPDriver) downloadEntries(ctx context.Context, sb *trackedSandbox, req sandboxdriver.FSDownloadReq, maxBytes int64) (sandboxdriver.FSDownloadResp, error) {
	normPaths := make([]string, 0, len(req.Paths))
	for _, p := range req.Paths {
		norm, err := ValidateWorkspaceRelPath(p, true)
		if err != nil {
			return sandboxdriver.FSDownloadResp{}, err
		}
		normPaths = append(normPaths, norm)
	}

	pathsJSON, err := json.Marshal(normPaths)
	if err != nil {
		return sandboxdriver.FSDownloadResp{}, err
	}
	ignoreDirs := req.IgnoreDirs
	if ignoreDirs == nil {
		ignoreDirs = []string{}
	}
	ignoreJSON, err := json.Marshal(ignoreDirs)
	if err != nil {
		return sandboxdriver.FSDownloadResp{}, err
	}

	outPath := fmt.Sprintf("/tmp/yoke-walk-%s.json", randomHex(tempFileHexBytes))
	defer func() {
		delCtx, cancel := context.WithTimeout(context.Background(), tempDeleteTimeout)
		defer cancel()
		_ = sb.dp.Delete(delCtx, outPath, false)
	}()

	incGit := "0"
	if req.IncludeGitInternals {
		incGit = "1"
	}
	pathsArg := string(pathsJSON)
	var stdinBytes []byte
	if len(pathsJSON) > 32*1024 {
		pathsArg = "@stdin"
		stdinBytes = pathsJSON
	}
	argv := hardenedPythonWalkArgv(
		pythonWalkScript,
		sb.workDir,
		outPath,
		incGit,
		strconv.FormatInt(maxBytes, 10),
		pathsArg,
		string(ignoreJSON),
		"0",
		"0",
	)

	res, err := sb.dp.Exec(ctx, scalesandbox.ExecRequest{
		Argv:           argv,
		Stdin:          stdinBytes,
		WorkingDir:     "/",
		Timeout:        workspaceWalkTimeout,
		MaxOutputBytes: internalCmdMaxOutputBytes,
	})
	if err != nil {
		return sandboxdriver.FSDownloadResp{}, fmt.Errorf("workspace walk: %w", mapConnectError(err))
	}
	if res.ExitCode == exitCodeCommandNotFound {
		return sandboxdriver.FSDownloadResp{}, errors.New("workspace walk requires python3 inside sandbox image to preserve entry kinds without following symlinks (exit 127)")
	}
	if res.ExitCode != 0 {
		return sandboxdriver.FSDownloadResp{}, fmt.Errorf("workspace walk exited %d: %s", res.ExitCode, strings.TrimSpace(string(res.Stderr)))
	}

	manifestBytes, truncated, err := downloadFileBounded(ctx, sb.dp, outPath, maxWalkManifestBytes)
	if err != nil {
		return sandboxdriver.FSDownloadResp{}, fmt.Errorf("download walk manifest: %w", err)
	}
	if truncated {
		return sandboxdriver.FSDownloadResp{}, fmt.Errorf("%w: walk manifest exceeded frame budget", sandboxdriver.ErrLimitExceeded)
	}

	var manifest walkManifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		return sandboxdriver.FSDownloadResp{}, fmt.Errorf("decode walk manifest: %w", err)
	}
	if manifest.Error != "" {
		switch manifest.ErrorCode {
		case "path_violation":
			return sandboxdriver.FSDownloadResp{}, fmt.Errorf("%w: %s", sandboxdriver.ErrPathViolation, manifest.Error)
		case "not_found":
			return sandboxdriver.FSDownloadResp{}, fmt.Errorf("%w: %s", sandboxdriver.ErrNotFound, manifest.Error)
		default:
			return sandboxdriver.FSDownloadResp{}, errors.New(manifest.Error)
		}
	}

	return sandboxdriver.FSDownloadResp{
		Entries:   manifest.Entries,
		Truncated: manifest.Truncated,
	}, nil
}

func (d *ARPDriver) manifestEntries(ctx context.Context, sb *trackedSandbox, req sandboxdriver.FSManifestReq) (sandboxdriver.FSManifestResp, error) {
	normPaths := make([]string, 0, len(req.Paths))
	for _, p := range req.Paths {
		norm, err := ValidateWorkspaceRelPath(p, true)
		if err != nil {
			return sandboxdriver.FSManifestResp{}, err
		}
		normPaths = append(normPaths, norm)
	}

	pathsJSON, err := json.Marshal(normPaths)
	if err != nil {
		return sandboxdriver.FSManifestResp{}, err
	}
	ignoreDirs := req.IgnoreDirs
	if ignoreDirs == nil {
		ignoreDirs = []string{}
	}
	ignoreJSON, err := json.Marshal(ignoreDirs)
	if err != nil {
		return sandboxdriver.FSManifestResp{}, err
	}

	outPath := fmt.Sprintf("/tmp/yoke-manifest-%s.json", randomHex(tempFileHexBytes))
	defer func() {
		delCtx, cancel := context.WithTimeout(context.Background(), tempDeleteTimeout)
		defer cancel()
		_ = sb.dp.Delete(delCtx, outPath, false)
	}()

	incGit := "0"
	if req.IncludeGitInternals {
		incGit = "1"
	}
	pathsArg := string(pathsJSON)
	var stdinBytes []byte
	if len(pathsJSON) > 32*1024 {
		pathsArg = "@stdin"
		stdinBytes = pathsJSON
	}
	argv := hardenedPythonWalkArgv(
		pythonWalkScript,
		sb.workDir,
		outPath,
		incGit,
		"0",
		pathsArg,
		string(ignoreJSON),
		"1",
		strconv.Itoa(req.MaxEntries),
	)

	res, err := sb.dp.Exec(ctx, scalesandbox.ExecRequest{
		Argv:           argv,
		Stdin:          stdinBytes,
		WorkingDir:     "/",
		Timeout:        workspaceWalkTimeout,
		MaxOutputBytes: internalCmdMaxOutputBytes,
	})
	if err != nil {
		return sandboxdriver.FSManifestResp{}, fmt.Errorf("workspace manifest walk: %w", mapConnectError(err))
	}
	if res.ExitCode == exitCodeCommandNotFound {
		return sandboxdriver.FSManifestResp{}, errors.New("workspace manifest walk requires python3 inside sandbox image to preserve entry kinds without following symlinks (exit 127)")
	}
	if res.ExitCode != 0 {
		return sandboxdriver.FSManifestResp{}, fmt.Errorf("workspace manifest walk exited %d: %s", res.ExitCode, strings.TrimSpace(string(res.Stderr)))
	}

	manifestBytes, truncated, err := downloadFileBounded(ctx, sb.dp, outPath, maxWalkManifestBytes)
	if err != nil {
		return sandboxdriver.FSManifestResp{}, fmt.Errorf("download workspace manifest: %w", err)
	}
	if truncated {
		return sandboxdriver.FSManifestResp{}, fmt.Errorf("%w: workspace manifest exceeded frame budget", sandboxdriver.ErrLimitExceeded)
	}

	var manifest walkMetadataManifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		return sandboxdriver.FSManifestResp{}, fmt.Errorf("decode workspace manifest: %w", err)
	}
	if manifest.Error != "" {
		switch manifest.ErrorCode {
		case "path_violation":
			return sandboxdriver.FSManifestResp{}, fmt.Errorf("%w: %s", sandboxdriver.ErrPathViolation, manifest.Error)
		case "not_found":
			return sandboxdriver.FSManifestResp{}, fmt.Errorf("%w: %s", sandboxdriver.ErrNotFound, manifest.Error)
		default:
			return sandboxdriver.FSManifestResp{}, errors.New(manifest.Error)
		}
	}

	return sandboxdriver.FSManifestResp{
		Entries:   manifest.Entries,
		Truncated: manifest.Truncated,
	}, nil
}

// downloadFileBounded reads absPath via DataPlane.ReadFile enforcing a strict
// byte ceiling. maxBytes < 0 means unlimited; maxBytes >= 0 enforces len <= maxBytes
// (so 0 allows only an empty file and never disables the cap).
func downloadFileBounded(ctx context.Context, dp *scalesandbox.DataPlane, absPath string, maxBytes int64) ([]byte, bool, error) {
	data, err := dp.ReadFile(ctx, absPath, maxBytes)
	if err != nil {
		if errors.Is(err, scalesandbox.ErrOutputTooLarge) {
			return nil, true, nil
		}
		return nil, false, mapConnectError(err)
	}
	return data, false, nil
}

// sanitizeK8sLabelValue converts an arbitrary string into a valid Kubernetes label value
// (<= 63 chars, [A-Za-z0-9._-], starting and ending with alphanumeric).
func sanitizeK8sLabelValue(v string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(v) {
		switch {
		case r >= 'a' && r <= 'z',
			r >= 'A' && r <= 'Z',
			r >= '0' && r <= '9',
			r == '-', r == '_', r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	s := strings.Trim(b.String(), "-_.")
	if len(s) > maxK8sLabelValueLen {
		s = strings.Trim(s[:maxK8sLabelValueLen], "-_.")
	}
	if s == "" {
		return "default"
	}
	return s
}

func parentWorkspaceDir(workDir, absPath string) string {
	parent := path.Dir(absPath)
	if !strings.HasPrefix(parent, workDir) {
		return workDir
	}
	return parent
}
