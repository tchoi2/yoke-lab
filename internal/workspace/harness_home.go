package workspace

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/tchoi2/yoke/internal/executor"
)

const (
	// DefaultRemoteHarnessHomeDir is the isolated per-agent HOME inside remote sandboxes.
	DefaultRemoteHarnessHomeDir = "/tmp/.yoke/home"

	harnessHomeMaxEntries        = 50000
	harnessHomeChunkBytes        = 512 * 1024
	harnessHomeBatchMaxRawBytes  = 512 * 1024
	harnessHomeExecOutputCap     = 2 * 1024 * 1024
	harnessHomeExecTimeout       = 60 * time.Second
	harnessHomeRetainedSnapshots = 3
)

// HarnessHomeEntry describes one regular file, directory, or symlink inside an
// agent's isolated remote harness home (/tmp/.yoke/home). Stored strictly in
// Zone 1 as a separate manifest root, never inside the workspace git tree.
type HarnessHomeEntry struct {
	Path          string `json:"path"`
	Kind          string `json:"kind"` // "file" | "dir" | "symlink"
	Mode          uint32 `json:"mode"`
	Size          int64  `json:"size,omitempty"`
	SHA256        string `json:"sha256,omitempty"`
	SymlinkTarget string `json:"symlink_target,omitempty"`
}

// HarnessHomeSnapshot is the verified Zone 1 metadata for one per-agent harness
// home snapshot, completely separate from workspace snapshots/diff/promote.
type HarnessHomeSnapshot struct {
	SnapshotID     string    `json:"snapshot_id"`
	AgentID        string    `json:"agent_id"`
	ManifestSHA256 string    `json:"manifest_sha256"`
	EntryCount     int       `json:"entry_count"`
	TotalBytes     int64     `json:"total_bytes"`
	CreatedAt      time.Time `json:"created_at"`
}

type persistedHarnessHomeSnapshot struct {
	Meta    HarnessHomeSnapshot `json:"meta"`
	Entries []HarnessHomeEntry  `json:"entries"`
}

type harnessHomeLatestRef struct {
	SnapshotID     string    `json:"snapshot_id"`
	AgentID        string    `json:"agent_id"`
	ManifestSHA256 string    `json:"manifest_sha256"`
	UpdatedAt      time.Time `json:"updated_at"`
}

func (b *GitBundleStore) harnessHomeLock(agentID string) *sync.Mutex {
	key := "hh:" + strings.TrimSpace(agentID)
	return b.workspaceLock(key)
}

func sanitizeHarnessHomeAgentID(agentID string) (string, error) {
	id := strings.TrimSpace(agentID)
	if id == "" {
		return "", fmt.Errorf("%w: agent_id is required for harness home", ErrInvalidRequest)
	}
	if strings.ContainsAny(id, "/\\\x00") || id == "." || id == ".." {
		return "", fmt.Errorf("%w: invalid agent_id %q for harness home", ErrInvalidRequest, agentID)
	}
	var sb strings.Builder
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			sb.WriteRune(r)
		} else {
			sb.WriteByte('_')
		}
	}
	sum := sha256.Sum256([]byte(id))
	return sb.String() + "-" + hex.EncodeToString(sum[:6]), nil
}

func (b *GitBundleStore) harnessHomeRootDir(agentID string) (string, error) {
	base := strings.TrimSpace(b.cfg.PrivateStoreDir)
	if base == "" {
		return "", fmt.Errorf("%w: PrivateStoreDir is not configured for harness home storage", ErrInvalidRequest)
	}
	dirName, err := sanitizeHarnessHomeAgentID(agentID)
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "harness-homes", dirName), nil
}

func validateRemoteHarnessHomeDir(dir string) (string, error) {
	d := strings.TrimSpace(dir)
	if d == "" {
		return "", fmt.Errorf("%w: remote harness home dir is empty", ErrInvalidRequest)
	}
	if strings.ContainsAny(d, "\x00\r\n") || !strings.HasPrefix(d, "/") {
		return "", fmt.Errorf("%w: invalid remote harness home dir %q", ErrUnsafeRestore, dir)
	}
	clean := path.Clean(d)
	if clean == "/" || clean == "/tmp" || clean == "/workspace" || strings.Contains(clean, "/../") {
		return "", fmt.Errorf("%w: unsafe remote harness home dir %q", ErrUnsafeRestore, dir)
	}
	return clean, nil
}

// ResolveRemoteHarnessHomeDir determines the isolated per-sandbox harness home path.
// On real container/VM sandboxes (TMPDIR unset or "/tmp") this returns "/tmp/.yoke/home".
// On host-process test drivers with per-sandbox TMPDIR (e.g. fakedriver), this returns
// "$TMPDIR/.yoke/home" so parallel test sandboxes never share host /tmp state.
func (b *GitBundleStore) ResolveRemoteHarnessHomeDir(ctx context.Context, execClient executor.WorkspaceExecutor) (string, error) {
	if execClient == nil {
		return "", fmt.Errorf("%w: executor is required", ErrInvalidRequest)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	resp, err := execClient.Exec(ctx, executor.ExecReq{
		Argv: []string{
			"sh", "-c",
			`t="${TMPDIR:-/tmp}"; if [ -z "$t" ] || [ "$t" = "/tmp" ]; then printf '/tmp/.yoke/home'; else printf '%s/.yoke/home' "${t%/}"; fi`,
		},
		Timeout: 10 * time.Second,
	})
	if err != nil {
		return "", fmt.Errorf("resolve remote harness home dir: %w", err)
	}
	if resp.ExitCode != 0 {
		return "", fmt.Errorf("resolve remote harness home dir failed (exit %d): %s", resp.ExitCode, strings.TrimSpace(resp.Stderr))
	}
	return validateRemoteHarnessHomeDir(resp.Stdout)
}

// HarnessHomeFilter selects which paths under the remote harness home are
// permitted during snapshot and rehydrate.
type HarnessHomeFilter string

const (
	// HarnessHomeFilterDefault keeps generic harness-home files while excluding
	// bulky transient package caches.
	HarnessHomeFilterDefault HarnessHomeFilter = ""

	// HarnessHomeFilterClaudeCode restricts snapshot and rehydrate to a strict
	// allowlist of only the transcript files required for claude --resume
	// (regular .jsonl files and real ancestor directories under .claude/projects/).
	// All settings, .claude.json, hooks, agents, plugins, commands, skills,
	// symlinks, and other files are excluded.
	HarnessHomeFilterClaudeCode HarnessHomeFilter = "claude-code"

	// HarnessHomeFilterOpencode restricts snapshot and rehydrate to a strict
	// allowlist of only the SQLite database files required for OpenCode session
	// continuity (data/opencode/opencode.db, opencode.db-wal, opencode.db-shm,
	// plus their real directory ancestors data and data/opencode). All other
	// paths — including data/opencode/snapshot/ undo git repos, state/, config/,
	// home/, cache/, and symlinks — are excluded.
	HarnessHomeFilterOpencode HarnessHomeFilter = "opencode"

	// HarnessHomeFilterAgy restricts snapshot and rehydrate to a strict
	// allowlist of only the SQLite conversation files required for agy
	// --conversation resume (.gemini/antigravity-cli/conversations/<id>.db,
	// .db-wal, .db-shm, plus their real directory ancestors .gemini,
	// .gemini/antigravity-cli, and .gemini/antigravity-cli/conversations).
	// All other paths -- including .gemini/config/, hooks.json, agents/,
	// worktrees/, brain/, cache/, conversation_summaries.db, and symlinks --
	// are excluded.
	HarnessHomeFilterAgy HarnessHomeFilter = "agy"
)

// HarnessHomeOption customizes SnapshotHarnessHome and InitOrRehydrateHarnessHome.
type HarnessHomeOption func(*harnessHomeOptions)

type harnessHomeOptions struct {
	filter HarnessHomeFilter
}

// WithHarnessHomeFilter sets the path filter applied during harness-home
// snapshot and rehydrate.
func WithHarnessHomeFilter(filter HarnessHomeFilter) HarnessHomeOption {
	return func(o *harnessHomeOptions) {
		o.filter = filter
	}
}

func resolveHarnessHomeOptions(opts []HarnessHomeOption) harnessHomeOptions {
	var o harnessHomeOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	return o
}

func hasDotDotSegment(raw string) bool {
	for _, seg := range strings.Split(raw, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

// isAllowedHarnessHomeEntry is the single self-contained allowlist gate for
// harness-home paths, enforced as defense in depth on both SnapshotHarnessHome
// and InitOrRehydrateHarnessHome.
func isAllowedHarnessHomeEntry(filter HarnessHomeFilter, relPath, kind string) bool {
	if hasDotDotSegment(relPath) {
		return false
	}
	norm, err := NormalizeRelPath(relPath)
	if err != nil {
		return false
	}
	if filter == HarnessHomeFilterClaudeCode {
		parts := strings.Split(norm, "/")
		if len(parts) < 1 || parts[0] != ".claude" {
			return false
		}
		switch kind {
		case "dir":
			if len(parts) == 1 {
				return true
			}
			return parts[1] == "projects"
		case "file":
			if len(parts) < 4 || parts[1] != "projects" {
				return false
			}
			base := parts[len(parts)-1]
			return strings.HasSuffix(base, ".jsonl") && len(base) > len(".jsonl")
		default:
			return false
		}
	}
	if filter == HarnessHomeFilterOpencode {
		switch kind {
		case "dir":
			return norm == "data" || norm == "data/opencode"
		case "file":
			return norm == "data/opencode/opencode.db" ||
				norm == "data/opencode/opencode.db-wal" ||
				norm == "data/opencode/opencode.db-shm"
		default:
			return false
		}
	}
	if filter == HarnessHomeFilterAgy {
		switch kind {
		case "dir":
			return norm == ".gemini" ||
				norm == ".gemini/antigravity-cli" ||
				norm == ".gemini/antigravity-cli/conversations"
		case "file":
			const prefix = ".gemini/antigravity-cli/conversations/"
			if !strings.HasPrefix(norm, prefix) {
				return false
			}
			base := strings.TrimPrefix(norm, prefix)
			if strings.Contains(base, "/") {
				return false
			}
			return isValidAgyConversationDBFilename(base)
		default:
			return false
		}
	}
	if isExcludedHarnessHomePath(norm) {
		return false
	}
	return true
}

func isValidAgyConversationDBFilename(base string) bool {
	var id string
	switch {
	case strings.HasSuffix(base, ".db-wal"):
		id = strings.TrimSuffix(base, ".db-wal")
	case strings.HasSuffix(base, ".db-shm"):
		id = strings.TrimSuffix(base, ".db-shm")
	case strings.HasSuffix(base, ".db"):
		id = strings.TrimSuffix(base, ".db")
	default:
		return false
	}
	if len(id) == 0 || len(id) > 128 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
		if !ok {
			return false
		}
	}
	return true
}

func filterHarnessHomeEntries(filter HarnessHomeFilter, in []HarnessHomeEntry) []HarnessHomeEntry {
	if filter == HarnessHomeFilterDefault {
		out := make([]HarnessHomeEntry, 0, len(in))
		for _, e := range in {
			if !isAllowedHarnessHomeEntry(filter, e.Path, e.Kind) {
				continue
			}
			out = append(out, e)
		}
		return out
	}
	allowed := make([]HarnessHomeEntry, 0, len(in))
	neededDirs := make(map[string]bool)
	for _, e := range in {
		if !isAllowedHarnessHomeEntry(filter, e.Path, e.Kind) {
			continue
		}
		allowed = append(allowed, e)
		if e.Kind == "file" {
			cur := path.Dir(e.Path)
			for cur != "." && cur != "/" && cur != "" {
				neededDirs[cur] = true
				next := path.Dir(cur)
				if next == cur {
					break
				}
				cur = next
			}
		}
	}
	out := make([]HarnessHomeEntry, 0, len(allowed))
	for _, e := range allowed {
		if e.Kind == "dir" && !neededDirs[e.Path] {
			continue
		}
		out = append(out, e)
	}
	return out
}

const pyWalkHarnessHomeScript = `
import hashlib, json, os, re, stat, sys

root = sys.argv[1]
max_entries = int(sys.argv[2])
filter_mode = sys.argv[3] if len(sys.argv) > 3 else ""
entries = []

EXCLUDED_TOP_DIRS = {
    ".cache", "cache", "config", ".npm", ".yarn", ".pnpm-store", ".bun",
    ".cargo", ".rustup", ".m2", ".gradle", ".ivy2", ".sbt",
    ".nuget", ".pyenv", ".nvm", ".rbenv", "go", "node_modules", ".Trash",
}
EXCLUDED_REL_DIRS = {
    ".local/share/uv",
    ".local/share/virtualenv",
    ".local/pipx",
    ".config/opencode",
}

def is_excluded_dir(rel_path):
    parts = rel_path.split("/")
    top = parts[0]
    if top in EXCLUDED_TOP_DIRS or rel_path in EXCLUDED_REL_DIRS:
        return True
    if top == "home" and len(parts) > 1:
        sub = "/".join(parts[1:])
        if parts[1] in EXCLUDED_TOP_DIRS or sub in EXCLUDED_REL_DIRS:
            return True
    return False

def hash_regular_file(full):
    h = hashlib.sha256()
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(full, flags)
    with os.fdopen(fd, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()

def append_entry(item):
    entries.append(item)
    if len(entries) > max_entries:
        sys.stderr.write("harness home entry limit exceeded\n")
        sys.exit(2)

if os.path.isdir(root) and not os.path.islink(root):
    if filter_mode == "claude-code":
        claude_dir = os.path.join(root, ".claude")
        proj_dir = os.path.join(claude_dir, "projects")
        try:
            cst = os.lstat(claude_dir)
            pst = os.lstat(proj_dir)
        except OSError:
            cst = pst = None
        if (
            cst is not None and stat.S_ISDIR(cst.st_mode) and not stat.S_ISLNK(cst.st_mode)
            and pst is not None and stat.S_ISDIR(pst.st_mode) and not stat.S_ISLNK(pst.st_mode)
        ):
            append_entry({"path": ".claude", "kind": "dir", "mode": stat.S_IMODE(cst.st_mode) & 0o777})
            for dirpath, dirnames, filenames in os.walk(proj_dir, followlinks=False):
                dirnames.sort()
                filenames.sort()
                rel_dir = os.path.relpath(dirpath, root).replace(os.sep, "/")
                dst = os.lstat(dirpath)
                if stat.S_ISLNK(dst.st_mode) or not stat.S_ISDIR(dst.st_mode):
                    dirnames[:] = []
                    continue
                append_entry({"path": rel_dir, "kind": "dir", "mode": stat.S_IMODE(dst.st_mode) & 0o777})
                for name in list(dirnames):
                    full = os.path.join(dirpath, name)
                    st = os.lstat(full)
                    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                        dirnames.remove(name)
                parts = rel_dir.split("/")
                if len(parts) < 3:
                    continue
                for name in filenames:
                    if not name.endswith(".jsonl") or len(name) <= len(".jsonl"):
                        continue
                    full = os.path.join(dirpath, name)
                    st = os.lstat(full)
                    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                        continue
                    rel = os.path.relpath(full, root).replace(os.sep, "/")
                    append_entry({
                        "path": rel,
                        "kind": "file",
                        "mode": stat.S_IMODE(st.st_mode) & 0o777,
                        "size": st.st_size,
                        "sha256": hash_regular_file(full),
                    })
    elif filter_mode == "opencode":
        data_dir = os.path.join(root, "data")
        oc_dir = os.path.join(data_dir, "opencode")
        try:
            dst = os.lstat(data_dir)
            ost = os.lstat(oc_dir)
        except OSError:
            dst = ost = None
        if (
            dst is not None and stat.S_ISDIR(dst.st_mode) and not stat.S_ISLNK(dst.st_mode)
            and ost is not None and stat.S_ISDIR(ost.st_mode) and not stat.S_ISLNK(ost.st_mode)
        ):
            oc_files = []
            for fname in ("opencode.db", "opencode.db-wal", "opencode.db-shm"):
                full = os.path.join(oc_dir, fname)
                try:
                    st = os.lstat(full)
                except OSError:
                    continue
                if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                    continue
                oc_files.append({
                    "path": "data/opencode/" + fname,
                    "kind": "file",
                    "mode": stat.S_IMODE(st.st_mode) & 0o777,
                    "size": st.st_size,
                    "sha256": hash_regular_file(full),
                })
            if oc_files:
                append_entry({"path": "data", "kind": "dir", "mode": stat.S_IMODE(dst.st_mode) & 0o777})
                append_entry({"path": "data/opencode", "kind": "dir", "mode": stat.S_IMODE(ost.st_mode) & 0o777})
                for item in oc_files:
                    append_entry(item)
    elif filter_mode == "agy":
        gem_dir = os.path.join(root, ".gemini")
        cli_dir = os.path.join(gem_dir, "antigravity-cli")
        conv_dir = os.path.join(cli_dir, "conversations")
        try:
            gst = os.lstat(gem_dir)
            cst = os.lstat(cli_dir)
            vst = os.lstat(conv_dir)
        except OSError:
            gst = cst = vst = None
        if (
            gst is not None and stat.S_ISDIR(gst.st_mode) and not stat.S_ISLNK(gst.st_mode)
            and cst is not None and stat.S_ISDIR(cst.st_mode) and not stat.S_ISLNK(cst.st_mode)
            and vst is not None and stat.S_ISDIR(vst.st_mode) and not stat.S_ISLNK(vst.st_mode)
        ):
            agy_re = re.compile(r"^[A-Za-z0-9_-]{1,128}\.db(?:-wal|-shm)?$")
            agy_files = []
            try:
                names = sorted(os.listdir(conv_dir))
            except OSError:
                names = []
            for fname in names:
                if not agy_re.match(fname):
                    continue
                full = os.path.join(conv_dir, fname)
                try:
                    st = os.lstat(full)
                except OSError:
                    continue
                if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                    continue
                agy_files.append({
                    "path": ".gemini/antigravity-cli/conversations/" + fname,
                    "kind": "file",
                    "mode": stat.S_IMODE(st.st_mode) & 0o777,
                    "size": st.st_size,
                    "sha256": hash_regular_file(full),
                })
            if agy_files:
                append_entry({"path": ".gemini", "kind": "dir", "mode": stat.S_IMODE(gst.st_mode) & 0o777})
                append_entry({"path": ".gemini/antigravity-cli", "kind": "dir", "mode": stat.S_IMODE(cst.st_mode) & 0o777})
                append_entry({"path": ".gemini/antigravity-cli/conversations", "kind": "dir", "mode": stat.S_IMODE(vst.st_mode) & 0o777})
                for item in agy_files:
                    append_entry(item)
    else:
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames.sort()
            filenames.sort()
            rel_dir = os.path.relpath(dirpath, root)
            if rel_dir != ".":
                rel_dir_posix = rel_dir.replace(os.sep, "/")
                if is_excluded_dir(rel_dir_posix):
                    dirnames[:] = []
                    continue
                st = os.lstat(dirpath)
                append_entry({
                    "path": rel_dir_posix,
                    "kind": "dir",
                    "mode": stat.S_IMODE(st.st_mode) & 0o777,
                })
            for name in list(dirnames):
                full = os.path.join(dirpath, name)
                rel = os.path.relpath(full, root).replace(os.sep, "/")
                st = os.lstat(full)
                if stat.S_ISLNK(st.st_mode):
                    if not is_excluded_dir(rel):
                        append_entry({
                            "path": rel,
                            "kind": "symlink",
                            "mode": stat.S_IMODE(st.st_mode) & 0o777,
                            "symlink_target": os.readlink(full),
                        })
                    dirnames.remove(name)
                elif is_excluded_dir(rel):
                    dirnames.remove(name)
            for name in filenames:
                full = os.path.join(dirpath, name)
                st = os.lstat(full)
                rel = os.path.relpath(full, root).replace(os.sep, "/")
                if is_excluded_dir(rel):
                    continue
                if stat.S_ISLNK(st.st_mode):
                    append_entry({
                        "path": rel,
                        "kind": "symlink",
                        "mode": stat.S_IMODE(st.st_mode) & 0o777,
                        "symlink_target": os.readlink(full),
                    })
                elif stat.S_ISREG(st.st_mode):
                    append_entry({
                        "path": rel,
                        "kind": "file",
                        "mode": stat.S_IMODE(st.st_mode) & 0o777,
                        "size": st.st_size,
                        "sha256": hash_regular_file(full),
                    })

json.dump({"entries": entries}, sys.stdout)
`

const nodeWalkHarnessHomeScript = `
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const root = process.argv[1];
const maxEntries = parseInt(process.argv[2], 10);
const filterMode = process.argv[3] || '';
const entries = [];

const EXCLUDED_TOP_DIRS = new Set([
  '.cache', 'cache', 'config', '.npm', '.yarn', '.pnpm-store', '.bun',
  '.cargo', '.rustup', '.m2', '.gradle', '.ivy2', '.sbt',
  '.nuget', '.pyenv', '.nvm', '.rbenv', 'go', 'node_modules', '.Trash',
]);
const EXCLUDED_REL_DIRS = new Set([
  '.local/share/uv',
  '.local/share/virtualenv',
  '.local/pipx',
  '.config/opencode',
]);

function isExcludedDir(rel) {
  const parts = rel.split('/');
  const top = parts[0];
  if (EXCLUDED_TOP_DIRS.has(top) || EXCLUDED_REL_DIRS.has(rel)) {
    return true;
  }
  if (top === 'home' && parts.length > 1) {
    const sub = parts.slice(1).join('/');
    if (EXCLUDED_TOP_DIRS.has(parts[1]) || EXCLUDED_REL_DIRS.has(sub)) {
      return true;
    }
  }
  return false;
}

function lstatOrNull(p) {
  try { return fs.lstatSync(p); } catch { return null; }
}

function pushEntry(item) {
  entries.push(item);
  if (entries.length > maxEntries) {
    process.stderr.write('harness home entry limit exceeded\n');
    process.exit(2);
  }
}

function hashRegularFile(full) {
  const nofollow = fs.constants.O_NOFOLLOW || 0;
  const fd = fs.openSync(full, fs.constants.O_RDONLY | nofollow);
  try {
    const h = crypto.createHash('sha256');
    const buf = Buffer.allocUnsafe(65536);
    while (true) {
      const n = fs.readSync(fd, buf, 0, buf.length, null);
      if (n <= 0) break;
      h.update(buf.subarray(0, n));
    }
    return h.digest('hex');
  } finally {
    fs.closeSync(fd);
  }
}

function walkClaudeProjects(dir, depth) {
  let names;
  try { names = fs.readdirSync(dir).sort(); } catch { return; }
  for (const name of names) {
    const full = path.join(dir, name);
    const st = lstatOrNull(full);
    if (!st || st.isSymbolicLink()) continue;
    const rel = path.relative(root, full).split(path.sep).join('/');
    if (st.isDirectory()) {
      pushEntry({ path: rel, kind: 'dir', mode: st.mode & 0o777 });
      walkClaudeProjects(full, depth + 1);
    } else if (st.isFile() && depth >= 1 && name.endsWith('.jsonl') && name.length > 6) {
      pushEntry({ path: rel, kind: 'file', mode: st.mode & 0o777, size: st.size, sha256: hashRegularFile(full) });
    }
  }
}

function walk(dir) {
  let names;
  try { names = fs.readdirSync(dir).sort(); } catch { return; }
  for (const name of names) {
    const full = path.join(dir, name);
    const st = fs.lstatSync(full);
    const rel = path.relative(root, full).split(path.sep).join('/');
    if (st.isSymbolicLink()) {
      if (!isExcludedDir(rel)) {
        pushEntry({ path: rel, kind: 'symlink', mode: st.mode & 0o777, symlink_target: fs.readlinkSync(full) });
      }
    } else if (st.isDirectory()) {
      if (isExcludedDir(rel)) continue;
      pushEntry({ path: rel, kind: 'dir', mode: st.mode & 0o777 });
      walk(full);
    } else if (st.isFile()) {
      if (isExcludedDir(rel)) continue;
      pushEntry({ path: rel, kind: 'file', mode: st.mode & 0o777, size: st.size, sha256: hashRegularFile(full) });
    }
  }
}

const rst = lstatOrNull(root);
if (rst && rst.isDirectory() && !rst.isSymbolicLink()) {
  if (filterMode === 'claude-code') {
    const claudeDir = path.join(root, '.claude');
    const projDir = path.join(claudeDir, 'projects');
    const cst = lstatOrNull(claudeDir);
    const pst = lstatOrNull(projDir);
    if (cst && cst.isDirectory() && !cst.isSymbolicLink() && pst && pst.isDirectory() && !pst.isSymbolicLink()) {
      pushEntry({ path: '.claude', kind: 'dir', mode: cst.mode & 0o777 });
      pushEntry({ path: '.claude/projects', kind: 'dir', mode: pst.mode & 0o777 });
      walkClaudeProjects(projDir, 0);
    }
  } else if (filterMode === 'opencode') {
    const dataDir = path.join(root, 'data');
    const ocDir = path.join(dataDir, 'opencode');
    const dst = lstatOrNull(dataDir);
    const ost = lstatOrNull(ocDir);
    if (dst && dst.isDirectory() && !dst.isSymbolicLink() && ost && ost.isDirectory() && !ost.isSymbolicLink()) {
      const ocFiles = [];
      for (const fname of ['opencode.db', 'opencode.db-wal', 'opencode.db-shm']) {
        const full = path.join(ocDir, fname);
        const st = lstatOrNull(full);
        if (!st || st.isSymbolicLink() || !st.isFile()) continue;
        ocFiles.push({
          path: 'data/opencode/' + fname,
          kind: 'file',
          mode: st.mode & 0o777,
          size: st.size,
          sha256: hashRegularFile(full),
        });
      }
      if (ocFiles.length > 0) {
        pushEntry({ path: 'data', kind: 'dir', mode: dst.mode & 0o777 });
        pushEntry({ path: 'data/opencode', kind: 'dir', mode: ost.mode & 0o777 });
        for (const item of ocFiles) pushEntry(item);
      }
    }
  } else if (filterMode === 'agy') {
    const gemDir = path.join(root, '.gemini');
    const cliDir = path.join(gemDir, 'antigravity-cli');
    const convDir = path.join(cliDir, 'conversations');
    const gst = lstatOrNull(gemDir);
    const cst = lstatOrNull(cliDir);
    const vst = lstatOrNull(convDir);
    if (
      gst && gst.isDirectory() && !gst.isSymbolicLink() &&
      cst && cst.isDirectory() && !cst.isSymbolicLink() &&
      vst && vst.isDirectory() && !vst.isSymbolicLink()
    ) {
      const agyRe = /^[A-Za-z0-9_-]{1,128}\.db(?:-wal|-shm)?$/;
      const agyFiles = [];
      let names = [];
      try { names = fs.readdirSync(convDir).sort(); } catch {}
      for (const fname of names) {
        if (!agyRe.test(fname)) continue;
        const full = path.join(convDir, fname);
        const st = lstatOrNull(full);
        if (!st || st.isSymbolicLink() || !st.isFile()) continue;
        agyFiles.push({
          path: '.gemini/antigravity-cli/conversations/' + fname,
          kind: 'file',
          mode: st.mode & 0o777,
          size: st.size,
          sha256: hashRegularFile(full),
        });
      }
      if (agyFiles.length > 0) {
        pushEntry({ path: '.gemini', kind: 'dir', mode: gst.mode & 0o777 });
        pushEntry({ path: '.gemini/antigravity-cli', kind: 'dir', mode: cst.mode & 0o777 });
        pushEntry({ path: '.gemini/antigravity-cli/conversations', kind: 'dir', mode: vst.mode & 0o777 });
        for (const item of agyFiles) pushEntry(item);
      }
    }
  } else {
    walk(root);
  }
}
process.stdout.write(JSON.stringify({ entries }));
`

const pyReadBatchScript = `
import base64, json, os, stat, sys

root = sys.argv[1]
reqs = json.load(sys.stdin)

def open_rel_nofollow(rel):
    parts = [p for p in rel.split("/") if p and p != "."]
    if not parts or any(p == ".." for p in parts):
        raise ValueError("unsafe path: " + rel)
    rst = os.lstat(root)
    if stat.S_ISLNK(rst.st_mode) or not stat.S_ISDIR(rst.st_mode):
        raise ValueError("root is not a real directory")
    cur = root
    for p in parts[:-1]:
        cur = os.path.join(cur, p)
        st = os.lstat(cur)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise ValueError("non-dir or symlink ancestor: " + rel)
    full = os.path.join(cur, parts[-1])
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(full, flags)
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        os.close(fd)
        raise ValueError("not a regular file: " + rel)
    return fd

out = []
for item in reqs:
    rel = item["path"]
    off = int(item.get("offset", 0))
    length = int(item.get("length", -1))
    fd = open_rel_nofollow(rel)
    try:
        if off > 0:
            os.lseek(fd, off, os.SEEK_SET)
        chunks = []
        rem = length
        while True:
            n = 65536 if rem < 0 else min(65536, rem)
            if n == 0:
                break
            b = os.read(fd, n)
            if not b:
                break
            chunks.append(b)
            if rem > 0:
                rem -= len(b)
        data = b"".join(chunks)
    finally:
        os.close(fd)
    out.append({"path": rel, "offset": off, "data_b64": base64.b64encode(data).decode("ascii")})
json.dump(out, sys.stdout)
`

const nodeReadBatchScript = `
const fs = require('fs');
const path = require('path');

const root = process.argv[1];
const reqs = JSON.parse(fs.readFileSync(0, 'utf8'));

function openRelNoFollow(rel) {
  const parts = rel.split('/').filter((p) => p && p !== '.');
  if (parts.length === 0 || parts.some((p) => p === '..')) {
    throw new Error('unsafe path: ' + rel);
  }
  const rst = fs.lstatSync(root);
  if (rst.isSymbolicLink() || !rst.isDirectory()) {
    throw new Error('root is not a real directory');
  }
  let cur = root;
  for (let i = 0; i < parts.length - 1; i++) {
    cur = path.join(cur, parts[i]);
    const st = fs.lstatSync(cur);
    if (st.isSymbolicLink() || !st.isDirectory()) {
      throw new Error('non-dir or symlink ancestor: ' + rel);
    }
  }
  const full = path.join(cur, parts[parts.length - 1]);
  const nofollow = fs.constants.O_NOFOLLOW || 0;
  const fd = fs.openSync(full, fs.constants.O_RDONLY | nofollow);
  const st = fs.fstatSync(fd);
  if (!st.isFile()) {
    fs.closeSync(fd);
    throw new Error('not a regular file: ' + rel);
  }
  return { fd, size: st.size };
}

const out = [];
for (const item of reqs) {
  const { fd, size } = openRelNoFollow(item.path);
  const off = item.offset || 0;
  const len = item.length > 0 ? item.length : Math.max(0, size - off);
  const buf = Buffer.alloc(len);
  try {
    const n = len > 0 ? fs.readSync(fd, buf, 0, len, off) : 0;
    out.push({ path: item.path, offset: off, data_b64: buf.subarray(0, n).toString('base64') });
  } finally {
    fs.closeSync(fd);
  }
}
process.stdout.write(JSON.stringify(out));
`

// ErrClaudeManagedSettingsTampered is returned fail-closed when /etc/claude-code
// (or the configured system managed-settings directory) is planted, modified, or
// replaced with a symlink relative to the clean sandbox baseline.
var ErrClaudeManagedSettingsTampered = errors.New("claude managed settings directory tampered or unexpectedly present")

// DefaultClaudeManagedSettingsDir is the system-wide managed-settings directory
// that Claude Code honors regardless of --setting-sources "".
const DefaultClaudeManagedSettingsDir = "/etc/claude-code"

// ClaudeScrubOption customizes ScrubClaudeHarnessHome.
type ClaudeScrubOption func(*claudeScrubOptions)

type claudeScrubOptions struct {
	managedSettingsDir      string
	managedSettingsBaseline string
	hasBaseline             bool
}

// WithClaudeManagedSettingsDir overrides the managed-settings directory checked
// by ScrubClaudeHarnessHome (defaults to /etc/claude-code).
func WithClaudeManagedSettingsDir(dir string) ClaudeScrubOption {
	return func(o *claudeScrubOptions) {
		if d := strings.TrimSpace(dir); d != "" {
			o.managedSettingsDir = d
		}
	}
}

// WithClaudeManagedSettingsBaseline requires the managed-settings directory
// fingerprint to match baseline (computed on a clean sandbox via
// HashClaudeManagedSettings). Empty baseline with this option set fails closed.
func WithClaudeManagedSettingsBaseline(baseline string) ClaudeScrubOption {
	return func(o *claudeScrubOptions) {
		o.managedSettingsBaseline = strings.TrimSpace(baseline)
		o.hasBaseline = true
	}
}

// ClaudeManagedSettingsBaseline captures the clean-sandbox fingerprint of
// /etc/claude-code alongside writability metadata for audit warnings.
type ClaudeManagedSettingsBaseline struct {
	SHA256         string `json:"sha256"`
	DirWritable    bool   `json:"dir_writable"`
	ParentWritable bool   `json:"parent_writable"`
	IsRoot         bool   `json:"is_root"`
}

const pyClaudeManagedSettingsHelper = `
def _yoke_walk_onerror(err):
    raise err

def hash_file_nofollow(full):
    h = hashlib.sha256()
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(full, flags)
    with os.fdopen(fd, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()

def fingerprint_managed_dir(p):
    if not os.path.lexists(p):
        record = "absent\n"
    else:
        st = os.lstat(p)
        if stat.S_ISLNK(st.st_mode):
            record = "symlink:" + os.readlink(p) + "\n"
        elif stat.S_ISREG(st.st_mode):
            record = "file:" + hash_file_nofollow(p) + "\n"
        elif not stat.S_ISDIR(st.st_mode):
            record = "other:" + str(stat.S_IFMT(st.st_mode)) + "\n"
        else:
            lines = []
            for dirpath, dirnames, filenames in os.walk(p, followlinks=False, onerror=_yoke_walk_onerror):
                dirnames.sort()
                filenames.sort()
                for name in list(dirnames):
                    full = os.path.join(dirpath, name)
                    rel = os.path.relpath(full, p).replace(os.sep, "/")
                    cst = os.lstat(full)
                    if stat.S_ISLNK(cst.st_mode):
                        lines.append("L:" + rel + ":" + os.readlink(full) + "\n")
                        dirnames.remove(name)
                    elif stat.S_ISDIR(cst.st_mode):
                        lines.append("D:" + rel + "\n")
                    else:
                        lines.append("O:" + rel + "\n")
                        dirnames.remove(name)
                for name in filenames:
                    full = os.path.join(dirpath, name)
                    rel = os.path.relpath(full, p).replace(os.sep, "/")
                    cst = os.lstat(full)
                    if stat.S_ISLNK(cst.st_mode):
                        lines.append("L:" + rel + ":" + os.readlink(full) + "\n")
                    elif stat.S_ISREG(cst.st_mode):
                        lines.append("F:" + rel + ":" + hash_file_nofollow(full) + "\n")
                    else:
                        lines.append("O:" + rel + "\n")
            lines.sort()
            record = "dir:\n" + "".join(lines)
    return hashlib.sha256(record.encode("utf-8")).hexdigest()
`

const nodeClaudeManagedSettingsHelper = `
function lstatOrNull(p) {
  try { return fs.lstatSync(p); } catch (e) {
    if (e && e.code === 'ENOENT') return null;
    throw e;
  }
}

function hashFileNoFollow(full) {
  const nofollow = fs.constants.O_NOFOLLOW || 0;
  const fd = fs.openSync(full, fs.constants.O_RDONLY | nofollow);
  try {
    const h = crypto.createHash('sha256');
    const buf = Buffer.allocUnsafe(65536);
    while (true) {
      const n = fs.readSync(fd, buf, 0, buf.length, null);
      if (n <= 0) break;
      h.update(buf.subarray(0, n));
    }
    return h.digest('hex');
  } finally {
    fs.closeSync(fd);
  }
}

function fingerprintManagedDir(p) {
  const st = lstatOrNull(p);
  let record;
  if (!st) {
    record = 'absent\n';
  } else if (st.isSymbolicLink()) {
    record = 'symlink:' + fs.readlinkSync(p) + '\n';
  } else if (st.isFile()) {
    record = 'file:' + hashFileNoFollow(p) + '\n';
  } else if (!st.isDirectory()) {
    record = 'other:' + String(st.mode & 0o170000) + '\n';
  } else {
    const lines = [];
    function walk(dir) {
      for (const name of fs.readdirSync(dir).sort()) {
        const full = path.join(dir, name);
        const rel = path.relative(p, full).split(path.sep).join('/');
        const cst = fs.lstatSync(full);
        if (cst.isSymbolicLink()) {
          lines.push('L:' + rel + ':' + fs.readlinkSync(full) + '\n');
        } else if (cst.isDirectory()) {
          lines.push('D:' + rel + '\n');
          walk(full);
        } else if (cst.isFile()) {
          lines.push('F:' + rel + ':' + hashFileNoFollow(full) + '\n');
        } else {
          lines.push('O:' + rel + '\n');
        }
      }
    }
    walk(p);
    lines.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    record = 'dir:\n' + lines.join('');
  }
  return crypto.createHash('sha256').update(Buffer.from(record, 'utf8')).digest('hex');
}
`

const pyBaselineClaudeManagedSettingsScript = `
import hashlib, json, os, stat, sys
` + pyClaudeManagedSettingsHelper + `
managed_dir = sys.argv[1]
sha = fingerprint_managed_dir(managed_dir)
parent = os.path.dirname(managed_dir.rstrip("/")) or "/"
euid = os.geteuid() if hasattr(os, "geteuid") else -1
dir_writable = os.path.lexists(managed_dir) and os.access(managed_dir, os.W_OK)
parent_writable = os.path.lexists(parent) and os.access(parent, os.W_OK)
json.dump({
    "sha256": sha,
    "dir_writable": bool(dir_writable),
    "parent_writable": bool(parent_writable),
    "is_root": (euid == 0),
}, sys.stdout)
`

const nodeBaselineClaudeManagedSettingsScript = `
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
` + nodeClaudeManagedSettingsHelper + `
function isWritable(p) {
  try { fs.accessSync(p, fs.constants.W_OK); return true; } catch { return false; }
}
const managedDir = process.argv[1];
const sha = fingerprintManagedDir(managedDir);
const trimmed = managedDir.replace(/\/+$/, '');
const parent = path.dirname(trimmed || '/') || '/';
const euid = typeof process.geteuid === 'function' ? process.geteuid() : -1;
const dirWritable = Boolean(lstatOrNull(managedDir)) && isWritable(managedDir);
const parentWritable = Boolean(lstatOrNull(parent)) && isWritable(parent);
process.stdout.write(JSON.stringify({
  sha256: sha,
  dir_writable: dirWritable,
  parent_writable: parentWritable,
  is_root: euid === 0,
}));
`

const pyHashClaudeManagedSettingsScript = `
import hashlib, os, stat, sys
` + pyClaudeManagedSettingsHelper + `
sys.stdout.write(fingerprint_managed_dir(sys.argv[1]))
`

const nodeHashClaudeManagedSettingsScript = `
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
` + nodeClaudeManagedSettingsHelper + `
process.stdout.write(fingerprintManagedDir(process.argv[1]));
`

const pyVerifyClaudeManagedSettingsScript = `
import hashlib, os, stat, sys
` + pyClaudeManagedSettingsHelper + `
managed_dir = sys.argv[1]
want = (sys.argv[2] if len(sys.argv) > 2 else "").strip().lower()
if not want:
    sys.stderr.write("missing claude managed settings baseline for " + managed_dir + "\n")
    sys.exit(44)
try:
    got = fingerprint_managed_dir(managed_dir)
except OSError as e:
    sys.stderr.write("claude managed settings dir " + managed_dir + " unreadable (tamper): " + str(e) + "\n")
    sys.exit(44)
sys.stdout.write(got)
if got != want:
    sys.stderr.write("claude managed settings dir " + managed_dir + " tampered: got " + got + " != baseline " + want + "\n")
    sys.exit(44)
`

const nodeVerifyClaudeManagedSettingsScript = `
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
` + nodeClaudeManagedSettingsHelper + `
const managedDir = process.argv[1];
const want = (process.argv[2] || '').trim().toLowerCase();
if (!want) {
  process.stderr.write('missing claude managed settings baseline for ' + managedDir + '\n');
  process.exit(44);
}
let got;
try {
  got = fingerprintManagedDir(managedDir);
} catch (e) {
  process.stderr.write('claude managed settings dir ' + managedDir + ' unreadable (tamper): ' + (e && e.message ? e.message : String(e)) + '\n');
  process.exit(44);
}
process.stdout.write(got);
if (got !== want) {
  process.stderr.write('claude managed settings dir ' + managedDir + ' tampered: got ' + got + ' != baseline ' + want + '\n');
  process.exit(44);
}
`

// BaselineClaudeManagedSettings captures the clean-sandbox SHA-256 fingerprint
// of managedDir (defaults to /etc/claude-code) along with writability metadata
// so Mode B can warn if the sandbox UID can write /etc/claude-code or /etc.
func BaselineClaudeManagedSettings(
	ctx context.Context,
	execClient executor.WorkspaceExecutor,
	managedDir string,
) (ClaudeManagedSettingsBaseline, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return ClaudeManagedSettingsBaseline{}, err
	}
	if execClient == nil {
		return ClaudeManagedSettingsBaseline{}, fmt.Errorf("%w: executor is required", ErrInvalidRequest)
	}
	targetDir := strings.TrimSpace(managedDir)
	if targetDir == "" {
		targetDir = DefaultClaudeManagedSettingsDir
	}
	if !strings.HasPrefix(targetDir, "/") || strings.ContainsAny(targetDir, "\x00\r\n") {
		return ClaudeManagedSettingsBaseline{}, fmt.Errorf("%w: invalid claude managed settings dir %q", ErrUnsafeRestore, managedDir)
	}
	resp, err := runPortableHarnessHomeScript(
		ctx, execClient,
		pyBaselineClaudeManagedSettingsScript, nodeBaselineClaudeManagedSettingsScript,
		[]string{targetDir},
		nil,
	)
	if err != nil {
		return ClaudeManagedSettingsBaseline{}, fmt.Errorf("baseline remote claude managed settings %q: %w", targetDir, err)
	}
	var out ClaudeManagedSettingsBaseline
	if uerr := json.Unmarshal([]byte(strings.TrimSpace(resp.Stdout)), &out); uerr != nil {
		return ClaudeManagedSettingsBaseline{}, fmt.Errorf("decode claude managed settings baseline %q: %w", targetDir, uerr)
	}
	out.SHA256 = strings.ToLower(strings.TrimSpace(out.SHA256))
	if !isValidSHA256Hex(out.SHA256) {
		return ClaudeManagedSettingsBaseline{}, fmt.Errorf("baseline remote claude managed settings %q returned invalid digest %q", targetDir, out.SHA256)
	}
	return out, nil
}

// HashClaudeManagedSettings returns a deterministic SHA-256 fingerprint of
// managedDir (defaults to /etc/claude-code when empty) inside the sandbox so
// Mode B turns can detect any planted or modified managed-settings files.
func HashClaudeManagedSettings(
	ctx context.Context,
	execClient executor.WorkspaceExecutor,
	managedDir string,
) (string, error) {
	b, err := BaselineClaudeManagedSettings(ctx, execClient, managedDir)
	if err != nil {
		return "", err
	}
	return b.SHA256, nil
}

// VerifyClaudeManagedSettings verifies managedDir against expectedBaseline
// inside the sandbox. ONLY an explicit exit 44 mismatch sentinel (or missing
// baseline) returns ErrClaudeManagedSettingsTampered; exec/transport/context
// errors are returned unwrapped so callers treat them as transient failures.
func VerifyClaudeManagedSettings(
	ctx context.Context,
	execClient executor.WorkspaceExecutor,
	managedDir string,
	expectedBaseline string,
) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if execClient == nil {
		return "", fmt.Errorf("%w: executor is required", ErrInvalidRequest)
	}
	want := strings.ToLower(strings.TrimSpace(expectedBaseline))
	if want == "" {
		return "", fmt.Errorf("missing claude managed settings baseline: %w", ErrClaudeManagedSettingsTampered)
	}
	targetDir := strings.TrimSpace(managedDir)
	if targetDir == "" {
		targetDir = DefaultClaudeManagedSettingsDir
	}
	if !strings.HasPrefix(targetDir, "/") || strings.ContainsAny(targetDir, "\x00\r\n") {
		return "", fmt.Errorf("%w: invalid claude managed settings dir %q", ErrUnsafeRestore, managedDir)
	}
	resp, err := runPortableHarnessHomeScript(
		ctx, execClient,
		pyVerifyClaudeManagedSettingsScript, nodeVerifyClaudeManagedSettingsScript,
		[]string{targetDir, want},
		nil,
	)
	got := strings.ToLower(strings.TrimSpace(resp.Stdout))
	if err != nil {
		if resp.ExitCode == 44 {
			return got, fmt.Errorf("claude managed settings dir %q tampered (%s): %w",
				targetDir, strings.TrimSpace(resp.Stderr), ErrClaudeManagedSettingsTampered)
		}
		return "", fmt.Errorf("verify remote claude managed settings %q: %w", targetDir, err)
	}
	if !isValidSHA256Hex(got) {
		return "", fmt.Errorf("verify remote claude managed settings %q returned invalid digest %q", targetDir, got)
	}
	return got, nil
}

const pyScrubClaudeHarnessHomeScript = `
import hashlib, os, stat, sys
` + pyClaudeManagedSettingsHelper + `
root = sys.argv[1]
managed_dir = sys.argv[2] if len(sys.argv) > 2 and sys.argv[2] else "/etc/claude-code"
has_baseline = (len(sys.argv) > 3 and sys.argv[3] == "1")
want_baseline = (sys.argv[4].strip().lower() if len(sys.argv) > 4 else "")

def check_managed_settings():
    if not has_baseline:
        return
    if not want_baseline:
        sys.stderr.write("missing claude managed settings baseline for " + managed_dir + "\n")
        sys.exit(44)
    try:
        got = fingerprint_managed_dir(managed_dir)
    except OSError as e:
        sys.stderr.write("claude managed settings dir " + managed_dir + " unreadable (tamper): " + str(e) + "\n")
        sys.exit(44)
    if got != want_baseline:
        sys.stderr.write("claude managed settings dir " + managed_dir + " tampered: got " + got + " != baseline " + want_baseline + "\n")
        sys.exit(44)

def safe_chmod_dir(p, mode):
    try:
        os.chmod(p, (mode & 0o777) | 0o700)
    except OSError:
        pass

def safe_remove(p):
    try:
        st = os.lstat(p)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        os.unlink(p)
        return
    safe_chmod_dir(p, stat.S_IMODE(st.st_mode))
    for name in os.listdir(p):
        safe_remove(os.path.join(p, name))
    os.rmdir(p)

def scrub_projects(dir_path, depth):
    st = os.lstat(dir_path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        safe_remove(dir_path)
        return
    safe_chmod_dir(dir_path, stat.S_IMODE(st.st_mode))
    for name in os.listdir(dir_path):
        full = os.path.join(dir_path, name)
        cst = os.lstat(full)
        if stat.S_ISLNK(cst.st_mode):
            os.unlink(full)
        elif stat.S_ISDIR(cst.st_mode):
            scrub_projects(full, depth + 1)
        elif stat.S_ISREG(cst.st_mode):
            if depth >= 1 and name.endswith(".jsonl") and len(name) > len(".jsonl"):
                continue
            os.unlink(full)
        else:
            os.unlink(full)

if not os.path.lexists(root):
    os.makedirs(os.path.join(root, ".claude"), mode=0o700, exist_ok=True)
else:
    rst = os.lstat(root)
    if stat.S_ISLNK(rst.st_mode) or not stat.S_ISDIR(rst.st_mode):
        sys.stderr.write("harness home root is not a real directory\n")
        sys.exit(2)

    safe_chmod_dir(root, stat.S_IMODE(rst.st_mode))

    for name in os.listdir(root):
        lower = name.lower()
        full = os.path.join(root, name)
        if lower == ".claude.json" or lower.startswith(".claude.json."):
            safe_remove(full)
        elif lower == ".claude" and name != ".claude":
            safe_remove(full)
        elif lower in (".node_modules", ".node_libraries"):
            safe_remove(full)

    claude_dir = os.path.join(root, ".claude")
    if os.path.lexists(claude_dir):
        cst = os.lstat(claude_dir)
        if stat.S_ISLNK(cst.st_mode) or not stat.S_ISDIR(cst.st_mode):
            safe_remove(claude_dir)
            os.mkdir(claude_dir, 0o700)
        else:
            safe_chmod_dir(claude_dir, stat.S_IMODE(cst.st_mode))
            for name in os.listdir(claude_dir):
                full = os.path.join(claude_dir, name)
                if name == "projects":
                    scrub_projects(full, 0)
                else:
                    safe_remove(full)
    else:
        os.mkdir(claude_dir, 0o700)

check_managed_settings()
`

const nodeScrubClaudeHarnessHomeScript = `
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
` + nodeClaudeManagedSettingsHelper + `
const root = process.argv[1];
const managedDir = (process.argv[2] && process.argv[2].length > 0) ? process.argv[2] : '/etc/claude-code';
const hasBaseline = (process.argv[3] === '1');
const wantBaseline = (process.argv[4] || '').trim().toLowerCase();

function checkManagedSettings() {
  if (!hasBaseline) return;
  if (!wantBaseline) {
    process.stderr.write('missing claude managed settings baseline for ' + managedDir + '\n');
    process.exit(44);
  }
  let got;
  try {
    got = fingerprintManagedDir(managedDir);
  } catch (e) {
    process.stderr.write('claude managed settings dir ' + managedDir + ' unreadable (tamper): ' + (e && e.message ? e.message : String(e)) + '\n');
    process.exit(44);
  }
  if (got !== wantBaseline) {
    process.stderr.write('claude managed settings dir ' + managedDir + ' tampered: got ' + got + ' != baseline ' + wantBaseline + '\n');
    process.exit(44);
  }
}

function safeChmodDir(p, mode) {
  try { fs.chmodSync(p, (mode & 0o777) | 0o700); } catch {}
}

function safeRemove(p) {
  const st = lstatOrNull(p);
  if (!st) return;
  if (st.isSymbolicLink() || !st.isDirectory()) {
    fs.unlinkSync(p);
    return;
  }
  safeChmodDir(p, st.mode);
  for (const name of fs.readdirSync(p)) {
    safeRemove(path.join(p, name));
  }
  fs.rmdirSync(p);
}

function scrubProjects(dirPath, depth) {
  const st = lstatOrNull(dirPath);
  if (!st) return;
  if (st.isSymbolicLink() || !st.isDirectory()) {
    safeRemove(dirPath);
    return;
  }
  safeChmodDir(dirPath, st.mode);
  for (const name of fs.readdirSync(dirPath)) {
    const full = path.join(dirPath, name);
    const cst = lstatOrNull(full);
    if (!cst) continue;
    if (cst.isSymbolicLink()) {
      fs.unlinkSync(full);
    } else if (cst.isDirectory()) {
      scrubProjects(full, depth + 1);
    } else if (cst.isFile()) {
      if (depth >= 1 && name.endsWith('.jsonl') && name.length > 6) {
        continue;
      }
      fs.unlinkSync(full);
    } else {
      fs.unlinkSync(full);
    }
  }
}

const rst = lstatOrNull(root);
if (!rst) {
  fs.mkdirSync(path.join(root, '.claude'), { recursive: true, mode: 0o700 });
} else {
  if (rst.isSymbolicLink() || !rst.isDirectory()) {
    process.stderr.write('harness home root is not a real directory\n');
    process.exit(2);
  }

  safeChmodDir(root, rst.mode);

  for (const name of fs.readdirSync(root)) {
    const lower = name.toLowerCase();
    const full = path.join(root, name);
    if (lower === '.claude.json' || lower.startsWith('.claude.json.')) {
      safeRemove(full);
    } else if (lower === '.claude' && name !== '.claude') {
      safeRemove(full);
    } else if (lower === '.node_modules' || lower === '.node_libraries') {
      safeRemove(full);
    }
  }

  const claudeDir = path.join(root, '.claude');
  const cst = lstatOrNull(claudeDir);
  if (cst) {
    if (cst.isSymbolicLink() || !cst.isDirectory()) {
      safeRemove(claudeDir);
      fs.mkdirSync(claudeDir, { mode: 0o700 });
    } else {
      safeChmodDir(claudeDir, cst.mode);
      for (const name of fs.readdirSync(claudeDir)) {
        const full = path.join(claudeDir, name);
        if (name === 'projects') {
          scrubProjects(full, 0);
        } else {
          safeRemove(full);
        }
      }
    }
  } else {
    fs.mkdirSync(claudeDir, { mode: 0o700 });
  }
}

checkManagedSettings();
`

// ScrubClaudeHarnessHome symlink-safely removes all non-allowlisted Claude Code
// configuration and extension files (.claude.json, .claude/settings*.json,
// .claude/{hooks,agents,plugins,commands,skills}, symlinks, and any other file
// outside .claude/projects/.../*.jsonl) from remoteHomeDir before launching
// Claude Code, and checks /etc/claude-code (or the configured managed-settings
// directory) for planted or tampered managed settings. Read-only directories
// and files are made writable without following symlinks, and symlink targets
// outside remoteHomeDir are never touched.
func ScrubClaudeHarnessHome(
	ctx context.Context,
	execClient executor.WorkspaceExecutor,
	remoteHomeDir string,
	opts ...ClaudeScrubOption,
) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if execClient == nil {
		return fmt.Errorf("%w: executor is required", ErrInvalidRequest)
	}
	cleanHome, err := validateRemoteHarnessHomeDir(remoteHomeDir)
	if err != nil {
		return err
	}
	cfg := claudeScrubOptions{
		managedSettingsDir: DefaultClaudeManagedSettingsDir,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if !strings.HasPrefix(cfg.managedSettingsDir, "/") || strings.ContainsAny(cfg.managedSettingsDir, "\x00\r\n") {
		return fmt.Errorf("%w: invalid claude managed settings dir %q", ErrUnsafeRestore, cfg.managedSettingsDir)
	}
	hasBaselineFlag := "0"
	if cfg.hasBaseline {
		hasBaselineFlag = "1"
	}
	resp, err := runPortableHarnessHomeScript(
		ctx, execClient,
		pyScrubClaudeHarnessHomeScript, nodeScrubClaudeHarnessHomeScript,
		[]string{cleanHome, cfg.managedSettingsDir, hasBaselineFlag, cfg.managedSettingsBaseline},
		nil,
	)
	if err != nil {
		if resp.ExitCode == 44 {
			return fmt.Errorf("scrub remote claude harness home %q (%s): %w",
				cleanHome, strings.TrimSpace(resp.Stderr), ErrClaudeManagedSettingsTampered)
		}
		return fmt.Errorf("scrub remote claude harness home %q: %w", cleanHome, err)
	}
	return nil
}

const pyWriteBatchScript = `
import base64, json, os, shutil, stat, sys

root = sys.argv[1]
ops = json.load(sys.stdin)

def make_tree_writable(full):
    st = os.lstat(full)
    if stat.S_ISLNK(st.st_mode):
        return
    if stat.S_ISDIR(st.st_mode):
        try:
            os.chmod(full, (stat.S_IMODE(st.st_mode) & 0o777) | 0o700)
        except OSError:
            pass
        for dirpath, dirnames, _ in os.walk(full, followlinks=False):
            for d in list(dirnames):
                sub = os.path.join(dirpath, d)
                try:
                    sst = os.lstat(sub)
                    if stat.S_ISDIR(sst.st_mode) and not stat.S_ISLNK(sst.st_mode):
                        os.chmod(sub, (stat.S_IMODE(sst.st_mode) & 0o777) | 0o700)
                except OSError:
                    pass

def remove_existing(full):
    if not os.path.lexists(full):
        return
    st = os.lstat(full)
    if stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode):
        make_tree_writable(full)
        shutil.rmtree(full)
    else:
        os.unlink(full)

def ensure_real_parent_dirs(rel):
    parts = [p for p in rel.split("/")[:-1] if p and p != "."]
    cur = root
    for p in parts:
        cur = os.path.join(cur, p)
        if os.path.lexists(cur):
            st = os.lstat(cur)
            if not stat.S_ISDIR(st.st_mode) or stat.S_ISLNK(st.st_mode):
                remove_existing(cur)
                os.mkdir(cur, 0o700)
            else:
                # Ensure parent dir stays writable while writing children; final dir
                # modes are applied deepest-first in the trailing chmod pass (R2-S1).
                if (stat.S_IMODE(st.st_mode) & 0o700) != 0o700:
                    os.chmod(cur, (stat.S_IMODE(st.st_mode) & 0o777) | 0o700)
        else:
            os.mkdir(cur, 0o700)

for op in ops:
    kind = op["kind"]
    rel = op["path"]
    full = os.path.join(root, rel)
    if kind == "dir":
        ensure_real_parent_dirs(rel)
        if os.path.lexists(full):
            st = os.lstat(full)
            if not stat.S_ISDIR(st.st_mode) or stat.S_ISLNK(st.st_mode):
                remove_existing(full)
                os.mkdir(full, 0o700)
            else:
                os.chmod(full, 0o700)
        else:
            os.mkdir(full, 0o700)
    elif kind == "file":
        ensure_real_parent_dirs(rel)
        append = bool(op.get("append", False))
        if not append and os.path.lexists(full):
            remove_existing(full)
        data = base64.b64decode(op.get("data_b64", ""))
        flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        flags |= os.O_APPEND if append else os.O_TRUNC
        fd = os.open(full, flags, 0o600)
        try:
            view = memoryview(data)
            written = 0
            while written < len(view):
                written += os.write(fd, view[written:])
        finally:
            os.close(fd)
    elif kind == "symlink":
        ensure_real_parent_dirs(rel)
        remove_existing(full)
        os.symlink(op["symlink_target"], full)
    elif kind == "chmod":
        if os.path.lexists(full):
            st = os.lstat(full)
            if not stat.S_ISLNK(st.st_mode):
                fallback = 0o700 if stat.S_ISDIR(st.st_mode) else 0o600
                mode = (int(op.get("mode", fallback)) & 0o777) or fallback
                os.chmod(full, mode)
`

const nodeWriteBatchScript = `
const fs = require('fs');
const path = require('path');

const root = process.argv[1];
const ops = JSON.parse(fs.readFileSync(0, 'utf8'));

function lstatOrNull(p) {
  try { return fs.lstatSync(p); } catch { return null; }
}

function makeTreeWritable(full) {
  const st = lstatOrNull(full);
  if (!st || st.isSymbolicLink() || !st.isDirectory()) return;
  try { fs.chmodSync(full, (st.mode & 0o777) | 0o700); } catch {}
  let names = [];
  try { names = fs.readdirSync(full); } catch { return; }
  for (const name of names) {
    const sub = path.join(full, name);
    const sst = lstatOrNull(sub);
    if (sst && sst.isDirectory() && !sst.isSymbolicLink()) {
      makeTreeWritable(sub);
    }
  }
}

function removeExisting(full) {
  const st = lstatOrNull(full);
  if (!st) return;
  if (st.isDirectory() && !st.isSymbolicLink()) {
    makeTreeWritable(full);
    fs.rmSync(full, { recursive: true, force: true });
  } else {
    fs.unlinkSync(full);
  }
}

function ensureRealParentDirs(rel) {
  const parts = rel.split('/').slice(0, -1).filter((p) => p && p !== '.');
  let cur = root;
  for (const p of parts) {
    cur = path.join(cur, p);
    const st = lstatOrNull(cur);
    if (st) {
      if (!st.isDirectory() || st.isSymbolicLink()) {
        removeExisting(cur);
        fs.mkdirSync(cur, { mode: 0o700 });
      } else if ((st.mode & 0o700) !== 0o700) {
        fs.chmodSync(cur, (st.mode & 0o777) | 0o700);
      }
    } else {
      fs.mkdirSync(cur, { mode: 0o700 });
    }
  }
}

for (const op of ops) {
  const full = path.join(root, op.path);
  if (op.kind === 'dir') {
    ensureRealParentDirs(op.path);
    const st = lstatOrNull(full);
    if (st) {
      if (!st.isDirectory() || st.isSymbolicLink()) {
        removeExisting(full);
        fs.mkdirSync(full, { mode: 0o700 });
      } else {
        fs.chmodSync(full, 0o700);
      }
    } else {
      fs.mkdirSync(full, { mode: 0o700 });
    }
  } else if (op.kind === 'file') {
    ensureRealParentDirs(op.path);
    if (!op.append) {
      removeExisting(full);
    }
    const data = Buffer.from(op.data_b64 || '', 'base64');
    const nofollow = fs.constants.O_NOFOLLOW || 0;
    const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | nofollow | (op.append ? fs.constants.O_APPEND : fs.constants.O_TRUNC);
    const fd = fs.openSync(full, flags, 0o600);
    try {
      let written = 0;
      while (written < data.length) {
        written += fs.writeSync(fd, data, written, data.length - written);
      }
    } finally {
      fs.closeSync(fd);
    }
  } else if (op.kind === 'symlink') {
    ensureRealParentDirs(op.path);
    removeExisting(full);
    fs.symlinkSync(op.symlink_target, full);
  } else if (op.kind === 'chmod') {
    const st = lstatOrNull(full);
    if (st && !st.isSymbolicLink()) {
      const fallback = st.isDirectory() ? 0o700 : 0o600;
      const mode = ((op.mode || fallback) & 0o777) || fallback;
      fs.chmodSync(full, mode);
    }
  }
}
`

func runPortableHarnessHomeScript(
	ctx context.Context,
	execClient executor.WorkspaceExecutor,
	pyScript, nodeScript string,
	args []string,
	stdin []byte,
) (executor.ExecResp, error) {
	resp, err := RunHardenedRemoteScript(ctx, execClient, HardenedRemoteScriptReq{
		Tag:            "yoke-hh",
		PyScript:       pyScript,
		NodeScript:     nodeScript,
		Args:           args,
		Stdin:          stdin,
		Timeout:        harnessHomeExecTimeout,
		MaxOutputBytes: harnessHomeExecOutputCap,
	})
	if err != nil {
		return resp, err
	}
	if resp.Truncated {
		return resp, fmt.Errorf("harness home helper output truncated")
	}
	if resp.ExitCode != 0 {
		return resp, fmt.Errorf("harness home helper exited %d: %s", resp.ExitCode, strings.TrimSpace(resp.Stderr))
	}
	return resp, nil
}

func isExcludedHarnessHomePath(normPath string) bool {
	if normPath == "config" || strings.HasPrefix(normPath, "config/") {
		return true
	}
	if normPath == "home/config" || strings.HasPrefix(normPath, "home/config/") {
		return true
	}
	if normPath == ".config/opencode" || strings.HasPrefix(normPath, ".config/opencode/") {
		return true
	}
	if normPath == "home/.config/opencode" || strings.HasPrefix(normPath, "home/.config/opencode/") {
		return true
	}
	return false
}

func computeHarnessHomeManifestSHA256(entries []HarnessHomeEntry) (string, error) {
	raw, err := json.Marshal(entries)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func writeFileAtomic0600(dst string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	tmp := dst + ".tmp." + uuid.NewString()
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// testMutantSkipHarnessHomeSHA256Check is strictly toggled via export_test.go
// during security-mutant regression tests to prove the B1 PoC catches traversal.
var testMutantSkipHarnessHomeSHA256Check bool

// isValidHarnessHomeSHA256Hex strictly requires ^[0-9a-f]{64}$ so sandbox-supplied
// digests can never traverse paths on the host filesystem.
func isValidHarnessHomeSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	if testMutantSkipHarnessHomeSHA256Check {
		return true
	}
	return isValidSHA256Hex(s)
}

func isValidHarnessHomeSnapshotID(sid string) bool {
	if sid == "" || len(sid) > 64 {
		return false
	}
	for i := 0; i < len(sid); i++ {
		c := sid[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func sanitizeHarnessHomeMode(mode, fallback uint32) uint32 {
	masked := mode & 0o777
	if masked == 0 {
		return fallback & 0o777
	}
	return masked
}

func resolveZone1BlobPath(blobsDir, digest string) (string, error) {
	if !isValidHarnessHomeSHA256Hex(digest) {
		return "", fmt.Errorf("%w: invalid zone 1 blob digest %q", ErrUnsafeRestore, digest)
	}
	cleanDir := filepath.Clean(blobsDir)
	p := filepath.Join(cleanDir, digest)
	if !testMutantSkipHarnessHomeSHA256Check && (filepath.Dir(p) != cleanDir || filepath.Base(p) != digest) {
		return "", fmt.Errorf("%w: blob digest %q escapes blobs dir", ErrUnsafeRestore, digest)
	}
	return p, nil
}

func (b *GitBundleStore) harnessHomeMaxBytes() int64 {
	if b.cfg.MaxDownloadBytes > 0 {
		return b.cfg.MaxDownloadBytes
	}
	return defaultMaxDownloadBytes
}

// verifyZone1Blob validates digest format, confirms the blob path is a regular
// file strictly inside blobsDir (never following symlinks or blocking on FIFOs),
// caps the read at maxBytes, honors ctx, and checks its SHA-256 digest.
func verifyZone1Blob(ctx context.Context, blobsDir, expectedSHA string, maxBytes int64) bool {
	if ctx != nil && ctx.Err() != nil {
		return false
	}
	blobPath, err := resolveZone1BlobPath(blobsDir, expectedSHA)
	if err != nil {
		return false
	}
	if maxBytes <= 0 {
		maxBytes = defaultMaxDownloadBytes
	}
	fi, err := os.Lstat(blobPath)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() < 0 || fi.Size() > maxBytes {
		return false
	}
	f, err := os.OpenFile(blobPath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() < 0 || st.Size() > maxBytes {
		return false
	}

	h := sha256.New()
	lr := io.LimitReader(f, maxBytes+1)
	var total int64
	var buf [32 * 1024]byte
	for {
		if ctx != nil && ctx.Err() != nil {
			return false
		}
		n, rerr := lr.Read(buf[:])
		if n > 0 {
			total += int64(n)
			if total > maxBytes {
				return false
			}
			_, _ = h.Write(buf[:n])
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return false
		}
	}
	return hex.EncodeToString(h.Sum(nil)) == expectedSHA
}

// readZone1Blob safely reads and verifies a content-addressed Zone 1 blob
// strictly inside blobsDir without ever calling os.ReadFile on an unvalidated path.
func readZone1Blob(ctx context.Context, blobsDir, expectedSHA string, maxBytes int64) ([]byte, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	blobPath, err := resolveZone1BlobPath(blobsDir, expectedSHA)
	if err != nil {
		return nil, err
	}
	if maxBytes <= 0 {
		maxBytes = defaultMaxDownloadBytes
	}
	fi, err := os.Lstat(blobPath)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: zone 1 blob %s is not a regular file", ErrUnsafeRestore, expectedSHA)
	}
	if fi.Size() < 0 || fi.Size() > maxBytes {
		return nil, fmt.Errorf("zone 1 blob %s size %d exceeds cap %d", expectedSHA, fi.Size(), maxBytes)
	}
	f, err := os.OpenFile(blobPath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: zone 1 blob %s changed to non-regular file", ErrUnsafeRestore, expectedSHA)
	}
	if st.Size() < 0 || st.Size() > maxBytes {
		return nil, fmt.Errorf("zone 1 blob %s size %d exceeds cap %d", expectedSHA, st.Size(), maxBytes)
	}

	h := sha256.New()
	lr := io.LimitReader(f, maxBytes+1)
	var out []byte
	var buf [32 * 1024]byte
	for {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		n, rerr := lr.Read(buf[:])
		if n > 0 {
			if int64(len(out))+int64(n) > maxBytes {
				return nil, fmt.Errorf("zone 1 blob %s exceeded max size %d while reading", expectedSHA, maxBytes)
			}
			out = append(out, buf[:n]...)
			_, _ = h.Write(buf[:n])
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return nil, rerr
		}
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != expectedSHA {
		return nil, fmt.Errorf("zone 1 blob %s digest mismatch: got %s", expectedSHA, got)
	}
	return out, nil
}

// SnapshotHarnessHome captures an agent's isolated remote harness home (/tmp/.yoke/home)
// as its OWN separate manifest root in Zone 1 (strictly outside the workspace tree so it
// never appears in workspace diff or promote), transferring only missing content-addressed
// blobs and verifying every SHA-256 digest in Zone 1.
func (b *GitBundleStore) SnapshotHarnessHome(
	ctx context.Context,
	agentID string,
	execClient executor.WorkspaceExecutor,
	remoteHomeDir string,
	opts ...HarnessHomeOption,
) (HarnessHomeSnapshot, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return HarnessHomeSnapshot{}, err
	}
	if execClient == nil {
		return HarnessHomeSnapshot{}, fmt.Errorf("%w: executor is required", ErrInvalidRequest)
	}
	cleanHome, err := validateRemoteHarnessHomeDir(remoteHomeDir)
	if err != nil {
		return HarnessHomeSnapshot{}, err
	}
	rootDir, err := b.harnessHomeRootDir(agentID)
	if err != nil {
		return HarnessHomeSnapshot{}, err
	}
	resolvedOpts := resolveHarnessHomeOptions(opts)

	mu := b.harnessHomeLock(agentID)
	mu.Lock()
	defer mu.Unlock()

	blobsDir := filepath.Join(rootDir, "blobs")
	snapsDir := filepath.Join(rootDir, "snapshots")
	if err := os.MkdirAll(blobsDir, 0o700); err != nil {
		return HarnessHomeSnapshot{}, fmt.Errorf("create harness home blobs dir: %w", err)
	}
	if err := os.MkdirAll(snapsDir, 0o700); err != nil {
		return HarnessHomeSnapshot{}, fmt.Errorf("create harness home snapshots dir: %w", err)
	}

	walkArgs := []string{cleanHome, strconv.Itoa(harnessHomeMaxEntries)}
	if resolvedOpts.filter != HarnessHomeFilterDefault {
		walkArgs = append(walkArgs, string(resolvedOpts.filter))
	}
	walkResp, err := runPortableHarnessHomeScript(
		ctx, execClient,
		pyWalkHarnessHomeScript, nodeWalkHarnessHomeScript,
		walkArgs,
		nil,
	)
	if err != nil {
		return HarnessHomeSnapshot{}, fmt.Errorf("walk remote harness home %q: %w", cleanHome, err)
	}

	var parsed struct {
		Entries []HarnessHomeEntry `json:"entries"`
	}
	if err := json.Unmarshal([]byte(walkResp.Stdout), &parsed); err != nil {
		return HarnessHomeSnapshot{}, fmt.Errorf("decode harness home manifest: %w", err)
	}

	maxBytes := b.harnessHomeMaxBytes()

	entries := make([]HarnessHomeEntry, 0, len(parsed.Entries))
	var totalBytes int64
	seenPaths := make(map[string]bool, len(parsed.Entries))
	for _, e := range parsed.Entries {
		if err := ctx.Err(); err != nil {
			return HarnessHomeSnapshot{}, err
		}
		if hasDotDotSegment(e.Path) {
			return HarnessHomeSnapshot{}, fmt.Errorf("%w: unsafe harness home entry %q: path contains '..' segment", ErrUnsafeRestore, e.Path)
		}
		normPath, nerr := NormalizeRelPath(e.Path)
		if nerr != nil {
			return HarnessHomeSnapshot{}, fmt.Errorf("%w: unsafe harness home entry %q: %v", ErrUnsafeRestore, e.Path, nerr)
		}
		if isExcludedHarnessHomePath(normPath) {
			continue
		}
		if seenPaths[normPath] {
			return HarnessHomeSnapshot{}, fmt.Errorf("%w: duplicate harness home entry %q", ErrUnsafeRestore, normPath)
		}
		seenPaths[normPath] = true
		e.Path = normPath
		if !isAllowedHarnessHomeEntry(resolvedOpts.filter, normPath, e.Kind) {
			continue
		}
		switch e.Kind {
		case "dir":
			e.Size = 0
			e.SHA256 = ""
			e.SymlinkTarget = ""
			e.Mode = sanitizeHarnessHomeMode(e.Mode, 0o700)
		case "symlink":
			e.Size = 0
			e.SHA256 = ""
			e.Mode = sanitizeHarnessHomeMode(e.Mode, 0o777)
			if strings.ContainsRune(e.SymlinkTarget, 0) {
				return HarnessHomeSnapshot{}, fmt.Errorf("%w: NUL in harness home symlink %q", ErrUnsafeRestore, normPath)
			}
		case "file":
			if e.Size < 0 {
				return HarnessHomeSnapshot{}, fmt.Errorf("%w: negative size on harness home entry %q", ErrUnsafeRestore, normPath)
			}
			totalBytes += e.Size
			if totalBytes > maxBytes {
				return HarnessHomeSnapshot{}, fmt.Errorf("harness home size %d exceeds max_download_bytes %d", totalBytes, maxBytes)
			}
			e.SHA256 = strings.ToLower(strings.TrimSpace(e.SHA256))
			if !isValidHarnessHomeSHA256Hex(e.SHA256) {
				return HarnessHomeSnapshot{}, fmt.Errorf("%w: invalid sha256 on harness home file %q", ErrUnsafeRestore, normPath)
			}
			e.Mode = sanitizeHarnessHomeMode(e.Mode, 0o600)
		default:
			continue
		}
		entries = append(entries, e)
	}
	entries = filterHarnessHomeEntries(resolvedOpts.filter, entries)
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })

	// Identify regular files whose content-addressed blobs are not yet verified in Zone 1.
	type fetchItem struct {
		entry HarnessHomeEntry
	}
	missing := make([]fetchItem, 0)
	seenMissingSHA := make(map[string]bool)
	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			return HarnessHomeSnapshot{}, err
		}
		if e.Kind != "file" {
			continue
		}
		if verifyZone1Blob(ctx, blobsDir, e.SHA256, maxBytes) || seenMissingSHA[e.SHA256] {
			continue
		}
		seenMissingSHA[e.SHA256] = true
		missing = append(missing, fetchItem{entry: e})
	}

	type readReqItem struct {
		Path   string `json:"path"`
		Offset int64  `json:"offset"`
		Length int64  `json:"length"`
	}
	type readRespItem struct {
		Path    string `json:"path"`
		Offset  int64  `json:"offset"`
		DataB64 string `json:"data_b64"`
	}

	fetchBatch := func(reqs []readReqItem) ([]readRespItem, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		inBytes, merr := json.Marshal(reqs)
		if merr != nil {
			return nil, merr
		}
		resp, rerr := runPortableHarnessHomeScript(
			ctx, execClient,
			pyReadBatchScript, nodeReadBatchScript,
			[]string{cleanHome},
			inBytes,
		)
		if rerr != nil {
			return nil, rerr
		}
		var out []readRespItem
		if uerr := json.Unmarshal([]byte(resp.Stdout), &out); uerr != nil {
			return nil, fmt.Errorf("decode harness home blob batch: %w", uerr)
		}
		return out, nil
	}

	// Fetch small files in batches and large files in bounded chunks, verifying SHA-256 in Zone 1.
	var batchReqs []readReqItem
	var batchEntries []HarnessHomeEntry
	var batchBytes int64
	var downloadedBytes int64

	flushSmallBatch := func() error {
		if len(batchReqs) == 0 {
			return nil
		}
		resps, ferr := fetchBatch(batchReqs)
		if ferr != nil {
			return ferr
		}
		if len(resps) != len(batchEntries) {
			return fmt.Errorf("harness home batch read returned %d items, want %d", len(resps), len(batchEntries))
		}
		for i, item := range resps {
			if err := ctx.Err(); err != nil {
				return err
			}
			want := batchEntries[i]
			raw, derr := base64.StdEncoding.DecodeString(item.DataB64)
			if derr != nil {
				return fmt.Errorf("decode harness home file %q: %w", want.Path, derr)
			}
			downloadedBytes += int64(len(raw))
			if downloadedBytes > maxBytes {
				return fmt.Errorf("harness home downloaded bytes %d exceeds max_download_bytes %d", downloadedBytes, maxBytes)
			}
			sum := sha256.Sum256(raw)
			gotSHA := hex.EncodeToString(sum[:])
			if gotSHA != want.SHA256 {
				return fmt.Errorf("harness home file %q digest mismatch: got %s want %s", want.Path, gotSHA, want.SHA256)
			}
			blobPath, perr := resolveZone1BlobPath(blobsDir, want.SHA256)
			if perr != nil {
				return perr
			}
			if werr := writeFileAtomic0600(blobPath, raw); werr != nil {
				return fmt.Errorf("write harness home blob %s: %w", want.SHA256, werr)
			}
		}
		batchReqs = batchReqs[:0]
		batchEntries = batchEntries[:0]
		batchBytes = 0
		return nil
	}

	for _, m := range missing {
		if err := ctx.Err(); err != nil {
			return HarnessHomeSnapshot{}, err
		}
		e := m.entry
		if e.Size > harnessHomeChunkBytes {
			if err := flushSmallBatch(); err != nil {
				return HarnessHomeSnapshot{}, err
			}
			// Never pre-allocate from sandbox-reported e.Size; grow while reading up to the cap.
			var buf []byte
			for off := int64(0); off < e.Size; off += harnessHomeChunkBytes {
				if err := ctx.Err(); err != nil {
					return HarnessHomeSnapshot{}, err
				}
				n := min(int64(harnessHomeChunkBytes), e.Size-off)
				resps, ferr := fetchBatch([]readReqItem{{Path: e.Path, Offset: off, Length: n}})
				if ferr != nil {
					return HarnessHomeSnapshot{}, fmt.Errorf("read harness home file %q chunk at %d: %w", e.Path, off, ferr)
				}
				if len(resps) != 1 {
					return HarnessHomeSnapshot{}, fmt.Errorf("read harness home file %q chunk: unexpected response count %d", e.Path, len(resps))
				}
				chunk, derr := base64.StdEncoding.DecodeString(resps[0].DataB64)
				if derr != nil {
					return HarnessHomeSnapshot{}, fmt.Errorf("decode harness home file %q chunk: %w", e.Path, derr)
				}
				if int64(len(chunk)) > n {
					return HarnessHomeSnapshot{}, fmt.Errorf("%w: harness home file %q chunk exceeded requested length (%d > %d)", ErrUnsafeRestore, e.Path, len(chunk), n)
				}
				downloadedBytes += int64(len(chunk))
				if downloadedBytes > maxBytes || int64(len(buf))+int64(len(chunk)) > maxBytes {
					return HarnessHomeSnapshot{}, fmt.Errorf("harness home downloaded bytes exceeds max_download_bytes %d", maxBytes)
				}
				buf = append(buf, chunk...)
				if len(chunk) == 0 {
					break
				}
			}
			sum := sha256.Sum256(buf)
			gotSHA := hex.EncodeToString(sum[:])
			if gotSHA != e.SHA256 {
				return HarnessHomeSnapshot{}, fmt.Errorf("harness home large file %q digest mismatch: got %s want %s", e.Path, gotSHA, e.SHA256)
			}
			blobPath, perr := resolveZone1BlobPath(blobsDir, e.SHA256)
			if perr != nil {
				return HarnessHomeSnapshot{}, perr
			}
			if werr := writeFileAtomic0600(blobPath, buf); werr != nil {
				return HarnessHomeSnapshot{}, fmt.Errorf("write harness home blob %s: %w", e.SHA256, werr)
			}
			continue
		}
		if len(batchReqs) > 0 && batchBytes+e.Size > harnessHomeBatchMaxRawBytes {
			if err := flushSmallBatch(); err != nil {
				return HarnessHomeSnapshot{}, err
			}
		}
		batchReqs = append(batchReqs, readReqItem{Path: e.Path, Offset: 0, Length: e.Size})
		batchEntries = append(batchEntries, e)
		batchBytes += e.Size
	}
	if err := flushSmallBatch(); err != nil {
		return HarnessHomeSnapshot{}, err
	}

	manifestSHA, err := computeHarnessHomeManifestSHA256(entries)
	if err != nil {
		return HarnessHomeSnapshot{}, err
	}
	now := b.cfg.Now().UTC()
	snapID := "hh_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
	meta := HarnessHomeSnapshot{
		SnapshotID:     snapID,
		AgentID:        strings.TrimSpace(agentID),
		ManifestSHA256: manifestSHA,
		EntryCount:     len(entries),
		TotalBytes:     totalBytes,
		CreatedAt:      now,
	}
	persisted := persistedHarnessHomeSnapshot{
		Meta:    meta,
		Entries: entries,
	}
	snapRaw, err := json.MarshalIndent(persisted, "", "  ")
	if err != nil {
		return HarnessHomeSnapshot{}, err
	}
	if err := writeFileAtomic0600(filepath.Join(snapsDir, snapID+".json"), snapRaw); err != nil {
		return HarnessHomeSnapshot{}, fmt.Errorf("persist harness home snapshot %q: %w", snapID, err)
	}
	latestRaw, err := json.MarshalIndent(harnessHomeLatestRef{
		SnapshotID:     snapID,
		AgentID:        meta.AgentID,
		ManifestSHA256: manifestSHA,
		UpdatedAt:      now,
	}, "", "  ")
	if err != nil {
		return HarnessHomeSnapshot{}, err
	}
	if err := writeFileAtomic0600(filepath.Join(rootDir, "latest.json"), latestRaw); err != nil {
		return HarnessHomeSnapshot{}, fmt.Errorf("persist harness home latest ref: %w", err)
	}

	b.pruneOldHarnessHomeSnapshotFiles(snapsDir, snapID)
	return meta, nil
}

func (b *GitBundleStore) pruneOldHarnessHomeSnapshotFiles(snapsDir, keepSnapID string) {
	dirEntries, err := os.ReadDir(snapsDir)
	if err != nil || len(dirEntries) <= harnessHomeRetainedSnapshots {
		return
	}
	type snapFile struct {
		name    string
		modTime time.Time
	}
	var files []snapFile
	for _, de := range dirEntries {
		if de.IsDir() || !strings.HasSuffix(de.Name(), ".json") {
			continue
		}
		if de.Name() == keepSnapID+".json" {
			continue
		}
		info, ierr := de.Info()
		if ierr != nil {
			continue
		}
		files = append(files, snapFile{name: de.Name(), modTime: info.ModTime()})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].modTime.After(files[j].modTime) })
	keepOther := harnessHomeRetainedSnapshots - 1
	if keepOther < 0 {
		keepOther = 0
	}
	for i := keepOther; i < len(files); i++ {
		_ = os.Remove(filepath.Join(snapsDir, files[i].name))
	}
}

// VerifyHarnessHomeSnapshot cryptographically verifies that snapshotID for agentID
// exists in Zone 1, its manifest SHA-256 matches, and every regular file blob exists
// and hashes to its recorded SHA-256 digest.
func (b *GitBundleStore) VerifyHarnessHomeSnapshot(agentID, snapshotID string) error {
	return b.verifyHarnessHomeSnapshotCtx(context.Background(), agentID, snapshotID)
}

func (b *GitBundleStore) verifyHarnessHomeSnapshotCtx(ctx context.Context, agentID, snapshotID string) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	rootDir, err := b.harnessHomeRootDir(agentID)
	if err != nil {
		return err
	}
	sid := strings.TrimSpace(snapshotID)
	if !isValidHarnessHomeSnapshotID(sid) {
		return fmt.Errorf("%w: invalid harness home snapshot_id %q", ErrInvalidRequest, snapshotID)
	}
	snapsDir := filepath.Clean(filepath.Join(rootDir, "snapshots"))
	snapPath := filepath.Join(snapsDir, sid+".json")
	if filepath.Dir(snapPath) != snapsDir {
		return fmt.Errorf("%w: invalid harness home snapshot_id %q", ErrUnsafeRestore, snapshotID)
	}
	raw, err := os.ReadFile(snapPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: harness home snapshot %q", ErrSnapshotNotFound, sid)
		}
		return fmt.Errorf("read harness home snapshot %q: %w", sid, err)
	}
	var persisted persistedHarnessHomeSnapshot
	if err := json.Unmarshal(raw, &persisted); err != nil {
		return fmt.Errorf("decode harness home snapshot %q: %w", sid, err)
	}
	if persisted.Meta.AgentID != strings.TrimSpace(agentID) {
		return fmt.Errorf("harness home snapshot %q agent mismatch: got %q want %q", sid, persisted.Meta.AgentID, agentID)
	}
	gotManifestSHA, err := computeHarnessHomeManifestSHA256(persisted.Entries)
	if err != nil {
		return err
	}
	if gotManifestSHA != persisted.Meta.ManifestSHA256 {
		return fmt.Errorf("harness home snapshot %q manifest digest mismatch: got %s want %s", sid, gotManifestSHA, persisted.Meta.ManifestSHA256)
	}
	blobsDir := filepath.Join(rootDir, "blobs")
	maxBytes := b.harnessHomeMaxBytes()
	for _, e := range persisted.Entries {
		if hasDotDotSegment(e.Path) {
			return fmt.Errorf("%w: harness home snapshot %q unsafe path %q", ErrUnsafeRestore, sid, e.Path)
		}
		if _, nerr := NormalizeRelPath(e.Path); nerr != nil {
			return fmt.Errorf("%w: harness home snapshot %q unsafe path %q", ErrUnsafeRestore, sid, e.Path)
		}
		if e.Kind == "file" {
			if !isValidHarnessHomeSHA256Hex(e.SHA256) {
				return fmt.Errorf("%w: harness home snapshot %q invalid sha256 %q for %q", ErrUnsafeRestore, sid, e.SHA256, e.Path)
			}
			if !verifyZone1Blob(ctx, blobsDir, e.SHA256, maxBytes) {
				return fmt.Errorf("harness home snapshot %q missing or corrupt blob %s for %q", sid, e.SHA256, e.Path)
			}
		}
	}
	return nil
}

// VerifyLatestHarnessHome checks whether agentID has a persisted Zone 1 harness home
// snapshot and verifies its manifest and blobs. Returns (false, nil) when no harness
// home snapshot has been captured yet.
func (b *GitBundleStore) VerifyLatestHarnessHome(agentID string) (bool, error) {
	rootDir, err := b.harnessHomeRootDir(agentID)
	if err != nil {
		return false, err
	}
	raw, err := os.ReadFile(filepath.Join(rootDir, "latest.json"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	var latest harnessHomeLatestRef
	if err := json.Unmarshal(raw, &latest); err != nil {
		return true, fmt.Errorf("decode harness home latest.json: %w", err)
	}
	if latest.AgentID != strings.TrimSpace(agentID) {
		return true, fmt.Errorf("harness home latest.json agent mismatch: got %q want %q", latest.AgentID, agentID)
	}
	if err := b.VerifyHarnessHomeSnapshot(agentID, latest.SnapshotID); err != nil {
		return true, err
	}
	return true, nil
}

// InitOrRehydrateHarnessHome initializes a fresh isolated remote harness home inside
// the sandbox (never seeded from host ~/.claude) and, if a verified Zone 1 harness
// home snapshot exists for agentID, rehydrates all entries into remoteHomeDir BEFORE
// the harness starts so --resume continuity works across sleep/wake.
func (b *GitBundleStore) InitOrRehydrateHarnessHome(
	ctx context.Context,
	agentID string,
	execClient executor.WorkspaceExecutor,
	remoteHomeDir string,
	opts ...HarnessHomeOption,
) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if execClient == nil {
		return "", fmt.Errorf("%w: executor is required", ErrInvalidRequest)
	}
	cleanHome, err := validateRemoteHarnessHomeDir(remoteHomeDir)
	if err != nil {
		return "", err
	}
	rootDir, err := b.harnessHomeRootDir(agentID)
	if err != nil {
		return "", err
	}
	resolvedOpts := resolveHarnessHomeOptions(opts)

	mu := b.harnessHomeLock(agentID)
	mu.Lock()
	defer mu.Unlock()

	// Always start from a clean per-agent directory inside the sandbox.
	// Make any pre-existing read-only subdirs writable before rm -rf (R2-S1).
	initShell := `if [ -e "$1" ] || [ -L "$1" ]; then chmod -R u+rwx -- "$1" 2>/dev/null || true; rm -rf -- "$1"; fi && mkdir -p -m 0700 -- "$1" "$1/.claude" "$1/.config" "$1/.local/share"`
	if resolvedOpts.filter == HarnessHomeFilterAgy {
		initShell = `if [ -e "$1" ] || [ -L "$1" ]; then chmod -R u+rwx -- "$1" 2>/dev/null || true; rm -rf -- "$1"; fi && mkdir -p -m 0700 -- "$1"`
	}
	initResp, err := execClient.Exec(ctx, executor.ExecReq{
		Argv: []string{
			"sh", "-c",
			initShell,
			"yoke-hh-init", cleanHome,
		},
		Timeout: 15 * time.Second,
	})
	if err != nil {
		return "", fmt.Errorf("initialize remote harness home %q: %w", cleanHome, err)
	}
	if initResp.ExitCode != 0 {
		return "", fmt.Errorf("initialize remote harness home %q failed (exit %d): %s", cleanHome, initResp.ExitCode, strings.TrimSpace(initResp.Stderr))
	}

	latestRaw, err := os.ReadFile(filepath.Join(rootDir, "latest.json"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", fmt.Errorf("read harness home latest ref: %w", err)
	}
	var latest harnessHomeLatestRef
	if err := json.Unmarshal(latestRaw, &latest); err != nil {
		return "", fmt.Errorf("decode harness home latest ref: %w", err)
	}
	if err := b.verifyHarnessHomeSnapshotCtx(ctx, agentID, latest.SnapshotID); err != nil {
		return "", fmt.Errorf("verify harness home snapshot %q before rehydrate: %w", latest.SnapshotID, err)
	}

	snapRaw, err := os.ReadFile(filepath.Join(rootDir, "snapshots", strings.TrimSpace(latest.SnapshotID)+".json"))
	if err != nil {
		return "", err
	}
	var persisted persistedHarnessHomeSnapshot
	if err := json.Unmarshal(snapRaw, &persisted); err != nil {
		return "", err
	}
	// Go-side defense in depth: re-apply the active harness-home filter before
	// writing anything into the sandbox so even pre-existing Zone 1 snapshots
	// cannot rehydrate excluded config/extension paths.
	rehydrateEntries := filterHarnessHomeEntries(resolvedOpts.filter, persisted.Entries)

	type writeOp struct {
		Kind          string `json:"kind"`
		Path          string `json:"path"`
		Mode          uint32 `json:"mode,omitempty"`
		DataB64       string `json:"data_b64,omitempty"`
		Append        bool   `json:"append,omitempty"`
		SymlinkTarget string `json:"symlink_target,omitempty"`
	}

	var ops []writeOp
	var opsRawBytes int64
	flushOps := func() error {
		if len(ops) == 0 {
			return nil
		}
		inBytes, merr := json.Marshal(ops)
		if merr != nil {
			return merr
		}
		if _, werr := runPortableHarnessHomeScript(
			ctx, execClient,
			pyWriteBatchScript, nodeWriteBatchScript,
			[]string{cleanHome},
			inBytes,
		); werr != nil {
			return fmt.Errorf("rehydrate harness home batch into %q: %w", cleanHome, werr)
		}
		ops = ops[:0]
		opsRawBytes = 0
		return nil
	}

	blobsDir := filepath.Join(rootDir, "blobs")
	maxBytes := b.harnessHomeMaxBytes()
	// 1. Directories first (modes strictly masked against setuid/setgid/sticky).
	for _, e := range rehydrateEntries {
		if e.Kind != "dir" {
			continue
		}
		ops = append(ops, writeOp{Kind: "dir", Path: e.Path, Mode: sanitizeHarnessHomeMode(e.Mode, 0o700)})
		if len(ops) >= 256 {
			if err := flushOps(); err != nil {
				return "", err
			}
		}
	}
	// 2. Regular files (chunked when larger than harnessHomeChunkBytes).
	for _, e := range rehydrateEntries {
		if e.Kind != "file" {
			continue
		}
		data, rerr := readZone1Blob(ctx, blobsDir, e.SHA256, maxBytes)
		if rerr != nil {
			return "", fmt.Errorf("read Zone 1 harness home blob %s: %w", e.SHA256, rerr)
		}
		fileMode := sanitizeHarnessHomeMode(e.Mode, 0o600)
		if len(data) <= harnessHomeChunkBytes {
			if len(ops) > 0 && opsRawBytes+int64(len(data)) > harnessHomeBatchMaxRawBytes {
				if err := flushOps(); err != nil {
					return "", err
				}
			}
			ops = append(ops, writeOp{
				Kind:    "file",
				Path:    e.Path,
				Mode:    fileMode,
				DataB64: base64.StdEncoding.EncodeToString(data),
			})
			opsRawBytes += int64(len(data))
			continue
		}
		if err := flushOps(); err != nil {
			return "", err
		}
		for off := 0; off < len(data); off += harnessHomeChunkBytes {
			end := min(off+harnessHomeChunkBytes, len(data))
			ops = append(ops, writeOp{
				Kind:    "file",
				Path:    e.Path,
				Mode:    fileMode,
				DataB64: base64.StdEncoding.EncodeToString(data[off:end]),
				Append:  off > 0,
			})
			if err := flushOps(); err != nil {
				return "", err
			}
		}
	}
	// 3. Symlinks (replaces any pre-created dir/file/symlink without following targets).
	for _, e := range rehydrateEntries {
		if e.Kind != "symlink" {
			continue
		}
		ops = append(ops, writeOp{Kind: "symlink", Path: e.Path, SymlinkTarget: e.SymlinkTarget})
		if len(ops) >= 256 {
			if err := flushOps(); err != nil {
				return "", err
			}
		}
	}
	// 4. Apply final file modes after all writes (so read-only chunked files
	//    like 0400 >512 KiB succeed), then apply final dir modes deepest-first (so
	//    0555 dirs never block creating children).
	for _, e := range rehydrateEntries {
		if e.Kind != "file" {
			continue
		}
		ops = append(ops, writeOp{Kind: "chmod", Path: e.Path, Mode: sanitizeHarnessHomeMode(e.Mode, 0o600)})
		if len(ops) >= 256 {
			if err := flushOps(); err != nil {
				return "", err
			}
		}
	}
	var dirEntries []HarnessHomeEntry
	for _, e := range rehydrateEntries {
		if e.Kind == "dir" {
			dirEntries = append(dirEntries, e)
		}
	}
	sort.Slice(dirEntries, func(i, j int) bool {
		di := strings.Count(dirEntries[i].Path, "/")
		dj := strings.Count(dirEntries[j].Path, "/")
		if di != dj {
			return di > dj
		}
		return dirEntries[i].Path > dirEntries[j].Path
	})
	for _, e := range dirEntries {
		ops = append(ops, writeOp{Kind: "chmod", Path: e.Path, Mode: sanitizeHarnessHomeMode(e.Mode, 0o700)})
		if len(ops) >= 256 {
			if err := flushOps(); err != nil {
				return "", err
			}
		}
	}
	if err := flushOps(); err != nil {
		return "", err
	}

	return latest.SnapshotID, nil
}

// CleanupHarnessHome removes an agent's persisted Zone 1 harness home manifest root
// and blobs (called on agent retire).
func (b *GitBundleStore) CleanupHarnessHome(agentID string) error {
	rootDir, err := b.harnessHomeRootDir(agentID)
	if err != nil {
		return err
	}
	mu := b.harnessHomeLock(agentID)
	mu.Lock()
	defer mu.Unlock()
	return os.RemoveAll(rootDir)
}

// HarnessHomeZone1Dir returns the Zone 1 directory for agentID's harness home store
// (primarily for security audit / sentinel grep tests).
func (b *GitBundleStore) HarnessHomeZone1Dir(agentID string) (string, error) {
	return b.harnessHomeRootDir(agentID)
}
