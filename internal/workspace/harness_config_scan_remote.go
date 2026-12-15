package workspace

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/tchoi2/yoke/internal/executor"
)

// RemoteHarnessConfigScanReq configures scanning a remote workspace inside a
// sandbox via WorkspaceExecutor for executable harness configuration files and
// comparing any regular-file hits strictly against Zone 1's verified baseline.
type RemoteHarnessConfigScanReq struct {
	Executor                 executor.WorkspaceExecutor
	WorkDir                  string
	PrivateGitDir            string
	BaseTreeOID              string
	ObjectFormat             string
	TrustWorkspaceExtensions bool
}

type remoteHarnessConfigRawHit struct {
	Path          string `json:"path"`
	AbsPath       string `json:"abs_path"`
	Kind          string `json:"kind"`
	AlwaysRefused bool   `json:"always_refused"`
	Size          int64  `json:"size"`
	SHA256        string `json:"sha256"`
	TooLarge      bool   `json:"too_large"`
}

const pyScanRemoteHarnessConfigScript = `
import hashlib, json, os, stat, sys

wd_arg = sys.argv[1] if len(sys.argv) > 1 and sys.argv[1] else "."
max_bytes = int(sys.argv[2]) if len(sys.argv) > 2 else (4 * 1024 * 1024)
max_depth = 128

DOTDIRS = {".agents", ".agent", "_agents", "_agent"}
ALWAYS_REFUSED_MANIFESTS = {"plugins.json", "plugins.txt"}
VCS_MARKERS = (".git", ".hg", ".jj", ".citc", ".repo")

if os.path.isabs(wd_arg):
    abs_wd = os.path.normpath(wd_arg)
else:
    orig_pwd = os.environ.get("YOKE_ORIG_PWD", "").strip()
    if not orig_pwd or not os.path.isabs(orig_pwd):
        sys.stderr.write("cannot resolve relative workdir without YOKE_ORIG_PWD: " + wd_arg + "\n")
        sys.exit(2)
    abs_wd = os.path.normpath(os.path.join(orig_pwd, wd_arg))
try:
    wd_st = os.lstat(abs_wd)
except FileNotFoundError:
    json.dump({"vcs_root": "", "hits": []}, sys.stdout)
    sys.exit(0)
if not stat.S_ISDIR(wd_st.st_mode) or stat.S_ISLNK(wd_st.st_mode):
    sys.stderr.write("workdir is not a real directory: " + abs_wd + "\n")
    sys.exit(2)

def has_vcs_marker(d):
    for m in VCS_MARKERS:
        if os.path.lexists(os.path.join(d, m)):
            return True
    return False

chain = []
cur = abs_wd
vcs_root = ""
for _ in range(max_depth):
    chain.append(cur)
    if has_vcs_marker(cur):
        vcs_root = cur
        break
    parent = os.path.dirname(cur)
    if parent == cur:
        break
    cur = parent
if not vcs_root:
    chain = [abs_wd]

base_root = vcs_root if vcs_root else abs_wd
hits = []
seen = set()

def classify_mode(m):
    if stat.S_ISLNK(m):
        return "symlink"
    if stat.S_ISREG(m):
        return "file"
    return "other"

def hash_file_bounded(full):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(full, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return 0, "", True
        if st.st_size > max_bytes:
            return st.st_size, "", True
        h = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                return total, "", True
            h.update(chunk)
        return total, h.hexdigest(), False
    finally:
        os.close(fd)

def add_hit(full, kind, always_refused):
    rel = os.path.relpath(full, base_root).replace(os.sep, "/")
    if rel in seen:
        return
    seen.add(rel)
    item = {
        "path": rel,
        "abs_path": full,
        "kind": kind,
        "always_refused": bool(always_refused),
        "size": 0,
        "sha256": "",
        "too_large": False,
    }
    if kind == "file" and not always_refused:
        try:
            sz, digest, too_big = hash_file_bounded(full)
            item["size"] = sz
            item["sha256"] = digest
            item["too_large"] = too_big
        except OSError:
            item["too_large"] = True
    hits.append(item)

def walk_subdir_nofollow(sub_root, always_refused):
    try:
        names = sorted(os.listdir(sub_root))
    except OSError:
        raise
    for name in names:
        full = os.path.join(sub_root, name)
        try:
            st = os.lstat(full)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(st.st_mode):
            add_hit(full, "symlink", always_refused)
        elif stat.S_ISDIR(st.st_mode):
            walk_subdir_nofollow(full, always_refused)
        else:
            add_hit(full, classify_mode(st.st_mode), always_refused)

def scan_dotdir(dot_path):
    for name in sorted(os.listdir(dot_path)):
        low = name.lower()
        full = os.path.join(dot_path, name)
        try:
            st = os.lstat(full)
        except FileNotFoundError:
            continue
        always_refused = (low in ALWAYS_REFUSED_MANIFESTS) or (low == "agents")
        if stat.S_ISLNK(st.st_mode):
            add_hit(full, "symlink", always_refused)
        elif stat.S_ISDIR(st.st_mode):
            walk_subdir_nofollow(full, always_refused)
        else:
            add_hit(full, classify_mode(st.st_mode), always_refused)

for d in chain:
    for name in sorted(os.listdir(d)):
        low = name.lower()
        full = os.path.join(d, name)
        if low in ALWAYS_REFUSED_MANIFESTS:
            try:
                st = os.lstat(full)
            except FileNotFoundError:
                continue
            add_hit(full, classify_mode(st.st_mode), True)
        elif low in DOTDIRS:
            try:
                st = os.lstat(full)
            except FileNotFoundError:
                continue
            if stat.S_ISLNK(st.st_mode):
                add_hit(full, "symlink", False)
            elif stat.S_ISDIR(st.st_mode):
                scan_dotdir(full)
            else:
                add_hit(full, classify_mode(st.st_mode), False)

hits.sort(key=lambda x: x["path"])
json.dump({"vcs_root": vcs_root, "hits": hits}, sys.stdout)
`

const nodeScanRemoteHarnessConfigScript = `
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const wdArg = process.argv[1] || '.';
const maxBytes = parseInt(process.argv[2] || String(4 * 1024 * 1024), 10);
const maxDepth = 128;

const DOTDIRS = new Set(['.agents', '.agent', '_agents', '_agent']);
const ALWAYS_REFUSED_MANIFESTS = new Set(['plugins.json', 'plugins.txt']);
const VCS_MARKERS = ['.git', '.hg', '.jj', '.citc', '.repo'];

function lstatOrNull(p) {
  try { return fs.lstatSync(p); } catch (e) {
    if (e.code === 'ENOENT') return null;
    throw e;
  }
}

let absWD;
if (path.isAbsolute(wdArg)) {
  absWD = path.normalize(wdArg);
} else {
  const origPwd = (process.env.YOKE_ORIG_PWD || '').trim();
  if (!origPwd || !path.isAbsolute(origPwd)) {
    process.stderr.write('cannot resolve relative workdir without YOKE_ORIG_PWD: ' + wdArg + '\n');
    process.exit(2);
  }
  absWD = path.normalize(path.join(origPwd, wdArg));
}
const wdSt = lstatOrNull(absWD);
if (!wdSt) {
  process.stdout.write(JSON.stringify({ vcs_root: '', hits: [] }));
  process.exit(0);
}
if (!wdSt.isDirectory() || wdSt.isSymbolicLink()) {
  process.stderr.write('workdir is not a real directory: ' + absWD + '\n');
  process.exit(2);
}

function hasVCSMarker(d) {
  for (const m of VCS_MARKERS) {
    if (lstatOrNull(path.join(d, m))) return true;
  }
  return false;
}

let chain = [];
let cur = absWD;
let vcsRoot = '';
for (let depth = 0; depth < maxDepth; depth++) {
  chain.push(cur);
  if (hasVCSMarker(cur)) {
    vcsRoot = cur;
    break;
  }
  const parent = path.dirname(cur);
  if (parent === cur) break;
  cur = parent;
}
if (!vcsRoot) chain = [absWD];

const baseRoot = vcsRoot || absWD;
const hits = [];
const seen = new Set();

function classifyStat(st) {
  if (st.isSymbolicLink()) return 'symlink';
  if (st.isFile()) return 'file';
  return 'other';
}

function hashFileBounded(full) {
  const nofollow = fs.constants.O_NOFOLLOW || 0;
  const nonblock = fs.constants.O_NONBLOCK || 0;
  const fd = fs.openSync(full, fs.constants.O_RDONLY | nofollow | nonblock);
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) return { size: 0, sha256: '', too_large: true };
    if (st.size > maxBytes) return { size: st.size, sha256: '', too_large: true };
    const h = crypto.createHash('sha256');
    const buf = Buffer.allocUnsafe(65536);
    let total = 0;
    while (true) {
      const n = fs.readSync(fd, buf, 0, buf.length, null);
      if (n <= 0) break;
      total += n;
      if (total > maxBytes) return { size: total, sha256: '', too_large: true };
      h.update(buf.subarray(0, n));
    }
    return { size: total, sha256: h.digest('hex'), too_large: false };
  } finally {
    fs.closeSync(fd);
  }
}

function addHit(full, kind, alwaysRefused) {
  const rel = path.relative(baseRoot, full).split(path.sep).join('/');
  if (seen.has(rel)) return;
  seen.add(rel);
  const item = {
    path: rel,
    abs_path: full,
    kind,
    always_refused: Boolean(alwaysRefused),
    size: 0,
    sha256: '',
    too_large: false,
  };
  if (kind === 'file' && !alwaysRefused) {
    try {
      const r = hashFileBounded(full);
      item.size = r.size;
      item.sha256 = r.sha256;
      item.too_large = r.too_large;
    } catch {
      item.too_large = true;
    }
  }
  hits.push(item);
}

function walkSubdirNoFollow(subRoot, alwaysRefused) {
  for (const name of fs.readdirSync(subRoot).sort()) {
    const full = path.join(subRoot, name);
    const st = lstatOrNull(full);
    if (!st) continue;
    if (st.isSymbolicLink()) {
      addHit(full, 'symlink', alwaysRefused);
    } else if (st.isDirectory()) {
      walkSubdirNoFollow(full, alwaysRefused);
    } else {
      addHit(full, classifyStat(st), alwaysRefused);
    }
  }
}

function scanDotDir(dotPath) {
  for (const name of fs.readdirSync(dotPath).sort()) {
    const low = name.toLowerCase();
    const full = path.join(dotPath, name);
    const st = lstatOrNull(full);
    if (!st) continue;
    const alwaysRefused = ALWAYS_REFUSED_MANIFESTS.has(low) || low === 'agents';
    if (st.isSymbolicLink()) {
      addHit(full, 'symlink', alwaysRefused);
    } else if (st.isDirectory()) {
      walkSubdirNoFollow(full, alwaysRefused);
    } else {
      addHit(full, classifyStat(st), alwaysRefused);
    }
  }
}

for (const d of chain) {
  for (const name of fs.readdirSync(d).sort()) {
    const low = name.toLowerCase();
    const full = path.join(d, name);
    if (ALWAYS_REFUSED_MANIFESTS.has(low)) {
      const st = lstatOrNull(full);
      if (!st) continue;
      addHit(full, classifyStat(st), true);
    } else if (DOTDIRS.has(low)) {
      const st = lstatOrNull(full);
      if (!st) continue;
      if (st.isSymbolicLink()) {
        addHit(full, 'symlink', false);
      } else if (st.isDirectory()) {
        scanDotDir(full);
      } else {
        addHit(full, classifyStat(st), false);
      }
    }
  }
}

hits.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
process.stdout.write(JSON.stringify({ vcs_root: vcsRoot, hits }));
`

// ScanRemoteWorkspaceHarnessConfig walks a remote sandbox workspace from
// req.WorkDir up to the nearest VCS root without following symlinks and compares
// every discovered executable harness config file strictly against Zone 1's
// verified immutable baseline tree (never trusting the sandbox's own .git dir).
func ScanRemoteWorkspaceHarnessConfig(ctx context.Context, req RemoteHarnessConfigScanReq) (HarnessConfigScanResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return HarnessConfigScanResult{}, err
	}
	if req.Executor == nil {
		return HarnessConfigScanResult{}, fmt.Errorf("%w: remote executor is required for workspace harness config scan", ErrInvalidRequest)
	}
	wd := strings.TrimSpace(req.WorkDir)
	if wd == "" {
		wd = "."
	}
	resp, err := runPortableHarnessHomeScript(
		ctx, req.Executor,
		pyScanRemoteHarnessConfigScript, nodeScanRemoteHarnessConfigScript,
		[]string{wd, strconv.Itoa(maxHarnessConfigBlobBytes)},
		nil,
	)
	if err != nil {
		return HarnessConfigScanResult{}, fmt.Errorf("scan remote workspace harness config: %w", err)
	}
	var parsed struct {
		VCSRoot string                      `json:"vcs_root"`
		Hits    []remoteHarnessConfigRawHit `json:"hits"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(resp.Stdout)), &parsed); err != nil {
		return HarnessConfigScanResult{}, fmt.Errorf("decode remote workspace harness config scan: %w", err)
	}

	objFmt := strings.ToLower(strings.TrimSpace(req.ObjectFormat))
	if objFmt == "" {
		objFmt = "sha1"
	}
	privDir := strings.TrimSpace(req.PrivateGitDir)
	baseTree := strings.TrimSpace(req.BaseTreeOID)
	canVerifyBase := privDir != "" && baseTree != "" && isValidHexOID(baseTree, objFmt)

	res := HarnessConfigScanResult{
		VCSRoot: parsed.VCSRoot,
		Hits:    make([]HarnessConfigHit, 0, len(parsed.Hits)),
	}
	for _, raw := range parsed.Hits {
		rel := path.Clean(strings.ReplaceAll(strings.TrimSpace(raw.Path), "\\", "/"))
		h := HarnessConfigHit{
			Path:          rel,
			AbsPath:       raw.AbsPath,
			Kind:          raw.Kind,
			AlwaysRefused: raw.AlwaysRefused,
		}
		if h.AlwaysRefused {
			h.MatchesBaseCommit = false
			res.ModifiedPaths = append(res.ModifiedPaths, h.Path)
			res.UntrustedPaths = append(res.UntrustedPaths, h.Path)
			res.Hits = append(res.Hits, h)
			continue
		}
		if h.Kind == "file" && !raw.TooLarge && canVerifyBase && isValidHarnessHomeSHA256Hex(strings.ToLower(strings.TrimSpace(raw.SHA256))) {
			blobBytes, exists, berr := readZone1BaseRegularBlob(ctx, privDir, baseTree, objFmt, h.Path)
			if berr == nil && exists && int64(len(blobBytes)) == raw.Size {
				sum := sha256.Sum256(blobBytes)
				if hex.EncodeToString(sum[:]) == strings.ToLower(strings.TrimSpace(raw.SHA256)) {
					h.MatchesBaseCommit = true
				}
			}
		}
		if !h.MatchesBaseCommit {
			res.ModifiedPaths = append(res.ModifiedPaths, h.Path)
			res.UntrustedPaths = append(res.UntrustedPaths, h.Path)
		} else if !req.TrustWorkspaceExtensions {
			res.UntrustedPaths = append(res.UntrustedPaths, h.Path)
		}
		res.Hits = append(res.Hits, h)
	}
	sort.Slice(res.Hits, func(i, j int) bool { return res.Hits[i].Path < res.Hits[j].Path })
	res.Allowed = len(res.UntrustedPaths) == 0
	return res, nil
}
