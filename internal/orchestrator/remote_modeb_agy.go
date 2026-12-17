package orchestrator

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/adapter/agy"
	"github.com/tchoi2/yoke/internal/executor"
	"github.com/tchoi2/yoke/internal/spec"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
)

const (
	defaultAgyGatewayWireProtocol = "openai"
	maxRemoteAgyConversationDB    = 64 * 1024 * 1024
	remoteAgyDBChunkBytes         = 512 * 1024
)

// agyRemoteTransport wraps *adapter.RemoteProcTransport to also implement
// agy.BeforeStartHook and agy.PostTurnDBVerifyHook so agy.Adapter.RunTask can
// pass its per-turn PinnedConversationID, AgentName, ToolWhitelist,
// ExpectedGuard, and Policy directly into the remote sandbox preparation step
// before proc.spawn, and verify/pin MainBlobSHA256 in Zone 1 after Turn 1.
type agyRemoteTransport struct {
	*adapter.RemoteProcTransport
	beforeStartHook    func(ctx context.Context, req agy.BeforeStartReq) (agy.BeforeStartResp, error)
	postTurnVerifyHook func(ctx context.Context, convID string, guard *agy.ConversationGuardExpectation) (string, error)
}

var (
	_ adapter.HarnessTransport = (*agyRemoteTransport)(nil)
	_ agy.BeforeStartHook      = (*agyRemoteTransport)(nil)
	_ agy.PostTurnDBVerifyHook = (*agyRemoteTransport)(nil)
)

func (t *agyRemoteTransport) BeforeStart(ctx context.Context, req agy.BeforeStartReq) (agy.BeforeStartResp, error) {
	if t == nil || t.beforeStartHook == nil {
		return agy.BeforeStartResp{}, errors.New("remote agy transport: BeforeStart hook is not configured")
	}
	return t.beforeStartHook(ctx, req)
}

func (t *agyRemoteTransport) VerifyConversationDB(ctx context.Context, convID string, guard *agy.ConversationGuardExpectation) (string, error) {
	if t == nil || t.postTurnVerifyHook == nil {
		return "", nil
	}
	return t.postTurnVerifyHook(ctx, convID, guard)
}

func resolveRemoteAgyGatewayURL(entry *remoteDriverEntry, resolved *spec.IndexedSpec) string {
	if bu := resolveRemoteModeBExplicitBaseURL(resolved); bu != "" {
		return bu
	}
	if entry != nil {
		if gw := strings.TrimSpace(entry.cfg.AgyGatewayURL); gw != "" {
			return gw
		}
	}
	return ""
}

func resolveRemoteAgyWireProtocol(entry *remoteDriverEntry, resolved *spec.IndexedSpec) (string, error) {
	raw := ""
	if resolved != nil {
		raw = strings.TrimSpace(resolved.Spec.Execution.Agy.GatewayWireProtocol)
	}
	if raw == "" && entry != nil {
		raw = strings.TrimSpace(entry.cfg.AgyGatewayWireProtocol)
	}
	if raw == "" {
		return defaultAgyGatewayWireProtocol, nil
	}
	wp := strings.ToLower(raw)
	if wp != "openai" && wp != "genai" {
		return "", fmt.Errorf("invalid remote agy gateway wire protocol %q (expected \"openai\" or \"genai\")", raw)
	}
	return wp, nil
}

func resolveRemoteAgyGatewayModels(entry *remoteDriverEntry, resolved *spec.IndexedSpec, activeModel string) string {
	var raw []string
	if resolved != nil && len(resolved.Spec.Execution.Agy.GatewayModels) > 0 {
		raw = append(raw, resolved.Spec.Execution.Agy.GatewayModels...)
	} else if entry != nil && len(entry.cfg.AgyGatewayModels) > 0 {
		raw = append(raw, entry.cfg.AgyGatewayModels...)
	}
	if m := strings.TrimSpace(activeModel); m != "" {
		raw = append(raw, m)
	} else if resolved != nil {
		if dm := strings.TrimSpace(resolved.Spec.Execution.DefaultModel); dm != "" {
			raw = append(raw, dm)
		}
	}
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, entryModel := range raw {
		for _, part := range strings.Split(entryModel, ",") {
			m := strings.TrimSpace(part)
			if m == "" || seen[m] {
				continue
			}
			seen[m] = true
			out = append(out, m)
		}
	}
	return strings.Join(out, ",")
}

func remoteAgyInstallDirs(harnessHomeDir string) (agyDir, agyTmpHome, agyBin string) {
	base := path.Dir(strings.TrimSpace(harnessHomeDir))
	if base == "" || base == "." || base == "/" {
		base = "/tmp/.yoke"
	}
	agyDir = path.Join(base, "agy")
	agyTmpHome = path.Join(base, "agy-install-home")
	agyBin = path.Join(agyDir, "bin", "agy")
	return agyDir, agyTmpHome, agyBin
}

func generateRandomAgyConfigDir(harnessHomeDir string) (string, error) {
	base := path.Dir(strings.TrimSpace(harnessHomeDir))
	if base == "" || base == "." || base == "/" {
		base = "/tmp/.yoke"
	}
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate random agy config dir: %w", err)
	}
	return path.Join(base, "agy-cfg-"+hex.EncodeToString(raw[:])), nil
}

func isValidSHA512HexDigest(s string) bool {
	if len(s) != 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func isValidAgyInstallURL(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" || strings.ContainsAny(s, " \t\r\n\x00") {
		return false
	}
	u, err := url.Parse(s)
	if err != nil {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return false
	}
	return strings.TrimSpace(u.Host) != "" && u.User == nil
}

func checkRemoteGlibcForAgy(ctx context.Context, remoteExec executor.WorkspaceExecutor) error {
	checkScript := `
if [ -f /etc/alpine-release ]; then
  echo "alpine/musl detected" >&2
  exit 2
fi
if command -v ldd >/dev/null 2>&1 && (ldd --version 2>&1 | grep -qi musl); then
  echo "musl libc detected" >&2
  exit 2
fi
if [ ! -e /lib64/ld-linux-x86-64.so.2 ] && [ ! -e /lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 ] && [ ! -e /lib/ld-linux-aarch64.so.1 ] && [ ! -e /lib/aarch64-linux-gnu/ld-linux-aarch64.so.1 ]; then
  if command -v ldd >/dev/null 2>&1 && (ldd --version 2>&1 | grep -qiE 'glibc|gnu libc'); then
    exit 0
  fi
  echo "glibc dynamic loader not found" >&2
  exit 3
fi
`
	res, err := remoteExec.Exec(ctx, executor.ExecReq{
		Argv:    []string{"sh", "-c", checkScript},
		Timeout: 10 * time.Second,
	})
	if err != nil {
		return fmt.Errorf("check glibc loader for agy: %w", err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("agy requires a glibc-based Linux sandbox image (musl/alpine is unsupported: %s)", strings.TrimSpace(firstNonEmpty(res.Stderr, res.Stdout)))
	}
	return nil
}

const pyInstallAgyTarballScript = `
import hashlib, os, shutil, stat, sys, tarfile, urllib.request

url = sys.argv[1]
want_sha512 = sys.argv[2].strip().lower()
target_bin = sys.argv[3]
work_tmp = sys.argv[4]

os.makedirs(work_tmp, mode=0o700, exist_ok=True)
tarball = os.path.join(work_tmp, "agy-payload.tar.gz")

req = urllib.request.Request(url, headers={"User-Agent": "yoke-agy-installer/1"})
with urllib.request.urlopen(req, timeout=240) as resp, open(tarball, "wb") as out:
    h = hashlib.sha512()
    while True:
        chunk = resp.read(65536)
        if not chunk:
            break
        out.write(chunk)
        h.update(chunk)
got_sha512 = h.hexdigest().lower()
if got_sha512 != want_sha512:
    sys.stderr.write(f"agy tarball sha512 mismatch: got {got_sha512} want {want_sha512}\n")
    sys.exit(42)

extract_dir = os.path.join(work_tmp, "extract")
os.makedirs(extract_dir, mode=0o700, exist_ok=True)

found_src = ""
with tarfile.open(tarball, "r:*") as tf:
    for m in tf.getmembers():
        if not m.isfile():
            continue
        base = os.path.basename(m.name)
        if base not in ("antigravity", "agy"):
            continue
        dst = os.path.join(extract_dir, base)
        src_f = tf.extractfile(m)
        if src_f is None:
            continue
        with src_f, open(dst, "wb") as out:
            shutil.copyfileobj(src_f, out, length=65536)
        found_src = dst
        break

if not found_src:
    sys.stderr.write("agy tarball did not contain an 'antigravity' or 'agy' regular file binary\n")
    sys.exit(3)

os.makedirs(os.path.dirname(target_bin), mode=0o755, exist_ok=True)
tmp_dst = target_bin + ".yoke.tmp"
shutil.copyfile(found_src, tmp_dst)
os.chmod(tmp_dst, 0o755)
os.replace(tmp_dst, target_bin)
`

const shInstallAgyTarballFallback = `
set -eu
cd / || exit 126
unset NODE_OPTIONS NODE_PATH
export NODE_PATH=""
url="$1"
want_sha512="$2"
target_bin="$3"
work_tmp="$4"

rm -rf -- "$work_tmp"
mkdir -p -m 0700 -- "$work_tmp" "$work_tmp/extract"
trap 'rm -rf -- "$work_tmp"' EXIT

tarball="$work_tmp/agy-payload.tar.gz"
if command -v curl >/dev/null 2>&1; then
  curl -fsSL --proto '=https,http' -o "$tarball" "$url"
elif command -v wget >/dev/null 2>&1; then
  wget -q -O "$tarball" "$url"
else
  echo "neither python3, curl, nor wget available to download agy payload" >&2
  exit 127
fi

if command -v sha512sum >/dev/null 2>&1; then
  got_sha512=$(sha512sum "$tarball" | awk '{print tolower($1)}')
elif command -v shasum >/dev/null 2>&1; then
  got_sha512=$(shasum -a 512 "$tarball" | awk '{print tolower($1)}')
elif [ -x /usr/local/bin/node ]; then
  got_sha512=$(/usr/local/bin/node --no-warnings -e 'const fs=require("fs"),c=require("crypto");const h=c.createHash("sha512");const s=fs.createReadStream(process.argv[1]);s.on("data",d=>h.update(d));s.on("end",()=>process.stdout.write(h.digest("hex")));' "$tarball")
elif [ -x /usr/bin/node ]; then
  got_sha512=$(/usr/bin/node --no-warnings -e 'const fs=require("fs"),c=require("crypto");const h=c.createHash("sha512");const s=fs.createReadStream(process.argv[1]);s.on("data",d=>h.update(d));s.on("end",()=>process.stdout.write(h.digest("hex")));' "$tarball")
else
  echo "no sha512 tool available to verify agy payload" >&2
  exit 127
fi

want_lower=$(printf '%s' "$want_sha512" | tr 'A-F' 'a-f')
if [ "$got_sha512" != "$want_lower" ]; then
  echo "agy tarball sha512 mismatch: got $got_sha512 want $want_lower" >&2
  exit 42
fi

tar -xzf "$tarball" -C "$work_tmp/extract"
found=""
for cand in "$work_tmp/extract/antigravity" "$work_tmp/extract/agy" "$work_tmp/extract/bin/antigravity" "$work_tmp/extract/bin/agy"; do
  if [ -f "$cand" ] && [ ! -L "$cand" ]; then
    found="$cand"
    break
  fi
done
if [ -z "$found" ]; then
  echo "agy tarball did not contain an 'antigravity' or 'agy' regular file binary" >&2
  exit 3
fi

mkdir -p -m 0755 -- "$(dirname "$target_bin")"
cp -- "$found" "$target_bin.yoke.tmp"
chmod 0755 "$target_bin.yoke.tmp"
mv -f -- "$target_bin.yoke.tmp" "$target_bin"
`

const pyHashAgyBinaryScript = `
import hashlib, os, shutil, stat, sys

bin_arg = sys.argv[1].strip()
resolved = bin_arg if "/" in bin_arg else (shutil.which(bin_arg) or "")
if not resolved:
    sys.stderr.write("agy binary missing: " + bin_arg + "\n")
    sys.exit(2)
real_bin = os.path.realpath(resolved)
st = os.lstat(real_bin)
if not stat.S_ISREG(st.st_mode):
    sys.stderr.write("agy binary is not a regular file: " + real_bin + "\n")
    sys.exit(2)
h = hashlib.sha256()
with open(real_bin, "rb") as f:
    while True:
        chunk = f.read(65536)
        if not chunk:
            break
        h.update(chunk)
sys.stdout.write(h.hexdigest())
`

const nodeHashAgyBinaryScript = `
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const binArg = (process.argv[1] || '').trim();
function whichBin(name) {
  if (name.includes('/')) return name;
  for (const dir of (process.env.PATH || '').split(':')) {
    if (!dir) continue;
    const cand = path.join(dir, name);
    try { fs.accessSync(cand, fs.constants.X_OK); return cand; } catch {}
  }
  return '';
}
const resolved = whichBin(binArg);
if (!resolved) {
  process.stderr.write('agy binary missing: ' + binArg + '\n');
  process.exit(2);
}
const realBin = fs.realpathSync(resolved);
const st = fs.lstatSync(realBin);
if (!st.isFile()) {
  process.stderr.write('agy binary is not a regular file: ' + realBin + '\n');
  process.exit(2);
}
process.stdout.write(crypto.createHash('sha256').update(fs.readFileSync(realBin)).digest('hex'));
`

func hashRemoteAgyBinarySHA256(ctx context.Context, remoteExec executor.WorkspaceExecutor, binPath string) (string, error) {
	res, err := runPortableAgyHelper(
		ctx, remoteExec, "yoke-hash-agy-bin",
		pyHashAgyBinaryScript, nodeHashAgyBinaryScript,
		[]string{binPath}, nil, 30*time.Second,
	)
	if err != nil {
		return "", fmt.Errorf("hash remote agy binary %q: %w", binPath, err)
	}
	if res.ExitCode != 0 {
		return "", fmt.Errorf("hash remote agy binary %q exited %d: %s", binPath, res.ExitCode, strings.TrimSpace(firstNonEmpty(res.Stderr, res.Stdout)))
	}
	got := strings.ToLower(strings.TrimSpace(res.Stdout))
	if len(got) != 64 {
		return "", fmt.Errorf("hash remote agy binary %q returned invalid digest %q", binPath, got)
	}
	return got, nil
}

// ensureRemoteAgyHarness enforces the image-first + pinned SHA-512-verified
// fallback install policy for remote Mode B agy sandboxes:
//  1. Probes remote_agy_binary (default "agy") and <base>/agy/bin/agy using an
//     isolated temp HOME.
//  2. If present, verifies pinnedVer (and that it is in agy.SupportedAgyVersions) and returns its
//     path, version, and realpath SHA-256 baseline.
//  3. If missing, refuses unpinned installs unless pinnedVer, agy_install_url,
//     and agy_install_sha512 are all configured; verifies glibc; downloads the
//     tar.gz into a temp dir without piping into a shell; verifies SHA-512
//     before extraction; extracts antigravity/agy into <base>/agy/bin/agy;
//     verifies --version == pinnedVer; and returns its baseline.
func (o *Orchestrator) ensureRemoteAgyHarness(
	ctx context.Context,
	remoteExec executor.WorkspaceExecutor,
	entry *remoteDriverEntry,
	harnessHomeDir string,
	gatewayCAPath string,
	pinnedVer string,
) (remoteModeBHarnessBaseline, error) {
	defaultBin := "agy"
	if entry != nil && strings.TrimSpace(entry.cfg.RemoteAgyBinary) != "" {
		defaultBin = strings.TrimSpace(entry.cfg.RemoteAgyBinary)
	}
	_, agyTmpHome, agyInstallBin := remoteAgyInstallDirs(harnessHomeDir)

	probeEnv := map[string]string{
		"HOME":                           agyTmpHome,
		"AGY_CLI_DISABLE_AUTO_UPDATE":    "true",
		"ANTIGRAVITY_SENTRY_SAMPLE_RATE": "0",
	}

	probeScript := `
bin="$1"
fallback="$2"
home="$3"
mkdir -p -m 0700 -- "$home"
trap 'rm -rf -- "$home"' EXIT
if [ -x "$bin" ]; then
  printf 'PATH=%s\n' "$bin"
  "$bin" --version
elif p=$(command -v "$bin" 2>/dev/null); then
  printf 'PATH=%s\n' "$p"
  "$p" --version
elif [ -x "$fallback" ]; then
  printf 'PATH=%s\n' "$fallback"
  "$fallback" --version
else
  exit 127
fi
`
	probeRes, err := remoteExec.Exec(ctx, executor.ExecReq{
		Argv:    []string{"/bin/sh", "-c", probeScript, "yoke-probe-agy", defaultBin, agyInstallBin, agyTmpHome},
		Env:     probeEnv,
		Timeout: 30 * time.Second,
	})
	if err != nil {
		return remoteModeBHarnessBaseline{}, fmt.Errorf("probe remote agy binary: %w", err)
	}

	if probeRes.ExitCode == 0 {
		foundPath := defaultBin
		var verLines []string
		for _, line := range strings.Split(probeRes.Stdout, "\n") {
			if strings.HasPrefix(line, "PATH=") {
				if p := strings.TrimSpace(strings.TrimPrefix(line, "PATH=")); p != "" {
					foundPath = p
				}
				continue
			}
			if trimmed := strings.TrimSpace(line); trimmed != "" {
				verLines = append(verLines, trimmed)
			}
		}
		verRaw := strings.Join(verLines, "\n")
		gotVer, perr := agy.ParseAgyVersion(verRaw)
		if perr != nil {
			return remoteModeBHarnessBaseline{}, &agy.AgyVersionUnsupportedError{
				Binary:    foundPath,
				Supported: agy.SupportedAgyVersionsString(),
				Cause:     perr,
			}
		}
		if verr := agy.VerifyAgyVersionString(foundPath, gotVer); verr != nil {
			return remoteModeBHarnessBaseline{}, verr
		}
		if pinnedVer != "" && gotVer != pinnedVer {
			return remoteModeBHarnessBaseline{}, fmt.Errorf("remote agy binary %q version %q does not match pinned version %q: %w",
				foundPath, gotVer, pinnedVer, ErrHarnessVersionMismatch)
		}
		binSHA, herr := hashRemoteAgyBinarySHA256(ctx, remoteExec, foundPath)
		if herr != nil {
			return remoteModeBHarnessBaseline{}, herr
		}
		return remoteModeBHarnessBaseline{
			Bin:            foundPath,
			BinSHA256:      binSHA,
			HarnessVersion: gotVer,
		}, nil
	}

	// Binary missing in image: require pinned semver + explicit payload URL + SHA-512.
	if err := spec.ValidatePinnedHarnessVersion(pinnedVer); err != nil {
		return remoteModeBHarnessBaseline{}, fmt.Errorf("agy binary %q not found in sandbox image (%v): %w", defaultBin, err, ErrUnpinnedHarnessInstall)
	}
	var installURL, installSHA512 string
	if entry != nil {
		installURL = strings.TrimSpace(entry.cfg.AgyInstallURL)
		installSHA512 = strings.ToLower(strings.TrimSpace(entry.cfg.AgyInstallSHA512))
	}
	if !isValidAgyInstallURL(installURL) || !isValidSHA512HexDigest(installSHA512) {
		return remoteModeBHarnessBaseline{}, fmt.Errorf("agy binary %q not found in sandbox image and driver lacks pinned agy_install_url + agy_install_sha512 (never installs latest): %w",
			defaultBin, ErrUnpinnedHarnessInstall)
	}
	if verr := agy.VerifyAgyVersionString(defaultBin, pinnedVer); verr != nil {
		return remoteModeBHarnessBaseline{}, verr
	}
	if err := checkRemoteGlibcForAgy(ctx, remoteExec); err != nil {
		return remoteModeBHarnessBaseline{}, err
	}

	installEnv := map[string]string{
		"HOME":                           agyTmpHome,
		"AGY_CLI_DISABLE_AUTO_UPDATE":    "true",
		"ANTIGRAVITY_SENTRY_SAMPLE_RATE": "0",
	}
	applyGatewayCAEnv(installEnv, gatewayCAPath)

	pyInstallWithCleanup := "import shutil as _sh, sys as _sys\ntry:\n" +
		"    exec(" + fmt.Sprintf("%q", pyInstallAgyTarballScript) + ")\n" +
		"finally:\n" +
		"    _sh.rmtree(_sys.argv[4], ignore_errors=True)\n"
	instRes, err := workspace.RunHardenedRemoteScript(ctx, remoteExec, workspace.HardenedRemoteScriptReq{
		Tag:      "yoke-install-agy",
		PyScript: pyInstallWithCleanup,
		Args:     []string{installURL, installSHA512, agyInstallBin, agyTmpHome},
		Env:      installEnv,
		Timeout:  remoteHarnessInstallTimeout,
	})
	if err == nil && instRes.ExitCode == 127 {
		// Python 3 not present at trusted absolute paths: fall back to hardened sh installer.
		instRes, err = remoteExec.Exec(ctx, executor.ExecReq{
			Argv: []string{
				"/bin/sh", "-c", shInstallAgyTarballFallback, "yoke-install-agy-sh",
				installURL, installSHA512, agyInstallBin, agyTmpHome,
			},
			Env:     installEnv,
			Timeout: remoteHarnessInstallTimeout,
		})
	}
	if err != nil {
		return remoteModeBHarnessBaseline{}, fmt.Errorf("install pinned agy@%s inside remote sandbox: %w", pinnedVer, err)
	}
	if instRes.ExitCode == 42 {
		return remoteModeBHarnessBaseline{}, fmt.Errorf("install pinned agy@%s failed SHA-512 verification (%s): %w",
			pinnedVer, strings.TrimSpace(firstNonEmpty(instRes.Stderr, instRes.Stdout)), ErrRemoteHarnessBinaryIntegrity)
	}
	if instRes.ExitCode != 0 {
		return remoteModeBHarnessBaseline{}, fmt.Errorf("install pinned agy@%s inside remote sandbox exited %d: %s",
			pinnedVer, instRes.ExitCode, strings.TrimSpace(firstNonEmpty(instRes.Stderr, instRes.Stdout)))
	}

	verRes, err := remoteExec.Exec(ctx, executor.ExecReq{
		Argv:    []string{"/bin/sh", "-c", `home="$2"; mkdir -p -m 0700 -- "$home"; trap 'rm -rf -- "$home"' EXIT; "$1" --version`, "yoke-verify-agy", agyInstallBin, agyTmpHome},
		Env:     probeEnv,
		Timeout: 30 * time.Second,
	})
	if err != nil {
		return remoteModeBHarnessBaseline{}, fmt.Errorf("verify installed agy binary: %w", err)
	}
	if verRes.ExitCode != 0 {
		return remoteModeBHarnessBaseline{}, fmt.Errorf("verify installed agy binary exited %d: %s", verRes.ExitCode, strings.TrimSpace(firstNonEmpty(verRes.Stderr, verRes.Stdout)))
	}
	gotVer, perr := agy.ParseAgyVersion(verRes.Stdout)
	if perr != nil {
		return remoteModeBHarnessBaseline{}, &agy.AgyVersionUnsupportedError{
			Binary:    agyInstallBin,
			Supported: agy.SupportedAgyVersionsString(),
			Cause:     perr,
		}
	}
	if verr := agy.VerifyAgyVersionString(agyInstallBin, gotVer); verr != nil {
		return remoteModeBHarnessBaseline{}, verr
	}
	if gotVer != pinnedVer {
		return remoteModeBHarnessBaseline{}, fmt.Errorf("installed agy version %q does not match pinned version %q: %w",
			gotVer, pinnedVer, ErrHarnessVersionMismatch)
	}
	binSHA, herr := hashRemoteAgyBinarySHA256(ctx, remoteExec, agyInstallBin)
	if herr != nil {
		return remoteModeBHarnessBaseline{}, herr
	}
	return remoteModeBHarnessBaseline{
		Bin:            agyInstallBin,
		BinSHA256:      binSHA,
		HarnessVersion: gotVer,
	}, nil
}

// Phase 1 helper: symlink-safely wipes HOME to ONLY the allowlisted conversation
// DB files (.db, .db-wal, .db-shm) for pinned_conv_id (or wipes everything when
// pinned_conv_id is empty), reports regular-file sizes so Zone 1 can pull and
// verify the exact SQLite DB bytes with Go's agy.ScrubAndVerifyConversationDB,
// and re-enumerates all outside-workspace sibling directories along the `/` ->
// workDir path chain so settings.json denies outside writes even under skip=true.
const pyScrubAgyHomeAndStatDBScript = `
import json, os, shutil, stat, sys

home_root = sys.argv[1]
pinned_conv = sys.argv[2].strip() if len(sys.argv) > 2 else ""
wd_arg = sys.argv[3].strip() if len(sys.argv) > 3 else ""

FHS_ROOT_DIRS = (
    "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib64",
    "/media", "/mnt", "/opt", "/proc", "/root", "/run", "/sbin",
    "/srv", "/sys", "/tmp", "/usr", "/var",
)

def fchmod_dir_nofollow(p):
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(p, flags)
    except OSError:
        return
    try:
        st = os.fstat(fd)
        if stat.S_ISDIR(st.st_mode):
            os.fchmod(fd, (stat.S_IMODE(st.st_mode) & 0o777) | 0o700)
    except OSError:
        pass
    finally:
        os.close(fd)

def make_tree_writable(p):
    fchmod_dir_nofollow(p)
    for dirpath, dirnames, _ in os.walk(p, followlinks=False):
        for d in list(dirnames):
            sub = os.path.join(dirpath, d)
            try:
                sst = os.lstat(sub)
                if stat.S_ISLNK(sst.st_mode):
                    dirnames.remove(d)
                elif stat.S_ISDIR(sst.st_mode):
                    fchmod_dir_nofollow(sub)
            except OSError:
                pass

def wipe_path_safe(p):
    if not os.path.lexists(p):
        return
    st = os.lstat(p)
    if stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode):
        make_tree_writable(p)
        shutil.rmtree(p)
    else:
        os.unlink(p)

def is_real_dir(p):
    try:
        st = os.lstat(p)
    except OSError:
        return False
    return stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode)

def remove_all_children_except(dir_path, keep_real_dir):
    fchmod_dir_nofollow(dir_path)
    for name in list(os.listdir(dir_path)):
        full = os.path.join(dir_path, name)
        if keep_real_dir and name == keep_real_dir and is_real_dir(full):
            continue
        wipe_path_safe(full)

def stat_regular_or_absent(p, label):
    if not os.path.lexists(p):
        return -1
    st = os.lstat(p)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise RuntimeError(label + " is not a regular file (symlink or special file refused)")
    return st.st_size

def collect_chain_ancestors(target):
    anc = set()
    cur = os.path.normpath(target)
    while True:
        anc.add(cur)
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    return anc

class SiblingDirCapExceeded(RuntimeError):
    def __init__(self, parent, max_per_parent, max_total):
        super().__init__(f"sibling directory enumeration exceeded cap at {parent!r} (max_per_parent={max_per_parent}, max_total={max_total})")
        self.parent = parent
        self.max_per_parent = max_per_parent
        self.max_total = max_total

def enumerate_outside_sibling_dirs(wd_in):
    if not wd_in:
        wd_in = "."
    if os.path.isabs(wd_in):
        abs_wd = os.path.normpath(wd_in)
    else:
        orig_pwd = os.environ.get("YOKE_ORIG_PWD", "").strip()
        if not orig_pwd or not os.path.isabs(orig_pwd):
            raise RuntimeError("cannot resolve relative workdir without YOKE_ORIG_PWD")
        abs_wd = os.path.normpath(os.path.join(orig_pwd, wd_in))
    real_wd = os.path.realpath(abs_wd)
    if not real_wd or real_wd == "/":
        raise RuntimeError("refusing invalid workspace root: " + repr(real_wd))
    ancestors = collect_chain_ancestors(real_wd) | collect_chain_ancestors(abs_wd)
    deny = set()
    max_per_parent = 512
    max_total = 1024
    seen_targets = set()
    for target in (real_wd, abs_wd):
        cur = os.path.normpath(target)
        if cur in seen_targets:
            continue
        seen_targets.add(cur)
        while True:
            parent = os.path.dirname(cur)
            if parent == cur:
                break
            keep = os.path.basename(cur)
            scanned = 0
            try:
                with os.scandir(parent) as it:
                    for ent in it:
                        name = ent.name
                        if name == keep:
                            continue
                        full = os.path.join(parent, name)
                        if full in ancestors:
                            continue
                        try:
                            is_lnk = ent.is_symlink()
                            is_dir = False if is_lnk else ent.is_dir(follow_symlinks=False)
                        except OSError:
                            continue
                        if is_dir or is_lnk:
                            if scanned >= max_per_parent or (full not in deny and len(deny) >= max_total):
                                raise SiblingDirCapExceeded(parent, max_per_parent, max_total)
                            deny.add(full)
                            scanned += 1
                            if is_lnk:
                                try:
                                    rp = os.path.realpath(full)
                                    if rp and rp != "/" and rp not in ancestors and os.path.isdir(rp):
                                        if rp not in deny and len(deny) >= max_total:
                                            raise SiblingDirCapExceeded(parent, max_per_parent, max_total)
                                        deny.add(rp)
                                except OSError:
                                    pass
            except SiblingDirCapExceeded:
                raise
            except OSError:
                pass
            cur = parent
    for d in FHS_ROOT_DIRS:
        if d not in ancestors:
            deny.add(d)
    for extra in (home_root, os.path.dirname(home_root)):
        ec = os.path.normpath(extra) if extra else ""
        if ec and ec != "/" and ec not in ancestors:
            deny.add(ec)
    return sorted(deny), abs_wd, real_wd

try:
    os.makedirs(os.path.dirname(home_root), exist_ok=True)
    if os.path.lexists(home_root):
        rst = os.lstat(home_root)
        if stat.S_ISLNK(rst.st_mode) or not stat.S_ISDIR(rst.st_mode):
            raise RuntimeError("harness home root is not a real directory")
        fchmod_dir_nofollow(home_root)
    else:
        os.mkdir(home_root, 0o700)

    files = {}
    if not pinned_conv:
        remove_all_children_except(home_root, "")
    else:
        allow_files = (pinned_conv + ".db", pinned_conv + ".db-wal", pinned_conv + ".db-shm")
        allow_set = set(allow_files)
        remove_all_children_except(home_root, ".gemini")
        gem = os.path.join(home_root, ".gemini")
        if is_real_dir(gem):
            remove_all_children_except(gem, "antigravity-cli")
            cli = os.path.join(gem, "antigravity-cli")
            if is_real_dir(cli):
                remove_all_children_except(cli, "conversations")
                conv_dir = os.path.join(cli, "conversations")
                if is_real_dir(conv_dir):
                    fchmod_dir_nofollow(conv_dir)
                    for fname in allow_files:
                        sz = stat_regular_or_absent(os.path.join(conv_dir, fname), fname)
                        if sz >= 0:
                            files[fname] = sz
                    for entry in list(os.listdir(conv_dir)):
                        if entry in allow_set:
                            continue
                        wipe_path_safe(os.path.join(conv_dir, entry))

    for rel in (".gemini/antigravity-cli/conversations", ".xdg_config", ".xdg_cache"):
        os.makedirs(os.path.join(home_root, rel), mode=0o700, exist_ok=True)
    marker = os.path.join(home_root, ".gemini/antigravity-cli/telemetry_force_disabled")
    tmp = marker + ".yoke.tmp"
    if os.path.lexists(tmp):
        wipe_path_safe(tmp)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    os.close(fd)
    os.replace(tmp, marker)
    os.chmod(marker, 0o600)
except Exception as e:
    sys.stderr.write("agy home wipe failed: " + str(e) + "\n")
    sys.exit(44)
try:
    deny_dirs, abs_wd, real_wd = enumerate_outside_sibling_dirs(wd_arg)
    json.dump({"files": files, "deny_dirs": deny_dirs, "abs_workdir": abs_wd, "real_workdir": real_wd}, sys.stdout)
except SiblingDirCapExceeded as e:
    json.dump({"cap_exceeded": True, "parent": e.parent, "max_per_parent": e.max_per_parent, "max_total": e.max_total}, sys.stdout)
    sys.stderr.write("agy sibling-dir enumeration cap exceeded: " + str(e) + "\n")
    sys.exit(46)
except Exception as e:
    sys.stderr.write("agy sibling-dir enumeration failed: " + str(e) + "\n")
    sys.exit(45)
`

const nodeScrubAgyHomeAndStatDBScript = `
const fs = require('fs');
const path = require('path');

const homeRoot = process.argv[1];
const pinnedConv = (process.argv[2] || '').trim();
const wdArg = (process.argv[3] || '').trim();

const FHS_ROOT_DIRS = [
  '/bin', '/boot', '/dev', '/etc', '/home', '/lib', '/lib64',
  '/media', '/mnt', '/opt', '/proc', '/root', '/run', '/sbin',
  '/srv', '/sys', '/tmp', '/usr', '/var',
];

function lstatOrNull(p) {
  try { return fs.lstatSync(p); } catch (e) {
    if (e.code === 'ENOENT') return null;
    throw e;
  }
}

function fchmodDirNoFollow(p) {
  const flags = fs.constants.O_RDONLY | (fs.constants.O_DIRECTORY || 0) | (fs.constants.O_NOFOLLOW || 0);
  let fd;
  try { fd = fs.openSync(p, flags); } catch { return; }
  try {
    const st = fs.fstatSync(fd);
    if (st.isDirectory()) fs.fchmodSync(fd, (st.mode & 0o777) | 0o700);
  } catch {} finally { fs.closeSync(fd); }
}

function makeTreeWritable(p) {
  fchmodDirNoFollow(p);
  let names = [];
  try { names = fs.readdirSync(p); } catch { return; }
  for (const name of names) {
    const sub = path.join(p, name);
    const sst = lstatOrNull(sub);
    if (sst && sst.isDirectory() && !sst.isSymbolicLink()) makeTreeWritable(sub);
  }
}

function wipePathSafe(p) {
  const st = lstatOrNull(p);
  if (!st) return;
  if (st.isDirectory() && !st.isSymbolicLink()) {
    makeTreeWritable(p);
    if (typeof fs.rmSync === 'function') {
      fs.rmSync(p, { recursive: true, force: true });
    } else {
      fs.rmdirSync(p, { recursive: true });
    }
  } else {
    fs.unlinkSync(p);
  }
}

function isRealDir(p) {
  const st = lstatOrNull(p);
  return Boolean(st && st.isDirectory() && !st.isSymbolicLink());
}

function removeAllChildrenExcept(dirPath, keepRealDir) {
  fchmodDirNoFollow(dirPath);
  for (const name of fs.readdirSync(dirPath)) {
    const full = path.join(dirPath, name);
    if (keepRealDir && name === keepRealDir && isRealDir(full)) continue;
    wipePathSafe(full);
  }
}

function statRegularOrAbsent(p, label) {
  const st = lstatOrNull(p);
  if (!st) return -1;
  if (st.isSymbolicLink() || !st.isFile()) {
    throw new Error(label + ' is not a regular file (symlink or special file refused)');
  }
  return st.size;
}

function collectChainAncestors(target) {
  const anc = new Set();
  let cur = path.normalize(target);
  while (true) {
    anc.add(cur);
    const parent = path.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  return anc;
}

function enumerateOutsideSiblingDirs(wdIn) {
  let raw = wdIn || '.';
  let absWD;
  if (path.isAbsolute(raw)) {
    absWD = path.normalize(raw);
  } else {
    const origPwd = (process.env.YOKE_ORIG_PWD || '').trim();
    if (!origPwd || !path.isAbsolute(origPwd)) {
      throw new Error('cannot resolve relative workdir without YOKE_ORIG_PWD');
    }
    absWD = path.normalize(path.join(origPwd, raw));
  }
  const realWD = fs.realpathSync(absWD);
  if (!realWD || realWD === '/') {
    throw new Error('refusing invalid workspace root: ' + realWD);
  }
  const ancestors = new Set([...collectChainAncestors(realWD), ...collectChainAncestors(absWD)]);
  const deny = new Set();
  const maxPerParent = 512;
  const maxTotal = 1024;
  const seenTargets = new Set();
  for (const target of [realWD, absWD]) {
    let cur = path.normalize(target);
    if (seenTargets.has(cur)) continue;
    seenTargets.add(cur);
    while (true) {
      const parent = path.dirname(cur);
      if (parent === cur) break;
      const keep = path.basename(cur);
      let scanned = 0;
      let dirHandle = null;
      try {
        dirHandle = fs.opendirSync(parent);
        while (true) {
          const ent = dirHandle.readSync();
          if (!ent) break;
          if (ent.name === keep) continue;
          const full = path.join(parent, ent.name);
          if (ancestors.has(full)) continue;
          const isLnk = ent.isSymbolicLink();
          const isDir = !isLnk && ent.isDirectory();
          if (isDir || isLnk) {
            if (scanned >= maxPerParent || (!deny.has(full) && deny.size >= maxTotal)) {
              const err = new Error('sibling directory enumeration exceeded cap at ' + JSON.stringify(parent) + ' (max_per_parent=' + maxPerParent + ', max_total=' + maxTotal + ')');
              err.capExceeded = true;
              err.capParent = parent;
              err.maxPerParent = maxPerParent;
              err.maxTotal = maxTotal;
              throw err;
            }
            deny.add(full);
            scanned++;
            if (isLnk) {
              try {
                const rp = fs.realpathSync(full);
                if (rp && rp !== '/' && !ancestors.has(rp) && fs.statSync(rp).isDirectory()) {
                  if (!deny.has(rp) && deny.size >= maxTotal) {
                    const err = new Error('sibling directory enumeration exceeded cap at ' + JSON.stringify(parent) + ' (max_per_parent=' + maxPerParent + ', max_total=' + maxTotal + ')');
                    err.capExceeded = true;
                    err.capParent = parent;
                    err.maxPerParent = maxPerParent;
                    err.maxTotal = maxTotal;
                    throw err;
                  }
                  deny.add(rp);
                }
              } catch (re) {
                if (re && re.capExceeded) throw re;
              }
            }
          }
        }
      } catch (e) {
        if (e && e.capExceeded) throw e;
      } finally {
        if (dirHandle) {
          try { dirHandle.closeSync(); } catch {}
        }
      }
      cur = parent;
    }
  }
  for (const d of FHS_ROOT_DIRS) {
    if (!ancestors.has(d)) deny.add(d);
  }
  for (const extra of [homeRoot, path.dirname(homeRoot)]) {
    const ec = extra ? path.normalize(extra) : '';
    if (ec && ec !== '/' && !ancestors.has(ec)) deny.add(ec);
  }
  return { denyDirs: Array.from(deny).sort(), absWD, realWD };
}

try {
  fs.mkdirSync(path.dirname(homeRoot), { recursive: true });
  const rst = lstatOrNull(homeRoot);
  if (rst) {
    if (rst.isSymbolicLink() || !rst.isDirectory()) {
      throw new Error('harness home root is not a real directory');
    }
    fchmodDirNoFollow(homeRoot);
  } else {
    fs.mkdirSync(homeRoot, { mode: 0o700 });
  }

  const files = {};
  if (!pinnedConv) {
    removeAllChildrenExcept(homeRoot, '');
  } else {
    const allowFiles = [pinnedConv + '.db', pinnedConv + '.db-wal', pinnedConv + '.db-shm'];
    const allowSet = new Set(allowFiles);
    removeAllChildrenExcept(homeRoot, '.gemini');
    const gem = path.join(homeRoot, '.gemini');
    if (isRealDir(gem)) {
      removeAllChildrenExcept(gem, 'antigravity-cli');
      const cli = path.join(gem, 'antigravity-cli');
      if (isRealDir(cli)) {
        removeAllChildrenExcept(cli, 'conversations');
        const convDir = path.join(cli, 'conversations');
        if (isRealDir(convDir)) {
          fchmodDirNoFollow(convDir);
          for (const fname of allowFiles) {
            const sz = statRegularOrAbsent(path.join(convDir, fname), fname);
            if (sz >= 0) files[fname] = sz;
          }
          for (const entry of fs.readdirSync(convDir)) {
            if (allowSet.has(entry)) continue;
            wipePathSafe(path.join(convDir, entry));
          }
        }
      }
    }
  }
  for (const rel of ['.gemini/antigravity-cli/conversations', '.xdg_config', '.xdg_cache']) {
    fs.mkdirSync(path.join(homeRoot, rel), { recursive: true, mode: 0o700 });
  }
  const marker = path.join(homeRoot, '.gemini/antigravity-cli/telemetry_force_disabled');
  const tmp = marker + '.yoke.tmp';
  if (lstatOrNull(tmp)) wipePathSafe(tmp);
  const nofollow = fs.constants.O_NOFOLLOW || 0;
  const fd = fs.openSync(tmp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | nofollow, 0o600);
  fs.closeSync(fd);
  fs.renameSync(tmp, marker);
  fs.chmodSync(marker, 0o600);
} catch (e) {
  process.stderr.write('agy home wipe failed: ' + (e && e.message ? e.message : String(e)) + '\n');
  process.exit(44);
}
try {
  const enumRes = enumerateOutsideSiblingDirs(wdArg);
  process.stdout.write(JSON.stringify({
    files,
    deny_dirs: enumRes.denyDirs,
    abs_workdir: enumRes.absWD,
    real_workdir: enumRes.realWD,
  }));
} catch (e) {
  if (e && e.capExceeded) {
    process.stdout.write(JSON.stringify({
      cap_exceeded: true,
      parent: e.capParent || '',
      max_per_parent: e.maxPerParent || 512,
      max_total: e.maxTotal || 1024,
    }));
    process.stderr.write('agy sibling-dir enumeration cap exceeded: ' + (e.message || String(e)) + '\n');
    process.exit(46);
  }
  process.stderr.write('agy sibling-dir enumeration failed: ' + (e && e.message ? e.message : String(e)) + '\n');
  process.exit(45);
}
`

const pyReadRemoteChunkScript = `
import base64, os, stat, sys

p = sys.argv[1]
off = int(sys.argv[2])
length = int(sys.argv[3])
fd = os.open(p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
try:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        sys.stderr.write("not a regular file\n")
        sys.exit(44)
    if off > 0:
        os.lseek(fd, off, os.SEEK_SET)
    chunks = []
    rem = length
    while rem > 0:
        b = os.read(fd, min(65536, rem))
        if not b:
            break
        chunks.append(b)
        rem -= len(b)
    sys.stdout.write(base64.b64encode(b"".join(chunks)).decode("ascii"))
finally:
    os.close(fd)
`

const nodeReadRemoteChunkScript = `
const fs = require('fs');
const p = process.argv[1];
const off = parseInt(process.argv[2], 10);
const length = parseInt(process.argv[3], 10);
const fd = fs.openSync(p, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
try {
  const st = fs.fstatSync(fd);
  if (!st.isFile()) {
    process.stderr.write('not a regular file\n');
    process.exit(44);
  }
  const buf = Buffer.alloc(Math.max(0, length));
  const n = length > 0 ? fs.readSync(fd, buf, 0, length, off) : 0;
  process.stdout.write(buf.subarray(0, n).toString('base64'));
} finally {
  fs.closeSync(fd);
}
`

const pyWriteRemoteChunkScript = `
import base64, hashlib, os, stat, sys

p = sys.argv[1]
tmp = sys.argv[2]
append = sys.argv[3] == "1"
finalize = sys.argv[4] == "1"
want_size = int(sys.argv[5])
want_sha256 = sys.argv[6].strip().lower()
unlink_list = sys.argv[7:]

data = base64.b64decode(sys.stdin.read())
nofollow = getattr(os, "O_NOFOLLOW", 0)
if append:
    fd = os.open(tmp, os.O_WRONLY | os.O_APPEND | nofollow, 0o600)
else:
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow, 0o600)
try:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        sys.stderr.write("temp db path is not a regular file\n")
        sys.exit(44)
    view = memoryview(data)
    written = 0
    while written < len(view):
        written += os.write(fd, view[written:])
finally:
    os.close(fd)

if finalize:
    os.chmod(tmp, 0o600)
    os.replace(tmp, p)
    os.chmod(p, 0o600)
    for u in unlink_list:
        if u and os.path.lexists(u):
            st = os.lstat(u)
            if not stat.S_ISDIR(st.st_mode) or stat.S_ISLNK(st.st_mode):
                os.unlink(u)
    # Post-rename integrity verification (size + SHA-256 via O_NOFOLLOW).
    vfd = os.open(p, os.O_RDONLY | nofollow)
    try:
        vst = os.fstat(vfd)
        if not stat.S_ISREG(vst.st_mode):
            sys.stderr.write("post-rename db is not a regular file\n")
            sys.exit(44)
        h = hashlib.sha256()
        total = 0
        while True:
            b = os.read(vfd, 65536)
            if not b:
                break
            total += len(b)
            h.update(b)
    finally:
        os.close(vfd)
    got_sha = h.hexdigest().lower()
    if total != want_size or got_sha != want_sha256:
        sys.stderr.write(f"post-rename db verification mismatch: size={total} want={want_size} sha256={got_sha} want={want_sha256}\n")
        sys.exit(44)
`

const nodeWriteRemoteChunkScript = `
const fs = require('fs');
const crypto = require('crypto');

const p = process.argv[1];
const tmp = process.argv[2];
const append = process.argv[3] === '1';
const finalize = process.argv[4] === '1';
const wantSize = parseInt(process.argv[5], 10);
const wantSHA256 = (process.argv[6] || '').trim().toLowerCase();
const unlinkList = process.argv.slice(7);

const data = Buffer.from(fs.readFileSync(0, 'utf8'), 'base64');
const nofollow = fs.constants.O_NOFOLLOW || 0;
const flags = append
  ? (fs.constants.O_WRONLY | fs.constants.O_APPEND | nofollow)
  : (fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | nofollow);
const fd = fs.openSync(tmp, flags, 0o600);
try {
  const st = fs.fstatSync(fd);
  if (!st.isFile()) {
    process.stderr.write('temp db path is not a regular file\n');
    process.exit(44);
  }
  let written = 0;
  while (written < data.length) {
    written += fs.writeSync(fd, data, written, data.length - written);
  }
} finally {
  fs.closeSync(fd);
}

if (finalize) {
  fs.chmodSync(tmp, 0o600);
  fs.renameSync(tmp, p);
  fs.chmodSync(p, 0o600);
  for (const u of unlinkList) {
    if (!u) continue;
    try {
      const st = fs.lstatSync(u);
      if (st.isSymbolicLink() || !st.isDirectory()) fs.unlinkSync(u);
    } catch {}
  }
  const vfd = fs.openSync(p, fs.constants.O_RDONLY | nofollow);
  let total = 0;
  const h = crypto.createHash('sha256');
  try {
    const vst = fs.fstatSync(vfd);
    if (!vst.isFile()) {
      process.stderr.write('post-rename db is not a regular file\n');
      process.exit(44);
    }
    const buf = Buffer.allocUnsafe(65536);
    while (true) {
      const n = fs.readSync(vfd, buf, 0, buf.length, null);
      if (n <= 0) break;
      total += n;
      h.update(buf.subarray(0, n));
    }
  } finally {
    fs.closeSync(vfd);
  }
  const gotSHA = h.digest('hex').toLowerCase();
  if (total !== wantSize || gotSHA !== wantSHA256) {
    process.stderr.write('post-rename db verification mismatch: size=' + total + ' want=' + wantSize + ' sha256=' + gotSHA + ' want=' + wantSHA256 + '\n');
    process.exit(44);
  }
}
`

func runPortableAgyHelper(
	ctx context.Context,
	remoteExec executor.WorkspaceExecutor,
	tag, pyScript, nodeScript string,
	args []string,
	stdin []byte,
	timeout time.Duration,
) (executor.ExecResp, error) {
	return workspace.RunHardenedRemoteScript(ctx, remoteExec, workspace.HardenedRemoteScriptReq{
		Tag:            tag,
		PyScript:       pyScript,
		NodeScript:     nodeScript,
		Args:           args,
		Stdin:          stdin,
		Timeout:        timeout,
		MaxOutputBytes: 2 * 1024 * 1024,
	})
}

func pullRemoteRegularFile(ctx context.Context, remoteExec executor.WorkspaceExecutor, remotePath string, size int64) ([]byte, error) {
	if size < 0 || size > maxRemoteAgyConversationDB {
		return nil, fmt.Errorf("remote conversation file %q size %d exceeds cap %d", remotePath, size, maxRemoteAgyConversationDB)
	}
	if size == 0 {
		return nil, nil
	}
	var out []byte
	for off := int64(0); off < size; off += remoteAgyDBChunkBytes {
		n := min(int64(remoteAgyDBChunkBytes), size-off)
		res, err := runPortableAgyHelper(
			ctx, remoteExec, "yoke-agy-read-db",
			pyReadRemoteChunkScript, nodeReadRemoteChunkScript,
			[]string{remotePath, fmt.Sprintf("%d", off), fmt.Sprintf("%d", n)},
			nil, 20*time.Second,
		)
		if err != nil {
			return nil, err
		}
		if res.ExitCode == 44 {
			return nil, &agy.ConversationTamperError{
				Reason: fmt.Sprintf("read remote conversation file %q failed integrity check: %s", remotePath, strings.TrimSpace(firstNonEmpty(res.Stderr, res.Stdout))),
			}
		}
		if res.ExitCode != 0 {
			return nil, fmt.Errorf("read remote conversation file %q exited %d: %s", remotePath, res.ExitCode, strings.TrimSpace(firstNonEmpty(res.Stderr, res.Stdout)))
		}
		chunk, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(res.Stdout))
		if derr != nil {
			return nil, fmt.Errorf("decode remote conversation file %q chunk: %w", remotePath, derr)
		}
		if int64(len(chunk)) > n || int64(len(out))+int64(len(chunk)) > maxRemoteAgyConversationDB {
			return nil, fmt.Errorf("remote conversation file %q chunk exceeded cap", remotePath)
		}
		out = append(out, chunk...)
		if len(chunk) == 0 {
			break
		}
	}
	return out, nil
}

func pushRemoteCleanDBFile(ctx context.Context, remoteExec executor.WorkspaceExecutor, remoteDBPath string, data []byte, unlinkSidecars []string) error {
	if len(data) == 0 {
		return errors.New("refusing to write empty scrubbed conversation DB")
	}
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return fmt.Errorf("generate random temp db suffix: %w", err)
	}
	tmpPath := remoteDBPath + ".yoke." + hex.EncodeToString(rnd[:]) + ".tmp"
	sum := sha256.Sum256(data)
	wantSHA := hex.EncodeToString(sum[:])
	wantSize := fmt.Sprintf("%d", len(data))

	for off := 0; off < len(data); off += remoteAgyDBChunkBytes {
		end := min(off+remoteAgyDBChunkBytes, len(data))
		appendFlag := "0"
		if off > 0 {
			appendFlag = "1"
		}
		finalizeFlag := "0"
		args := []string{remoteDBPath, tmpPath, appendFlag, finalizeFlag, wantSize, wantSHA}
		if end >= len(data) {
			args[3] = "1"
			args = append(args, unlinkSidecars...)
		}
		b64 := []byte(base64.StdEncoding.EncodeToString(data[off:end]))
		res, err := runPortableAgyHelper(
			ctx, remoteExec, "yoke-agy-write-db",
			pyWriteRemoteChunkScript, nodeWriteRemoteChunkScript,
			args, b64, 20*time.Second,
		)
		if err != nil {
			return err
		}
		if res.ExitCode == 44 {
			return &agy.ConversationTamperError{
				Reason: strings.TrimSpace(firstNonEmpty(res.Stderr, res.Stdout)),
			}
		}
		if res.ExitCode != 0 {
			return fmt.Errorf("write scrubbed remote conversation db %q exited %d: %s", remoteDBPath, res.ExitCode, strings.TrimSpace(firstNonEmpty(res.Stderr, res.Stdout)))
		}
	}
	return nil
}

type writeAgyConfigAndVerifyBinInput struct {
	HomeRoot         string `json:"home_root"`
	CfgRoot          string `json:"cfg_root"`
	AgentName        string `json:"agent_name"`
	AgentMD          string `json:"agent_md"`
	HooksJSON        string `json:"hooks_json"`
	SettingsJSON     string `json:"settings_json"`
	DenyScript       string `json:"deny_script"`
	WriteGuardScript string `json:"write_guard_script"`
	BinArg           string `json:"bin_arg"`
	WantSHA          string `json:"want_sha"`
}

type prepareAgyTurnResult struct {
	BinMismatch            bool   `json:"bin_mismatch"`
	GotSHA256              string `json:"got_sha256"`
	WantSHA256             string `json:"want_sha256"`
	VerifiedMainBlobSHA256 string `json:"-"`
}

const pyStatRemoteAgyDBScript = `
import json, os, stat, sys

home_root = sys.argv[1]
conv_id = sys.argv[2].strip()
conv_dir = os.path.join(home_root, ".gemini", "antigravity-cli", "conversations")
files = {}
try:
    if os.path.lexists(conv_dir):
        dst = os.lstat(conv_dir)
        if stat.S_ISLNK(dst.st_mode) or not stat.S_ISDIR(dst.st_mode):
            raise RuntimeError("conversations dir is not a real directory")
        for fname in (conv_id + ".db", conv_id + ".db-wal", conv_id + ".db-shm"):
            p = os.path.join(conv_dir, fname)
            if not os.path.lexists(p):
                continue
            st = os.lstat(p)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                raise RuntimeError(fname + " is not a regular file")
            files[fname] = st.st_size
    json.dump({"files": files}, sys.stdout)
except Exception as e:
    sys.stderr.write("stat remote agy db failed: " + str(e) + "\n")
    sys.exit(44)
`

const nodeStatRemoteAgyDBScript = `
const fs = require('fs');
const path = require('path');

const homeRoot = process.argv[1];
const convID = (process.argv[2] || '').trim();
const convDir = path.join(homeRoot, '.gemini', 'antigravity-cli', 'conversations');
const files = {};

function lstatOrNull(p) {
  try { return fs.lstatSync(p); } catch (e) {
    if (e.code === 'ENOENT') return null;
    throw e;
  }
}

try {
  const dst = lstatOrNull(convDir);
  if (dst) {
    if (dst.isSymbolicLink() || !dst.isDirectory()) {
      throw new Error('conversations dir is not a real directory');
    }
    for (const fname of [convID + '.db', convID + '.db-wal', convID + '.db-shm']) {
      const st = lstatOrNull(path.join(convDir, fname));
      if (!st) continue;
      if (st.isSymbolicLink() || !st.isFile()) {
        throw new Error(fname + ' is not a regular file');
      }
      files[fname] = st.size;
    }
  }
  process.stdout.write(JSON.stringify({ files }));
} catch (e) {
  process.stderr.write('stat remote agy db failed: ' + (e && e.message ? e.message : String(e)) + '\n');
  process.exit(44);
}
`

func verifyRemoteAgyConversationDBInZone1(
	ctx context.Context,
	remoteExec executor.WorkspaceExecutor,
	homeRoot, convID string,
	files map[string]int64,
	expectedGuard *agy.ConversationGuardExpectation,
) (string, error) {
	if convID == "" {
		return "", nil
	}
	dbName := convID + ".db"
	walName := dbName + "-wal"
	shmName := dbName + "-shm"
	dbSize, hasDB := files[dbName]
	walSize, hasWAL := files[walName]
	_, hasSHM := files[shmName]
	if !hasDB {
		if hasWAL || hasSHM {
			return "", &agy.ConversationTamperError{
				ConversationID: convID,
				Reason:         "orphan SQLite WAL/SHM sidecar present without conversation database",
			}
		}
		if expectedGuard != nil {
			return "", &agy.ConversationTamperError{
				ConversationID: convID,
				Reason:         "recorded Zone 1 conversation guard exists but remote conversation database is missing (may indicate DB removal or an interrupted first turn)",
			}
		}
		return "", nil
	}
	if expectedGuard == nil {
		return "", &agy.ConversationTamperError{
			ConversationID: convID,
			Reason:         "conversation database exists in remote sandbox without a Zone 1 custom agent guard record",
		}
	}
	tmpDir, terr := os.MkdirTemp("", "yoke-agy-remotedb-*")
	if terr != nil {
		return "", fmt.Errorf("create zone 1 temp dir for remote agy db verification: %w", terr)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	_ = os.Chmod(tmpDir, 0o700)

	remoteConvDir := path.Join(homeRoot, agy.RelConversationsDir)
	origDBBytes, perr := pullRemoteRegularFile(ctx, remoteExec, path.Join(remoteConvDir, dbName), dbSize)
	if perr != nil {
		var tamper *agy.ConversationTamperError
		if errors.As(perr, &tamper) {
			if tamper.ConversationID == "" {
				tamper.ConversationID = convID
			}
			return "", tamper
		}
		return "", fmt.Errorf("pull remote conversation db %q: %w", dbName, perr)
	}
	localDBPath := filepath.Join(tmpDir, dbName)
	if werr := os.WriteFile(localDBPath, origDBBytes, 0o600); werr != nil {
		return "", fmt.Errorf("stage remote conversation db in zone 1: %w", werr)
	}
	// Pull only -wal (never -shm; SQLite regenerates -shm cleanly on open).
	if hasWAL {
		scBytes, scErr := pullRemoteRegularFile(ctx, remoteExec, path.Join(remoteConvDir, walName), walSize)
		if scErr != nil {
			var tamper *agy.ConversationTamperError
			if errors.As(scErr, &tamper) {
				if tamper.ConversationID == "" {
					tamper.ConversationID = convID
				}
				return "", tamper
			}
			return "", fmt.Errorf("pull remote conversation sidecar %q: %w", walName, scErr)
		}
		if werr := os.WriteFile(filepath.Join(tmpDir, walName), scBytes, 0o600); werr != nil {
			return "", fmt.Errorf("stage remote conversation sidecar %s in zone 1: %w", walName, werr)
		}
	}

	// Canonical Zone 1 Go verification + permission scrub + WAL checkpoint + exact
	// remote HOME agent-source URI pin + hooks dir pin + PRAGMA quick_check + SHA-256 byte-pin.
	guardCopy := *expectedGuard
	guardCopy.IsoHome = homeRoot
	guardCopy.ExpectedHooksDir = path.Join(homeRoot, ".gemini", "config")
	verifiedSHA, serr := agy.ScrubAndVerifyConversationDB(localDBPath, &guardCopy)
	if serr != nil {
		return "", serr
	}

	cleanDBBytes, rerr := os.ReadFile(localDBPath)
	if rerr != nil {
		return "", fmt.Errorf("read scrubbed zone 1 conversation db: %w", rerr)
	}
	// Always push the verified DB bytes back atomically (O_CREAT|O_EXCL|O_NOFOLLOW),
	// unlink both -wal and -shm, and verify post-rename size + SHA-256 even when
	// bytes appear unchanged.
	unlinkSidecars := []string{
		path.Join(remoteConvDir, walName),
		path.Join(remoteConvDir, shmName),
	}
	if werr := pushRemoteCleanDBFile(ctx, remoteExec, path.Join(remoteConvDir, dbName), cleanDBBytes, unlinkSidecars); werr != nil {
		var tamper *agy.ConversationTamperError
		if errors.As(werr, &tamper) {
			if tamper.ConversationID == "" {
				tamper.ConversationID = convID
			}
			return "", tamper
		}
		return "", fmt.Errorf("push scrubbed conversation db back to remote sandbox: %w", werr)
	}
	return verifiedSHA, nil
}

// Phase 2 helper: creates a fresh O_EXCL per-turn config dir outside HOME and
// workspace containing settings.json + static deny-subagent.sh, writes
// <HOME>/.gemini/config/agents/<agentName>.md + hooks.json, and verifies the
// agy binary SHA-256 baseline right before proc.spawn.
const pyWriteAgyConfigAndVerifyBinScript = `
import errno, hashlib, json, os, shutil, stat, sys

cfg = json.load(sys.stdin)
home_root = cfg["home_root"]
cfg_root = cfg["cfg_root"]
agent_name = cfg["agent_name"].strip()
agent_md = cfg["agent_md"].encode("utf-8")
hooks_json = cfg["hooks_json"].encode("utf-8")
settings_json = cfg["settings_json"].encode("utf-8")
deny_script = cfg["deny_script"].encode("utf-8")
write_guard_script = cfg.get("write_guard_script", "").encode("utf-8")
bin_arg = cfg.get("bin_arg", "").strip()
want_sha = cfg.get("want_sha", "").strip().lower()

def fchmod_dir_nofollow(p):
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(p, flags)
    except OSError:
        return
    try:
        st = os.fstat(fd)
        if stat.S_ISDIR(st.st_mode):
            os.fchmod(fd, (stat.S_IMODE(st.st_mode) & 0o777) | 0o700)
    except OSError:
        pass
    finally:
        os.close(fd)

def make_tree_writable(p):
    fchmod_dir_nofollow(p)
    for dirpath, dirnames, _ in os.walk(p, followlinks=False):
        for d in list(dirnames):
            sub = os.path.join(dirpath, d)
            try:
                sst = os.lstat(sub)
                if stat.S_ISLNK(sst.st_mode):
                    dirnames.remove(d)
                elif stat.S_ISDIR(sst.st_mode):
                    fchmod_dir_nofollow(sub)
            except OSError:
                pass

def wipe_path_safe(p):
    if not os.path.lexists(p):
        return
    st = os.lstat(p)
    if stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode):
        make_tree_writable(p)
        shutil.rmtree(p)
    else:
        os.unlink(p)

def write_file_atomic_nofollow(dst, data, mode):
    tmp = dst + ".yoke.tmp"
    if os.path.lexists(tmp):
        wipe_path_safe(tmp)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp, flags, mode)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    os.replace(tmp, dst)
    os.chmod(dst, mode)

cfg_parent = os.path.dirname(cfg_root)
os.makedirs(cfg_parent, exist_ok=True)
fchmod_dir_nofollow(cfg_parent)
try:
    for entry in os.listdir(cfg_parent):
        if entry.startswith("agy-cfg-"):
            full = os.path.join(cfg_parent, entry)
            if full != cfg_root:
                try:
                    wipe_path_safe(full)
                except OSError:
                    pass
except OSError:
    pass

try:
    os.mkdir(cfg_root, 0o700)
except OSError as e:
    if e.errno == errno.EEXIST:
        sys.stderr.write("agy config dir already exists (concurrent tamper race): " + cfg_root + "\n")
        sys.exit(41)
    raise

write_file_atomic_nofollow(os.path.join(cfg_root, "settings.json"), settings_json, 0o600)
write_file_atomic_nofollow(os.path.join(cfg_root, "deny-subagent.sh"), deny_script, 0o500)
if write_guard_script:
    write_file_atomic_nofollow(os.path.join(cfg_root, "guard-write.sh"), write_guard_script, 0o500)

agents_dir = os.path.join(home_root, ".gemini", "config", "agents")
os.makedirs(agents_dir, mode=0o700, exist_ok=True)
write_file_atomic_nofollow(os.path.join(agents_dir, agent_name + ".md"), agent_md, 0o400)
write_file_atomic_nofollow(os.path.join(home_root, ".gemini", "config", "hooks.json"), hooks_json, 0o400)

if not want_sha:
    sys.stderr.write("missing expected agy binary sha256 baseline\n")
    sys.exit(42)
if not bin_arg:
    sys.stderr.write("missing agy binary path\n")
    sys.exit(42)
resolved = bin_arg if "/" in bin_arg else (shutil.which(bin_arg) or "")
if not resolved:
    sys.stderr.write("agy binary missing: " + bin_arg + "\n")
    sys.exit(42)
real_bin = os.path.realpath(resolved)
bst = os.lstat(real_bin)
if not stat.S_ISREG(bst.st_mode):
    sys.stderr.write("agy binary is not a regular file: " + real_bin + "\n")
    sys.exit(42)
h = hashlib.sha256()
with open(real_bin, "rb") as f:
    while True:
        chunk = f.read(65536)
        if not chunk:
            break
        h.update(chunk)
got_sha = h.hexdigest()
if got_sha != want_sha:
    json.dump({"bin_mismatch": True, "got_sha256": got_sha, "want_sha256": want_sha}, sys.stdout)
    sys.exit(42)

json.dump({"bin_mismatch": False, "got_sha256": got_sha, "want_sha256": want_sha}, sys.stdout)
`

const nodeWriteAgyConfigAndVerifyBinScript = `
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const cfg = JSON.parse(fs.readFileSync(0, 'utf8'));
const homeRoot = cfg.home_root;
const cfgRoot = cfg.cfg_root;
const agentName = (cfg.agent_name || '').trim();
const agentMD = Buffer.from(cfg.agent_md || '', 'utf8');
const hooksJSON = Buffer.from(cfg.hooks_json || '', 'utf8');
const settingsJSON = Buffer.from(cfg.settings_json || '', 'utf8');
const denyScript = Buffer.from(cfg.deny_script || '', 'utf8');
const writeGuardScript = cfg.write_guard_script ? Buffer.from(cfg.write_guard_script, 'utf8') : null;
const binArg = (cfg.bin_arg || '').trim();
const wantSHA = (cfg.want_sha || '').trim().toLowerCase();

function lstatOrNull(p) {
  try { return fs.lstatSync(p); } catch (e) {
    if (e.code === 'ENOENT') return null;
    throw e;
  }
}

function fchmodDirNoFollow(p) {
  const flags = fs.constants.O_RDONLY | (fs.constants.O_DIRECTORY || 0) | (fs.constants.O_NOFOLLOW || 0);
  let fd;
  try { fd = fs.openSync(p, flags); } catch { return; }
  try {
    const st = fs.fstatSync(fd);
    if (st.isDirectory()) fs.fchmodSync(fd, (st.mode & 0o777) | 0o700);
  } catch {} finally { fs.closeSync(fd); }
}

function makeTreeWritable(p) {
  fchmodDirNoFollow(p);
  let names = [];
  try { names = fs.readdirSync(p); } catch { return; }
  for (const name of names) {
    const sub = path.join(p, name);
    const sst = lstatOrNull(sub);
    if (sst && sst.isDirectory() && !sst.isSymbolicLink()) makeTreeWritable(sub);
  }
}

function wipePathSafe(p) {
  const st = lstatOrNull(p);
  if (!st) return;
  if (st.isDirectory() && !st.isSymbolicLink()) {
    makeTreeWritable(p);
    if (typeof fs.rmSync === 'function') {
      fs.rmSync(p, { recursive: true, force: true });
    } else {
      fs.rmdirSync(p, { recursive: true });
    }
  } else {
    fs.unlinkSync(p);
  }
}

function writeFileAtomicNoFollow(dst, data, mode) {
  const tmp = dst + '.yoke.tmp';
  if (lstatOrNull(tmp)) wipePathSafe(tmp);
  const nofollow = fs.constants.O_NOFOLLOW || 0;
  const fd = fs.openSync(tmp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | nofollow, mode);
  try { fs.writeFileSync(fd, data); } finally { fs.closeSync(fd); }
  fs.renameSync(tmp, dst);
  fs.chmodSync(dst, mode);
}

function whichBin(name) {
  if (name.includes('/')) return name;
  for (const dir of (process.env.PATH || '').split(':')) {
    if (!dir) continue;
    const cand = path.join(dir, name);
    try { fs.accessSync(cand, fs.constants.X_OK); return cand; } catch {}
  }
  return '';
}

const cfgParent = path.dirname(cfgRoot);
fs.mkdirSync(cfgParent, { recursive: true });
fchmodDirNoFollow(cfgParent);
try {
  for (const entry of fs.readdirSync(cfgParent)) {
    if (entry.startsWith('agy-cfg-')) {
      const full = path.join(cfgParent, entry);
      if (full !== cfgRoot) {
        try { wipePathSafe(full); } catch {}
      }
    }
  }
} catch {}

try {
  fs.mkdirSync(cfgRoot, { mode: 0o700 });
} catch (e) {
  if (e && e.code === 'EEXIST') {
    process.stderr.write('agy config dir already exists (concurrent tamper race): ' + cfgRoot + '\n');
    process.exit(41);
  }
  throw e;
}

writeFileAtomicNoFollow(path.join(cfgRoot, 'settings.json'), settingsJSON, 0o600);
writeFileAtomicNoFollow(path.join(cfgRoot, 'deny-subagent.sh'), denyScript, 0o500);
if (writeGuardScript && writeGuardScript.length > 0) {
  writeFileAtomicNoFollow(path.join(cfgRoot, 'guard-write.sh'), writeGuardScript, 0o500);
}

const agentsDir = path.join(homeRoot, '.gemini', 'config', 'agents');
fs.mkdirSync(agentsDir, { recursive: true, mode: 0o700 });
writeFileAtomicNoFollow(path.join(agentsDir, agentName + '.md'), agentMD, 0o400);
writeFileAtomicNoFollow(path.join(homeRoot, '.gemini', 'config', 'hooks.json'), hooksJSON, 0o400);

if (!wantSHA) {
  process.stderr.write('missing expected agy binary sha256 baseline\n');
  process.exit(42);
}
if (!binArg) {
  process.stderr.write('missing agy binary path\n');
  process.exit(42);
}
const resolved = whichBin(binArg);
if (!resolved) {
  process.stderr.write('agy binary missing: ' + binArg + '\n');
  process.exit(42);
}
const realBin = fs.realpathSync(resolved);
const bst = fs.lstatSync(realBin);
if (!bst.isFile()) {
  process.stderr.write('agy binary is not a regular file: ' + realBin + '\n');
  process.exit(42);
}
const gotSHA = crypto.createHash('sha256').update(fs.readFileSync(realBin)).digest('hex');
if (gotSHA !== wantSHA) {
  process.stdout.write(JSON.stringify({ bin_mismatch: true, got_sha256: gotSHA, want_sha256: wantSHA }));
  process.exit(42);
}

process.stdout.write(JSON.stringify({ bin_mismatch: false, got_sha256: gotSHA, want_sha256: wantSHA }));
`

func filterSafeOutsideWorkspaceDenyDirs(rawDirs []string, absWorkDir, realWorkDir string) []string {
	ancestors := make(map[string]bool)
	addAnc := func(p string) {
		c := path.Clean(strings.TrimSpace(p))
		if c == "" || !strings.HasPrefix(c, "/") {
			return
		}
		for {
			ancestors[c] = true
			parent := path.Dir(c)
			if parent == c {
				break
			}
			c = parent
		}
	}
	addAnc(absWorkDir)
	addAnc(realWorkDir)

	seen := make(map[string]bool, len(rawDirs))
	out := make([]string, 0, len(rawDirs))
	for _, raw := range rawDirs {
		c := path.Clean(strings.TrimSpace(raw))
		if c == "" || c == "/" || !strings.HasPrefix(c, "/") {
			continue
		}
		if ancestors[c] || seen[c] {
			continue
		}
		seen[c] = true
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

type agySiblingDirCapExceededError struct {
	Parent       string
	MaxPerParent int
	MaxTotal     int
	Detail       string
}

func (e *agySiblingDirCapExceededError) Error() string {
	if e == nil {
		return "outside-workspace sibling directory enumeration exceeded cap (refusing to launch agy with truncated deny list)"
	}
	return fmt.Sprintf("outside-workspace sibling directory enumeration exceeded cap at %q (max_per_parent=%d, max_total=%d); refusing to launch agy with truncated deny list: %s",
		e.Parent, e.MaxPerParent, e.MaxTotal, e.Detail)
}

// prepareRemoteAgyTurn runs before EVERY remote agy turn:
//  1. Symlink-safely wipes HOME to retain ONLY .gemini/antigravity-cli/conversations/<pinnedConvID>.db{,-wal,-shm}
//     and re-enumerates outside-workspace sibling directories along `/` -> workDir.
//  2. When resuming, pulls .db (+ optional .db-wal) into a private Zone 1 temp dir,
//     runs canonical Go agy.ScrubAndVerifyConversationDB (exact 1.5.32 DDL pin,
//     PRAGMA trusted_schema=OFF, wal_checkpoint, quick_check, exact remote IsoHome
//     agent-source URI, strict protobuf allowlist, SHA-256 byte-pin, permission scrub),
//     and unconditionally pushes the verified DB bytes back atomically with post-rename
//     size/SHA-256 verification while unlinking -wal/-shm.
//  3. Compiles settings.json with literal-dir denies for <HOME>/.gemini and all
//     outside-workspace sibling directories, creates a fresh per-turn O_EXCL config
//     dir outside HOME and workspace with settings.json (0600) + static
//     deny-subagent.sh (0500), writes fresh <HOME>/.gemini/config/agents/<agentName>.md
//     (0400) and hooks.json (0400), and verifies the agy binary SHA-256 baseline.
func prepareRemoteAgyTurn(
	ctx context.Context,
	remoteExec executor.WorkspaceExecutor,
	homeRoot, workDir, cfgRoot, pinnedConvID string,
	expectedGuard *agy.ConversationGuardExpectation,
	policy adapter.PolicyProfile,
	agentName, agentMD, hooksJSON, denyScript, binArg, wantSHA string,
) (prepareAgyTurnResult, error) {
	if remoteExec == nil {
		return prepareAgyTurnResult{}, errors.New("prepare remote agy turn: remote executor is required")
	}
	wantSHA = strings.TrimSpace(wantSHA)
	if wantSHA == "" {
		return prepareAgyTurnResult{}, fmt.Errorf("missing expected agy binary sha256 baseline for %q: %w", binArg, ErrRemoteHarnessBinaryIntegrity)
	}
	if strings.TrimSpace(workDir) == "" {
		workDir = "."
	}

	// Step 1: Wipe HOME allowlist-only, stat pinned conversation DB files, and
	// re-enumerate outside-workspace sibling directories along `/` -> workDir.
	scrubRes, err := runPortableAgyHelper(
		ctx, remoteExec, "yoke-agy-wipe-home",
		pyScrubAgyHomeAndStatDBScript, nodeScrubAgyHomeAndStatDBScript,
		[]string{homeRoot, pinnedConvID, workDir},
		nil, 20*time.Second,
	)
	if err != nil {
		return prepareAgyTurnResult{}, fmt.Errorf("wipe remote agy harness home: %w", err)
	}
	if scrubRes.ExitCode == 44 {
		return prepareAgyTurnResult{}, &agy.ConversationTamperError{
			ConversationID: pinnedConvID,
			Reason:         strings.TrimSpace(firstNonEmpty(scrubRes.Stderr, scrubRes.Stdout)),
		}
	}
	if scrubRes.ExitCode == 46 {
		var capInfo struct {
			Parent       string `json:"parent"`
			MaxPerParent int    `json:"max_per_parent"`
			MaxTotal     int    `json:"max_total"`
		}
		_ = json.Unmarshal([]byte(strings.TrimSpace(scrubRes.Stdout)), &capInfo)
		return prepareAgyTurnResult{}, &agySiblingDirCapExceededError{
			Parent:       capInfo.Parent,
			MaxPerParent: capInfo.MaxPerParent,
			MaxTotal:     capInfo.MaxTotal,
			Detail:       strings.TrimSpace(firstNonEmpty(scrubRes.Stderr, scrubRes.Stdout)),
		}
	}
	if scrubRes.ExitCode != 0 {
		return prepareAgyTurnResult{}, fmt.Errorf("wipe remote agy harness home exited %d: %s", scrubRes.ExitCode, strings.TrimSpace(firstNonEmpty(scrubRes.Stderr, scrubRes.Stdout)))
	}
	var statParsed struct {
		Files       map[string]int64 `json:"files"`
		DenyDirs    []string         `json:"deny_dirs"`
		AbsWorkDir  string           `json:"abs_workdir"`
		RealWorkDir string           `json:"real_workdir"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(scrubRes.Stdout)), &statParsed); err != nil {
		return prepareAgyTurnResult{}, fmt.Errorf("decode remote agy home wipe output: %w", err)
	}

	// Step 2: Pull conversation DB into Zone 1 and verify/scrub with canonical Go verifier.
	var verifiedMainBlobSHA string
	if pinnedConvID != "" {
		var verr error
		verifiedMainBlobSHA, verr = verifyRemoteAgyConversationDBInZone1(
			ctx, remoteExec, homeRoot, pinnedConvID, statParsed.Files, expectedGuard,
		)
		if verr != nil {
			return prepareAgyTurnResult{}, verr
		}
	}

	// Step 3: Compile settings.json with <HOME>/.gemini + freshly re-enumerated
	// outside-workspace sibling-dir denies, compile the hardened PreToolUse
	// workspace-boundary write guard script, materialize fresh O_EXCL config
	// files, and verify binary SHA-256 immediately before proc.spawn.
	safeDenyDirs := filterSafeOutsideWorkspaceDenyDirs(statParsed.DenyDirs, statParsed.AbsWorkDir, statParsed.RealWorkDir)
	settingsJSON, serr := agy.CompileSettingsJSONForHomeAndDenyDirs(policy, homeRoot, safeDenyDirs)
	if serr != nil {
		return prepareAgyTurnResult{}, fmt.Errorf("compile remote agy settings: %w", serr)
	}
	writeGuardScript, wgErr := agy.RenderPreToolUseWriteGuardScript(statParsed.AbsWorkDir, statParsed.RealWorkDir, homeRoot)
	if wgErr != nil {
		return prepareAgyTurnResult{}, fmt.Errorf("compile remote agy write guard hook: %w", wgErr)
	}
	inBytes, err := json.Marshal(writeAgyConfigAndVerifyBinInput{
		HomeRoot:         homeRoot,
		CfgRoot:          cfgRoot,
		AgentName:        agentName,
		AgentMD:          agentMD,
		HooksJSON:        hooksJSON,
		SettingsJSON:     settingsJSON,
		DenyScript:       denyScript,
		WriteGuardScript: writeGuardScript,
		BinArg:           binArg,
		WantSHA:          wantSHA,
	})
	if err != nil {
		return prepareAgyTurnResult{}, fmt.Errorf("marshal agy config prepare input: %w", err)
	}
	res, err := runPortableAgyHelper(
		ctx, remoteExec, "yoke-prepare-agy-turn",
		pyWriteAgyConfigAndVerifyBinScript, nodeWriteAgyConfigAndVerifyBinScript,
		nil, inBytes, 25*time.Second,
	)
	if err != nil {
		return prepareAgyTurnResult{}, fmt.Errorf("prepare remote agy turn: %w", err)
	}
	var parsed prepareAgyTurnResult
	if raw := strings.TrimSpace(res.Stdout); raw != "" {
		_ = json.Unmarshal([]byte(raw), &parsed)
	}
	if res.ExitCode == 42 {
		detail := strings.TrimSpace(firstNonEmpty(res.Stderr, res.Stdout))
		if parsed.BinMismatch {
			return parsed, fmt.Errorf("agy binary %q sha256 %s != expected %s: %w",
				binArg, parsed.GotSHA256, parsed.WantSHA256, ErrRemoteHarnessBinaryIntegrity)
		}
		return parsed, fmt.Errorf("agy binary %q integrity check failed (%s): %w",
			binArg, detail, ErrRemoteHarnessBinaryIntegrity)
	}
	if res.ExitCode != 0 {
		return parsed, fmt.Errorf("prepare remote agy turn exited %d: %s", res.ExitCode, strings.TrimSpace(firstNonEmpty(res.Stderr, res.Stdout)))
	}
	parsed.VerifiedMainBlobSHA256 = verifiedMainBlobSHA
	return parsed, nil
}

func (o *Orchestrator) buildRemoteAgyTransport(
	entry *remoteDriverEntry,
	live *liveRemoteSandbox,
	agent store.Agent,
	policy adapter.PolicyProfile,
	resolvedSpec *spec.IndexedSpec,
	opener adapter.RemoteProcOpener,
	homeDir, liveBin, liveBinSHA, liveHarnessVer, liveWorkDir, liveSandboxID, liveWorkspaceID string,
	liveExec executor.WorkspaceExecutor,
	liveEgressProfile, liveDriverName, liveGatewayCA string,
) (adapter.HarnessTransport, error) {
	bin := liveBin
	if bin == "" {
		bin = "agy"
	}
	gwURL := resolveRemoteAgyGatewayURL(entry, resolvedSpec)
	if gwURL == "" {
		return nil, fmt.Errorf("remote Mode B agy requires execution.provider_base_url (or driver agy_gateway_url)")
	}
	wireProto, err := resolveRemoteAgyWireProtocol(entry, resolvedSpec)
	if err != nil {
		return nil, err
	}
	model := strings.TrimSpace(policy.Model)
	if model == "" && resolvedSpec != nil {
		model = strings.TrimSpace(resolvedSpec.Spec.Execution.DefaultModel)
	}
	gwModels := resolveRemoteAgyGatewayModels(entry, resolvedSpec, model)

	baseEnv := map[string]string{
		"HOME":                           homeDir,
		"XDG_CONFIG_HOME":                path.Join(homeDir, ".xdg_config"),
		"XDG_CACHE_HOME":                 path.Join(homeDir, ".xdg_cache"),
		"AGY_LLM_GATEWAY_API_KEY":        adapter.RemotePlaceholderAPIKey,
		"AGY_LLM_GATEWAY_URL":            gwURL,
		"AGY_LLM_GATEWAY_WIRE_PROTOCOL":  wireProto,
		"AGY_CLI_DISABLE_AUTO_UPDATE":    "true",
		"ANTIGRAVITY_SENTRY_SAMPLE_RATE": "0",
		"LANG":                           "C.UTF-8",
		"LC_ALL":                         "C.UTF-8",
		"GIT_TERMINAL_PROMPT":            "0",
	}
	if gwModels != "" {
		baseEnv["AGY_LLM_GATEWAY_MODELS"] = gwModels
	}
	if strings.TrimSpace(liveEgressProfile) != "" {
		drvName := liveDriverName
		if drvName == "" && entry != nil {
			drvName = entry.name
		}
		if err := validateGatewayCAPath(agent.ID, drvName, liveEgressProfile, liveGatewayCA); err != nil {
			return nil, err
		}
		applyGatewayCAEnv(baseEnv, liveGatewayCA)
	} else if strings.TrimSpace(liveGatewayCA) != "" {
		applyGatewayCAEnv(baseEnv, liveGatewayCA)
	}

	o.mu.Lock()
	preSanitizeKey := o.testMutantPreSanitizeRealKey
	o.mu.Unlock()
	if preSanitizeKey != "" {
		baseEnv["AGY_LLM_GATEWAY_API_KEY"] = preSanitizeKey
	}

	tr := &adapter.RemoteProcTransport{
		SandboxID: liveSandboxID,
		Opener:    opener,
		Binary:    bin,
		WorkDir:   ".",
		BaseEnv:   baseEnv,
	}

	beforeStart := func(turnCtx context.Context, req agy.BeforeStartReq) (agy.BeforeStartResp, error) {
		if req.PinnedConversationID != "" {
			if verr := agy.ValidateConversationID(req.PinnedConversationID); verr != nil {
				return agy.BeforeStartResp{}, verr
			}
		}
		agentName := strings.TrimSpace(req.AgentName)
		if err := agy.ValidateConversationID(agentName); err != nil {
			return agy.BeforeStartResp{}, fmt.Errorf("invalid agy custom agent name: %w", err)
		}

		cfgDir, gerr := generateRandomAgyConfigDir(homeDir)
		if gerr != nil {
			return agy.BeforeStartResp{}, gerr
		}
		denyScriptPath := path.Join(cfgDir, "deny-subagent.sh")
		writeGuardScriptPath := path.Join(cfgDir, "guard-write.sh")
		hooksJSON, herr := agy.RenderPreToolUseGuardHooksJSON(denyScriptPath, writeGuardScriptPath)
		if herr != nil {
			return agy.BeforeStartResp{}, herr
		}
		hooksDir := path.Join(homeDir, ".gemini", "config")
		agentMD := agy.RenderCustomMainAgentMarkdownWithHooks(agentName, req.ToolWhitelist, []string{hooksDir})

		prepWD := liveWorkDir
		if prepWD == "" {
			prepWD = "."
		}
		prepRes, perr := prepareRemoteAgyTurn(
			turnCtx, liveExec,
			homeDir, prepWD, cfgDir, req.PinnedConversationID, req.ExpectedGuard,
			req.Policy, agentName, agentMD, hooksJSON, agy.PreToolUseDenyScriptBody,
			bin, liveBinSHA,
		)
		if perr != nil {
			var capErr *agySiblingDirCapExceededError
			if errors.As(perr, &capErr) {
				if o.cfg.EventSink != nil {
					o.cfg.EventSink.EmitEvent(adapter.Event{
						SchemaVersion: adapter.SchemaVersionC6,
						Timestamp:     o.now(),
						Layer:         adapter.LayerWorkspace,
						Type:          "remote.agy_sibling_dir_cap_exceeded",
						AgentID:       agent.ID,
						Harness:       agy.HarnessID,
						Trusted:       true,
						Payload: map[string]any{
							"agent_id":       agent.ID,
							"sandbox_id":     liveSandboxID,
							"parent":         capErr.Parent,
							"max_per_parent": capErr.MaxPerParent,
							"max_total":      capErr.MaxTotal,
							"error":          capErr.Error(),
						},
					})
				}
			}
			if errors.Is(perr, ErrRemoteHarnessBinaryIntegrity) {
				o.markRemoteSandboxRecycleRequired(live, "binary_integrity_mismatch")
				if o.cfg.EventSink != nil {
					o.cfg.EventSink.EmitEvent(adapter.Event{
						SchemaVersion: adapter.SchemaVersionC6,
						Timestamp:     o.now(),
						Layer:         adapter.LayerWorkspace,
						Type:          "remote.harness_binary_integrity_mismatch",
						AgentID:       agent.ID,
						Harness:       agy.HarnessID,
						Trusted:       true,
						Payload: map[string]any{
							"agent_id":    agent.ID,
							"sandbox_id":  liveSandboxID,
							"binary":      bin,
							"want_sha256": liveBinSHA,
							"got_sha256":  prepRes.GotSHA256,
						},
					})
				}
			}
			return agy.BeforeStartResp{}, perr
		}

		// Defense-in-depth remote workspace extension scan immediately before proc.spawn.
		scanWD := liveWorkDir
		if scanWD == "" {
			scanWD = "."
		}
		var privDir, baseTreeOID, objFmt string
		if o.cfg.BundleStore != nil && liveWorkspaceID != "" {
			if p, t, f, berr := o.cfg.BundleStore.InspectVerifiedBaseline(turnCtx, liveWorkspaceID); berr == nil {
				privDir, baseTreeOID, objFmt = p, t, f
			}
		}
		scanRes, scanErr := workspace.ScanRemoteWorkspaceHarnessConfig(turnCtx, workspace.RemoteHarnessConfigScanReq{
			Executor:                 liveExec,
			WorkDir:                  scanWD,
			PrivateGitDir:            privDir,
			BaseTreeOID:              baseTreeOID,
			ObjectFormat:             objFmt,
			TrustWorkspaceExtensions: req.Policy.TrustWorkspaceExtensions,
		})
		if scanErr != nil {
			return agy.BeforeStartResp{}, fmt.Errorf("remote workspace scan failed: %w", scanErr)
		}
		if !scanRes.Allowed {
			return agy.BeforeStartResp{}, scanRes.Err(req.Policy.TrustWorkspaceExtensions)
		}

		return agy.BeforeStartResp{
			SettingsPath:           path.Join(cfgDir, "settings.json"),
			AgentName:              agentName,
			AgyVersion:             liveHarnessVer,
			VerifiedMainBlobSHA256: prepRes.VerifiedMainBlobSHA256,
		}, nil
	}

	postTurnVerify := func(verifyCtx context.Context, convID string, guard *agy.ConversationGuardExpectation) (string, error) {
		if err := agy.ValidateConversationID(convID); err != nil {
			return "", err
		}
		statRes, err := runPortableAgyHelper(
			verifyCtx, liveExec, "yoke-agy-stat-db",
			pyStatRemoteAgyDBScript, nodeStatRemoteAgyDBScript,
			[]string{homeDir, convID},
			nil, 15*time.Second,
		)
		if err != nil {
			return "", err
		}
		if statRes.ExitCode == 44 {
			return "", &agy.ConversationTamperError{
				ConversationID: convID,
				Reason:         strings.TrimSpace(firstNonEmpty(statRes.Stderr, statRes.Stdout)),
			}
		}
		if statRes.ExitCode != 0 {
			return "", fmt.Errorf("stat remote agy db exited %d: %s", statRes.ExitCode, strings.TrimSpace(firstNonEmpty(statRes.Stderr, statRes.Stdout)))
		}
		var statParsed struct {
			Files map[string]int64 `json:"files"`
		}
		if err := json.Unmarshal([]byte(strings.TrimSpace(statRes.Stdout)), &statParsed); err != nil {
			return "", fmt.Errorf("decode remote agy db stat output: %w", err)
		}
		return verifyRemoteAgyConversationDBInZone1(verifyCtx, liveExec, homeDir, convID, statParsed.Files, guard)
	}

	return &agyRemoteTransport{
		RemoteProcTransport: tr,
		beforeStartHook:     beforeStart,
		postTurnVerifyHook:  postTurnVerify,
	}, nil
}
