package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/cgi"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// MirrorRepoStats records measured repository characteristics collected during prep-mirror.
type MirrorRepoStats struct {
	ID        string `json:"id"`
	SHA       string `json:"sha"`
	BaseSHA   string `json:"base_sha,omitempty"`
	Ecosystem string `json:"ecosystem"`
	TreeBytes int64  `json:"tree_bytes"`
	Objects   int64  `json:"objects"`
	Deps      int    `json:"deps"`
}

// MirrorManifest is written to <mirrorDir>/mirror-manifest.json by PrepMirror.
type MirrorManifest struct {
	PreparedAt string            `json:"prepared_at"`
	Repos      []MirrorRepoStats `json:"repos"`
}

// MirrorGitBarePath returns the bare git repository path inside mirrorDir for repoID.
func MirrorGitBarePath(mirrorDir, repoID string) string {
	return filepath.Join(mirrorDir, "git", repoID+".git")
}

// PrepMirror populates a self-contained local corpus mirror under mirrorDir
// (bare git repos, GOPROXY v1 tree, PEP 503 wheel index, pnpm offline store
// archives, and cargo vendor archives) so benchmark runs execute with zero
// public internet traffic (proposal Section 4.1).
func PrepMirror(ctx context.Context, manifest *CorpusManifest, mirrorDir string, repoFilter map[string]bool) (*MirrorManifest, error) {
	absMirror, err := filepath.Abs(mirrorDir)
	if err != nil {
		return nil, fmt.Errorf("resolve mirror dir %q: %w", mirrorDir, err)
	}
	for _, sub := range []string{"git", "gomod", filepath.Join("pypi", "wheels"), filepath.Join("pypi", "simple"), "pnpm", "cargo"} {
		if err := os.MkdirAll(filepath.Join(absMirror, sub), 0o755); err != nil {
			return nil, fmt.Errorf("create mirror dir %s: %w", sub, err)
		}
	}

	out := &MirrorManifest{
		PreparedAt: time.Now().UTC().Format(time.RFC3339),
	}
	for _, r := range manifest.Repos {
		if len(repoFilter) > 0 && !repoFilter[r.ID] {
			continue
		}
		stats, err := prepSingleRepoMirror(ctx, manifest, r, absMirror)
		if err != nil {
			return nil, fmt.Errorf("prep mirror for %q: %w", r.ID, err)
		}
		out.Repos = append(out.Repos, stats)
	}
	if len(out.Repos) == 0 {
		return nil, fmt.Errorf("no matching repos in corpus manifest")
	}

	raw, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(absMirror, "mirror-manifest.json"), append(raw, '\n'), 0o644); err != nil {
		return nil, fmt.Errorf("write mirror-manifest.json: %w", err)
	}
	return out, nil
}

func prepSingleRepoMirror(ctx context.Context, manifest *CorpusManifest, r RepoEntry, mirrorDir string) (MirrorRepoStats, error) {
	bareDir := MirrorGitBarePath(mirrorDir, r.ID)
	if _, err := os.Stat(filepath.Join(bareDir, "HEAD")); err != nil {
		if r.Ecosystem == "git" && r.Tier == "very-large" {
			if err := initShallowBareMirror(ctx, bareDir, r.URL, r.SHA); err != nil {
				return MirrorRepoStats{}, err
			}
		} else {
			if err := runHostCmd(ctx, "", nil, "git", "clone", "--bare", r.URL, bareDir); err != nil {
				return MirrorRepoStats{}, fmt.Errorf("git clone --bare %s: %w", r.URL, err)
			}
		}
	} else {
		// Ensure pinned SHAs exist; fetch only if missing.
		if err := verifyGitCommit(ctx, bareDir, r.SHA); err != nil {
			if ferr := runHostCmd(ctx, bareDir, nil, "git", "fetch", "--all", "--tags"); ferr != nil {
				return MirrorRepoStats{}, fmt.Errorf("git fetch %s: %w", r.ID, ferr)
			}
		}
	}

	if err := verifyGitCommit(ctx, bareDir, r.SHA); err != nil {
		return MirrorRepoStats{}, fmt.Errorf("pinned sha %s missing in %s: %w", r.SHA, bareDir, err)
	}
	baseSHA := r.BaseSHA
	if baseSHA == "" {
		baseSHA = r.SHA
	} else if err := verifyGitCommit(ctx, bareDir, baseSHA); err != nil {
		return MirrorRepoStats{}, fmt.Errorf("pinned base_sha %s missing in %s: %w", baseSHA, bareDir, err)
	}

	// Deterministic local refs for PH3 clone (bench-base) + fetch (bench-pin),
	// and enable partial-clone upload-pack filters for --git=partial-sparse.
	if err := runHostCmd(ctx, bareDir, nil, "git", "update-ref", "refs/heads/bench-base", baseSHA); err != nil {
		return MirrorRepoStats{}, err
	}
	if err := runHostCmd(ctx, bareDir, nil, "git", "update-ref", "refs/heads/bench-pin", r.SHA); err != nil {
		return MirrorRepoStats{}, err
	}
	if err := runHostCmd(ctx, bareDir, nil, "git", "symbolic-ref", "HEAD", "refs/heads/bench-base"); err != nil {
		return MirrorRepoStats{}, err
	}
	if err := EnableGitPartialClone(ctx, bareDir); err != nil {
		return MirrorRepoStats{}, err
	}
	if err := runHostCmd(ctx, bareDir, nil, "git", "update-server-info"); err != nil {
		return MirrorRepoStats{}, err
	}

	treeBytes, err := measureGitTreeBytes(ctx, bareDir, r.SHA)
	if err != nil {
		return MirrorRepoStats{}, err
	}
	objects, err := measureGitObjectCount(ctx, bareDir)
	if err != nil {
		return MirrorRepoStats{}, err
	}

	var deps int
	switch r.Ecosystem {
	case "go":
		deps, err = prepGoModuleMirror(ctx, bareDir, r.SHA, filepath.Join(mirrorDir, "gomod"))
		if err != nil {
			return MirrorRepoStats{}, err
		}
	case "python":
		lockPath := manifest.ResolveLockfilePath(r)
		if lockPath == "" {
			return MirrorRepoStats{}, fmt.Errorf("python repo %q requires a frozen lockfile", r.ID)
		}
		deps, err = prepPythonWheelMirror(ctx, lockPath, filepath.Join(mirrorDir, "pypi"))
		if err != nil {
			return MirrorRepoStats{}, err
		}
	case "node":
		deps, err = prepNodePnpmMirror(ctx, bareDir, r.ID, r.SHA, filepath.Join(mirrorDir, "pnpm"))
		if err != nil {
			return MirrorRepoStats{}, err
		}
	case "rust":
		deps, err = prepRustCargoMirror(ctx, bareDir, r.ID, r.SHA, manifest.ResolveLockfilePath(r), filepath.Join(mirrorDir, "cargo"))
		if err != nil {
			return MirrorRepoStats{}, err
		}
	}

	return MirrorRepoStats{
		ID:        r.ID,
		SHA:       r.SHA,
		BaseSHA:   baseSHA,
		Ecosystem: r.Ecosystem,
		TreeBytes: treeBytes,
		Objects:   objects,
		Deps:      deps,
	}, nil
}

// EnableGitPartialClone enables git uploadpack.allowFilter on a bare mirror so
// --git=partial-sparse (--filter=blob:none) works over HTTP and file:// transports.
func EnableGitPartialClone(ctx context.Context, bareDir string) error {
	return runHostCmd(ctx, bareDir, nil, "git", "config", "uploadpack.allowFilter", "true")
}

func initShallowBareMirror(ctx context.Context, bareDir, repoURL, sha string) error {
	if err := runHostCmd(ctx, "", nil, "git", "init", "--bare", bareDir); err != nil {
		return fmt.Errorf("git init --bare %s: %w", bareDir, err)
	}
	if err := runHostCmd(ctx, bareDir, nil, "git", "remote", "add", "origin", repoURL); err != nil {
		return fmt.Errorf("git remote add origin: %w", err)
	}
	if err := runHostCmd(ctx, bareDir, nil, "git", "fetch", "--depth=2", "origin", sha); err != nil {
		return fmt.Errorf("git fetch --depth=2 %s %s: %w", repoURL, sha, err)
	}
	return nil
}

func verifyGitCommit(ctx context.Context, bareDir, sha string) error {
	return runHostCmd(ctx, bareDir, nil, "git", "rev-parse", "--verify", "--quiet", sha+"^{commit}")
}

func measureGitTreeBytes(ctx context.Context, bareDir, sha string) (int64, error) {
	cmd := exec.CommandContext(ctx, "git", "ls-tree", "-r", "-l", sha)
	cmd.Dir = bareDir
	out, err := cmd.Output()
	if err != nil {
		return 0, fmt.Errorf("git ls-tree %s: %w", sha, err)
	}
	var total int64
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		if sz, perr := strconv.ParseInt(fields[3], 10, 64); perr == nil && sz > 0 {
			total += sz
		}
	}
	return total, nil
}

func measureGitObjectCount(ctx context.Context, bareDir string) (int64, error) {
	cmd := exec.CommandContext(ctx, "git", "count-objects", "-v")
	cmd.Dir = bareDir
	out, err := cmd.Output()
	if err != nil {
		return 0, fmt.Errorf("git count-objects: %w", err)
	}
	var total int64
	for _, line := range strings.Split(string(out), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		if k == "count" || k == "in-pack" {
			if n, perr := strconv.ParseInt(strings.TrimSpace(v), 10, 64); perr == nil && n > 0 {
				total += n
			}
		}
	}
	return total, nil
}

func prepGoModuleMirror(ctx context.Context, bareDir, sha, gomodDir string) (int, error) {
	tmpRoot, err := os.MkdirTemp("", "bench-gomod-*")
	if err != nil {
		return 0, err
	}
	defer func() { _ = os.RemoveAll(tmpRoot) }()

	srcDir := filepath.Join(tmpRoot, "src")
	modCache := filepath.Join(tmpRoot, "modcache")
	goCache := filepath.Join(tmpRoot, "gocache")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		return 0, err
	}

	// Extract pinned tree from bare git mirror without touching any external network.
	archCmd := exec.CommandContext(ctx, "git", "archive", "--format=tar", sha)
	archCmd.Dir = bareDir
	tarBytes, err := archCmd.Output()
	if err != nil {
		return 0, fmt.Errorf("git archive %s: %w", sha, err)
	}
	tarCmd := exec.CommandContext(ctx, "tar", "-xf", "-", "-C", srcDir)
	tarCmd.Stdin = bytes.NewReader(tarBytes)
	if out, err := tarCmd.CombinedOutput(); err != nil {
		return 0, fmt.Errorf("extract git archive: %w: %s", err, strings.TrimSpace(string(out)))
	}

	// Vendored Go repos (such as kubernetes) already carry all dependencies
	// under vendor/modules.txt and build offline with -mod=vendor.
	vendorMods := filepath.Join(srcDir, "vendor", "modules.txt")
	if rawVendor, verr := os.ReadFile(vendorMods); verr == nil {
		deps := 0
		for _, line := range strings.Split(string(rawVendor), "\n") {
			if strings.HasPrefix(line, "# ") {
				deps++
			}
		}
		return deps, nil
	}

	env := append(os.Environ(),
		"GOMODCACHE="+modCache,
		"GOCACHE="+goCache,
		"GOPROXY=https://proxy.golang.org,direct",
		"GOTOOLCHAIN=local",
		"GOTELEMETRY=off",
	)
	if err := runHostCmd(ctx, srcDir, env, "go", "mod", "download"); err != nil {
		return 0, fmt.Errorf("go mod download: %w", err)
	}

	// Count dependencies (go list -m all excluding main module).
	listCmd := exec.CommandContext(ctx, "go", "list", "-m", "all")
	listCmd.Dir = srcDir
	listCmd.Env = env
	listOut, err := listCmd.Output()
	deps := 0
	if err == nil {
		lines := 0
		for _, line := range strings.Split(strings.TrimSpace(string(listOut)), "\n") {
			if strings.TrimSpace(line) != "" {
				lines++
			}
		}
		if lines > 0 {
			deps = lines - 1
		}
	}

	// Copy $GOMODCACHE/cache/download into <mirrorDir>/gomod/ (exact GOPROXY v1 tree).
	dlDir := filepath.Join(modCache, "cache", "download")
	if _, err := os.Stat(dlDir); err == nil {
		if err := copyDirTree(dlDir, gomodDir); err != nil {
			return 0, fmt.Errorf("copy go module download cache: %w", err)
		}
	}
	return deps, nil
}

func prepPythonWheelMirror(ctx context.Context, lockPath, pypiDir string) (int, error) {
	wheelsDir := filepath.Join(pypiDir, "wheels")
	simpleDir := filepath.Join(pypiDir, "simple")
	if err := os.MkdirAll(wheelsDir, 0o755); err != nil {
		return 0, err
	}
	if err := os.MkdirAll(simpleDir, 0o755); err != nil {
		return 0, err
	}

	raw, err := os.ReadFile(lockPath)
	if err != nil {
		return 0, err
	}
	deps := 0
	for _, line := range strings.Split(string(raw), "\n") {
		t := strings.TrimSpace(line)
		if t != "" && !strings.HasPrefix(t, "#") {
			deps++
		}
	}

	// Download public PyPI wheels directly, ignoring any host pip.conf overrides.
	pipEnv := append(os.Environ(),
		"PIP_CONFIG_FILE=/dev/null",
		"PIP_INDEX_URL=https://pypi.org/simple",
		"PIP_EXTRA_INDEX_URL=",
	)
	if err := runHostCmd(ctx, "", pipEnv, "python3", "-m", "pip", "download", "--isolated", "--index-url", "https://pypi.org/simple", "--no-deps", "--only-binary=:all:", "--dest", wheelsDir, "-r", lockPath); err != nil {
		// Retry without --only-binary in case a pinned package ships sdist only.
		if err2 := runHostCmd(ctx, "", pipEnv, "python3", "-m", "pip", "download", "--isolated", "--index-url", "https://pypi.org/simple", "--no-deps", "--dest", wheelsDir, "-r", lockPath); err2 != nil {
			return 0, fmt.Errorf("pip download wheels: %w", err2)
		}
	}

	if err := GeneratePEP503Index(wheelsDir, simpleDir); err != nil {
		return 0, fmt.Errorf("generate PEP 503 simple index: %w", err)
	}
	return deps, nil
}

func prepNodePnpmMirror(ctx context.Context, bareDir, repoID, sha, pnpmMirrorDir string) (int, error) {
	tmpRoot, err := os.MkdirTemp("", "bench-pnpm-*")
	if err != nil {
		return 0, err
	}
	defer func() { _ = os.RemoveAll(tmpRoot) }()

	srcDir := filepath.Join(tmpRoot, "src")
	storeDir := filepath.Join(tmpRoot, "store")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		return 0, err
	}
	if err := extractGitArchive(ctx, bareDir, sha, srcDir); err != nil {
		return 0, err
	}

	env := append(os.Environ(),
		"PNPM_STORE_DIR="+storeDir,
		"CI=true",
		"COREPACK_ENABLE_DOWNLOAD_PROMPT=0",
	)
	if err := runHostCmd(ctx, srcDir, env, "pnpm", "fetch", "--frozen-lockfile"); err != nil {
		return 0, fmt.Errorf("pnpm fetch: %w", err)
	}

	if err := os.MkdirAll(pnpmMirrorDir, 0o755); err != nil {
		return 0, err
	}
	outTar := filepath.Join(pnpmMirrorDir, repoID+".tar.gz")
	if err := archiveDirToTarGz(storeDir, outTar); err != nil {
		return 0, fmt.Errorf("archive pnpm store: %w", err)
	}
	deps := countPnpmLockPackages(filepath.Join(srcDir, "pnpm-lock.yaml"))
	return deps, nil
}

func prepRustCargoMirror(ctx context.Context, bareDir, repoID, sha, lockPath, cargoMirrorDir string) (int, error) {
	tmpRoot, err := os.MkdirTemp("", "bench-cargo-*")
	if err != nil {
		return 0, err
	}
	defer func() { _ = os.RemoveAll(tmpRoot) }()

	srcDir := filepath.Join(tmpRoot, "src")
	vendorDir := filepath.Join(tmpRoot, "vendor")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		return 0, err
	}
	if err := extractGitArchive(ctx, bareDir, sha, srcDir); err != nil {
		return 0, err
	}
	if lockPath != "" {
		rawLock, err := os.ReadFile(lockPath)
		if err != nil {
			return 0, fmt.Errorf("read frozen Cargo.lock %q: %w", lockPath, err)
		}
		if err := os.WriteFile(filepath.Join(srcDir, "Cargo.lock"), rawLock, 0o644); err != nil {
			return 0, err
		}
	}

	if err := runHostCmd(ctx, srcDir, os.Environ(), "cargo", "vendor", "--locked", vendorDir); err != nil {
		return 0, fmt.Errorf("cargo vendor: %w", err)
	}
	if err := os.MkdirAll(cargoMirrorDir, 0o755); err != nil {
		return 0, err
	}
	outTar := filepath.Join(cargoMirrorDir, repoID+".tar.gz")
	if err := archiveDirToTarGz(vendorDir, outTar); err != nil {
		return 0, fmt.Errorf("archive cargo vendor: %w", err)
	}
	deps := countCargoLockPackages(filepath.Join(srcDir, "Cargo.lock"))
	return deps, nil
}

func extractGitArchive(ctx context.Context, bareDir, sha, dstDir string) error {
	archCmd := exec.CommandContext(ctx, "git", "archive", "--format=tar", sha)
	archCmd.Dir = bareDir
	tarBytes, err := archCmd.Output()
	if err != nil {
		return fmt.Errorf("git archive %s: %w", sha, err)
	}
	tarCmd := exec.CommandContext(ctx, "tar", "-xf", "-", "-C", dstDir)
	tarCmd.Stdin = bytes.NewReader(tarBytes)
	if out, err := tarCmd.CombinedOutput(); err != nil {
		return fmt.Errorf("extract git archive: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func countPnpmLockPackages(lockFile string) int {
	raw, err := os.ReadFile(lockFile)
	if err != nil {
		return 0
	}
	inPackages := false
	count := 0
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "packages:") {
			inPackages = true
			continue
		}
		if inPackages {
			if line != "" && !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") {
				break
			}
			if strings.HasPrefix(line, "  ") && !strings.HasPrefix(line, "   ") && strings.HasSuffix(strings.TrimSpace(line), ":") {
				count++
			}
		}
	}
	return count
}

func countCargoLockPackages(lockFile string) int {
	raw, err := os.ReadFile(lockFile)
	if err != nil {
		return 0
	}
	count := 0
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(line) == "[[package]]" {
			count++
		}
	}
	return count
}

func archiveDirToTarGz(srcDir, outPath string) error {
	f, err := os.Create(outPath)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	if err := addDirToTar(tw, srcDir, ""); err != nil {
		_ = tw.Close()
		_ = gz.Close()
		return err
	}
	if err := tw.Close(); err != nil {
		_ = gz.Close()
		return err
	}
	return gz.Close()
}

// BuildRepoMirrorArchive packages the subset of mirrorDir required to run repo
// completely offline inside a remote external sandbox (bare git repo plus its
// ecosystem mirror artifacts) into a deterministic gzipped tar archive.
func BuildRepoMirrorArchive(mirrorDir string, repo RepoEntry) ([]byte, error) {
	absMirror, err := filepath.Abs(mirrorDir)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)

	bareRel := filepath.Join("git", repo.ID+".git")
	bareFull := filepath.Join(absMirror, bareRel)
	if _, err := os.Stat(filepath.Join(bareFull, "HEAD")); err != nil {
		return nil, fmt.Errorf("missing bare git mirror %q: %w", bareFull, err)
	}
	if err := addDirToTar(tw, bareFull, filepath.ToSlash(bareRel)); err != nil {
		return nil, err
	}

	switch repo.Ecosystem {
	case "go":
		gomodDir := filepath.Join(absMirror, "gomod")
		if fi, serr := os.Stat(gomodDir); serr == nil && fi.IsDir() {
			if err := addDirToTar(tw, gomodDir, "gomod"); err != nil {
				return nil, err
			}
		}
	case "python":
		pypiDir := filepath.Join(absMirror, "pypi")
		if fi, serr := os.Stat(pypiDir); serr == nil && fi.IsDir() {
			if err := addDirToTar(tw, pypiDir, "pypi"); err != nil {
				return nil, err
			}
		}
	case "node":
		pnpmTar := filepath.Join(absMirror, "pnpm", repo.ID+".tar.gz")
		if fi, serr := os.Stat(pnpmTar); serr == nil && !fi.IsDir() {
			if err := addFileToTar(tw, pnpmTar, "pnpm/"+repo.ID+".tar.gz"); err != nil {
				return nil, err
			}
		}
	case "rust":
		cargoTar := filepath.Join(absMirror, "cargo", repo.ID+".tar.gz")
		if fi, serr := os.Stat(cargoTar); serr == nil && !fi.IsDir() {
			if err := addFileToTar(tw, cargoTar, "cargo/"+repo.ID+".tar.gz"); err != nil {
				return nil, err
			}
		}
	}

	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func addDirToTar(tw *tar.Writer, srcDir, tarPrefix string) error {
	return filepath.WalkDir(srcDir, func(cur string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(srcDir, cur)
		if err != nil {
			return err
		}
		if rel == "." {
			if tarPrefix != "" {
				return tw.WriteHeader(&tar.Header{
					Name:     strings.TrimSuffix(tarPrefix, "/") + "/",
					Mode:     0o755,
					Typeflag: tar.TypeDir,
				})
			}
			return nil
		}
		name := filepath.ToSlash(rel)
		if tarPrefix != "" {
			name = strings.TrimSuffix(tarPrefix, "/") + "/" + name
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if d.IsDir() {
			return tw.WriteHeader(&tar.Header{
				Name:     name + "/",
				Mode:     0o755,
				Typeflag: tar.TypeDir,
			})
		}
		if d.Type()&os.ModeSymlink != 0 {
			target, err := os.Readlink(cur)
			if err != nil {
				return err
			}
			return tw.WriteHeader(&tar.Header{
				Name:     name,
				Linkname: target,
				Mode:     0o777,
				Typeflag: tar.TypeSymlink,
			})
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		return addFileToTar(tw, cur, name)
	})
}

func addFileToTar(tw *tar.Writer, srcFile, tarName string) error {
	fi, err := os.Stat(srcFile)
	if err != nil {
		return err
	}
	mode := int64(fi.Mode().Perm())
	if mode == 0 {
		mode = 0o644
	}
	if err := tw.WriteHeader(&tar.Header{
		Name:     tarName,
		Size:     fi.Size(),
		Mode:     mode,
		Typeflag: tar.TypeReg,
	}); err != nil {
		return err
	}
	f, err := os.Open(srcFile)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	_, err = io.Copy(tw, f)
	return err
}

var pep503NormRE = regexp.MustCompile(`[-_.]+`)

// NormalizePEP503Name normalizes a Python distribution name per PEP 503.
func NormalizePEP503Name(name string) string {
	return strings.ToLower(pep503NormRE.ReplaceAllString(strings.TrimSpace(name), "-"))
}

// GeneratePEP503Index generates a static PEP 503 Simple Repository HTML index in
// simpleDir referencing wheel/sdist archives stored in wheelsDir.
func GeneratePEP503Index(wheelsDir, simpleDir string) error {
	entries, err := os.ReadDir(wheelsDir)
	if err != nil {
		return err
	}
	byPkg := make(map[string][]string)
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		if !strings.HasSuffix(name, ".whl") && !strings.HasSuffix(name, ".tar.gz") && !strings.HasSuffix(name, ".zip") {
			continue
		}
		dist, _, ok := strings.Cut(name, "-")
		if !ok || dist == "" {
			continue
		}
		norm := NormalizePEP503Name(dist)
		byPkg[norm] = append(byPkg[norm], name)
	}

	pkgs := make([]string, 0, len(byPkg))
	for p := range byPkg {
		pkgs = append(pkgs, p)
	}
	sort.Strings(pkgs)

	var rootIdx strings.Builder
	rootIdx.WriteString("<!DOCTYPE html>\n<html><head><title>Simple Index</title></head><body>\n")
	for _, p := range pkgs {
		fmt.Fprintf(&rootIdx, "<a href=\"%s/\">%s</a><br/>\n", html.EscapeString(p), html.EscapeString(p))

		files := byPkg[p]
		sort.Strings(files)
		pkgDir := filepath.Join(simpleDir, p)
		if err := os.MkdirAll(pkgDir, 0o755); err != nil {
			return err
		}
		var pkgIdx strings.Builder
		fmt.Fprintf(&pkgIdx, "<!DOCTYPE html>\n<html><head><title>Links for %s</title></head><body>\n", html.EscapeString(p))
		for _, f := range files {
			raw, rerr := os.ReadFile(filepath.Join(wheelsDir, f))
			if rerr != nil {
				return rerr
			}
			sum := sha256.Sum256(raw)
			hexSum := hex.EncodeToString(sum[:])
			fmt.Fprintf(&pkgIdx, "<a href=\"../../wheels/%s#sha256=%s\">%s</a><br/>\n",
				html.EscapeString(f), hexSum, html.EscapeString(f))
		}
		pkgIdx.WriteString("</body></html>\n")
		if err := os.WriteFile(filepath.Join(pkgDir, "index.html"), []byte(pkgIdx.String()), 0o644); err != nil {
			return err
		}
	}
	rootIdx.WriteString("</body></html>\n")
	return os.WriteFile(filepath.Join(simpleDir, "index.html"), []byte(rootIdx.String()), 0o644)
}

func copyDirTree(src, dst string) error {
	return filepath.WalkDir(src, func(cur string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, cur)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		in, err := os.Open(cur)
		if err != nil {
			return err
		}
		defer func() { _ = in.Close() }()
		out, err := os.Create(target)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(out, in)
		closeErr := out.Close()
		if copyErr != nil {
			return copyErr
		}
		return closeErr
	})
}

func runHostCmd(ctx context.Context, dir string, env []string, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	if dir != "" {
		cmd.Dir = dir
	}
	if env != nil {
		cmd.Env = env
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// MirrorServer serves a prepared local corpus mirror over loopback HTTP:
//   - /git/<repo>.git/... via read-only git-http-backend CGI
//   - /gomod/...          as static GOPROXY v1 tree
//   - /pypi/...           as static PEP 503 Simple index + wheels
type MirrorServer struct {
	mirrorDir string
	ln        net.Listener
	srv       *http.Server
	url       string

	bytesIn  atomic.Int64
	bytesOut atomic.Int64
}

// StartMirrorServer starts the read-only local corpus mirror HTTP server on 127.0.0.1:0.
func StartMirrorServer(mirrorDir string) (*MirrorServer, error) {
	absMirror, err := filepath.Abs(mirrorDir)
	if err != nil {
		return nil, fmt.Errorf("resolve mirror dir %q: %w", mirrorDir, err)
	}
	gitRoot := filepath.Join(absMirror, "git")
	if _, err := os.Stat(gitRoot); err != nil {
		return nil, fmt.Errorf("mirror git directory %q missing (run 'bench-workload prep-mirror --mirror-dir %s' first): %w",
			gitRoot, absMirror, err)
	}

	gitBackend, err := findGitHTTPBackend()
	if err != nil {
		return nil, err
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen mirror server: %w", err)
	}

	ms := &MirrorServer{
		mirrorDir: absMirror,
		ln:        ln,
		url:       "http://" + ln.Addr().String(),
	}

	// Ensure partial-clone filters are allowed on all bare mirrors in gitRoot.
	if ents, derr := os.ReadDir(gitRoot); derr == nil {
		for _, ent := range ents {
			if ent.IsDir() && strings.HasSuffix(ent.Name(), ".git") {
				_ = EnableGitPartialClone(context.Background(), filepath.Join(gitRoot, ent.Name()))
			}
		}
	}

	mux := http.NewServeMux()
	gitCGI := &cgi.Handler{
		Path: gitBackend,
		Root: "/git",
		Env: []string{
			"GIT_PROJECT_ROOT=" + gitRoot,
			"GIT_HTTP_EXPORT_ALL=1",
		},
	}
	mux.HandleFunc("/git/", func(w http.ResponseWriter, r *http.Request) {
		// Strictly read-only mirror: forbid git-receive-pack pushes.
		if strings.Contains(r.URL.Path, "git-receive-pack") || strings.Contains(r.URL.RawQuery, "git-receive-pack") {
			http.Error(w, "mirror is read-only", http.StatusForbidden)
			return
		}
		gitCGI.ServeHTTP(w, r)
	})
	mux.Handle("/gomod/", http.StripPrefix("/gomod/", http.FileServer(http.Dir(filepath.Join(absMirror, "gomod")))))
	mux.Handle("/pypi/", http.StripPrefix("/pypi/", http.FileServer(http.Dir(filepath.Join(absMirror, "pypi")))))
	mux.Handle("/pnpm/", http.StripPrefix("/pnpm/", http.FileServer(http.Dir(filepath.Join(absMirror, "pnpm")))))
	mux.Handle("/cargo/", http.StripPrefix("/cargo/", http.FileServer(http.Dir(filepath.Join(absMirror, "cargo")))))

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil {
			r.Body = &mirrorCountReadCloser{ReadCloser: r.Body, counter: &ms.bytesOut}
		}
		cw := &mirrorCountResponseWriter{ResponseWriter: w, counter: &ms.bytesIn}
		mux.ServeHTTP(cw, r)
	})

	ms.srv = &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		_ = ms.srv.Serve(ln)
	}()
	return ms, nil
}

// URL returns the loopback mirror base URL ("http://127.0.0.1:<port>").
func (m *MirrorServer) URL() string { return m.url }

// MirrorDir returns the absolute path of the mirror directory.
func (m *MirrorServer) MirrorDir() string { return m.mirrorDir }

// BytesIn returns total bytes downloaded by clients from the mirror server.
func (m *MirrorServer) BytesIn() int64 { return m.bytesIn.Load() }

// BytesOut returns total request body bytes sent by clients to the mirror server.
func (m *MirrorServer) BytesOut() int64 { return m.bytesOut.Load() }

// Close shuts down the mirror server cleanly.
func (m *MirrorServer) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return m.srv.Shutdown(ctx)
}

func findGitHTTPBackend() (string, error) {
	candidates := []string{
		"/usr/lib/git-core/git-http-backend",
		"/usr/libexec/git-core/git-http-backend",
	}
	if out, err := exec.Command("git", "--exec-path").Output(); err == nil {
		p := filepath.Join(strings.TrimSpace(string(out)), "git-http-backend")
		candidates = append([]string{p}, candidates...)
	}
	for _, c := range candidates {
		if fi, err := os.Stat(c); err == nil && !fi.IsDir() {
			return c, nil
		}
	}
	return "", fmt.Errorf("git-http-backend not found (searched %v)", candidates)
}

type mirrorCountReadCloser struct {
	io.ReadCloser
	counter *atomic.Int64
}

func (c *mirrorCountReadCloser) Read(p []byte) (int, error) {
	n, err := c.ReadCloser.Read(p)
	if n > 0 {
		c.counter.Add(int64(n))
	}
	return n, err
}

type mirrorCountResponseWriter struct {
	http.ResponseWriter
	counter *atomic.Int64
}

func (w *mirrorCountResponseWriter) Write(p []byte) (int, error) {
	n, err := w.ResponseWriter.Write(p)
	if n > 0 {
		w.counter.Add(int64(n))
	}
	return n, err
}

func (w *mirrorCountResponseWriter) Flush() {
	if fl, ok := w.ResponseWriter.(http.Flusher); ok {
		fl.Flush()
	}
}
