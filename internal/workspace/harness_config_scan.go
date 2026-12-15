package workspace

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

const (
	// LabelExecutableHarnessConfig labels workspace diff entries that carry
	// auto-executed harness extensions (hooks, MCP servers, or plugins).
	LabelExecutableHarnessConfig = "executable-harness-config"

	// BlockedKindUntrustedHarnessConfig is the typed agent blocked kind used
	// when the pre-turn executable harness config gate refuses a turn.
	BlockedKindUntrustedHarnessConfig = "untrusted_harness_config"

	// EventTypeUntrustedHarnessConfigDetected is emitted after a turn when new
	// or modified executable harness config files are found in the workspace.
	EventTypeUntrustedHarnessConfigDetected = "harness.untrusted_config_detected"

	// EventTypeUntrustedHarnessConfigBlocked is emitted when a turn is blocked
	// by the pre-turn executable harness config gate.
	EventTypeUntrustedHarnessConfigBlocked = "harness.untrusted_config_blocked"

	maxHarnessConfigBlobBytes = 4 * 1024 * 1024
	maxVCSWalkDepth           = 128
)

// ErrUntrustedHarnessConfig is returned when executable harness configuration
// files in the workspace fail the pre-turn trust gate.
var ErrUntrustedHarnessConfig = errors.New("untrusted executable harness configuration in workspace")

// AgyExtensionDotDirs lists the workspace directory names probed by agy from
// cwd up to the VCS root.
var AgyExtensionDotDirs = []string{
	".agents",
	".agent",
	"_agents",
	"_agent",
}

// AgyAlwaysRefusedManifestNames lists plugin manifest filenames probed by agy
// in workspace directories and extension dotdirs. These files can trigger
// third-party plugin installation or execution and are never trusted, even when
// trust_workspace_extensions is enabled.
var AgyAlwaysRefusedManifestNames = []string{
	"plugins.json",
	"plugins.txt",
}

// AgyVCSRootMarkers lists the VCS root directory/file markers where agy stops
// walking upward from cwd.
var AgyVCSRootMarkers = []string{
	".git",
	".hg",
	".jj",
	".citc",
	".repo",
}

// UntrustedHarnessConfigError is a typed error carrying the offending paths and
// actionable resolution guidance for the pre-turn executable harness config gate.
type UntrustedHarnessConfigError struct {
	Paths         []string
	ModifiedPaths []string
	TrustOptIn    bool
}

func (e *UntrustedHarnessConfigError) Error() string {
	if e == nil {
		return ErrUntrustedHarnessConfig.Error()
	}
	pathList := strings.Join(e.Paths, ", ")
	if pathList == "" {
		pathList = "(unknown)"
	}
	if len(e.ModifiedPaths) > 0 {
		return fmt.Sprintf(
			"%s: untrusted, plugin-manifest, or agent-modified path(s) [%s]; plugin manifests and agent-written or modified workspace extensions are never trusted even when trust_workspace_extensions is enabled -- delete these files to unblock",
			ErrUntrustedHarnessConfig.Error(), pathList,
		)
	}
	return fmt.Sprintf(
		"%s: path(s) [%s] match base commit but execution.agy.trust_workspace_extensions is false -- delete these files, or review them and set execution.agy.trust_workspace_extensions = true in the spec",
		ErrUntrustedHarnessConfig.Error(), pathList,
	)
}

func (e *UntrustedHarnessConfigError) Unwrap() error {
	return ErrUntrustedHarnessConfig
}

// HarnessConfigHit describes one discovered executable harness config path.
type HarnessConfigHit struct {
	// Path is relative to the VCS root (POSIX slashes) when inside a VCS repo,
	// or relative to WorkDir otherwise.
	Path string `json:"path"`
	// AbsPath is the cleaned host filesystem path where the hit was found.
	AbsPath string `json:"abs_path,omitempty"`
	// Kind is "file", "symlink", or "other".
	Kind string `json:"kind"`
	// AlwaysRefused reports whether this path is unconditionally refused even
	// when trust_workspace_extensions is enabled (e.g. plugins.json, plugins.txt).
	AlwaysRefused bool `json:"always_refused,omitempty"`
	// MatchesBaseCommit reports whether the on-disk entry is a regular file
	// byte-identical to the regular file blob in the verified Zone 1 baseline tree.
	MatchesBaseCommit bool `json:"matches_base_commit"`
}

// HarnessConfigScanReq configures scanning a workspace for executable harness
// configuration files.
type HarnessConfigScanReq struct {
	// WorkDir is the harness working directory (cwd) where the upward walk starts.
	WorkDir string
	// PrivateGitDir, BaseTreeOID, and ObjectFormat point to Zone 1's verified
	// immutable private bare git store for tamper-proof base blob comparison.
	// Base comparison NEVER reads from the agent's own .git directory; if
	// PrivateGitDir or BaseTreeOID is empty, base verification fails closed.
	PrivateGitDir string
	BaseTreeOID   string
	ObjectFormat  string
	// TrustWorkspaceExtensions reflects execution.agy.trust_workspace_extensions.
	TrustWorkspaceExtensions bool
	// PlaceholderLedger optionally identifies temporary bwrap extension-mask
	// mountpoint placeholders created by yoke. Stale placeholders are cleaned up
	// before scanning, and strictly unchanged ledgered placeholders are ignored.
	PlaceholderLedger *PlaceholderLedger
}

// HarnessConfigScanResult is the outcome of ScanWorkspaceHarnessConfig.
type HarnessConfigScanResult struct {
	VCSRoot        string             `json:"vcs_root,omitempty"`
	Hits           []HarnessConfigHit `json:"hits,omitempty"`
	UntrustedPaths []string           `json:"untrusted_paths,omitempty"`
	ModifiedPaths  []string           `json:"modified_paths,omitempty"`
	Allowed        bool               `json:"allowed"`
}

// Err returns a typed *UntrustedHarnessConfigError when Allowed is false, or nil when Allowed is true.
func (r HarnessConfigScanResult) Err(trustOptIn bool) error {
	if r.Allowed {
		return nil
	}
	return &UntrustedHarnessConfigError{
		Paths:         append([]string(nil), r.UntrustedPaths...),
		ModifiedPaths: append([]string(nil), r.ModifiedPaths...),
		TrustOptIn:    trustOptIn,
	}
}

func isAgyDotDirName(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case ".agents", ".agent", "_agents", "_agent":
		return true
	default:
		return false
	}
}

func isAgyAlwaysRefusedManifestName(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "plugins.json", "plugins.txt":
		return true
	default:
		return false
	}
}

func isAgyExtensionLeafName(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "hooks.json", "mcp_config.json", "plugins.json", "plugins.txt":
		return true
	default:
		return false
	}
}

// IsExecutableHarnessConfigPath reports whether a repo-relative path points to
// an executable harness extension file: plugins.json or plugins.txt at any
// directory level, or hooks.json, mcp_config.json, plugins.json, plugins.txt,
// anything under plugins/**, or anything under agents/** inside any agy dotdir
// (.agents, .agent, _agents, _agent) at any depth.
func IsExecutableHarnessConfigPath(relPath string) bool {
	norm := strings.ReplaceAll(strings.TrimSpace(relPath), "\\", "/")
	norm = strings.TrimPrefix(norm, "./")
	norm = strings.Trim(norm, "/")
	if norm == "" {
		return false
	}
	if isAgyAlwaysRefusedManifestName(path.Base(norm)) {
		return true
	}
	segs := strings.Split(norm, "/")
	for i, seg := range segs {
		if !isAgyDotDirName(seg) {
			continue
		}
		rest := segs[i+1:]
		if len(rest) == 0 {
			return false
		}
		first := strings.ToLower(rest[0])
		if len(rest) == 1 {
			if isAgyExtensionLeafName(first) || first == "plugins" || first == "agents" {
				return true
			}
		} else if first == "plugins" || first == "agents" {
			return true
		}
	}
	return false
}

// IsExecutableHarnessConfigChange reports whether a workspace diff FileChange
// touches an executable harness config path (including a symlink at an agy
// dotdir itself or a rename to/from an executable harness config path).
func IsExecutableHarnessConfigChange(ch FileChange) bool {
	if IsExecutableHarnessConfigPath(ch.Path) || (ch.OldPath != "" && IsExecutableHarnessConfigPath(ch.OldPath)) {
		return true
	}
	// A symlink placed directly at .agents / .agent / _agents / _agent could
	// redirect hook/MCP discovery outside the tree.
	isSym := ch.Action == "symlink" || ch.NewMode == "120000" || ch.OldMode == "120000"
	if isSym {
		for _, p := range []string{ch.Path, ch.OldPath} {
			norm := strings.Trim(strings.ReplaceAll(strings.TrimSpace(p), "\\", "/"), "/")
			if norm == "" {
				continue
			}
			if isAgyDotDirName(path.Base(norm)) {
				return true
			}
		}
	}
	return false
}

// HasExecutableHarnessConfigLabel reports whether ch carries LabelExecutableHarnessConfig.
func HasExecutableHarnessConfigLabel(ch FileChange) bool {
	for _, lbl := range ch.Labels {
		if lbl == LabelExecutableHarnessConfig {
			return true
		}
	}
	return false
}

// ScanWorkspaceHarnessConfig walks from req.WorkDir up to the VCS root
// (matching agy's upward discovery walk, without following symlinks) and checks
// every executable harness config hit against the agent's immutable base commit.
func ScanWorkspaceHarnessConfig(ctx context.Context, req HarnessConfigScanReq) (HarnessConfigScanResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return HarnessConfigScanResult{}, err
	}
	wd := strings.TrimSpace(req.WorkDir)
	if wd == "" {
		return HarnessConfigScanResult{Allowed: true}, nil
	}
	absWD, err := filepath.Abs(wd)
	if err != nil {
		return HarnessConfigScanResult{}, fmt.Errorf("resolve workdir %q: %w", wd, err)
	}
	absWD = filepath.Clean(absWD)
	if info, serr := os.Lstat(absWD); serr != nil {
		if os.IsNotExist(serr) {
			return HarnessConfigScanResult{Allowed: true}, nil
		}
		return HarnessConfigScanResult{}, fmt.Errorf("stat workdir %q: %w", absWD, serr)
	} else if !info.IsDir() {
		return HarnessConfigScanResult{}, fmt.Errorf("workdir %q is not a directory", absWD)
	}

	walkDirs, vcsRoot := collectAgyWalkDirs(absWD)
	baseRoot := vcsRoot
	if baseRoot == "" {
		baseRoot = absWD
	}

	if req.PlaceholderLedger != nil {
		if _, _, cerr := req.PlaceholderLedger.CleanupStaleForDirs(walkDirs); cerr != nil {
			return HarnessConfigScanResult{}, fmt.Errorf("cleanup stale mask placeholders: %w", cerr)
		}
	}

	var hits []HarnessConfigHit
	seenRel := make(map[string]bool)
	addHit := func(absPath, kind string, alwaysRefused bool) {
		rel, rerr := filepath.Rel(baseRoot, absPath)
		if rerr != nil {
			rel = absPath
		}
		rel = filepath.ToSlash(filepath.Clean(rel))
		if seenRel[rel] {
			return
		}
		seenRel[rel] = true
		hits = append(hits, HarnessConfigHit{
			Path:          rel,
			AbsPath:       absPath,
			Kind:          kind,
			AlwaysRefused: alwaysRefused,
		})
	}

	for _, dir := range walkDirs {
		entries, rerr := os.ReadDir(dir)
		if rerr != nil {
			return HarnessConfigScanResult{}, fmt.Errorf("read dir %q during harness config scan: %w", dir, rerr)
		}
		for _, ent := range entries {
			name := ent.Name()
			if isAgyAlwaysRefusedManifestName(name) {
				full := filepath.Join(dir, name)
				if req.PlaceholderLedger != nil && req.PlaceholderLedger.IsUnchangedPlaceholder(full) {
					continue
				}
				info, lerr := os.Lstat(full)
				if lerr != nil {
					if os.IsNotExist(lerr) {
						continue
					}
					return HarnessConfigScanResult{}, fmt.Errorf("lstat %q: %w", full, lerr)
				}
				addHit(full, classifyModeKind(info.Mode()), true)
				continue
			}
			if !isAgyDotDirName(name) {
				continue
			}
			dotPath := filepath.Join(dir, name)
			if req.PlaceholderLedger != nil && req.PlaceholderLedger.IsUnchangedPlaceholder(dotPath) {
				continue
			}
			info, lerr := os.Lstat(dotPath)
			if lerr != nil {
				if os.IsNotExist(lerr) {
					continue
				}
				return HarnessConfigScanResult{}, fmt.Errorf("lstat %q: %w", dotPath, lerr)
			}
			if info.Mode()&os.ModeSymlink != 0 {
				addHit(dotPath, "symlink", false)
				continue
			}
			if !info.IsDir() {
				continue
			}
			if serr := scanAgyDotDir(dotPath, addHit); serr != nil {
				return HarnessConfigScanResult{}, serr
			}
		}
	}

	sort.Slice(hits, func(i, j int) bool { return hits[i].Path < hits[j].Path })

	objFmt := strings.ToLower(strings.TrimSpace(req.ObjectFormat))
	if objFmt == "" {
		objFmt = "sha1"
	}
	privDir := strings.TrimSpace(req.PrivateGitDir)
	baseTree := strings.TrimSpace(req.BaseTreeOID)
	canVerifyBase := privDir != "" && baseTree != "" && isValidHexOID(baseTree, objFmt)

	res := HarnessConfigScanResult{
		VCSRoot: vcsRoot,
		Hits:    hits,
	}

	for i := range res.Hits {
		h := &res.Hits[i]
		if h.AlwaysRefused {
			h.MatchesBaseCommit = false
			res.ModifiedPaths = append(res.ModifiedPaths, h.Path)
			res.UntrustedPaths = append(res.UntrustedPaths, h.Path)
			continue
		}
		if h.Kind == "file" && canVerifyBase {
			matched, merr := fileMatchesZone1BaseBlob(ctx, privDir, baseTree, objFmt, h.Path, h.AbsPath)
			if merr != nil {
				// Fail closed on any git/IO/hash verification error.
				h.MatchesBaseCommit = false
			} else {
				h.MatchesBaseCommit = matched
			}
		}
		if !h.MatchesBaseCommit {
			res.ModifiedPaths = append(res.ModifiedPaths, h.Path)
			res.UntrustedPaths = append(res.UntrustedPaths, h.Path)
		} else if !req.TrustWorkspaceExtensions {
			res.UntrustedPaths = append(res.UntrustedPaths, h.Path)
		}
	}

	res.Allowed = len(res.UntrustedPaths) == 0
	return res, nil
}

// CollectAgyWalkDirs returns directories from absWD upward to the nearest VCS
// root (inclusive). If no VCS root marker is found, it returns only [absWD].
func CollectAgyWalkDirs(absWD string) ([]string, string) {
	return collectAgyWalkDirs(absWD)
}

// collectAgyWalkDirs returns directories from absWD upward to the nearest VCS
// root (inclusive). If no VCS root marker is found, it returns only [absWD].
func collectAgyWalkDirs(absWD string) ([]string, string) {
	var chain []string
	cur := absWD
	for depth := 0; depth < maxVCSWalkDepth; depth++ {
		chain = append(chain, cur)
		if hasVCSMarker(cur) {
			return chain, cur
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	// No VCS root found: scan only WorkDir itself (and leave vcsRoot empty so
	// base-commit verification fails closed on any discovered hit).
	return []string{absWD}, ""
}

func hasVCSMarker(dir string) bool {
	for _, marker := range AgyVCSRootMarkers {
		if _, err := os.Lstat(filepath.Join(dir, marker)); err == nil {
			return true
		}
	}
	return false
}

func scanAgyDotDir(dotDir string, addHit func(absPath, kind string, alwaysRefused bool)) error {
	entries, err := os.ReadDir(dotDir)
	if err != nil {
		return fmt.Errorf("read dotdir %q: %w", dotDir, err)
	}
	for _, ent := range entries {
		name := ent.Name()
		low := strings.ToLower(name)
		full := filepath.Join(dotDir, name)
		switch {
		case isAgyExtensionLeafName(low):
			info, lerr := os.Lstat(full)
			if lerr != nil {
				if os.IsNotExist(lerr) {
					continue
				}
				return fmt.Errorf("lstat %q: %w", full, lerr)
			}
			addHit(full, classifyModeKind(info.Mode()), isAgyAlwaysRefusedManifestName(low))
		case low == "plugins", low == "agents":
			alwaysRefused := low == "agents"
			info, lerr := os.Lstat(full)
			if lerr != nil {
				if os.IsNotExist(lerr) {
					continue
				}
				return fmt.Errorf("lstat %q: %w", full, lerr)
			}
			if info.Mode()&os.ModeSymlink != 0 {
				addHit(full, "symlink", alwaysRefused)
				continue
			}
			if !info.IsDir() {
				addHit(full, classifyModeKind(info.Mode()), alwaysRefused)
				continue
			}
			if werr := walkSubdirNoFollow(full, alwaysRefused, addHit); werr != nil {
				return werr
			}
		}
	}
	return nil
}

func walkSubdirNoFollow(root string, alwaysRefused bool, addHit func(absPath, kind string, alwaysRefused bool)) error {
	entries, err := os.ReadDir(root)
	if err != nil {
		return fmt.Errorf("read extension subdir %q: %w", root, err)
	}
	for _, ent := range entries {
		full := filepath.Join(root, ent.Name())
		info, lerr := os.Lstat(full)
		if lerr != nil {
			if os.IsNotExist(lerr) {
				continue
			}
			return fmt.Errorf("lstat %q: %w", full, lerr)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			addHit(full, "symlink", alwaysRefused)
			continue
		}
		if info.IsDir() {
			if werr := walkSubdirNoFollow(full, alwaysRefused, addHit); werr != nil {
				return werr
			}
			continue
		}
		addHit(full, classifyModeKind(info.Mode()), alwaysRefused)
	}
	return nil
}

func classifyModeKind(m os.FileMode) string {
	switch {
	case m&os.ModeSymlink != 0:
		return "symlink"
	case m.IsRegular():
		return "file"
	default:
		return "other"
	}
}

func readRegularFileNoFollow(absPath string, maxBytes int64) ([]byte, error) {
	f, err := os.OpenFile(absPath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%q is not a regular file", absPath)
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("%q exceeds max scan size (%d bytes)", absPath, maxBytes)
	}
	lr := io.LimitReader(f, maxBytes+1)
	data, err := io.ReadAll(lr)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%q exceeds max scan size (%d bytes)", absPath, maxBytes)
	}
	return data, nil
}

func fileMatchesZone1BaseBlob(ctx context.Context, privateGitDir, baseTreeOID, objectFormat, relPath, absPath string) (bool, error) {
	diskBytes, err := readRegularFileNoFollow(absPath, maxHarnessConfigBlobBytes)
	if err != nil {
		return false, err
	}
	blobBytes, exists, err := readZone1BaseRegularBlob(ctx, privateGitDir, baseTreeOID, objectFormat, relPath)
	if err != nil || !exists {
		return false, err
	}
	return bytes.Equal(diskBytes, blobBytes), nil
}

func sanitizedZone1GitEnv(privateGitDir string) []string {
	pathVal := os.Getenv("PATH")
	if strings.TrimSpace(pathVal) == "" {
		pathVal = "/usr/bin:/bin"
	}
	return []string{
		"PATH=" + pathVal,
		"HOME=/nonexistent",
		"GIT_DIR=" + privateGitDir,
		"GIT_NO_REPLACE_OBJECTS=1",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
	}
}

func verifyGitBlobDigest(objectFormat, expectedOID string, data []byte) bool {
	if !isValidHexOID(expectedOID, objectFormat) {
		return false
	}
	h, err := newGitObjectHasher(objectFormat)
	if err != nil {
		return false
	}
	hdr := "blob " + strconv.Itoa(len(data)) + "\x00"
	_, _ = io.WriteString(h, hdr)
	_, _ = h.Write(data)
	return strings.EqualFold(hex.EncodeToString(h.Sum(nil)), expectedOID)
}

func readZone1BaseRegularBlob(ctx context.Context, privateGitDir, baseTreeOID, objectFormat, relPath string) ([]byte, bool, error) {
	if strings.ContainsRune(relPath, 0) || strings.HasPrefix(relPath, "/") || strings.HasPrefix(relPath, "../") || relPath == ".." {
		return nil, false, nil
	}
	priv := strings.TrimSpace(privateGitDir)
	treeRef := strings.TrimSpace(baseTreeOID)
	if priv == "" || treeRef == "" || !isValidHexOID(treeRef, objectFormat) {
		return nil, false, nil
	}
	if info, err := os.Stat(priv); err != nil || !info.IsDir() {
		return nil, false, fmt.Errorf("invalid zone 1 private git dir %q", priv)
	}
	// Defense in depth: Zone 1 private object stores must never carry alternates.
	if _, err := os.Lstat(filepath.Join(priv, "objects", "info", "alternates")); err == nil {
		return nil, false, fmt.Errorf("zone 1 private git dir %q unexpectedly contains alternates", priv)
	}

	gitEnv := sanitizedZone1GitEnv(priv)
	baseGitFlags := []string{"-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null"}

	// Verify entry exists in the Zone 1 base tree AND is a regular file (100644 or 100755),
	// never a symlink (120000) or submodule (160000).
	lsArgs := append(append([]string(nil), baseGitFlags...), "ls-tree", "-z", treeRef, "--", relPath)
	lsCmd := exec.CommandContext(ctx, "git", lsArgs...)
	lsCmd.Env = gitEnv
	lsOut, err := lsCmd.Output()
	if err != nil {
		return nil, false, err
	}
	rec := strings.TrimRight(string(lsOut), "\x00")
	if rec == "" {
		return nil, false, nil
	}
	// Format: "<mode> <type> <oid>\t<path>"
	meta, entryPath, ok := strings.Cut(rec, "\t")
	if !ok || entryPath != relPath {
		return nil, false, nil
	}
	fields := strings.Fields(meta)
	if len(fields) != 3 {
		return nil, false, nil
	}
	mode, objType, blobOID := fields[0], fields[1], fields[2]
	if objType != "blob" || (mode != "100644" && mode != "100755") {
		return nil, false, nil
	}
	if !isValidHexOID(blobOID, objectFormat) {
		return nil, false, fmt.Errorf("invalid base blob OID %q for format %q", blobOID, objectFormat)
	}

	catArgs := append(append([]string(nil), baseGitFlags...), "cat-file", "blob", blobOID)
	catCmd := exec.CommandContext(ctx, "git", catArgs...)
	catCmd.Env = gitEnv
	var stdout bytes.Buffer
	catCmd.Stdout = &stdout
	if err := catCmd.Run(); err != nil {
		return nil, false, err
	}
	if stdout.Len() > maxHarnessConfigBlobBytes {
		return nil, false, fmt.Errorf("base blob %s exceeds max scan size", blobOID)
	}
	blobBytes := stdout.Bytes()
	if !verifyGitBlobDigest(objectFormat, blobOID, blobBytes) {
		return nil, false, fmt.Errorf("base blob %s failed %s digest verification", blobOID, objectFormat)
	}
	return blobBytes, true, nil
}
