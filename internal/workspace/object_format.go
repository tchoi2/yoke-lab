package workspace

import (
	"bytes"
	"context"
	"crypto/sha1" //nolint:gosec // Intentional legacy git sha1 object format support only.
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/tchoi2/tawl/internal/executor"
)

const (
	minSHA256GitMajor = 2
	minSHA256GitMinor = 29
)

// validateObjectFormat validates a git object format string ("sha1" or "sha256").
func validateObjectFormat(format string) (string, error) {
	switch strings.TrimSpace(format) {
	case ObjectFormatSHA1:
		return ObjectFormatSHA1, nil
	case ObjectFormatSHA256:
		return ObjectFormatSHA256, nil
	default:
		return "", fmt.Errorf("%w: unsupported object format %q", ErrObjectFormatMismatch, format)
	}
}

// gitInitObjectFormatArgs returns the extra `git init` flag required for objectFormat.
// For sha256 it returns ["--object-format=sha256"]. For sha1 it returns nil so older
// git binaries (< 2.29, which reject --object-format with exit 129) initialize sha1 cleanly.
func gitInitObjectFormatArgs(objectFormat string) ([]string, error) {
	fmtName, err := validateObjectFormat(objectFormat)
	if err != nil {
		return nil, err
	}
	if fmtName == ObjectFormatSHA256 {
		return []string{"--object-format=sha256"}, nil
	}
	return nil, nil
}

// newGitObjectHasher returns the hash.Hash matching a validated git object format.
// This is the sole production site selecting between legacy sha1 and sha256 git hashing.
func newGitObjectHasher(objectFormat string) (hash.Hash, error) {
	switch strings.TrimSpace(objectFormat) {
	case ObjectFormatSHA1:
		return sha1.New(), nil //nolint:gosec // Git sha1 object format requires SHA-1 blob hashing.
	case ObjectFormatSHA256:
		return sha256.New(), nil
	default:
		return nil, fmt.Errorf("%w: unsupported object format %q", ErrObjectFormatMismatch, objectFormat)
	}
}

// objectFormatOIDHexLen returns the full hex OID length for a git object format.
func objectFormatOIDHexLen(objectFormat string) (int, error) {
	switch strings.TrimSpace(objectFormat) {
	case ObjectFormatSHA1:
		return 2 * sha1.Size, nil
	case ObjectFormatSHA256:
		return 2 * sha256.Size, nil
	default:
		return 0, fmt.Errorf("%w: unsupported object format %q", ErrObjectFormatMismatch, objectFormat)
	}
}

// IsValidHexOID reports whether oid is a well-formed lowercase hex git OID for objectFormat.
func IsValidHexOID(oid, objectFormat string) bool {
	return isValidHexOID(oid, objectFormat)
}

// isValidHexOID reports whether oid is a well-formed lowercase hex git OID for objectFormat.
func isValidHexOID(oid, objectFormat string) bool {
	wantLen, err := objectFormatOIDHexLen(objectFormat)
	if err != nil || len(oid) != wantLen {
		return false
	}
	for i := 0; i < len(oid); i++ {
		c := oid[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// isGitExitAnswer reports whether err came from a git process that actually executed
// and exited with a normal git status code (NOT a spawn failure, signal kill, or
// shell exec error like 126/127/137).
func isGitExitAnswer(err error) (exitCode int, lowerMsg string, ok bool) {
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		return 0, "", false
	}
	code := exitErr.ExitCode()
	if code <= 0 || code == 126 || code == 127 || code == 137 {
		return code, "", false
	}
	return code, strings.ToLower(err.Error()), true
}

func isGitDefiniteError(err error, needles ...string) bool {
	_, lower, ok := isGitExitAnswer(err)
	if !ok {
		return false
	}
	for _, n := range needles {
		if strings.Contains(lower, n) {
			return true
		}
	}
	return false
}

func isGitUnrecognizedOptionError(err error) bool {
	code, lower, ok := isGitExitAnswer(err)
	if !ok {
		return false
	}
	if code == 129 {
		return true
	}
	return strings.Contains(lower, "unknown option") ||
		strings.Contains(lower, "unrecognized") ||
		strings.Contains(lower, "usage: git")
}

// ParseGitVersion parses `git --version` output (e.g. "git version 2.43.0" or
// "git version 2.39.5 (Apple Git-154)") into its major and minor version numbers.
func ParseGitVersion(raw string) (major, minor int, ok bool) {
	for _, field := range strings.Fields(raw) {
		parts := strings.Split(field, ".")
		if len(parts) < 2 {
			continue
		}
		maj, err1 := strconv.Atoi(parts[0])
		minStr := parts[1]
		for i := 0; i < len(minStr); i++ {
			if minStr[i] < '0' || minStr[i] > '9' {
				minStr = minStr[:i]
				break
			}
		}
		if minStr == "" {
			continue
		}
		minVal, err2 := strconv.Atoi(minStr)
		if err1 == nil && err2 == nil && maj >= 0 && minVal >= 0 {
			return maj, minVal, true
		}
	}
	return 0, 0, false
}

func gitVersionSupportsSHA256(major, minor int) bool {
	return major > minSHA256GitMajor || (major == minSHA256GitMajor && minor >= minSHA256GitMinor)
}

// CheckHostGitVersion queries the host `git --version` binary.
func CheckHostGitVersion(ctx context.Context) (major, minor int, raw string, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	out, err := runGit(ctx, "", nil, nil, "--version")
	if err != nil {
		return 0, 0, "", fmt.Errorf("check host git version: %w", err)
	}
	raw = strings.TrimSpace(string(out))
	major, minor, ok := ParseGitVersion(raw)
	if !ok {
		return 0, 0, raw, fmt.Errorf("parse host git version %q", raw)
	}
	return major, minor, raw, nil
}

// CheckHostGitSupportsFormat verifies the host git binary supports objectFormat.
// Only a successfully parsed git version below 2.29 returns ErrGitVersionUnsupported;
// exec/spawn/IO failures stay untyped (transient).
func CheckHostGitSupportsFormat(ctx context.Context, objectFormat string) error {
	fmtName, err := validateObjectFormat(objectFormat)
	if err != nil {
		return err
	}
	if fmtName == ObjectFormatSHA1 {
		return nil
	}
	major, minor, raw, err := CheckHostGitVersion(ctx)
	if err != nil {
		return err
	}
	if !gitVersionSupportsSHA256(major, minor) {
		return fmt.Errorf("%w: host %s cannot handle %s repositories (requires git >= %d.%d)",
			ErrGitVersionUnsupported, raw, fmtName, minSHA256GitMajor, minSHA256GitMinor)
	}
	return nil
}

// ValidateHostGitForPersistedWorkspaces checks the host git version at daemon start.
// If any persisted workspace manifest under dirs requires sha256 and host git < 2.29,
// it fails closed with ErrGitVersionUnsupported. It also returns a non-empty warning
// when host git < 2.29 even if no sha256 workspaces exist yet.
func ValidateHostGitForPersistedWorkspaces(ctx context.Context, dirs ...string) (warning string, err error) {
	major, minor, raw, verr := CheckHostGitVersion(ctx)
	if verr != nil {
		return "", verr
	}
	if gitVersionSupportsSHA256(major, minor) {
		return "", nil
	}
	for _, dir := range dirs {
		dir = strings.TrimSpace(dir)
		if dir == "" {
			continue
		}
		entries, rerr := os.ReadDir(dir)
		if rerr != nil {
			continue
		}
		for _, ent := range entries {
			if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".manifest.json") {
				continue
			}
			rawManifest, merr := os.ReadFile(filepath.Join(dir, ent.Name()))
			if merr != nil {
				continue
			}
			var hdr struct {
				WorkspaceID  string `json:"workspace_id"`
				ObjectFormat string `json:"object_format"`
			}
			if json.Unmarshal(rawManifest, &hdr) == nil && strings.TrimSpace(hdr.ObjectFormat) == ObjectFormatSHA256 {
				return "", fmt.Errorf("%w: persisted sha256 workspace %q requires git >= %d.%d, but host has %s",
					ErrGitVersionUnsupported, hdr.WorkspaceID, minSHA256GitMajor, minSHA256GitMinor, raw)
			}
		}
	}
	return fmt.Sprintf("host %s is older than %d.%d; sha256 git repositories will be rejected",
		raw, minSHA256GitMajor, minSHA256GitMinor), nil
}

// detectRepoObjectFormat detects a source repository's git object format ONCE at Materialize.
// Wraps as permanent sentinels (ErrRepoNotFound, ErrGitVersionUnsupported, ErrUnsafeRestore)
// ONLY when the filesystem or git actually answers with a definite negative; transient
// exec/spawn/IO failures remain untyped.
// DetectRepoObjectFormat detects a local git repository's object format ("sha1" or "sha256").
func DetectRepoObjectFormat(ctx context.Context, repoPath string) (string, error) {
	return detectRepoObjectFormat(ctx, repoPath, false)
}

func detectRepoObjectFormat(ctx context.Context, repoPath string, disableNoReplace bool) (string, error) {
	info, err := os.Stat(repoPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("%w: %s", ErrRepoNotFound, repoPath)
		}
		return "", fmt.Errorf("stat repo %q: %w", repoPath, err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("%w: %s is not a directory", ErrRepoNotFound, repoPath)
	}
	if _, err := runGitWithOpts(ctx, repoPath, nil, nil, disableNoReplace, "rev-parse", "--git-dir"); err != nil {
		if isGitDefiniteError(err, "not a git repository") {
			return "", fmt.Errorf("%w: %s: %v", ErrRepoNotFound, repoPath, err)
		}
		return "", fmt.Errorf("inspect git repo %q: %w", repoPath, err)
	}
	out, err := runGitWithOpts(ctx, repoPath, nil, nil, disableNoReplace, "rev-parse", "--show-object-format")
	if err != nil {
		// Older git (< 2.29) does not understand --show-object-format (exits 129 or prints usage).
		// Only inspect config when git definitely rejected the option; otherwise keep exec/IO error transient.
		if !isGitUnrecognizedOptionError(err) && !strings.Contains(strings.TrimSpace(string(out)), "--show-object-format") {
			return "", fmt.Errorf("detect git object format in %q: %w", repoPath, err)
		}
		cfgOut, cerr := runGitWithOpts(ctx, repoPath, nil, nil, disableNoReplace, "config", "--get", "extensions.objectformat")
		if cerr != nil {
			// `git config --get` exits 1 when the key is simply absent (standard sha1 repo).
			if code, _, ok := isGitExitAnswer(cerr); ok && code == 1 {
				return ObjectFormatSHA1, nil
			}
			return "", fmt.Errorf("read extensions.objectformat in %q: %w", repoPath, cerr)
		}
		cfgFmt := strings.TrimSpace(string(cfgOut))
		if cfgFmt == ObjectFormatSHA256 {
			return "", fmt.Errorf("%w: repository %q uses sha256 but host git does not support --show-object-format (requires git >= %d.%d)",
				ErrGitVersionUnsupported, repoPath, minSHA256GitMajor, minSHA256GitMinor)
		}
		if cfgFmt != "" && cfgFmt != ObjectFormatSHA1 {
			return "", fmt.Errorf("%w: unsupported git object format %q in %q", ErrUnsafeRestore, cfgFmt, repoPath)
		}
		return ObjectFormatSHA1, nil
	}
	got := strings.TrimSpace(string(out))
	if got == "" || got == "--show-object-format" {
		// Older git (< 2.29) echoes unknown rev-parse flags to stdout and exits 0.
		if got == "--show-object-format" {
			cfgOut, cerr := runGitWithOpts(ctx, repoPath, nil, nil, disableNoReplace, "config", "--get", "extensions.objectformat")
			if cerr == nil {
				cfgFmt := strings.TrimSpace(string(cfgOut))
				if cfgFmt == ObjectFormatSHA256 {
					return "", fmt.Errorf("%w: repository %q uses sha256 (requires git >= %d.%d)",
						ErrGitVersionUnsupported, repoPath, minSHA256GitMajor, minSHA256GitMinor)
				}
				if cfgFmt != "" && cfgFmt != ObjectFormatSHA1 {
					return "", fmt.Errorf("%w: unsupported git object format %q in %q", ErrUnsafeRestore, cfgFmt, repoPath)
				}
			}
		}
		return ObjectFormatSHA1, nil
	}
	switch got {
	case ObjectFormatSHA1:
		return ObjectFormatSHA1, nil
	case ObjectFormatSHA256:
		if err := CheckHostGitSupportsFormat(ctx, ObjectFormatSHA256); err != nil {
			return "", err
		}
		return ObjectFormatSHA256, nil
	default:
		return "", fmt.Errorf("%w: unsupported git object format %q in %q", ErrUnsafeRestore, got, repoPath)
	}
}

// verifyStoreObjectFormat verifies that gitDir's on-disk object format matches expectedFormat.
// Never converts. Returns ErrObjectFormatMismatch ONLY when git actually answers with a
// mismatched format; exec/spawn/IO errors remain untyped (transient).
func verifyStoreObjectFormat(ctx context.Context, gitDir, expectedFormat string, disableNoReplace bool) error {
	want, err := validateObjectFormat(expectedFormat)
	if err != nil {
		return err
	}
	if want == ObjectFormatSHA256 {
		if err := CheckHostGitSupportsFormat(ctx, ObjectFormatSHA256); err != nil {
			return err
		}
	}
	out, err := runGitWithOpts(ctx, "", []string{"GIT_DIR=" + gitDir}, nil, disableNoReplace, "rev-parse", "--show-object-format")
	if err != nil {
		if !isGitUnrecognizedOptionError(err) && !strings.Contains(strings.TrimSpace(string(out)), "--show-object-format") {
			return fmt.Errorf("verify git store %q object format: %w", gitDir, err)
		}
		cfgOut, cerr := runGitWithOpts(ctx, "", []string{"GIT_DIR=" + gitDir}, nil, disableNoReplace, "config", "--get", "extensions.objectformat")
		if cerr != nil {
			if code, _, ok := isGitExitAnswer(cerr); ok && code == 1 {
				if want != ObjectFormatSHA1 {
					return fmt.Errorf("%w: git store %q has object format %q, workspace requires %q", ErrObjectFormatMismatch, gitDir, ObjectFormatSHA1, want)
				}
				return nil
			}
			return fmt.Errorf("read extensions.objectformat for %q: %w", gitDir, cerr)
		}
		cfgFmt := strings.TrimSpace(string(cfgOut))
		if cfgFmt == "" {
			cfgFmt = ObjectFormatSHA1
		}
		if cfgFmt != want {
			return fmt.Errorf("%w: git store %q has object format %q, expected %q", ErrObjectFormatMismatch, gitDir, cfgFmt, want)
		}
		return nil
	}
	got := strings.TrimSpace(string(out))
	if got == "" || got == "--show-object-format" {
		got = ObjectFormatSHA1
	}
	if got != want {
		return fmt.Errorf("%w: git store %q has object format %q, workspace requires %q", ErrObjectFormatMismatch, gitDir, got, want)
	}
	return nil
}

// inspectBundleObjectFormat parses a git bundle header (v2 or v3) and returns its
// declared object format ("sha1" or "sha256").
func inspectBundleObjectFormat(bundleBytes []byte) (string, error) {
	if len(bundleBytes) == 0 {
		return "", fmt.Errorf("%w: empty git bundle", ErrObjectFormatMismatch)
	}
	firstNL := bytes.IndexByte(bundleBytes, '\n')
	if firstNL < 0 {
		return "", fmt.Errorf("%w: malformed git bundle header", ErrObjectFormatMismatch)
	}
	header := strings.TrimRight(string(bundleBytes[:firstNL]), "\r")
	switch header {
	case "# v2 git bundle":
		return ObjectFormatSHA1, nil
	case "# v3 git bundle":
		rest := bundleBytes[firstNL+1:]
		fmtFound := ObjectFormatSHA1
		for len(rest) > 0 {
			nl := bytes.IndexByte(rest, '\n')
			var line string
			if nl < 0 {
				line = strings.TrimRight(string(rest), "\r")
				rest = nil
			} else {
				line = strings.TrimRight(string(rest[:nl]), "\r")
				rest = rest[nl+1:]
			}
			if !strings.HasPrefix(line, "@") {
				break
			}
			if val, ok := strings.CutPrefix(line, "@object-format="); ok {
				valid, err := validateObjectFormat(val)
				if err != nil {
					return "", fmt.Errorf("%w: unsupported bundle capability %q", ErrObjectFormatMismatch, line)
				}
				fmtFound = valid
			}
		}
		return fmtFound, nil
	default:
		return "", fmt.Errorf("%w: unrecognized git bundle header %q", ErrObjectFormatMismatch, header)
	}
}

// verifyBundleObjectFormat ensures bundleBytes matches expectedFormat (and v3 for sha256).
func verifyBundleObjectFormat(bundleBytes []byte, expectedFormat string) error {
	want, err := validateObjectFormat(expectedFormat)
	if err != nil {
		return err
	}
	got, err := inspectBundleObjectFormat(bundleBytes)
	if err != nil {
		return err
	}
	if got != want {
		return fmt.Errorf("%w: git bundle has object format %q, workspace requires %q", ErrObjectFormatMismatch, got, want)
	}
	return nil
}

// verifyBundleHasNoPrerequisites inspects a git bundle header (strictly up to the first
// blank line terminating the header) and rejects any bundle declaring a `-<oid>`
// prerequisite line. Non-thin bundles stored as standalone rehydration artifacts MUST be
// self-contained so Rehydrate into a fresh empty sandbox never fails on missing commits.
func verifyBundleHasNoPrerequisites(bundleBytes []byte) error {
	if len(bundleBytes) == 0 {
		return fmt.Errorf("empty git bundle")
	}
	firstNL := bytes.IndexByte(bundleBytes, '\n')
	if firstNL < 0 {
		return fmt.Errorf("malformed git bundle header")
	}
	rest := bundleBytes[firstNL+1:]
	for len(rest) > 0 {
		nl := bytes.IndexByte(rest, '\n')
		var line string
		if nl < 0 {
			line = strings.TrimRight(string(rest), "\r")
			rest = nil
		} else {
			line = strings.TrimRight(string(rest[:nl]), "\r")
			rest = rest[nl+1:]
		}
		if line == "" {
			// Blank line terminates the bundle header; binary packfile follows.
			return nil
		}
		if strings.HasPrefix(line, "-") {
			return fmt.Errorf("non-thin git bundle declares prerequisite %q and is not self-contained", line)
		}
	}
	return fmt.Errorf("malformed git bundle header: missing blank terminator line")
}

// checkRemoteGitSupportsFormat checks whether git inside the remote sandbox supports objectFormat.
// Only a successfully parsed git version below 2.29 returns ErrGitVersionUnsupported;
// non-zero exit codes (e.g. 126/127/137 during container cold start) and exec failures
// remain untyped so they are retried as transient errors.
func checkRemoteGitSupportsFormat(ctx context.Context, ex executor.WorkspaceExecutor, remoteWorkDir, objectFormat string) error {
	fmtName, err := validateObjectFormat(objectFormat)
	if err != nil {
		return err
	}
	if fmtName == ObjectFormatSHA1 {
		return nil
	}
	resp, err := ex.Exec(ctx, executor.ExecReq{
		Cwd:  remoteWorkDir,
		Argv: []string{"git", "--version"},
		Env:  hardenedRemoteGitEnv,
	})
	if err != nil {
		return fmt.Errorf("check remote git version: %w", err)
	}
	if resp.ExitCode != 0 {
		return fmt.Errorf("remote git --version exited %d: %s",
			resp.ExitCode, strings.TrimSpace(resp.Stderr+resp.Stdout))
	}
	raw := strings.TrimSpace(resp.Stdout)
	major, minor, ok := ParseGitVersion(raw)
	if !ok {
		return fmt.Errorf("cannot parse remote git version %q", raw)
	}
	if !gitVersionSupportsSHA256(major, minor) {
		return fmt.Errorf("%w: remote sandbox %s does not support %s repositories (requires git >= %d.%d)",
			ErrGitVersionUnsupported, raw, fmtName, minSHA256GitMajor, minSHA256GitMinor)
	}
	return nil
}
