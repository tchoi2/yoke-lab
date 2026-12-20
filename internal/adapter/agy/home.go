package agy

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
)

const (
	maxConversationIDLen = 128

	// RelConversationsDir is the relative directory inside $HOME where agy stores
	// SQLite conversation trajectory databases.
	RelConversationsDir = ".gemini/antigravity-cli/conversations"

	// RelTelemetryForceDisabled is the marker file pre-created inside isolated $HOME
	// to reinforce telemetry opt-out.
	RelTelemetryForceDisabled = ".gemini/antigravity-cli/telemetry_force_disabled"

	// RelWorktreesDir is the relative directory inside $HOME where agy creates
	// branch/share subagent git worktrees. Inside bwrap jails, yoke mounts an
	// empty read-only tmpfs mask over this directory.
	RelWorktreesDir = ".gemini/antigravity-cli/worktrees"

	// RelConfigAgentsDir is the relative directory inside $HOME where yoke writes
	// its per-turn policy-compiled custom main agent markdown file.
	RelConfigAgentsDir = ".gemini/config/agents"

	// RelConfigHooksFile is the relative path inside $HOME where yoke writes its
	// per-turn unconditional PreToolUse deny hook config.
	RelConfigHooksFile = ".gemini/config/hooks.json"
)

// ErrInvalidConversationID is returned when a conversation ID fails strict validation.
var ErrInvalidConversationID = errors.New("invalid agy conversation id")

// ValidateConversationID strictly validates an agy conversation ID so it can never
// traverse directories or inject path separators into HOME allowlist or snapshot paths.
func ValidateConversationID(id string) error {
	s := strings.TrimSpace(id)
	if s == "" {
		return fmt.Errorf("%w: empty conversation id", ErrInvalidConversationID)
	}
	if len(s) > maxConversationIDLen {
		return fmt.Errorf("%w: length %d exceeds max %d", ErrInvalidConversationID, len(s), maxConversationIDLen)
	}
	if s != id {
		return fmt.Errorf("%w: leading or trailing whitespace in %q", ErrInvalidConversationID, id)
	}
	if s == "." || s == ".." || strings.Contains(s, "..") {
		return fmt.Errorf("%w: path traversal segment in %q", ErrInvalidConversationID, id)
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
		if !ok {
			return fmt.Errorf("%w: forbidden character %q in %q", ErrInvalidConversationID, c, id)
		}
	}
	return nil
}

// AllowedHomeRelPaths returns the exact allowlisted relative file paths preserved
// under an agent's isolated $HOME across turns and snapshots for pinnedConvID.
// Nothing else under $HOME (no brain/, no conversation_summaries.db, no .gemini/config/,
// no .gemini/antigravity-cli/hooks.json, no .agents/) is ever preserved.
func AllowedHomeRelPaths(pinnedConvID string) ([]string, error) {
	if pinnedConvID == "" {
		return nil, nil
	}
	if err := ValidateConversationID(pinnedConvID); err != nil {
		return nil, err
	}
	return []string{
		path.Join(RelConversationsDir, pinnedConvID+".db"),
		path.Join(RelConversationsDir, pinnedConvID+".db-wal"),
		path.Join(RelConversationsDir, pinnedConvID+".db-shm"),
	}, nil
}

// IsAllowedHomeRelPath reports whether relPath is one of the exact allowlisted
// conversation DB files for pinnedConvID.
func IsAllowedHomeRelPath(relPath, pinnedConvID string) bool {
	if pinnedConvID == "" || ValidateConversationID(pinnedConvID) != nil {
		return false
	}
	norm := strings.ReplaceAll(strings.TrimSpace(relPath), "\\", "/")
	norm = strings.TrimPrefix(norm, "./")
	if norm == "" || strings.HasPrefix(norm, "/") || strings.Contains(norm, "..") {
		return false
	}
	allowed, err := AllowedHomeRelPaths(pinnedConvID)
	if err != nil {
		return false
	}
	for _, a := range allowed {
		if norm == a {
			return true
		}
	}
	return false
}

// WipeIsolatedHomeAllowlist symlink-safely removes every entry under homeDir EXCEPT
// the allowlisted regular conversation DB files for pinnedConvID:
//
//	.gemini/antigravity-cli/conversations/<pinnedConvID>.db{,-wal,-shm}
//
// Any symlink along the ancestor chain (.gemini, antigravity-cli, conversations) or
// at the DB file itself is unlinked and never followed or preserved. After wiping,
// it recreates the required isolated subdirectories and the empty
// telemetry_force_disabled marker file.
func WipeIsolatedHomeAllowlist(homeDir, pinnedConvID string) error {
	cleanHome := cleanAbsPath(homeDir)
	if cleanHome == "" || cleanHome == "/" {
		return fmt.Errorf("wipe isolated home: unsafe home dir %q", homeDir)
	}
	if pinnedConvID != "" {
		if err := ValidateConversationID(pinnedConvID); err != nil {
			return fmt.Errorf("wipe isolated home: %w", err)
		}
	}

	info, err := os.Lstat(cleanHome)
	if err != nil {
		if !os.IsNotExist(err) {
			return fmt.Errorf("lstat isolated home %q: %w", cleanHome, err)
		}
		if merr := os.MkdirAll(cleanHome, 0o700); merr != nil {
			return fmt.Errorf("create isolated home %q: %w", cleanHome, merr)
		}
	} else {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("isolated home %q must not be a symlink", cleanHome)
		}
		if !info.IsDir() {
			return fmt.Errorf("isolated home %q is not a directory", cleanHome)
		}
		if werr := wipeDirExceptChain(cleanHome, pinnedConvID); werr != nil {
			return werr
		}
	}

	// Ensure clean isolated subdirectories and telemetry opt-out marker exist.
	for _, rel := range []string{
		RelConversationsDir,
		".xdg_config",
		".xdg_cache",
	} {
		if err := os.MkdirAll(filepath.Join(cleanHome, filepath.FromSlash(rel)), 0o700); err != nil {
			return fmt.Errorf("prepare isolated home dir %q: %w", rel, err)
		}
	}
	markerPath := filepath.Join(cleanHome, filepath.FromSlash(RelTelemetryForceDisabled))
	if err := os.WriteFile(markerPath, nil, 0o600); err != nil {
		return fmt.Errorf("write telemetry_force_disabled marker: %w", err)
	}
	return nil
}

func wipeDirExceptChain(homeDir, pinnedConvID string) error {
	if pinnedConvID == "" {
		return removeAllChildrenNoFollow(homeDir, "")
	}
	allowedFiles := map[string]bool{
		pinnedConvID + ".db":     true,
		pinnedConvID + ".db-wal": true,
		pinnedConvID + ".db-shm": true,
	}

	// Level 0: homeDir -> keep only real directory ".gemini"
	geminiDir := filepath.Join(homeDir, ".gemini")
	if err := removeAllChildrenNoFollow(homeDir, ".gemini"); err != nil {
		return err
	}
	if !isRealDir(geminiDir) {
		_ = removePathNoFollow(geminiDir)
		return nil
	}

	// Level 1: .gemini -> keep only real directory "antigravity-cli"
	cliDir := filepath.Join(geminiDir, "antigravity-cli")
	if err := removeAllChildrenNoFollow(geminiDir, "antigravity-cli"); err != nil {
		return err
	}
	if !isRealDir(cliDir) {
		_ = removePathNoFollow(cliDir)
		return nil
	}

	// Level 2: .gemini/antigravity-cli -> keep only real directory "conversations"
	convDir := filepath.Join(cliDir, "conversations")
	if err := removeAllChildrenNoFollow(cliDir, "conversations"); err != nil {
		return err
	}
	if !isRealDir(convDir) {
		_ = removePathNoFollow(convDir)
		return nil
	}

	// Level 3: .gemini/antigravity-cli/conversations -> keep ONLY allowlisted regular files.
	entries, err := os.ReadDir(convDir)
	if err != nil {
		return fmt.Errorf("read conversations dir %q: %w", convDir, err)
	}
	for _, ent := range entries {
		full := filepath.Join(convDir, ent.Name())
		info, lerr := os.Lstat(full)
		if lerr != nil {
			if os.IsNotExist(lerr) {
				continue
			}
			return fmt.Errorf("lstat %q: %w", full, lerr)
		}
		if allowedFiles[ent.Name()] && info.Mode().IsRegular() {
			continue
		}
		if rerr := removePathNoFollow(full); rerr != nil {
			return rerr
		}
	}
	return nil
}

func removeAllChildrenNoFollow(dir, keepRealDirName string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("read dir %q: %w", dir, err)
	}
	for _, ent := range entries {
		name := ent.Name()
		full := filepath.Join(dir, name)
		if keepRealDirName != "" && name == keepRealDirName && isRealDir(full) {
			continue
		}
		if err := removePathNoFollow(full); err != nil {
			return err
		}
	}
	return nil
}

func isRealDir(p string) bool {
	info, err := os.Lstat(p)
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeSymlink == 0 && info.IsDir()
}

func removePathNoFollow(p string) error {
	info, err := os.Lstat(p)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("lstat %q before remove: %w", p, err)
	}
	// Unlink symlinks and non-directories directly without following targets.
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		if rerr := os.Remove(p); rerr != nil && !os.IsNotExist(rerr) {
			return fmt.Errorf("remove %q: %w", p, rerr)
		}
		return nil
	}
	// Make directory writable if an agent chmod'd it read-only before removing.
	_ = os.Chmod(p, 0o700)
	entries, err := os.ReadDir(p)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("read dir %q during wipe: %w", p, err)
	}
	for _, ent := range entries {
		if rerr := removePathNoFollow(filepath.Join(p, ent.Name())); rerr != nil {
			return rerr
		}
	}
	if rerr := os.Remove(p); rerr != nil && !os.IsNotExist(rerr) {
		return fmt.Errorf("remove dir %q: %w", p, rerr)
	}
	return nil
}

// SessionArtifacts holds the per-turn host files materialized outside both
// isolated HOME and the workspace.
type SessionArtifacts struct {
	Dir            string
	SettingsPath   string
	DenyScriptPath string
	Cleanup        func()
}

// WriteSessionArtifacts writes compiled agy settings JSON (0600) and the static
// unconditional PreToolUse deny hook script (0500) to a fresh temp directory
// guaranteed to lie outside both isolatedHome and workDir.
func WriteSessionArtifacts(settingsJSON, isolatedHome, workDir string) (SessionArtifacts, error) {
	dir, err := os.MkdirTemp("", "yoke-agy-settings-*")
	if err != nil {
		return SessionArtifacts{}, fmt.Errorf("create agy settings temp dir: %w", err)
	}
	_ = os.Chmod(dir, 0o700)
	cleanDir := cleanAbsPath(dir)
	cleanHome := cleanAbsPath(isolatedHome)
	cleanWork := cleanAbsPath(workDir)
	if (cleanHome != "" && pathWithin(cleanDir, cleanHome)) || (cleanWork != "" && pathWithin(cleanDir, cleanWork)) {
		_ = os.RemoveAll(dir)
		return SessionArtifacts{}, fmt.Errorf("agy settings temp dir %q overlaps isolated HOME or workspace", cleanDir)
	}
	settingsPath := filepath.Join(cleanDir, "settings.json")
	if err := os.WriteFile(settingsPath, []byte(settingsJSON), 0o600); err != nil {
		_ = os.RemoveAll(dir)
		return SessionArtifacts{}, fmt.Errorf("write agy settings file: %w", err)
	}
	_ = os.Chmod(settingsPath, 0o600)

	denyScriptPath := filepath.Join(cleanDir, "deny-subagent.sh")
	if err := os.WriteFile(denyScriptPath, []byte(PreToolUseDenyScriptBody), 0o500); err != nil {
		_ = os.RemoveAll(dir)
		return SessionArtifacts{}, fmt.Errorf("write agy PreToolUse deny script: %w", err)
	}
	_ = os.Chmod(denyScriptPath, 0o500)

	return SessionArtifacts{
		Dir:            cleanDir,
		SettingsPath:   settingsPath,
		DenyScriptPath: denyScriptPath,
		Cleanup:        func() { _ = os.RemoveAll(cleanDir) },
	}, nil
}

// WriteSessionSettingsFile writes compiled agy settings JSON to a fresh mode-0600
// file in a temporary directory guaranteed to lie outside both isolatedHome and workDir.
// Callers must invoke the returned cleanup function once the agy process exits.
func WriteSessionSettingsFile(settingsJSON, isolatedHome, workDir string) (settingsPath string, cleanup func(), err error) {
	art, err := WriteSessionArtifacts(settingsJSON, isolatedHome, workDir)
	if err != nil {
		return "", nil, err
	}
	return art.SettingsPath, art.Cleanup, nil
}

// WriteIsolatedHomeGuardFiles writes yoke's per-turn custom main agent file
// (`<HOME>/.gemini/config/agents/<agentName>.md`) and unconditional PreToolUse
// deny hooks config (`<HOME>/.gemini/config/hooks.json`) into the freshly wiped
// isolated HOME directory.
func WriteIsolatedHomeGuardFiles(isolatedHome, agentName string, tools []string, denyScriptPath string) (agentFilePath, hooksFilePath string, err error) {
	cleanHome := cleanAbsPath(isolatedHome)
	if cleanHome == "" || cleanHome == "/" {
		return "", "", fmt.Errorf("write agy home guard files: unsafe home dir %q", isolatedHome)
	}
	if err := ValidateConversationID(agentName); err != nil {
		return "", "", fmt.Errorf("write agy home guard files: invalid agent name: %w", err)
	}
	agentsDir := filepath.Join(cleanHome, filepath.FromSlash(RelConfigAgentsDir))
	if err := os.MkdirAll(agentsDir, 0o700); err != nil {
		return "", "", fmt.Errorf("create agy config agents dir: %w", err)
	}
	agentFilePath = filepath.Join(agentsDir, agentName+".md")
	agentMD := RenderCustomMainAgentMarkdown(agentName, tools)
	if err := os.WriteFile(agentFilePath, []byte(agentMD), 0o400); err != nil {
		return "", "", fmt.Errorf("write agy custom main agent file: %w", err)
	}
	_ = os.Chmod(agentFilePath, 0o400)

	hooksJSON, err := RenderPreToolUseDenyHooksJSON(denyScriptPath)
	if err != nil {
		return "", "", err
	}
	hooksFilePath = filepath.Join(cleanHome, filepath.FromSlash(RelConfigHooksFile))
	if err := os.WriteFile(hooksFilePath, []byte(hooksJSON), 0o400); err != nil {
		return "", "", fmt.Errorf("write agy PreToolUse hooks file: %w", err)
	}
	_ = os.Chmod(hooksFilePath, 0o400)
	return agentFilePath, hooksFilePath, nil
}

func sanitizeAgentDirName(agentID string) string {
	id := strings.TrimSpace(agentID)
	if id == "" {
		id = "agent"
	}
	var sb strings.Builder
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			sb.WriteRune(r)
		} else {
			sb.WriteByte('_')
		}
	}
	sum := sha256.Sum256([]byte(id))
	return sb.String() + "-" + hex.EncodeToString(sum[:6])
}

const (
	relAgyCLIDir     = ".gemini/antigravity-cli"
	oauthTokenFile   = "antigravity-oauth-token"
	installIDFile    = "installation_id"
	jetskiStateFile  = "jetski_state.pbtxt"
	maxOAuthFileSize = 64 * 1024
)

// SeedIsolatedHomeOAuth symlink-safely copies the host user's Antigravity OAuth
// session files (`antigravity-oauth-token`, and optional `installation_id` /
// `jetski_state.pbtxt`) into `<isolatedHome>/.gemini/antigravity-cli/` with mode
// 0600 so local headless `agy` runs can use personal/Workspace subscription quota
// without exposing the rest of the host $HOME.
func SeedIsolatedHomeOAuth(hostHomeDir, isolatedHome string) error {
	cleanHost := cleanAbsPath(hostHomeDir)
	if cleanHost == "" || cleanHost == "/" {
		h, err := os.UserHomeDir()
		if err != nil || strings.TrimSpace(h) == "" {
			return fmt.Errorf("seed agy host oauth: resolve host home: %w", err)
		}
		cleanHost = cleanAbsPath(h)
	}
	cleanIso := cleanAbsPath(isolatedHome)
	if cleanIso == "" || cleanIso == "/" || cleanIso == cleanHost {
		return fmt.Errorf("seed agy host oauth: unsafe isolated home %q", isolatedHome)
	}

	srcDir := filepath.Join(cleanHost, filepath.FromSlash(relAgyCLIDir))
	dstDir := filepath.Join(cleanIso, filepath.FromSlash(relAgyCLIDir))
	if err := os.MkdirAll(dstDir, 0o700); err != nil {
		return fmt.Errorf("seed agy host oauth: mkdir %q: %w", dstDir, err)
	}

	for _, entry := range []struct {
		name     string
		required bool
	}{
		{oauthTokenFile, true},
		{installIDFile, false},
		{jetskiStateFile, false},
	} {
		srcPath := filepath.Join(srcDir, entry.name)
		data, err := readRegularNoSymlink(srcPath, maxOAuthFileSize)
		if err != nil {
			if os.IsNotExist(err) && !entry.required {
				continue
			}
			return fmt.Errorf("seed agy host oauth (%s): %w", entry.name, err)
		}
		if entry.required && len(strings.TrimSpace(string(data))) == 0 {
			return fmt.Errorf("seed agy host oauth: %s is empty", srcPath)
		}
		dstPath := filepath.Join(dstDir, entry.name)
		if linfo, lerr := os.Lstat(dstPath); lerr == nil && linfo.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("seed agy host oauth: destination %q is a symlink", dstPath)
		}
		if err := os.WriteFile(dstPath, data, 0o600); err != nil {
			return fmt.Errorf("seed agy host oauth: write %q: %w", dstPath, err)
		}
		_ = os.Chmod(dstPath, 0o600)
	}
	return nil
}

// SyncBackRefreshedOAuthToken atomically copies `<isolatedHome>/.gemini/antigravity-cli/antigravity-oauth-token`
// back to `<hostHomeDir>/.gemini/antigravity-cli/antigravity-oauth-token` when `agy`
// refreshed the OAuth token during a turn, so subsequent turns and interactive CLI
// sessions do not see a stale refresh token.
func SyncBackRefreshedOAuthToken(hostHomeDir, isolatedHome string) error {
	cleanHost := cleanAbsPath(hostHomeDir)
	if cleanHost == "" || cleanHost == "/" {
		h, err := os.UserHomeDir()
		if err != nil || strings.TrimSpace(h) == "" {
			return err
		}
		cleanHost = cleanAbsPath(h)
	}
	cleanIso := cleanAbsPath(isolatedHome)
	if cleanIso == "" || cleanIso == "/" || cleanIso == cleanHost {
		return nil
	}

	isoTokPath := filepath.Join(cleanIso, filepath.FromSlash(relAgyCLIDir), oauthTokenFile)
	newBytes, err := readRegularNoSymlink(isoTokPath, maxOAuthFileSize)
	if err != nil || len(strings.TrimSpace(string(newBytes))) == 0 {
		return nil
	}

	hostDir := filepath.Join(cleanHost, filepath.FromSlash(relAgyCLIDir))
	hostTokPath := filepath.Join(hostDir, oauthTokenFile)
	if linfo, lerr := os.Lstat(hostTokPath); lerr == nil && linfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("sync agy oauth token: host token %q is a symlink", hostTokPath)
	}
	if oldBytes, rerr := readRegularNoSymlink(hostTokPath, maxOAuthFileSize); rerr == nil && string(oldBytes) == string(newBytes) {
		return nil
	}

	tmp, err := os.CreateTemp(hostDir, ".antigravity-oauth-token.tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(newBytes); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, hostTokPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func readRegularNoSymlink(p string, maxBytes int64) ([]byte, error) {
	info, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing symlink %q", p)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file %q", p)
	}
	if maxBytes > 0 && info.Size() > maxBytes {
		return nil, fmt.Errorf("file %q exceeds %d bytes", p, maxBytes)
	}
	return os.ReadFile(p)
}

// NormalizeOAuthModelID translates YOKE / AgentSpec model shorthands (such as
// "sonnet", "opus", "gemini-4-neon", or "agy/gemini-4-carbon") + effort into the
// canonical Antigravity CLI model IDs accepted by first-party OAuth sessions.
// Already-qualified Antigravity model IDs pass through unchanged.
func NormalizeOAuthModelID(model, effort string) string {
	m := strings.TrimSpace(model)
	if lower := strings.ToLower(m); strings.HasPrefix(lower, "agy/") {
		m = strings.TrimSpace(m[4:])
	}
	low := strings.ToLower(m)
	eff := normalizeAgyEffortTier(effort)

	clampLowMedHigh := func(def string) string {
		switch eff {
		case "low", "medium", "high":
			return eff
		case "xhigh":
			return "high"
		default:
			return def
		}
	}
	clampNeon := func(def string) string {
		switch eff {
		case "low", "medium", "high", "xhigh":
			return eff
		default:
			return def
		}
	}

	switch low {
	case "", "neon", "gemini-4-neon":
		return "gemini-4-neon-" + clampNeon("high")
	case "carbon", "gemini-4-carbon":
		return "gemini-4-carbon-" + clampLowMedHigh("high")
	case "hydrogen", "gemini-4-hydrogen", "flash", "gemini-3.8-flash", "gemini-2.5-flash":
		return "gemini-4-hydrogen-" + clampNeon("medium")
	case "helium", "gemini-helium":
		return "gemini-helium-" + clampNeon("high")
	case "orchestrator-neon", "gemini-pro-orchestrator-neon":
		return "gemini-pro-orchestrator-neon"
	case "orchestrator", "orchestrator-carbon", "gemini-pro-orchestrator":
		return "gemini-pro-orchestrator"
	case "sonnet", "claude-sonnet", "claude-sonnet-4-6", "anthropic/claude-sonnet-4-6", "claude-sonnet-5-5":
		return "claude-sonnet-5-5-" + clampLowMedHigh("high")
	case "opus", "claude-opus", "claude-opus-4-6", "anthropic/claude-opus-4-6", "claude-opus-5-5":
		return "claude-opus-5-5-" + clampLowMedHigh("high")
	case "gemini-3.1-pro", "gemini-2.5-pro":
		return "gemini-4-neon-" + clampNeon("high")
	default:
		return m
	}
}

func normalizeAgyEffortTier(effort string) string {
	switch strings.ToLower(strings.TrimSpace(effort)) {
	case "minimal", "none", "low":
		return "low"
	case "med", "medium":
		return "medium"
	case "high":
		return "high"
	case "xhigh", "extra", "max":
		return "xhigh"
	default:
		return ""
	}
}
