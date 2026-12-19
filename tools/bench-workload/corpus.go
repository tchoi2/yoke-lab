package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/BurntSushi/toml"
)

// CorpusManifest represents bench/corpus.toml (proposal Section 4.1).
type CorpusManifest struct {
	Repos     []RepoEntry      `toml:"repo"`
	Changelog []ChangelogEntry `toml:"changelog"`

	// Derived metadata populated by LoadCorpusManifest.
	ManifestPath   string `toml:"-"`
	ManifestDir    string `toml:"-"`
	ManifestSHA256 string `toml:"-"`
}

// ChangelogEntry records candidate replacements or corpus freeze decisions (proposal Section 4.1).
type ChangelogEntry struct {
	Date        string `toml:"date"`
	RepoID      string `toml:"repo_id"`
	Action      string `toml:"action"`
	Previous    string `toml:"previous,omitempty"`
	Replacement string `toml:"replacement,omitempty"`
	Reason      string `toml:"reason"`
}

// RepoEntry describes one pinned public open-source corpus repository.
type RepoEntry struct {
	ID             string            `toml:"id"`
	URL            string            `toml:"url"`
	Tag            string            `toml:"tag"`
	SHA            string            `toml:"sha"`
	BaseSHA        string            `toml:"base_sha"`
	Ecosystem      string            `toml:"ecosystem"`
	Tier           string            `toml:"tier"`
	Trace          string            `toml:"trace"`
	Lockfile       string            `toml:"lockfile"`
	LockfileSHA256 string            `toml:"lockfile_sha256"`
	SparsePaths    []string          `toml:"sparse_paths"`
	Toolchain      map[string]string `toml:"toolchain"`
	Build          []string          `toml:"build"`
	TestOne        []string          `toml:"test_one"`
	TestAll        []string          `toml:"test_all"`
	Lint           []string          `toml:"lint"`
	Measured       map[string]any    `toml:"measured"`
	Notes          string            `toml:"notes"`
}

var allowedPublicHosts = map[string]bool{
	"github.com":     true,
	"gitlab.com":     true,
	"codeberg.org":   true,
	"git.kernel.org": true,
}

// LoadCorpusManifest reads, parses, and validates a corpus manifest TOML file.
func LoadCorpusManifest(path string) (*CorpusManifest, error) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve corpus path %q: %w", path, err)
	}
	raw, err := os.ReadFile(absPath)
	if err != nil {
		return nil, fmt.Errorf("read corpus manifest %q: %w", absPath, err)
	}
	var m CorpusManifest
	md, err := toml.Decode(string(raw), &m)
	if err != nil {
		return nil, fmt.Errorf("parse corpus manifest %q: %w", absPath, err)
	}
	if undec := md.Undecoded(); len(undec) > 0 {
		return nil, fmt.Errorf("corpus manifest %q has unknown fields: %v", absPath, undec)
	}
	sum := sha256.Sum256(raw)
	m.ManifestPath = absPath
	m.ManifestDir = filepath.Dir(absPath)
	m.ManifestSHA256 = hex.EncodeToString(sum[:])

	if err := m.Validate(); err != nil {
		return nil, err
	}
	return &m, nil
}

// Validate enforces the public-corpus-only, SHA-pinned, and lockfile-digest invariants.
func (m *CorpusManifest) Validate() error {
	if len(m.Repos) == 0 {
		return fmt.Errorf("corpus manifest must define at least one [[repo]] entry")
	}
	seen := make(map[string]bool, len(m.Repos))
	for i, r := range m.Repos {
		if err := validateRepoEntry(r, m.ManifestDir); err != nil {
			return fmt.Errorf("corpus repo[%d] (%q): %w", i, r.ID, err)
		}
		if seen[r.ID] {
			return fmt.Errorf("duplicate corpus repo id %q", r.ID)
		}
		seen[r.ID] = true
	}
	for i, ch := range m.Changelog {
		if strings.TrimSpace(ch.Date) == "" || strings.TrimSpace(ch.RepoID) == "" ||
			strings.TrimSpace(ch.Action) == "" || strings.TrimSpace(ch.Reason) == "" {
			return fmt.Errorf("corpus changelog[%d] requires date, repo_id, action, and reason", i)
		}
	}
	return nil
}

// FindRepo looks up a corpus entry by ID.
func (m *CorpusManifest) FindRepo(id string) (RepoEntry, bool) {
	for _, r := range m.Repos {
		if r.ID == id {
			return r, true
		}
	}
	return RepoEntry{}, false
}

// ResolveTracePath returns the resolved path to a repo's trace file.
func (m *CorpusManifest) ResolveTracePath(r RepoEntry, tracesDirOverride string) string {
	if strings.TrimSpace(tracesDirOverride) != "" {
		return filepath.Join(tracesDirOverride, filepath.Base(r.Trace))
	}
	if r.Trace != "" {
		return filepath.Join(m.ManifestDir, r.Trace)
	}
	return filepath.Join(m.ManifestDir, "traces", r.ID+".jsonl")
}

// ResolveLockfilePath returns the resolved path to a repo's optional frozen lockfile.
func (m *CorpusManifest) ResolveLockfilePath(r RepoEntry) string {
	if strings.TrimSpace(r.Lockfile) == "" {
		return ""
	}
	return filepath.Join(m.ManifestDir, r.Lockfile)
}

func validateRepoEntry(r RepoEntry, manifestDir string) error {
	if strings.TrimSpace(r.ID) == "" {
		return fmt.Errorf("missing repo id")
	}
	for _, ch := range r.ID {
		if !((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_') {
			return fmt.Errorf("repo id %q contains invalid character %q", r.ID, ch)
		}
	}
	if err := validatePublicRepoURL(r.URL); err != nil {
		return err
	}
	if !isFullGitSHA(r.SHA) {
		return fmt.Errorf("sha %q must be a 40-character lowercase hex git commit SHA", r.SHA)
	}
	if r.BaseSHA != "" && !isFullGitSHA(r.BaseSHA) {
		return fmt.Errorf("base_sha %q must be a 40-character lowercase hex git commit SHA", r.BaseSHA)
	}
	switch r.Ecosystem {
	case "go", "python", "node", "rust", "git":
	default:
		return fmt.Errorf("unsupported ecosystem %q", r.Ecosystem)
	}
	switch r.Tier {
	case "small", "medium", "large", "very-large":
	default:
		return fmt.Errorf("unsupported tier %q", r.Tier)
	}
	if r.Trace != "" {
		if filepath.IsAbs(r.Trace) || strings.Contains(r.Trace, "..") {
			return fmt.Errorf("trace path %q must be a clean manifest-relative path", r.Trace)
		}
	}
	for _, sp := range r.SparsePaths {
		if strings.TrimSpace(sp) == "" || filepath.IsAbs(sp) || strings.Contains(sp, "..") {
			return fmt.Errorf("sparse_paths entry %q must be a clean repo-relative path", sp)
		}
	}
	if r.Lockfile != "" {
		if filepath.IsAbs(r.Lockfile) || strings.Contains(r.Lockfile, "..") {
			return fmt.Errorf("lockfile path %q must be a clean manifest-relative path", r.Lockfile)
		}
		if !isSHA256Hex(r.LockfileSHA256) {
			return fmt.Errorf("lockfile %q requires a valid 64-hex lockfile_sha256", r.Lockfile)
		}
		if manifestDir != "" {
			lockPath := filepath.Join(manifestDir, r.Lockfile)
			raw, err := os.ReadFile(lockPath)
			if err != nil {
				return fmt.Errorf("read lockfile %q: %w", lockPath, err)
			}
			sum := sha256.Sum256(raw)
			got := hex.EncodeToString(sum[:])
			if got != r.LockfileSHA256 {
				return fmt.Errorf("lockfile %q sha256 mismatch: got %s, manifest pins %s", r.Lockfile, got, r.LockfileSHA256)
			}
		}
	}
	return nil
}

func validatePublicRepoURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid repo url %q: %w", raw, err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return fmt.Errorf("repo url %q must use https scheme (public open-source repos only)", raw)
	}
	if u.User != nil {
		return fmt.Errorf("repo url %q must not embed credentials", raw)
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || net.ParseIP(host) != nil {
		return fmt.Errorf("repo url %q must name a public forge host, not an IP literal", raw)
	}
	if !allowedPublicHosts[host] {
		return fmt.Errorf("repo url host %q is not in the public forge allowlist", host)
	}
	cleanPath := strings.Trim(u.Path, "/")
	parts := strings.Split(cleanPath, "/")
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return fmt.Errorf("repo url %q must specify owner/repo path", raw)
	}
	return nil
}

func isFullGitSHA(s string) bool {
	if len(s) != 40 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}
