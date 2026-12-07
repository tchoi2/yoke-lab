package spec

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

const (
	SourceBuiltin = "builtin"
	SourceFile    = "file"
)

// IndexedSpec is an immutable indexed AgentSpec entry with its git-blob content hash and dirty flag.
type IndexedSpec struct {
	Ref    string    `json:"ref"`
	Name   string    `json:"name"`
	Hash   string    `json:"hash"`
	Source string    `json:"source"`
	Path   string    `json:"path,omitempty"`
	Dirty  bool      `json:"dirty"`
	Spec   AgentSpec `json:"spec"`
}

// Clone returns a deep copy of the IndexedSpec.
func (s IndexedSpec) Clone() IndexedSpec {
	out := s
	out.Spec = s.Spec.Clone()
	return out
}

// ContentHash computes a deterministic git-blob style SHA-256 short 12-char hex digest
// purely from the spec file content bytes (D3.1; never repo HEAD commit SHA).
func ContentHash(raw []byte) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "blob %d\x00", len(raw))
	_, _ = h.Write(raw)
	return hex.EncodeToString(h.Sum(nil))[:12]
}

// Index holds built-in presets and optional git-backed disk AgentSpecs pinned by content hash.
type Index struct {
	reloadMu sync.Mutex
	mu       sync.RWMutex
	specsDir string
	builtins map[string]IndexedSpec
	byName   map[string]IndexedSpec
	byPin    map[string]IndexedSpec // key: "<name>@<hash>"
}

// NewIndex initializes the spec index with the 6 built-in presets and scans specsDir if non-empty.
func NewIndex(specsDir string) (*Index, error) {
	idx := &Index{
		specsDir: strings.TrimSpace(specsDir),
		builtins: make(map[string]IndexedSpec, len(builtinPresets)),
		byName:   make(map[string]IndexedSpec, len(builtinPresets)),
		byPin:    make(map[string]IndexedSpec, len(builtinPresets)),
	}
	for _, p := range builtinPresets {
		raw := []byte(p.toml)
		sp, err := ParseBytes(raw, ".toml")
		if err != nil {
			return nil, fmt.Errorf("builtin preset %q: %w", p.name, err)
		}
		hash := ContentHash(raw)
		entry := IndexedSpec{
			Ref:    fmt.Sprintf("spec:%s@%s", sp.Metadata.Name, hash),
			Name:   sp.Metadata.Name,
			Hash:   hash,
			Source: SourceBuiltin,
			Dirty:  false,
			Spec:   sp,
		}
		idx.builtins[entry.Name] = entry
		idx.byName[entry.Name] = entry
		idx.byPin[entry.Name+"@"+entry.Hash] = entry
	}
	if idx.specsDir != "" {
		if err := idx.Reload(); err != nil {
			return nil, err
		}
	}
	return idx, nil
}

// SpecsDir returns the configured specs directory path, if any.
func (idx *Index) SpecsDir() string {
	idx.mu.RLock()
	defer idx.mu.RUnlock()
	return idx.specsDir
}

// Reload rescans specsDir (if configured), updating current role aliases and dirty status
// while preserving every previously indexed content-hash pin (D3.1/D3.2).
// Concurrent reloads are serialized by reloadMu so a slower scan can never overwrite a newer scan.
func (idx *Index) Reload() error {
	idx.reloadMu.Lock()
	defer idx.reloadMu.Unlock()

	idx.mu.RLock()
	dir := idx.specsDir
	idx.mu.RUnlock()

	if dir == "" {
		return nil
	}

	diskEntries, err := scanSpecsDir(dir)
	if err != nil {
		return err
	}

	idx.mu.Lock()
	defer idx.mu.Unlock()

	nextByName := make(map[string]IndexedSpec, len(idx.builtins)+len(diskEntries))
	for name, entry := range idx.builtins {
		nextByName[name] = entry
		idx.byPin[entry.Name+"@"+entry.Hash] = entry
	}
	for _, entry := range diskEntries {
		nextByName[entry.Name] = entry
		pinKey := entry.Name + "@" + entry.Hash
		if b, isBuiltin := idx.builtins[entry.Name]; isBuiltin && b.Hash == entry.Hash {
			// Built-in immutable blob pin stays clean even if an untracked identical copy exists on disk.
			continue
		}
		idx.byPin[pinKey] = entry
	}
	idx.byName = nextByName
	return nil
}

func scanSpecsDir(dir string) ([]IndexedSpec, error) {
	info, err := os.Stat(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("stat specs_dir %q: %w", dir, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("specs_dir %q is not a directory", dir)
	}

	var paths []string
	walkErr := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		ext := strings.ToLower(filepath.Ext(d.Name()))
		if ext == ".toml" || ext == ".json" {
			paths = append(paths, path)
		}
		return nil
	})
	if walkErr != nil {
		return nil, fmt.Errorf("walk specs_dir %q: %w", dir, walkErr)
	}
	sort.Strings(paths)

	entries := make([]IndexedSpec, 0, len(paths))
	seenNames := make(map[string]string, len(paths))
	for _, p := range paths {
		sp, raw, err := ParseFile(p)
		if err != nil {
			return nil, err
		}
		absPath, err := filepath.Abs(p)
		if err != nil {
			absPath = p
		}
		if prevPath, dup := seenNames[sp.Metadata.Name]; dup {
			return nil, fmt.Errorf("duplicate spec metadata.name %q in %q and %q: %w", sp.Metadata.Name, prevPath, absPath, ErrInvalidSpec)
		}
		seenNames[sp.Metadata.Name] = absPath
		hash := ContentHash(raw)
		dirty := isGitFileDirty(absPath)
		entries = append(entries, IndexedSpec{
			Ref:    fmt.Sprintf("spec:%s@%s", sp.Metadata.Name, hash),
			Name:   sp.Metadata.Name,
			Hash:   hash,
			Source: SourceFile,
			Path:   absPath,
			Dirty:  dirty,
			Spec:   sp,
		})
	}
	return entries, nil
}

func cleanGitEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		switch k {
		case "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR", "GIT_PREFIX":
			continue
		default:
			out = append(out, kv)
		}
	}
	return out
}

// isGitFileDirty checks whether a disk spec file is cleanly committed in git (D3.1).
// It fails closed (returns true / dirty) unless BOTH:
//  1. `git ls-files --error-unmatch -- <file>` succeeds (tracked in git, not non-git or gitignored), AND
//  2. `git status --porcelain -- <file>` succeeds with empty output (matches HEAD cleanly).
func isGitFileDirty(absPath string) bool {
	dir := filepath.Dir(absPath)
	base := filepath.Base(absPath)
	env := cleanGitEnv(os.Environ())

	trackCmd := exec.Command("git", "-C", dir, "ls-files", "--error-unmatch", "--", base)
	trackCmd.Env = env
	if err := trackCmd.Run(); err != nil {
		return true
	}

	statusCmd := exec.Command("git", "-C", dir, "status", "--porcelain", "--", base)
	statusCmd.Env = env
	out, err := statusCmd.Output()
	if err != nil {
		return true
	}
	return len(strings.TrimSpace(string(out))) > 0
}

// List returns all currently active specs (one per role name), sorted by Name ascending.
func (idx *Index) List() []IndexedSpec {
	idx.mu.RLock()
	defer idx.mu.RUnlock()

	names := make([]string, 0, len(idx.byName))
	for name := range idx.byName {
		names = append(names, name)
	}
	sort.Strings(names)

	out := make([]IndexedSpec, 0, len(names))
	for _, name := range names {
		out = append(out, idx.byName[name].Clone())
	}
	return out
}

// Resolve resolves `spec:<role>@<hash>`, `spec:<role>`, `<role>@<hash>`, or `<role>`.
// Exact @<hash> lookups return that exact pinned blob (ErrNotFound if unknown).
// When remotePlacement is true and the resolved spec is dirty, Resolve fails closed with ErrDirtySpecRemote.
func (idx *Index) Resolve(ref string, remotePlacement bool) (IndexedSpec, error) {
	trimmed := strings.TrimSpace(ref)
	body := strings.TrimPrefix(trimmed, "spec:")
	body = strings.TrimSpace(body)
	if body == "" {
		return IndexedSpec{}, fmt.Errorf("empty spec ref: %w", ErrNotFound)
	}

	idx.mu.RLock()
	var entry IndexedSpec
	var ok bool
	if name, hash, hasAt := strings.Cut(body, "@"); hasAt {
		name = strings.TrimSpace(name)
		hash = strings.TrimSpace(hash)
		if name != "" && hash != "" {
			entry, ok = idx.byPin[name+"@"+hash]
		}
	} else {
		entry, ok = idx.byName[body]
	}
	idx.mu.RUnlock()

	if !ok {
		return IndexedSpec{}, fmt.Errorf("spec %q: %w", ref, ErrNotFound)
	}
	if remotePlacement && entry.Dirty {
		return IndexedSpec{}, fmt.Errorf("spec %q has uncommitted working tree changes: %w", entry.Ref, ErrDirtySpecRemote)
	}
	return entry.Clone(), nil
}
