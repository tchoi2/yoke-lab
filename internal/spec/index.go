package spec

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/tchoi2/yoke/internal/store"
)

const (
	SourceBuiltin = "builtin"
	SourceFile    = "file"
)

// DirtyReason explains why an IndexedSpec is marked dirty (blocking remote placement).
type DirtyReason string

const (
	DirtyReasonNone   DirtyReason = ""
	DirtyNotInGitRepo DirtyReason = "not_in_git_repo"
	DirtyUntracked    DirtyReason = "untracked"
	DirtyUncommitted  DirtyReason = "uncommitted"
	DirtyStoredPin    DirtyReason = "stored_pin"
)

// SpecBlobStore persists content-addressed AgentSpec raw bytes across daemon restarts (D3.1/D3.2).
type SpecBlobStore interface {
	PutSpecBlob(blob store.SpecBlob, now time.Time) error
	GetSpecBlobByHash(hashOrPrefix string) (store.SpecBlob, error)
}

// IndexedSpec is an immutable indexed AgentSpec entry with its git-blob content hash and dirty flag.
type IndexedSpec struct {
	Ref         string      `json:"ref"`
	Name        string      `json:"name"`
	Hash        string      `json:"hash"`
	FullHash    string      `json:"full_hash,omitempty"`
	Source      string      `json:"source"`
	Path        string      `json:"path,omitempty"`
	Dirty       bool        `json:"dirty"`
	DirtyReason DirtyReason `json:"dirty_reason,omitempty"`
	Spec        AgentSpec   `json:"spec"`
	raw         []byte
}

// CanonicalPin returns the sticky full-hash pin `spec:<name>@<64-hex-hash>`.
func (s IndexedSpec) CanonicalPin() string {
	h := s.FullHash
	if h == "" {
		h = s.Hash
	}
	return fmt.Sprintf("spec:%s@%s", s.Name, h)
}

// RawBytes returns a copy of the original spec content bytes for persistence in spec_blobs.
func (s IndexedSpec) RawBytes() []byte {
	if len(s.raw) == 0 {
		return nil
	}
	return append([]byte(nil), s.raw...)
}

// Clone returns a deep copy of the IndexedSpec.
func (s IndexedSpec) Clone() IndexedSpec {
	out := s
	out.Spec = s.Spec.Clone()
	if s.raw != nil {
		out.raw = append([]byte(nil), s.raw...)
	}
	return out
}

// FullContentHash computes the full 64-char lowercase hex git-blob SHA-256 digest
// purely from the spec file content bytes (D3.1; never repo HEAD commit SHA).
func FullContentHash(raw []byte) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "blob %d\x00", len(raw))
	_, _ = h.Write(raw)
	return hex.EncodeToString(h.Sum(nil))
}

// ContentHash computes a deterministic git-blob style SHA-256 short 12-char hex digest
// purely from the spec file content bytes (D3.1; never repo HEAD commit SHA).
func ContentHash(raw []byte) string {
	return FullContentHash(raw)[:12]
}

// Index holds built-in presets and optional git-backed disk AgentSpecs pinned by content hash.
type Index struct {
	reloadMu  sync.Mutex
	mu        sync.RWMutex
	specsDir  string
	blobStore SpecBlobStore
	builtins  map[string]IndexedSpec
	byName    map[string]IndexedSpec
	byPin     map[string]IndexedSpec // key: "<name>@<full-64-hex-hash>"
}

// NewIndex initializes the spec index with the 6 built-in presets and scans specsDir if non-empty.
func NewIndex(specsDir string) (*Index, error) {
	return NewIndexWithBlobStore(specsDir, nil)
}

// NewIndexWithBlobStore initializes the spec index backed by an optional restart-durable SpecBlobStore.
func NewIndexWithBlobStore(specsDir string, blobStore SpecBlobStore) (*Index, error) {
	idx := &Index{
		specsDir:  strings.TrimSpace(specsDir),
		blobStore: blobStore,
		builtins:  make(map[string]IndexedSpec, len(builtinPresets)),
		byName:    make(map[string]IndexedSpec, len(builtinPresets)),
		byPin:     make(map[string]IndexedSpec, len(builtinPresets)),
	}
	for _, p := range builtinPresets {
		raw := []byte(p.toml)
		sp, err := ParseBytes(raw, ".toml")
		if err != nil {
			return nil, fmt.Errorf("builtin preset %q: %w", p.name, err)
		}
		fullHash := FullContentHash(raw)
		shortHash := fullHash[:12]
		entry := IndexedSpec{
			Ref:      fmt.Sprintf("spec:%s@%s", sp.Metadata.Name, shortHash),
			Name:     sp.Metadata.Name,
			Hash:     shortHash,
			FullHash: fullHash,
			Source:   SourceBuiltin,
			Dirty:    false,
			Spec:     sp,
			raw:      append([]byte(nil), raw...),
		}
		idx.builtins[entry.Name] = entry
		idx.byName[entry.Name] = entry
		idx.byPin[entry.Name+"@"+entry.FullHash] = entry
		idx.persistBlob(entry)
	}
	if idx.specsDir != "" {
		if err := idx.Reload(); err != nil {
			return nil, err
		}
	}
	return idx, nil
}

// EnsureBlobStore attaches blobStore only if no SpecBlobStore is currently set.
func (idx *Index) EnsureBlobStore(blobStore SpecBlobStore) {
	if blobStore == nil {
		return
	}
	idx.mu.RLock()
	has := idx.blobStore != nil
	idx.mu.RUnlock()
	if !has {
		idx.SetBlobStore(blobStore)
	}
}

// SetBlobStore attaches a SpecBlobStore and persists currently indexed blobs.
func (idx *Index) SetBlobStore(blobStore SpecBlobStore) {
	idx.mu.Lock()
	idx.blobStore = blobStore
	entries := make([]IndexedSpec, 0, len(idx.byPin))
	for _, e := range idx.byPin {
		entries = append(entries, e)
	}
	idx.mu.Unlock()
	for _, e := range entries {
		idx.persistBlob(e)
	}
}

func (idx *Index) persistBlob(entry IndexedSpec) {
	idx.mu.RLock()
	bs := idx.blobStore
	idx.mu.RUnlock()
	if bs == nil || len(entry.raw) == 0 || len(entry.FullHash) != 64 {
		return
	}
	src := entry.Source
	if src == "" {
		src = SourceFile
	}
	if entry.Dirty {
		src += ":dirty"
	}
	_ = bs.PutSpecBlob(store.SpecBlob{
		Hash:   entry.FullHash,
		Name:   entry.Name,
		Raw:    entry.raw,
		Source: src,
	}, time.Now().UTC())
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
	nextByName := make(map[string]IndexedSpec, len(idx.builtins)+len(diskEntries))
	var toPersist []IndexedSpec
	for name, entry := range idx.builtins {
		nextByName[name] = entry
		idx.byPin[entry.Name+"@"+entry.FullHash] = entry
	}
	for _, entry := range diskEntries {
		nextByName[entry.Name] = entry
		pinKey := entry.Name + "@" + entry.FullHash
		if b, isBuiltin := idx.builtins[entry.Name]; isBuiltin && b.FullHash == entry.FullHash {
			// Built-in immutable blob pin stays clean even if an untracked identical copy exists on disk.
			continue
		}
		idx.byPin[pinKey] = entry
		toPersist = append(toPersist, entry)
	}
	idx.byName = nextByName
	idx.mu.Unlock()

	for _, e := range toPersist {
		idx.persistBlob(e)
	}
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
		fullHash := FullContentHash(raw)
		shortHash := fullHash[:12]
		dirty, dirtyReason := gitFileDirtyReason(absPath)
		entries = append(entries, IndexedSpec{
			Ref:         fmt.Sprintf("spec:%s@%s", sp.Metadata.Name, shortHash),
			Name:        sp.Metadata.Name,
			Hash:        shortHash,
			FullHash:    fullHash,
			Source:      SourceFile,
			Path:        absPath,
			Dirty:       dirty,
			DirtyReason: dirtyReason,
			Spec:        sp,
			raw:         append([]byte(nil), raw...),
		})
	}
	return entries, nil
}

func cleanGitEnv(env []string) []string {
	out := make([]string, 0, len(env)+3)
	for _, kv := range env {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		switch k {
		case "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR", "GIT_PREFIX",
			"LC_ALL", "LANG", "LANGUAGE", "LC_MESSAGES":
			continue
		default:
			out = append(out, kv)
		}
	}
	return append(out, "LC_ALL=C", "LANG=C", "LANGUAGE=C")
}

// gitFileDirtyReason checks whether a disk spec file is cleanly committed in git (D3.1)
// and returns the exact DirtyReason when it fails closed.
// A file is clean (false, DirtyReasonNone) only when ALL hold:
//  1. `git -C dir rev-parse --is-inside-work-tree` outputs "true" (otherwise DirtyNotInGitRepo),
//  2. `git -C dir ls-files --error-unmatch -- <file>` succeeds (otherwise DirtyUntracked), AND
//  3. `git -C dir status --porcelain -- <file>` succeeds with empty output (otherwise DirtyUncommitted).
func gitFileDirtyReason(absPath string) (bool, DirtyReason) {
	dir := filepath.Dir(absPath)
	base := filepath.Base(absPath)
	env := cleanGitEnv(os.Environ())

	revCmd := exec.Command("git", "-C", dir, "rev-parse", "--is-inside-work-tree")
	revCmd.Env = env
	revOut, err := revCmd.Output()
	if err != nil || strings.TrimSpace(string(revOut)) != "true" {
		return true, DirtyNotInGitRepo
	}

	trackCmd := exec.Command("git", "-C", dir, "ls-files", "--error-unmatch", "--", base)
	trackCmd.Env = env
	if err := trackCmd.Run(); err != nil {
		return true, DirtyUntracked
	}

	statusCmd := exec.Command("git", "-C", dir, "status", "--porcelain", "--", base)
	statusCmd.Env = env
	out, err := statusCmd.Output()
	if err != nil || len(strings.TrimSpace(string(out))) > 0 {
		return true, DirtyUncommitted
	}
	return false, DirtyReasonNone
}

func displaySpecPath(absPath string) string {
	p := strings.TrimSpace(absPath)
	if p == "" {
		return ""
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		home = filepath.Clean(home)
		if p == home {
			return "~"
		}
		prefix := home + string(filepath.Separator)
		if strings.HasPrefix(p, prefix) {
			return "~" + p[len(home):]
		}
	}
	return p
}

func isSafeShellArg(s string) bool {
	if s == "" {
		return false
	}
	if s == "~" {
		return true
	}
	start := 0
	if strings.HasPrefix(s, "~/") {
		start = 2
	}
	for i := start; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '_' || c == '.' || c == '/' || c == ':' || c == '@' || c == '+' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

func shellQuoteArg(s string) string {
	if s == "" {
		return "''"
	}
	if isSafeShellArg(s) {
		return s
	}
	if strings.HasPrefix(s, "~/") {
		return "~/" + "'" + strings.ReplaceAll(s[2:], "'", `'\''`) + "'"
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func formatDirtySpecRemoteError(sp IndexedSpec, specRef string) error {
	ref := strings.TrimSpace(specRef)
	if ref == "" {
		ref = strings.TrimSpace(sp.Ref)
	}
	if ref == "" {
		name := strings.TrimSpace(sp.Name)
		if name == "" {
			name = strings.TrimSpace(sp.Spec.Metadata.Name)
		}
		if sp.Hash != "" && name != "" {
			ref = fmt.Sprintf("spec:%s@%s", name, sp.Hash)
		} else if name != "" {
			ref = "spec:" + name
		}
	}

	rawPath := strings.TrimSpace(sp.Path)
	reason := sp.DirtyReason
	if reason == DirtyReasonNone && rawPath != "" {
		reason = DirtyUncommitted
	}

	if rawPath != "" {
		dispPath := displaySpecPath(rawPath)
		dirArg := shellQuoteArg(displaySpecPath(filepath.Dir(rawPath)))
		baseArg := shellQuoteArg(filepath.Base(rawPath))
		switch reason {
		case DirtyNotInGitRepo:
			return fmt.Errorf(
				"spec %q (%s) is not in a git repository: %w; fix: git -C %s init && git -C %s add %s && git -C %s commit -m \"track spec\" (yoke picks the change up automatically), or use a built-in spec such as --spec worker",
				ref, dispPath, ErrDirtySpecRemote, dirArg, dirArg, baseArg, dirArg,
			)
		case DirtyUntracked:
			return fmt.Errorf(
				"spec %q (%s) is untracked or gitignored in git: %w; fix: git -C %s add %s && git -C %s commit -m \"add spec\" (yoke picks the change up automatically), or use a built-in spec such as --spec worker",
				ref, dispPath, ErrDirtySpecRemote, dirArg, baseArg, dirArg,
			)
		case DirtyUncommitted:
			return fmt.Errorf(
				"spec %q (%s) has uncommitted changes in git: %w; fix: git -C %s add %s && git -C %s commit -m \"update spec\" (or git -C %s checkout -- %s to revert; yoke picks the change up automatically), or use a built-in spec such as --spec worker",
				ref, dispPath, ErrDirtySpecRemote, dirArg, baseArg, dirArg, dirArg, baseArg,
			)
		}
	}

	return fmt.Errorf(
		"spec %q is pinned to a dirty spec snapshot: %w; commit the spec file in your specs_dir git repo (yoke picks the change up automatically; check `yoke specs ls` for DIRTY=no), or spawn a new agent with a clean/built-in spec such as --spec worker",
		ref, ErrDirtySpecRemote,
	)
}

func formatDirtySpecLocalWarning(sp IndexedSpec, specRef string) string {
	pathSuffix := ""
	if p := displaySpecPath(sp.Path); p != "" {
		pathSuffix = fmt.Sprintf(" (%s)", p)
	}
	switch sp.DirtyReason {
	case DirtyNotInGitRepo:
		return fmt.Sprintf("spec %s%s is not in a git repository (dirty local placement)", specRef, pathSuffix)
	case DirtyUntracked:
		return fmt.Sprintf("spec %s%s is untracked or gitignored in git (dirty local placement)", specRef, pathSuffix)
	case DirtyStoredPin:
		return fmt.Sprintf("spec %s is pinned to a dirty spec snapshot (dirty local placement)", specRef)
	default:
		return fmt.Sprintf("spec %s%s has uncommitted working tree changes (dirty local placement)", specRef, pathSuffix)
	}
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

func parseStoredBlob(blob store.SpecBlob) (IndexedSpec, error) {
	format := ".toml"
	if trimmed := strings.TrimSpace(string(blob.Raw)); strings.HasPrefix(trimmed, "{") {
		format = ".json"
	}
	sp, err := ParseBytes(blob.Raw, format)
	if err != nil {
		return IndexedSpec{}, err
	}
	fullHash := strings.ToLower(strings.TrimSpace(blob.Hash))
	if len(fullHash) < 12 {
		fullHash = FullContentHash(blob.Raw)
	}
	shortHash := fullHash[:12]
	dirty := strings.HasSuffix(blob.Source, ":dirty")
	dirtyReason := DirtyReasonNone
	if dirty {
		dirtyReason = DirtyStoredPin
	}
	source := strings.TrimSuffix(blob.Source, ":dirty")
	if source == "" {
		source = SourceFile
	}
	return IndexedSpec{
		Ref:         fmt.Sprintf("spec:%s@%s", sp.Metadata.Name, shortHash),
		Name:        sp.Metadata.Name,
		Hash:        shortHash,
		FullHash:    fullHash,
		Source:      source,
		Dirty:       dirty,
		DirtyReason: dirtyReason,
		Spec:        sp,
		raw:         append([]byte(nil), blob.Raw...),
	}, nil
}

// Resolve resolves `spec:<role>@<hash>`, `spec:<role>`, `<role>@<hash>`, or `<role>`.
// Exact @<hash> lookups accept full 64-hex hashes or unambiguous >=12-hex prefixes,
// falling back to SpecBlobStore when a pin is not in memory after daemon restart.
// When remotePlacement is true and the resolved spec is dirty, Resolve fails closed with ErrDirtySpecRemote.
func (idx *Index) Resolve(ref string, remotePlacement bool) (IndexedSpec, error) {
	trimmed := strings.TrimSpace(ref)
	body := strings.TrimPrefix(trimmed, "spec:")
	body = strings.TrimSpace(body)
	if body == "" {
		return IndexedSpec{}, fmt.Errorf("empty spec ref: %w", ErrNotFound)
	}

	var entry IndexedSpec
	var ok bool

	if name, hash, hasAt := strings.Cut(body, "@"); hasAt {
		name = strings.TrimSpace(name)
		hash = strings.ToLower(strings.TrimSpace(hash))
		if name == "" || len(hash) < 12 {
			return IndexedSpec{}, fmt.Errorf("spec %q: %w", ref, ErrNotFound)
		}

		idx.mu.RLock()
		bs := idx.blobStore
		if len(hash) == 64 {
			entry, ok = idx.byPin[name+"@"+hash]
		} else {
			var matches []IndexedSpec
			prefix := name + "@" + hash
			for k, v := range idx.byPin {
				if strings.HasPrefix(k, prefix) {
					matches = append(matches, v)
				}
			}
			if len(matches) > 1 {
				idx.mu.RUnlock()
				return IndexedSpec{}, fmt.Errorf("spec %q: %w", ref, ErrAmbiguousHash)
			}
			if len(matches) == 1 {
				entry = matches[0]
				ok = true
			}
		}
		idx.mu.RUnlock()

		// For prefix queries with a backing blob store, also check blob store to detect
		// cross-restart collisions or retrieve historical pins not currently in memory.
		if bs != nil && (!ok || len(hash) < 64) {
			blob, berr := bs.GetSpecBlobByHash(hash)
			if errors.Is(berr, store.ErrAmbiguousSpecHash) {
				return IndexedSpec{}, fmt.Errorf("spec %q: %w", ref, ErrAmbiguousHash)
			}
			if berr == nil {
				if blob.Name != name {
					if !ok {
						return IndexedSpec{}, fmt.Errorf("spec %q: %w", ref, ErrNotFound)
					}
				} else if !ok {
					parsed, perr := parseStoredBlob(blob)
					if perr != nil {
						return IndexedSpec{}, fmt.Errorf("parse stored spec %q: %w", ref, perr)
					}
					idx.mu.Lock()
					idx.byPin[parsed.Name+"@"+parsed.FullHash] = parsed
					idx.mu.Unlock()
					entry = parsed
					ok = true
				}
			}
		}
	} else {
		idx.mu.RLock()
		entry, ok = idx.byName[body]
		idx.mu.RUnlock()
		if ok {
			idx.persistBlob(entry)
		}
	}

	if !ok {
		return IndexedSpec{}, fmt.Errorf("spec %q: %w", ref, ErrNotFound)
	}
	if remotePlacement && entry.Dirty {
		return IndexedSpec{}, formatDirtySpecRemoteError(entry, entry.Ref)
	}
	return entry.Clone(), nil
}
