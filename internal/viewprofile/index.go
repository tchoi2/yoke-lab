package viewprofile

import (
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

//go:embed builtins/*.yaml
var builtinFS embed.FS

// IndexedProfile is an indexed, validated ViewProfile with its source and canonical git-blob hash.
type IndexedProfile struct {
	Name     string      `json:"name"`
	Hash     string      `json:"hash"`
	FullHash string      `json:"full_hash,omitempty"`
	Source   string      `json:"source"` // "builtin" | "file"
	Path     string      `json:"path,omitempty"`
	Profile  ViewProfile `json:"profile"`
	raw      []byte
}

// RawBytes returns a copy of the original YAML source bytes.
func (p IndexedProfile) RawBytes() []byte {
	if len(p.raw) == 0 {
		return nil
	}
	return append([]byte(nil), p.raw...)
}

// RawYAML returns the original YAML text.
func (p IndexedProfile) RawYAML() string {
	return string(p.raw)
}

// Clone returns a deep copy of the IndexedProfile.
func (p IndexedProfile) Clone() IndexedProfile {
	out := p
	out.Profile = p.Profile.Clone()
	if p.raw != nil {
		out.raw = append([]byte(nil), p.raw...)
	}
	return out
}

// Index holds compiled-in built-in ViewProfiles overlaid by an optional user YAML directory (D3.8 pattern).
type Index struct {
	reloadMu    sync.Mutex
	mu          sync.RWMutex
	overrideDir string
	builtins    map[string]IndexedProfile
	byName      map[string]IndexedProfile
}

// NewIndex initializes the ViewProfile index with all compiled-in profiles and overlays overrideDir if non-empty.
// Invalid user YAML files in overrideDir fail closed with a descriptive error.
func NewIndex(overrideDir string) (*Index, error) {
	idx := &Index{
		overrideDir: strings.TrimSpace(overrideDir),
		builtins:    make(map[string]IndexedProfile),
		byName:      make(map[string]IndexedProfile),
	}
	if err := idx.loadBuiltins(); err != nil {
		return nil, err
	}
	if idx.overrideDir != "" {
		if err := idx.Reload(); err != nil {
			return nil, err
		}
	}
	return idx, nil
}

func (idx *Index) loadBuiltins() error {
	entries, err := fs.ReadDir(builtinFS, "builtins")
	if err != nil {
		return fmt.Errorf("read embedded builtin view profiles: %w", err)
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(e.Name()))
		if ext == ".yaml" || ext == ".yml" {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)

	for _, fname := range names {
		raw, err := fs.ReadFile(builtinFS, "builtins/"+fname)
		if err != nil {
			return fmt.Errorf("read embedded view profile %q: %w", fname, err)
		}
		vp, err := ParseBytes(raw)
		if err != nil {
			return fmt.Errorf("builtin view profile %q: %w", fname, err)
		}
		if _, dup := idx.builtins[vp.Metadata.Name]; dup {
			return fmt.Errorf("duplicate builtin view profile %q: %w", vp.Metadata.Name, ErrInvalidProfile)
		}
		fullHash := FullContentHash(raw)
		entry := IndexedProfile{
			Name:     vp.Metadata.Name,
			Hash:     fullHash[:12],
			FullHash: fullHash,
			Source:   SourceBuiltin,
			Profile:  vp,
			raw:      append([]byte(nil), raw...),
		}
		idx.builtins[entry.Name] = entry
		idx.byName[entry.Name] = entry
	}
	return nil
}

// OverrideDir returns the configured user override directory path, if any.
func (idx *Index) OverrideDir() string {
	idx.mu.RLock()
	defer idx.mu.RUnlock()
	return idx.overrideDir
}

// Reload rescans overrideDir (if configured), overlaying valid user profiles over built-ins.
// If any user YAML file fails parsing or validation, Reload fails closed and leaves existing state untouched.
func (idx *Index) Reload() error {
	idx.reloadMu.Lock()
	defer idx.reloadMu.Unlock()

	idx.mu.RLock()
	dir := idx.overrideDir
	idx.mu.RUnlock()

	if dir == "" {
		return nil
	}

	diskEntries, err := scanOverrideDir(dir)
	if err != nil {
		return err
	}

	idx.mu.Lock()
	next := make(map[string]IndexedProfile, len(idx.builtins)+len(diskEntries))
	for name, entry := range idx.builtins {
		next[name] = entry
	}
	for _, entry := range diskEntries {
		next[entry.Name] = entry
	}
	idx.byName = next
	idx.mu.Unlock()
	return nil
}

func scanOverrideDir(dir string) ([]IndexedProfile, error) {
	info, err := os.Stat(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("stat view_profiles_dir %q: %w", dir, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("view_profiles_dir %q is not a directory", dir)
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
		if ext == ".yaml" || ext == ".yml" {
			paths = append(paths, path)
		}
		return nil
	})
	if walkErr != nil {
		return nil, fmt.Errorf("walk view_profiles_dir %q: %w", dir, walkErr)
	}
	sort.Strings(paths)

	entries := make([]IndexedProfile, 0, len(paths))
	seenNames := make(map[string]string, len(paths))
	for _, p := range paths {
		vp, raw, err := ParseFile(p)
		if err != nil {
			return nil, err
		}
		absPath, err := filepath.Abs(p)
		if err != nil {
			absPath = p
		}
		if prevPath, dup := seenNames[vp.Metadata.Name]; dup {
			return nil, fmt.Errorf("duplicate view profile metadata.name %q in %q and %q: %w", vp.Metadata.Name, prevPath, absPath, ErrInvalidProfile)
		}
		seenNames[vp.Metadata.Name] = absPath
		fullHash := FullContentHash(raw)
		entries = append(entries, IndexedProfile{
			Name:     vp.Metadata.Name,
			Hash:     fullHash[:12],
			FullHash: fullHash,
			Source:   SourceFile,
			Path:     absPath,
			Profile:  vp,
			raw:      append([]byte(nil), raw...),
		})
	}
	return entries, nil
}

// List returns all active ViewProfiles (built-ins overlaid by user overrides), sorted by Name ascending.
func (idx *Index) List() []IndexedProfile {
	idx.mu.RLock()
	defer idx.mu.RUnlock()

	names := make([]string, 0, len(idx.byName))
	for name := range idx.byName {
		names = append(names, name)
	}
	sort.Strings(names)

	out := make([]IndexedProfile, 0, len(names))
	for _, name := range names {
		out = append(out, idx.byName[name].Clone())
	}
	return out
}

// Resolve looks up a ViewProfile by name (stripping an optional "view:" prefix).
func (idx *Index) Resolve(name string) (IndexedProfile, error) {
	key := strings.TrimSpace(name)
	key = strings.TrimPrefix(key, "view:")
	key = strings.TrimSpace(key)
	if key == "" {
		return IndexedProfile{}, fmt.Errorf("empty view profile name: %w", ErrNotFound)
	}

	idx.mu.RLock()
	entry, ok := idx.byName[key]
	idx.mu.RUnlock()
	if !ok {
		return IndexedProfile{}, fmt.Errorf("view profile %q: %w", key, ErrNotFound)
	}
	return entry.Clone(), nil
}

// Validate re-validates every profile currently held in the index.
func (idx *Index) Validate() error {
	for _, entry := range idx.List() {
		if err := entry.Profile.Validate(); err != nil {
			return fmt.Errorf("view profile %q (%s): %w", entry.Name, entry.Source, err)
		}
	}
	return nil
}
