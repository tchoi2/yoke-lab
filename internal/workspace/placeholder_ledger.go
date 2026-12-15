package workspace

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/google/uuid"
)

const (
	// PlaceholderKindDir marks a temporary empty read-only directory mountpoint.
	PlaceholderKindDir = "dir"
	// PlaceholderKindFile marks a temporary empty 0-byte read-only file mountpoint.
	PlaceholderKindFile = "file"

	placeholderStatePending = "pending"
	placeholderStateActive  = "active"

	placeholderDirMode  os.FileMode = 0o700
	placeholderFileMode os.FileMode = 0o400
)

// PlaceholderEntry records a single temporary host-workspace mountpoint created
// by yoke to mask an absent extension surface inside a bwrap jail.
type PlaceholderEntry struct {
	Path           string   `json:"path"`
	Kind           string   `json:"kind"`
	Owners         []string `json:"owners,omitempty"`
	State          string   `json:"state"`
	Dev            uint64   `json:"dev,omitempty"`
	Ino            uint64   `json:"ino,omitempty"`
	Mode           uint32   `json:"mode"`
	MtimeNS        int64    `json:"mtime_ns,omitempty"`
	CreatedAfterNS int64    `json:"created_after_ns"`
}

type placeholderLedgerFile struct {
	Version int                `json:"version"`
	Entries []PlaceholderEntry `json:"entries"`
}

// PlaceholderLedger persists temporary bwrap extension-mask placeholders to an
// fsynced daemon-side file under DataDir so crash recovery (daemon startup and
// pre-turn scan) safely removes strictly unchanged leftovers without ever
// deleting user files or agent-modified artifacts.
type PlaceholderLedger struct {
	path string

	mu          sync.Mutex
	entries     map[string]PlaceholderEntry
	activeTurns map[string]struct{}
}

// OpenPlaceholderLedger loads (or initializes) a crash-safe fsynced placeholder
// ledger at ledgerPath. If ledgerPath is empty, the ledger operates in memory
// only (useful in unit tests without a DataDir).
func OpenPlaceholderLedger(ledgerPath string) (*PlaceholderLedger, error) {
	cleanPath := strings.TrimSpace(ledgerPath)
	if cleanPath != "" {
		if abs, err := filepath.Abs(cleanPath); err == nil {
			cleanPath = filepath.Clean(abs)
		}
	}
	l := &PlaceholderLedger{
		path:        cleanPath,
		entries:     make(map[string]PlaceholderEntry),
		activeTurns: make(map[string]struct{}),
	}
	if cleanPath == "" {
		return l, nil
	}
	raw, err := os.ReadFile(cleanPath)
	if err != nil {
		if os.IsNotExist(err) {
			return l, nil
		}
		return nil, fmt.Errorf("read placeholder ledger %q: %w", cleanPath, err)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return l, nil
	}
	var doc placeholderLedgerFile
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse placeholder ledger %q: %w", cleanPath, err)
	}
	for _, e := range doc.Entries {
		p := cleanPlaceholderAbs(e.Path)
		if p == "" {
			continue
		}
		e.Path = p
		l.entries[p] = e
	}
	return l, nil
}

// Path returns the backing file path of this ledger (empty when in-memory only).
func (l *PlaceholderLedger) Path() string {
	if l == nil {
		return ""
	}
	return l.path
}

// CreatePlaceholder durably records absPath in the ledger (Phase 1 fsync)
// BEFORE creating the temporary empty dir or 0-byte file on disk, then captures
// its exact dev/inode/mode/mtime and fsyncs the active record (Phase 2) before
// returning. If absPath is already an active, strictly unchanged placeholder
// owned by another concurrent turn, turnID is added as a co-owner.
func (l *PlaceholderLedger) CreatePlaceholder(turnID, absPath, kind string) error {
	if l == nil {
		return errors.New("placeholder ledger is nil")
	}
	tid := strings.TrimSpace(turnID)
	if tid == "" {
		tid = "turn_" + uuid.NewString()
	}
	p := cleanPlaceholderAbs(absPath)
	if p == "" || p == "/" {
		return fmt.Errorf("invalid placeholder path %q", absPath)
	}
	var expectedMode os.FileMode
	switch kind {
	case PlaceholderKindDir:
		expectedMode = placeholderDirMode
	case PlaceholderKindFile:
		expectedMode = placeholderFileMode
	default:
		return fmt.Errorf("unsupported placeholder kind %q", kind)
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	l.activeTurns[tid] = struct{}{}

	// If another live turn already created this exact unchanged placeholder, join as co-owner.
	if existing, ok := l.entries[p]; ok && existing.Kind == kind {
		if info, lerr := os.Lstat(p); lerr == nil && matchesPlaceholderOnDisk(existing, info) {
			if !containsString(existing.Owners, tid) {
				existing.Owners = append(existing.Owners, tid)
				l.entries[p] = existing
				if err := l.persistLocked(); err != nil {
					return err
				}
			}
			return nil
		}
	}

	// Phase 1: durably record pending intent BEFORE touching the host workspace.
	pending := PlaceholderEntry{
		Path:           p,
		Kind:           kind,
		Owners:         []string{tid},
		State:          placeholderStatePending,
		Mode:           uint32(expectedMode.Perm()),
		CreatedAfterNS: time.Now().Add(-2 * time.Second).UnixNano(),
	}
	l.entries[p] = pending
	if err := l.persistLocked(); err != nil {
		delete(l.entries, p)
		return fmt.Errorf("persist pending placeholder %q: %w", p, err)
	}

	// Create placeholder strictly exclusively (never overwriting an existing path).
	var createErr error
	if kind == PlaceholderKindDir {
		createErr = os.Mkdir(p, expectedMode)
		if createErr == nil {
			createErr = os.Chmod(p, expectedMode)
		}
	} else {
		f, oerr := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, expectedMode)
		if oerr != nil {
			createErr = oerr
		} else {
			if cerr := f.Chmod(expectedMode); cerr != nil {
				createErr = cerr
			}
			if closeErr := f.Close(); createErr == nil && closeErr != nil {
				createErr = closeErr
			}
		}
	}
	if createErr != nil {
		delete(l.entries, p)
		_ = l.persistLocked()
		return fmt.Errorf("create placeholder %q: %w", p, createErr)
	}

	// Phase 2: record exact dev, inode, mode, and mtime from Lstat and fsync.
	info, lerr := os.Lstat(p)
	if lerr != nil {
		_ = os.Remove(p)
		delete(l.entries, p)
		_ = l.persistLocked()
		return fmt.Errorf("lstat created placeholder %q: %w", p, lerr)
	}
	dev, ino, hasStat := statDevIno(info)
	if !hasStat {
		_ = os.Remove(p)
		delete(l.entries, p)
		_ = l.persistLocked()
		return fmt.Errorf("extract dev/inode for placeholder %q", p)
	}
	active := PlaceholderEntry{
		Path:           p,
		Kind:           kind,
		Owners:         []string{tid},
		State:          placeholderStateActive,
		Dev:            dev,
		Ino:            ino,
		Mode:           uint32(info.Mode().Perm()),
		MtimeNS:        info.ModTime().UnixNano(),
		CreatedAfterNS: pending.CreatedAfterNS,
	}
	l.entries[p] = active
	if err := l.persistLocked(); err != nil {
		_ = os.Remove(p)
		delete(l.entries, p)
		_ = l.persistLocked()
		return fmt.Errorf("persist active placeholder %q: %w", p, err)
	}
	return nil
}

// ReleaseTurn removes turnID from activeTurns and cleans up every ledgered
// placeholder solely owned by turnID that is still strictly unchanged on disk.
// Any placeholder that changed (non-empty dir, non-zero file, different inode,
// mode, mtime, or symlink) is NOT removed and is dropped from the ledger so
// the scanner and snapshot gate fail closed on it.
func (l *PlaceholderLedger) ReleaseTurn(turnID string) error {
	if l == nil {
		return nil
	}
	tid := strings.TrimSpace(turnID)
	if tid == "" {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	delete(l.activeTurns, tid)
	dirty := false
	for p, e := range l.entries {
		if !containsString(e.Owners, tid) {
			continue
		}
		remaining := removeString(e.Owners, tid)
		if len(remaining) > 0 {
			e.Owners = remaining
			l.entries[p] = e
			dirty = true
			continue
		}
		l.reapEntryLocked(e)
		dirty = true
	}
	if dirty {
		return l.persistLocked()
	}
	return nil
}

// CleanupStale removes every ledgered placeholder not owned by any currently
// active turn in this daemon process, provided the on-disk entry still strictly
// matches its ledger identity. Modified entries are preserved untouched on disk
// and removed from the ledger so subsequent scans fail closed.
//
// Call on daemon startup (when activeTurns is empty) to clean up after SIGKILL.
func (l *PlaceholderLedger) CleanupStale() (removed []string, preserved []string, err error) {
	if l == nil {
		return nil, nil, nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	dirty := false
	paths := l.sortedPathsLocked()
	for _, p := range paths {
		e := l.entries[p]
		if l.hasLiveOwnerLocked(e) {
			continue
		}
		outcome := l.reapEntryLocked(e)
		dirty = true
		switch outcome {
		case reapRemoved:
			removed = append(removed, p)
		case reapPreservedModified:
			preserved = append(preserved, p)
		}
	}
	if dirty {
		err = l.persistLocked()
	}
	return removed, preserved, err
}

// CleanupStaleForDirs cleans up stale (non-active-turn) ledgered placeholders
// whose parent directory is in dirs. Call before every pre-turn workspace scan.
func (l *PlaceholderLedger) CleanupStaleForDirs(dirs []string) (removed []string, preserved []string, err error) {
	if l == nil || len(dirs) == 0 {
		return nil, nil, nil
	}
	dirSet := make(map[string]bool, len(dirs))
	for _, d := range dirs {
		if c := cleanPlaceholderAbs(d); c != "" {
			dirSet[c] = true
		}
	}
	if len(dirSet) == 0 {
		return nil, nil, nil
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	dirty := false
	paths := l.sortedPathsLocked()
	for _, p := range paths {
		if !dirSet[filepath.Dir(p)] {
			continue
		}
		e := l.entries[p]
		if l.hasLiveOwnerLocked(e) {
			continue
		}
		outcome := l.reapEntryLocked(e)
		dirty = true
		switch outcome {
		case reapRemoved:
			removed = append(removed, p)
		case reapPreservedModified:
			preserved = append(preserved, p)
		}
	}
	if dirty {
		err = l.persistLocked()
	}
	return removed, preserved, err
}

// IsUnchangedPlaceholder reports whether absPath is currently recorded in the
// ledger AND strictly matches what yoke created (same dev/inode, non-symlink,
// exact mode, exact mtime, empty dir or 0-byte regular file). Returns false for
// any non-ledgered path or any modified path so scanner, snapshot, and diff
// fail closed.
func (l *PlaceholderLedger) IsUnchangedPlaceholder(absPath string) bool {
	if l == nil {
		return false
	}
	p := cleanPlaceholderAbs(absPath)
	if p == "" {
		return false
	}
	l.mu.Lock()
	e, ok := l.entries[p]
	l.mu.Unlock()
	if !ok {
		return false
	}
	info, err := os.Lstat(p)
	if err != nil {
		return false
	}
	return matchesPlaceholderOnDisk(e, info)
}

type reapOutcome int

const (
	reapAlreadyGone reapOutcome = iota
	reapRemoved
	reapPreservedModified
)

func (l *PlaceholderLedger) reapEntryLocked(e PlaceholderEntry) reapOutcome {
	delete(l.entries, e.Path)
	info, err := os.Lstat(e.Path)
	if err != nil {
		if os.IsNotExist(err) {
			return reapAlreadyGone
		}
		return reapPreservedModified
	}
	if !matchesPlaceholderOnDisk(e, info) {
		return reapPreservedModified
	}
	// Non-recursive os.Remove refuses non-empty directories by kernel guarantee.
	if rerr := os.Remove(e.Path); rerr != nil {
		if os.IsNotExist(rerr) {
			return reapAlreadyGone
		}
		return reapPreservedModified
	}
	return reapRemoved
}

func (l *PlaceholderLedger) hasLiveOwnerLocked(e PlaceholderEntry) bool {
	for _, owner := range e.Owners {
		if _, ok := l.activeTurns[owner]; ok {
			return true
		}
	}
	return false
}

func (l *PlaceholderLedger) sortedPathsLocked() []string {
	out := make([]string, 0, len(l.entries))
	for p := range l.entries {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func (l *PlaceholderLedger) persistLocked() error {
	if l.path == "" {
		return nil
	}
	dir := filepath.Dir(l.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("mkdir ledger dir %q: %w", dir, err)
	}
	paths := l.sortedPathsLocked()
	doc := placeholderLedgerFile{
		Version: 1,
		Entries: make([]PlaceholderEntry, 0, len(paths)),
	}
	for _, p := range paths {
		doc.Entries = append(doc.Entries, l.entries[p])
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal placeholder ledger: %w", err)
	}
	raw = append(raw, '\n')

	tmpPath := l.path + ".tmp." + uuid.NewString()
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open temp placeholder ledger: %w", err)
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("write temp placeholder ledger: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("fsync temp placeholder ledger: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close temp placeholder ledger: %w", err)
	}
	if err := os.Rename(tmpPath, l.path); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("rename placeholder ledger: %w", err)
	}
	if df, derr := os.Open(dir); derr == nil {
		_ = df.Sync()
		_ = df.Close()
	}
	return nil
}

func matchesPlaceholderOnDisk(e PlaceholderEntry, info os.FileInfo) bool {
	if info == nil || info.Mode()&os.ModeSymlink != 0 {
		return false
	}
	if uint32(info.Mode().Perm()) != e.Mode {
		return false
	}
	switch e.State {
	case placeholderStateActive:
		dev, ino, ok := statDevIno(info)
		if !ok || dev != e.Dev || ino != e.Ino {
			return false
		}
		if info.ModTime().UnixNano() != e.MtimeNS {
			return false
		}
	case placeholderStatePending:
		// Only matched if the daemon crashed between disk create and Phase 2 fsync.
		if e.CreatedAfterNS > 0 && info.ModTime().UnixNano() < e.CreatedAfterNS {
			return false
		}
	default:
		return false
	}
	switch e.Kind {
	case PlaceholderKindFile:
		return info.Mode().IsRegular() && info.Size() == 0
	case PlaceholderKindDir:
		return info.IsDir() && isEmptyDirNoFollow(e.Path)
	default:
		return false
	}
}

func isEmptyDirNoFollow(dirPath string) bool {
	f, err := os.OpenFile(dirPath, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	entries, err := f.ReadDir(1)
	if errors.Is(err, io.EOF) {
		return len(entries) == 0
	}
	return err == nil && len(entries) == 0
}

func statDevIno(info os.FileInfo) (dev uint64, ino uint64, ok bool) {
	if info == nil {
		return 0, 0, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return 0, 0, false
	}
	return uint64(st.Dev), uint64(st.Ino), true
}

func cleanPlaceholderAbs(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if abs, err := filepath.Abs(s); err == nil {
		return filepath.Clean(abs)
	}
	return filepath.Clean(s)
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

func removeString(list []string, target string) []string {
	var out []string
	for _, s := range list {
		if s != target {
			out = append(out, s)
		}
	}
	return out
}

// placeholderLedgersByStore attaches an optional *PlaceholderLedger to a
// *GitWorktreeStore without altering GitWorktreeStore's struct layout (pinned
// by AST red-team guard tests).
var placeholderLedgersByStore sync.Map // map[*GitWorktreeStore]*PlaceholderLedger

// SetPlaceholderLedger attaches ledger to s so Snapshot and Diff ignore strictly
// unchanged ledgered bwrap mountpoint placeholders while still capturing any
// non-ledgered or modified files.
func (s *GitWorktreeStore) SetPlaceholderLedger(ledger *PlaceholderLedger) {
	if s == nil {
		return
	}
	if ledger == nil {
		placeholderLedgersByStore.Delete(s)
		return
	}
	placeholderLedgersByStore.Store(s, ledger)
}

func (s *GitWorktreeStore) getPlaceholderLedger() *PlaceholderLedger {
	if s == nil {
		return nil
	}
	v, ok := placeholderLedgersByStore.Load(s)
	if !ok || v == nil {
		return nil
	}
	return v.(*PlaceholderLedger)
}
