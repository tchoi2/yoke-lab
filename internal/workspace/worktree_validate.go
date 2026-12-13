package workspace

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ErrNotGitWorktree is returned when a supplied path is not a valid git worktree root.
var ErrNotGitWorktree = errors.New("not a git worktree")

// GitWorktreeInfo describes a validated git worktree root directory.
type GitWorktreeInfo struct {
	Path      string // canonical EvalSymlinks(Abs(path)) worktree root
	Branch    string // current branch name (empty on detached HEAD or unborn branch)
	HeadOID   string // resolved HEAD commit OID (empty on unborn repo)
	CommonDir string // canonical git common dir
	IsLinked  bool   // true when .git is a gitdir pointer file (linked worktree)
}

// CanonicalizeWorktreePath returns an absolute, symlink-resolved (when existing), cleaned path.
// If the path does not exist on disk yet/anymore, it falls back to filepath.Clean(filepath.Abs(rawPath))
// with any existing parent prefix symlink-resolved so bindings still match after directory removal.
func CanonicalizeWorktreePath(rawPath string) (string, error) {
	p := strings.TrimSpace(rawPath)
	if p == "" {
		return "", fmt.Errorf("worktree path is required: %w", ErrNotGitWorktree)
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", fmt.Errorf("resolve worktree path %q: %w", rawPath, err)
	}
	if resolved, rerr := filepath.EvalSymlinks(abs); rerr == nil {
		return filepath.Clean(resolved), nil
	}
	// Resolve existing ancestor symlinks (e.g. /var -> /private/var) if leaf was removed.
	dir := filepath.Dir(abs)
	base := filepath.Base(abs)
	if resolvedDir, rerr := filepath.EvalSymlinks(dir); rerr == nil {
		return filepath.Clean(filepath.Join(resolvedDir, base)), nil
	}
	return filepath.Clean(abs), nil
}

// ValidateGitWorktree verifies that rawPath exists, is a directory, is inside a git work tree,
// is the worktree root (--show-toplevel matches canonical path), and appears as a non-bare
// worktree in `git worktree list --porcelain`. All git invocations run under LC_ALL=C / LANG=C.
func ValidateGitWorktree(ctx context.Context, rawPath string) (GitWorktreeInfo, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	p := strings.TrimSpace(rawPath)
	if p == "" {
		return GitWorktreeInfo{}, fmt.Errorf("worktree path is required: %w", ErrNotGitWorktree)
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return GitWorktreeInfo{}, fmt.Errorf("resolve worktree path %q: %v: %w", rawPath, err, ErrNotGitWorktree)
	}
	info, err := os.Stat(abs)
	if err != nil {
		return GitWorktreeInfo{}, fmt.Errorf("worktree path %q: %v: %w", rawPath, err, ErrNotGitWorktree)
	}
	if !info.IsDir() {
		return GitWorktreeInfo{}, fmt.Errorf("worktree path %q is not a directory: %w", rawPath, ErrNotGitWorktree)
	}
	canonPath, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return GitWorktreeInfo{}, fmt.Errorf("canonicalize worktree path %q: %v: %w", rawPath, err, ErrNotGitWorktree)
	}
	canonPath = filepath.Clean(canonPath)

	inTreeOut, err := runGit(ctx, canonPath, nil, nil, "rev-parse", "--is-inside-work-tree")
	if err != nil || strings.TrimSpace(string(inTreeOut)) != "true" {
		return GitWorktreeInfo{}, fmt.Errorf("path %q is not a git worktree: %w", rawPath, ErrNotGitWorktree)
	}

	topOut, err := runGit(ctx, canonPath, nil, nil, "rev-parse", "--show-toplevel")
	if err != nil {
		return GitWorktreeInfo{}, fmt.Errorf("path %q failed git rev-parse --show-toplevel: %v: %w", rawPath, err, ErrNotGitWorktree)
	}
	topPath, err := CanonicalizeWorktreePath(strings.TrimSpace(string(topOut)))
	if err != nil || topPath != canonPath {
		return GitWorktreeInfo{}, fmt.Errorf("path %q is not a git worktree root (toplevel=%q): %w", rawPath, topPath, ErrNotGitWorktree)
	}

	porcelainOut, err := runGit(ctx, canonPath, nil, nil, "worktree", "list", "--porcelain")
	if err != nil {
		return GitWorktreeInfo{}, fmt.Errorf("path %q failed git worktree list: %v: %w", rawPath, err, ErrNotGitWorktree)
	}
	if !porcelainContainsWorktree(string(porcelainOut), canonPath) {
		return GitWorktreeInfo{}, fmt.Errorf("path %q is not registered in git worktree list: %w", rawPath, ErrNotGitWorktree)
	}

	dotGitInfo, err := os.Lstat(filepath.Join(canonPath, ".git"))
	if err != nil {
		return GitWorktreeInfo{}, fmt.Errorf("path %q missing .git entry: %v: %w", rawPath, err, ErrNotGitWorktree)
	}
	isLinked := dotGitInfo.Mode().IsRegular()

	branch := ""
	if brOut, berr := runGit(ctx, canonPath, nil, nil, "branch", "--show-current"); berr == nil {
		branch = strings.TrimSpace(string(brOut))
	}

	headOID := ""
	if oidOut, oerr := runGit(ctx, canonPath, nil, nil, "rev-parse", "--verify", "--quiet", "HEAD^{commit}"); oerr == nil {
		headOID = strings.ToLower(strings.TrimSpace(string(oidOut)))
	}

	commonDir := ""
	if cdOut, cerr := runGit(ctx, canonPath, nil, nil, "rev-parse", "--git-common-dir"); cerr == nil {
		cd := strings.TrimSpace(string(cdOut))
		if cd != "" {
			if !filepath.IsAbs(cd) {
				cd = filepath.Join(canonPath, cd)
			}
			if ccd, ccerr := CanonicalizeWorktreePath(cd); ccerr == nil {
				commonDir = ccd
			}
		}
	}

	return GitWorktreeInfo{
		Path:      canonPath,
		Branch:    branch,
		HeadOID:   headOID,
		CommonDir: commonDir,
		IsLinked:  isLinked,
	}, nil
}

func porcelainContainsWorktree(porcelain, canonPath string) bool {
	var curPath string
	var curBare bool
	checkEntry := func() bool {
		if curPath == "" || curBare {
			return false
		}
		c, err := CanonicalizeWorktreePath(curPath)
		return err == nil && c == canonPath
	}

	for _, rawLine := range strings.Split(porcelain, "\n") {
		line := strings.TrimRight(rawLine, "\r")
		if line == "" {
			if checkEntry() {
				return true
			}
			curPath = ""
			curBare = false
			continue
		}
		if strings.HasPrefix(line, "worktree ") {
			curPath = strings.TrimPrefix(line, "worktree ")
		} else if line == "bare" {
			curBare = true
		}
	}
	return checkEntry()
}
