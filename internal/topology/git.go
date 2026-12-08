package topology

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// GitResolver resolves git repository root, worktree flag, and HEAD branch
// strictly via filesystem inspection (zero git subprocesses), cached per cwd.
type GitResolver struct {
	mu    sync.RWMutex
	cache map[string]GitInfo
}

// NewGitResolver constructs an empty thread-safe GitResolver.
func NewGitResolver() *GitResolver {
	return &GitResolver{cache: make(map[string]GitInfo)}
}

// Resolve inspects cwd and its ancestor directories for a .git directory or
// worktree .git file. Results are cached by cleaned directory path.
func (r *GitResolver) Resolve(cwd string) GitInfo {
	cwd = strings.TrimSpace(cwd)
	if cwd == "" {
		return GitInfo{}
	}
	clean := filepath.Clean(cwd)

	r.mu.RLock()
	if info, ok := r.cache[clean]; ok {
		r.mu.RUnlock()
		return info
	}
	r.mu.RUnlock()

	var walked []string
	var resolved GitInfo
	dir := clean
	for {
		r.mu.RLock()
		if info, ok := r.cache[dir]; ok {
			r.mu.RUnlock()
			resolved = info
			break
		}
		r.mu.RUnlock()

		walked = append(walked, dir)
		dotGit := filepath.Join(dir, ".git")
		fi, err := os.Stat(dotGit)
		if err == nil {
			if fi.IsDir() {
				resolved = GitInfo{
					RepoRoot:       dir,
					WorktreeBranch: readGitHEADBranch(filepath.Join(dotGit, "HEAD")),
					IsWorktree:     false,
				}
			} else {
				resolved = resolveDotGitFile(dir, dotGit)
			}
			break
		}

		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}

	r.mu.Lock()
	if r.cache == nil {
		r.cache = make(map[string]GitInfo)
	}
	for _, d := range walked {
		r.cache[d] = resolved
	}
	r.cache[clean] = resolved
	r.mu.Unlock()

	return resolved
}

func resolveDotGitFile(workDir, dotGitPath string) GitInfo {
	b, err := os.ReadFile(dotGitPath)
	if err != nil {
		return GitInfo{}
	}
	var gitDir string
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if rest, ok := strings.CutPrefix(line, "gitdir:"); ok {
			gitDir = strings.TrimSpace(rest)
			break
		}
	}
	if gitDir == "" {
		return GitInfo{}
	}
	if !filepath.IsAbs(gitDir) {
		gitDir = filepath.Clean(filepath.Join(workDir, gitDir))
	} else {
		gitDir = filepath.Clean(gitDir)
	}

	branch := readGitHEADBranch(filepath.Join(gitDir, "HEAD"))

	// Prefer commondir file inside the worktree gitdir.
	if cb, err := os.ReadFile(filepath.Join(gitDir, "commondir")); err == nil {
		common := strings.TrimSpace(string(cb))
		if common != "" {
			if !filepath.IsAbs(common) {
				common = filepath.Clean(filepath.Join(gitDir, common))
			} else {
				common = filepath.Clean(common)
			}
			return GitInfo{
				RepoRoot:       repoRootFromGitCommonDir(common),
				WorktreeBranch: branch,
				IsWorktree:     true,
			}
		}
	}

	// Fallback: strip /worktrees/<name> from gitDir.
	slashed := filepath.ToSlash(gitDir)
	if idx := strings.LastIndex(slashed, "/worktrees/"); idx >= 0 {
		common := filepath.FromSlash(slashed[:idx])
		return GitInfo{
			RepoRoot:       repoRootFromGitCommonDir(common),
			WorktreeBranch: branch,
			IsWorktree:     true,
		}
	}

	// Submodule or non-worktree gitdir file: treat workDir as repo root.
	return GitInfo{
		RepoRoot:       workDir,
		WorktreeBranch: branch,
		IsWorktree:     false,
	}
}

func repoRootFromGitCommonDir(common string) string {
	common = filepath.Clean(common)
	if filepath.Base(common) == ".git" {
		return filepath.Dir(common)
	}
	return common
}

func readGitHEADBranch(headPath string) string {
	b, err := os.ReadFile(headPath)
	if err != nil {
		return ""
	}
	head := strings.TrimSpace(string(b))
	if head == "" {
		return ""
	}
	if ref, ok := strings.CutPrefix(head, "ref:"); ok {
		ref = strings.TrimSpace(ref)
		if branch, ok := strings.CutPrefix(ref, "refs/heads/"); ok {
			return branch
		}
		if tag, ok := strings.CutPrefix(ref, "refs/tags/"); ok {
			return tag
		}
		return ref
	}
	// Detached HEAD commit SHA: keep short 7-char prefix.
	if len(head) >= 7 {
		return head[:7]
	}
	return head
}
