package yokedriver

import (
	"fmt"
	"path"
	"strings"

	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

// ValidateWorkDir validates an absolute sandbox workspace root path.
func ValidateWorkDir(workDir string) (string, error) {
	trimmed := strings.TrimSpace(workDir)
	if trimmed == "" {
		return "/workspace", nil
	}
	if strings.ContainsRune(trimmed, 0) || strings.ContainsRune(trimmed, '\\') {
		return "", fmt.Errorf("%w: work_dir contains forbidden characters", sandboxdriver.ErrPathViolation)
	}
	if !strings.HasPrefix(trimmed, "/") {
		return "", fmt.Errorf("%w: work_dir %q must be an absolute path", sandboxdriver.ErrPathViolation, trimmed)
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == ".." {
			return "", fmt.Errorf("%w: work_dir %q must not contain parent traversal", sandboxdriver.ErrPathViolation, trimmed)
		}
	}
	cleaned := path.Clean(trimmed)
	if cleaned == "/" {
		return "", fmt.Errorf("%w: work_dir must not be filesystem root '/'", sandboxdriver.ErrPathViolation)
	}
	return cleaned, nil
}

// ValidateWorkspaceRelPath validates that rel is a safe relative path strictly
// contained inside the sandbox workspace root. When allowDot is true, "" and "."
// resolve to "." (the workspace root itself).
func ValidateWorkspaceRelPath(rel string, allowDot bool) (string, error) {
	if strings.ContainsRune(rel, 0) {
		return "", fmt.Errorf("%w: path contains NUL byte", sandboxdriver.ErrPathViolation)
	}
	if strings.ContainsRune(rel, '\\') {
		return "", fmt.Errorf("%w: path %q contains backslash", sandboxdriver.ErrPathViolation, rel)
	}
	if rel == "" {
		if allowDot {
			return ".", nil
		}
		return "", fmt.Errorf("%w: empty path", sandboxdriver.ErrPathViolation)
	}
	if strings.HasPrefix(rel, "/") {
		return "", fmt.Errorf("%w: absolute path %q is not allowed", sandboxdriver.ErrPathViolation, rel)
	}
	for _, seg := range strings.Split(rel, "/") {
		if seg == ".." {
			return "", fmt.Errorf("%w: path traversal in %q", sandboxdriver.ErrPathViolation, rel)
		}
	}

	cleaned := path.Clean(rel)
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", fmt.Errorf("%w: path %q escapes workspace", sandboxdriver.ErrPathViolation, rel)
	}
	if cleaned == "." {
		if allowDot {
			return ".", nil
		}
		return "", fmt.Errorf("%w: path %q must reference a file inside workspace", sandboxdriver.ErrPathViolation, rel)
	}
	return cleaned, nil
}

// JoinWorkspacePath joins a validated workspace root and validated relative path.
func JoinWorkspacePath(workDir, rel string) string {
	if rel == "" || rel == "." {
		return workDir
	}
	return path.Join(workDir, rel)
}

// ValidateGitBaseRef strictly validates a git ref passed to `git bundle create`
// against CLI flag injection, control chars, whitespace, and malformed ref syntax.
func ValidateGitBaseRef(ref string) (string, error) {
	trimmed := strings.TrimSpace(ref)
	if trimmed == "" {
		return "HEAD", nil
	}
	if strings.HasPrefix(trimmed, "-") {
		return "", fmt.Errorf("%w: base_ref %q must not start with '-'", sandboxdriver.ErrInvalidParams, trimmed)
	}
	if len(trimmed) > 256 {
		return "", fmt.Errorf("%w: base_ref exceeds maximum length", sandboxdriver.ErrInvalidParams)
	}
	if strings.Contains(trimmed, "..") || strings.Contains(trimmed, "@{") || strings.Contains(trimmed, "//") {
		return "", fmt.Errorf("%w: base_ref %q contains forbidden sequence", sandboxdriver.ErrInvalidParams, trimmed)
	}
	for _, r := range trimmed {
		if r <= 0x20 || r == 0x7f {
			return "", fmt.Errorf("%w: base_ref contains whitespace or control character", sandboxdriver.ErrInvalidParams)
		}
		switch {
		case r >= 'a' && r <= 'z',
			r >= 'A' && r <= 'Z',
			r >= '0' && r <= '9',
			r == '.', r == '_', r == '-', r == '/', r == '~', r == '^':
		default:
			return "", fmt.Errorf("%w: base_ref %q contains disallowed character %q", sandboxdriver.ErrInvalidParams, trimmed, r)
		}
	}
	return trimmed, nil
}
