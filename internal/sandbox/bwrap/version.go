package bwrap

import (
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
)

// BwrapVersion represents a parsed semantic bubblewrap version (major.minor.patch).
type BwrapVersion struct {
	Major int
	Minor int
	Patch int
}

// String formats the version as "major.minor.patch".
func (v BwrapVersion) String() string {
	return fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
}

// SupportsTmpfsSize reports whether this bubblewrap version supports `--size`
// before `--tmpfs` (introduced in bubblewrap 0.7.0).
func (v BwrapVersion) SupportsTmpfsSize() bool {
	if v.Major > 0 {
		return true
	}
	return v.Major == 0 && v.Minor >= 7
}

// ParseBwrapVersion parses `bwrap --version` output such as "bubblewrap 0.6.1"
// or "bubblewrap 0.9.0-1ubuntu1".
func ParseBwrapVersion(raw string) (BwrapVersion, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return BwrapVersion{}, fmt.Errorf("empty bwrap version output")
	}
	// Take the first non-empty line, then find the token containing dots.
	if nl := strings.IndexByte(s, '\n'); nl >= 0 {
		s = strings.TrimSpace(s[:nl])
	}
	fields := strings.Fields(s)
	verToken := ""
	for _, f := range fields {
		if strings.Contains(f, ".") {
			verToken = f
			break
		}
	}
	if verToken == "" {
		return BwrapVersion{}, fmt.Errorf("unparseable bwrap version %q", raw)
	}
	verToken = strings.TrimPrefix(verToken, "v")
	parts := strings.Split(verToken, ".")
	if len(parts) < 2 {
		return BwrapVersion{}, fmt.Errorf("incomplete bwrap version %q", raw)
	}
	major, err := parseLeadingUint(parts[0])
	if err != nil {
		return BwrapVersion{}, fmt.Errorf("invalid bwrap major version in %q: %w", raw, err)
	}
	minor, err := parseLeadingUint(parts[1])
	if err != nil {
		return BwrapVersion{}, fmt.Errorf("invalid bwrap minor version in %q: %w", raw, err)
	}
	patch := 0
	if len(parts) >= 3 {
		p, err := parseLeadingUint(parts[2])
		if err != nil {
			return BwrapVersion{}, fmt.Errorf("invalid bwrap patch version in %q: %w", raw, err)
		}
		patch = p
	}
	return BwrapVersion{Major: major, Minor: minor, Patch: patch}, nil
}

func parseLeadingUint(s string) (int, error) {
	end := 0
	for end < len(s) && s[end] >= '0' && s[end] <= '9' {
		end++
	}
	if end == 0 {
		return 0, fmt.Errorf("expected digits in %q", s)
	}
	v, err := strconv.Atoi(s[:end])
	if err != nil || v < 0 {
		return 0, fmt.Errorf("invalid number %q", s[:end])
	}
	return v, nil
}

// DetectBwrapVersion invokes `<bwrapPath> --version` and parses the output.
// If bwrapPath is empty, "bwrap" is resolved via PATH.
func DetectBwrapVersion(ctx context.Context, bwrapPath string) (BwrapVersion, error) {
	bin := strings.TrimSpace(bwrapPath)
	if bin == "" {
		lp, err := exec.LookPath("bwrap")
		if err != nil {
			return BwrapVersion{}, fmt.Errorf("locate bwrap: %w", err)
		}
		bin = lp
	}
	out, err := exec.CommandContext(ctx, bin, "--version").CombinedOutput()
	if err != nil {
		return BwrapVersion{}, fmt.Errorf("run %s --version: %w (%s)", bin, err, strings.TrimSpace(string(out)))
	}
	return ParseBwrapVersion(string(out))
}
