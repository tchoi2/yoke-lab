package agy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// SupportedAgyVersions is the explicit allowlist of Antigravity CLI versions
// whose conversation SQLite DDL and trajectory_metadata_blob protobuf tree have
// been audited against db_scrub.go. Running any other version, or one whose
// version cannot be determined, fails closed so schema or protobuf drift cannot
// silently weaken enforcement.
//
// Cross-version resume between the listed versions (a conversation whose Zone 1
// guard recorded one supported version resumed by another) is allowed ONLY
// because the audited sqlite_master DDL and protobuf field/wire-type tree are
// byte-for-byte identical across them. Before adding a version, capture a real
// conversation DB from it and diff both against db_scrub.go and the testdata
// fixtures; if either differs, db_scrub.go must change first and the resume
// rule must be revisited.
var SupportedAgyVersions = []string{"1.5.31", "1.5.32"}

// IsSupportedAgyVersion reports whether v (after trimming whitespace) is in
// SupportedAgyVersions. The empty string is never supported.
func IsSupportedAgyVersion(v string) bool {
	v = strings.TrimSpace(v)
	if v == "" {
		return false
	}
	for _, s := range SupportedAgyVersions {
		if v == s {
			return true
		}
	}
	return false
}

// SupportedAgyVersionsString renders the allowlist for error messages.
func SupportedAgyVersionsString() string {
	return strings.Join(SupportedAgyVersions, ", ")
}

// ErrAgyVersionUnsupported is returned when the configured agy binary does not
// appear in SupportedAgyVersions or its version cannot be determined.
var ErrAgyVersionUnsupported = errors.New("agy_version_unsupported")

// AgyVersionUnsupportedError reports an unsupported or unreadable agy binary
// version and unwraps to ErrAgyVersionUnsupported.
type AgyVersionUnsupportedError struct {
	Binary    string
	Detected  string
	Supported string
	Cause     error
}

func (e *AgyVersionUnsupportedError) Error() string {
	if e == nil {
		return ErrAgyVersionUnsupported.Error()
	}
	supported := e.Supported
	if supported == "" {
		supported = SupportedAgyVersionsString()
	}
	if e.Cause != nil {
		return fmt.Sprintf("%s: failed to verify agy binary %q version (requires one of: %s): %v",
			ErrAgyVersionUnsupported.Error(), e.Binary, supported, e.Cause)
	}
	return fmt.Sprintf("%s: agy binary %q reported version %q, yoke supports only: %s",
		ErrAgyVersionUnsupported.Error(), e.Binary, e.Detected, supported)
}

func (e *AgyVersionUnsupportedError) Unwrap() error {
	return ErrAgyVersionUnsupported
}

var semverExtractRe = regexp.MustCompile(`\bv?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)\b`)

// ParseAgyVersion extracts the semantic version from `agy --version` output.
func ParseAgyVersion(output string) (string, error) {
	trimmed := strings.TrimSpace(output)
	if trimmed == "" {
		return "", fmt.Errorf("empty version output")
	}
	m := semverExtractRe.FindStringSubmatch(trimmed)
	if len(m) < 2 {
		return "", fmt.Errorf("could not parse semantic version from %q", trimmed)
	}
	return m[1], nil
}

// VerifyAgyVersionString checks that detected is in SupportedAgyVersions.
func VerifyAgyVersionString(binary, detected string) error {
	ver := strings.TrimSpace(detected)
	if !IsSupportedAgyVersion(ver) {
		return &AgyVersionUnsupportedError{
			Binary:    binary,
			Detected:  ver,
			Supported: SupportedAgyVersionsString(),
		}
	}
	return nil
}

// DetectAndVerifyAgyVersion runs `<binary> --version` with a bounded timeout
// and sanitized environment, parses the semantic version, and fails closed
// with *AgyVersionUnsupportedError if it is not in SupportedAgyVersions.
func DetectAndVerifyAgyVersion(ctx context.Context, binary string) (string, error) {
	bin := strings.TrimSpace(binary)
	if bin == "" {
		bin = defaultBinary
	}
	resolved, err := exec.LookPath(bin)
	if err != nil {
		return "", &AgyVersionUnsupportedError{
			Binary:    bin,
			Supported: SupportedAgyVersionsString(),
			Cause:     err,
		}
	}
	vctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(vctx, resolved, "--version")
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"AGY_CLI_DISABLE_AUTO_UPDATE=true",
		"ANTIGRAVITY_SENTRY_SAMPLE_RATE=0",
	}
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return "", &AgyVersionUnsupportedError{
			Binary:    bin,
			Supported: SupportedAgyVersionsString(),
			Cause:     fmt.Errorf("%w (output: %q)", err, strings.TrimSpace(out.String())),
		}
	}
	ver, err := ParseAgyVersion(out.String())
	if err != nil {
		return "", &AgyVersionUnsupportedError{
			Binary:    bin,
			Supported: SupportedAgyVersionsString(),
			Cause:     err,
		}
	}
	if err := VerifyAgyVersionString(bin, ver); err != nil {
		return "", err
	}
	return ver, nil
}
