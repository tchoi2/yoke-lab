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

// PinnedAgyVersion is the exact Antigravity CLI version to which yoke's
// conversation SQLite DDL pin and trajectory_metadata_blob protobuf allowlist
// are bound. Running an unverified agy version fails closed so schema or
// protobuf drift cannot silently weaken enforcement.
const PinnedAgyVersion = "1.5.31"

// ErrAgyVersionUnsupported is returned when the configured agy binary does not
// match PinnedAgyVersion or its version cannot be determined.
var ErrAgyVersionUnsupported = errors.New("agy_version_unsupported")

// AgyVersionUnsupportedError reports an unsupported or unreadable agy binary
// version and unwraps to ErrAgyVersionUnsupported.
type AgyVersionUnsupportedError struct {
	Binary   string
	Detected string
	Pinned   string
	Cause    error
}

func (e *AgyVersionUnsupportedError) Error() string {
	if e == nil {
		return ErrAgyVersionUnsupported.Error()
	}
	pinned := e.Pinned
	if pinned == "" {
		pinned = PinnedAgyVersion
	}
	if e.Cause != nil {
		return fmt.Sprintf("%s: failed to verify agy binary %q version (requires pinned %s): %v",
			ErrAgyVersionUnsupported.Error(), e.Binary, pinned, e.Cause)
	}
	return fmt.Sprintf("%s: agy binary %q reported version %q, yoke requires pinned version %q",
		ErrAgyVersionUnsupported.Error(), e.Binary, e.Detected, pinned)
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

// VerifyAgyVersionString checks that detected matches PinnedAgyVersion.
func VerifyAgyVersionString(binary, detected string) error {
	ver := strings.TrimSpace(detected)
	if ver != PinnedAgyVersion {
		return &AgyVersionUnsupportedError{
			Binary:   binary,
			Detected: ver,
			Pinned:   PinnedAgyVersion,
		}
	}
	return nil
}

// DetectAndVerifyAgyVersion runs `<binary> --version` with a bounded timeout
// and sanitized environment, parses the semantic version, and fails closed
// with *AgyVersionUnsupportedError if it does not equal PinnedAgyVersion.
func DetectAndVerifyAgyVersion(ctx context.Context, binary string) (string, error) {
	bin := strings.TrimSpace(binary)
	if bin == "" {
		bin = defaultBinary
	}
	resolved, err := exec.LookPath(bin)
	if err != nil {
		return "", &AgyVersionUnsupportedError{
			Binary: bin,
			Pinned: PinnedAgyVersion,
			Cause:  err,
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
			Binary: bin,
			Pinned: PinnedAgyVersion,
			Cause:  fmt.Errorf("%w (output: %q)", err, strings.TrimSpace(out.String())),
		}
	}
	ver, err := ParseAgyVersion(out.String())
	if err != nil {
		return "", &AgyVersionUnsupportedError{
			Binary: bin,
			Pinned: PinnedAgyVersion,
			Cause:  err,
		}
	}
	if err := VerifyAgyVersionString(bin, ver); err != nil {
		return "", err
	}
	return ver, nil
}
