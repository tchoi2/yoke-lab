package tools

import "github.com/tchoi2/yoke/internal/boundedout"

const (
	MaxOutputBytes = boundedout.MaxOutputBytes
	MaxOutputLines = boundedout.MaxOutputLines
)

// BoundedResult holds the capped output string plus truncation metadata.
type BoundedResult = boundedout.BoundedResult

// IsValidSpillID reports whether spillID is a safe single-segment filename token
// ([A-Za-z0-9._-]+, no path separators, no NUL bytes, no ".." segments).
func IsValidSpillID(spillID string) bool {
	return boundedout.IsValidSpillID(spillID)
}

// BoundOutput enforces YOKE's 32KB / 2048-line hard cap (retaining 25% head + 75% tail on overflow).
// When truncated and spillID != "", the full raw text is written to /tmp/yoke-bash-<spillID>.log.
func BoundOutput(raw string, spillID string) BoundedResult {
	return boundedout.BoundOutput(raw, spillID)
}

// BoundOutputWithLimit enforces a custom byte ceiling (falling back to MaxOutputBytes when maxBytes <= 0)
// alongside MaxOutputLines, preserving 25% head + 75% tail when space permits.
func BoundOutputWithLimit(raw string, spillID string, maxBytes int) BoundedResult {
	return boundedout.BoundOutputWithLimit(raw, spillID, maxBytes)
}
