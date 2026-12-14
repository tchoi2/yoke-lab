// Package boundedout provides zero-dependency bounded output truncation and
// host spill-file helpers shared across internal/tools and internal/executor.
package boundedout

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	MaxOutputBytes = 32 * 1024 // 32 KB hard cap
	MaxOutputLines = 2048      // 2,048 lines hard cap
	maxSpillIDLen  = 128
)

// IsValidSpillID reports whether spillID is a safe single-segment filename token
// ([A-Za-z0-9._-]+, no path separators, no NUL bytes, no ".." segments).
func IsValidSpillID(spillID string) bool {
	if spillID == "" || len(spillID) > maxSpillIDLen || spillID == "." || strings.Contains(spillID, "..") {
		return false
	}
	for i := 0; i < len(spillID); i++ {
		c := spillID[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if !isAlpha && !isDigit && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// BoundedResult holds the capped output string plus truncation metadata.
type BoundedResult struct {
	Text        string
	SpillPath   string
	IsTruncated bool
	TotalBytes  int
	TotalLines  int
}

// BoundOutput enforces YOKE's 32KB / 2048-line hard cap (retaining 25% head + 75% tail on overflow).
// When truncated and spillID != "", the full raw text is written to <TMPDIR>/yoke-bash-<spillID>.log.
func BoundOutput(raw string, spillID string) BoundedResult {
	return BoundOutputWithLimit(raw, spillID, MaxOutputBytes)
}

// BoundOutputWithLimit enforces a custom byte ceiling (falling back to MaxOutputBytes when maxBytes <= 0)
// alongside MaxOutputLines, preserving 25% head + 75% tail when space permits.
func BoundOutputWithLimit(raw string, spillID string, maxBytes int) BoundedResult {
	if maxBytes <= 0 {
		maxBytes = MaxOutputBytes
	}
	totalBytes := len(raw)
	lines := strings.Split(raw, "\n")
	totalLines := len(lines)

	if totalBytes <= maxBytes && totalLines <= MaxOutputLines {
		return BoundedResult{
			Text:        raw,
			IsTruncated: false,
			TotalBytes:  totalBytes,
			TotalLines:  totalLines,
		}
	}

	var spillPath string
	if IsValidSpillID(spillID) {
		tmpDir := filepath.Clean(os.TempDir())
		p := filepath.Join(tmpDir, fmt.Sprintf("yoke-bash-%s.log", spillID))
		if filepath.Dir(p) == tmpDir {
			if err := os.WriteFile(p, []byte(raw), 0o600); err == nil {
				spillPath = p
			}
		}
	}

	// 1. Line-level 25% head + 75% tail slice first if lines exceed MaxOutputLines
	working := raw
	if totalLines > MaxOutputLines {
		headLines := MaxOutputLines / 4
		tailLines := MaxOutputLines - headLines
		omittedLines := totalLines - headLines - tailLines
		note := fmt.Sprintf("\n... [truncated %d lines (%d total bytes)", omittedLines, totalBytes)
		if spillPath != "" {
			note += fmt.Sprintf("; full output saved to %s", spillPath)
		}
		note += "] ...\n"
		working = strings.Join(lines[:headLines], "\n") + note + strings.Join(lines[totalLines-tailLines:], "\n")
	}

	// 2. Byte-level 25% head + 75% tail slice if still > maxBytes
	if len(working) > maxBytes {
		noteSample := fmt.Sprintf("\n... [truncated %d bytes (%d lines total)", totalBytes, totalLines)
		if spillPath != "" {
			noteSample += fmt.Sprintf("; full output saved to %s", spillPath)
		}
		noteSample += "] ...\n"
		if maxBytes <= len(noteSample)+16 {
			const shortMarker = "...[truncated]"
			if maxBytes <= len(shortMarker) {
				working = raw[:maxBytes]
			} else {
				avail := maxBytes - len(shortMarker)
				headB := avail / 4
				tailB := avail - headB
				working = raw[:headB] + shortMarker + raw[len(raw)-tailB:]
			}
		} else {
			budget := maxBytes - len(noteSample)
			headB := budget / 4
			tailB := budget - headB
			omittedB := totalBytes - headB - tailB
			if omittedB < 0 {
				omittedB = 0
			}
			note := fmt.Sprintf("\n... [truncated %d bytes (%d lines total)", omittedB, totalLines)
			if spillPath != "" {
				note += fmt.Sprintf("; full output saved to %s", spillPath)
			}
			note += "] ...\n"
			working = raw[:headB] + note + raw[len(raw)-tailB:]
			if len(working) > maxBytes {
				working = working[:maxBytes]
			}
		}
	}

	return BoundedResult{
		Text:        working,
		SpillPath:   spillPath,
		IsTruncated: true,
		TotalBytes:  totalBytes,
		TotalLines:  totalLines,
	}
}
