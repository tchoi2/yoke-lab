package tools

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	MaxOutputBytes = 32 * 1024 // 32 KB hard cap
	MaxOutputLines = 2048      // 2,048 lines hard cap
)

// BoundedResult holds the capped output string plus truncation metadata.
type BoundedResult struct {
	Text        string
	SpillPath   string
	IsTruncated bool
	TotalBytes  int
	TotalLines  int
}

// BoundOutput enforces TAWL's 32KB / 2048-line hard cap (retaining 25% head + 75% tail on overflow).
// When truncated and spillID != "", the full raw text is written to /tmp/tawl-bash-<spillID>.log.
func BoundOutput(raw string, spillID string) BoundedResult {
	totalBytes := len(raw)
	lines := strings.Split(raw, "\n")
	totalLines := len(lines)

	if totalBytes <= MaxOutputBytes && totalLines <= MaxOutputLines {
		return BoundedResult{
			Text:        raw,
			IsTruncated: false,
			TotalBytes:  totalBytes,
			TotalLines:  totalLines,
		}
	}

	var spillPath string
	if spillID != "" {
		p := filepath.Join(os.TempDir(), fmt.Sprintf("tawl-bash-%s.log", spillID))
		if err := os.WriteFile(p, []byte(raw), 0o600); err == nil {
			spillPath = p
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

	// 2. Byte-level 25% head + 75% tail slice if still > MaxOutputBytes
	if len(working) > MaxOutputBytes {
		budget := MaxOutputBytes - 220
		headB := budget / 4
		tailB := budget - headB
		omittedB := totalBytes - headB - tailB
		note := fmt.Sprintf("\n... [truncated %d bytes (%d lines total)", omittedB, totalLines)
		if spillPath != "" {
			note += fmt.Sprintf("; full output saved to %s", spillPath)
		}
		note += "] ...\n"
		working = raw[:headB] + note + raw[len(raw)-tailB:]
	}

	return BoundedResult{
		Text:        working,
		SpillPath:   spillPath,
		IsTruncated: true,
		TotalBytes:  totalBytes,
		TotalLines:  totalLines,
	}
}
