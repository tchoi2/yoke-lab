package main

import "github.com/tchoi2/tawl/internal/termutil"

// sanitizeForTerminal delegates to internal/termutil.SanitizeForTerminal so CLI and TUI
// apply identical terminal escape and Unicode bidirectional control neutralization.
func sanitizeForTerminal(s string) string {
	return termutil.SanitizeForTerminal(s)
}
