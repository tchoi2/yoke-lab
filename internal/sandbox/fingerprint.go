package sandbox

import (
	"runtime/debug"
	"strings"
)

// ProbeCommitSHA returns the VCS revision embedded in Go build info (shortened
// to 12 hex characters, with "-dirty" appended when vcs.modified is true),
// falling back cleanly to "dev" when VCS metadata is unavailable.
func ProbeCommitSHA() string {
	info, ok := debug.ReadBuildInfo()
	return ProbeCommitSHAFromBuildInfo(info, ok)
}

// ProbeCommitSHAFromBuildInfo formats the VCS revision from a *debug.BuildInfo
// snapshot using the canonical 12-char (+ optional "-dirty") or "dev" format.
func ProbeCommitSHAFromBuildInfo(info *debug.BuildInfo, ok bool) string {
	if !ok || info == nil {
		return "dev"
	}
	var rev string
	var modified bool
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = strings.TrimSpace(s.Value)
		case "vcs.modified":
			modified = strings.TrimSpace(s.Value) == "true"
		}
	}
	if rev == "" {
		return "dev"
	}
	if len(rev) > 12 {
		rev = rev[:12]
	}
	if modified {
		rev += "-dirty"
	}
	return rev
}
