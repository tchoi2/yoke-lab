//go:build unix

package store

import (
	"os"
	"syscall"
)

// StatPathDev returns the filesystem device ID (st_dev) for path, or (0, false) if unavailable.
func StatPathDev(path string) (uint64, bool) {
	info, err := os.Stat(path)
	if err != nil {
		return 0, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return 0, false
	}
	return uint64(st.Dev), true
}
