//go:build !unix

package store

// StatPathDev returns (0, false) on platforms without POSIX st_dev semantics.
func StatPathDev(string) (uint64, bool) { return 0, false }
