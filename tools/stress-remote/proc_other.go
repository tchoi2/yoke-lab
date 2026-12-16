//go:build !linux

package main

func readProcSample(pid int) (rssKB int64, openFDs int, ok bool) {
	return 0, 0, false
}

func findDirectChildPID(parentPID int, wantBase string) (int, bool) {
	return 0, false
}
