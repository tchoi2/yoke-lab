//go:build linux

package main

import (
	"bufio"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// readProcSample collects RSS (KiB) and open FD count from /proc/<pid> on Linux.
func readProcSample(pid int) (rssKB int64, openFDs int, ok bool) {
	if pid <= 0 {
		return 0, 0, false
	}
	statusPath := filepath.Join("/proc", strconv.Itoa(pid), "status")
	f, err := os.Open(statusPath)
	if err != nil {
		return 0, 0, false
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "VmRSS:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if v, perr := strconv.ParseInt(fields[1], 10, 64); perr == nil {
					rssKB = v
				}
			}
			break
		}
	}

	fdDir := filepath.Join("/proc", strconv.Itoa(pid), "fd")
	entries, err := os.ReadDir(fdDir)
	if err == nil {
		openFDs = len(entries)
	}
	return rssKB, openFDs, true
}

// findDirectChildPID locates a live direct child process of parentPID whose executable
// basename or argv[0] matches wantBase (e.g. a sandbox driver binary).
func findDirectChildPID(parentPID int, wantBase string) (int, bool) {
	if parentPID <= 0 {
		return 0, false
	}
	wantBase = strings.TrimSpace(filepath.Base(wantBase))
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0, false
	}
	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(ent.Name())
		if err != nil || pid <= 0 || pid == parentPID {
			continue
		}
		ppid, ok := readPPID(pid)
		if !ok || ppid != parentPID {
			continue
		}
		if wantBase == "" || procMatchesBase(pid, wantBase) {
			return pid, true
		}
	}
	return 0, false
}

func readPPID(pid int) (int, bool) {
	raw, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if err != nil {
		return 0, false
	}
	// /proc/<pid>/stat format: "<pid> (<comm>) <state> <ppid> ..."
	s := string(raw)
	closeParen := strings.LastIndexByte(s, ')')
	if closeParen < 0 || closeParen+2 >= len(s) {
		return 0, false
	}
	fields := strings.Fields(s[closeParen+2:])
	if len(fields) < 2 {
		return 0, false
	}
	ppid, err := strconv.Atoi(fields[1])
	if err != nil {
		return 0, false
	}
	return ppid, true
}

func procMatchesBase(pid int, wantBase string) bool {
	if exe, err := os.Readlink(filepath.Join("/proc", strconv.Itoa(pid), "exe")); err == nil {
		clean := strings.TrimSuffix(exe, " (deleted)")
		if filepath.Base(clean) == wantBase {
			return true
		}
	}
	if raw, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "cmdline")); err == nil && len(raw) > 0 {
		parts := strings.Split(string(raw), "\x00")
		if len(parts) > 0 && filepath.Base(parts[0]) == wantBase {
			return true
		}
	}
	if raw, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "comm")); err == nil {
		comm := strings.TrimSpace(string(raw))
		if comm == wantBase || (len(wantBase) > 15 && comm == wantBase[:15]) {
			return true
		}
	}
	return false
}
