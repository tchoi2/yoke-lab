//go:build linux

package main

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// ReadProcessRSSBytes reads VmRSS and VmHWM (in bytes) from /proc/<pid>/status.
func ReadProcessRSSBytes(pid int) (rssBytes, hwmBytes int64) {
	if pid <= 0 {
		return 0, 0
	}
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0, 0
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "VmRSS:") {
			rssBytes = parseProcKBField(line)
		} else if strings.HasPrefix(line, "VmHWM:") {
			hwmBytes = parseProcKBField(line)
		}
	}
	return rssBytes, hwmBytes
}

func parseProcKBField(line string) int64 {
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return 0
	}
	kb, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil || kb < 0 {
		return 0
	}
	return kb * 1024
}

// ReadProcessTreeRSSBytes sums VmRSS across rootPID and all descendant processes
// reachable via /proc/<pid>/task/*/children.
func ReadProcessTreeRSSBytes(rootPID int) int64 {
	if rootPID <= 0 {
		return 0
	}
	visited := make(map[int]bool, 16)
	queue := []int{rootPID}
	var total int64
	for len(queue) > 0 {
		pid := queue[0]
		queue = queue[1:]
		if visited[pid] {
			continue
		}
		visited[pid] = true
		rss, hwm := ReadProcessRSSBytes(pid)
		if rss > 0 {
			total += rss
		} else if hwm > 0 {
			total += hwm
		}
		children := readDirectChildren(pid)
		for _, ch := range children {
			if !visited[ch] {
				queue = append(queue, ch)
			}
		}
	}
	return total
}

func readDirectChildren(pid int) []int {
	taskDir := fmt.Sprintf("/proc/%d/task", pid)
	entries, err := os.ReadDir(taskDir)
	if err != nil {
		return nil
	}
	var out []int
	for _, ent := range entries {
		raw, err := os.ReadFile(filepath.Join(taskDir, ent.Name(), "children"))
		if err != nil {
			continue
		}
		for _, tok := range strings.Fields(string(raw)) {
			if ch, err := strconv.Atoi(tok); err == nil && ch > 0 {
				out = append(out, ch)
			}
		}
	}
	return out
}

// ReadCgroupMemoryPeakBytes reads cgroup v2 memory.peak for pid when accessible.
func ReadCgroupMemoryPeakBytes(pid int) int64 {
	if pid <= 0 {
		return 0
	}
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "0::") {
			continue
		}
		rel := strings.TrimPrefix(line, "0::")
		rel = strings.TrimPrefix(rel, "/")
		if rel == "" {
			continue
		}
		peakPath := filepath.Join("/sys/fs/cgroup", filepath.FromSlash(rel), "memory.peak")
		pRaw, err := os.ReadFile(peakPath)
		if err != nil {
			return 0
		}
		v, err := strconv.ParseInt(strings.TrimSpace(string(pRaw)), 10, 64)
		if err != nil || v < 0 {
			return 0
		}
		return v
	}
	return 0
}

// DirSizeBytes walks root without following symlinks and sums regular file sizes.
func DirSizeBytes(root string) int64 {
	var total int64
	_ = filepath.WalkDir(root, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if info, ierr := d.Info(); ierr == nil && info.Mode().IsRegular() {
			total += info.Size()
		}
		return nil
	})
	return total
}
