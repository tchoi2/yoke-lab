//go:build linux

package fakedriver

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	sandboxSweepPollInterval = 5 * time.Millisecond
	sandboxSweepMaxWait      = 2 * time.Second
	maxAncestorHops          = 1024
)

type sweepTarget struct {
	pid  int
	pgid int
}

// killSandboxProcesses terminates every live process belonging to the current
// UID whose working directory (/proc/<pid>/cwd) or command line
// (/proc/<pid>/cmdline) points under baseDir. This ensures detached children
// (such as setsid / start_new_session=True subprocesses) never outlive a
// destroyed or closed fake sandbox.
//
// Safety: refuses broad or non-absolute roots, skips PID <= 1, never signals
// self, parent, or any ancestor process (or their process groups), and checks
// path boundaries strictly so sibling sandboxes (e.g. sb-1 vs sb-10) are never
// affected.
func killSandboxProcesses(baseDir string) {
	roots := sweepRootsFor(baseDir)
	if len(roots) == 0 {
		return
	}

	protPIDs, protPGIDs := collectProtectedAncestors()
	uids := currentUIDSet()
	baseHints := sweepRootBaseHints(roots)

	deadline := time.Now().Add(sandboxSweepMaxWait)
	for {
		targets := findSandboxProcesses(roots, baseHints, uids, protPIDs)
		if len(targets) == 0 {
			return
		}
		signalSweepTargets(targets, protPIDs, protPGIDs)
		waitTargetsDead(targets, deadline)
		if !time.Now().Before(deadline) {
			return
		}
	}
}

func waitTargetsDead(targets []sweepTarget, deadline time.Time) {
	for time.Now().Before(deadline) {
		anyAlive := false
		for _, t := range targets {
			if procIsLive(t.pid) {
				anyAlive = true
				break
			}
		}
		if !anyAlive {
			return
		}
		time.Sleep(sandboxSweepPollInterval)
	}
}

func procIsLive(pid int) bool {
	if pid <= 1 {
		return false
	}
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return false
	}
	state, _, _, ok := parseProcStatFields(raw)
	return ok && state != 'Z' && state != 'X'
}

func validSweepRoot(p string) bool {
	p = filepath.Clean(strings.TrimSpace(p))
	if p == "" || !filepath.IsAbs(p) || p == "/" {
		return false
	}
	if filepath.Dir(p) == "/" {
		// Never sweep top-level system directories such as /tmp, /var, or /home.
		return false
	}
	if p == "/var/tmp" {
		return false
	}
	return true
}

func sweepRootsFor(baseDir string) []string {
	trimmed := strings.TrimSpace(baseDir)
	if trimmed == "" {
		return nil
	}
	clean := filepath.Clean(trimmed)
	if !validSweepRoot(clean) {
		return nil
	}
	roots := []string{clean}
	if resolved, err := filepath.EvalSymlinks(clean); err == nil {
		rc := filepath.Clean(resolved)
		if rc != clean && validSweepRoot(rc) {
			roots = append(roots, rc)
		}
	}
	return roots
}

func sweepRootBaseHints(roots []string) [][]byte {
	hints := make([][]byte, 0, len(roots))
	seen := make(map[string]bool, len(roots))
	for _, r := range roots {
		base := filepath.Base(r)
		if base != "" && !seen[base] {
			seen[base] = true
			hints = append(hints, []byte(base))
		}
	}
	return hints
}

func containsAnyHint(data []byte, hints [][]byte) bool {
	for _, h := range hints {
		if bytes.Contains(data, h) {
			return true
		}
	}
	return false
}

func currentUIDSet() map[uint32]bool {
	uids := make(map[uint32]bool, 2)
	uids[uint32(os.Getuid())] = true
	uids[uint32(os.Geteuid())] = true
	return uids
}

func parsePositivePID(name string) (int, bool) {
	if len(name) == 0 || name[0] < '1' || name[0] > '9' {
		return 0, false
	}
	n := 0
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	return n, n > 0
}

func parseProcStatFields(data []byte) (state byte, ppid int, pgid int, ok bool) {
	idx := bytes.LastIndexByte(data, ')')
	if idx < 0 || idx+1 >= len(data) {
		return 0, 0, 0, false
	}
	fields := bytes.Fields(data[idx+1:])
	if len(fields) < 3 || len(fields[0]) == 0 {
		return 0, 0, 0, false
	}
	pp, err1 := strconv.Atoi(string(fields[1]))
	pg, err2 := strconv.Atoi(string(fields[2]))
	if err1 != nil || err2 != nil {
		return 0, 0, 0, false
	}
	return fields[0][0], pp, pg, true
}

// collectProtectedAncestors returns the PIDs and PGIDs of self, parent, and
// every ancestor up to PID 1 so the sandbox sweep can never signal any of them.
func collectProtectedAncestors() (map[int]bool, map[int]bool) {
	pids := make(map[int]bool, 16)
	pgids := make(map[int]bool, 16)
	visited := make(map[int]bool, 16)

	self := os.Getpid()
	parent := os.Getppid()
	if self > 0 {
		pids[self] = true
	}
	if parent > 0 {
		pids[parent] = true
	}
	if pg := syscall.Getpgrp(); pg > 0 {
		pgids[pg] = true
	}

	walk := func(start int) {
		cur := start
		for hops := 0; hops < maxAncestorHops && cur > 1; hops++ {
			if visited[cur] {
				break
			}
			visited[cur] = true
			pids[cur] = true
			raw, err := os.ReadFile("/proc/" + strconv.Itoa(cur) + "/stat")
			if err != nil {
				break
			}
			_, ppid, pgid, ok := parseProcStatFields(raw)
			if !ok {
				break
			}
			if pgid > 0 {
				pgids[pgid] = true
			}
			cur = ppid
		}
	}
	walk(self)
	walk(parent)
	return pids, pgids
}

func readProcFileReusable(path string, buf []byte) ([]byte, bool) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, false
	}
	n, rerr := syscall.Read(fd, buf)
	_ = syscall.Close(fd)
	if rerr != nil || n <= 0 {
		return nil, false
	}
	if n < len(buf) {
		return buf[:n], true
	}
	// Rare: file exceeded reusable buffer size; fall back to full read.
	full, err := os.ReadFile(path)
	if err != nil || len(full) == 0 {
		return nil, false
	}
	return full, true
}

func findSandboxProcesses(roots []string, baseHints [][]byte, uids map[uint32]bool, protPIDs map[int]bool) []sweepTarget {
	procF, err := os.Open("/proc")
	if err != nil {
		return nil
	}
	names, rerr := procF.Readdirnames(-1)
	_ = procF.Close()
	if rerr != nil {
		return nil
	}

	linkBuf := make([]byte, 4096)
	cmdBuf := make([]byte, 16*1024)
	var targets []sweepTarget

	for _, name := range names {
		pid, ok := parsePositivePID(name)
		if !ok || pid <= 1 || protPIDs[pid] {
			continue
		}
		procDir := "/proc/" + name
		var st syscall.Stat_t
		if serr := syscall.Stat(procDir, &st); serr != nil || !uids[st.Uid] {
			continue
		}

		matched := false
		if n, lerr := syscall.Readlink(procDir+"/cwd", linkBuf); lerr == nil && n > 0 {
			if containsAnyHint(linkBuf[:n], baseHints) && cwdUnderAnyRoot(string(linkBuf[:n]), roots) {
				matched = true
			}
		}
		if !matched {
			if rawCmd, ok := readProcFileReusable(procDir+"/cmdline", cmdBuf); ok {
				if containsAnyHint(rawCmd, baseHints) && cmdlineUnderAnyRoot(rawCmd, roots) {
					matched = true
				}
			}
		}
		if !matched {
			continue
		}

		rawStat, serr := os.ReadFile(procDir + "/stat")
		if serr != nil {
			continue
		}
		state, _, pgid, ok := parseProcStatFields(rawStat)
		if !ok || state == 'Z' || state == 'X' {
			continue
		}
		targets = append(targets, sweepTarget{pid: pid, pgid: pgid})
	}
	return targets
}

func signalSweepTargets(targets []sweepTarget, protPIDs, protPGIDs map[int]bool) {
	for _, t := range targets {
		if t.pid <= 1 || protPIDs[t.pid] {
			continue
		}
		if t.pgid == t.pid && t.pgid > 1 && !protPGIDs[t.pgid] {
			_ = syscall.Kill(-t.pgid, syscall.SIGKILL)
		}
		_ = syscall.Kill(t.pid, syscall.SIGKILL)
	}
}

func cwdUnderAnyRoot(cwd string, roots []string) bool {
	if cwd == "" {
		return false
	}
	if pathUnderAnyRoot(cwd, roots) {
		return true
	}
	if trimmed, ok := strings.CutSuffix(cwd, " (deleted)"); ok {
		return pathUnderAnyRoot(trimmed, roots)
	}
	return false
}

func pathUnderAnyRoot(p string, roots []string) bool {
	clean := filepath.Clean(p)
	for _, r := range roots {
		if clean == r || strings.HasPrefix(clean, r+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

func cmdlineUnderAnyRoot(rawCmd []byte, roots []string) bool {
	if len(rawCmd) == 0 {
		return false
	}
	for _, part := range bytes.Split(rawCmd, []byte{0}) {
		if len(part) == 0 {
			continue
		}
		arg := string(part)
		for _, r := range roots {
			if argReferencesDir(arg, r) {
				return true
			}
		}
	}
	return false
}

func isLeftPathDelimiter(b byte) bool {
	switch b {
	case ' ', '\t', '\n', '\r', '"', '\'', '=', ':', ',', ';', '(', '[', '{', '<', '>', '|', '&', '!', '`':
		return true
	default:
		return false
	}
}

func isRightPathDelimiter(b byte) bool {
	switch b {
	case '/', ' ', '\t', '\n', '\r', '"', '\'', '=', ':', ',', ';', ')', ']', '}', '<', '>', '|', '&', '`':
		return true
	default:
		return false
	}
}

// argReferencesDir reports whether argv element arg refers to root or a path
// beneath root, either as a standalone path, a flag value (--dir=root/...),
// or embedded in a shell command string, with strict path-boundary checks so
// sibling prefixes (e.g. sb-1 vs sb-10) never false-match.
func argReferencesDir(arg, root string) bool {
	if arg == "" || root == "" {
		return false
	}
	if strings.HasPrefix(arg, "/") && !strings.ContainsAny(arg, " \t\n\r\"'=:,;()[]{}<>|&!`") {
		clean := filepath.Clean(arg)
		return clean == root || strings.HasPrefix(clean, root+string(filepath.Separator))
	}
	offset := 0
	for {
		idx := strings.Index(arg[offset:], root)
		if idx < 0 {
			return false
		}
		start := offset + idx
		end := start + len(root)
		leftOK := start == 0 || isLeftPathDelimiter(arg[start-1])
		rightOK := end == len(arg) || isRightPathDelimiter(arg[end])
		if leftOK && rightOK {
			return true
		}
		offset = start + 1
	}
}
