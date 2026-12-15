//go:build linux

package opencode

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/tchoi2/yoke/internal/agentproc"
)

func configureCmdProcAttr(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid:   true,
		Pdeathsig: syscall.SIGTERM,
	}
}

func isSameOrDescendantPID(pid, rootPID int) bool {
	if pid <= 0 || rootPID <= 0 {
		return false
	}
	if pid == rootPID {
		return true
	}
	cur := pid
	for hop := 0; hop < 32 && cur > 1; hop++ {
		ppid, err := agentproc.ReadParentPID(cur)
		if err != nil || ppid <= 0 || ppid == cur {
			return false
		}
		if ppid == rootPID {
			return true
		}
		cur = ppid
	}
	return false
}

// verifyLoopbackSocketOwner verifies via Linux /proc/net/tcp (and /proc/net/tcp6
// for IPv4-mapped loopback) + /proc/<pid>/fd/* that rootPID (or one of its live
// descendant processes) actually owns the TCP_LISTEN socket on 127.0.0.1:<port>.
func verifyLoopbackSocketOwner(port int, rootPID int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("invalid loopback port %d", port)
	}
	if rootPID <= 0 {
		return fmt.Errorf("invalid spawned pid %d", rootPID)
	}

	inodes, err := findLoopbackListenInodes(port)
	if err != nil {
		return err
	}
	if len(inodes) == 0 {
		return fmt.Errorf("no TCP_LISTEN socket found on 127.0.0.1:%d in /proc/net/tcp", port)
	}

	pids := collectProcessSubtreePIDs(rootPID)
	for _, pid := range pids {
		fdDir := fmt.Sprintf("/proc/%d/fd", pid)
		entries, rerr := os.ReadDir(fdDir)
		if rerr != nil {
			continue
		}
		for _, e := range entries {
			target, lerr := os.Readlink(filepath.Join(fdDir, e.Name()))
			if lerr != nil {
				continue
			}
			if strings.HasPrefix(target, "socket:[") && strings.HasSuffix(target, "]") {
				ino := target[len("socket:[") : len(target)-1]
				if inodes[ino] {
					return nil
				}
			}
		}
	}
	return fmt.Errorf("spawned pid %d (subtree %v) does not own TCP_LISTEN socket on 127.0.0.1:%d", rootPID, pids, port)
}

func findLoopbackListenInodes(port int) (map[string]bool, error) {
	loopbackIPv4Hex := fmt.Sprintf("%08X", binary.NativeEndian.Uint32([]byte{127, 0, 0, 1}))
	portHex := fmt.Sprintf("%04X", port)
	wantV4 := loopbackIPv4Hex + ":" + portHex
	// IPv4-mapped IPv6 ::ffff:127.0.0.1 in /proc/net/tcp6: four 32-bit host-endian words.
	mappedPrefix := fmt.Sprintf("0000000000000000%08X", binary.NativeEndian.Uint32([]byte{0, 0, 0xff, 0xff}))
	wantV4Mapped := mappedPrefix + loopbackIPv4Hex + ":" + portHex

	inodes := make(map[string]bool)
	parseProcNet := func(path, wantAddr string) error {
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		lines := strings.Split(string(raw), "\n")
		for i, line := range lines {
			if i == 0 {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 10 {
				continue
			}
			// fields[1] = local_address, fields[3] = st (0A == TCP_LISTEN), fields[9] = inode.
			if strings.EqualFold(fields[1], wantAddr) && strings.EqualFold(fields[3], "0A") {
				if ino := fields[9]; ino != "" && ino != "0" {
					inodes[ino] = true
				}
			}
		}
		return nil
	}

	if err := parseProcNet("/proc/net/tcp", wantV4); err != nil {
		return nil, fmt.Errorf("read /proc/net/tcp: %w", err)
	}
	_ = parseProcNet("/proc/net/tcp6", wantV4Mapped)
	return inodes, nil
}

func collectProcessSubtreePIDs(rootPID int) []int {
	seen := map[int]bool{rootPID: true}
	queue := []int{rootPID}
	out := []int{rootPID}
	for len(queue) > 0 && len(out) < 64 {
		cur := queue[0]
		queue = queue[1:]
		tasksDir := fmt.Sprintf("/proc/%d/task", cur)
		tids, err := os.ReadDir(tasksDir)
		if err != nil {
			continue
		}
		for _, tid := range tids {
			raw, rerr := os.ReadFile(filepath.Join(tasksDir, tid.Name(), "children"))
			if rerr != nil {
				continue
			}
			for _, tok := range strings.Fields(string(raw)) {
				cpid, perr := strconv.Atoi(tok)
				if perr == nil && cpid > 0 && !seen[cpid] {
					seen[cpid] = true
					out = append(out, cpid)
					queue = append(queue, cpid)
				}
			}
		}
	}
	return out
}

func signalProcessGroup(pid int, sig syscall.Signal) error {
	if pid <= 0 {
		return nil
	}
	if err := syscall.Kill(-pid, sig); err != nil {
		if errors.Is(err, syscall.ESRCH) {
			if err2 := syscall.Kill(pid, sig); err2 != nil && !errors.Is(err2, syscall.ESRCH) {
				return err2
			}
			return nil
		}
		return err
	}
	return nil
}
