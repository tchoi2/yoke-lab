//go:build linux

package fakedriver_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/tchoi2/yoke/pkg/sandboxdriver"
	"github.com/tchoi2/yoke/pkg/sandboxdriver/fakedriver"
)

func readPIDFileWithin(t *testing.T, path string, timeout time.Duration) int {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		raw, err := os.ReadFile(path)
		if err == nil {
			if pid, perr := strconv.Atoi(strings.TrimSpace(string(raw))); perr == nil && pid > 1 {
				return pid
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for valid PID file %q", path)
	return 0
}

func assertProcessSessionLeader(t *testing.T, pid int) {
	t.Helper()
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		t.Fatalf("read /proc/%d/stat: %v", pid, err)
	}
	s := string(b)
	idx := strings.LastIndexByte(s, ')')
	if idx < 0 || idx+1 >= len(s) {
		t.Fatalf("malformed /proc/%d/stat: %q", pid, s)
	}
	fields := strings.Fields(s[idx+1:])
	if len(fields) < 4 {
		t.Fatalf("short /proc/%d/stat: %q", pid, s)
	}
	pgid, _ := strconv.Atoi(fields[2])
	sid, _ := strconv.Atoi(fields[3])
	if pgid != pid || sid != pid {
		t.Fatalf("pid %d is not a detached setsid session leader: pgid=%d sid=%d", pid, pgid, sid)
	}
}

func waitProcCwd(t *testing.T, pid int, want string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cwd, err := os.Readlink("/proc/" + strconv.Itoa(pid) + "/cwd"); err == nil && cwd == want {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	got, err := os.Readlink("/proc/" + strconv.Itoa(pid) + "/cwd")
	t.Fatalf("pid %d cwd = %q (err=%v), want %q", pid, got, err, want)
}

func cleanupKillPID(t *testing.T, pid int) {
	t.Helper()
	t.Cleanup(func() {
		if pid <= 1 || pid == os.Getpid() || pid == os.Getppid() {
			return
		}
		if pg := syscall.Getpgrp(); pg != pid {
			_ = syscall.Kill(-pid, syscall.SIGKILL)
		}
		_ = syscall.Kill(pid, syscall.SIGKILL)
	})
}

func assertProcDeadQuickly(t *testing.T, pid int, label string) {
	t.Helper()
	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		st := procState(t, pid)
		if st == "" || st == "Z" {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("%s (pid %d) survived sandbox teardown (state=%q)", label, pid, procState(t, pid))
}

func TestFakeDriverDestroyAndCloseKillSetsidChildren(t *testing.T) {
	if _, err := os.Stat("/proc/self/stat"); err != nil {
		t.Skip("/proc not available")
	}
	if _, err := exec.LookPath("setsid"); err != nil {
		t.Skip("setsid not available")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	cfg := fakedriver.DefaultConfig()
	cfg.RootDir = t.TempDir()
	cli, drv := startInProcessFakeClient(t, cfg)
	if _, err := cli.Handshake(ctx); err != nil {
		t.Fatalf("Handshake: %v", err)
	}

	// Deliberately create sb-1 and sb-10 to test strict sandbox-root prefix boundaries.
	for _, id := range []string{"sb-1", "sb-10"} {
		if _, err := cli.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
			SandboxID:    id,
			MinIsolation: "I3",
		}); err != nil {
			t.Fatalf("CreateSandbox(%s): %v", id, err)
		}
	}

	extDir := t.TempDir()
	cwdPIDFile := filepath.Join(extDir, "sb1-cwd.pid")
	sibPIDFile := filepath.Join(extDir, "sb10-cwd.pid")
	cmdPIDFile := filepath.Join(cfg.RootDir, "sb-1", "workspace", "cmdline.pid")

	// 1. Detached setsid child in sb-1 whose cmdline is "sleep 300" (no sandbox path)
	//    and whose cwd is under sb-1's workspace.
	if resp, err := cli.ExecRun(ctx, sandboxdriver.ExecRunReq{
		SandboxID: "sb-1",
		Argv: []string{
			"sh", "-c",
			`setsid sh -c 'printf "%s\n" "$$" > "$1.tmp" && mv -f "$1.tmp" "$1"; exec sleep 300' _ "$1" >/dev/null 2>&1 </dev/null &`,
			"_", cwdPIDFile,
		},
	}); err != nil || resp.ExitCode != 0 {
		t.Fatalf("spawn sb-1 cwd setsid child: resp=%+v err=%v", resp, err)
	}
	pidCWD := readPIDFileWithin(t, cwdPIDFile, 5*time.Second)
	cleanupKillPID(t, pidCWD)
	assertProcessSessionLeader(t, pidCWD)
	if st := procState(t, pidCWD); st == "" || st == "Z" {
		t.Fatalf("sb-1 cwd setsid child %d died prematurely (state=%q)", pidCWD, st)
	}

	// 2. Detached setsid child in sb-1 that cd's to "/" (cwd outside sb-1) while keeping
	//    sb-1's root path in its argv (/proc/<pid>/cmdline).
	if resp, err := cli.ExecRun(ctx, sandboxdriver.ExecRunReq{
		SandboxID: "sb-1",
		Argv: []string{
			"sh", "-c",
			`setsid sh -c 'printf "%s\n" "$$" > "$1.tmp" && mv -f "$1.tmp" "$1"; cd /; sleep 300' _ "$1" >/dev/null 2>&1 </dev/null &`,
			"_", cmdPIDFile,
		},
	}); err != nil || resp.ExitCode != 0 {
		t.Fatalf("spawn sb-1 cmdline setsid child: resp=%+v err=%v", resp, err)
	}
	pidCmdline := readPIDFileWithin(t, cmdPIDFile, 5*time.Second)
	cleanupKillPID(t, pidCmdline)
	assertProcessSessionLeader(t, pidCmdline)
	waitProcCwd(t, pidCmdline, "/", 5*time.Second)

	// 3. Detached setsid child in sibling sandbox sb-10 (prefix collision with sb-1).
	if resp, err := cli.ExecRun(ctx, sandboxdriver.ExecRunReq{
		SandboxID: "sb-10",
		Argv: []string{
			"sh", "-c",
			`setsid sh -c 'printf "%s\n" "$$" > "$1.tmp" && mv -f "$1.tmp" "$1"; exec sleep 300' _ "$1" >/dev/null 2>&1 </dev/null &`,
			"_", sibPIDFile,
		},
	}); err != nil || resp.ExitCode != 0 {
		t.Fatalf("spawn sb-10 setsid child: resp=%+v err=%v", resp, err)
	}
	pidSibling := readPIDFileWithin(t, sibPIDFile, 5*time.Second)
	cleanupKillPID(t, pidSibling)
	assertProcessSessionLeader(t, pidSibling)
	if st := procState(t, pidSibling); st == "" || st == "Z" {
		t.Fatalf("sb-10 setsid child %d died prematurely (state=%q)", pidSibling, st)
	}

	// Destroying sb-1 MUST kill both setsid children under sb-1 and spare sb-10.
	if _, err := cli.DestroySandbox(ctx, "sb-1"); err != nil {
		t.Fatalf("DestroySandbox(sb-1): %v", err)
	}
	assertProcDeadQuickly(t, pidCWD, "sb-1 setsid cwd child")
	assertProcDeadQuickly(t, pidCmdline, "sb-1 setsid cmdline child")
	if st := procState(t, pidSibling); st == "" || st == "Z" {
		t.Fatalf("DestroySandbox(sb-1) killed sibling sb-10 child %d (state=%q)", pidSibling, st)
	}

	// Closing the driver MUST clean up remaining sandbox sb-10 and kill its setsid child.
	if err := drv.Close(); err != nil {
		t.Fatalf("drv.Close: %v", err)
	}
	assertProcDeadQuickly(t, pidSibling, "sb-10 setsid child after Close")
}
