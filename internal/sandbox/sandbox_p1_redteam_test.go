//go:build linux

package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const (
	bwrapDefaultWaitMaxIters = 300 // 300 * 0.1s = 30s bounded wait
	bwrapDefaultWaitSleepSec = "0.1"
)

// bwrapBoundedWaitCommand returns a POSIX /bin/sh command that runs prefix and
// then polls for "$2" (the go-file) for at most maxIters * sleepSec seconds,
// exiting non-zero on timeout rather than spinning forever if the test aborts.
func bwrapBoundedWaitCommand(prefix string, maxIters int, sleepSec string) string {
	return fmt.Sprintf(
		`%s; i=0; while [ ! -f "$2" ] && [ "$i" -lt %d ]; do sleep %s; i=$((i + 1)); done; [ -f "$2" ]`,
		prefix, maxIters, sleepSec,
	)
}

func requireBwrap(t *testing.T) string {
	t.Helper()
	bwrapPath, err := exec.LookPath("bwrap")
	if err != nil {
		if os.Getenv("YOKE_REQUIRE_JAIL_TESTS") == "1" {
			t.Fatalf("bwrap not installed: %v", err)
		}
		t.Skipf("bwrap not installed: %v", err)
	}
	return bwrapPath
}

func waitForReadyFile(t *testing.T, readyFile string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(readyFile); err == nil {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("jailed process did not reach ready barrier %q within %s", readyFile, timeout)
}

func setupFakeRootForSpaceTmpfs(t *testing.T) (fakeRoot, readyFile, goFile string) {
	t.Helper()
	fakeRoot = t.TempDir()
	for _, sub := range []string{" ", "usr", "proc", "dev", "tmp", "work"} {
		if err := os.Mkdir(filepath.Join(fakeRoot, sub), 0o755); err != nil {
			t.Fatalf("mkdir %q: %v", sub, err)
		}
	}
	for _, sym := range [][2]string{
		{"usr/bin", "bin"},
		{"usr/lib", "lib"},
		{"usr/lib64", "lib64"},
	} {
		if err := os.Symlink(sym[0], filepath.Join(fakeRoot, sym[1])); err != nil {
			t.Fatalf("symlink %s: %v", sym[1], err)
		}
	}
	return fakeRoot, filepath.Join(fakeRoot, "work", "ready"), filepath.Join(fakeRoot, "work", "go")
}

// bwrapTestProc tracks a live bwrap jail launched by a red-team test together
// with its dedicated process group and asynchronous reaper so cleanup is
// guaranteed even if the test fails, times out, or is cancelled early.
type bwrapTestProc struct {
	cmd      *exec.Cmd
	pgid     int
	childPID int
	goFile   string
	cancel   context.CancelFunc
	waitDone chan struct{}
	waitErr  error
	stopOnce sync.Once
}

// Cleanup touches goFile (if configured), SIGKILLs the entire bwrap process
// group (and jailed child PID), and waits on waitDone so bwrap is always reaped
// with zero orphan processes.
func (p *bwrapTestProc) Cleanup() {
	p.stopOnce.Do(func() {
		if p.goFile != "" {
			_ = os.WriteFile(p.goFile, []byte("go\n"), 0o644)
		}
		select {
		case <-p.waitDone:
			p.cancel()
			return
		default:
		}
		if p.pgid > 0 {
			_ = syscall.Kill(-p.pgid, syscall.SIGKILL)
		}
		if p.childPID > 0 {
			_ = syscall.Kill(p.childPID, syscall.SIGKILL)
		}
		p.cancel()
		<-p.waitDone
	})
}

// startBwrapAndGetChildPID launches bwrap with `--die-with-parent` and
// `--info-fd 3` in its own process group (Setpgid: true), registers a
// t.Cleanup hook that kills the entire process group and reaps the child, and
// returns the handle containing the host-visible PID of the jailed child.
func startBwrapAndGetChildPID(t *testing.T, ctx context.Context, bwrapPath, goFile string, args ...string) *bwrapTestProc {
	t.Helper()
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithCancel(ctx)

	r, w, err := os.Pipe()
	if err != nil {
		cancel()
		t.Fatalf("os.Pipe: %v", err)
	}
	fullArgs := append([]string{"--die-with-parent", "--info-fd", "3"}, args...)
	cmd := exec.CommandContext(runCtx, bwrapPath, fullArgs...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return os.ErrProcessDone
		}
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	cmd.WaitDelay = 2 * time.Second
	cmd.ExtraFiles = []*os.File{w}
	if err := cmd.Start(); err != nil {
		cancel()
		_ = r.Close()
		_ = w.Close()
		t.Fatalf("start bwrap: %v", err)
	}
	_ = w.Close()

	waitDone := make(chan struct{})
	proc := &bwrapTestProc{
		cmd:      cmd,
		pgid:     cmd.Process.Pid,
		goFile:   goFile,
		cancel:   cancel,
		waitDone: waitDone,
	}
	go func() {
		proc.waitErr = cmd.Wait()
		close(waitDone)
	}()
	t.Cleanup(proc.Cleanup)

	_ = r.SetReadDeadline(time.Now().Add(10 * time.Second))
	raw, err := io.ReadAll(r)
	_ = r.Close()
	if err != nil {
		proc.Cleanup()
		t.Fatalf("read bwrap --info-fd: %v", err)
	}
	var info struct {
		ChildPID int `json:"child-pid"`
	}
	if err := json.Unmarshal(raw, &info); err != nil || info.ChildPID <= 0 {
		proc.Cleanup()
		t.Fatalf("parse bwrap --info-fd (%q): err=%v pid=%d", string(raw), err, info.ChildPID)
	}
	proc.childPID = info.ChildPID
	return proc
}

// Regression test (H-1): findRootMount MUST match exact m.MountPoint == "/"
// without trimming whitespace or cleaning non-canonical mountpoints, so a
// tmpfs mounted at "/ " (escaped "/\040" in /proc/<pid>/mountinfo), "/\t",
// "/\n", "/foo/..", "/.", or "//" can NEVER overwrite the true "/" root mount.
func TestRedTeam_P1_FindRootMountSpoofedByTrailingSpaceMountPoint_LiveKernel(t *testing.T) {
	daemonNS, err := InspectSelfNS()
	if err != nil {
		t.Fatalf("InspectSelfNS: %v", err)
	}
	host := HostFingerprint{OS: "linux", Arch: "amd64"}
	spec := LaunchSpec{WorkDir: "/work", PrivateTmp: true}

	t.Run("real_kernel_bwrap_ext4_root_masked_by_space_dir_tmpfs", func(t *testing.T) {
		bwrapPath := requireBwrap(t)
		fakeRoot, readyFile, goFile := setupFakeRootForSpaceTmpfs(t)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		proc := startBwrapAndGetChildPID(t, ctx, bwrapPath, goFile,
			"--unshare-all",
			"--ro-bind", fakeRoot, "/",
			"--ro-bind", "/usr", "/usr",
			"--proc", "/proc",
			"--dev", "/dev",
			"--tmpfs", "/tmp",
			"--bind", filepath.Join(fakeRoot, "work"), "/work",
			"--tmpfs", "/ ",
			"--", "/bin/sh", "-c",
			bwrapBoundedWaitCommand(`touch "$1"`, bwrapDefaultWaitMaxIters, bwrapDefaultWaitSleepSec),
			"_", "/work/ready", "/work/go",
		)

		waitForReadyFile(t, readyFile, 5*time.Second)

		rb, err := InspectPID(proc.childPID)
		if err != nil {
			t.Fatalf("InspectPID(%d): %v", proc.childPID, err)
		}
		_ = os.WriteFile(goFile, []byte("go\n"), 0o644)

		sawNonTmpfsSlash := false
		sawSpaceTmpfs := false
		for _, m := range rb.Mounts {
			if m.MountPoint == "/" && m.FSType != "tmpfs" {
				sawNonTmpfsSlash = true
			}
			if m.MountPoint == "/ " && m.FSType == "tmpfs" {
				sawSpaceTmpfs = true
			}
		}
		if !sawNonTmpfsSlash || !sawSpaceTmpfs {
			t.Fatalf("unexpected live mountinfo setup (sawNonTmpfsSlash=%v sawSpaceTmpfs=%v): %+v",
				sawNonTmpfsSlash, sawSpaceTmpfs, rb.Mounts)
		}

		mm, _ := VerifyPropertyReadback("P1", spec, VerifySpec{}, host, daemonNS, rb)
		if len(mm) == 0 {
			t.Fatalf("BYPASS CONFIRMED (LIVE KERNEL): VerifyPropertyReadback(P1) returned 0 mismatches despite non-tmpfs '/' root mount, fooled by tmpfs mounted at '/ '!")
		}
	})

	t.Run("parseMountInfo_escaped_whitespace_mountpoints_and_dotdot", func(t *testing.T) {
		cases := []struct {
			name      string
			mountLine string
		}{
			{"trailing_space_040", `7801 7777 0:1064 / /\040 rw,nosuid,nodev,relatime - tmpfs tmpfs rw,mode=755`},
			{"trailing_tab_011", `7801 7777 0:1064 / /\011 rw,nosuid,nodev,relatime - tmpfs tmpfs rw,mode=755`},
			{"trailing_newline_012", `7801 7777 0:1064 / /\012 rw,nosuid,nodev,relatime - tmpfs tmpfs rw,mode=755`},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				raw := strings.Join([]string{
					`7777 877 259:2 / / ro,nosuid,nodev,relatime master:1 - ext4 /dev/root rw,discard`,
					`7800 7777 0:1063 / /tmp rw,nosuid,nodev,relatime - tmpfs tmpfs rw,mode=755`,
					tc.mountLine,
				}, "\n") + "\n"
				f := filepath.Join(t.TempDir(), "mountinfo")
				if err := os.WriteFile(f, []byte(raw), 0o600); err != nil {
					t.Fatal(err)
				}
				mounts, err := parseMountInfo(f)
				if err != nil {
					t.Fatalf("parseMountInfo: %v", err)
				}
				rb := ProcReadback{
					Namespaces: NamespaceSet{Mnt: daemonNS.Mnt + 999, Net: daemonNS.Net + 999},
					Mounts:     mounts,
				}
				mm, _ := VerifyPropertyReadback("P1", spec, VerifySpec{}, host, daemonNS, rb)
				if len(mm) == 0 {
					t.Fatalf("BYPASS CONFIRMED (%s): VerifyPropertyReadback(P1) returned 0 mismatches on ext4 '/' root when followed by tmpfs at %q!", tc.name, mounts[len(mounts)-1].MountPoint)
				}
			})
		}
	})

	t.Run("synthetic_non_canonical_mountpoint_dotdot_and_double_slash", func(t *testing.T) {
		for _, fakeMP := range []string{"/foo/..", "/.", "//"} {
			rb := ProcReadback{
				Namespaces: NamespaceSet{Mnt: 2001, Net: 2005},
				Mounts: []MountEntry{
					{MountPoint: "/", Root: "/", FSType: "ext4", MountSource: "/dev/root", MountOptions: []string{"ro"}},
					{MountPoint: "/tmp", Root: "/", FSType: "tmpfs", MountSource: "tmpfs", MountOptions: []string{"rw"}},
					{MountPoint: fakeMP, Root: "/", FSType: "tmpfs", MountSource: "tmpfs", MountOptions: []string{"rw"}},
				},
			}
			mm, _ := VerifyPropertyReadback("P1", spec, VerifySpec{}, host, NamespaceSet{Mnt: 1001, Net: 1005}, rb)
			if len(mm) == 0 {
				t.Fatalf("BYPASS CONFIRMED: non-canonical MountPoint %q overwrote ext4 '/' in findRootMount!", fakeMP)
			}
		}
	})
}

// Regression test (H-2 & L-1): Host tmpfs bind mounts (--ro-bind /run / or
// --ro-bind /run /run) carry peer propagation (master:/shared:) and/or share a
// host superblock DeviceID and MUST fail BOTH P1 and P5 read-back. Whitespace-only
// MountEntry.Root ("   ") MUST also be rejected.
func TestRedTeam_P1_HostTmpfsBindAtRootAndRunBypassesReadback_LiveKernel(t *testing.T) {
	daemonNS, err := InspectSelfNS()
	if err != nil {
		t.Fatalf("InspectSelfNS: %v", err)
	}
	host := HostFingerprint{OS: "linux", Arch: "amd64"}
	spec := LaunchSpec{WorkDir: "/work", PrivateTmp: true}

	t.Run("host_run_tmpfs_bound_to_slash_in_mountinfo", func(t *testing.T) {
		raw := strings.Join([]string{
			`8193 877 0:26 / / ro,nosuid,nodev master:11 - tmpfs tmpfs rw,size=419419576k,nr_inodes=819200,mode=755,inode64`,
			`8200 8193 0:1063 / /tmp rw,nosuid,nodev,relatime - tmpfs tmpfs rw,mode=755`,
		}, "\n") + "\n"
		f := filepath.Join(t.TempDir(), "mountinfo")
		if err := os.WriteFile(f, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		mounts, err := parseMountInfo(f)
		if err != nil {
			t.Fatal(err)
		}
		rb := ProcReadback{
			Namespaces: NamespaceSet{Mnt: daemonNS.Mnt + 999, Net: daemonNS.Net + 999},
			Mounts:     mounts,
		}
		mm, _ := VerifyPropertyReadback("P1", spec, VerifySpec{}, host, daemonNS, rb)
		if len(mm) == 0 {
			t.Fatalf("BYPASS CONFIRMED: host /run tmpfs (master:11, dev 0:26) bound to '/' passed VerifyPropertyReadback(P1) with 0 mismatches!")
		}
	})

	t.Run("live_kernel_bwrap_ro_bind_host_run_bypasses_P1_and_P5_even_with_VerifySpec", func(t *testing.T) {
		bwrapPath := requireBwrap(t)
		ws := t.TempDir()
		readyFile := filepath.Join(ws, "ready")
		goFile := filepath.Join(ws, "go")
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		proc := startBwrapAndGetChildPID(t, ctx, bwrapPath, goFile,
			"--unshare-all",
			"--tmpfs", "/",
			"--ro-bind", "/usr", "/usr",
			"--symlink", "usr/bin", "/bin",
			"--symlink", "usr/lib", "/lib",
			"--symlink", "usr/lib64", "/lib64",
			"--proc", "/proc",
			"--dev", "/dev",
			"--tmpfs", "/tmp",
			"--bind", ws, ws,
			"--ro-bind", "/run", "/run",
			"--", "/bin/sh", "-c",
			bwrapBoundedWaitCommand(`touch "$1"`, bwrapDefaultWaitMaxIters, bwrapDefaultWaitSleepSec),
			"_", readyFile, goFile,
		)
		waitForReadyFile(t, readyFile, 5*time.Second)
		rb, err := InspectPID(proc.childPID)
		if err != nil {
			t.Fatalf("InspectPID(%d): %v", proc.childPID, err)
		}
		_ = os.WriteFile(goFile, []byte("go\n"), 0o644)

		verify := VerifySpec{
			CanonicalHostPaths: []string{"/run/docker.sock", "/run/dbus/system_bus_socket", "/run/yoke/api.sock"},
		}
		mmP1, _ := VerifyPropertyReadback("P1", LaunchSpec{WorkDir: ws, PrivateTmp: true}, verify, host, daemonNS, rb)
		mmP5, _ := VerifyPropertyReadback("P5", LaunchSpec{WorkDir: ws, PrivateTmp: true}, verify, host, daemonNS, rb)
		if len(mmP1) == 0 {
			t.Fatalf("BYPASS CONFIRMED (LIVE KERNEL): --tmpfs / + --ro-bind /run /run passed P1 VerifyPropertyReadback with 0 mismatches!")
		}
		if len(mmP5) == 0 {
			t.Fatalf("BYPASS CONFIRMED (LIVE KERNEL): --tmpfs / + --ro-bind /run /run passed P5 VerifyPropertyReadback with 0 mismatches!")
		}
	})

	t.Run("whitespace_only_root_field_accepted", func(t *testing.T) {
		rb := ProcReadback{
			Namespaces: NamespaceSet{Mnt: 2001, Net: 2005},
			Mounts: []MountEntry{
				{MountPoint: "/", Root: "   ", FSType: "tmpfs", MountSource: "tmpfs", MountOptions: []string{"rw"}},
				{MountPoint: "/tmp", Root: "/", FSType: "tmpfs", MountSource: "tmpfs", MountOptions: []string{"rw"}},
			},
		}
		mm, _ := VerifyPropertyReadback("P1", spec, VerifySpec{}, host, NamespaceSet{Mnt: 1001, Net: 1005}, rb)
		if len(mm) == 0 {
			t.Fatalf("BYPASS CONFIRMED: whitespace-only Root=\"   \" was accepted by VerifyPropertyReadback(P1)!")
		}
	})
}

// Regression test (H-3 & M-4a):
// 1. Mounting the host root at a non-"/" path (--tmpfs / --ro-bind / /host) MUST fail P1 read-back even with empty VerifySpec.
// 2. Mounting host ext4 /tmp (--bind /tmp /tmp) MUST fail P1 PrivateTmp read-back.
func TestRedTeam_P1_HostRootMountedAtSubpathOrExt4TmpBypassesReadback(t *testing.T) {
	daemonNS, err := InspectSelfNS()
	if err != nil {
		t.Fatalf("InspectSelfNS: %v", err)
	}
	host := HostFingerprint{OS: "linux", Arch: "amd64"}

	t.Run("live_kernel_tmpfs_slash_plus_ro_bind_host_root_at_subpath", func(t *testing.T) {
		bwrapPath := requireBwrap(t)
		ws := t.TempDir()
		readyFile := filepath.Join(ws, "ready")
		goFile := filepath.Join(ws, "go")
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		proc := startBwrapAndGetChildPID(t, ctx, bwrapPath, goFile,
			"--unshare-all",
			"--tmpfs", "/",
			"--ro-bind", "/usr", "/usr",
			"--symlink", "usr/bin", "/bin",
			"--symlink", "usr/lib", "/lib",
			"--symlink", "usr/lib64", "/lib64",
			"--proc", "/proc",
			"--dev", "/dev",
			"--tmpfs", "/tmp",
			"--bind", ws, ws,
			"--ro-bind", "/", "/host",
			"--", "/bin/sh", "-c",
			bwrapBoundedWaitCommand(`test -e /host/etc/fstab && touch "$1"`, bwrapDefaultWaitMaxIters, bwrapDefaultWaitSleepSec),
			"_", readyFile, goFile,
		)
		waitForReadyFile(t, readyFile, 5*time.Second)
		rb, err := InspectPID(proc.childPID)
		if err != nil {
			t.Fatalf("InspectPID(%d): %v", proc.childPID, err)
		}
		_ = os.WriteFile(goFile, []byte("go\n"), 0o644)

		mm, _ := VerifyPropertyReadback("P1", LaunchSpec{WorkDir: ws, PrivateTmp: true}, VerifySpec{}, host, daemonNS, rb)
		if len(mm) == 0 {
			t.Fatalf("BYPASS CONFIRMED (LIVE KERNEL): --tmpfs / + --ro-bind / /host passed VerifyPropertyReadback(P1) with 0 mismatches!")
		}
	})

	t.Run("ext4_host_tmp_passes_P1_PrivateTmp_check", func(t *testing.T) {
		rb := ProcReadback{
			Namespaces: NamespaceSet{Mnt: 2001, Net: 2005},
			Mounts: []MountEntry{
				{MountPoint: "/", Root: "/", FSType: "tmpfs", MountSource: "tmpfs", MountOptions: []string{"rw"}},
				{MountPoint: "/tmp", Root: "/tmp", FSType: "ext4", MountSource: "/dev/root", MountOptions: []string{"rw"}},
			},
		}
		mm, _ := VerifyPropertyReadback("P1", LaunchSpec{WorkDir: "/work", PrivateTmp: true}, VerifySpec{}, host, NamespaceSet{Mnt: 1001, Net: 1005}, rb)
		if len(mm) == 0 {
			t.Fatalf("BYPASS CONFIRMED: host ext4 /tmp bind-mount passed VerifyPropertyReadback(P1) PrivateTmp check with 0 mismatches!")
		}
	})
}

// Verify defeated vectors on Claim 1 readback.
func TestRedTeam_P1_DefeatedVectors(t *testing.T) {
	daemonNS := NamespaceSet{Mnt: 1001, Net: 1005}
	host := HostFingerprint{OS: "linux", Arch: "amd64"}
	spec := LaunchSpec{WorkDir: "/work", PrivateTmp: true}

	for _, badRoot := range []string{"/.", "//", "/../sub", "/sub", "/run"} {
		t.Run("root_"+badRoot, func(t *testing.T) {
			rb := ProcReadback{
				Namespaces: NamespaceSet{Mnt: 2001, Net: 2005},
				Mounts: []MountEntry{
					{MountPoint: "/", Root: badRoot, FSType: "tmpfs", MountSource: "tmpfs", MountOptions: []string{"rw"}},
					{MountPoint: "/tmp", Root: "/", FSType: "tmpfs", MountSource: "tmpfs", MountOptions: []string{"rw"}},
				},
			}
			mm, _ := VerifyPropertyReadback("P1", spec, VerifySpec{}, host, daemonNS, rb)
			if len(mm) == 0 {
				t.Fatalf("expected Root=%q to be rejected", badRoot)
			}
		})
	}
}

func assertProcessGroupGone(t *testing.T, pgid, childPID int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		pgErr := syscall.Kill(-pgid, 0)
		var childErr error = syscall.ESRCH
		if childPID > 0 {
			childErr = syscall.Kill(childPID, 0)
		}
		if errors.Is(pgErr, syscall.ESRCH) && errors.Is(childErr, syscall.ESRCH) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected process group -%d and child PID %d to be gone (ESRCH), got pgErr=%v childErr=%v",
				pgid, childPID, pgErr, childErr)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Regression test: verify that cancelling or cleaning up a waiting bwrap
// red-team jail before /work/go is created terminates both bwrap and its jailed
// sh child promptly with zero processes remaining in the process group, and
// that the bounded sh wait loop exits non-zero on timeout rather than spinning.
func TestRedTeam_P1_BwrapJailCleanupTerminatesOnCancelWithoutGoFile_LiveKernel(t *testing.T) {
	bwrapPath := requireBwrap(t)

	t.Run("context_cancel_before_go_file_leaves_zero_processes_in_pgid", func(t *testing.T) {
		fakeRoot, readyFile, goFile := setupFakeRootForSpaceTmpfs(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		proc := startBwrapAndGetChildPID(t, ctx, bwrapPath, "",
			"--unshare-all",
			"--ro-bind", fakeRoot, "/",
			"--ro-bind", "/usr", "/usr",
			"--proc", "/proc",
			"--dev", "/dev",
			"--tmpfs", "/tmp",
			"--bind", filepath.Join(fakeRoot, "work"), "/work",
			"--tmpfs", "/ ",
			"--", "/bin/sh", "-c",
			bwrapBoundedWaitCommand(`touch "$1"`, bwrapDefaultWaitMaxIters, bwrapDefaultWaitSleepSec),
			"_", "/work/ready", "/work/go",
		)

		waitForReadyFile(t, readyFile, 5*time.Second)

		if _, err := os.Stat(goFile); !os.IsNotExist(err) {
			t.Fatalf("expected %q to not exist before cancel, got err=%v", goFile, err)
		}
		if err := syscall.Kill(-proc.pgid, 0); err != nil {
			t.Fatalf("expected bwrap process group -%d to be alive before cancel, got %v", proc.pgid, err)
		}
		if err := syscall.Kill(proc.childPID, 0); err != nil {
			t.Fatalf("expected jailed child PID %d to be alive before cancel, got %v", proc.childPID, err)
		}

		cancel()

		select {
		case <-proc.waitDone:
		case <-time.After(3 * time.Second):
			t.Fatalf("bwrap process group -%d did not terminate promptly after context cancel", proc.pgid)
		}

		if _, err := os.Stat(goFile); !os.IsNotExist(err) {
			t.Fatalf("expected %q to remain absent after cancel, got err=%v", goFile, err)
		}
		assertProcessGroupGone(t, proc.pgid, proc.childPID, 2*time.Second)
	})

	t.Run("cleanup_before_go_file_reaps_process_group_with_zero_orphans", func(t *testing.T) {
		fakeRoot, readyFile, goFile := setupFakeRootForSpaceTmpfs(t)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		proc := startBwrapAndGetChildPID(t, ctx, bwrapPath, "",
			"--unshare-all",
			"--ro-bind", fakeRoot, "/",
			"--ro-bind", "/usr", "/usr",
			"--proc", "/proc",
			"--dev", "/dev",
			"--tmpfs", "/tmp",
			"--bind", filepath.Join(fakeRoot, "work"), "/work",
			"--tmpfs", "/ ",
			"--", "/bin/sh", "-c",
			bwrapBoundedWaitCommand(`touch "$1"`, bwrapDefaultWaitMaxIters, bwrapDefaultWaitSleepSec),
			"_", "/work/ready", "/work/go",
		)

		waitForReadyFile(t, readyFile, 5*time.Second)

		if err := syscall.Kill(-proc.pgid, 0); err != nil {
			t.Fatalf("expected bwrap process group -%d to be alive before Cleanup, got %v", proc.pgid, err)
		}
		if err := syscall.Kill(proc.childPID, 0); err != nil {
			t.Fatalf("expected jailed child PID %d to be alive before Cleanup, got %v", proc.childPID, err)
		}

		proc.Cleanup()

		select {
		case <-proc.waitDone:
		default:
			t.Fatalf("expected Cleanup() to reap bwrap before returning")
		}
		if _, err := os.Stat(goFile); !os.IsNotExist(err) {
			t.Fatalf("expected %q to remain absent during goFile-less Cleanup, got err=%v", goFile, err)
		}
		assertProcessGroupGone(t, proc.pgid, proc.childPID, 2*time.Second)
	})

	t.Run("bounded_wait_loop_exits_nonzero_on_timeout", func(t *testing.T) {
		fakeRoot, readyFile, goFile := setupFakeRootForSpaceTmpfs(t)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		proc := startBwrapAndGetChildPID(t, ctx, bwrapPath, "",
			"--unshare-all",
			"--ro-bind", fakeRoot, "/",
			"--ro-bind", "/usr", "/usr",
			"--proc", "/proc",
			"--dev", "/dev",
			"--tmpfs", "/tmp",
			"--bind", filepath.Join(fakeRoot, "work"), "/work",
			"--tmpfs", "/ ",
			"--", "/bin/sh", "-c",
			bwrapBoundedWaitCommand(`touch "$1"`, 3, "0.05"),
			"_", "/work/ready", "/work/go",
		)

		waitForReadyFile(t, readyFile, 5*time.Second)

		select {
		case <-proc.waitDone:
		case <-time.After(3 * time.Second):
			t.Fatalf("bounded wait loop did not exit on timeout")
		}
		if proc.waitErr == nil {
			t.Fatalf("expected non-zero exit when %q is never created, got nil error", goFile)
		}
		assertProcessGroupGone(t, proc.pgid, proc.childPID, 2*time.Second)
	})
}
