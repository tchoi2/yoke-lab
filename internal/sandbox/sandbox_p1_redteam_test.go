//go:build linux

package sandbox

import (
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// startBwrapAndGetChildPID launches bwrap with `--info-fd 3` and returns the
// host-visible PID of the jailed child inside the isolated namespaces.
func startBwrapAndGetChildPID(t *testing.T, bwrapPath string, args ...string) (*exec.Cmd, int) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	fullArgs := append([]string{"--info-fd", "3"}, args...)
	cmd := exec.Command(bwrapPath, fullArgs...)
	cmd.ExtraFiles = []*os.File{w}
	if err := cmd.Start(); err != nil {
		_ = r.Close()
		_ = w.Close()
		t.Fatalf("start bwrap: %v", err)
	}
	_ = w.Close()
	raw, err := io.ReadAll(r)
	_ = r.Close()
	if err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("read bwrap --info-fd: %v", err)
	}
	var info struct {
		ChildPID int `json:"child-pid"`
	}
	if err := json.Unmarshal(raw, &info); err != nil || info.ChildPID <= 0 {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("parse bwrap --info-fd (%q): err=%v pid=%d", string(raw), err, info.ChildPID)
	}
	return cmd, info.ChildPID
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
		bwrapPath, err := exec.LookPath("bwrap")
		if err != nil {
			if os.Getenv("TAWL_REQUIRE_JAIL_TESTS") == "1" {
				t.Fatalf("bwrap not installed: %v", err)
			}
			t.Skipf("bwrap not installed: %v", err)
		}
		fakeRoot := t.TempDir()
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
		readyFile := filepath.Join(fakeRoot, "work", "ready")
		goFile := filepath.Join(fakeRoot, "work", "go")
		cmd, childPID := startBwrapAndGetChildPID(t, bwrapPath,
			"--unshare-all",
			"--ro-bind", fakeRoot, "/",
			"--ro-bind", "/usr", "/usr",
			"--proc", "/proc",
			"--dev", "/dev",
			"--tmpfs", "/tmp",
			"--bind", filepath.Join(fakeRoot, "work"), "/work",
			"--tmpfs", "/ ",
			"--", "/bin/sh", "-c", `touch /work/ready; while [ ! -f /work/go ]; do sleep 0.05; done`,
		)
		defer func() {
			_ = os.WriteFile(goFile, []byte("go\n"), 0o644)
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}()

		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(readyFile); err == nil {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if _, err := os.Stat(readyFile); err != nil {
			t.Fatalf("jailed process did not reach ready barrier")
		}

		rb, err := InspectPID(childPID)
		if err != nil {
			t.Fatalf("InspectPID(%d): %v", childPID, err)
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
		bwrapPath, err := exec.LookPath("bwrap")
		if err != nil {
			if os.Getenv("TAWL_REQUIRE_JAIL_TESTS") == "1" {
				t.Fatalf("bwrap not installed: %v", err)
			}
			t.Skipf("bwrap not installed: %v", err)
		}
		ws := t.TempDir()
		readyFile := filepath.Join(ws, "ready")
		goFile := filepath.Join(ws, "go")
		cmd, childPID := startBwrapAndGetChildPID(t, bwrapPath,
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
			"--", "/bin/sh", "-c", `touch "$1"; while [ ! -f "$2" ]; do sleep 0.05; done`, "_", readyFile, goFile,
		)
		defer func() {
			_ = os.WriteFile(goFile, []byte("go\n"), 0o644)
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(readyFile); err == nil {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		rb, err := InspectPID(childPID)
		if err != nil {
			t.Fatalf("InspectPID(%d): %v", childPID, err)
		}
		_ = os.WriteFile(goFile, []byte("go\n"), 0o644)

		verify := VerifySpec{
			CanonicalHostPaths: []string{"/run/docker.sock", "/run/dbus/system_bus_socket", "/run/tawl/api.sock"},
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
		bwrapPath, err := exec.LookPath("bwrap")
		if err != nil {
			if os.Getenv("TAWL_REQUIRE_JAIL_TESTS") == "1" {
				t.Fatalf("bwrap not installed: %v", err)
			}
			t.Skipf("bwrap not installed: %v", err)
		}
		ws := t.TempDir()
		readyFile := filepath.Join(ws, "ready")
		goFile := filepath.Join(ws, "go")
		cmd, childPID := startBwrapAndGetChildPID(t, bwrapPath,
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
			"--", "/bin/sh", "-c", `test -e /host/etc/fstab && touch "$1"; while [ ! -f "$2" ]; do sleep 0.05; done`, "_", readyFile, goFile,
		)
		defer func() {
			_ = os.WriteFile(goFile, []byte("go\n"), 0o644)
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(readyFile); err == nil {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if _, err := os.Stat(readyFile); err != nil {
			t.Fatalf("jailed process did not see /host/etc/fstab or reach ready barrier")
		}
		rb, err := InspectPID(childPID)
		if err != nil {
			t.Fatalf("InspectPID(%d): %v", childPID, err)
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
