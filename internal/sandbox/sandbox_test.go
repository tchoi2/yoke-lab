package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestCollectHostFingerprintAndUserCgroupController(t *testing.T) {
	fp := CollectHostFingerprint()
	if fp.OS != runtime.GOOS || fp.Arch != runtime.GOARCH {
		t.Fatalf("unexpected OS/Arch: %+v", fp)
	}
	if runtime.GOOS == "linux" {
		if fp.KernelRelease == "" {
			t.Fatalf("expected non-empty KernelRelease on Linux")
		}
		if len(fp.SummaryLines()) < 4 {
			t.Fatalf("expected >=4 summary lines, got %v", fp.SummaryLines())
		}
	}

	// Unit test HasUserCgroupController across delegation combinations.
	noCPU := HostFingerprint{
		CgroupV2:              true,
		UserCgroupControllers: []string{"memory", "hugetlb", "pids", "rdma", "misc"},
		UserCgroupDelegated:   []string{"memory", "pids"},
	}
	if !noCPU.HasUserCgroupController("memory") || !noCPU.HasUserCgroupController("pids") {
		t.Fatalf("expected memory and pids delegated")
	}
	if noCPU.HasUserCgroupController("cpu") {
		t.Fatalf("expected cpu NOT delegated")
	}

	withCPU := HostFingerprint{
		CgroupV2:            true,
		UserCgroupDelegated: []string{"cpu", "memory", "pids"},
	}
	if !withCPU.HasUserCgroupController("cpu") {
		t.Fatalf("expected cpu delegated")
	}

	noV2 := HostFingerprint{
		CgroupV2:            false,
		UserCgroupDelegated: []string{"cpu", "memory", "pids"},
	}
	if noV2.HasUserCgroupController("memory") {
		t.Fatalf("expected false when cgroup v2 is inactive")
	}
}

func TestInspectPIDSelfAndChild(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("/proc inspection requires Linux")
	}

	selfNS, err := InspectSelfNS()
	if err != nil {
		t.Fatalf("InspectSelfNS: %v", err)
	}
	if selfNS.Mnt == 0 || selfNS.PID == 0 || selfNS.Net == 0 {
		t.Fatalf("expected non-zero namespace inodes: %+v", selfNS)
	}

	selfRB, err := InspectPID(os.Getpid())
	if err != nil {
		t.Fatalf("InspectPID(self): %v", err)
	}
	if selfRB.PID != os.Getpid() || selfRB.Namespaces.Mnt != selfNS.Mnt {
		t.Fatalf("unexpected self readback: %+v", selfRB)
	}
	if len(selfRB.Mounts) == 0 {
		t.Fatalf("expected non-empty mountinfo for self")
	}

	p := NewNoneProvider()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	h, err := p.Launch(ctx, LaunchSpec{
		WorkDir: t.TempDir(),
		Env:     map[string]string{"TAWL_SANDBOX_TEST": "alive"},
	}, []string{"sleep", "5"})
	if err != nil {
		t.Fatalf("NoneProvider.Launch: %v", err)
	}
	defer func() { _ = h.Terminate(context.Background()) }()

	rb, err := h.InspectProc()
	if err != nil {
		t.Fatalf("InspectProc(child): %v", err)
	}
	if rb.PID != h.PID() {
		t.Fatalf("PID mismatch: got %d want %d", rb.PID, h.PID())
	}
	if rb.Env["TAWL_SANDBOX_TEST"] != "alive" {
		t.Fatalf("expected TAWL_SANDBOX_TEST=alive in child /proc/environ, got %q", rb.Env["TAWL_SANDBOX_TEST"])
	}
}

func TestVerifyReadbackPassMismatchAndCPUDelegationCalibration(t *testing.T) {
	daemonNS := NamespaceSet{
		Mnt: 1001, PID: 1002, IPC: 1003, UTS: 1004, Net: 1005, User: 1006, Cgroup: 1007,
	}
	hostNoCPU := HostFingerprint{
		OS:                    "linux",
		Arch:                  "amd64",
		CgroupV2:              true,
		SelfCgroupPath:        "/user.slice/user-1000.slice/session-1.scope",
		UserCgroupControllers: []string{"memory", "pids"},
		UserCgroupDelegated:   []string{"memory", "pids"},
	}
	hostWithCPU := HostFingerprint{
		OS:                    "linux",
		Arch:                  "amd64",
		CgroupV2:              true,
		SelfCgroupPath:        "/user.slice/user-1000.slice/session-1.scope",
		UserCgroupControllers: []string{"cpu", "memory", "pids"},
		UserCgroupDelegated:   []string{"cpu", "memory", "pids"},
	}

	spec := LaunchSpec{
		WorkDir:     "/work",
		ROPaths:     []string{"/work/ro"},
		DeniedPaths: []string{"/work/denied"},
		PrivateTmp:  true,
		Env:         map[string]string{"PATH": "/usr/bin:/bin", "TAWL_PLACEHOLDER": "placeholder"},
		Limits: ResourceLimits{
			MaxPIDs:          32,
			MaxMemoryBytes:   64 * 1024 * 1024,
			MaxCPUPercent:    50,
			MaxFileSizeBytes: 16 * 1024 * 1024,
			TmpfsSizeBytes:   16 * 1024 * 1024,
		},
		Network: NetworkSpec{
			BlockDirectEgress: true,
			BlockHostLoopback: true,
		},
		Seccomp: SeccompSpec{
			Enabled:             true,
			ExpectedFilterCount: 1,
			PinnedFilterSHA256:  "deadbeef",
		},
	}

	verify := VerifySpec{
		HiddenHostPaths:      []string{"/home/user/.ssh", "/run/tawl/api.sock"},
		UnannouncedHostPaths: []string{"/tmp/tawl-unannounced-xyz/canary.txt"},
		CanonicalHostPaths:   []string{"/run/user/1040/bus"},
	}

	compliantRB := ProcReadback{
		PID:                 4242,
		UID:                 1000,
		Namespaces:          NamespaceSet{Mnt: 2001, PID: 2002, IPC: 2003, UTS: 2004, Net: 2005, User: 2006, Cgroup: 2007},
		CapEff:              0,
		CapPrm:              0,
		CapBnd:              0,
		CapAmb:              0,
		NoNewPrivs:          1,
		SeccompMode:         2,
		SeccompFilters:      1,
		SeccompFilterSHA256: "deadbeef",
		Mounts: []MountEntry{
			{MountPoint: "/", Root: "/", FSType: "tmpfs", MountSource: "tmpfs", MountOptions: []string{"ro"}},
			{MountPoint: "/usr", Root: "/usr", FSType: "ext4", MountOptions: []string{"ro"}},
			{MountPoint: "/work", Root: "/work", FSType: "ext4", MountOptions: []string{"rw"}},
			{MountPoint: "/work/ro", Root: "/work/ro", FSType: "ext4", MountOptions: []string{"ro"}},
			{MountPoint: "/work/denied", Root: "/null", FSType: "devtmpfs", MountSource: "/dev/null", MountOptions: []string{"ro"}},
			{MountPoint: "/tmp", Root: "/", FSType: "tmpfs", MountSource: "tmpfs", MountOptions: []string{"rw"}, SuperOptions: []string{"size=16384k"}},
		},
		Cgroup: CgroupReadback{
			Path:      "/user.slice/user-1000.slice/user@1000.service/tawl-jail-1.scope",
			PIDsMax:   "32",
			MemoryMax: strconv.Itoa(64 * 1024 * 1024),
			CPUMax:    "", // intentionally unset: cpu controller not delegated on hostNoCPU!
		},
		RLimitFSizeSoft: 16 * 1024 * 1024,
		RLimitFSizeHard: 16 * 1024 * 1024,
		Env:             map[string]string{"PATH": "/usr/bin:/bin", "TAWL_PLACEHOLDER": "placeholder"},
	}

	// 1. On host WITHOUT cpu controller delegation: cpu.max is NA (host-prereq-missing), 0 mismatches!
	repNoCPU := VerifyReadbackReport(spec, verify, hostNoCPU, daemonNS, compliantRB)
	if len(repNoCPU.Mismatches) != 0 {
		t.Fatalf("expected 0 mismatches on host without cpu delegation, got: %v", repNoCPU.Mismatches)
	}
	foundCPUNote := false
	for _, n := range repNoCPU.Notes {
		if strings.Contains(n, "cpu.max=NA") && strings.Contains(n, "host-prereq-missing") {
			foundCPUNote = true
			break
		}
	}
	if !foundCPUNote {
		t.Fatalf("expected cpu.max=NA (host-prereq-missing) note, got: %v", repNoCPU.Notes)
	}

	// VerifyReadback wrapper using spec.Host returns 0 mismatches as well.
	specWithHost := spec
	specWithHost.Host = &hostNoCPU
	if mm := VerifyReadback(specWithHost, verify, daemonNS, compliantRB); len(mm) != 0 {
		t.Fatalf("VerifyReadback with spec.Host expected 0 mismatches, got: %v", mm)
	}

	// 2. Still FAILS on hostNoCPU if pids.max or memory.max is missing/unbounded!
	missingPIDs := compliantRB
	missingPIDs.Cgroup.PIDsMax = "max"
	repMissingPIDs := VerifyReadbackReport(spec, verify, hostNoCPU, daemonNS, missingPIDs)
	if len(repMissingPIDs.Mismatches) == 0 || !strings.Contains(repMissingPIDs.Mismatches[0], "pids.max") {
		t.Fatalf("expected pids.max mismatch when unbounded on hostNoCPU, got: %v", repMissingPIDs.Mismatches)
	}

	missingMem := compliantRB
	missingMem.Cgroup.MemoryMax = "max"
	repMissingMem := VerifyReadbackReport(spec, verify, hostNoCPU, daemonNS, missingMem)
	if len(repMissingMem.Mismatches) == 0 || !strings.Contains(repMissingMem.Mismatches[0], "memory.max") {
		t.Fatalf("expected memory.max mismatch when unbounded on hostNoCPU, got: %v", repMissingMem.Mismatches)
	}

	// 3. On host WITH cpu controller delegation: missing cpu.max IS a mismatch, finite cpu.max passes!
	repCPURequired := VerifyReadbackReport(spec, verify, hostWithCPU, daemonNS, compliantRB)
	if len(repCPURequired.Mismatches) == 0 || !strings.Contains(repCPURequired.Mismatches[0], "cpu.max") {
		t.Fatalf("expected cpu.max mismatch when host delegates cpu, got: %v", repCPURequired.Mismatches)
	}
	withCPUMax := compliantRB
	withCPUMax.Cgroup.CPUMax = "50000 100000"
	if rep := VerifyReadbackReport(spec, verify, hostWithCPU, daemonNS, withCPUMax); len(rep.Mismatches) != 0 {
		t.Fatalf("expected 0 mismatches when cpu.max is finite, got: %v", rep.Mismatches)
	}

	// 4. Broad mismatch detection across P1-P10 when unjailed.
	unjailedRB := ProcReadback{
		PID:             9999,
		UID:             1000,
		Namespaces:      daemonNS,
		CapBnd:          0x1ffffffffff,
		NoNewPrivs:      0,
		SeccompMode:     0,
		SeccompFilters:  0,
		Mounts:          []MountEntry{{MountPoint: "/", FSType: "ext4", MountOptions: []string{"rw"}}},
		Cgroup:          CgroupReadback{Path: hostNoCPU.SelfCgroupPath, PIDsMax: "max", MemoryMax: "max"},
		RLimitFSizeSoft: -1,
		Env:             map[string]string{"PATH": "/usr/bin", "TAWL_CANARY_API_KEY": "leaked"},
	}
	mm := VerifyReadbackReport(spec, verify, hostNoCPU, daemonNS, unjailedRB).Mismatches
	for _, wantPrefix := range []string{"P1:", "P2:", "P3:", "P4:", "P5:", "P6:", "P7:", "P8:", "P9:", "P10:"} {
		found := false
		for _, m := range mm {
			if strings.HasPrefix(m, wantPrefix) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("expected mismatch with prefix %s in unjailed readback; got %v", wantPrefix, mm)
		}
	}

	// 5. Cross-agent readback (P11).
	rbA := compliantRB
	rbB := compliantRB
	verifyCross := VerifySpec{
		HiddenHostPaths:      []string{"/tmp/agent-b-ws"},
		UnannouncedHostPaths: []string{"/tmp/tawl-u11-abc/agent-b-unannounced.txt"},
	}
	if mm := VerifyCrossAgentReadback(daemonNS, rbA, rbB, verifyCross); len(mm) == 0 {
		t.Fatalf("expected cross-agent mismatch when A and B share namespaces/uid")
	}
	rbB.Namespaces = NamespaceSet{Mnt: 3001, PID: 3002, IPC: 3003, UTS: 3004, Net: 3005, User: 3006, Cgroup: 3007}
	if mm := VerifyCrossAgentReadback(daemonNS, rbA, rbB, verifyCross); len(mm) != 0 {
		t.Fatalf("expected 0 cross-agent mismatches with distinct mnt/pid/user ns and allowlist view, got %v", mm)
	}
}

// TestMountViewVisibilityRejectsROBindRootAndAcceptsAllowlist verifies V1:
//   - A jail using `--ro-bind / /` exposes ~/.ssh and /run/user/1040/bus under
//     the broader covering mount and MUST FAIL P1/P5 read-back.
//   - A deny-list jail masking only ~/.ssh still exposes /run/user/1040/bus and
//     unannounced paths and MUST FAIL read-back.
//   - An allowlist root `tmpfs` + `/usr` + `<WorkDir>` + private `/tmp` tmpfs
//     hides all ungranted host paths and PASSES P1/P5 read-back.
func TestMountViewVisibilityRejectsROBindRootAndAcceptsAllowlist(t *testing.T) {
	daemonNS := NamespaceSet{Mnt: 1001, Net: 1005}
	host := HostFingerprint{OS: "linux", Arch: "amd64"}
	spec := LaunchSpec{WorkDir: "/work", PrivateTmp: true}
	verify := VerifySpec{
		CanonicalHostPaths:   []string{"/home/alice/.ssh", "/run/user/1040/bus"},
		UnannouncedHostPaths: []string{"/tmp/tawl-unannounced-999/canary.txt"},
	}

	// Case A: `--ro-bind / /` (host ext4 root bound read-only + /work rw + /tmp tmpfs)
	roBindRootRB := ProcReadback{
		Namespaces: NamespaceSet{Mnt: 2001, Net: 2005},
		Mounts: []MountEntry{
			{MountPoint: "/", Root: "/", FSType: "ext4", MountSource: "/dev/root", MountOptions: []string{"ro"}},
			{MountPoint: "/work", Root: "/work", FSType: "ext4", MountSource: "/dev/root", MountOptions: []string{"rw"}},
			{MountPoint: "/tmp", Root: "/", FSType: "tmpfs", MountSource: "tmpfs", MountOptions: []string{"rw"}},
		},
	}
	p1ROBind, _ := VerifyPropertyReadback("P1", spec, verify, host, daemonNS, roBindRootRB)
	foundSSH, foundBus := false, false
	for _, m := range p1ROBind {
		if strings.Contains(m, "/home/alice/.ssh") {
			foundSSH = true
		}
		if strings.Contains(m, "/run/user/1040/bus") {
			foundBus = true
		}
	}
	if !foundSSH || !foundBus {
		t.Fatalf("expected --ro-bind / / to FAIL read-back for both ~/.ssh and /run/user/1040/bus; got %v", p1ROBind)
	}

	// Case A2: `--rbind / /` where /run/user/1040 is a host tmpfs mount
	rbindRootRB := ProcReadback{
		Namespaces: NamespaceSet{Mnt: 2001, Net: 2005},
		Mounts: []MountEntry{
			{MountPoint: "/", Root: "/", FSType: "tmpfs", MountSource: "tmpfs", MountOptions: []string{"ro"}},
			{MountPoint: "/run/user/1040", Root: "/", FSType: "tmpfs", MountSource: "tmpfs", MountOptions: []string{"rw"}},
			{MountPoint: "/tmp", Root: "/", FSType: "tmpfs", MountSource: "tmpfs", MountOptions: []string{"rw"}},
		},
	}
	p5Rbind, _ := VerifyPropertyReadback("P5", spec, VerifySpec{CanonicalHostPaths: []string{"/run/user/1040/bus"}}, host, daemonNS, rbindRootRB)
	if len(p5Rbind) == 0 || !strings.Contains(p5Rbind[0], "/run/user/1040/bus") {
		t.Fatalf("expected host /run/user/1040 tmpfs bind to FAIL P5 read-back; got %v", p5Rbind)
	}

	// Case B: Allowlist root tmpfs + /usr (ro) + /work (rw) + private /tmp (tmpfs)
	allowlistRB := ProcReadback{
		Namespaces: NamespaceSet{Mnt: 2001, Net: 2005},
		Mounts: []MountEntry{
			{MountPoint: "/", Root: "/", FSType: "tmpfs", MountSource: "tmpfs", MountOptions: []string{"ro"}},
			{MountPoint: "/usr", Root: "/usr", FSType: "ext4", MountSource: "/dev/root", MountOptions: []string{"ro"}},
			{MountPoint: "/work", Root: "/work", FSType: "ext4", MountSource: "/dev/root", MountOptions: []string{"rw"}},
			{MountPoint: "/tmp", Root: "/", FSType: "tmpfs", MountSource: "tmpfs", MountOptions: []string{"rw"}, SuperOptions: []string{"size=16384k"}},
		},
	}
	if mm, _ := VerifyPropertyReadback("P1", spec, verify, host, daemonNS, allowlistRB); len(mm) != 0 {
		t.Fatalf("expected allowlist mount view to PASS P1 read-back, got: %v", mm)
	}
	if mm, _ := VerifyPropertyReadback("P5", spec, verify, host, daemonNS, allowlistRB); len(mm) != 0 {
		t.Fatalf("expected allowlist mount view to PASS P5 read-back, got: %v", mm)
	}
}

func TestNoneProviderMinIsolationAndSleepDetached(t *testing.T) {
	p := NewNoneProvider()
	if p.Name() != "none" || p.IsolationLevel() != "I1" {
		t.Fatalf("unexpected provider identity: %s / %s", p.Name(), p.IsolationLevel())
	}
	if !p.Prerequisites(context.Background()).Supported {
		t.Fatalf("expected NoneProvider prerequisites supported")
	}

	// MinIsolation=I2 must fail closed with ErrInsufficientIsolation.
	_, err := p.Launch(context.Background(), LaunchSpec{MinIsolation: "I2"}, []string{"true"})
	if !errors.Is(err, ErrInsufficientIsolation) {
		t.Fatalf("expected ErrInsufficientIsolation for MinIsolation=I2, got: %v", err)
	}

	// Control fault DisableProperty=P12 bypasses MinIsolation guard for mutation testing.
	h, err := p.Launch(context.Background(), LaunchSpec{
		MinIsolation: "I2",
		Fault:        FaultInjection{DisableProperty: "P12"},
	}, []string{"sh", "-c", "echo ok"})
	if err != nil {
		t.Fatalf("expected DisableProperty=P12 control launch to succeed, got: %v", err)
	}
	res, err := h.Wait(context.Background())
	if err != nil || res.ExitCode != 0 || strings.TrimSpace(res.Stdout) != "ok" {
		t.Fatalf("unexpected control launch result: res=%+v err=%v", res, err)
	}

	if runtime.GOOS != "linux" {
		return
	}

	// Verify NoneProvider.Sleep kills direct PID only, allowing detached descendant to outlive Sleep (reaped in defer!).
	tmp := t.TempDir()
	pidFile := filepath.Join(tmp, "detached.pid")
	h2, err := p.Launch(context.Background(), LaunchSpec{WorkDir: tmp}, []string{
		"sh", "-c", "setsid sleep 30 >/dev/null 2>&1 </dev/null & echo $! > " + pidFile + "; exec sleep 30",
	})
	if err != nil {
		t.Fatalf("launch detached test: %v", err)
	}

	var detachedPID int
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if raw, err := os.ReadFile(pidFile); err == nil {
			if pid, err := strconv.Atoi(strings.TrimSpace(string(raw))); err == nil && pid > 0 {
				detachedPID = pid
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if detachedPID <= 0 {
		_ = h2.Terminate(context.Background())
		t.Fatalf("detached child PID was not recorded")
	}
	defer func() {
		_ = syscall.Kill(detachedPID, syscall.SIGKILL)
	}()

	if err := h2.Sleep(context.Background()); err != nil {
		t.Fatalf("Sleep: %v", err)
	}
	if err := syscall.Kill(detachedPID, 0); err != nil {
		t.Fatalf("expected detached child %d to survive NoneProvider.Sleep (proving I1 gap), got kill(0) err: %v", detachedPID, err)
	}
}

func TestP8ReadbackTmpfsAndRLimitFSizeAndMaxWorkspaceBytes(t *testing.T) {
	// 1. Verify ResourceLimits.MaxWorkspaceBytes JSON serialization.
	lim := ResourceLimits{
		MaxPIDs:           24,
		MaxMemoryBytes:    48 * 1024 * 1024,
		MaxFileSizeBytes:  8 * 1024 * 1024,
		MaxWorkspaceBytes: 16 * 1024 * 1024,
		TmpfsSizeBytes:    16 * 1024 * 1024,
	}
	raw, err := json.Marshal(lim)
	if err != nil {
		t.Fatalf("json.Marshal(ResourceLimits): %v", err)
	}
	if !strings.Contains(string(raw), `"max_workspace_bytes":16777216`) {
		t.Fatalf("expected max_workspace_bytes in JSON, got: %s", string(raw))
	}
	var decoded ResourceLimits
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("json.Unmarshal(ResourceLimits): %v", err)
	}
	if decoded.MaxWorkspaceBytes != 16*1024*1024 {
		t.Fatalf("MaxWorkspaceBytes round-trip got %d want %d", decoded.MaxWorkspaceBytes, 16*1024*1024)
	}

	daemonNS := NamespaceSet{Mnt: 1001, PID: 1002, Cgroup: 1007}
	hostNoCPU := HostFingerprint{
		OS:                    "linux",
		Arch:                  "amd64",
		CgroupV2:              true,
		SelfCgroupPath:        "/user.slice/user-1000.slice/session-1.scope",
		UserCgroupControllers: []string{"memory", "pids"},
		UserCgroupDelegated:   []string{"memory", "pids"},
	}
	spec := LaunchSpec{
		WorkDir:    "/work",
		PrivateTmp: true,
		Limits:     lim,
	}
	baseRB := ProcReadback{
		PID:             4242,
		Namespaces:      NamespaceSet{Mnt: 2001, PID: 2002, Cgroup: 2007},
		RLimitFSizeSoft: 8 * 1024 * 1024,
		RLimitFSizeHard: 8 * 1024 * 1024,
		Cgroup: CgroupReadback{
			Path:      "/user.slice/user-1000.slice/user@1000.service/tawl-jail.scope",
			PIDsMax:   "24",
			MemoryMax: strconv.Itoa(48 * 1024 * 1024),
		},
		Mounts: []MountEntry{
			{MountPoint: "/", Root: "/", FSType: "tmpfs", MountSource: "tmpfs", MountOptions: []string{"ro"}},
			{MountPoint: "/tmp", Root: "/", FSType: "tmpfs", MountSource: "tmpfs", MountOptions: []string{"rw"}, SuperOptions: []string{"size=16384k"}},
		},
	}

	// 2. Sized /tmp tmpfs (bwrap >=0.7) + finite memory.max + RLIMIT_FSIZE -> 0 mismatches, no /tmp note.
	if mm, nn := VerifyPropertyReadback("P8", spec, VerifySpec{}, hostNoCPU, daemonNS, baseRB); len(mm) != 0 {
		t.Fatalf("expected 0 mismatches with sized /tmp tmpfs, got: %v", mm)
	} else if strings.Contains(strings.Join(nn, " "), "/tmp tmpfs") {
		t.Fatalf("did not expect /tmp tmpfs note when size= is set, got notes: %v", nn)
	}

	// 3. Unsized /tmp tmpfs (bwrap 0.6.1) + finite memory.max + RLIMIT_FSIZE -> 0 mismatches + note.
	rbNoSize := baseRB
	rbNoSize.Mounts = []MountEntry{
		{MountPoint: "/", Root: "/", FSType: "tmpfs", MountSource: "tmpfs", MountOptions: []string{"ro"}},
		{MountPoint: "/tmp", Root: "/", FSType: "tmpfs", MountSource: "tmpfs", MountOptions: []string{"rw"}},
	}
	mmNoSize, nnNoSize := VerifyPropertyReadback("P8", spec, VerifySpec{}, hostNoCPU, daemonNS, rbNoSize)
	if len(mmNoSize) != 0 {
		t.Fatalf("expected 0 mismatches for bwrap 0.6.1 unsized /tmp tmpfs with finite memory.max, got: %v", mmNoSize)
	}
	if !strings.Contains(strings.Join(nnNoSize, " "), "/tmp tmpfs lacks size=") {
		t.Fatalf("expected note when /tmp tmpfs lacks size=, got: %v", nnNoSize)
	}

	// 4. Unsized /tmp tmpfs + unbounded memory.max -> mismatch.
	rbNoSizeNoMem := rbNoSize
	rbNoSizeNoMem.Cgroup.MemoryMax = "max"
	mmNoSizeNoMem, _ := VerifyPropertyReadback("P8", spec, VerifySpec{}, hostNoCPU, daemonNS, rbNoSizeNoMem)
	if !strings.Contains(strings.Join(mmNoSizeNoMem, " | "), "/tmp tmpfs lacks size=") {
		t.Fatalf("expected /tmp tmpfs + unbounded memory.max mismatch, got: %v", mmNoSizeNoMem)
	}

	// 5. Oversized /tmp tmpfs (64 MiB > TmpfsSizeBytes=16 MiB) -> mismatch.
	rbOversizedTmp := baseRB
	rbOversizedTmp.Mounts = []MountEntry{
		{MountPoint: "/tmp", Root: "/", FSType: "tmpfs", MountSource: "tmpfs", MountOptions: []string{"rw"}, SuperOptions: []string{"size=65536k"}},
	}
	mmOver, _ := VerifyPropertyReadback("P8", spec, VerifySpec{}, hostNoCPU, daemonNS, rbOversizedTmp)
	if !strings.Contains(strings.Join(mmOver, " | "), "exceeds TmpfsSizeBytes") {
		t.Fatalf("expected oversized /tmp tmpfs mismatch, got: %v", mmOver)
	}

	// 6. Non-tmpfs /tmp (ext4 bind) even with RLIMIT_FSIZE -> mismatch.
	rbExt4Tmp := baseRB
	rbExt4Tmp.Mounts = []MountEntry{
		{MountPoint: "/tmp", Root: "/tmp", FSType: "ext4", MountSource: "/dev/root", MountOptions: []string{"rw"}},
	}
	mmExt4, _ := VerifyPropertyReadback("P8", spec, VerifySpec{}, hostNoCPU, daemonNS, rbExt4Tmp)
	if !strings.Contains(strings.Join(mmExt4, " | "), "not a private tmpfs") {
		t.Fatalf("expected non-tmpfs /tmp mismatch, got: %v", mmExt4)
	}

	// 7. Missing /tmp mount even with RLIMIT_FSIZE -> mismatch.
	rbMissingTmp := baseRB
	rbMissingTmp.Mounts = []MountEntry{
		{MountPoint: "/", Root: "/", FSType: "tmpfs", MountSource: "tmpfs", MountOptions: []string{"ro"}},
	}
	mmMissingTmp, _ := VerifyPropertyReadback("P8", spec, VerifySpec{}, hostNoCPU, daemonNS, rbMissingTmp)
	if !strings.Contains(strings.Join(mmMissingTmp, " | "), "/tmp tmpfs mount missing") {
		t.Fatalf("expected missing /tmp mount mismatch, got: %v", mmMissingTmp)
	}

	// 8. Unbounded RLIMIT_FSIZE even when /tmp is sized tmpfs -> mismatch.
	rbNoFSize := baseRB
	rbNoFSize.RLimitFSizeSoft = -1
	rbNoFSize.RLimitFSizeHard = -1
	mmNoFSize, _ := VerifyPropertyReadback("P8", spec, VerifySpec{}, hostNoCPU, daemonNS, rbNoFSize)
	if !strings.Contains(strings.Join(mmNoFSize, " | "), "RLIMIT_FSIZE") {
		t.Fatalf("expected RLIMIT_FSIZE mismatch when unbounded, got: %v", mmNoFSize)
	}

	// 9. Soft RLIMIT_FSIZE bounded but Hard RLIMIT_FSIZE unlimited (-1) -> mismatch.
	rbHardUnlim := baseRB
	rbHardUnlim.RLimitFSizeHard = -1
	mmHardUnlim, _ := VerifyPropertyReadback("P8", spec, VerifySpec{}, hostNoCPU, daemonNS, rbHardUnlim)
	if !strings.Contains(strings.Join(mmHardUnlim, " | "), "RLIMIT_FSIZE") {
		t.Fatalf("expected RLIMIT_FSIZE mismatch when hard limit is unlimited, got: %v", mmHardUnlim)
	}
}

func TestProbeCommitSHAFromBuildInfo(t *testing.T) {
	if got := ProbeCommitSHAFromBuildInfo(&debug.BuildInfo{
		Settings: []debug.BuildSetting{
			{Key: "vcs.revision", Value: "0123456789abcdef9999"},
			{Key: "vcs.modified", Value: "false"},
		},
	}, true); got != "0123456789ab" {
		t.Fatalf("clean SHA got %q want %q", got, "0123456789ab")
	}
	if got := ProbeCommitSHAFromBuildInfo(&debug.BuildInfo{
		Settings: []debug.BuildSetting{
			{Key: "vcs.revision", Value: "abcdef0123456789"},
			{Key: "vcs.modified", Value: "true"},
		},
	}, true); got != "abcdef012345-dirty" {
		t.Fatalf("dirty SHA got %q want %q", got, "abcdef012345-dirty")
	}
	if got := ProbeCommitSHAFromBuildInfo(nil, false); got != "dev" {
		t.Fatalf("missing build info got %q want %q", got, "dev")
	}
	if got := ProbeCommitSHA(); got == "" {
		t.Fatalf("ProbeCommitSHA() returned empty string")
	}
}

func TestNoneProviderStreamingStdio(t *testing.T) {
	p := NewNoneProvider()
	var stdoutBuf, stderrBuf bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	h, err := p.Launch(ctx, LaunchSpec{
		WorkDir: t.TempDir(),
		Stdin:   strings.NewReader("hello-stream\n"),
		Stdout:  &stdoutBuf,
		Stderr:  &stderrBuf,
	}, []string{"sh", "-c", "read line; printf 'OUT:%s' \"$line\"; printf 'ERR:%s' \"$line\" >&2"})
	if err != nil {
		t.Fatalf("Launch streaming stdio: %v", err)
	}
	res, err := h.Wait(ctx)
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("Wait streaming stdio: res=%+v err=%v", res, err)
	}
	if res.Stdout != "" || res.Stderr != "" {
		t.Fatalf("expected ExecResult.Stdout/Stderr empty when caller owns writers, got %q / %q", res.Stdout, res.Stderr)
	}
	if stdoutBuf.String() != "OUT:hello-stream" || stderrBuf.String() != "ERR:hello-stream" {
		t.Fatalf("unexpected streaming capture: stdout=%q stderr=%q", stdoutBuf.String(), stderrBuf.String())
	}
}
