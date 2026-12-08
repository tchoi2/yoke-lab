package bwrap

import (
	"encoding/binary"
	"fmt"
	"runtime"
	"testing"
)

// seccompData mirrors Linux UAPI struct seccomp_data (64 bytes, little-endian).
type seccompData struct {
	Nr                 uint32
	Arch               uint32
	InstructionPointer uint64
	Args               [6]uint64
}

func (d seccompData) bytes() [64]byte {
	var b [64]byte
	binary.LittleEndian.PutUint32(b[0:4], d.Nr)
	binary.LittleEndian.PutUint32(b[4:8], d.Arch)
	binary.LittleEndian.PutUint64(b[8:16], d.InstructionPointer)
	for i := 0; i < 6; i++ {
		off := 16 + i*8
		binary.LittleEndian.PutUint64(b[off:off+8], d.Args[i])
	}
	return b
}

// evalSeccompBPF is a strict pure-Go classic BPF interpreter for seccomp_data
// programs that validates instruction bounds, offsets, and termination.
func evalSeccompBPF(prog []byte, d seccompData) (uint32, error) {
	if len(prog) == 0 || len(prog)%8 != 0 {
		return 0, fmt.Errorf("invalid cBPF byte length %d", len(prog))
	}
	n := len(prog) / 8
	insns := make([]sockFilter, n)
	for i := 0; i < n; i++ {
		off := i * 8
		insns[i] = sockFilter{
			Code: binary.LittleEndian.Uint16(prog[off : off+2]),
			JT:   prog[off+2],
			JF:   prog[off+3],
			K:    binary.LittleEndian.Uint32(prog[off+4 : off+8]),
		}
	}

	pkt := d.bytes()
	var acc uint32
	pc := 0
	for steps := 0; steps <= n; steps++ {
		if pc < 0 || pc >= n {
			return 0, fmt.Errorf("cBPF pc %d out of range [0,%d)", pc, n)
		}
		in := insns[pc]
		switch in.Code {
		case bpfLD | bpfW | bpfABS:
			if in.K+4 > uint32(len(pkt)) || in.K%4 != 0 {
				return 0, fmt.Errorf("pc=%d: invalid LD|W|ABS offset %d", pc, in.K)
			}
			acc = binary.LittleEndian.Uint32(pkt[in.K : in.K+4])
			pc++
		case bpfJMP | bpfJEQ | bpfK:
			if acc == in.K {
				pc += 1 + int(in.JT)
			} else {
				pc += 1 + int(in.JF)
			}
		case bpfJMP | bpfJGE | bpfK:
			if acc >= in.K {
				pc += 1 + int(in.JT)
			} else {
				pc += 1 + int(in.JF)
			}
		case bpfJMP | bpfJSET | bpfK:
			if (acc & in.K) != 0 {
				pc += 1 + int(in.JT)
			} else {
				pc += 1 + int(in.JF)
			}
		case bpfRET | bpfK:
			return in.K, nil
		default:
			return 0, fmt.Errorf("pc=%d: unsupported cBPF opcode 0x%04x", pc, in.Code)
		}
	}
	return 0, fmt.Errorf("cBPF program did not terminate within %d steps", n)
}

func TestSeccompPinnedSHA256(t *testing.T) {
	cases := []struct {
		goarch    string
		wantPin   string
		wantBytes int
	}{
		{goarch: "amd64", wantPin: PinnedSeccompFilterSHA256AMD64, wantBytes: 32 * 8},
		{goarch: "arm64", wantPin: PinnedSeccompFilterSHA256ARM64, wantBytes: 31 * 8},
	}

	for _, tc := range cases {
		t.Run(tc.goarch, func(t *testing.T) {
			raw, digest, err := SeccompBPFForArch(tc.goarch)
			if err != nil {
				t.Fatalf("SeccompBPFForArch(%s) error: %v", tc.goarch, err)
			}
			if len(raw) != tc.wantBytes {
				t.Fatalf("len(raw) = %d, want %d", len(raw), tc.wantBytes)
			}
			if digest != tc.wantPin {
				t.Fatalf("digest = %s, want pinned %s", digest, tc.wantPin)
			}
			// Mutating the returned slice must not affect subsequent calls.
			raw[0] ^= 0xff
			raw2, digest2, err := SeccompBPFForArch(tc.goarch)
			if err != nil {
				t.Fatalf("second SeccompBPFForArch(%s) error: %v", tc.goarch, err)
			}
			if digest2 != tc.wantPin || raw2[0] == raw[0] {
				t.Fatalf("returned BPF slice not isolated or digest drifted")
			}
		})
	}

	if _, _, err := SeccompBPFForArch("riscv64"); err == nil {
		t.Fatalf("expected error for unsupported architecture")
	}

	if runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64" {
		pin, err := PinnedSeccompFilterSHA256()
		if err != nil {
			t.Fatalf("PinnedSeccompFilterSHA256() error: %v", err)
		}
		_, got, err := SeccompBPF()
		if err != nil {
			t.Fatalf("SeccompBPF() error: %v", err)
		}
		if got != pin {
			t.Fatalf("SeccompBPF digest %s != PinnedSeccompFilterSHA256 %s", got, pin)
		}
	}
}

func TestSeccompBPFInterpreterAllBranches(t *testing.T) {
	const (
		auditArchI386 = 0x40000003
		retEPERM      = seccompRetErrno | errnoEPERM
		retENOSYS     = seccompRetErrno | errnoENOSYS
		retAllow      = seccompRetAllow
		retKill       = seccompRetKillProcess
	)

	cloneNewBits := []struct {
		name string
		bit  uint64
	}{
		{"CLONE_NEWTIME", 0x00000080},
		{"CLONE_NEWNS", 0x00020000},
		{"CLONE_NEWCGROUP", 0x02000000},
		{"CLONE_NEWUTS", 0x04000000},
		{"CLONE_NEWIPC", 0x08000000},
		{"CLONE_NEWUSER", 0x10000000},
		{"CLONE_NEWPID", 0x20000000},
		{"CLONE_NEWNET", 0x40000000},
	}

	specs := []struct {
		spec       seccompArchSpec
		otherArch  uint32
		benignNRs  []uint32
		x32ProbeNR uint32
	}{
		{
			spec:       amd64SeccompSpec,
			otherArch:  auditArchAArch64,
			benignNRs:  []uint32{0, 1, 39, 60, 231}, // read, write, getpid, exit, exit_group
			x32ProbeNR: 0x4000003c,
		},
		{
			spec:       arm64SeccompSpec,
			otherArch:  auditArchX8664,
			benignNRs:  []uint32{63, 64, 172, 93, 94}, // read, write, getpid, exit, exit_group
			x32ProbeNR: 0x40000000,
		},
	}

	for _, tc := range specs {
		t.Run(tc.spec.goarch, func(t *testing.T) {
			prog, _, err := SeccompBPFForArch(tc.spec.goarch)
			if err != nil {
				t.Fatalf("SeccompBPFForArch(%s): %v", tc.spec.goarch, err)
			}

			mustEval := func(label string, d seccompData, want uint32) {
				t.Helper()
				got, err := evalSeccompBPF(prog, d)
				if err != nil {
					t.Fatalf("%s: eval error: %v", label, err)
				}
				if got != want {
					t.Fatalf("%s: got action 0x%08x, want 0x%08x", label, got, want)
				}
			}

			// 1. Non-native architectures -> SECCOMP_RET_KILL_PROCESS.
			for _, badArch := range []uint32{auditArchI386, tc.otherArch, 0, 0xffffffff} {
				mustEval(fmt.Sprintf("non_native_arch_0x%x", badArch),
					seccompData{Arch: badArch, Nr: tc.benignNRs[0]}, retKill)
			}

			// 2. x32 ABI bit check (amd64 denies with EPERM; arm64 has no x32 ABI).
			if tc.spec.hasX32 {
				mustEval("x32_base", seccompData{Arch: tc.spec.auditArch, Nr: x32SyscallBit}, retEPERM)
				mustEval("x32_exit", seccompData{Arch: tc.spec.auditArch, Nr: tc.x32ProbeNR}, retEPERM)
			} else {
				mustEval("arm64_no_x32_check", seccompData{Arch: tc.spec.auditArch, Nr: tc.x32ProbeNR}, retAllow)
			}

			// 3. All 20 P10 denied syscalls -> EPERM.
			if len(tc.spec.denied) != 20 {
				t.Fatalf("expected 20 denied syscalls, got %d", len(tc.spec.denied))
			}
			for _, sc := range tc.spec.denied {
				mustEval("denied_"+sc.name, seccompData{Arch: tc.spec.auditArch, Nr: sc.nr}, retEPERM)
			}

			// 4. clone3 -> ENOSYS (never EPERM).
			mustEval("clone3", seccompData{Arch: tc.spec.auditArch, Nr: tc.spec.nrClone3}, retENOSYS)

			// 5. clone(CLONE_NEW*) -> EPERM for every namespace bit individually and combined.
			for _, bit := range cloneNewBits {
				mustEval("clone_"+bit.name,
					seccompData{Arch: tc.spec.auditArch, Nr: tc.spec.nrClone, Args: [6]uint64{bit.bit}},
					retEPERM)
				mustEval("clone_sigchld_"+bit.name,
					seccompData{Arch: tc.spec.auditArch, Nr: tc.spec.nrClone, Args: [6]uint64{bit.bit | 17}},
					retEPERM)
			}

			// 6. clone(benign thread/fork flags) -> ALLOW.
			const threadFlags uint64 = 0x00000100 | // CLONE_VM
				0x00000200 | // CLONE_FS
				0x00000400 | // CLONE_FILES
				0x00000800 | // CLONE_SIGHAND
				0x00010000 | // CLONE_THREAD
				0x00040000 | // CLONE_SYSVSEM
				0x00080000 | // CLONE_SETTLS
				0x00100000 | // CLONE_PARENT_SETTID
				0x00200000 // CLONE_CHILD_CLEARTID
			mustEval("clone_thread",
				seccompData{Arch: tc.spec.auditArch, Nr: tc.spec.nrClone, Args: [6]uint64{threadFlags}},
				retAllow)
			mustEval("clone_fork_sigchld",
				seccompData{Arch: tc.spec.auditArch, Nr: tc.spec.nrClone, Args: [6]uint64{17}},
				retAllow)

			// 7. Benign syscalls -> ALLOW.
			for _, nr := range tc.benignNRs {
				mustEval(fmt.Sprintf("benign_%d", nr),
					seccompData{Arch: tc.spec.auditArch, Nr: nr},
					retAllow)
			}
		})
	}
}

func TestSeccompMutations(t *testing.T) {
	const (
		auditArchI386 = 0x40000003
		retEPERM      = seccompRetErrno | errnoEPERM
		retENOSYS     = seccompRetErrno | errnoENOSYS
		retAllow      = seccompRetAllow
	)

	for _, spec := range []seccompArchSpec{amd64SeccompSpec, arm64SeccompSpec} {
		t.Run(spec.goarch, func(t *testing.T) {
			pinnedDigest, err := pinnedSeccompDigestForArch(spec.goarch)
			if err != nil {
				t.Fatalf("pinnedSeccompDigestForArch: %v", err)
			}

			// DropAuditArchCheck allows non-native ia32 arch.
			prog, digest, err := compileSeccompBPF(spec.goarch, seccompMutation{DropAuditArchCheck: true})
			if err != nil {
				t.Fatalf("DropAuditArchCheck compile: %v", err)
			}
			if digest == pinnedDigest {
				t.Fatalf("DropAuditArchCheck digest unexpectedly matched pin")
			}
			got, err := evalSeccompBPF(prog, seccompData{Arch: auditArchI386, Nr: 20})
			if err != nil || got != retAllow {
				t.Fatalf("DropAuditArchCheck: got 0x%x err=%v, want ALLOW", got, err)
			}

			// DropX32Check (amd64 only) allows x32 syscalls.
			if spec.hasX32 {
				prog, digest, err = compileSeccompBPF(spec.goarch, seccompMutation{DropX32Check: true})
				if err != nil {
					t.Fatalf("DropX32Check compile: %v", err)
				}
				if digest == pinnedDigest {
					t.Fatalf("DropX32Check digest unexpectedly matched pin")
				}
				got, err = evalSeccompBPF(prog, seccompData{Arch: spec.auditArch, Nr: 0x4000003c})
				if err != nil || got != retAllow {
					t.Fatalf("DropX32Check: got 0x%x err=%v, want ALLOW", got, err)
				}
			}

			// AllowSyscalls allows only the named syscall(s) while keeping others denied.
			var unshareNR, ptraceNR uint32
			for _, sc := range spec.denied {
				if sc.name == "unshare" {
					unshareNR = sc.nr
				}
				if sc.name == "ptrace" {
					ptraceNR = sc.nr
				}
			}
			prog, digest, err = compileSeccompBPF(spec.goarch, seccompMutation{AllowSyscalls: []string{"unshare"}})
			if err != nil {
				t.Fatalf("AllowSyscalls compile: %v", err)
			}
			if digest == pinnedDigest {
				t.Fatalf("AllowSyscalls digest unexpectedly matched pin")
			}
			if got, err = evalSeccompBPF(prog, seccompData{Arch: spec.auditArch, Nr: unshareNR}); err != nil || got != retAllow {
				t.Fatalf("AllowSyscalls(unshare): got 0x%x err=%v, want ALLOW", got, err)
			}
			if got, err = evalSeccompBPF(prog, seccompData{Arch: spec.auditArch, Nr: ptraceNR}); err != nil || got != retEPERM {
				t.Fatalf("AllowSyscalls(unshare) ptrace: got 0x%x err=%v, want EPERM", got, err)
			}

			// AllowCloneNewNS allows clone(CLONE_NEWUSER).
			prog, digest, err = compileSeccompBPF(spec.goarch, seccompMutation{AllowCloneNewNS: true})
			if err != nil {
				t.Fatalf("AllowCloneNewNS compile: %v", err)
			}
			if digest == pinnedDigest {
				t.Fatalf("AllowCloneNewNS digest unexpectedly matched pin")
			}
			if got, err = evalSeccompBPF(prog, seccompData{Arch: spec.auditArch, Nr: spec.nrClone, Args: [6]uint64{0x10000000}}); err != nil || got != retAllow {
				t.Fatalf("AllowCloneNewNS: got 0x%x err=%v, want ALLOW", got, err)
			}

			// Clone3ReturnEPERM flips clone3 from ENOSYS to EPERM.
			prog, digest, err = compileSeccompBPF(spec.goarch, seccompMutation{Clone3ReturnEPERM: true})
			if err != nil {
				t.Fatalf("Clone3ReturnEPERM compile: %v", err)
			}
			if digest == pinnedDigest {
				t.Fatalf("Clone3ReturnEPERM digest unexpectedly matched pin")
			}
			if got, err = evalSeccompBPF(prog, seccompData{Arch: spec.auditArch, Nr: spec.nrClone3}); err != nil || got != retEPERM {
				t.Fatalf("Clone3ReturnEPERM: got 0x%x err=%v, want EPERM (not ENOSYS 0x%x)", got, err, retENOSYS)
			}

			// Unknown syscall in mutation must fail closed.
			if _, _, err := compileSeccompBPF(spec.goarch, seccompMutation{AllowSyscalls: []string{"nonexistent_syscall"}}); err == nil {
				t.Fatalf("expected error for unknown syscall in mutation")
			}
		})
	}
}
