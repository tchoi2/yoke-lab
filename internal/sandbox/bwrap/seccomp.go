package bwrap

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"runtime"
	"strings"
)

// Build-time SHA256 digests pinning the exact compiled P10 cBPF seccomp filter
// bytecode for each supported Linux architecture. SeccompBPFForArch fails
// closed if compiled bytes ever diverge from these pinned digests.
const (
	PinnedSeccompFilterSHA256AMD64 = "e56226b02c6ceac7420f22f1d25102f9506f0be20cb9a2db0c7c213d898a4159"
	PinnedSeccompFilterSHA256ARM64 = "83e61243a94e4670ca3e788e7189276f729bb065430d4963c018039d4231926e"
)

// Linux seccomp / classic BPF UAPI constants.
const (
	bpfLD  = 0x00
	bpfJMP = 0x05
	bpfRET = 0x06

	bpfW   = 0x00
	bpfABS = 0x20

	bpfJEQ  = 0x10
	bpfJGE  = 0x30
	bpfJSET = 0x40
	bpfK    = 0x00

	// struct seccomp_data field offsets on little-endian 64-bit Linux (amd64 & arm64).
	seccompDataNrOffset   = 0
	seccompDataArchOffset = 4
	seccompDataArg0Lo     = 16

	auditArchX8664   = 0xc000003e // EM_X86_64 | __AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE
	auditArchAArch64 = 0xc00000b7 // EM_AARCH64 | __AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE
	x32SyscallBit    = 0x40000000

	seccompRetKillProcess = 0x80000000
	seccompRetErrno       = 0x00050000
	seccompRetAllow       = 0x7fff0000

	errnoEPERM  = 1
	errnoENOSYS = 38

	// Namespace creation flags disallowed in clone(2) (CLONE_NEW*).
	cloneNewFlagsMask = 0x00020000 | // CLONE_NEWNS
		0x02000000 | // CLONE_NEWCGROUP
		0x04000000 | // CLONE_NEWUTS
		0x08000000 | // CLONE_NEWIPC
		0x10000000 | // CLONE_NEWUSER
		0x20000000 | // CLONE_NEWPID
		0x40000000 | // CLONE_NEWNET
		0x00000080 // CLONE_NEWTIME
)

type deniedSyscall struct {
	name string
	nr   uint32
}

type seccompArchSpec struct {
	goarch    string
	auditArch uint32
	hasX32    bool
	nrClone   uint32
	nrClone3  uint32
	denied    []deniedSyscall
}

// Per-architecture P10 syscall tables verified against Linux UAPI headers
// (x86_64: asm/unistd_64.h; arm64: asm-generic/unistd.h).
var (
	amd64SeccompSpec = seccompArchSpec{
		goarch:    "amd64",
		auditArch: auditArchX8664,
		hasX32:    true,
		nrClone:   56,
		nrClone3:  435,
		denied: []deniedSyscall{
			{"ptrace", 101},
			{"bpf", 321},
			{"perf_event_open", 298},
			{"kexec_load", 246},
			{"kexec_file_load", 320},
			{"init_module", 175},
			{"finit_module", 313},
			{"delete_module", 176},
			{"mount", 165},
			{"umount2", 166},
			{"pivot_root", 155},
			{"unshare", 272},
			{"setns", 308},
			{"keyctl", 250},
			{"add_key", 248},
			{"request_key", 249},
			{"userfaultfd", 323},
			{"io_uring_setup", 425},
			{"io_uring_enter", 426},
			{"io_uring_register", 427},
		},
	}

	arm64SeccompSpec = seccompArchSpec{
		goarch:    "arm64",
		auditArch: auditArchAArch64,
		hasX32:    false,
		nrClone:   220,
		nrClone3:  435,
		denied: []deniedSyscall{
			{"ptrace", 117},
			{"bpf", 280},
			{"perf_event_open", 241},
			{"kexec_load", 104},
			{"kexec_file_load", 294},
			{"init_module", 105},
			{"finit_module", 273},
			{"delete_module", 106},
			{"mount", 40},
			{"umount2", 39},
			{"pivot_root", 41},
			{"unshare", 97},
			{"setns", 268},
			{"keyctl", 219},
			{"add_key", 217},
			{"request_key", 218},
			{"userfaultfd", 282},
			{"io_uring_setup", 425},
			{"io_uring_enter", 426},
			{"io_uring_register", 427},
		},
	}
)

// sockFilter mirrors Linux UAPI struct sock_filter (8 bytes).
type sockFilter struct {
	Code uint16
	JT   uint8
	JF   uint8
	K    uint32
}

// seccompMutation injects single weakenings into the cBPF filter strictly for
// in-package TCB mutation testing. It is never exposed outside package bwrap.
type seccompMutation struct {
	DropAuditArchCheck bool
	DropX32Check       bool
	AllowSyscalls      []string
	AllowCloneNewNS    bool
	Clone3ReturnEPERM  bool
}

func (m seccompMutation) isZero() bool {
	return !m.DropAuditArchCheck &&
		!m.DropX32Check &&
		len(m.AllowSyscalls) == 0 &&
		!m.AllowCloneNewNS &&
		!m.Clone3ReturnEPERM
}

// PinnedSeccompFilterSHA256 returns the build-time pinned SHA256 digest of the
// compiled P10 cBPF seccomp filter for runtime.GOARCH.
func PinnedSeccompFilterSHA256() (string, error) {
	return pinnedSeccompDigestForArch(runtime.GOARCH)
}

func pinnedSeccompDigestForArch(goarch string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(goarch)) {
	case "amd64":
		return PinnedSeccompFilterSHA256AMD64, nil
	case "arm64":
		return PinnedSeccompFilterSHA256ARM64, nil
	default:
		return "", fmt.Errorf("seccomp BPF unsupported architecture %q", goarch)
	}
}

func seccompSpecForArch(goarch string) (seccompArchSpec, error) {
	switch strings.ToLower(strings.TrimSpace(goarch)) {
	case "amd64":
		return amd64SeccompSpec, nil
	case "arm64":
		return arm64SeccompSpec, nil
	default:
		return seccompArchSpec{}, fmt.Errorf("seccomp BPF unsupported architecture %q", goarch)
	}
}

// SeccompBPF returns the compiled, SHA256-verified P10 cBPF seccomp filter
// bytecode for runtime.GOARCH suitable for passing to `bwrap --seccomp <fd>`.
func SeccompBPF() ([]byte, string, error) {
	return SeccompBPFForArch(runtime.GOARCH)
}

// SeccompBPFForArch compiles the P10 cBPF seccomp filter for the given Go
// architecture ("amd64" or "arm64"), verifies its SHA256 digest against the
// build-time pinned constant, and fails closed on any mismatch.
func SeccompBPFForArch(goarch string) ([]byte, string, error) {
	expected, err := pinnedSeccompDigestForArch(goarch)
	if err != nil {
		return nil, "", err
	}
	raw, digest, err := compileSeccompBPF(goarch, seccompMutation{})
	if err != nil {
		return nil, "", err
	}
	if digest != expected {
		return nil, "", fmt.Errorf("seccomp BPF pin mismatch for %s: compiled %s != pinned %s", goarch, digest, expected)
	}
	return raw, digest, nil
}

func compileSeccompBPF(goarch string, mut seccompMutation) ([]byte, string, error) {
	spec, err := seccompSpecForArch(goarch)
	if err != nil {
		return nil, "", err
	}
	insns, err := buildSeccompInstructions(spec, mut)
	if err != nil {
		return nil, "", err
	}
	var buf bytes.Buffer
	buf.Grow(len(insns) * 8)
	for _, in := range insns {
		if err := binary.Write(&buf, binary.LittleEndian, in); err != nil {
			return nil, "", fmt.Errorf("encode bpf instruction: %w", err)
		}
	}
	raw := buf.Bytes()
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:]), nil
}

func buildSeccompInstructions(spec seccompArchSpec, mut seccompMutation) ([]sockFilter, error) {
	allowSet := make(map[string]bool, len(mut.AllowSyscalls))
	if len(mut.AllowSyscalls) > 0 {
		known := make(map[string]bool, len(spec.denied))
		for _, sc := range spec.denied {
			known[sc.name] = true
		}
		for _, name := range mut.AllowSyscalls {
			n := strings.TrimSpace(name)
			if !known[n] {
				return nil, fmt.Errorf("unknown syscall %q in seccomp mutation", name)
			}
			allowSet[n] = true
		}
	}

	denied := make([]deniedSyscall, 0, len(spec.denied))
	for _, sc := range spec.denied {
		if allowSet[sc.name] {
			continue
		}
		denied = append(denied, sc)
	}

	// Compute exact instruction indices before emitting jump targets:
	//   [optional] 3 insns: ld [arch]; jeq nativeArch -> +1/+0; ret KILL_PROCESS
	//              1 insn:  ld [nr]
	//   [optional] 1 insn:  jge X32_SYSCALL_BIT -> ret_eperm, +0 (amd64 only)
	//              N insns: for each denied nr: jeq nr -> ret_eperm, +0
	//              1 insn:  jeq clone3 -> ret_enosys (or ret_eperm if mutated), +0
	//   [optional] 1 insn:  jeq clone -> check_clone, ret_allow
	//              2 insns: check_clone: ld [arg0_lo]; jset CLONE_NEW* -> ret_eperm, ret_allow
	//              1 insn:  ret_allow:  ret SECCOMP_RET_ALLOW
	//              1 insn:  ret_enosys: ret SECCOMP_RET_ERRNO|ENOSYS
	//              1 insn:  ret_eperm:  ret SECCOMP_RET_ERRNO|EPERM
	totalBeforeReturns := 0
	if !mut.DropAuditArchCheck {
		totalBeforeReturns += 3
	}
	totalBeforeReturns++ // ld [nr]
	if spec.hasX32 && !mut.DropX32Check {
		totalBeforeReturns++
	}
	totalBeforeReturns += len(denied)
	totalBeforeReturns++ // clone3
	idxCheckClone := -1
	if !mut.AllowCloneNewNS {
		totalBeforeReturns++ // jeq clone
		idxCheckClone = totalBeforeReturns
		totalBeforeReturns += 2 // ld [arg0_lo] + jset
	}

	idxAllow := totalBeforeReturns
	idxEnosys := idxAllow + 1
	idxEperm := idxEnosys + 1

	insns := make([]sockFilter, 0, idxEperm+1)
	emit := func(code uint16, jt, jf uint8, k uint32) {
		insns = append(insns, sockFilter{Code: code, JT: jt, JF: jf, K: k})
	}
	jumpTo := func(from, target int) (uint8, error) {
		// BPF jump offsets are relative to the instruction after `from`.
		d := target - (from + 1)
		if d < 0 || d > 255 {
			return 0, fmt.Errorf("bpf jump offset %d out of uint8 range (from=%d target=%d)", d, from, target)
		}
		return uint8(d), nil
	}

	if !mut.DropAuditArchCheck {
		emit(bpfLD|bpfW|bpfABS, 0, 0, seccompDataArchOffset)
		emit(bpfJMP|bpfJEQ|bpfK, 1, 0, spec.auditArch)
		emit(bpfRET|bpfK, 0, 0, seccompRetKillProcess)
	}

	emit(bpfLD|bpfW|bpfABS, 0, 0, seccompDataNrOffset)

	if spec.hasX32 && !mut.DropX32Check {
		jt, err := jumpTo(len(insns), idxEperm)
		if err != nil {
			return nil, err
		}
		emit(bpfJMP|bpfJGE|bpfK, jt, 0, x32SyscallBit)
	}

	for _, sc := range denied {
		jt, err := jumpTo(len(insns), idxEperm)
		if err != nil {
			return nil, err
		}
		emit(bpfJMP|bpfJEQ|bpfK, jt, 0, sc.nr)
	}

	clone3Target := idxEnosys
	if mut.Clone3ReturnEPERM {
		clone3Target = idxEperm
	}
	jtClone3, err := jumpTo(len(insns), clone3Target)
	if err != nil {
		return nil, err
	}
	emit(bpfJMP|bpfJEQ|bpfK, jtClone3, 0, spec.nrClone3)

	if !mut.AllowCloneNewNS {
		jtClone, err := jumpTo(len(insns), idxCheckClone)
		if err != nil {
			return nil, err
		}
		jfClone, err := jumpTo(len(insns), idxAllow)
		if err != nil {
			return nil, err
		}
		emit(bpfJMP|bpfJEQ|bpfK, jtClone, jfClone, spec.nrClone)

		emit(bpfLD|bpfW|bpfABS, 0, 0, seccompDataArg0Lo)
		jtMask, err := jumpTo(len(insns), idxEperm)
		if err != nil {
			return nil, err
		}
		jfMask, err := jumpTo(len(insns), idxAllow)
		if err != nil {
			return nil, err
		}
		emit(bpfJMP|bpfJSET|bpfK, jtMask, jfMask, cloneNewFlagsMask)
	}

	if len(insns) != idxAllow {
		return nil, fmt.Errorf("bpf layout invariant broken: pc=%d want idxAllow=%d", len(insns), idxAllow)
	}

	emit(bpfRET|bpfK, 0, 0, seccompRetAllow)
	emit(bpfRET|bpfK, 0, 0, seccompRetErrno|errnoENOSYS)
	emit(bpfRET|bpfK, 0, 0, seccompRetErrno|errnoEPERM)

	return insns, nil
}
