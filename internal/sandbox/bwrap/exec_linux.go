//go:build linux

package bwrap

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

const (
	prSetNoNewPrivs = 38
	linuxOPath      = 0o10000000 // Linux O_PATH (asm-generic/fcntl.h; identical on amd64 & arm64)

	// Linux asm-generic / x86_64 Landlock syscall numbers (identical on amd64 & arm64).
	sysLandlockCreateRuleset = 444
	sysLandlockAddRule       = 445
	sysLandlockRestrictSelf  = 446

	landlockCreateRulesetVersion = 1 << 0
	landlockRulePathBeneath      = 1

	llAccessFSExecute    uint64 = 1 << 0
	llAccessFSWriteFile  uint64 = 1 << 1
	llAccessFSReadFile   uint64 = 1 << 2
	llAccessFSReadDir    uint64 = 1 << 3
	llAccessFSRemoveDir  uint64 = 1 << 4
	llAccessFSRemoveFile uint64 = 1 << 5
	llAccessFSMakeChar   uint64 = 1 << 6
	llAccessFSMakeDir    uint64 = 1 << 7
	llAccessFSMakeReg    uint64 = 1 << 8
	llAccessFSMakeSock   uint64 = 1 << 9
	llAccessFSMakeFIFO   uint64 = 1 << 10
	llAccessFSMakeBlock  uint64 = 1 << 11
	llAccessFSMakeSym    uint64 = 1 << 12
	llAccessFSRefer      uint64 = 1 << 13 // ABI v2
	llAccessFSTruncate   uint64 = 1 << 14 // ABI v3

	llHandledAccessFS = llAccessFSExecute |
		llAccessFSWriteFile |
		llAccessFSReadFile |
		llAccessFSReadDir |
		llAccessFSRemoveDir |
		llAccessFSRemoveFile |
		llAccessFSMakeChar |
		llAccessFSMakeDir |
		llAccessFSMakeReg |
		llAccessFSMakeSock |
		llAccessFSMakeFIFO |
		llAccessFSMakeBlock |
		llAccessFSMakeSym |
		llAccessFSRefer |
		llAccessFSTruncate

	llFileMask   = llAccessFSExecute | llAccessFSWriteFile | llAccessFSReadFile | llAccessFSTruncate
	llRODirMask  = llAccessFSExecute | llAccessFSReadFile | llAccessFSReadDir
	llROFileMask = llAccessFSExecute | llAccessFSReadFile
)

// landlockRulesetAttr mirrors Linux UAPI struct landlock_ruleset_attr (ABI v4, 16 bytes).
type landlockRulesetAttr struct {
	HandledAccessFS  uint64
	HandledAccessNet uint64
}

func init() {
	// Pin the main goroutine to the initial TGID OS thread (m0) and cap runtime
	// parallelism/GC during init() ONLY when invoked as `yoke __jail-exec`:
	//   - keeps main()/TestMain() on the TGID thread even under `go test -race`
	//     where AllThreadsSyscall falls back to single-thread syscalls;
	//   - prevents Go GC from spawning 0.25*nproc background mark worker threads
	//     on high-core hosts (e.g. 48 threads on 192 vCPUs) under tight cgroup
	//     pids.max ceilings (such as P8 TasksMax=24), with zero env pollution.
	// For `yoke __jail-bridge`, cap GOMAXPROCS(1) to stay at ~4 OS threads while
	// keeping normal GC enabled for long-lived proxy traffic.
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case JailExecSubcommand:
			runtime.LockOSThread()
			runtime.GOMAXPROCS(1)
			debug.SetGCPercent(-1)
		case JailBridgeSubcommand:
			runtime.GOMAXPROCS(1)
		}
	}
}

func runJailExec(args []string) int {
	runtime.LockOSThread()

	if len(args) < 3 || args[2] != "--" {
		fmt.Fprintln(os.Stderr, "usage: yoke __jail-exec <cfg_fd> <sync_fd> -- [cmd args...]")
		return 126
	}
	cfgFD, err := strconv.Atoi(args[0])
	if err != nil || cfgFD < 3 {
		fmt.Fprintf(os.Stderr, "yoke __jail-exec: invalid cfg_fd %q (must be >= 3)\n", args[0])
		return 126
	}
	syncFD, err := strconv.Atoi(args[1])
	if err != nil || (syncFD >= 0 && (syncFD < 3 || syncFD == cfgFD)) {
		fmt.Fprintf(os.Stderr, "yoke __jail-exec: invalid sync_fd %q\n", args[1])
		return 126
	}
	cliTargetArgv := args[3:]

	// Mark wrapper-private descriptors CloseOnExec immediately so neither can
	// ever leak into the target process after execve.
	syscall.CloseOnExec(cfgFD)
	if syncFD >= 0 {
		syscall.CloseOnExec(syncFD)
	}

	cfgFile := os.NewFile(uintptr(cfgFD), "jail-exec-cfg")
	cfg, err := ParseExecConfig(cfgFile)
	_ = cfgFile.Close()
	if err != nil {
		fmt.Fprintf(os.Stderr, "yoke __jail-exec: parse config: %v\n", err)
		return 126
	}

	targetArgv := cliTargetArgv
	if len(targetArgv) == 0 {
		targetArgv = cfg.Argv
	}
	if len(targetArgv) == 0 || strings.TrimSpace(targetArgv[0]) == "" {
		fmt.Fprintln(os.Stderr, "yoke __jail-exec: missing target command")
		return 126
	}

	if cfg.MaxFileSizeBytes > 0 {
		lim := syscall.Rlimit{
			Cur: uint64(cfg.MaxFileSizeBytes),
			Max: uint64(cfg.MaxFileSizeBytes),
		}
		if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &lim); err != nil {
			fmt.Fprintf(os.Stderr, "yoke __jail-exec: setrlimit(RLIMIT_FSIZE=%d): %v\n", cfg.MaxFileSizeBytes, err)
			return 126
		}
	}

	if cfg.NoNewPrivs || cfg.EnableLandlock {
		if err := setNoNewPrivs(); err != nil {
			fmt.Fprintf(os.Stderr, "yoke __jail-exec: PR_SET_NO_NEW_PRIVS: %v\n", err)
			return 126
		}
	}

	if cfg.EnableLandlock {
		if err := applyLandlock(cfg.LandlockMinABI, cfg.LandlockRules); err != nil {
			fmt.Fprintf(os.Stderr, "yoke __jail-exec: landlock: %v\n", err)
			return 126
		}
	}

	var bridgeProc *os.Process
	if cfg.BrokerSocket != "" || cfg.InboundSocket != "" {
		proc, err := startJailBridge(cfg)
		if err != nil {
			fmt.Fprintf(os.Stderr, "yoke __jail-exec: bridge: %v\n", err)
			return 126
		}
		bridgeProc = proc
	}
	killBridge := func() {
		if bridgeProc != nil {
			_ = bridgeProc.Kill()
		}
	}

	if cfg.Chdir != "" {
		if err := os.Chdir(cfg.Chdir); err != nil {
			killBridge()
			fmt.Fprintf(os.Stderr, "yoke __jail-exec: chdir(%s): %v\n", cfg.Chdir, err)
			return 126
		}
	}

	if syncFD >= 0 {
		if err := writeByteEINTR(syncFD, 'R'); err != nil {
			killBridge()
			fmt.Fprintf(os.Stderr, "yoke __jail-exec: sync ready write: %v\n", err)
			return 125
		}
		ack, err := readByteEINTR(syncFD)
		if err != nil || ack != 'G' {
			killBridge()
			fmt.Fprintf(os.Stderr, "yoke __jail-exec: sync release read: err=%v ack=%q\n", err, ack)
			return 125
		}
		_ = syscall.Close(syncFD)
	}

	binPath := targetArgv[0]
	if !strings.Contains(binPath, "/") {
		resolved, err := exec.LookPath(binPath)
		if err != nil {
			killBridge()
			fmt.Fprintf(os.Stderr, "yoke __jail-exec: lookpath(%s): %v\n", binPath, err)
			return 127
		}
		binPath = resolved
	}

	if cfg.RestoreAffinity != "" {
		mask, err := hex.DecodeString(cfg.RestoreAffinity)
		if err != nil {
			killBridge()
			fmt.Fprintf(os.Stderr, "yoke __jail-exec: invalid restore_affinity hex: %v\n", err)
			return 126
		}
		if err := setThreadAffinity(mask); err != nil {
			killBridge()
			fmt.Fprintf(os.Stderr, "yoke __jail-exec: restore affinity: %v\n", err)
			return 126
		}
	}

	if err := syscall.Exec(binPath, targetArgv, os.Environ()); err != nil {
		killBridge()
		fmt.Fprintf(os.Stderr, "yoke __jail-exec: exec(%s): %v\n", binPath, err)
		return 127
	}
	return 127
}

func setNoNewPrivs() error {
	_, _, errno := syscall.AllThreadsSyscall6(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0, 0, 0, 0)
	if errno == syscall.ENOTSUP {
		// Under cgo / `go test -race`, AllThreadsSyscall6 returns ENOTSUP.
		// Fall back cleanly on the locked TGID thread.
		_, _, errno = syscall.Syscall6(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0, 0, 0, 0)
	}
	if errno != 0 {
		return errno
	}
	return nil
}

func applyLandlock(minABI int, rules []LandlockRule) error {
	if minABI <= 0 {
		minABI = DefaultLandlockMinABI
	}
	abi, _, errno := syscall.Syscall(sysLandlockCreateRuleset, 0, 0, landlockCreateRulesetVersion)
	if errno != 0 {
		return fmt.Errorf("query ABI: %w", errno)
	}
	if int(abi) < minABI {
		return fmt.Errorf("kernel landlock ABI %d below required minimum %d", int(abi), minABI)
	}

	attr := landlockRulesetAttr{
		HandledAccessFS:  llHandledAccessFS,
		HandledAccessNet: 0,
	}
	rsfd, _, errno := syscall.Syscall(
		sysLandlockCreateRuleset,
		uintptr(unsafe.Pointer(&attr)),
		unsafe.Sizeof(attr),
		0,
	)
	if errno != 0 {
		return fmt.Errorf("create_ruleset: %w", errno)
	}
	syscall.CloseOnExec(int(rsfd))

	for _, rule := range rules {
		fd, err := syscall.Open(rule.Path, linuxOPath|syscall.O_CLOEXEC, 0)
		if err != nil {
			if rule.Optional && errors.Is(err, syscall.ENOENT) {
				continue
			}
			_ = syscall.Close(int(rsfd))
			return fmt.Errorf("open(%s): %w", rule.Path, err)
		}

		var st syscall.Stat_t
		if err := syscall.Fstat(fd, &st); err != nil {
			_ = syscall.Close(fd)
			_ = syscall.Close(int(rsfd))
			return fmt.Errorf("fstat(%s): %w", rule.Path, err)
		}

		var access uint64
		if (st.Mode & syscall.S_IFMT) == syscall.S_IFDIR {
			if rule.Writable {
				access = llHandledAccessFS
			} else {
				access = llRODirMask & llHandledAccessFS
			}
		} else {
			if rule.Writable {
				access = llFileMask & llHandledAccessFS
			} else {
				access = llROFileMask & llHandledAccessFS
			}
		}

		// Packed 12-byte struct landlock_path_beneath_attr:
		//   uint64 allowed_access (bytes 0..7)
		//   int32  parent_fd      (bytes 8..11)
		// NEVER use an unpacked Go struct that pads to 16 bytes.
		var pb [12]byte
		binary.NativeEndian.PutUint64(pb[0:8], access)
		binary.NativeEndian.PutUint32(pb[8:12], uint32(fd))

		_, _, addErrno := syscall.Syscall6(
			sysLandlockAddRule,
			rsfd,
			landlockRulePathBeneath,
			uintptr(unsafe.Pointer(&pb[0])),
			0, 0, 0,
		)
		_ = syscall.Close(fd)
		if addErrno != 0 {
			_ = syscall.Close(int(rsfd))
			return fmt.Errorf("add_rule(%s): %w", rule.Path, addErrno)
		}
	}

	_, _, resErrno := syscall.AllThreadsSyscall(sysLandlockRestrictSelf, rsfd, 0, 0)
	if resErrno == syscall.ENOTSUP {
		_, _, resErrno = syscall.Syscall(sysLandlockRestrictSelf, rsfd, 0, 0)
	}
	_ = syscall.Close(int(rsfd))
	if resErrno != 0 {
		return fmt.Errorf("restrict_self: %w", resErrno)
	}
	return nil
}

func writeByteEINTR(fd int, b byte) error {
	buf := [1]byte{b}
	for {
		n, err := syscall.Write(fd, buf[:])
		if err != nil {
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			return err
		}
		if n == 1 {
			return nil
		}
		return fmt.Errorf("short write (%d bytes)", n)
	}
}

func readByteEINTR(fd int) (byte, error) {
	var buf [1]byte
	for {
		n, err := syscall.Read(fd, buf[:])
		if err != nil {
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			return 0, err
		}
		if n == 1 {
			return buf[0], nil
		}
		return 0, fmt.Errorf("unexpected EOF (%d bytes)", n)
	}
}
