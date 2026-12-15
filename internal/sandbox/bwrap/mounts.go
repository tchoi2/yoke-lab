package bwrap

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"github.com/tchoi2/yoke/internal/sandbox"
	"github.com/tchoi2/yoke/internal/sandbox/broker"
)

const (
	// InJailRunDir is the internal runtime directory inside the jail mount view.
	InJailRunDir = "/run/yoke"

	// InJailExecPath is the read-only mount target for the yoke binary inside
	// the jail mount view when executing `yoke __jail-exec`.
	InJailExecPath = "/run/yoke/jail-exec"

	// InJailIngestSocket is the bind-mount target for the dedicated Zone 1 C9
	// ingest-only Unix domain socket inside the jail mount view.
	InJailIngestSocket = sandbox.InJailIngestSocket

	// DefaultSyncFD is the default inherited FD number for the pre-exec sync
	// socketpair inside the jail (cmd.ExtraFiles[0]).
	DefaultSyncFD = 3

	// DefaultCfgFD is the default inherited FD number for the sealed ExecConfig
	// memfd inside the jail (cmd.ExtraFiles[1]).
	DefaultCfgFD = 4

	// DefaultSeccompFD is the default inherited FD number for the sealed cBPF
	// seccomp filter memfd passed to `bwrap --seccomp` (cmd.ExtraFiles[2]).
	DefaultSeccompFD = 5

	// DefaultHostsFD is the default inherited FD number for the sealed synthetic
	// `/etc/hosts` memfd passed to `bwrap --ro-bind-data` (cmd.ExtraFiles[3]).
	DefaultHostsFD = 6
)

// minimalEtcPaths lists safe, non-secret /etc files and directories needed by
// standard toolchains (dynamic linker, TLS CA roots, DNS/NSS, locales, terminfo).
var minimalEtcPaths = []string{
	"/etc/ld.so.cache",
	"/etc/ld.so.conf",
	"/etc/ld.so.conf.d",
	"/etc/passwd",
	"/etc/group",
	"/etc/nsswitch.conf",
	"/etc/hosts",
	"/etc/resolv.conf",
	"/etc/protocols",
	"/etc/services",
	"/etc/gai.conf",
	"/etc/ssl",
	"/etc/ca-certificates",
	"/etc/ca-certificates.conf",
	"/etc/alternatives",
	"/etc/localtime",
	"/etc/timezone",
	"/etc/terminfo",
}

// BuildOptions configures BuildPlan's bubblewrap argument and ExecConfig generation.
type BuildOptions struct {
	// ExecPath is the host path to the yoke binary (or test binary) mounted
	// read-only inside the jail at InJailExecPath to execute `__jail-exec`.
	ExecPath string

	// BwrapVersion is the detected bubblewrap version used to gate versioned
	// flags such as `--size` (>= 0.7.0).
	BwrapVersion BwrapVersion

	// SyncFD is the inherited FD for the pre-exec sync socket (default 3).
	SyncFD int

	// CfgFD is the inherited FD for the sealed ExecConfig memfd (default 4).
	CfgFD int

	// SeccompFD is the inherited FD for the sealed cBPF filter memfd (default 5).
	SeccompFD int

	// HostsFD is the inherited FD for the sealed synthetic /etc/hosts memfd (default 6).
	HostsFD int

	// DisableSync passes -1 as sync_fd so __jail-exec skips the sync barrier.
	DisableSync bool

	// LandlockMinABI overrides DefaultLandlockMinABI (4) when > 0.
	LandlockMinABI int

	// TargetArch optionally overrides runtime.GOARCH for seccomp filter selection.
	TargetArch string

	// ForbiddenSockets lists additional host Unix socket paths (such as the
	// active daemon's control-plane socket) that must never be bind-mounted
	// inside the jail as IngestSocket, checked by both canonical path and inode.
	ForbiddenSockets []string
}

// LaunchPlan holds the deterministic bubblewrap argument vector, serialized
// in-jail wrapper configuration, Landlock digest, and compiled cBPF seccomp
// filter produced by BuildPlan.
type LaunchPlan struct {
	BwrapArgs           []string
	BwrapOptionArgs     []string // options-only slice for `bwrap --args <fd>` (NUL-separated sealed memfd)
	InJailExec          string   // wrapper path inside the jail mount view
	ExecConfig          ExecConfig
	ExecConfigBytes     []byte
	SyntheticHostsBytes []byte // optional synthetic /etc/hosts mounted via --ro-bind-data
	LandlockEnabled     bool
	LandlockHash        string
	SeccompEnabled      bool
	SeccompBPF          []byte
	SeccompFilterSHA256 string
	SyncFD              int
	CfgFD               int
	SeccompFD           int
	HostsFD             int
}

// wrapperMutation injects single weakenings into ExecConfig for in-package TCB
// mutation testing. Never exposed outside package bwrap.
type wrapperMutation struct {
	SkipRLimitFSize bool
	SkipLandlock    bool
	SkipNoNewPrivs  bool
}

// bindMountSpec describes an explicit src->dst bind mount for internal tests
// and fault-injection controls.
type bindMountSpec struct {
	Src           string
	Dst           string
	AllowLandlock bool
}

// mountMutation injects single weakenings into bubblewrap mount/namespace/env
// flags for in-package TCB mutation testing and conformance controls. Never
// exposed outside package bwrap.
type mountMutation struct {
	HostRootROBind       bool
	HostRootRWBind       bool
	OmitROPaths          bool
	OmitDeniedPaths      bool
	ShareHostTmp         bool
	OmitUnshareUser      bool
	OmitUnshareNet       bool
	OmitUnsharePIDIPCUTS bool
	OmitUnshareCgroup    bool
	OmitDieWithParent    bool
	OmitCapDropAll       bool
	OmitClearEnv         bool
	ExtraBindRW          []bindMountSpec
	ExtraEnv             map[string]string
}

// planMutation groups all in-package TCB mutation levers.
type planMutation struct {
	Seccomp        seccompMutation
	DisableSeccomp bool
	Mount          mountMutation
	Wrapper        wrapperMutation
}

type toolchainMount struct {
	Src   string
	Dst   string
	IsDir bool
}

// BuildPlan builds a strict-allowlist bubblewrap LaunchPlan from spec and argv.
// It strictly accepts ONLY sandbox.LaunchSpec (never sandbox.VerifySpec) so
// ungranted host paths remain invisible by construction rather than deny-list.
func BuildPlan(spec sandbox.LaunchSpec, argv []string, opts BuildOptions) (LaunchPlan, error) {
	return buildPlan(spec, argv, opts, planMutation{})
}

func buildPlan(spec sandbox.LaunchSpec, argv []string, opts BuildOptions, mut planMutation) (LaunchPlan, error) {
	if len(argv) == 0 || strings.TrimSpace(argv[0]) == "" {
		return LaunchPlan{}, fmt.Errorf("bwrap launch plan requires non-empty argv")
	}
	execPath := strings.TrimSpace(opts.ExecPath)
	if execPath == "" {
		return LaunchPlan{}, fmt.Errorf("bwrap launch plan requires non-empty ExecPath")
	}
	if abs, err := filepath.Abs(execPath); err == nil {
		execPath = filepath.Clean(abs)
	}

	syncFD := opts.SyncFD
	if opts.DisableSync {
		syncFD = -1
	} else if syncFD <= 0 {
		syncFD = DefaultSyncFD
	}
	cfgFD := opts.CfgFD
	if cfgFD <= 0 {
		cfgFD = DefaultCfgFD
	}
	seccompFD := opts.SeccompFD
	if seccompFD <= 0 {
		seccompFD = DefaultSeccompFD
	}
	minABI := opts.LandlockMinABI
	if minABI <= 0 {
		minABI = DefaultLandlockMinABI
	}
	arch := strings.TrimSpace(opts.TargetArch)
	if arch == "" {
		arch = runtime.GOARCH
	}

	workDir := cleanAbsPath(spec.WorkDir)
	homeDir := cleanAbsPath(spec.HomeDir)

	brokerSock := cleanAbsPath(spec.Network.BrokerSocket)
	hasBroker := brokerSock != ""

	var (
		ingestSock string
		hasIngest  bool
	)
	if strings.TrimSpace(spec.Network.IngestSocket) != "" {
		validated, verr := validateIngestSocketPath(spec.Network.IngestSocket, brokerSock, opts.ForbiddenSockets)
		if verr != nil {
			return LaunchPlan{}, verr
		}
		ingestSock = validated
		hasIngest = true
	}

	inboundDir := cleanAbsPath(spec.Network.InboundSocketDir)
	inboundTargetPort := spec.Network.InboundTargetPort
	if inboundTargetPort < 0 || inboundTargetPort > 65535 {
		return LaunchPlan{}, fmt.Errorf("invalid network inbound_target_port %d: %w", inboundTargetPort, sandbox.ErrInvalidSpec)
	}
	if inboundDir != "" && inboundTargetPort == 0 {
		return LaunchPlan{}, fmt.Errorf("network inbound_socket_dir requires inbound_target_port > 0: %w", sandbox.ErrInvalidSpec)
	}
	if inboundDir == "" && inboundTargetPort > 0 {
		return LaunchPlan{}, fmt.Errorf("network inbound_target_port requires non-empty inbound_socket_dir: %w", sandbox.ErrInvalidSpec)
	}
	hasInbound := inboundDir != "" && inboundTargetPort > 0

	var (
		brokerHost          string
		brokerPort          int
		inJailInboundSocket string
		syntheticHostsBytes []byte
		hostsFD             int
	)
	if rawURL := strings.TrimSpace(spec.Network.BrokerURL); rawURL != "" {
		u, uerr := url.Parse(rawURL)
		if uerr != nil || u.Scheme == "" {
			return LaunchPlan{}, fmt.Errorf("invalid network broker_url %q: %w", rawURL, sandbox.ErrInvalidSpec)
		}
		switch strings.ToLower(u.Scheme) {
		case "http", "https":
			if err := broker.ValidateVirtualHost(u.Hostname()); err != nil {
				return LaunchPlan{}, fmt.Errorf("invalid network broker_url %q (must use non-loopback virtual hostname): %w: %w", rawURL, err, sandbox.ErrInvalidSpec)
			}
		case "unix":
			if strings.TrimSpace(u.Path) == "" {
				return LaunchPlan{}, fmt.Errorf("invalid network broker_url %q: missing unix socket path: %w", rawURL, sandbox.ErrInvalidSpec)
			}
		default:
			return LaunchPlan{}, fmt.Errorf("unsupported network broker_url scheme %q: %w", u.Scheme, sandbox.ErrInvalidSpec)
		}
	}
	if hasBroker {
		brokerHost = spec.Network.BrokerHost
		if brokerHost == "" {
			brokerHost = broker.DefaultVirtualHost
		}
		if err := broker.ValidateVirtualHost(brokerHost); err != nil {
			return LaunchPlan{}, fmt.Errorf("invalid network broker_host %q (must be non-loopback virtual hostname): %w: %w", brokerHost, err, sandbox.ErrInvalidSpec)
		}
		brokerHost = broker.NormalizeHost(brokerHost)

		brokerPort = spec.Network.BrokerPort
		if brokerPort == 0 {
			brokerPort = broker.DefaultBridgePort
		}
		if brokerPort < 1 || brokerPort > 65535 {
			return LaunchPlan{}, fmt.Errorf("invalid network broker_port %d: %w", brokerPort, sandbox.ErrInvalidSpec)
		}
	}
	if hasInbound {
		inboundName := spec.Network.InboundSocketName
		if inboundName == "" {
			inboundName = broker.DefaultInboundSocketName
		}
		if err := validateSocketName(inboundName); err != nil {
			return LaunchPlan{}, fmt.Errorf("invalid network inbound_socket_name %q: %w: %w", inboundName, err, sandbox.ErrInvalidSpec)
		}
		inJailInboundSocket = path.Join(broker.InJailInboundDir, inboundName)
	}
	if hasBroker && hasInbound && brokerPort == inboundTargetPort {
		return LaunchPlan{}, fmt.Errorf("network broker_port (%d) collides with inbound_target_port (%d): %w", brokerPort, inboundTargetPort, sandbox.ErrInvalidSpec)
	}
	if mut.Mount.OmitUnshareNet && (hasBroker || hasInbound) {
		return LaunchPlan{}, fmt.Errorf("jail bridge requires --unshare-net isolation: %w", sandbox.ErrInvalidSpec)
	}
	if hasBroker || len(spec.Network.VirtualHosts) > 0 {
		hosts := []string{"localhost"}
		seenHost := map[string]bool{"localhost": true}
		if hasBroker && !seenHost[brokerHost] {
			seenHost[brokerHost] = true
			hosts = append(hosts, brokerHost)
		}
		for _, rawVH := range spec.Network.VirtualHosts {
			if err := broker.ValidateVirtualHost(rawVH); err != nil {
				return LaunchPlan{}, fmt.Errorf("invalid network virtual_host %q: %w: %w", rawVH, err, sandbox.ErrInvalidSpec)
			}
			vh := broker.NormalizeHost(rawVH)
			if !seenHost[vh] {
				seenHost[vh] = true
				hosts = append(hosts, vh)
			}
		}
		syntheticHostsBytes = []byte("127.0.0.1 " + strings.Join(hosts, " ") + "\n::1 localhost\n")
		hostsFD = opts.HostsFD
		if hostsFD <= 0 {
			if !mut.DisableSeccomp {
				hostsFD = seccompFD + 1
			} else {
				hostsFD = cfgFD + 1
			}
		}
	}

	var (
		seccompBytes []byte
		seccompHash  string
		err          error
	)
	if !mut.DisableSeccomp {
		if mut.Seccomp.isZero() {
			seccompBytes, seccompHash, err = SeccompBPFForArch(arch)
		} else {
			seccompBytes, seccompHash, err = compileSeccompBPF(arch, mut.Seccomp)
		}
		if err != nil {
			return LaunchPlan{}, fmt.Errorf("build seccomp filter: %w", err)
		}
	}

	if !mut.Mount.OmitClearEnv {
		forbiddenEnv := make(map[string]bool, len(forbiddenControlPlaneEnvKeys))
		for _, k := range forbiddenControlPlaneEnvKeys {
			forbiddenEnv[strings.ToUpper(k)] = true
		}
		for k := range spec.Env {
			if forbiddenEnv[strings.ToUpper(strings.TrimSpace(k))] {
				return LaunchPlan{}, fmt.Errorf("control-plane env %q must not be passed into OS jail (D8.9): %w", k, sandbox.ErrInvalidSpec)
			}
		}
	}

	extraMounts, extraBinDirs := collectExtraToolchainMounts(argv, spec, workDir, homeDir)
	targetEnv := buildTargetEnv(spec, extraBinDirs, homeDir)
	for k, v := range mut.Mount.ExtraEnv {
		targetEnv[k] = v
	}

	var bargs []string
	// Namespace isolation & privilege hardening.
	if !mut.Mount.OmitUnshareUser {
		bargs = append(bargs, "--unshare-user")
	}
	if !mut.Mount.OmitUnsharePIDIPCUTS {
		bargs = append(bargs, "--unshare-pid", "--unshare-ipc", "--unshare-uts")
	}
	if !mut.Mount.OmitUnshareNet {
		bargs = append(bargs, "--unshare-net")
	}
	if !mut.Mount.OmitUnshareCgroup {
		bargs = append(bargs, "--unshare-cgroup")
	}
	if !mut.Mount.OmitDieWithParent {
		bargs = append(bargs, "--die-with-parent")
	}
	bargs = append(bargs, "--new-session")

	if mut.Mount.OmitCapDropAll {
		bargs = append(bargs, "--cap-add", "ALL")
	} else {
		bargs = append(bargs, "--cap-drop", "ALL")
	}

	var llRules []LandlockRule
	seenLL := make(map[string]bool)
	addLLRule := func(path string, writable, optional bool) {
		p := filepath.Clean(strings.TrimSpace(path))
		if p == "" {
			return
		}
		key := fmt.Sprintf("%t:%t:%s", writable, optional, p)
		if seenLL[key] {
			return
		}
		seenLL[key] = true
		llRules = append(llRules, LandlockRule{Path: p, Writable: writable, Optional: optional})
	}

	appendTmpMount := func() {
		if mut.Mount.ShareHostTmp {
			bargs = append(bargs, "--bind", "/tmp", "/tmp")
			return
		}
		if (spec.PrivateTmp || spec.Limits.TmpfsSizeBytes > 0) &&
			opts.BwrapVersion.SupportsTmpfsSize() &&
			spec.Limits.TmpfsSizeBytes > 0 {
			bargs = append(bargs, "--size", strconv.FormatInt(spec.Limits.TmpfsSizeBytes, 10))
		}
		bargs = append(bargs, "--tmpfs", "/tmp")
	}

	appendP2Overlays := func() {
		if !mut.Mount.OmitROPaths {
			for _, raw := range spec.ROPaths {
				ro := cleanAbsPath(raw)
				if ro == "" {
					continue
				}
				if _, statErr := os.Stat(ro); statErr == nil {
					bargs = append(bargs, "--ro-bind", ro, ro)
					addLLRule(ro, false, false)
				}
			}
		}
		if !mut.Mount.OmitDeniedPaths {
			for _, raw := range spec.DeniedPaths {
				den := cleanAbsPath(raw)
				if den == "" {
					continue
				}
				info, statErr := os.Stat(den)
				if statErr != nil {
					continue
				}
				if info.IsDir() {
					bargs = append(bargs, "--tmpfs", den, "--remount-ro", den)
				} else {
					bargs = append(bargs, "--ro-bind", "/dev/null", den)
				}
			}
		}
	}

	inJailExec := InJailExecPath
	switch {
	case mut.Mount.HostRootRWBind:
		inJailExec = execPath
		bargs = append(bargs, "--bind", "/", "/", "--dev-bind", "/dev", "/dev")
		if !mut.Mount.OmitUnsharePIDIPCUTS {
			bargs = append(bargs, "--proc", "/proc")
		} else {
			bargs = append(bargs, "--bind", "/proc", "/proc")
		}

	case mut.Mount.HostRootROBind:
		bargs = append(bargs, "--ro-bind", "/", "/", "--dev-bind", "/dev", "/dev")
		if !mut.Mount.OmitUnsharePIDIPCUTS {
			bargs = append(bargs, "--proc", "/proc")
		} else {
			bargs = append(bargs, "--bind", "/proc", "/proc")
		}
		appendTmpMount()
		if workDir != "" {
			bargs = append(bargs, "--bind", workDir, workDir)
		}
		if homeDir != "" && homeDir != workDir {
			bargs = append(bargs, "--bind", homeDir, homeDir)
		}
		if mut.Mount.ShareHostTmp {
			inJailExec = execPath
		} else {
			// Host /run is read-only under `--ro-bind / /`; stage wrapper on private /tmp.
			inJailExec = "/tmp/.yoke-jail-exec"
			bargs = append(bargs, "--ro-bind", execPath, inJailExec)
		}
		for _, extraRW := range mut.Mount.ExtraBindRW {
			src := cleanAbsPath(extraRW.Src)
			dst := cleanAbsPath(extraRW.Dst)
			if dst == "" {
				dst = src
			}
			if src != "" && dst != "" {
				bargs = append(bargs, "--bind", src, dst)
			}
		}
		appendP2Overlays()

		addLLRule("/usr", false, false)
		addLLRule("/etc", false, true)
		addLLRule("/proc", false, false)
		addLLRule("/dev", true, false)
		addLLRule("/tmp", true, false)
		addLLRule(inJailExec, false, false)
		if workDir != "" {
			addLLRule(workDir, true, false)
		}
		if homeDir != "" && homeDir != workDir {
			addLLRule(homeDir, true, false)
		}
		for _, m := range extraMounts {
			addLLRule(m.Dst, false, false)
		}

	default:
		// Strict allowlist mount view: empty root tmpfs + explicit grants only.
		bargs = append(bargs, "--tmpfs", "/", "--ro-bind", "/usr", "/usr")
		addLLRule("/usr", false, false)

		for _, dir := range []string{"/bin", "/sbin", "/lib", "/lib64"} {
			fi, lerr := os.Lstat(dir)
			if lerr != nil {
				continue
			}
			if fi.Mode()&os.ModeSymlink != 0 {
				target, rerr := os.Readlink(dir)
				if rerr == nil && target != "" {
					bargs = append(bargs, "--symlink", target, dir)
					if target != "usr" && !strings.HasPrefix(target, "usr/") && !strings.HasPrefix(target, "/usr/") {
						addLLRule(dir, false, true)
					}
				}
			} else if fi.IsDir() {
				bargs = append(bargs, "--ro-bind", dir, dir)
				addLLRule(dir, false, false)
			}
		}

		etcBound := 0
		for _, ep := range minimalEtcPaths {
			if ep == "/etc/hosts" && len(syntheticHostsBytes) > 0 {
				continue
			}
			if _, serr := os.Stat(ep); serr == nil {
				bargs = append(bargs, "--ro-bind", ep, ep)
				etcBound++
			}
		}
		if len(syntheticHostsBytes) > 0 {
			bargs = append(bargs, "--perms", "0444", "--ro-bind-data", strconv.Itoa(hostsFD), "/etc/hosts")
			etcBound++
		}
		if etcBound > 0 {
			addLLRule("/etc", false, false)
		}

		bargs = append(bargs, "--dev", "/dev")
		addLLRule("/dev", true, false)

		if !mut.Mount.OmitUnsharePIDIPCUTS {
			bargs = append(bargs, "--proc", "/proc")
		} else {
			bargs = append(bargs, "--bind", "/proc", "/proc")
		}
		addLLRule("/proc", false, false)

		// Mount /tmp BEFORE WorkDir/HomeDir so workspaces located under host /tmp
		// (e.g. t.TempDir()) bind cleanly on top of the fresh private /tmp tmpfs.
		appendTmpMount()
		addLLRule("/tmp", true, false)

		if workDir != "" {
			bargs = append(bargs, "--bind", workDir, workDir)
			addLLRule(workDir, true, false)
		}
		if homeDir != "" && homeDir != workDir {
			bargs = append(bargs, "--bind", homeDir, homeDir)
			addLLRule(homeDir, true, false)
		}

		for _, m := range extraMounts {
			bargs = append(bargs, "--ro-bind", m.Src, m.Dst)
			addLLRule(m.Dst, false, false)
		}

		bargs = append(bargs, "--ro-bind", execPath, inJailExec)
		addLLRule(inJailExec, false, false)

		if hasBroker {
			bargs = append(bargs, "--ro-bind", brokerSock, broker.InJailBrokerSocket)
			addLLRule(broker.InJailBrokerSocket, true, false)
		}
		if hasInbound {
			bargs = append(bargs, "--bind", inboundDir, broker.InJailInboundDir)
			addLLRule(broker.InJailInboundDir, true, false)
		}
		if hasIngest {
			bargs = append(bargs, "--ro-bind", ingestSock, InJailIngestSocket)
			addLLRule(InJailIngestSocket, true, false)
		}

		// Extra RW bind mounts omit Landlock LL_RW by default so tests can
		// validate Landlock defense-in-depth independently of mount view,
		// unless explicitly granted via AllowLandlock (e.g. P9 control).
		for _, extraRW := range mut.Mount.ExtraBindRW {
			src := cleanAbsPath(extraRW.Src)
			dst := cleanAbsPath(extraRW.Dst)
			if dst == "" {
				dst = src
			}
			if src != "" && dst != "" {
				bargs = append(bargs, "--bind", src, dst)
				if extraRW.AllowLandlock {
					addLLRule(dst, true, false)
				}
			}
		}

		// P2 overlays MUST follow WorkDir so nested ROPaths/DeniedPaths mask cleanly.
		appendP2Overlays()
	}

	// Sanitized environment (P7): NEVER inject extra keys (such as GOMAXPROCS/GOGC)
	// when spec.Env is explicitly provided, as /proc/<pid>/environ read-back verifies
	// zero non-allowlisted keys.
	if !mut.Mount.OmitClearEnv {
		bargs = append(bargs, "--clearenv")
	}
	envKeys := make([]string, 0, len(targetEnv))
	for k, v := range targetEnv {
		if k == "" || strings.ContainsAny(k, "=\x00") {
			return LaunchPlan{}, fmt.Errorf("invalid env key %q", k)
		}
		if strings.ContainsRune(v, 0) {
			return LaunchPlan{}, fmt.Errorf("env value for %q contains NUL byte", k)
		}
		envKeys = append(envKeys, k)
	}
	sort.Strings(envKeys)
	for _, k := range envKeys {
		bargs = append(bargs, "--setenv", k, targetEnv[k])
	}

	if !mut.DisableSeccomp {
		bargs = append(bargs, "--seccomp", strconv.Itoa(seccompFD))
	}

	bwrapOptionArgs := append([]string(nil), bargs...)

	bargs = append(bargs, "--", inJailExec, JailExecSubcommand, strconv.Itoa(cfgFD), strconv.Itoa(syncFD), "--")
	bargs = append(bargs, argv...)

	fsize := spec.Limits.MaxFileSizeBytes
	if mut.Wrapper.SkipRLimitFSize {
		fsize = 0
	}
	enableLandlock := !mut.Wrapper.SkipLandlock
	execCfg := ExecConfig{
		MaxFileSizeBytes: fsize,
		EnableLandlock:   enableLandlock,
		LandlockMinABI:   minABI,
		NoNewPrivs:       !mut.Wrapper.SkipNoNewPrivs,
		Chdir:            workDir,
		RestoreAffinity:  currentAffinityHex(),
		Argv:             append([]string(nil), argv...),
	}
	if hasBroker {
		execCfg.BrokerSocket = broker.InJailBrokerSocket
		execCfg.BrokerPort = brokerPort
	}
	if hasInbound {
		execCfg.InboundSocket = inJailInboundSocket
		execCfg.InboundTargetPort = inboundTargetPort
	}
	if enableLandlock {
		execCfg.LandlockRules = llRules
	}

	cfgBytes, err := execCfg.Encode()
	if err != nil {
		return LaunchPlan{}, fmt.Errorf("encode exec config: %w", err)
	}
	llDigest := sha256.Sum256(cfgBytes)

	return LaunchPlan{
		BwrapArgs:           bargs,
		BwrapOptionArgs:     bwrapOptionArgs,
		InJailExec:          inJailExec,
		ExecConfig:          execCfg,
		ExecConfigBytes:     cfgBytes,
		SyntheticHostsBytes: syntheticHostsBytes,
		LandlockEnabled:     enableLandlock,
		LandlockHash:        hex.EncodeToString(llDigest[:]),
		SeccompEnabled:      !mut.DisableSeccomp,
		SeccompBPF:          seccompBytes,
		SeccompFilterSHA256: seccompHash,
		SyncFD:              syncFD,
		CfgFD:               cfgFD,
		SeccompFD:           seccompFD,
		HostsFD:             hostsFD,
	}, nil
}

var forbiddenControlPlaneEnvKeys = []string{
	"YOKE_SOCKET",
	"YOKE_INGEST_SOCKET",
	"YOKE_AUTH_TOKEN",
	"YOKE_TOKEN",
	"YOKE_CONFIG",
	"YOKE_HOME",
	"YOKE_DATA_DIR",
	"YOKE_SERVER",
}

func validateIngestSocketPath(raw, brokerSock string, extraForbidden []string) (string, error) {
	if strings.ContainsAny(raw, "\x00\r\n") {
		return "", fmt.Errorf("ingest_socket %q contains forbidden control characters: %w", raw, sandbox.ErrInvalidSpec)
	}
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("ingest_socket must not be empty: %w", sandbox.ErrInvalidSpec)
	}
	if !filepath.IsAbs(s) {
		return "", fmt.Errorf("ingest_socket %q must be an absolute path: %w", raw, sandbox.ErrInvalidSpec)
	}
	for _, seg := range strings.Split(filepath.ToSlash(s), "/") {
		if seg == ".." {
			return "", fmt.Errorf("ingest_socket %q must not contain path traversal: %w", raw, sandbox.ErrInvalidSpec)
		}
	}

	cleaned := filepath.Clean(s)
	if cleaned == "/" || strings.EqualFold(filepath.Base(cleaned), "api.sock") {
		return "", fmt.Errorf("ingest_socket %q must not reference control-plane api.sock: %w", raw, sandbox.ErrInvalidSpec)
	}

	parentDir := filepath.Dir(cleaned)
	realParent, rerr := filepath.EvalSymlinks(parentDir)
	if rerr != nil {
		return "", fmt.Errorf("ingest_socket %q parent resolve failed: %v: %w", cleaned, rerr, sandbox.ErrInvalidSpec)
	}
	if filepath.Clean(realParent) != parentDir {
		return "", fmt.Errorf("ingest_socket %q must not traverse symlinked ancestor directory %q: %w", raw, parentDir, sandbox.ErrInvalidSpec)
	}

	fi, err := os.Lstat(cleaned)
	if err != nil {
		return "", fmt.Errorf("ingest_socket %q stat failed: %v: %w", cleaned, err, sandbox.ErrInvalidSpec)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("ingest_socket %q must not be a symlink: %w", cleaned, sandbox.ErrInvalidSpec)
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return "", fmt.Errorf("ingest_socket %q must be a Unix domain socket: %w", cleaned, sandbox.ErrInvalidSpec)
	}
	if err := checkSingleLinkSocket(fi); err != nil {
		return "", fmt.Errorf("ingest_socket %q rejected (%v): %w", raw, err, sandbox.ErrInvalidSpec)
	}

	// Build exhaustive set of forbidden control-plane and broker socket paths to compare
	// by BOTH canonical path and inode identity (os.SameFile).
	var forbiddenPaths []string
	addForbidden := func(label, p string) {
		c := cleanAbsPath(p)
		if c != "" {
			forbiddenPaths = append(forbiddenPaths, label+"\x00"+c)
		}
	}
	addForbidden("broker_socket", brokerSock)
	addForbidden("YOKE_SOCKET", os.Getenv("YOKE_SOCKET"))
	for _, fp := range extraForbidden {
		addForbidden("control_plane_socket", fp)
	}
	if xdgRun := strings.TrimSpace(os.Getenv("XDG_RUNTIME_DIR")); xdgRun != "" {
		addForbidden("default_api_sock", filepath.Join(xdgRun, "yoke", "api.sock"))
	}
	addForbidden("default_tmp_api_sock", filepath.Join(os.TempDir(), fmt.Sprintf("yoke-%d", os.Getuid()), "api.sock"))
	if yokeHome := strings.TrimSpace(os.Getenv("YOKE_HOME")); yokeHome != "" {
		addForbidden("yoke_home_api_sock", filepath.Join(yokeHome, "api.sock"))
	}
	if yokeData := strings.TrimSpace(os.Getenv("YOKE_DATA_DIR")); yokeData != "" {
		addForbidden("yoke_data_api_sock", filepath.Join(yokeData, "api.sock"))
	}

	for _, entry := range forbiddenPaths {
		label, cand, _ := strings.Cut(entry, "\x00")
		candResolved := cand
		if rp, err := filepath.EvalSymlinks(cand); err == nil && rp != "" {
			candResolved = filepath.Clean(rp)
		} else if rd, err := filepath.EvalSymlinks(filepath.Dir(cand)); err == nil && rd != "" {
			candResolved = filepath.Join(filepath.Clean(rd), filepath.Base(cand))
		}
		if cleaned == cand || cleaned == candResolved {
			return "", fmt.Errorf("ingest_socket %q collides with %s: %w", raw, label, sandbox.ErrInvalidSpec)
		}
		if otherFI, serr := os.Stat(cand); serr == nil && os.SameFile(fi, otherFI) {
			return "", fmt.Errorf("ingest_socket %q shares inode with %s: %w", raw, label, sandbox.ErrInvalidSpec)
		}
		if otherFI, serr := os.Lstat(cand); serr == nil && os.SameFile(fi, otherFI) {
			return "", fmt.Errorf("ingest_socket %q shares inode with %s: %w", raw, label, sandbox.ErrInvalidSpec)
		}
	}
	return cleaned, nil
}

func validateSocketName(name string) error {
	if name == "" || name == "." || name == ".." {
		return fmt.Errorf("socket filename must be a non-empty basename")
	}
	for _, r := range name {
		if r <= 0x20 || r == 0x7f || r == '/' || r == '\\' {
			return fmt.Errorf("socket filename contains forbidden character %q", r)
		}
	}
	return nil
}

func cleanAbsPath(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if abs, err := filepath.Abs(s); err == nil {
		return filepath.Clean(abs)
	}
	return filepath.Clean(s)
}

func pathWithin(p, dir string) bool {
	if dir == "" {
		return false
	}
	if p == dir {
		return true
	}
	return strings.HasPrefix(p, dir+string(filepath.Separator))
}

func isCoveredByBaseRO(p string) bool {
	for _, base := range []string{"/usr", "/bin", "/sbin", "/lib", "/lib64"} {
		if pathWithin(p, base) {
			return true
		}
	}
	return false
}

// collectExtraToolchainMounts resolves explicitly granted spec.ToolchainRO
// paths plus specific executable files outside /usr (argv[0], plus standard
// harness/probe binaries node and tmux when installed outside /usr) WITHOUT
// ever binding host $HOME or root.
func collectExtraToolchainMounts(argv []string, spec sandbox.LaunchSpec, workDir, homeDir string) ([]toolchainMount, []string) {
	hostHome, _ := os.UserHomeDir()
	hostHome = cleanAbsPath(hostHome)

	seenMount := make(map[string]bool)
	seenDir := make(map[string]bool)
	var mounts []toolchainMount
	var extraBinDirs []string

	addPath := func(raw string, allowDirs bool) {
		p := cleanAbsPath(raw)
		if p == "" || p == "/" || isCoveredByBaseRO(p) {
			return
		}
		if hostHome != "" && p == hostHome {
			return
		}
		if pathWithin(p, workDir) || pathWithin(p, homeDir) {
			return
		}
		info, err := os.Stat(p)
		if err != nil {
			return
		}
		if info.IsDir() && !allowDirs {
			return
		}
		if !seenMount[p] {
			seenMount[p] = true
			mounts = append(mounts, toolchainMount{Src: p, Dst: p, IsDir: info.IsDir()})
		}
		// If symlink, also bind the resolved target if it lives outside base RO and grants.
		if realP, err := filepath.EvalSymlinks(p); err == nil {
			realP = filepath.Clean(realP)
			if realP != p && realP != "/" && !isCoveredByBaseRO(realP) &&
				(hostHome == "" || realP != hostHome) &&
				!pathWithin(realP, workDir) && !pathWithin(realP, homeDir) &&
				!seenMount[realP] {
				if rinfo, rerr := os.Stat(realP); rerr == nil && (!rinfo.IsDir() || allowDirs) {
					seenMount[realP] = true
					mounts = append(mounts, toolchainMount{Src: realP, Dst: realP, IsDir: rinfo.IsDir()})
				}
			}
		}
		dir := p
		if !info.IsDir() {
			dir = filepath.Dir(p)
		}
		if !seenDir[dir] {
			seenDir[dir] = true
			extraBinDirs = append(extraBinDirs, dir)
		}
	}

	for _, p := range spec.ToolchainRO {
		addPath(p, true)
	}

	for _, tool := range []string{"node", "tmux"} {
		if lp, err := exec.LookPath(tool); err == nil {
			addPath(lp, false)
		}
	}

	if len(argv) > 0 && strings.TrimSpace(argv[0]) != "" {
		cmd0 := argv[0]
		if strings.Contains(cmd0, "/") {
			addPath(cmd0, false)
		} else if lp, err := exec.LookPath(cmd0); err == nil {
			addPath(lp, false)
		}
	}

	sort.Slice(mounts, func(i, j int) bool { return mounts[i].Dst < mounts[j].Dst })
	sort.Strings(extraBinDirs)
	return mounts, extraBinDirs
}

func buildTargetEnv(spec sandbox.LaunchSpec, extraBinDirs []string, homeDir string) map[string]string {
	if len(spec.Env) > 0 {
		env := make(map[string]string, len(spec.Env))
		for k, v := range spec.Env {
			env[k] = v
		}
		return env
	}

	baseParts := []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"}
	seen := make(map[string]bool, len(baseParts)+len(extraBinDirs))
	pathParts := make([]string, 0, len(baseParts)+len(extraBinDirs))
	for _, d := range baseParts {
		seen[d] = true
		pathParts = append(pathParts, d)
	}
	for _, d := range extraBinDirs {
		if d != "" && !seen[d] {
			seen[d] = true
			pathParts = append(pathParts, d)
		}
	}

	home := homeDir
	if home == "" {
		home = "/tmp"
	}
	return map[string]string{
		"PATH":   strings.Join(pathParts, ":"),
		"HOME":   home,
		"TMPDIR": "/tmp",
		"LANG":   "C.UTF-8",
	}
}
