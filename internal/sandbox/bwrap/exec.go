package bwrap

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

const (
	// JailExecSubcommand is the hidden internal subcommand invoked inside
	// bubblewrap (`<binary> __jail-exec <cfg_fd> <sync_fd> -- <cmd> [args...]`)
	// to apply RLIMIT_FSIZE, PR_SET_NO_NEW_PRIVS, Landlock ABI v4, chdir, and
	// the pre-exec sync barrier before execve-ing the target binary.
	JailExecSubcommand = "__jail-exec"

	// JailBridgeSubcommand is the hidden internal subcommand spawned inside the
	// jail by `__jail-exec` to relay jail-local TCP <-> UDS traffic for the
	// host egress broker and/or symmetric inbound UDS service bridge.
	JailBridgeSubcommand = "__jail-bridge"

	// DefaultLandlockMinABI is the minimum Landlock ABI required by I2 (fail closed).
	DefaultLandlockMinABI = 4
)

// LandlockRule describes one path grant in the in-jail Landlock ruleset.
type LandlockRule struct {
	Path     string
	Writable bool
	Optional bool
}

// ExecConfig carries the line-serialized wrapper configuration passed to
// `yoke __jail-exec` over a sealed/rewound memfd (zero environment pollution).
type ExecConfig struct {
	MaxFileSizeBytes  int64
	EnableLandlock    bool
	LandlockMinABI    int
	LandlockRules     []LandlockRule
	NoNewPrivs        bool
	Chdir             string
	RestoreAffinity   string   // hex-encoded Linux cpu_set_t mask restored immediately prior to execve
	Argv              []string // optional target argv passed via sealed memfd (avoids systemd-run argv expansion)
	BrokerSocket      string   // optional in-jail broker UDS path (e.g. /run/yoke/broker.sock)
	BrokerPort        int      // optional in-jail loopback port for egress relay
	InboundSocket     string   // optional in-jail inbound UDS path (e.g. /run/yoke/inbound/serve.sock)
	InboundTargetPort int      // optional in-jail loopback port for inbound reverse relay
}

// MaybeRunJailExec intercepts `yoke __jail-exec ...` and `yoke __jail-bridge ...`
// at the very start of main() or TestMain() and exits with the subcommand's
// return code. For all other invocations it is a zero-cost no-op.
func MaybeRunJailExec() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case JailExecSubcommand:
			os.Exit(RunJailExec(os.Args[2:]))
		case JailBridgeSubcommand:
			os.Exit(RunJailBridge(os.Args[2:]))
		}
	}
}

// RunJailExec executes the in-jail wrapper entrypoint with arguments
// `<cfg_fd> <sync_fd> -- <cmd> [args...]`.
func RunJailExec(args []string) int {
	return runJailExec(args)
}

// RunJailBridge executes the in-jail TCP<->UDS bridge entrypoint.
func RunJailBridge(args []string) int {
	return runJailBridge(args)
}

// Encode serializes ExecConfig into a canonical line-based representation
// suitable for passing through a sealed memfd and SHA256 hashing.
func (c ExecConfig) Encode() ([]byte, error) {
	if c.MaxFileSizeBytes < 0 {
		return nil, fmt.Errorf("invalid MaxFileSizeBytes %d", c.MaxFileSizeBytes)
	}
	if err := validateConfigPath("chdir", c.Chdir); err != nil {
		return nil, err
	}
	minABI := c.LandlockMinABI
	if minABI <= 0 {
		minABI = DefaultLandlockMinABI
	}

	var buf bytes.Buffer
	if c.NoNewPrivs {
		buf.WriteString("NO_NEW_PRIVS 1\n")
	} else {
		buf.WriteString("NO_NEW_PRIVS 0\n")
	}
	if c.MaxFileSizeBytes > 0 {
		fmt.Fprintf(&buf, "FSIZE %d\n", c.MaxFileSizeBytes)
	}
	if c.EnableLandlock {
		buf.WriteString("LANDLOCK 1\n")
		fmt.Fprintf(&buf, "LANDLOCK_MIN_ABI %d\n", minABI)
		for _, r := range c.LandlockRules {
			if strings.TrimSpace(r.Path) == "" {
				return nil, fmt.Errorf("empty landlock rule path")
			}
			if err := validateConfigPath("landlock rule", r.Path); err != nil {
				return nil, err
			}
			dir := "LL_RO"
			if r.Writable {
				dir = "LL_RW"
			}
			if r.Optional {
				dir += "_OPT"
			}
			fmt.Fprintf(&buf, "%s %s\n", dir, r.Path)
		}
	} else {
		buf.WriteString("LANDLOCK 0\n")
	}
	if c.Chdir != "" {
		fmt.Fprintf(&buf, "CHDIR %s\n", c.Chdir)
	}
	if c.RestoreAffinity != "" {
		if err := validateConfigPath("restore_affinity", c.RestoreAffinity); err != nil {
			return nil, err
		}
		fmt.Fprintf(&buf, "RESTORE_AFFINITY %s\n", c.RestoreAffinity)
	}
	if c.BrokerPort < 0 || c.BrokerPort > 65535 {
		return nil, fmt.Errorf("invalid BrokerPort %d", c.BrokerPort)
	}
	if c.InboundTargetPort < 0 || c.InboundTargetPort > 65535 {
		return nil, fmt.Errorf("invalid InboundTargetPort %d", c.InboundTargetPort)
	}
	if c.BrokerSocket != "" {
		if err := validateConfigPath("broker_socket", c.BrokerSocket); err != nil {
			return nil, err
		}
		fmt.Fprintf(&buf, "BROKER_SOCKET %s\n", c.BrokerSocket)
	}
	if c.BrokerPort > 0 {
		fmt.Fprintf(&buf, "BROKER_PORT %d\n", c.BrokerPort)
	}
	if c.InboundSocket != "" {
		if err := validateConfigPath("inbound_socket", c.InboundSocket); err != nil {
			return nil, err
		}
		fmt.Fprintf(&buf, "INBOUND_SOCKET %s\n", c.InboundSocket)
	}
	if c.InboundTargetPort > 0 {
		fmt.Fprintf(&buf, "INBOUND_TARGET_PORT %d\n", c.InboundTargetPort)
	}
	for _, arg := range c.Argv {
		if strings.ContainsRune(arg, 0) {
			return nil, fmt.Errorf("exec config argv element contains NUL byte")
		}
		fmt.Fprintf(&buf, "ARGV_B64 %s\n", base64.StdEncoding.EncodeToString([]byte(arg)))
	}
	return buf.Bytes(), nil
}

func validateConfigPath(label, p string) error {
	if strings.ContainsAny(p, "\r\n\x00") {
		return fmt.Errorf("%s path contains forbidden control character", label)
	}
	return nil
}

// ParseExecConfig parses the line-based ExecConfig format produced by Encode.
// Unspecified NoNewPrivs defaults to true and unspecified LandlockMinABI
// defaults to DefaultLandlockMinABI (4).
func ParseExecConfig(r io.Reader) (ExecConfig, error) {
	cfg := ExecConfig{
		NoNewPrivs:     true,
		LandlockMinABI: DefaultLandlockMinABI,
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 4096), 1024*1024)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimRight(sc.Text(), "\r")
		if line == "" {
			continue
		}
		key, val, ok := strings.Cut(line, " ")
		if !ok || (val == "" && key != "ARGV_B64") {
			return ExecConfig{}, fmt.Errorf("exec config line %d: malformed directive %q", lineNo, line)
		}
		switch key {
		case "NO_NEW_PRIVS":
			b, err := parseBool01(val)
			if err != nil {
				return ExecConfig{}, fmt.Errorf("exec config line %d: NO_NEW_PRIVS: %w", lineNo, err)
			}
			cfg.NoNewPrivs = b
		case "FSIZE":
			n, err := strconv.ParseInt(val, 10, 64)
			if err != nil || n < 0 {
				return ExecConfig{}, fmt.Errorf("exec config line %d: invalid FSIZE %q", lineNo, val)
			}
			cfg.MaxFileSizeBytes = n
		case "LANDLOCK":
			b, err := parseBool01(val)
			if err != nil {
				return ExecConfig{}, fmt.Errorf("exec config line %d: LANDLOCK: %w", lineNo, err)
			}
			cfg.EnableLandlock = b
		case "LANDLOCK_MIN_ABI":
			n, err := strconv.Atoi(val)
			if err != nil || n < 1 {
				return ExecConfig{}, fmt.Errorf("exec config line %d: invalid LANDLOCK_MIN_ABI %q", lineNo, val)
			}
			cfg.LandlockMinABI = n
		case "LL_RO":
			cfg.LandlockRules = append(cfg.LandlockRules, LandlockRule{Path: val, Writable: false, Optional: false})
		case "LL_RO_OPT":
			cfg.LandlockRules = append(cfg.LandlockRules, LandlockRule{Path: val, Writable: false, Optional: true})
		case "LL_RW":
			cfg.LandlockRules = append(cfg.LandlockRules, LandlockRule{Path: val, Writable: true, Optional: false})
		case "LL_RW_OPT":
			cfg.LandlockRules = append(cfg.LandlockRules, LandlockRule{Path: val, Writable: true, Optional: true})
		case "CHDIR":
			cfg.Chdir = val
		case "RESTORE_AFFINITY":
			cfg.RestoreAffinity = val
		case "BROKER_SOCKET":
			cfg.BrokerSocket = val
		case "BROKER_PORT":
			n, err := strconv.Atoi(val)
			if err != nil || n < 1 || n > 65535 {
				return ExecConfig{}, fmt.Errorf("exec config line %d: invalid BROKER_PORT %q", lineNo, val)
			}
			cfg.BrokerPort = n
		case "INBOUND_SOCKET":
			cfg.InboundSocket = val
		case "INBOUND_TARGET_PORT":
			n, err := strconv.Atoi(val)
			if err != nil || n < 1 || n > 65535 {
				return ExecConfig{}, fmt.Errorf("exec config line %d: invalid INBOUND_TARGET_PORT %q", lineNo, val)
			}
			cfg.InboundTargetPort = n
		case "ARGV_B64":
			dec, err := base64.StdEncoding.DecodeString(val)
			if err != nil {
				return ExecConfig{}, fmt.Errorf("exec config line %d: invalid ARGV_B64: %w", lineNo, err)
			}
			cfg.Argv = append(cfg.Argv, string(dec))
		default:
			return ExecConfig{}, fmt.Errorf("exec config line %d: unknown directive %q", lineNo, key)
		}
	}
	if err := sc.Err(); err != nil {
		return ExecConfig{}, fmt.Errorf("read exec config: %w", err)
	}
	return cfg, nil
}

func parseBool01(v string) (bool, error) {
	switch v {
	case "0":
		return false, nil
	case "1":
		return true, nil
	default:
		return false, fmt.Errorf("expected 0 or 1, got %q", v)
	}
}
