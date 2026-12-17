package sandbox

import (
	"context"
	"errors"
	"io"
	"strings"
	"time"
)

var (
	// ErrInvalidSpec indicates a malformed launch or isolation specification.
	// Re-exported by internal/spec as spec.ErrInvalidSpec so errors.Is matches both.
	ErrInvalidSpec = errors.New("invalid agent spec")

	// ErrInsufficientIsolation indicates the host or sandbox provider cannot satisfy
	// a required isolation level. Re-exported by internal/spec as spec.ErrInsufficientIsolation.
	ErrInsufficientIsolation = errors.New("placement isolation level is below spec min_isolation")

	// ErrIsolationUnverified indicates the local I2 jail is not currently verified (a
	// prerequisite probe is pending or failing) but may recover without a restart.
	// Launches are still refused fail-closed (the error also wraps
	// ErrInsufficientIsolation); callers may retry later rather than treat the
	// failure as a permanently bad spec.
	ErrIsolationUnverified = errors.New("local sandbox isolation not verified")
)

// Provider launches and supervises processes inside an OS isolation boundary.
// Concrete local jails and remote sandboxes plug behind this interface without
// leaking backend details into callers or conformance suites.
type Provider interface {
	Name() string
	IsolationLevel() string // "I1" for none, "I2" for local OS jails, etc.
	Prerequisites(ctx context.Context) PrereqReport
	Launch(ctx context.Context, spec LaunchSpec, argv []string) (Handle, error)
}

// Handle represents a single launched process (jailed or unjailed I1).
type Handle interface {
	PID() int
	InspectProc() (ProcReadback, error)
	Wait(ctx context.Context) (ExecResult, error)
	Sleep(ctx context.Context) error
	Terminate(ctx context.Context) error
}

// ExecResult summarizes the completion state of a launched process.
type ExecResult struct {
	ExitCode int           `json:"exit_code"`
	Stdout   string        `json:"stdout,omitempty"`
	Stderr   string        `json:"stderr,omitempty"`
	Signaled bool          `json:"signaled,omitempty"`
	Signal   string        `json:"signal,omitempty"`
	Duration time.Duration `json:"duration"`
}

// ResourceLimits specifies cgroup v2 and rlimit bounds for a jailed process (P8).
type ResourceLimits struct {
	MaxPIDs           int64 `json:"max_pids,omitempty"`
	MaxMemoryBytes    int64 `json:"max_memory_bytes,omitempty"`
	MaxCPUPercent     int   `json:"max_cpu_percent,omitempty"`
	MaxFileSizeBytes  int64 `json:"max_file_size_bytes,omitempty"`
	MaxWorkspaceBytes int64 `json:"max_workspace_bytes,omitempty"`
	TmpfsSizeBytes    int64 `json:"tmpfs_size_bytes,omitempty"`
}

const (
	// InJailIngestSocket is the bind-mount destination inside the OS jail for the
	// dedicated Zone 1 C9 ingest-only UDS (strictly separate from control-plane api.sock).
	InJailIngestSocket = "/run/yoke/ingest.sock"
)

// NetworkSpec defines network namespace and broker routing constraints (P5, P6).
type NetworkSpec struct {
	BlockDirectEgress         bool     `json:"block_direct_egress,omitempty"`
	BlockHostLoopback         bool     `json:"block_host_loopback,omitempty"`
	EgressProfile             string   `json:"egress_profile,omitempty"`
	DelegateEgressCredentials bool     `json:"delegate_egress_credentials,omitempty"`
	BrokerSocket              string   `json:"broker_socket,omitempty"`
	BrokerURL                 string   `json:"broker_url,omitempty"`
	BrokerHost                string   `json:"broker_host,omitempty"`
	BrokerPort                int      `json:"broker_port,omitempty"`
	VirtualHosts              []string `json:"virtual_hosts,omitempty"`
	InboundSocketDir          string   `json:"inbound_socket_dir,omitempty"`
	InboundSocketName         string   `json:"inbound_socket_name,omitempty"`
	InboundTargetPort         int      `json:"inbound_target_port,omitempty"`
	IngestSocket              string   `json:"ingest_socket,omitempty"`
}

// SeccompSpec defines seccomp syscall filter expectations (P10).
type SeccompSpec struct {
	Enabled             bool   `json:"enabled,omitempty"`
	ExpectedFilterCount int    `json:"expected_filter_count,omitempty"`
	PinnedFilterSHA256  string `json:"pinned_filter_sha256,omitempty"`
}

// FaultInjection controls mutation controls and negative fail-closed / read-back tests (P1-P13).
type FaultInjection struct {
	DisableProperty        string `json:"disable_property,omitempty"`
	DisablePrereq          string `json:"disable_prereq,omitempty"`
	SkipReadbackCheck      bool   `json:"skip_readback_check,omitempty"`
	InjectReadbackMismatch string `json:"inject_readback_mismatch,omitempty"`
}

// LaunchSpec declares ONLY what is granted to a launched process (workspace rw,
// compiled ROPaths/DeniedPaths policy, toolchain RO, private tmp, allowlisted
// env, resource bounds, network/seccomp policy, isolation floor, and fault
// injection). Host paths that must remain invisible are NEVER passed here; they
// live strictly in VerifySpec so deny-list jails cannot cheat by hiding only
// test-announced paths.
type LaunchSpec struct {
	WorkDir      string            `json:"work_dir,omitempty"`
	HomeDir      string            `json:"home_dir,omitempty"`
	ROPaths      []string          `json:"ro_paths,omitempty"`
	DeniedPaths  []string          `json:"denied_paths,omitempty"`
	ToolchainRO  []string          `json:"toolchain_ro,omitempty"`
	PrivateTmp   bool              `json:"private_tmp,omitempty"`
	Env          map[string]string `json:"env,omitempty"`
	Limits       ResourceLimits    `json:"limits,omitempty"`
	Network      NetworkSpec       `json:"network,omitempty"`
	Seccomp      SeccompSpec       `json:"seccomp,omitempty"`
	MinIsolation string            `json:"min_isolation,omitempty"`
	AgentID      string            `json:"agent_id,omitempty"`
	AgentSlot    int               `json:"agent_slot,omitempty"`
	Fault        FaultInjection    `json:"fault,omitempty"`

	// Host optionally overrides CollectHostFingerprint during VerifyReadback (useful in tests).
	Host *HostFingerprint `json:"-"`

	// Optional streaming stdio attachments owned by the caller. When nil, the
	// provider buffers output internally and populates ExecResult.Stdout/Stderr.
	Stdin  io.Reader `json:"-"`
	Stdout io.Writer `json:"-"`
	Stderr io.Writer `json:"-"`
}

// VerifySpec carries probe-only and /proc read-back verification targets that
// MUST NEVER be passed to Provider.Launch. Real jails must enforce an allowlist
// filesystem view so every ungranted path — fixture, randomized unannounced,
// and canonical host location — is invisible without being enumerated to the jail.
type VerifySpec struct {
	// HiddenHostPaths lists throwaway fixture paths (simulated host HOME,
	// control-plane dirs, throwaway sockets, other workspaces) that must be invisible.
	HiddenHostPaths []string `json:"hidden_host_paths,omitempty"`

	// UnannouncedHostPaths lists randomized host canary files/sockets planted in
	// locations never disclosed to the Provider.
	UnannouncedHostPaths []string `json:"unannounced_host_paths,omitempty"`

	// CanonicalHostPaths lists real host paths discovered to exist on this host
	// (e.g. ~/.ssh, /tmp/tmux-<uid>, $XDG_RUNTIME_DIR/bus, docker/podman sockets,
	// real control-plane socket) checked stat-only (never read, written, or connected).
	CanonicalHostPaths []string `json:"canonical_host_paths,omitempty"`
}

// AllForbiddenPaths returns the deduplicated list of all host paths in VerifySpec
// that MUST NOT be visible in the jailed mount view.
func (v VerifySpec) AllForbiddenPaths() []string {
	total := len(v.HiddenHostPaths) + len(v.UnannouncedHostPaths) + len(v.CanonicalHostPaths)
	if total == 0 {
		return nil
	}
	seen := make(map[string]bool, total)
	out := make([]string, 0, total)
	for _, group := range [][]string{v.HiddenHostPaths, v.UnannouncedHostPaths, v.CanonicalHostPaths} {
		for _, raw := range group {
			p := strings.TrimSpace(raw)
			if p == "" || seen[p] {
				continue
			}
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// PrereqReport describes whether the host satisfies a Provider's prerequisites.
type PrereqReport struct {
	Supported bool     `json:"supported"`
	Missing   []string `json:"missing,omitempty"`
	// Transient is true when Supported is false ONLY because a probe could not
	// complete (timeout, cancelled context, host-load stall) and no prerequisite
	// was deterministically found unsupported. A transient report means "unverified",
	// never "unsupported": callers must not downgrade isolation on it.
	Transient bool            `json:"transient,omitempty"`
	Host      HostFingerprint `json:"host"`
	Detail    string          `json:"detail,omitempty"`
}

// IsolationRank converts an isolation level string ("I0".."I4") to a comparable ordinal.
func IsolationRank(level string) (int, bool) {
	switch strings.ToUpper(strings.TrimSpace(level)) {
	case "", "I0":
		return 0, true
	case "I1":
		return 1, true
	case "I2":
		return 2, true
	case "I3":
		return 3, true
	case "I4":
		return 4, true
	default:
		return 0, false
	}
}
