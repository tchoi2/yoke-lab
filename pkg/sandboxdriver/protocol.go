// Package sandboxdriver defines the published, versioned out-of-process driver
// protocol ("yoke.sandbox.driver/v1") used to launch and drive remote sandboxes
// over NDJSON JSON-RPC 2.0 on stdio.
//
// This package depends exclusively on the Go standard library and never imports
// internal control-plane packages, allowing external driver repositories to
// implement and test conformant drivers directly against it.
package sandboxdriver

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// ProtocolVersion is the wire version negotiated during driver.handshake.
	ProtocolVersion = "yoke.sandbox.driver/v1"

	// DefaultKeepaliveInterval is the default application keepalive cadence.
	DefaultKeepaliveInterval = 60 * time.Second

	// MinKeepaliveInterval is the minimum production keepalive interval.
	MinKeepaliveInterval = 60 * time.Second

	// MaxKeepaliveInterval is the maximum production keepalive interval.
	MaxKeepaliveInterval = 120 * time.Second

	// DefaultMaxMessageBytes is the default per-frame NDJSON line limit (64 MiB).
	DefaultMaxMessageBytes = 64 * 1024 * 1024

	// MaxEgressProfileLen bounds named network.egress_profile identifiers.
	MaxEgressProfileLen = 128

	// DefaultProcInitialCredits is the default per-proc stdout flow-control window (256 KiB).
	DefaultProcInitialCredits = 256 * 1024

	// MaxProcCreditWindowBytes bounds the maximum per-proc stdout credit window (64 MiB).
	MaxProcCreditWindowBytes = 64 * 1024 * 1024

	// MaxProcStderrBytes caps total stderr bytes emitted per spawned proc (64 KiB).
	MaxProcStderrBytes = 64 * 1024
)

// Standard JSON-RPC 2.0 method names for yoke.sandbox.driver/v1.
const (
	MethodDriverHandshake = "driver.handshake"

	MethodSandboxCreate  = "sandbox.create"
	MethodSandboxStatus  = "sandbox.status"
	MethodSandboxDestroy = "sandbox.destroy"
	MethodSandboxList    = "sandbox.list"
	MethodSandboxSuspend = "sandbox.suspend"
	MethodSandboxResume  = "sandbox.resume"

	MethodExecRun = "exec.run"

	MethodFSRead     = "fs.read"
	MethodFSWrite    = "fs.write"
	MethodFSEdit     = "fs.edit"
	MethodFSUpload   = "fs.upload"
	MethodFSDownload = "fs.download"
	MethodFSManifest = "fs.manifest"

	MethodPTYOpen   = "pty.open"
	MethodPTYWrite  = "pty.write"
	MethodPTYResize = "pty.resize"
	MethodPTYClose  = "pty.close"

	MethodProcSpawn      = "proc.spawn"
	MethodProcWrite      = "proc.write"
	MethodProcCloseStdin = "proc.close_stdin"
	MethodProcKill       = "proc.kill"
	MethodProcCredit     = "proc.credit"

	MethodStreamKeepalive = "stream.keepalive"
	MethodStreamAttach    = "stream.attach"
)

// Attestation source values describing how realized isolation was verified.
const (
	AttestationSourceControlPlane = "control_plane"
	AttestationSourceDriverProbe  = "driver_probe"
)

// Informational path policy enforcement postures advertised in Capabilities.PathPolicy.
// These values are strictly informational; Zone 1's pre-promote Diff gate remains
// authoritative regardless of what a driver advertises.
const (
	PathPolicyNone     = "none"
	PathPolicyROMounts = "ro_mounts"
	PathPolicyEnforced = "enforced"
)

// DriverRunIDOrigin values describe how a driver's yoke-driver-run ID was obtained.
// Only randomly generated run IDs ("generated") are eligible for automatic orphan reaping;
// operator-configured run IDs ("configured") are reported only to prevent cross-daemon collisions.
const (
	DriverRunIDOriginGenerated  = "generated"
	DriverRunIDOriginConfigured = "configured"
)

// JSON-RPC 2.0 server-to-client notification method names.
const (
	NotifyPTYOutput       = "pty.output"
	NotifyPTYExit         = "pty.exit"
	NotifyProcStdout      = "proc.stdout"
	NotifyProcStderr      = "proc.stderr"
	NotifyProcExit        = "proc.exit"
	NotifySandboxState    = "sandbox.state"
	NotifyStreamKeepalive = "stream.keepalive"
)

// Authoritative sandbox lifecycle states reported by sandbox.status and sandbox.state.
const (
	StateRunning   = "running"
	StateStopped   = "stopped"
	StateCrashed   = "crashed"
	StateSuspended = "suspended"
	StateUnknown   = "unknown"
)

// JSON-RPC 2.0 standard and driver-specific error codes.
const (
	ErrCodeParse          = -32700
	ErrCodeInvalidRequest = -32600
	ErrCodeMethodNotFound = -32601
	ErrCodeInvalidParams  = -32602
	ErrCodeInternal       = -32603

	ErrCodeUnsupportedVersion    = -32001
	ErrCodeNotSupported          = -32002
	ErrCodeNotFound              = -32003
	ErrCodeInsufficientIsolation = -32004
	ErrCodePathViolation         = -32005
	ErrCodeLimitExceeded         = -32006
	ErrCodeSecretRejected        = -32007
	ErrCodeTimeout               = -32008
)

// Sentinel errors returned by protocol helpers, clients, and servers.
var (
	// ErrInvalidParams indicates invalid or malformed method parameters.
	ErrInvalidParams = errors.New("invalid sandbox driver parameters")

	// ErrUnsupportedVersion indicates protocol version negotiation failed.
	ErrUnsupportedVersion = errors.New("unsupported sandbox driver protocol version")

	// ErrNotSupported indicates an optional driver method is not supported.
	ErrNotSupported = errors.New("sandbox driver operation not supported")

	// ErrNotFound indicates the referenced sandbox or PTY handle does not exist.
	ErrNotFound = errors.New("sandbox driver resource not found")

	// ErrInsufficientIsolation indicates the driver cannot satisfy the requested isolation level.
	ErrInsufficientIsolation = errors.New("sandbox driver isolation level is insufficient")

	// ErrPathViolation indicates a path traversal, symlink escape, or invalid path request.
	ErrPathViolation = errors.New("sandbox path policy or traversal violation")

	// ErrLimitExceeded indicates a transfer, output, or resource limit was exceeded.
	ErrLimitExceeded = errors.New("sandbox limit exceeded")

	// ErrSecretRejected indicates a forbidden credential env var was rejected.
	ErrSecretRejected = errors.New("forbidden credential environment variable rejected")

	// ErrTimeout indicates a sandbox RPC operation (such as exec.run) exceeded its timeout.
	ErrTimeout = errors.New("sandbox operation timed out")

	// ErrDriverLost indicates the driver subprocess exited or closed its RPC transport.
	ErrDriverLost = errors.New("sandbox driver process lost")

	// ErrInvalidKeepaliveInterval indicates a keepalive interval outside [60s, 120s].
	ErrInvalidKeepaliveInterval = errors.New("keepalive interval must be between 60s and 120s")
)

// RPCError is a structured JSON-RPC 2.0 error returned over the wire.
type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

func (e *RPCError) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("rpc error (%d): %s", e.Code, e.Message)
}

// Unwrap maps well-known protocol error codes back to exported sentinel errors
// so callers can use errors.Is seamlessly across process boundaries.
func (e *RPCError) Unwrap() error {
	if e == nil {
		return nil
	}
	switch e.Code {
	case ErrCodeInvalidParams:
		return ErrInvalidParams
	case ErrCodeUnsupportedVersion:
		return ErrUnsupportedVersion
	case ErrCodeNotSupported:
		return ErrNotSupported
	case ErrCodeNotFound:
		return ErrNotFound
	case ErrCodeInsufficientIsolation:
		return ErrInsufficientIsolation
	case ErrCodePathViolation:
		return ErrPathViolation
	case ErrCodeLimitExceeded:
		return ErrLimitExceeded
	case ErrCodeSecretRejected:
		return ErrSecretRejected
	case ErrCodeTimeout:
		return ErrTimeout
	default:
		return nil
	}
}

// ErrorToRPC converts a Go error into a wire RPCError using well-known sentinel mappings.
func ErrorToRPC(err error) *RPCError {
	if err == nil {
		return nil
	}
	var rpcErr *RPCError
	if errors.As(err, &rpcErr) {
		return rpcErr
	}
	switch {
	case errors.Is(err, ErrInvalidParams):
		return &RPCError{Code: ErrCodeInvalidParams, Message: err.Error()}
	case errors.Is(err, ErrUnsupportedVersion):
		return &RPCError{Code: ErrCodeUnsupportedVersion, Message: err.Error()}
	case errors.Is(err, ErrNotSupported):
		return &RPCError{Code: ErrCodeNotSupported, Message: err.Error()}
	case errors.Is(err, ErrNotFound):
		return &RPCError{Code: ErrCodeNotFound, Message: err.Error()}
	case errors.Is(err, ErrInsufficientIsolation):
		return &RPCError{Code: ErrCodeInsufficientIsolation, Message: err.Error()}
	case errors.Is(err, ErrPathViolation):
		return &RPCError{Code: ErrCodePathViolation, Message: err.Error()}
	case errors.Is(err, ErrLimitExceeded):
		return &RPCError{Code: ErrCodeLimitExceeded, Message: err.Error()}
	case errors.Is(err, ErrSecretRejected):
		return &RPCError{Code: ErrCodeSecretRejected, Message: err.Error()}
	case errors.Is(err, ErrTimeout), errors.Is(err, context.DeadlineExceeded):
		return &RPCError{Code: ErrCodeTimeout, Message: err.Error()}
	default:
		return &RPCError{Code: ErrCodeInternal, Message: err.Error()}
	}
}

// IsValidState reports whether state is an exact canonical authoritative sandbox state.
// Whitespace-padded or unrecognized values are rejected fail-closed.
func IsValidState(state string) bool {
	switch state {
	case StateRunning, StateStopped, StateCrashed, StateSuspended, StateUnknown:
		return true
	default:
		return false
	}
}

// IsValidAttestationSource reports whether s is an exact canonical attestation
// source ("control_plane" or "driver_probe"). Whitespace-padded or unrecognized
// values are rejected fail-closed.
func IsValidAttestationSource(s string) bool {
	switch s {
	case AttestationSourceControlPlane, AttestationSourceDriverProbe:
		return true
	default:
		return false
	}
}

// IsValidPathPolicy reports whether s is an exact canonical informational
// capabilities.path_policy value ("", "none", "ro_mounts", or "enforced").
// Whitespace-padded or unrecognized values are rejected fail-closed.
func IsValidPathPolicy(s string) bool {
	switch s {
	case "", PathPolicyNone, PathPolicyROMounts, PathPolicyEnforced:
		return true
	default:
		return false
	}
}

// IsValidIsolationLevel reports whether s is an exact canonical isolation
// level token ("I0", "I1", "I2", "I3", or "I4"). Whitespace-padded, lowercase,
// empty, or unrecognized values are rejected fail-closed.
func IsValidIsolationLevel(s string) bool {
	switch s {
	case "I0", "I1", "I2", "I3", "I4":
		return true
	default:
		return false
	}
}

// ValidateEgressProfile verifies that profile is either empty or a valid
// UTF-8 named egress profile identifier bounded by MaxEgressProfileLen and
// free of control characters, whitespace, and invisible format characters.
func ValidateEgressProfile(profile string) error {
	if profile == "" {
		return nil
	}
	if !utf8.ValidString(profile) {
		return fmt.Errorf("%w: network.egress_profile is not valid UTF-8", ErrInvalidParams)
	}
	if len(profile) > MaxEgressProfileLen {
		return fmt.Errorf("%w: network.egress_profile length %d exceeds max %d", ErrInvalidParams, len(profile), MaxEgressProfileLen)
	}
	for _, r := range profile {
		if unicode.IsControl(r) || unicode.IsSpace(r) || unicode.In(r, unicode.Cf) {
			return fmt.Errorf("%w: network.egress_profile contains forbidden whitespace, control, or format character", ErrInvalidParams)
		}
	}
	return nil
}

// BoolPtr returns a pointer to v for optional *bool capability fields.
func BoolPtr(v bool) *bool {
	return &v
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

// MaxIsolationLevel returns the highest valid isolation level present in levels.
func MaxIsolationLevel(levels []string) (string, bool) {
	bestRank := -1
	bestLevel := ""
	for _, raw := range levels {
		norm := strings.ToUpper(strings.TrimSpace(raw))
		if norm == "" {
			continue
		}
		rank, ok := IsolationRank(norm)
		if !ok {
			continue
		}
		if rank > bestRank {
			bestRank = rank
			bestLevel = norm
		}
	}
	if bestRank < 0 {
		return "", false
	}
	return bestLevel, true
}

// ValidateKeepaliveInterval verifies that d falls within the mandatory 60s–120s
// production keepalive window.
func ValidateKeepaliveInterval(d time.Duration) error {
	if d < MinKeepaliveInterval || d > MaxKeepaliveInterval {
		return fmt.Errorf("%w: got %s", ErrInvalidKeepaliveInterval, d)
	}
	return nil
}

// Capabilities declares optional and standard capabilities supported by a driver.
type Capabilities struct {
	Exec                      bool   `json:"exec"`
	Upload                    bool   `json:"upload"`
	Download                  bool   `json:"download"`
	Manifest                  bool   `json:"manifest,omitempty"`
	SandboxList               bool   `json:"sandbox_list,omitempty"`
	PTY                       bool   `json:"pty"`
	ProcSpawn                 bool   `json:"proc_spawn,omitempty"`
	SuspendResume             bool   `json:"suspend_resume"`
	PushState                 bool   `json:"push_state"`
	StreamResume              bool   `json:"stream_resume,omitempty"`
	NamedEgressProfiles       bool   `json:"named_egress_profiles,omitempty"`
	PathPolicy                string `json:"path_policy,omitempty"`
	GitWorkspace              *bool  `json:"git_workspace,omitempty"`
	EgressCredentialInjection bool   `json:"egress_credential_injection,omitempty"`
}

// SupportsGitWorkspace reports whether the driver supports git workspace
// operations (as_git_bundle and include_git_internals). An omitted (nil)
// field defaults to true so pre-existing v1 drivers remain compatible.
func (c Capabilities) SupportsGitWorkspace() bool {
	if c.GitWorkspace == nil {
		return true
	}
	return *c.GitWorkspace
}

// Attestation reports provenance for a sandbox's realized isolation posture.
type Attestation struct {
	Source      string    `json:"source"`
	Tier        string    `json:"tier,omitempty"`
	Runtime     string    `json:"runtime,omitempty"`
	WorkloadRef string    `json:"workload_ref,omitempty"`
	VerifiedAt  time.Time `json:"verified_at,omitempty"`
}

// HandshakeReq negotiates protocol compatibility during driver.handshake.
type HandshakeReq struct {
	ProtocolVersion string `json:"protocol_version"`
	ClientName      string `json:"client_name,omitempty"`
	ClientVersion   string `json:"client_version,omitempty"`
}

// EffectiveEgress reports the realized egress policy posture observed on a sandbox.
type EffectiveEgress struct {
	Profile        string   `json:"profile,omitempty"`
	Mode           string   `json:"mode,omitempty"`
	PolicyRefs     []string `json:"policy_refs"`
	GatewayCAPath  string   `json:"gateway_ca_path,omitempty"`
	Mismatch       bool     `json:"mismatch,omitempty"`
	MismatchReason string   `json:"mismatch_reason,omitempty"`
}

// HandshakeResp describes driver identity, isolation support, and capabilities.
type HandshakeResp struct {
	ProtocolVersion      string       `json:"protocol_version"`
	Name                 string       `json:"name"`
	DriverVersion        string       `json:"driver_version"`
	IsolationLevels      []string     `json:"isolation_levels"`
	Capabilities         Capabilities `json:"capabilities"`
	KeepaliveIntervalSec int          `json:"keepalive_interval_sec"`
	DriverRunID          string       `json:"driver_run_id,omitempty"`
	DriverRunIDOrigin    string       `json:"driver_run_id_origin,omitempty"`
	EgressProfiles       []string     `json:"egress_profiles,omitempty"`
}

// ResourceLimits conveys requested compute and storage limits to a remote sandbox.
type ResourceLimits struct {
	MaxPIDs           int64 `json:"max_pids,omitempty"`
	MaxMemoryBytes    int64 `json:"max_memory_bytes,omitempty"`
	MaxCPUPercent     int   `json:"max_cpu_percent,omitempty"`
	MaxFileSizeBytes  int64 `json:"max_file_size_bytes,omitempty"`
	MaxWorkspaceBytes int64 `json:"max_workspace_bytes,omitempty"`
	TmpfsSizeBytes    int64 `json:"tmpfs_size_bytes,omitempty"`
}

// NetworkConfig conveys requested egress policy parameters to a remote sandbox.
type NetworkConfig struct {
	BlockDirectEgress         bool     `json:"block_direct_egress,omitempty"`
	BlockHostLoopback         bool     `json:"block_host_loopback,omitempty"`
	EgressProfile             string   `json:"egress_profile,omitempty"`
	AllowedDomains            []string `json:"allowed_domains,omitempty"`
	DelegateEgressCredentials bool     `json:"delegate_egress_credentials,omitempty"`
}

// CreateSandboxReq requests provisioning a remote sandbox (sandbox.create).
type CreateSandboxReq struct {
	SandboxID    string            `json:"sandbox_id,omitempty"`
	MinIsolation string            `json:"min_isolation,omitempty"`
	WorkDir      string            `json:"work_dir,omitempty"`
	ROPaths      []string          `json:"ro_paths,omitempty"`
	DeniedPaths  []string          `json:"denied_paths,omitempty"`
	Limits       ResourceLimits    `json:"limits,omitempty"`
	Network      NetworkConfig     `json:"network,omitempty"`
	Env          map[string]string `json:"env,omitempty"`
	Labels       map[string]string `json:"labels,omitempty"`
}

// CreateSandboxResp reports the provisioned sandbox identity and realized isolation.
type CreateSandboxResp struct {
	SandboxID         string           `json:"sandbox_id"`
	RealizedIsolation string           `json:"realized_isolation"`
	State             string           `json:"state"`
	RemoteRef         string           `json:"remote_ref,omitempty"`
	WorkDir           string           `json:"work_dir,omitempty"`
	Attestation       *Attestation     `json:"attestation,omitempty"`
	EffectiveEgress   *EffectiveEgress `json:"effective_egress,omitempty"`
	// EffectiveUID is the guest UID commands run as, probed by the driver after create.
	// Nil means the driver did not report it (unknown); 0 means root.
	EffectiveUID *int `json:"effective_uid,omitempty"`
}

// StatusSandboxReq queries authoritative sandbox state (sandbox.status).
type StatusSandboxReq struct {
	SandboxID string `json:"sandbox_id"`
	// RemoteRef optionally carries the driver-returned control-plane reference so a freshly
	// restarted driver subprocess can re-attach to a surviving remote sandbox after daemon crash.
	RemoteRef string `json:"remote_ref,omitempty"`
	// EgressProfile optionally carries the expected named egress profile persisted in Zone 1
	// so reattach verifies the live sandbox's attached policies against the profile's current refs.
	EgressProfile string `json:"egress_profile,omitempty"`
}

// StatusSandboxResp reports authoritative sandbox state (sandbox.status).
type StatusSandboxResp struct {
	SandboxID       string           `json:"sandbox_id"`
	State           string           `json:"state"`
	ExitCode        *int             `json:"exit_code,omitempty"`
	Detail          string           `json:"detail,omitempty"`
	ObservedAt      time.Time        `json:"observed_at"`
	Attestation     *Attestation     `json:"attestation,omitempty"`
	EffectiveEgress *EffectiveEgress `json:"effective_egress,omitempty"`
}

// DestroySandboxReq tears down a remote sandbox cleanly (sandbox.destroy).
type DestroySandboxReq struct {
	SandboxID string `json:"sandbox_id"`
	// RemoteRef optionally carries the driver-returned control-plane reference so a freshly
	// restarted driver subprocess can tear down a remote sandbox (including terminal-state
	// or orphaned sandboxes) after daemon restart.
	RemoteRef string `json:"remote_ref,omitempty"`
}

// DestroySandboxResp acknowledges idempotent sandbox teardown.
type DestroySandboxResp struct {
	SandboxID string `json:"sandbox_id"`
	Destroyed bool   `json:"destroyed"`
}

// ListSandboxesReq lists driver-managed remote sandboxes in the driver's configured scope (sandbox.list).
type ListSandboxesReq struct {
	Labels map[string]string `json:"labels,omitempty"`
}

// ListedSandbox describes one remote sandbox observed by sandbox.list.
type ListedSandbox struct {
	SandboxID string            `json:"sandbox_id"`
	RemoteRef string            `json:"remote_ref"`
	Status    string            `json:"status"`
	CreatedAt time.Time         `json:"created_at"`
	Labels    map[string]string `json:"labels,omitempty"`
}

// ListSandboxesResp returns remote sandboxes observed by sandbox.list.
type ListSandboxesResp struct {
	Sandboxes []ListedSandbox `json:"sandboxes,omitempty"`
}

// SuspendSandboxReq requests suspending a sandbox (sandbox.suspend).
type SuspendSandboxReq struct {
	SandboxID string `json:"sandbox_id"`
}

// SuspendSandboxResp reports post-suspend state.
type SuspendSandboxResp struct {
	SandboxID string `json:"sandbox_id"`
	State     string `json:"state"`
}

// ResumeSandboxReq requests resuming a suspended sandbox (sandbox.resume).
type ResumeSandboxReq struct {
	SandboxID string `json:"sandbox_id"`
}

// ResumeSandboxResp reports post-resume state.
type ResumeSandboxResp struct {
	SandboxID string `json:"sandbox_id"`
	State     string `json:"state"`
}

// ExecRunReq executes a bounded command inside a sandbox (exec.run).
type ExecRunReq struct {
	SandboxID      string            `json:"sandbox_id"`
	Argv           []string          `json:"argv"`
	Cwd            string            `json:"cwd,omitempty"`
	Env            map[string]string `json:"env,omitempty"`
	TimeoutMS      int64             `json:"timeout_ms,omitempty"`
	StdinB64       string            `json:"stdin_b64,omitempty"`
	MaxOutputBytes int               `json:"max_output_bytes,omitempty"`
}

// ExecRunResp returns bounded command output and exit status.
type ExecRunResp struct {
	ExitCode   int    `json:"exit_code"`
	StdoutB64  string `json:"stdout_b64,omitempty"`
	StderrB64  string `json:"stderr_b64,omitempty"`
	Truncated  bool   `json:"truncated,omitempty"`
	DurationMS int64  `json:"duration_ms"`
}

// FSReadReq reads a bounded file slice inside a sandbox (fs.read).
type FSReadReq struct {
	SandboxID string `json:"sandbox_id"`
	Path      string `json:"path"`
	Offset    int64  `json:"offset,omitempty"`
	Limit     int64  `json:"limit,omitempty"`
}

// FSReadResp returns base64-encoded file bytes and metadata.
type FSReadResp struct {
	DataB64   string `json:"data_b64,omitempty"`
	Size      int64  `json:"size"`
	Truncated bool   `json:"truncated,omitempty"`
	Mode      uint32 `json:"mode,omitempty"`
}

// FSWriteReq atomically creates or overwrites a file inside a sandbox (fs.write).
type FSWriteReq struct {
	SandboxID  string `json:"sandbox_id"`
	Path       string `json:"path"`
	DataB64    string `json:"data_b64,omitempty"`
	Mode       uint32 `json:"mode,omitempty"`
	CreateDirs bool   `json:"create_dirs,omitempty"`
}

// FSWriteResp confirms written bytes and SHA-256 content digest.
type FSWriteResp struct {
	BytesWritten int64  `json:"bytes_written"`
	SHA256       string `json:"sha256"`
}

// FSEditOp describes one exact text replacement inside fs.edit.
type FSEditOp struct {
	OldText    string `json:"old_text"`
	NewText    string `json:"new_text"`
	ReplaceAll bool   `json:"replace_all,omitempty"`
}

// FSEditReq applies targeted replacements to a file inside a sandbox (fs.edit).
type FSEditReq struct {
	SandboxID string     `json:"sandbox_id"`
	Path      string     `json:"path"`
	Edits     []FSEditOp `json:"edits"`
}

// FSEditResp reports replacement count and resulting file digest.
type FSEditResp struct {
	Replacements int    `json:"replacements"`
	BytesWritten int64  `json:"bytes_written"`
	SHA256       string `json:"sha256"`
}

// FSUploadReq transfers a bounded file or git bundle into a sandbox (fs.upload).
type FSUploadReq struct {
	SandboxID string `json:"sandbox_id"`
	DestPath  string `json:"dest_path"`
	DataB64   string `json:"data_b64"`
	Mode      uint32 `json:"mode,omitempty"`
	SHA256    string `json:"sha256,omitempty"`
	IsBundle  bool   `json:"is_bundle,omitempty"`
}

// FSUploadResp confirms uploaded destination path, byte length, and SHA-256 digest.
type FSUploadResp struct {
	DestPath     string `json:"dest_path"`
	BytesWritten int64  `json:"bytes_written"`
	SHA256       string `json:"sha256"`
}

// FSDownloadReq downloads files, a full working-tree snapshot, or a git bundle (fs.download).
type FSDownloadReq struct {
	SandboxID           string   `json:"sandbox_id"`
	Paths               []string `json:"paths,omitempty"`
	AsGitBundle         bool     `json:"as_git_bundle,omitempty"`
	BaseRef             string   `json:"base_ref,omitempty"`
	IncludeGitInternals bool     `json:"include_git_internals,omitempty"`
	IgnoreDirs          []string `json:"ignore_dirs,omitempty"`
	MaxBytes            int64    `json:"max_bytes,omitempty"`
}

// DownloadEntry describes a single file, symlink, directory, or special entry captured
// during fs.download without following symlinks.
type DownloadEntry struct {
	Path          string `json:"path"`
	Kind          string `json:"kind"` // "file" | "symlink" | "dir" | "other"
	Mode          uint32 `json:"mode,omitempty"`
	DataB64       string `json:"data_b64,omitempty"`
	SymlinkTarget string `json:"symlink_target,omitempty"`
	SHA256        string `json:"sha256,omitempty"`
}

// FSDownloadResp returns either a base64 git bundle (DataB64) or structured workspace entries.
type FSDownloadResp struct {
	DataB64   string          `json:"data_b64,omitempty"`
	Entries   []DownloadEntry `json:"entries,omitempty"`
	SHA256    string          `json:"sha256,omitempty"`
	Truncated bool            `json:"truncated,omitempty"`
}

// FSManifestReq walks a workspace without following symlinks and returns entry metadata
// and SHA-256 content digests with no file payload bytes (fs.manifest).
type FSManifestReq struct {
	SandboxID           string   `json:"sandbox_id"`
	Paths               []string `json:"paths,omitempty"`
	IncludeGitInternals bool     `json:"include_git_internals,omitempty"`
	IgnoreDirs          []string `json:"ignore_dirs,omitempty"`
	MaxEntries          int      `json:"max_entries,omitempty"`
}

// ManifestEntry describes metadata and content digest for a single file, symlink,
// directory, or special entry captured during fs.manifest without file payload bytes.
type ManifestEntry struct {
	Path          string `json:"path"`
	Kind          string `json:"kind"` // "file" | "symlink" | "dir" | "other"
	Mode          uint32 `json:"mode,omitempty"`
	Size          int64  `json:"size,omitempty"`
	SHA256        string `json:"sha256,omitempty"`
	SymlinkTarget string `json:"symlink_target,omitempty"`
}

// FSManifestResp returns metadata-only workspace entries captured by fs.manifest.
type FSManifestResp struct {
	Entries   []ManifestEntry `json:"entries,omitempty"`
	Truncated bool            `json:"truncated,omitempty"`
}

// PTYOpenReq opens an interactive PTY stream over the driver RPC transport (pty.open).
type PTYOpenReq struct {
	SandboxID string            `json:"sandbox_id"`
	Argv      []string          `json:"argv,omitempty"`
	Cwd       string            `json:"cwd,omitempty"`
	Env       map[string]string `json:"env,omitempty"`
	Cols      int               `json:"cols,omitempty"`
	Rows      int               `json:"rows,omitempty"`
}

// PTYOpenResp returns the opaque PTY handle identifier and optional resumable stream ID.
type PTYOpenResp struct {
	PTYID    string `json:"pty_id"`
	StreamID string `json:"stream_id,omitempty"`
}

// PTYWriteReq sends base64-encoded terminal input bytes to a PTY (pty.write).
type PTYWriteReq struct {
	SandboxID string `json:"sandbox_id"`
	PTYID     string `json:"pty_id"`
	DataB64   string `json:"data_b64"`
}

// PTYWriteResp acknowledges bytes written to the PTY.
type PTYWriteResp struct {
	BytesWritten int `json:"bytes_written"`
}

// PTYResizeReq updates terminal dimensions on an active PTY (pty.resize).
type PTYResizeReq struct {
	SandboxID string `json:"sandbox_id"`
	PTYID     string `json:"pty_id"`
	Cols      int    `json:"cols"`
	Rows      int    `json:"rows"`
}

// PTYResizeResp acknowledges a PTY resize request.
type PTYResizeResp struct{}

// PTYCloseReq closes an interactive PTY stream (pty.close).
type PTYCloseReq struct {
	SandboxID string `json:"sandbox_id"`
	PTYID     string `json:"pty_id"`
}

// PTYCloseResp acknowledges PTY teardown.
type PTYCloseResp struct{}

// PTYOutputNotif is a server-to-client notification carrying base64 PTY output (pty.output).
type PTYOutputNotif struct {
	SandboxID string `json:"sandbox_id"`
	PTYID     string `json:"pty_id"`
	StreamID  string `json:"stream_id,omitempty"`
	Seq       uint64 `json:"seq,omitempty"`
	DataB64   string `json:"data_b64"`
}

// PTYExitNotif is a server-to-client notification signaling PTY process exit (pty.exit).
type PTYExitNotif struct {
	SandboxID string `json:"sandbox_id"`
	PTYID     string `json:"pty_id"`
	StreamID  string `json:"stream_id,omitempty"`
	Seq       uint64 `json:"seq,omitempty"`
	ExitCode  int    `json:"exit_code"`
	Error     string `json:"error,omitempty"`
}

// StreamAttachReq attaches or resumes an ordered PTY notification stream (stream.attach).
type StreamAttachReq struct {
	SandboxID string `json:"sandbox_id"`
	StreamID  string `json:"stream_id"`
	AfterSeq  uint64 `json:"after_seq,omitempty"`
}

// StreamAttachResp reports the replay cursor and status of an attached stream (stream.attach).
type StreamAttachResp struct {
	SandboxID   string `json:"sandbox_id"`
	StreamID    string `json:"stream_id"`
	PTYID       string `json:"pty_id,omitempty"`
	NextSeq     uint64 `json:"next_seq,omitempty"`
	Truncated   bool   `json:"truncated,omitempty"`
	EarliestSeq uint64 `json:"earliest_seq,omitempty"`
	Exited      bool   `json:"exited,omitempty"`
	ExitCode    *int   `json:"exit_code,omitempty"`
}

// SandboxStateNotif is a server-to-client authoritative sandbox state transition (sandbox.state).
type SandboxStateNotif struct {
	SandboxID  string    `json:"sandbox_id"`
	State      string    `json:"state"`
	ExitCode   *int      `json:"exit_code,omitempty"`
	Detail     string    `json:"detail,omitempty"`
	ObservedAt time.Time `json:"observed_at"`
}

// KeepaliveReq is an application-level keepalive heartbeat (stream.keepalive).
type KeepaliveReq struct {
	Seq    uint64    `json:"seq"`
	SentAt time.Time `json:"sent_at"`
}

// KeepaliveResp acknowledges a keepalive heartbeat (stream.keepalive).
type KeepaliveResp struct {
	Seq        uint64    `json:"seq"`
	ReceivedAt time.Time `json:"received_at"`
}

// KeepaliveNotif is a server-to-client keepalive notification (stream.keepalive).
type KeepaliveNotif struct {
	Seq    uint64    `json:"seq"`
	SentAt time.Time `json:"sent_at"`
}

// ProcSpawnReq spawns a long-lived, binary-safe, non-PTY process with bidirectional stdio
// and credit-window stdout flow control (proc.spawn).
type ProcSpawnReq struct {
	SandboxID      string            `json:"sandbox_id"`
	Argv           []string          `json:"argv"`
	Env            map[string]string `json:"env,omitempty"`
	WorkDir        string            `json:"workdir,omitempty"`
	InitialCredits int               `json:"initial_credits,omitempty"`
}

// ProcSpawnResp returns the opaque process handle identifier for a spawned process (proc.spawn).
type ProcSpawnResp struct {
	ProcID string `json:"proc_id"`
}

// ProcWriteReq sends base64-encoded binary bytes to a spawned process's stdin (proc.write).
type ProcWriteReq struct {
	SandboxID string `json:"sandbox_id"`
	ProcID    string `json:"proc_id"`
	DataB64   string `json:"data_b64"`
}

// ProcWriteResp acknowledges bytes written to a spawned process's stdin (proc.write).
type ProcWriteResp struct {
	BytesWritten int `json:"bytes_written"`
}

// ProcCloseStdinReq closes the stdin pipe of a spawned process (proc.close_stdin).
type ProcCloseStdinReq struct {
	SandboxID string `json:"sandbox_id"`
	ProcID    string `json:"proc_id"`
}

// ProcCloseStdinResp acknowledges closing stdin on a spawned process (proc.close_stdin).
type ProcCloseStdinResp struct{}

// ProcKillReq delivers a signal ("SIGTERM", "SIGKILL", or "SIGINT"; empty
// defaults to "SIGTERM") to a spawned process (proc.kill).
// SIGINT and SIGTERM deliver the signal without stopping stdout/stderr
// forwarding so processes that trap SIGINT or flush final output on SIGTERM
// continue streaming until exit. SIGKILL terminates immediately and stops
// stdout forwarding.
type ProcKillReq struct {
	SandboxID string `json:"sandbox_id"`
	ProcID    string `json:"proc_id"`
	Signal    string `json:"signal,omitempty"`
}

// ProcKillResp acknowledges a proc.kill request.
type ProcKillResp struct{}

// ProcCreditReq grants additional stdout flow-control credit bytes to a spawned process (proc.credit).
type ProcCreditReq struct {
	SandboxID string `json:"sandbox_id"`
	ProcID    string `json:"proc_id"`
	Bytes     int    `json:"bytes"`
}

// ProcCreditResp reports the updated stdout credit window after granting credits (proc.credit).
type ProcCreditResp struct {
	WindowBytes int `json:"window_bytes,omitempty"`
}

// ProcOutputNotif is a server-to-client notification carrying ordered base64 stdout or stderr
// bytes from a spawned process (proc.stdout, proc.stderr).
type ProcOutputNotif struct {
	SandboxID string `json:"sandbox_id"`
	ProcID    string `json:"proc_id"`
	Seq       uint64 `json:"seq,omitempty"`
	DataB64   string `json:"data_b64"`
}

// ProcExitNotif is a server-to-client notification signaling spawned process exit (proc.exit).
type ProcExitNotif struct {
	SandboxID string `json:"sandbox_id"`
	ProcID    string `json:"proc_id"`
	ExitCode  int    `json:"exit_code"`
	Error     string `json:"error,omitempty"`
}

// NormalizeProcSignal validates and normalizes an optional proc.kill signal name
// to one of "SIGTERM", "SIGKILL", or "SIGINT". Empty defaults to "SIGTERM".
func NormalizeProcSignal(sig string) (string, error) {
	switch strings.ToUpper(strings.TrimSpace(sig)) {
	case "", "TERM", "SIGTERM":
		return "SIGTERM", nil
	case "KILL", "SIGKILL":
		return "SIGKILL", nil
	case "INT", "SIGINT":
		return "SIGINT", nil
	default:
		return "", fmt.Errorf("%w: unsupported proc.kill signal %q (expected SIGTERM, SIGKILL, or SIGINT)", ErrInvalidParams, sig)
	}
}
