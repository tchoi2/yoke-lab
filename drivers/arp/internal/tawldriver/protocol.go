// Package tawldriver implements a thin hosted Agent Resource Plane (ARP)
// sandbox driver speaking the published tawl.sandbox.driver/v1 NDJSON
// JSON-RPC 2.0 protocol over stdio on top of the scalesandbox Go SDK.
//
// This package intentionally has zero Go imports of tawl; all wire types,
// framing, and protocol handlers are implemented natively against the
// published tawl.sandbox.driver/v1 specification.
package tawldriver

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// ProtocolVersion is the exact wire protocol identifier negotiated in driver.handshake.
	ProtocolVersion = "tawl.sandbox.driver/v1"

	// DriverName identifies this driver in driver.handshake responses.
	DriverName = "arp"

	// DefaultDriverVersion is the semantic version reported by this driver.
	DefaultDriverVersion = "0.1.0"

	// DefaultKeepaliveIntervalSec is the recommended keepalive cadence advertised in handshake.
	DefaultKeepaliveIntervalSec = 60

	// DefaultMaxFrameBytes bounds a single NDJSON JSON-RPC 2.0 line (64 MiB).
	DefaultMaxFrameBytes = 64 * 1024 * 1024

	// MaxEgressProfileLen bounds named network.egress_profile identifiers.
	MaxEgressProfileLen = 128
)

// RPC method names defined by tawl.sandbox.driver/v1.
const (
	MethodDriverHandshake = "driver.handshake"

	MethodSandboxCreate  = "sandbox.create"
	MethodSandboxStatus  = "sandbox.status"
	MethodSandboxDestroy = "sandbox.destroy"
	MethodSandboxSuspend = "sandbox.suspend"
	MethodSandboxResume  = "sandbox.resume"

	MethodExecRun = "exec.run"

	MethodFSRead     = "fs.read"
	MethodFSWrite    = "fs.write"
	MethodFSEdit     = "fs.edit"
	MethodFSUpload   = "fs.upload"
	MethodFSDownload = "fs.download"

	MethodPTYOpen   = "pty.open"
	MethodPTYWrite  = "pty.write"
	MethodPTYResize = "pty.resize"
	MethodPTYClose  = "pty.close"

	MethodStreamKeepalive = "stream.keepalive"
	MethodStreamAttach    = "stream.attach"
)

// Server-to-client notification method names.
const (
	NotifyPTYOutput       = "pty.output"
	NotifyPTYExit         = "pty.exit"
	NotifySandboxState    = "sandbox.state"
	NotifyStreamKeepalive = "stream.keepalive"
)

// Canonical authoritative sandbox lifecycle states.
const (
	StateRunning   = "running"
	StateStopped   = "stopped"
	StateCrashed   = "crashed"
	StateSuspended = "suspended"
	StateUnknown   = "unknown"
)

// Canonical attestation provenance sources defined by tawl.sandbox.driver/v1.
const (
	AttestationSourceControlPlane = "control_plane"
	AttestationSourceDriverProbe  = "driver_probe"
)

// Informational path policy enforcement postures advertised in Capabilities.PathPolicy.
const (
	PathPolicyNone     = "none"
	PathPolicyROMounts = "ro_mounts"
	PathPolicyEnforced = "enforced"
)

// JSON-RPC 2.0 standard and tawl.sandbox.driver/v1 error codes.
const (
	CodeParseError     = -32700
	CodeInvalidRequest = -32600
	CodeMethodNotFound = -32601
	CodeInvalidParams  = -32602
	CodeInternalError  = -32603

	CodeUnsupportedVersion    = -32001
	CodeNotSupported          = -32002
	CodeNotFound              = -32003
	CodeInsufficientIsolation = -32004
	CodePathViolation         = -32005
	CodeLimitExceeded         = -32006
	CodeSecretRejected        = -32007
)

// Sentinel errors mapped to tawl.sandbox.driver/v1 JSON-RPC error codes.
var (
	ErrInvalidParams         = errors.New("invalid method parameters")
	ErrUnsupportedVersion    = errors.New("unsupported protocol version")
	ErrNotSupported          = errors.New("operation not supported")
	ErrNotFound              = errors.New("resource not found")
	ErrInsufficientIsolation = errors.New("insufficient sandbox isolation")
	ErrPathViolation         = errors.New("workspace path policy violation")
	ErrLimitExceeded         = errors.New("message or transfer limit exceeded")
	ErrSecretRejected        = errors.New("forbidden credential environment variable rejected")
)

// RPCError represents a JSON-RPC 2.0 error object.
type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

func (e *RPCError) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("jsonrpc error %d: %s", e.Code, e.Message)
}

// Unwrap maps well-known protocol codes back to sentinel errors.
func (e *RPCError) Unwrap() error {
	if e == nil {
		return nil
	}
	switch e.Code {
	case CodeInvalidParams:
		return ErrInvalidParams
	case CodeUnsupportedVersion:
		return ErrUnsupportedVersion
	case CodeNotSupported:
		return ErrNotSupported
	case CodeNotFound:
		return ErrNotFound
	case CodeInsufficientIsolation:
		return ErrInsufficientIsolation
	case CodePathViolation:
		return ErrPathViolation
	case CodeLimitExceeded:
		return ErrLimitExceeded
	case CodeSecretRejected:
		return ErrSecretRejected
	default:
		return nil
	}
}

// ToRPCError translates any Go error into a JSON-RPC 2.0 RPCError.
func ToRPCError(err error) *RPCError {
	if err == nil {
		return nil
	}
	var wire *RPCError
	if errors.As(err, &wire) {
		return wire
	}
	switch {
	case errors.Is(err, ErrInvalidParams):
		return &RPCError{Code: CodeInvalidParams, Message: err.Error()}
	case errors.Is(err, ErrUnsupportedVersion):
		return &RPCError{Code: CodeUnsupportedVersion, Message: err.Error()}
	case errors.Is(err, ErrNotSupported):
		return &RPCError{Code: CodeNotSupported, Message: err.Error()}
	case errors.Is(err, ErrNotFound):
		return &RPCError{Code: CodeNotFound, Message: err.Error()}
	case errors.Is(err, ErrInsufficientIsolation):
		return &RPCError{Code: CodeInsufficientIsolation, Message: err.Error()}
	case errors.Is(err, ErrPathViolation):
		return &RPCError{Code: CodePathViolation, Message: err.Error()}
	case errors.Is(err, ErrLimitExceeded):
		return &RPCError{Code: CodeLimitExceeded, Message: err.Error()}
	case errors.Is(err, ErrSecretRejected):
		return &RPCError{Code: CodeSecretRejected, Message: err.Error()}
	default:
		return &RPCError{Code: CodeInternalError, Message: err.Error()}
	}
}

// IsolationRank converts an isolation level ("I0".."I4") into an ordinal rank.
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

// Capabilities declares optional and standard methods supported by this driver.
type Capabilities struct {
	Exec                      bool   `json:"exec"`
	Upload                    bool   `json:"upload"`
	Download                  bool   `json:"download"`
	PTY                       bool   `json:"pty"`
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

// HandshakeReq is the request payload for driver.handshake.
type HandshakeReq struct {
	ProtocolVersion string `json:"protocol_version"`
	ClientName      string `json:"client_name,omitempty"`
	ClientVersion   string `json:"client_version,omitempty"`
}

// HandshakeResp is the response payload for driver.handshake.
type HandshakeResp struct {
	ProtocolVersion      string       `json:"protocol_version"`
	Name                 string       `json:"name"`
	DriverVersion        string       `json:"driver_version"`
	IsolationLevels      []string     `json:"isolation_levels"`
	Capabilities         Capabilities `json:"capabilities"`
	KeepaliveIntervalSec int          `json:"keepalive_interval_sec"`
}

// ResourceLimits specifies requested compute and storage bounds for sandbox.create.
type ResourceLimits struct {
	MaxPIDs           int64 `json:"max_pids,omitempty"`
	MaxMemoryBytes    int64 `json:"max_memory_bytes,omitempty"`
	MaxCPUPercent     int   `json:"max_cpu_percent,omitempty"`
	MaxFileSizeBytes  int64 `json:"max_file_size_bytes,omitempty"`
	MaxWorkspaceBytes int64 `json:"max_workspace_bytes,omitempty"`
	TmpfsSizeBytes    int64 `json:"tmpfs_size_bytes,omitempty"`
}

// NetworkConfig specifies requested egress restrictions for sandbox.create.
type NetworkConfig struct {
	BlockDirectEgress         bool     `json:"block_direct_egress,omitempty"`
	BlockHostLoopback         bool     `json:"block_host_loopback,omitempty"`
	EgressProfile             string   `json:"egress_profile,omitempty"`
	AllowedDomains            []string `json:"allowed_domains,omitempty"`
	DelegateEgressCredentials bool     `json:"delegate_egress_credentials,omitempty"`
}

// CreateSandboxReq is the request payload for sandbox.create.
type CreateSandboxReq struct {
	SandboxID    string            `json:"sandbox_id,omitempty"`
	MinIsolation string            `json:"min_isolation,omitempty"`
	WorkDir      string            `json:"work_dir,omitempty"`
	ROPaths      []string          `json:"ro_paths,omitempty"`
	DeniedPaths  []string          `json:"denied_paths,omitempty"`
	Limits       ResourceLimits    `json:"limits,omitempty"`
	Network      NetworkConfig     `json:"network,omitempty"`
	Env          map[string]string `json:"env,omitempty"`
}

// Attestation reports provenance for a sandbox's realized isolation posture.
type Attestation struct {
	Source      string    `json:"source"`
	Tier        string    `json:"tier,omitempty"`
	Runtime     string    `json:"runtime,omitempty"`
	WorkloadRef string    `json:"workload_ref,omitempty"`
	VerifiedAt  time.Time `json:"verified_at,omitempty"`
}

// CreateSandboxResp is the response payload for sandbox.create.
type CreateSandboxResp struct {
	SandboxID         string       `json:"sandbox_id"`
	RealizedIsolation string       `json:"realized_isolation"`
	State             string       `json:"state"`
	RemoteRef         string       `json:"remote_ref,omitempty"`
	WorkDir           string       `json:"work_dir,omitempty"`
	Attestation       *Attestation `json:"attestation,omitempty"`
}

// StatusSandboxReq is the request payload for sandbox.status.
type StatusSandboxReq struct {
	SandboxID string `json:"sandbox_id"`
}

// StatusSandboxResp is the response payload for sandbox.status.
type StatusSandboxResp struct {
	SandboxID   string       `json:"sandbox_id"`
	State       string       `json:"state"`
	ExitCode    *int         `json:"exit_code,omitempty"`
	Detail      string       `json:"detail,omitempty"`
	ObservedAt  time.Time    `json:"observed_at"`
	Attestation *Attestation `json:"attestation,omitempty"`
}

// DestroySandboxReq is the request payload for sandbox.destroy.
type DestroySandboxReq struct {
	SandboxID string `json:"sandbox_id"`
}

// DestroySandboxResp is the response payload for sandbox.destroy.
type DestroySandboxResp struct {
	SandboxID string `json:"sandbox_id"`
	Destroyed bool   `json:"destroyed"`
}

// SuspendSandboxReq is the request payload for sandbox.suspend.
type SuspendSandboxReq struct {
	SandboxID string `json:"sandbox_id"`
}

// SuspendSandboxResp reports post-suspend state.
type SuspendSandboxResp struct {
	SandboxID string `json:"sandbox_id"`
	State     string `json:"state"`
}

// ResumeSandboxReq is the request payload for sandbox.resume.
type ResumeSandboxReq struct {
	SandboxID string `json:"sandbox_id"`
}

// ResumeSandboxResp reports post-resume state.
type ResumeSandboxResp struct {
	SandboxID string `json:"sandbox_id"`
	State     string `json:"state"`
}

// ExecRunReq is the request payload for exec.run.
type ExecRunReq struct {
	SandboxID      string            `json:"sandbox_id"`
	Argv           []string          `json:"argv"`
	Cwd            string            `json:"cwd,omitempty"`
	Env            map[string]string `json:"env,omitempty"`
	TimeoutMS      int64             `json:"timeout_ms,omitempty"`
	StdinB64       string            `json:"stdin_b64,omitempty"`
	MaxOutputBytes int               `json:"max_output_bytes,omitempty"`
}

// ExecRunResp is the response payload for exec.run.
type ExecRunResp struct {
	ExitCode   int    `json:"exit_code"`
	StdoutB64  string `json:"stdout_b64,omitempty"`
	StderrB64  string `json:"stderr_b64,omitempty"`
	Truncated  bool   `json:"truncated,omitempty"`
	DurationMS int64  `json:"duration_ms"`
}

// FSReadReq is the request payload for fs.read.
type FSReadReq struct {
	SandboxID string `json:"sandbox_id"`
	Path      string `json:"path"`
	Offset    int64  `json:"offset,omitempty"`
	Limit     int64  `json:"limit,omitempty"`
}

// FSReadResp is the response payload for fs.read.
type FSReadResp struct {
	DataB64   string `json:"data_b64,omitempty"`
	Size      int64  `json:"size"`
	Truncated bool   `json:"truncated,omitempty"`
	Mode      uint32 `json:"mode,omitempty"`
}

// FSWriteReq is the request payload for fs.write.
type FSWriteReq struct {
	SandboxID  string `json:"sandbox_id"`
	Path       string `json:"path"`
	DataB64    string `json:"data_b64,omitempty"`
	Mode       uint32 `json:"mode,omitempty"`
	CreateDirs bool   `json:"create_dirs,omitempty"`
}

// FSWriteResp is the response payload for fs.write.
type FSWriteResp struct {
	BytesWritten int64  `json:"bytes_written"`
	SHA256       string `json:"sha256"`
}

// FSEditOp describes one exact text replacement in fs.edit.
type FSEditOp struct {
	OldText    string `json:"old_text"`
	NewText    string `json:"new_text"`
	ReplaceAll bool   `json:"replace_all,omitempty"`
}

// FSEditReq is the request payload for fs.edit.
type FSEditReq struct {
	SandboxID string     `json:"sandbox_id"`
	Path      string     `json:"path"`
	Edits     []FSEditOp `json:"edits"`
}

// FSEditResp is the response payload for fs.edit.
type FSEditResp struct {
	Replacements int    `json:"replacements"`
	BytesWritten int64  `json:"bytes_written"`
	SHA256       string `json:"sha256"`
}

// FSUploadReq is the request payload for fs.upload.
type FSUploadReq struct {
	SandboxID string `json:"sandbox_id"`
	DestPath  string `json:"dest_path"`
	DataB64   string `json:"data_b64"`
	Mode      uint32 `json:"mode,omitempty"`
	SHA256    string `json:"sha256,omitempty"`
	IsBundle  bool   `json:"is_bundle,omitempty"`
}

// FSUploadResp is the response payload for fs.upload.
type FSUploadResp struct {
	DestPath     string `json:"dest_path"`
	BytesWritten int64  `json:"bytes_written"`
	SHA256       string `json:"sha256"`
}

// FSDownloadReq is the request payload for fs.download.
type FSDownloadReq struct {
	SandboxID           string   `json:"sandbox_id"`
	Paths               []string `json:"paths,omitempty"`
	AsGitBundle         bool     `json:"as_git_bundle,omitempty"`
	BaseRef             string   `json:"base_ref,omitempty"`
	IncludeGitInternals bool     `json:"include_git_internals,omitempty"`
	IgnoreDirs          []string `json:"ignore_dirs,omitempty"`
	MaxBytes            int64    `json:"max_bytes,omitempty"`
}

// DownloadEntry describes one non-symlink-followed filesystem entry returned by fs.download.
type DownloadEntry struct {
	Path          string `json:"path"`
	Kind          string `json:"kind"` // "file" | "symlink" | "dir" | "other"
	Mode          uint32 `json:"mode,omitempty"`
	DataB64       string `json:"data_b64,omitempty"`
	SymlinkTarget string `json:"symlink_target,omitempty"`
	SHA256        string `json:"sha256,omitempty"`
}

// FSDownloadResp is the response payload for fs.download.
type FSDownloadResp struct {
	DataB64   string          `json:"data_b64,omitempty"`
	Entries   []DownloadEntry `json:"entries,omitempty"`
	SHA256    string          `json:"sha256,omitempty"`
	Truncated bool            `json:"truncated,omitempty"`
}

// PTYOpenReq is the request payload for pty.open.
type PTYOpenReq struct {
	SandboxID string            `json:"sandbox_id"`
	Argv      []string          `json:"argv,omitempty"`
	Cwd       string            `json:"cwd,omitempty"`
	Env       map[string]string `json:"env,omitempty"`
	Cols      int               `json:"cols,omitempty"`
	Rows      int               `json:"rows,omitempty"`
}

// PTYOpenResp is the response payload for pty.open.
type PTYOpenResp struct {
	PTYID    string `json:"pty_id"`
	StreamID string `json:"stream_id,omitempty"`
}

// PTYWriteReq is the request payload for pty.write.
type PTYWriteReq struct {
	SandboxID string `json:"sandbox_id"`
	PTYID     string `json:"pty_id"`
	DataB64   string `json:"data_b64"`
}

// PTYWriteResp is the response payload for pty.write.
type PTYWriteResp struct {
	BytesWritten int `json:"bytes_written"`
}

// PTYResizeReq is the request payload for pty.resize.
type PTYResizeReq struct {
	SandboxID string `json:"sandbox_id"`
	PTYID     string `json:"pty_id"`
	Cols      int    `json:"cols"`
	Rows      int    `json:"rows"`
}

// PTYResizeResp is the response payload for pty.resize.
type PTYResizeResp struct{}

// PTYCloseReq is the request payload for pty.close.
type PTYCloseReq struct {
	SandboxID string `json:"sandbox_id"`
	PTYID     string `json:"pty_id"`
}

// PTYCloseResp is the response payload for pty.close.
type PTYCloseResp struct{}

// PTYOutputNotif is emitted as a pty.output notification.
type PTYOutputNotif struct {
	SandboxID string `json:"sandbox_id"`
	PTYID     string `json:"pty_id"`
	StreamID  string `json:"stream_id,omitempty"`
	Seq       uint64 `json:"seq,omitempty"`
	DataB64   string `json:"data_b64"`
}

// PTYExitNotif is emitted as a pty.exit notification.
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

// KeepaliveReq is the request payload for stream.keepalive.
type KeepaliveReq struct {
	Seq    uint64    `json:"seq"`
	SentAt time.Time `json:"sent_at"`
}

// KeepaliveResp is the response payload for stream.keepalive.
type KeepaliveResp struct {
	Seq        uint64    `json:"seq"`
	ReceivedAt time.Time `json:"received_at"`
}

// KeepaliveNotif is a server-to-client keepalive notification (stream.keepalive).
type KeepaliveNotif struct {
	Seq    uint64    `json:"seq"`
	SentAt time.Time `json:"sent_at"`
}
