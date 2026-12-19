package sandboxdriver

// Direction identifies which peer initiates a JSON-RPC 2.0 method or notification.
type Direction string

const (
	// DirectionClientToServer indicates a message sent from the Zone 1 control plane
	// to the out-of-process sandbox driver.
	DirectionClientToServer Direction = "client-to-server"

	// DirectionServerToClient indicates a message sent from the out-of-process
	// sandbox driver to the Zone 1 control plane.
	DirectionServerToClient Direction = "server-to-client"
)

// MethodSpec describes one JSON-RPC 2.0 request/response method in the
// published yoke.sandbox.driver/v1 wire specification.
type MethodSpec struct {
	Name       string
	Direction  Direction
	Summary    string
	ParamsType any
	ResultType any
	Errors     []string
	Capability string
}

// NotificationSpec describes one JSON-RPC 2.0 notification in the published
// yoke.sandbox.driver/v1 wire specification.
type NotificationSpec struct {
	Name        string
	Direction   Direction
	Summary     string
	PayloadType any
	Capability  string
}

// ErrorSpec describes one JSON-RPC 2.0 error code in the published
// yoke.sandbox.driver/v1 wire specification.
type ErrorSpec struct {
	Code    int
	Name    string
	Summary string
}

var protocolMethods = []MethodSpec{
	{
		Name:       MethodDriverHandshake,
		Direction:  DirectionClientToServer,
		Summary:    "Negotiate protocol version and driver capabilities.",
		ParamsType: HandshakeReq{},
		ResultType: HandshakeResp{},
		Errors:     []string{"InvalidParams", "UnsupportedVersion", "Internal"},
	},
	{
		Name:       MethodSandboxCreate,
		Direction:  DirectionClientToServer,
		Summary:    "Provision a remote sandbox.",
		ParamsType: CreateSandboxReq{},
		ResultType: CreateSandboxResp{},
		Errors:     []string{"InvalidParams", "NotSupported", "InsufficientIsolation", "PathViolation", "LimitExceeded", "SecretRejected", "Internal"},
	},
	{
		Name:       MethodSandboxStatus,
		Direction:  DirectionClientToServer,
		Summary:    "Query authoritative sandbox state.",
		ParamsType: StatusSandboxReq{},
		ResultType: StatusSandboxResp{},
		Errors:     []string{"InvalidParams", "NotFound", "Internal"},
	},
	{
		Name:       MethodSandboxDestroy,
		Direction:  DirectionClientToServer,
		Summary:    "Idempotently tear down a remote sandbox.",
		ParamsType: DestroySandboxReq{},
		ResultType: DestroySandboxResp{},
		Errors:     []string{"InvalidParams", "Internal"},
	},
	{
		Name:       MethodSandboxList,
		Direction:  DirectionClientToServer,
		Summary:    "List driver-managed remote sandboxes in the driver's configured scope.",
		ParamsType: ListSandboxesReq{},
		ResultType: ListSandboxesResp{},
		Errors:     []string{"InvalidParams", "NotSupported", "Internal"},
		Capability: "sandbox_list",
	},
	{
		Name:       MethodSandboxSuspend,
		Direction:  DirectionClientToServer,
		Summary:    "Suspend a running sandbox, or demote a suspended sandbox to a lower sleep tier.",
		ParamsType: SuspendSandboxReq{},
		ResultType: SuspendSandboxResp{},
		Errors:     []string{"InvalidParams", "NotSupported", "NotFound", "StateLost", "LimitExceeded", "Internal"},
		Capability: "suspend_resume",
	},
	{
		Name:       MethodSandboxResume,
		Direction:  DirectionClientToServer,
		Summary:    "Resume a suspended sandbox.",
		ParamsType: ResumeSandboxReq{},
		ResultType: ResumeSandboxResp{},
		Errors:     []string{"InvalidParams", "NotSupported", "NotFound", "StateLost", "StateCorrupt", "StateUnclean", "Internal"},
		Capability: "suspend_resume",
	},
	{
		Name:       MethodExecRun,
		Direction:  DirectionClientToServer,
		Summary:    "Execute a bounded command inside a sandbox.",
		ParamsType: ExecRunReq{},
		ResultType: ExecRunResp{},
		Errors:     []string{"InvalidParams", "NotSupported", "NotFound", "LimitExceeded", "SecretRejected", "Timeout", "Internal"},
		Capability: "exec",
	},
	{
		Name:       MethodFSRead,
		Direction:  DirectionClientToServer,
		Summary:    "Read a bounded file slice inside a sandbox.",
		ParamsType: FSReadReq{},
		ResultType: FSReadResp{},
		Errors:     []string{"InvalidParams", "NotFound", "PathViolation", "LimitExceeded", "Internal"},
	},
	{
		Name:       MethodFSWrite,
		Direction:  DirectionClientToServer,
		Summary:    "Atomically create or overwrite a file inside a sandbox.",
		ParamsType: FSWriteReq{},
		ResultType: FSWriteResp{},
		Errors:     []string{"InvalidParams", "NotFound", "PathViolation", "LimitExceeded", "Internal"},
	},
	{
		Name:       MethodFSEdit,
		Direction:  DirectionClientToServer,
		Summary:    "Apply targeted text replacements to a file inside a sandbox.",
		ParamsType: FSEditReq{},
		ResultType: FSEditResp{},
		Errors:     []string{"InvalidParams", "NotFound", "PathViolation", "LimitExceeded", "Internal"},
	},
	{
		Name:       MethodFSUpload,
		Direction:  DirectionClientToServer,
		Summary:    "Transfer a bounded file or git bundle into a sandbox.",
		ParamsType: FSUploadReq{},
		ResultType: FSUploadResp{},
		Errors:     []string{"InvalidParams", "NotSupported", "NotFound", "PathViolation", "LimitExceeded", "Internal"},
		Capability: "upload",
	},
	{
		Name:       MethodFSDownload,
		Direction:  DirectionClientToServer,
		Summary:    "Download files, a workspace snapshot, or a git bundle.",
		ParamsType: FSDownloadReq{},
		ResultType: FSDownloadResp{},
		Errors:     []string{"InvalidParams", "NotSupported", "NotFound", "PathViolation", "LimitExceeded", "Internal"},
		Capability: "download",
	},
	{
		Name:       MethodFSManifest,
		Direction:  DirectionClientToServer,
		Summary:    "Walk a workspace without following symlinks and return entry metadata and SHA-256 digests without file payload bytes.",
		ParamsType: FSManifestReq{},
		ResultType: FSManifestResp{},
		Errors:     []string{"InvalidParams", "NotSupported", "NotFound", "PathViolation", "LimitExceeded", "Internal"},
		Capability: "manifest",
	},
	{
		Name:       MethodPTYOpen,
		Direction:  DirectionClientToServer,
		Summary:    "Open an interactive PTY stream over the driver RPC transport.",
		ParamsType: PTYOpenReq{},
		ResultType: PTYOpenResp{},
		Errors:     []string{"InvalidParams", "NotSupported", "NotFound", "SecretRejected", "Internal"},
		Capability: "pty",
	},
	{
		Name:       MethodPTYWrite,
		Direction:  DirectionClientToServer,
		Summary:    "Send base64-encoded terminal input bytes to a PTY.",
		ParamsType: PTYWriteReq{},
		ResultType: PTYWriteResp{},
		Errors:     []string{"InvalidParams", "NotSupported", "NotFound", "LimitExceeded", "Internal"},
		Capability: "pty",
	},
	{
		Name:       MethodPTYResize,
		Direction:  DirectionClientToServer,
		Summary:    "Update terminal dimensions on an active PTY.",
		ParamsType: PTYResizeReq{},
		ResultType: PTYResizeResp{},
		Errors:     []string{"InvalidParams", "NotSupported", "NotFound", "Internal"},
		Capability: "pty",
	},
	{
		Name:       MethodPTYClose,
		Direction:  DirectionClientToServer,
		Summary:    "Close an interactive PTY stream.",
		ParamsType: PTYCloseReq{},
		ResultType: PTYCloseResp{},
		Errors:     []string{"InvalidParams", "NotSupported", "NotFound", "Internal"},
		Capability: "pty",
	},
	{
		Name:       MethodProcSpawn,
		Direction:  DirectionClientToServer,
		Summary:    "Spawn a long-lived, binary-safe, bidirectional stdio process inside a sandbox.",
		ParamsType: ProcSpawnReq{},
		ResultType: ProcSpawnResp{},
		Errors:     []string{"InvalidParams", "NotSupported", "NotFound", "PathViolation", "LimitExceeded", "SecretRejected", "Internal"},
		Capability: "proc_spawn",
	},
	{
		Name:       MethodProcWrite,
		Direction:  DirectionClientToServer,
		Summary:    "Write base64-encoded binary bytes to a spawned process's stdin.",
		ParamsType: ProcWriteReq{},
		ResultType: ProcWriteResp{},
		Errors:     []string{"InvalidParams", "NotSupported", "NotFound", "LimitExceeded", "Internal"},
		Capability: "proc_spawn",
	},
	{
		Name:       MethodProcCloseStdin,
		Direction:  DirectionClientToServer,
		Summary:    "Close stdin on a spawned process.",
		ParamsType: ProcCloseStdinReq{},
		ResultType: ProcCloseStdinResp{},
		Errors:     []string{"InvalidParams", "NotSupported", "NotFound", "Internal"},
		Capability: "proc_spawn",
	},
	{
		Name:       MethodProcKill,
		Direction:  DirectionClientToServer,
		Summary:    "Deliver SIGTERM, SIGINT, or SIGKILL to a spawned process (SIGINT/SIGTERM keep stdout/stderr forwarding active until exit; SIGKILL stops forwarding immediately).",
		ParamsType: ProcKillReq{},
		ResultType: ProcKillResp{},
		Errors:     []string{"InvalidParams", "NotSupported", "NotFound", "Internal"},
		Capability: "proc_spawn",
	},
	{
		Name:       MethodProcCredit,
		Direction:  DirectionClientToServer,
		Summary:    "Grant additional stdout flow-control credit bytes to a spawned process.",
		ParamsType: ProcCreditReq{},
		ResultType: ProcCreditResp{},
		Errors:     []string{"InvalidParams", "NotSupported", "NotFound", "LimitExceeded", "Internal"},
		Capability: "proc_spawn",
	},
	{
		Name:       MethodStreamAttach,
		Direction:  DirectionClientToServer,
		Summary:    "Attach or resume an ordered PTY notification stream.",
		ParamsType: StreamAttachReq{},
		ResultType: StreamAttachResp{},
		Errors:     []string{"InvalidParams", "NotSupported", "NotFound", "Internal"},
		Capability: "stream_resume",
	},
	{
		Name:       MethodStreamKeepalive,
		Direction:  DirectionClientToServer,
		Summary:    "Application-level keepalive heartbeat.",
		ParamsType: KeepaliveReq{},
		ResultType: KeepaliveResp{},
		Errors:     []string{"InvalidParams", "Internal"},
	},
}

var protocolNotifications = []NotificationSpec{
	{
		Name:        NotifyPTYOutput,
		Direction:   DirectionServerToClient,
		Summary:     "Ordered base64 PTY output chunk.",
		PayloadType: PTYOutputNotif{},
		Capability:  "pty",
	},
	{
		Name:        NotifyPTYExit,
		Direction:   DirectionServerToClient,
		Summary:     "Terminal exit status for an active PTY.",
		PayloadType: PTYExitNotif{},
		Capability:  "pty",
	},
	{
		Name:        NotifyProcStdout,
		Direction:   DirectionServerToClient,
		Summary:     "Ordered binary-safe base64 stdout chunk from a spawned process.",
		PayloadType: ProcOutputNotif{},
		Capability:  "proc_spawn",
	},
	{
		Name:        NotifyProcStderr,
		Direction:   DirectionServerToClient,
		Summary:     "Ordered bounded base64 stderr chunk from a spawned process.",
		PayloadType: ProcOutputNotif{},
		Capability:  "proc_spawn",
	},
	{
		Name:        NotifyProcExit,
		Direction:   DirectionServerToClient,
		Summary:     "Terminal exit status for a spawned process.",
		PayloadType: ProcExitNotif{},
		Capability:  "proc_spawn",
	},
	{
		Name:        NotifySandboxState,
		Direction:   DirectionServerToClient,
		Summary:     "Authoritative sandbox state transition, including announced driver-initiated sleep-tier demotion.",
		PayloadType: SandboxStateNotif{},
		Capability:  "push_state",
	},
	{
		Name:        NotifyStreamKeepalive,
		Direction:   DirectionServerToClient,
		Summary:     "Optional server-originated keepalive heartbeat.",
		PayloadType: KeepaliveNotif{},
	},
}

var protocolErrors = []ErrorSpec{
	{Code: ErrCodeParse, Name: "ParseError", Summary: "JSON parse error"},
	{Code: ErrCodeInvalidRequest, Name: "InvalidRequest", Summary: "Invalid JSON-RPC request"},
	{Code: ErrCodeMethodNotFound, Name: "MethodNotFound", Summary: "Method not found"},
	{Code: ErrCodeInvalidParams, Name: "InvalidParams", Summary: ErrInvalidParams.Error()},
	{Code: ErrCodeInternal, Name: "Internal", Summary: "Internal driver error"},
	{Code: ErrCodeUnsupportedVersion, Name: "UnsupportedVersion", Summary: ErrUnsupportedVersion.Error()},
	{Code: ErrCodeNotSupported, Name: "NotSupported", Summary: ErrNotSupported.Error()},
	{Code: ErrCodeNotFound, Name: "NotFound", Summary: ErrNotFound.Error()},
	{Code: ErrCodeInsufficientIsolation, Name: "InsufficientIsolation", Summary: ErrInsufficientIsolation.Error()},
	{Code: ErrCodePathViolation, Name: "PathViolation", Summary: ErrPathViolation.Error()},
	{Code: ErrCodeLimitExceeded, Name: "LimitExceeded", Summary: ErrLimitExceeded.Error()},
	{Code: ErrCodeSecretRejected, Name: "SecretRejected", Summary: ErrSecretRejected.Error()},
	{Code: ErrCodeTimeout, Name: "Timeout", Summary: ErrTimeout.Error()},
	{Code: ErrCodeStateLost, Name: "StateLost", Summary: ErrStateLost.Error()},
	{Code: ErrCodeStateCorrupt, Name: "StateCorrupt", Summary: ErrStateCorrupt.Error()},
	{Code: ErrCodeStateUnclean, Name: "StateUnclean", Summary: ErrStateUnclean.Error()},
}

// ProtocolMethods returns a defensive copy of the canonical RPC method registry
// for yoke.sandbox.driver/v1.
func ProtocolMethods() []MethodSpec {
	out := make([]MethodSpec, len(protocolMethods))
	for i, m := range protocolMethods {
		if len(m.Errors) > 0 {
			errs := make([]string, len(m.Errors))
			copy(errs, m.Errors)
			m.Errors = errs
		}
		out[i] = m
	}
	return out
}

// ProtocolNotifications returns a defensive copy of the canonical notification
// registry for yoke.sandbox.driver/v1.
func ProtocolNotifications() []NotificationSpec {
	out := make([]NotificationSpec, len(protocolNotifications))
	copy(out, protocolNotifications)
	return out
}

// ProtocolErrors returns a defensive copy of the canonical error code registry
// for yoke.sandbox.driver/v1.
func ProtocolErrors() []ErrorSpec {
	out := make([]ErrorSpec, len(protocolErrors))
	copy(out, protocolErrors)
	return out
}
