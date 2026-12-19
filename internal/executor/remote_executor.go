package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/tchoi2/yoke/internal/boundedout"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

const (
	defaultWireExecCapBytes = 4 * 1024 * 1024
	maxPTYStreamBufBytes    = 4 * 1024 * 1024
)

// RemoteExecutorOption configures a RemoteExecutor.
type RemoteExecutorOption func(*RemoteExecutor)

// WithDefaultOutputCapBytes overrides the default 32 KiB 25% head / 75% tail cap on Exec.
func WithDefaultOutputCapBytes(n int) RemoteExecutorOption {
	return func(r *RemoteExecutor) {
		if n > 0 {
			r.defaultOutputCap = n
		}
	}
}

// WithGatewayCAPath sets the driver-reported egress gateway CA bundle path
// (from EffectiveEgress.GatewayCAPath). When non-empty, Exec and PTYAttach
// inject GIT_SSL_CAINFO=<path> unless explicitly provided by the caller so git
// trusts the egress gateway MITM CA bundle.
func WithGatewayCAPath(caPath string) RemoteExecutorOption {
	return func(r *RemoteExecutor) {
		r.gatewayCAPath = strings.TrimSpace(caPath)
	}
}

// WithBeforeRPCCheck installs a pre-flight guard called before every RPC sent
// by RemoteExecutor and any PTYStream it opens. Returning a non-nil error fails
// the call closed without putting any bytes on the wire (used by remote.Provider
// to enforce the suspended-sandbox RPC allowlist, proposal 6.2).
func WithBeforeRPCCheck(fn func(method string) error) RemoteExecutorOption {
	return func(r *RemoteExecutor) {
		r.beforeRPC = fn
	}
}

// RemoteExecutor implements Contract C2 (WorkspaceExecutor) over an out-of-process
// pkg/sandboxdriver.Client. Keepalives (60–120s in production) are maintained by the
// underlying client, and every operation fails closed with ErrDriverLost if the driver
// subprocess exits unexpectedly.
type RemoteExecutor struct {
	client           *sandboxdriver.Client
	sandboxID        string
	defaultOutputCap int
	gatewayCAPath    string
	beforeRPC        func(method string) error
}

var (
	_ WorkspaceExecutor = (*RemoteExecutor)(nil)
	_ ManifestExecutor  = (*RemoteExecutor)(nil)
)

// NewRemoteExecutor binds a RemoteExecutor to an active sandboxdriver.Client and sandboxID.
func NewRemoteExecutor(client *sandboxdriver.Client, sandboxID string, opts ...RemoteExecutorOption) (*RemoteExecutor, error) {
	if client == nil {
		return nil, errors.New("remote executor requires non-nil sandboxdriver.Client")
	}
	sandboxID = strings.TrimSpace(sandboxID)
	if sandboxID == "" {
		return nil, errors.New("remote executor requires non-empty sandboxID")
	}
	if !client.Alive() {
		if err := client.Err(); err != nil {
			return nil, err
		}
		return nil, ErrDriverLost
	}
	r := &RemoteExecutor{
		client:           client,
		sandboxID:        sandboxID,
		defaultOutputCap: DefaultOutputCapBytes,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(r)
		}
	}
	return r, nil
}

// SandboxID returns the remote sandbox identifier bound to this executor.
func (r *RemoteExecutor) SandboxID() string {
	return r.sandboxID
}

// SupportsGitWorkspace reports whether the backing sandbox driver supports git
// workspace operations (as_git_bundle and include_git_internals). Unlike
// remote.Provider.SupportsGitWorkspace (which fails closed pre-connect), this
// method defaults to true when HandshakeInfo is unavailable to preserve backward
// compatibility for direct stream-backed clients that omit driver.handshake,
// returning false only when a driver explicitly advertises git_workspace=false.
func (r *RemoteExecutor) SupportsGitWorkspace() bool {
	if r == nil || r.client == nil {
		return true
	}
	if hs, ok := r.client.HandshakeInfo(); ok {
		return hs.Capabilities.SupportsGitWorkspace()
	}
	return true
}

// SupportsManifest reports whether the backing sandbox driver advertises the
// optional two-phase fs.manifest capability.
func (r *RemoteExecutor) SupportsManifest() bool {
	if r == nil || r.client == nil {
		return false
	}
	if hs, ok := r.client.HandshakeInfo(); ok {
		return hs.Capabilities.Manifest
	}
	return false
}

// withGitTerminalPromptDisabled returns a shallow copy of env with
// GIT_TERMINAL_PROMPT=0 set unless the caller explicitly provided a value.
// This ensures git fails fast on missing gateway routes instead of hanging for
// interactive credentials. It never configures any git credential helper.
func withGitTerminalPromptDisabled(env map[string]string) map[string]string {
	out := make(map[string]string, len(env)+1)
	for k, v := range env {
		out[k] = v
	}
	if _, ok := out["GIT_TERMINAL_PROMPT"]; !ok {
		out["GIT_TERMINAL_PROMPT"] = "0"
	}
	return out
}

func (r *RemoteExecutor) execEnv(env map[string]string) map[string]string {
	out := withGitTerminalPromptDisabled(env)
	if r != nil && r.gatewayCAPath != "" {
		if _, ok := out["GIT_SSL_CAINFO"]; !ok {
			out["GIT_SSL_CAINFO"] = r.gatewayCAPath
		}
	}
	return out
}

func (r *RemoteExecutor) checkAlive() error {
	if r == nil || r.client == nil {
		return ErrDriverLost
	}
	if !r.client.Alive() {
		if err := r.client.Err(); err != nil {
			return err
		}
		return ErrDriverLost
	}
	return nil
}

func (r *RemoteExecutor) checkRPC(method string) error {
	if err := r.checkAlive(); err != nil {
		return err
	}
	if r.beforeRPC != nil {
		return r.beforeRPC(method)
	}
	return nil
}

func (r *RemoteExecutor) Read(ctx context.Context, req ReadReq) (ReadResp, error) {
	if err := r.checkRPC(sandboxdriver.MethodFSRead); err != nil {
		return ReadResp{}, err
	}
	resp, err := r.client.FSRead(ctx, sandboxdriver.FSReadReq{
		SandboxID: r.sandboxID,
		Path:      req.Path,
		Offset:    req.Offset,
		Limit:     req.Limit,
	})
	if err != nil {
		return ReadResp{}, err
	}
	data, err := base64.StdEncoding.DecodeString(resp.DataB64)
	if err != nil {
		return ReadResp{}, fmt.Errorf("decode fs.read payload: %w", err)
	}
	if req.Limit > 0 && int64(len(data)) > req.Limit {
		return ReadResp{}, fmt.Errorf("%w: remote fs.read returned %d bytes exceeding requested limit %d",
			sandboxdriver.ErrLimitExceeded, len(data), req.Limit)
	}
	return ReadResp{
		Data:      data,
		Size:      resp.Size,
		Truncated: resp.Truncated,
		Mode:      resp.Mode,
	}, nil
}

func (r *RemoteExecutor) Write(ctx context.Context, req WriteReq) (WriteResp, error) {
	if err := r.checkRPC(sandboxdriver.MethodFSWrite); err != nil {
		return WriteResp{}, err
	}
	resp, err := r.client.FSWrite(ctx, sandboxdriver.FSWriteReq{
		SandboxID:  r.sandboxID,
		Path:       req.Path,
		DataB64:    base64.StdEncoding.EncodeToString(req.Data),
		Mode:       req.Mode,
		CreateDirs: req.CreateDirs,
	})
	if err != nil {
		return WriteResp{}, err
	}
	return WriteResp{
		BytesWritten: resp.BytesWritten,
		SHA256:       resp.SHA256,
	}, nil
}

func (r *RemoteExecutor) Edit(ctx context.Context, req EditReq) (EditResp, error) {
	if err := r.checkRPC(sandboxdriver.MethodFSEdit); err != nil {
		return EditResp{}, err
	}
	ops := make([]sandboxdriver.FSEditOp, len(req.Edits))
	for i, e := range req.Edits {
		ops[i] = sandboxdriver.FSEditOp{
			OldText:    e.OldText,
			NewText:    e.NewText,
			ReplaceAll: e.ReplaceAll,
		}
	}
	resp, err := r.client.FSEdit(ctx, sandboxdriver.FSEditReq{
		SandboxID: r.sandboxID,
		Path:      req.Path,
		Edits:     ops,
	})
	if err != nil {
		return EditResp{}, err
	}
	return EditResp{
		Replacements: resp.Replacements,
		BytesWritten: resp.BytesWritten,
		SHA256:       resp.SHA256,
	}, nil
}

func (r *RemoteExecutor) Exec(ctx context.Context, req ExecReq) (ExecResp, error) {
	if err := r.checkRPC(sandboxdriver.MethodExecRun); err != nil {
		return ExecResp{}, err
	}
	if len(req.Argv) == 0 || strings.TrimSpace(req.Argv[0]) == "" {
		return ExecResp{}, errors.New("exec requires non-empty argv")
	}
	if req.SpillID != "" && !boundedout.IsValidSpillID(req.SpillID) {
		return ExecResp{}, fmt.Errorf("%w: invalid spill_id %q", ErrPathViolation, req.SpillID)
	}

	capBytes := req.MaxOutputBytes
	if capBytes <= 0 {
		capBytes = r.defaultOutputCap
	}
	// Allow enough wire bytes for Zone 1's canonical 25% head / 75% tail formatter
	// (and optional spill file) while still bounding driver memory and frame sizes.
	wireMax := capBytes * 4
	if wireMax < 256*1024 {
		wireMax = 256 * 1024
	}
	if wireMax > defaultWireExecCapBytes {
		wireMax = defaultWireExecCapBytes
	}

	var stdinB64 string
	if len(req.Stdin) > 0 {
		stdinB64 = base64.StdEncoding.EncodeToString(req.Stdin)
	}

	resp, err := r.client.ExecRun(ctx, sandboxdriver.ExecRunReq{
		SandboxID:      r.sandboxID,
		Argv:           req.Argv,
		Cwd:            req.Cwd,
		Env:            r.execEnv(req.Env),
		TimeoutMS:      req.Timeout.Milliseconds(),
		StdinB64:       stdinB64,
		MaxOutputBytes: wireMax,
	})
	if err != nil {
		return ExecResp{}, err
	}

	rawOut, err := base64.StdEncoding.DecodeString(resp.StdoutB64)
	if err != nil {
		return ExecResp{}, fmt.Errorf("decode exec.run stdout: %w", err)
	}
	rawErr, err := base64.StdEncoding.DecodeString(resp.StderrB64)
	if err != nil {
		return ExecResp{}, fmt.Errorf("decode exec.run stderr: %w", err)
	}

	boundedOut := boundedout.BoundOutputWithLimit(string(rawOut), req.SpillID, capBytes)
	boundedErr := boundedout.BoundOutputWithLimit(string(rawErr), "", capBytes)

	return ExecResp{
		ExitCode:  resp.ExitCode,
		Stdout:    boundedOut.Text,
		Stderr:    boundedErr.Text,
		Truncated: resp.Truncated || boundedOut.IsTruncated || boundedErr.IsTruncated,
		SpillPath: boundedOut.SpillPath,
		Duration:  time.Duration(resp.DurationMS) * time.Millisecond,
	}, nil
}

func (r *RemoteExecutor) Upload(ctx context.Context, req UploadReq) (UploadResp, error) {
	if err := r.checkRPC(sandboxdriver.MethodFSUpload); err != nil {
		return UploadResp{}, err
	}
	if req.IsBundle && !r.SupportsGitWorkspace() {
		return UploadResp{}, fmt.Errorf("remote sandbox driver does not support git_workspace capability: %w", ErrNotSupported)
	}
	sum := sha256.Sum256(req.Data)
	digest := hex.EncodeToString(sum[:])
	if want := strings.ToLower(strings.TrimSpace(req.SHA256)); want != "" && want != digest {
		return UploadResp{}, fmt.Errorf("upload payload sha256 mismatch: computed %s, caller passed %s", digest, want)
	}

	resp, err := r.client.FSUpload(ctx, sandboxdriver.FSUploadReq{
		SandboxID: r.sandboxID,
		DestPath:  req.DestPath,
		DataB64:   base64.StdEncoding.EncodeToString(req.Data),
		Mode:      req.Mode,
		SHA256:    digest,
		IsBundle:  req.IsBundle,
	})
	if err != nil {
		return UploadResp{}, err
	}
	if strings.TrimSpace(resp.SHA256) == "" || !strings.EqualFold(resp.SHA256, digest) {
		return UploadResp{}, fmt.Errorf("remote upload digest mismatch: driver returned %q, expected %s", resp.SHA256, digest)
	}
	return UploadResp{
		DestPath:     resp.DestPath,
		BytesWritten: resp.BytesWritten,
		SHA256:       digest,
	}, nil
}

func (r *RemoteExecutor) Download(ctx context.Context, req DownloadReq) (DownloadResp, error) {
	if err := r.checkRPC(sandboxdriver.MethodFSDownload); err != nil {
		return DownloadResp{}, err
	}
	if (req.AsGitBundle || req.IncludeGitInternals) && !r.SupportsGitWorkspace() {
		return DownloadResp{}, fmt.Errorf("remote sandbox driver does not support git_workspace capability: %w", ErrNotSupported)
	}
	resp, err := r.client.FSDownload(ctx, sandboxdriver.FSDownloadReq{
		SandboxID:           r.sandboxID,
		Paths:               req.Paths,
		AsGitBundle:         req.AsGitBundle,
		BaseRef:             req.BaseRef,
		IncludeGitInternals: req.IncludeGitInternals,
		IgnoreDirs:          req.IgnoreDirs,
		MaxBytes:            req.MaxBytes,
	})
	if err != nil {
		return DownloadResp{}, err
	}

	out := DownloadResp{
		SHA256:    resp.SHA256,
		Truncated: resp.Truncated,
	}
	var totalDecodedBytes int64
	if resp.DataB64 != "" {
		raw, derr := base64.StdEncoding.DecodeString(resp.DataB64)
		if derr != nil {
			return DownloadResp{}, fmt.Errorf("decode fs.download data: %w", derr)
		}
		totalDecodedBytes += int64(len(raw))
		if req.MaxBytes > 0 && totalDecodedBytes > req.MaxBytes {
			return DownloadResp{}, fmt.Errorf("%w: remote fs.download bundle (%d bytes) exceeds max_bytes %d",
				sandboxdriver.ErrLimitExceeded, totalDecodedBytes, req.MaxBytes)
		}
		if resp.SHA256 != "" {
			sum := sha256.Sum256(raw)
			if got := hex.EncodeToString(sum[:]); !strings.EqualFold(got, resp.SHA256) {
				return DownloadResp{}, fmt.Errorf("download bundle sha256 mismatch: got %s, driver reported %s", got, resp.SHA256)
			}
		}
		out.Data = raw
	}

	if len(resp.Entries) > 0 {
		out.Entries = make([]DownloadEntry, len(resp.Entries))
		for i, e := range resp.Entries {
			de := DownloadEntry{
				Path:          e.Path,
				Kind:          e.Kind,
				Mode:          e.Mode,
				SymlinkTarget: e.SymlinkTarget,
				SHA256:        e.SHA256,
			}
			var raw []byte
			if e.DataB64 != "" {
				var derr error
				raw, derr = base64.StdEncoding.DecodeString(e.DataB64)
				if derr != nil {
					return DownloadResp{}, fmt.Errorf("decode fs.download entry %q: %w", e.Path, derr)
				}
				de.Data = raw
			}
			totalDecodedBytes += int64(len(raw)) + int64(len(e.SymlinkTarget))
			if req.MaxBytes > 0 && totalDecodedBytes > req.MaxBytes {
				return DownloadResp{}, fmt.Errorf("%w: remote fs.download payload (%d bytes) exceeds max_bytes %d",
					sandboxdriver.ErrLimitExceeded, totalDecodedBytes, req.MaxBytes)
			}
			// Always verify claimed SHA-256 on regular files, including empty files (DataB64 == "").
			if e.SHA256 != "" && (e.Kind == "file" || e.DataB64 != "") {
				sum := sha256.Sum256(raw)
				if got := hex.EncodeToString(sum[:]); !strings.EqualFold(got, e.SHA256) {
					return DownloadResp{}, fmt.Errorf("download entry %q sha256 mismatch: got %s, driver reported %s", e.Path, got, e.SHA256)
				}
			}
			out.Entries[i] = de
		}
	}
	return out, nil
}

// Manifest executes a capability-gated metadata-only workspace walk (fs.manifest)
// returning entry metadata and SHA-256 digests without file payload bytes.
func (r *RemoteExecutor) Manifest(ctx context.Context, req ManifestReq) (ManifestResp, error) {
	if err := r.checkRPC(sandboxdriver.MethodFSManifest); err != nil {
		return ManifestResp{}, err
	}
	if !r.SupportsManifest() {
		return ManifestResp{}, fmt.Errorf("remote sandbox driver does not support manifest capability: %w", ErrNotSupported)
	}
	if req.IncludeGitInternals && !r.SupportsGitWorkspace() {
		return ManifestResp{}, fmt.Errorf("remote sandbox driver does not support git_workspace capability: %w", ErrNotSupported)
	}
	resp, err := r.client.FSManifest(ctx, sandboxdriver.FSManifestReq{
		SandboxID:           r.sandboxID,
		Paths:               req.Paths,
		IncludeGitInternals: req.IncludeGitInternals,
		IgnoreDirs:          req.IgnoreDirs,
		MaxEntries:          req.MaxEntries,
	})
	if err != nil {
		return ManifestResp{}, err
	}
	out := ManifestResp{
		Truncated: resp.Truncated,
	}
	if len(resp.Entries) > 0 {
		out.Entries = make([]ManifestEntry, len(resp.Entries))
		for i, e := range resp.Entries {
			out.Entries[i] = ManifestEntry{
				Path:          e.Path,
				Kind:          e.Kind,
				Mode:          e.Mode,
				Size:          e.Size,
				SHA256:        e.SHA256,
				SymlinkTarget: e.SymlinkTarget,
			}
		}
	}
	return out, nil
}

func (r *RemoteExecutor) PTYAttach(ctx context.Context, req PTYAttachReq) (PTYStream, error) {
	if err := r.checkRPC(sandboxdriver.MethodPTYOpen); err != nil {
		return nil, err
	}
	resp, err := r.client.PTYOpen(ctx, sandboxdriver.PTYOpenReq{
		SandboxID: r.sandboxID,
		Argv:      req.Argv,
		Cwd:       req.Cwd,
		Env:       r.execEnv(req.Env),
		Cols:      req.Cols,
		Rows:      req.Rows,
	})
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(resp.PTYID) == "" {
		return nil, errors.New("pty.open returned empty pty_id")
	}

	st := &remotePTYStream{
		client:    r.client,
		sandboxID: r.sandboxID,
		ptyID:     resp.PTYID,
		streamID:  resp.StreamID,
		beforeRPC: r.beforeRPC,
		exitCh:    make(chan struct{}),
	}
	st.cond = sync.NewCond(&st.mu)

	st.unsub = r.client.SubscribePTY(
		resp.PTYID,
		func(n sandboxdriver.PTYOutputNotif) {
			if n.SandboxID != "" && n.SandboxID != st.sandboxID {
				return
			}
			if st.streamID != "" {
				if n.SandboxID != st.sandboxID || n.StreamID != st.streamID || n.Seq == 0 {
					return
				}
			}
			raw, derr := base64.StdEncoding.DecodeString(n.DataB64)
			if derr != nil || len(raw) == 0 {
				return
			}
			st.mu.Lock()
			if st.streamID != "" {
				if n.Seq <= st.lastSeq {
					st.mu.Unlock()
					return
				}
				st.lastSeq = n.Seq
			} else if n.Seq > st.lastSeq {
				st.lastSeq = n.Seq
			}
			if !st.closed {
				if avail := maxPTYStreamBufBytes - st.buf.Len(); avail > 0 {
					if len(raw) > avail {
						st.buf.Write(raw[:avail])
					} else {
						st.buf.Write(raw)
					}
				}
				st.cond.Broadcast()
			}
			st.mu.Unlock()
		},
		func(n sandboxdriver.PTYExitNotif) {
			if n.SandboxID != "" && n.SandboxID != st.sandboxID {
				return
			}
			if st.streamID != "" {
				if n.SandboxID != st.sandboxID || n.StreamID != st.streamID || n.Seq == 0 {
					return
				}
			}
			st.mu.Lock()
			if st.streamID != "" {
				if n.Seq <= st.lastSeq {
					st.mu.Unlock()
					return
				}
				st.lastSeq = n.Seq
			} else if n.Seq > st.lastSeq {
				st.lastSeq = n.Seq
			}
			if !st.exited {
				st.exited = true
				st.exitCode = n.ExitCode
				if n.Error != "" {
					st.exitErr = errors.New(n.Error)
				}
				close(st.exitCh)
				st.cond.Broadcast()
			}
			st.mu.Unlock()
		},
		func(lerr error) {
			st.mu.Lock()
			if st.lostErr == nil {
				st.lostErr = lerr
			}
			if !st.exited {
				st.exited = true
				st.exitErr = lerr
				close(st.exitCh)
			}
			st.cond.Broadcast()
			st.mu.Unlock()
		},
	)

	return st, nil
}

type remotePTYStream struct {
	client    *sandboxdriver.Client
	sandboxID string
	ptyID     string
	streamID  string
	beforeRPC func(method string) error
	unsub     func()

	mu        sync.Mutex
	cond      *sync.Cond
	buf       bytes.Buffer
	lastSeq   uint64
	exited    bool
	exitCode  int
	exitErr   error
	lostErr   error
	closed    bool
	exitCh    chan struct{}
	closeOnce sync.Once
}

func (s *remotePTYStream) ID() string { return s.ptyID }

// StreamID returns the driver-assigned resumable stream_id when stream_resume is active.
func (s *remotePTYStream) StreamID() string { return s.streamID }

// LastSeq returns the highest monotonic sequence number observed on this stream.
func (s *remotePTYStream) LastSeq() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastSeq
}

func (s *remotePTYStream) Read(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for s.buf.Len() == 0 {
		if s.lostErr != nil {
			return 0, s.lostErr
		}
		if s.exited || s.closed {
			return 0, io.EOF
		}
		s.cond.Wait()
	}
	return s.buf.Read(p)
}

func (s *remotePTYStream) Write(p []byte) (int, error) {
	if !s.client.Alive() {
		if err := s.client.Err(); err != nil {
			return 0, err
		}
		return 0, ErrDriverLost
	}
	if s.beforeRPC != nil {
		if err := s.beforeRPC(sandboxdriver.MethodPTYWrite); err != nil {
			return 0, err
		}
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return 0, io.ErrClosedPipe
	}
	if s.lostErr != nil {
		err := s.lostErr
		s.mu.Unlock()
		return 0, err
	}
	s.mu.Unlock()

	resp, err := s.client.PTYWrite(context.Background(), sandboxdriver.PTYWriteReq{
		SandboxID: s.sandboxID,
		PTYID:     s.ptyID,
		DataB64:   base64.StdEncoding.EncodeToString(p),
	})
	if err != nil {
		return 0, err
	}
	return resp.BytesWritten, nil
}

func (s *remotePTYStream) Resize(ctx context.Context, cols, rows int) error {
	if !s.client.Alive() {
		if err := s.client.Err(); err != nil {
			return err
		}
		return ErrDriverLost
	}
	if s.beforeRPC != nil {
		if err := s.beforeRPC(sandboxdriver.MethodPTYResize); err != nil {
			return err
		}
	}
	_, err := s.client.PTYResize(ctx, sandboxdriver.PTYResizeReq{
		SandboxID: s.sandboxID,
		PTYID:     s.ptyID,
		Cols:      cols,
		Rows:      rows,
	})
	return err
}

func (s *remotePTYStream) Wait(ctx context.Context) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case <-s.exitCh:
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.exitCode, s.exitErr
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

func (s *remotePTYStream) Close() error {
	var retErr error
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		if !s.exited {
			s.exited = true
			close(s.exitCh)
		}
		s.cond.Broadcast()
		s.mu.Unlock()

		if s.unsub != nil {
			s.unsub()
		}
		if s.client.Alive() {
			if s.beforeRPC != nil {
				if err := s.beforeRPC(sandboxdriver.MethodPTYClose); err != nil {
					return
				}
			}
			closeCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_, retErr = s.client.PTYClose(closeCtx, sandboxdriver.PTYCloseReq{
				SandboxID: s.sandboxID,
				PTYID:     s.ptyID,
			})
		}
	})
	return retErr
}
