// Package executor defines Contract C2 (WorkspaceExecutor, Component #15) for
// bounded file, shell, transfer, and interactive PTY execution across local and
// remote sandbox environments.
package executor

import (
	"context"
	"time"

	"github.com/tchoi2/yoke/internal/boundedout"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

const (
	// DefaultOutputCapBytes is the default Contract C2 shell output byte cap (32 KiB,
	// retaining 25% head and 75% tail on overflow).
	DefaultOutputCapBytes = boundedout.MaxOutputBytes

	// DefaultOutputCapLines is the default Contract C2 shell output line cap (2,048 lines).
	DefaultOutputCapLines = boundedout.MaxOutputLines
)

var (
	// ErrDriverLost indicates the backing out-of-process driver exited or closed stdio.
	ErrDriverLost = sandboxdriver.ErrDriverLost

	// ErrPathViolation indicates a path traversal or path confinement rejection.
	ErrPathViolation = sandboxdriver.ErrPathViolation

	// ErrNotSupported indicates an optional driver capability is unavailable.
	ErrNotSupported = sandboxdriver.ErrNotSupported
)

// WorkspaceExecutor is the canonical 7-method Contract C2 interface (Component #15).
type WorkspaceExecutor interface {
	Read(ctx context.Context, req ReadReq) (ReadResp, error)
	Write(ctx context.Context, req WriteReq) (WriteResp, error)
	Edit(ctx context.Context, req EditReq) (EditResp, error)
	Exec(ctx context.Context, req ExecReq) (ExecResp, error)
	Upload(ctx context.Context, req UploadReq) (UploadResp, error)
	Download(ctx context.Context, req DownloadReq) (DownloadResp, error)
	PTYAttach(ctx context.Context, req PTYAttachReq) (PTYStream, error)
}

// PTYStream represents an interactive terminal session routed strictly through
// the executor's RPC channel (never external sshd).
type PTYStream interface {
	ID() string
	Read(p []byte) (int, error)
	Write(p []byte) (int, error)
	Resize(ctx context.Context, cols, rows int) error
	Wait(ctx context.Context) (int, error)
	Close() error
}

// ReadReq reads a bounded slice of a workspace file.
type ReadReq struct {
	Path   string `json:"path"`
	Offset int64  `json:"offset,omitempty"`
	Limit  int64  `json:"limit,omitempty"`
}

// ReadResp contains file bytes and metadata returned by Read.
type ReadResp struct {
	Data      []byte `json:"data,omitempty"`
	Size      int64  `json:"size"`
	Truncated bool   `json:"truncated,omitempty"`
	Mode      uint32 `json:"mode,omitempty"`
}

// WriteReq atomically creates or overwrites a workspace file.
type WriteReq struct {
	Path       string `json:"path"`
	Data       []byte `json:"data,omitempty"`
	Mode       uint32 `json:"mode,omitempty"`
	CreateDirs bool   `json:"create_dirs,omitempty"`
}

// WriteResp confirms the written byte length and SHA-256 digest.
type WriteResp struct {
	BytesWritten int64  `json:"bytes_written"`
	SHA256       string `json:"sha256"`
}

// EditOp describes one targeted text replacement.
type EditOp struct {
	OldText    string `json:"old_text"`
	NewText    string `json:"new_text"`
	ReplaceAll bool   `json:"replace_all,omitempty"`
}

// EditReq applies targeted replacements to a workspace file.
type EditReq struct {
	Path  string   `json:"path"`
	Edits []EditOp `json:"edits"`
}

// EditResp reports replacement count and resulting file digest.
type EditResp struct {
	Replacements int    `json:"replacements"`
	BytesWritten int64  `json:"bytes_written"`
	SHA256       string `json:"sha256"`
}

// ExecReq runs a bounded command inside the workspace environment.
type ExecReq struct {
	Argv           []string          `json:"argv"`
	Cwd            string            `json:"cwd,omitempty"`
	Env            map[string]string `json:"env,omitempty"`
	Timeout        time.Duration     `json:"timeout,omitempty"`
	Stdin          []byte            `json:"stdin,omitempty"`
	MaxOutputBytes int               `json:"max_output_bytes,omitempty"`
	SpillID        string            `json:"spill_id,omitempty"`
}

// ExecResp returns command exit status and head/tail-bounded output.
type ExecResp struct {
	ExitCode  int           `json:"exit_code"`
	Stdout    string        `json:"stdout,omitempty"`
	Stderr    string        `json:"stderr,omitempty"`
	Truncated bool          `json:"truncated,omitempty"`
	SpillPath string        `json:"spill_path,omitempty"`
	Duration  time.Duration `json:"duration"`
}

// UploadReq transfers a bounded file or git bundle into the workspace environment.
type UploadReq struct {
	DestPath string `json:"dest_path"`
	Data     []byte `json:"data"`
	Mode     uint32 `json:"mode,omitempty"`
	SHA256   string `json:"sha256,omitempty"`
	IsBundle bool   `json:"is_bundle,omitempty"`
}

// UploadResp confirms uploaded destination path, byte length, and SHA-256 digest.
type UploadResp struct {
	DestPath     string `json:"dest_path"`
	BytesWritten int64  `json:"bytes_written"`
	SHA256       string `json:"sha256"`
}

// DownloadReq pulls files, a full working-tree snapshot, or a git bundle from the workspace.
type DownloadReq struct {
	Paths               []string `json:"paths,omitempty"`
	AsGitBundle         bool     `json:"as_git_bundle,omitempty"`
	BaseRef             string   `json:"base_ref,omitempty"`
	IncludeGitInternals bool     `json:"include_git_internals,omitempty"`
	IgnoreDirs          []string `json:"ignore_dirs,omitempty"`
	MaxBytes            int64    `json:"max_bytes,omitempty"`
}

// DownloadEntry describes a single file, symlink, directory, or special entry
// returned by Download without following symlinks.
type DownloadEntry struct {
	Path          string `json:"path"`
	Kind          string `json:"kind"` // "file" | "symlink" | "dir" | "other"
	Mode          uint32 `json:"mode,omitempty"`
	Data          []byte `json:"data,omitempty"`
	SymlinkTarget string `json:"symlink_target,omitempty"`
	SHA256        string `json:"sha256,omitempty"`
}

// DownloadResp returns either a git bundle payload (Data) or structured entries.
type DownloadResp struct {
	Data      []byte          `json:"data,omitempty"`
	Entries   []DownloadEntry `json:"entries,omitempty"`
	SHA256    string          `json:"sha256,omitempty"`
	Truncated bool            `json:"truncated,omitempty"`
}

// ManifestExecutor is an optional extension interface implemented by executors
// backed by a sandbox driver advertising Capabilities.Manifest (fs.manifest).
type ManifestExecutor interface {
	SupportsManifest() bool
	Manifest(ctx context.Context, req ManifestReq) (ManifestResp, error)
}

// ManifestReq requests a metadata-only TOCTOU-free walk of the workspace (fs.manifest).
type ManifestReq struct {
	Paths               []string `json:"paths,omitempty"`
	IncludeGitInternals bool     `json:"include_git_internals,omitempty"`
	IgnoreDirs          []string `json:"ignore_dirs,omitempty"`
	MaxEntries          int      `json:"max_entries,omitempty"`
}

// ManifestEntry describes one file, symlink, directory, or special entry without payload bytes.
type ManifestEntry struct {
	Path          string `json:"path"`
	Kind          string `json:"kind"` // "file" | "symlink" | "dir" | "other"
	Mode          uint32 `json:"mode,omitempty"`
	Size          int64  `json:"size,omitempty"`
	SHA256        string `json:"sha256,omitempty"`
	SymlinkTarget string `json:"symlink_target,omitempty"`
}

// ManifestResp returns metadata-only workspace entries from fs.manifest.
type ManifestResp struct {
	Entries   []ManifestEntry `json:"entries,omitempty"`
	Truncated bool            `json:"truncated,omitempty"`
}

// PTYAttachReq opens an interactive terminal session inside the workspace environment.
type PTYAttachReq struct {
	Argv []string          `json:"argv,omitempty"`
	Cwd  string            `json:"cwd,omitempty"`
	Env  map[string]string `json:"env,omitempty"`
	Cols int               `json:"cols,omitempty"`
	Rows int               `json:"rows,omitempty"`
}
