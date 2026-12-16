package workspace

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/store"
)

const (
	// SchemaVersionC3 is the Contract C3 schema version for workspace/checkpoint manifests.
	SchemaVersionC3 = "c3/v1"

	// EventTypePromoteRejected is the trusted Zone 1 C6 event emitted whenever
	// the Layer 4 pre-promote diff-gate refuses a workspace promotion.
	EventTypePromoteRejected = "workspace.promote_rejected"

	// SnapshotKindFilesystem captures workspace files and refs.
	SnapshotKindFilesystem = "filesystem"
	// SnapshotKindMemory captures memory-backed sandbox state (post-v1).
	SnapshotKindMemory = "memory"

	// ObjectFormatSHA1 is the legacy 160-bit git object format.
	ObjectFormatSHA1 = "sha1"
	// ObjectFormatSHA256 is the 256-bit git object format (requires git >= 2.29).
	ObjectFormatSHA256 = "sha256"

	// DefaultMaxPatchBytes is the default byte cap for read-only unified patch output in Diff.
	DefaultMaxPatchBytes = 512 * 1024
)

var (
	// ErrPromotionRejected is returned when the pre-promote diff-gate detects
	// unauthorized workspace mutations or fails closed.
	ErrPromotionRejected = errors.New("workspace promotion rejected by diff-gate")

	// ErrStaleFence indicates a fenced workspace write (Snapshot, ExportGit, Rewind)
	// was rejected because the lease fence token is stale, missing, expired, or lost (D4.4).
	ErrStaleFence = fmt.Errorf("stale workspace fence token: %w", store.ErrLeaseLost)

	// ErrNotImplemented is returned for C3 WorkspaceStore methods deferred past v1 (Fork, Rewind).
	ErrNotImplemented = errors.New("workspace operation not implemented")

	// ErrWorkspaceNotFound is returned when a workspace_id is not registered in the store.
	ErrWorkspaceNotFound = errors.New("workspace not found")

	// ErrSnapshotNotFound is returned when a referenced snapshot_id cannot be resolved.
	ErrSnapshotNotFound = errors.New("snapshot not found")

	// ErrUnsafeRestore is returned when Materialize detects path traversal,
	// device nodes/special files, or escaping symlinks during restore validation.
	ErrUnsafeRestore = errors.New("unsafe workspace restore")

	// ErrInvalidRequest is returned when a WorkspaceStore request is malformed.
	ErrInvalidRequest = errors.New("invalid workspace request")

	// ErrBundleExists is returned when ExportFormatBundle refuses to overwrite an existing file (O_EXCL).
	ErrBundleExists = errors.New("bundle path already exists")

	// ErrPolicyUnbound is returned by Materialize when no PathPolicy is bound to the
	// workspace (fail-closed default; tests may opt out via AllowEmptyPolicyForTesting).
	ErrPolicyUnbound = errors.New("workspace policy must be bound at materialize")

	// ErrPolicyMismatch is returned by Diff or ExportGit when a request supplies a
	// PathPolicy or SpecHash that differs from the policy bound at Materialize.
	ErrPolicyMismatch = errors.New("request policy does not match bound workspace policy")

	// ErrObjectFormatMismatch is returned when a git repository, bundle, or private
	// object store has a different object format than the workspace's recorded format.
	ErrObjectFormatMismatch = errors.New("git object format mismatch")

	// ErrGitVersionUnsupported is returned when the host or remote git binary is too
	// old to support a repository's object format (e.g. sha256 requires git >= 2.29).
	ErrGitVersionUnsupported = errors.New("git version does not support required object format")

	// ErrRepoNotFound is returned when the source repository path does not exist or is not a git repo.
	ErrRepoNotFound = errors.New("git repository not found")

	// ErrInvalidRef is returned when a requested git ref cannot be resolved in the source repository.
	ErrInvalidRef = errors.New("invalid git ref")
)

// WorkspaceStore is the canonical 6-method Contract C3 seam (Component #4).
type WorkspaceStore interface {
	Materialize(ctx context.Context, req MaterializeReq) (MountHandle, error)
	Snapshot(ctx context.Context, req SnapshotReq) (Snapshot, error)
	Fork(ctx context.Context, req ForkReq) (Workspace, error)
	Rewind(ctx context.Context, req RewindReq) (Snapshot, error)
	Diff(ctx context.Context, req DiffReq) (DiffReport, error)
	ExportGit(ctx context.Context, req ExportGitReq) (ExportResult, error)
}

// RepoBinding describes one repository hydrated into a Workspace.
type RepoBinding struct {
	RepoURL   string `json:"repo_url"`
	MountPath string `json:"mount_path,omitempty"`
	Ref       string `json:"ref,omitempty"`
	Mode      string `json:"mode,omitempty"` // "rw" | "ro"
}

// Workspace represents a logical workspace entity (C3).
type Workspace struct {
	WorkspaceID          string        `json:"workspace_id"`
	ForkedFromSnapshotID string        `json:"forked_from_snapshot_id,omitempty"`
	Bindings             []RepoBinding `json:"bindings,omitempty"`
	WorktreePath         string        `json:"worktree_path,omitempty"`
	CreatedAt            time.Time     `json:"created_at"`
}

// MaterializeReq configures hydrating or binding a workspace on an environment.
type MaterializeReq struct {
	WorkspaceID string `json:"workspace_id,omitempty"`
	EnvID       string `json:"env_id,omitempty"`

	// RepoPath is the local git repository path used as the object store/source.
	RepoPath string `json:"repo_path,omitempty"`
	// WorktreePath is the target working directory path. When empty and AttachExisting
	// is false, GitWorktreeStore allocates an isolated worktree under its RootDir.
	WorktreePath string `json:"worktree_path,omitempty"`
	// Ref is the git commit/branch/tag to materialize (default HEAD).
	Ref string `json:"ref,omitempty"`
	// AttachExisting binds an already-existing git checkout or worktree in place
	// instead of creating a new linked worktree via `git worktree add`.
	AttachExisting bool `json:"attach_existing,omitempty"`

	// Bindings optionally supplies the C3 RepoBinding list (first binding is used
	// when RepoPath is empty; all MountPaths are validated for path traversal).
	Bindings []RepoBinding `json:"bindings,omitempty"`

	// IgnoreInternalDirs lists harness-only runtime directories (e.g. ".yoke",
	// ".yoke-opencode", ".claude") excluded from working-tree snapshots.
	// ".git" is NEVER ignored from `.git/` internals checks even if listed here.
	IgnoreInternalDirs []string `json:"ignore_internal_dirs,omitempty"`

	// SnapshotIgnore lists directories excluded from snapshots. An entry without "/" matches a
	// directory of that name at any depth; an entry containing "/" is anchored at the workspace
	// root. Entries that match a path tracked in the baseline HEAD are dropped (with a warning)
	// so tracked source is never silently excluded.
	SnapshotIgnore []string `json:"snapshot_ignore,omitempty"`

	// Policy is the compiled Layer 4 PathPolicy bound immutably to this workspace
	// at Materialize time. Must be non-empty unless AllowEmptyPolicyForTesting is set.
	Policy PathPolicy `json:"policy"`

	// SpecHash optionally records the compiled AgentSpec hash bound with Policy.
	SpecHash string `json:"spec_hash,omitempty"`

	// AllowEmptyPolicyForTesting opts out of the non-empty Policy requirement in tests only.
	AllowEmptyPolicyForTesting bool `json:"-"`

	// Fence optionally binds the initial workspace session lease.
	Fence LeaseFence `json:"fence,omitempty"`
}

// MountHandle describes a materialized workspace checkout and its recorded baseline snapshot.
type MountHandle struct {
	WorkspaceID    string     `json:"workspace_id"`
	EnvID          string     `json:"env_id,omitempty"`
	WorktreePath   string     `json:"worktree_path"`
	RepoPath       string     `json:"repo_path"`
	GitDir         string     `json:"git_dir"`
	GitCommonDir   string     `json:"git_common_dir"`
	PrivateGitDir  string     `json:"private_git_dir,omitempty"`
	BaseSnapshotID string     `json:"base_snapshot_id"`
	BaseCommitOID  string     `json:"base_commit_oid,omitempty"`
	BaseTreeOID    string     `json:"base_tree_oid"`
	ObjectFormat   string     `json:"object_format,omitempty"`
	BoundPolicy    PathPolicy `json:"bound_policy"`
	BoundSpecHash  string     `json:"bound_spec_hash,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	Warnings       []string   `json:"warnings,omitempty"`
}

// SnapshotReq captures a point-in-time immutable snapshot of a workspace.
type SnapshotReq struct {
	WorkspaceID string     `json:"workspace_id"`
	Kind        string     `json:"kind,omitempty"` // default SnapshotKindFilesystem
	Fence       LeaseFence `json:"fence"`
}

// Snapshot is an immutable point-in-time capture of workspace files and `.git/` internals.
type Snapshot struct {
	SchemaVersion    string    `json:"schema_version"`
	SnapshotID       string    `json:"snapshot_id"`
	ParentSnapshotID string    `json:"parent_snapshot_id,omitempty"`
	WorkspaceID      string    `json:"workspace_id"`
	Kind             string    `json:"kind"`
	StorageRef       string    `json:"storage_ref"` // git tree OID
	TreeOID          string    `json:"tree_oid"`
	CommitOID        string    `json:"commit_oid,omitempty"`
	ObjectFormat     string    `json:"object_format,omitempty"`
	GitInternalsHash string    `json:"git_internals_hash,omitempty"`
	FenceToken       int64     `json:"fence_token"`
	CreatedAt        time.Time `json:"created_at"`
}

// ForkReq requests creating a child workspace rooted at an existing snapshot (post-v1).
type ForkReq struct {
	SnapshotID   string        `json:"snapshot_id"`
	WorkspaceID  string        `json:"workspace_id,omitempty"`
	EnvID        string        `json:"env_id,omitempty"`
	WorktreePath string        `json:"worktree_path,omitempty"`
	Bindings     []RepoBinding `json:"bindings,omitempty"`
}

// RewindReq requests restoring workspace files in place to an earlier checkpoint.
type RewindReq struct {
	WorkspaceID        string     `json:"workspace_id"`
	CheckpointID       string     `json:"checkpoint_id"`
	RollbackSnapshotID string     `json:"rollback_snapshot_id,omitempty"`
	Fence              LeaseFence `json:"fence"`
}

// PathPolicy declares Zone 1 Layer 4 pre-promote path restrictions.
// Denylist rules (DeniedPaths, ROPaths, and unconditional `.git/` internals)
// match case-insensitively by default to prevent cross-filesystem case tricks
// unless CaseSensitiveDenylists is explicitly set. RWPaths allowlist matching
// defaults to strictly case-sensitive unless CaseInsensitive is explicitly set.
type PathPolicy struct {
	RWPaths                []string `json:"rw_paths,omitempty"`
	ROPaths                []string `json:"ro_paths,omitempty"`
	DeniedPaths            []string `json:"denied_paths,omitempty"`
	CaseInsensitive        bool     `json:"case_insensitive,omitempty"`
	CaseSensitiveDenylists bool     `json:"case_sensitive_denylists,omitempty"`
}

// EventMeta provides optional C6 envelope metadata for emitted workspace events.
type EventMeta struct {
	AgentID   string `json:"agent_id,omitempty"`
	TaskID    string `json:"task_id,omitempty"`
	SessionID string `json:"session_id,omitempty"`
	TurnSeq   int    `json:"turn_seq,omitempty"`
	Harness   string `json:"harness,omitempty"`
	NativeRef string `json:"native_ref,omitempty"`
}

// DiffReq requests a git-based diff and Layer 4 pre-promote policy evaluation.
type DiffReq struct {
	WorkspaceID string `json:"workspace_id"`
	// BaseSnapshotID defaults to the workspace's base snapshot recorded at Materialize.
	BaseSnapshotID string `json:"base_snapshot_id,omitempty"`
	// CandidateSnapshotID optionally pins an already-captured snapshot. When empty,
	// Diff atomically captures a new snapshot and returns its ID + TreeOID in DiffReport.
	CandidateSnapshotID string            `json:"candidate_snapshot_id,omitempty"`
	IncludePatch        bool              `json:"include_patch,omitempty"`
	MaxPatchBytes       int               `json:"max_patch_bytes,omitempty"`
	Policy              PathPolicy        `json:"policy"`
	SpecHash            string            `json:"spec_hash,omitempty"`
	Fence               LeaseFence        `json:"fence,omitempty"`
	EventSink           adapter.EventSink `json:"-"`
	EventMeta           EventMeta         `json:"event_meta,omitempty"`
}

// FileChange records one diff entry between base and candidate snapshots.
type FileChange struct {
	Path    string   `json:"path"`
	OldPath string   `json:"old_path,omitempty"`
	Action  string   `json:"action"` // "add" | "modify" | "delete" | "rename" | "mode_change" | "type_change" | "symlink"
	OldMode string   `json:"old_mode,omitempty"`
	NewMode string   `json:"new_mode,omitempty"`
	OldOID  string   `json:"old_oid,omitempty"`
	NewOID  string   `json:"new_oid,omitempty"`
	Target  string   `json:"target,omitempty"`
	Labels  []string `json:"labels,omitempty"`
}

// Violation identifies one Layer 4 pre-promote policy violation.
type Violation struct {
	Path    string `json:"path"`
	OldPath string `json:"old_path,omitempty"`
	Policy  string `json:"policy"` // "ro_paths" | "denied_paths" | "rw_paths"
	Action  string `json:"action"` // "add" | "modify" | "delete" | "rename" | "mode_change" | "type_change" | "symlink" | "symlink_escape" | "read/access" | "fail_closed"
	Target  string `json:"target,omitempty"`
	Detail  string `json:"detail,omitempty"`
}

// DiffReport is the outcome of WorkspaceStore.Diff (Layer 4 pre-promote gate).
type DiffReport struct {
	WorkspaceID         string       `json:"workspace_id"`
	BaseSnapshotID      string       `json:"base_snapshot_id"`
	BaseTreeOID         string       `json:"base_tree_oid,omitempty"`
	CandidateSnapshotID string       `json:"candidate_snapshot_id"`
	CandidateTreeOID    string       `json:"candidate_tree_oid,omitempty"`
	Changes             []FileChange `json:"changes,omitempty"`
	Violations          []Violation  `json:"violations,omitempty"`
	Blocked             bool         `json:"blocked"`
	Error               string       `json:"error,omitempty"`
	Patch               string       `json:"patch,omitempty"`
	PatchTruncated      bool         `json:"patch_truncated,omitempty"`
}

// ExportFormat selects how ExportGit emits verified workspace changes.
type ExportFormat string

const (
	// ExportFormatBranch creates/updates a git branch ref pointing to a commit built
	// directly from the verified snapshot tree object.
	ExportFormatBranch ExportFormat = "branch"
	// ExportFormatPatch generates a unified binary-capable patch directly from the
	// base and verified snapshot tree objects.
	ExportFormatPatch ExportFormat = "patch"
	// ExportFormatBundle writes a git bundle containing the commit built directly
	// from the verified snapshot tree object.
	ExportFormatBundle ExportFormat = "bundle"
)

// ExportGitReq promotes a verified candidate snapshot into a git ref, patch, or bundle.
type ExportGitReq struct {
	WorkspaceID         string            `json:"workspace_id"`
	BaseSnapshotID      string            `json:"base_snapshot_id,omitempty"`
	CandidateSnapshotID string            `json:"candidate_snapshot_id,omitempty"`
	IncludePatch        bool              `json:"include_patch,omitempty"`
	MaxPatchBytes       int               `json:"max_patch_bytes,omitempty"`
	Policy              PathPolicy        `json:"policy"`
	SpecHash            string            `json:"spec_hash,omitempty"`
	TargetRef           string            `json:"target_ref,omitempty"`
	Format              ExportFormat      `json:"format,omitempty"`
	BundlePath          string            `json:"bundle_path,omitempty"`
	CommitMessage       string            `json:"commit_message,omitempty"`
	AuthorName          string            `json:"author_name,omitempty"`
	AuthorEmail         string            `json:"author_email,omitempty"`
	AllowHarnessConfig  bool              `json:"allow_harness_config,omitempty"`
	Fence               LeaseFence        `json:"fence"`
	EventSink           adapter.EventSink `json:"-"`
	EventMeta           EventMeta         `json:"event_meta,omitempty"`
}

// ExportResult describes the verified git artifact exported by ExportGit.
type ExportResult struct {
	WorkspaceID         string       `json:"workspace_id"`
	BaseSnapshotID      string       `json:"base_snapshot_id"`
	CandidateSnapshotID string       `json:"candidate_snapshot_id"`
	VerifiedTreeOID     string       `json:"verified_tree_oid"`
	CommitOID           string       `json:"commit_oid,omitempty"`
	TargetRef           string       `json:"target_ref,omitempty"`
	Format              ExportFormat `json:"format"`
	Patch               string       `json:"patch,omitempty"`
	BundlePath          string       `json:"bundle_path,omitempty"`
	Diff                DiffReport   `json:"diff"`
	ExportedAt          time.Time    `json:"exported_at"`
}

// NewPromoteRejectedEvent builds a trusted Zone 1 C6 adapter.Event describing a
// rejected workspace promotion (Layer 4 pre-promote diff-gate).
func NewPromoteRejectedEvent(report DiffReport, meta EventMeta, now time.Time) adapter.Event {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	vEntries := make([]map[string]any, 0, len(report.Violations))
	for _, v := range report.Violations {
		entry := map[string]any{
			"path":   v.Path,
			"policy": v.Policy,
			"action": v.Action,
		}
		if v.OldPath != "" {
			entry["old_path"] = v.OldPath
		}
		if v.Target != "" {
			entry["target"] = v.Target
		}
		if v.Detail != "" {
			entry["detail"] = v.Detail
		}
		vEntries = append(vEntries, entry)
	}

	payload := map[string]any{
		"workspace_id":          report.WorkspaceID,
		"base_snapshot_id":      report.BaseSnapshotID,
		"candidate_snapshot_id": report.CandidateSnapshotID,
		"violations":            vEntries,
	}
	if report.CandidateTreeOID != "" {
		payload["candidate_tree_oid"] = report.CandidateTreeOID
	}
	if report.Error != "" {
		payload["error"] = report.Error
	}

	return adapter.Event{
		SchemaVersion: adapter.SchemaVersionC6,
		Timestamp:     now.UTC(),
		Layer:         adapter.LayerWorkspace,
		Type:          EventTypePromoteRejected,
		AgentID:       meta.AgentID,
		TaskID:        meta.TaskID,
		SessionID:     meta.SessionID,
		TurnSeq:       meta.TurnSeq,
		Harness:       meta.Harness,
		NativeRef:     meta.NativeRef,
		Trusted:       true,
		Payload:       payload,
	}
}
