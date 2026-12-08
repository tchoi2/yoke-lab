// Package topology builds a read-only dependency and containment graph across
// tmux sessions/windows/panes, discovered external sessions, registered agents,
// and native tawl sessions.
package topology

import (
	"context"
	"time"

	"github.com/tchoi2/tawl/internal/discovery"
	"github.com/tchoi2/tawl/internal/store"
)

// Node kinds.
const (
	KindNamespace   = "namespace"
	KindTmuxSession = "tmux_session"
	KindTmuxWindow  = "tmux_window"
	KindPane        = "pane"
	KindTawlSession = "tawl_session"
	KindAgent       = "agent"
)

// Node statuses (ordered by rollup priority: waiting > active > paused > idle > shell > unknown).
const (
	StatusWaiting = "waiting"
	StatusActive  = "active"
	StatusPaused  = "paused"
	StatusIdle    = "idle"
	StatusShell   = "shell"
	StatusUnknown = "unknown"
)

// Generic inferred node roles.
const (
	RoleCoordinator = "coordinator"
	RoleManager     = "manager"
	RoleSteward     = "steward"
	RoleOwner       = "owner"
	RoleReviewer    = "reviewer"
	RoleWorker      = "worker"
)

// Edge kinds.
const (
	EdgeContains       = "contains"
	EdgeExplicitParent = "explicit_parent"
	EdgeRoleHub        = "role_hub"
	EdgeSharedRepo     = "shared_repo"
)

// Edge confidence levels.
const (
	ConfidenceExact    = "exact"
	ConfidenceInferred = "inferred"
)

// TmuxPane holds read-only metadata for a single tmux pane.
type TmuxPane struct {
	SessionName  string `json:"session_name"`
	WindowIndex  int    `json:"window_index"`
	WindowName   string `json:"window_name"`
	WindowActive bool   `json:"window_active"`
	PaneID       string `json:"pane_id"`
	PaneActive   bool   `json:"pane_active"`
	PanePID      int    `json:"pane_pid"`
	Command      string `json:"command"`
	Cwd          string `json:"cwd"`
	Title        string `json:"title"`
}

// TmuxCollector inspects tmux pane metadata read-only.
type TmuxCollector interface {
	ListPanes(ctx context.Context) ([]TmuxPane, error)
}

// GitInfo describes git repository and worktree metadata resolved from disk.
type GitInfo struct {
	RepoRoot       string
	WorktreeBranch string
	IsWorktree     bool
}

// AgentInput bundles a registry agent with its optional process, parent, and workspace info.
type AgentInput struct {
	Agent          store.Agent
	Process        *store.Process
	ParentID       string
	WorkDir        string
	WorktreeBranch string
}

// BuildOptions controls filtering and inference during topology construction.
type BuildOptions struct {
	IncludeInferred bool
	IncludeShells   bool
}

// BuildInput provides all read-only data sources needed to build a Snapshot.
type BuildInput struct {
	Now              time.Time
	Host             string
	TmuxAvailable    bool
	TmuxError        string
	Panes            []TmuxPane
	ExternalSessions []discovery.ExternalSession
	Agents           []AgentInput
	TawlSessions     []store.SessionIndexRow
	Options          BuildOptions
	GitResolver      *GitResolver
}

// Snapshot is the complete topology graph returned by Build and GET /v1/topology.
type Snapshot struct {
	GeneratedAt   time.Time `json:"generated_at"`
	Host          string    `json:"host"`
	TmuxAvailable bool      `json:"tmux_available"`
	TmuxError     string    `json:"tmux_error,omitempty"`
	Summary       Summary   `json:"summary"`
	Nodes         []Node    `json:"nodes"`
	Edges         []Edge    `json:"edges"`
}

// Summary contains aggregate counts across a Snapshot.
type Summary struct {
	Namespaces       int `json:"namespaces"`
	TmuxSessions     int `json:"tmux_sessions"`
	TmuxWindows      int `json:"tmux_windows"`
	Panes            int `json:"panes"`
	TawlSessions     int `json:"tawl_sessions"`
	Agents           int `json:"agents"`
	ExternalSessions int `json:"external_sessions"`
	WaitingCount     int `json:"waiting_count"`
	ActiveCount      int `json:"active_count"`
	IdleCount        int `json:"idle_count"`
	ExactEdges       int `json:"exact_edges"`
	InferredEdges    int `json:"inferred_edges"`
}

// WaitingWindow identifies a descendant waiting pane and its tmux window so
// collapsed session/namespace headers can surface waiting locations inline.
type WaitingWindow struct {
	NodeID      string `json:"node_id,omitempty"`
	TmuxSession string `json:"tmux_session,omitempty"`
	WindowIndex int    `json:"window_index"`
	WindowName  string `json:"window_name,omitempty"`
	TmuxTarget  string `json:"tmux_target,omitempty"`
	WaitingFor  string `json:"waiting_for,omitempty"`
	Label       string `json:"label,omitempty"`
	Priority    int    `json:"priority"`
}

// Node represents a namespace, tmux session/window/pane, native tawl session, or agent.
type Node struct {
	ID              string          `json:"id"`
	Kind            string          `json:"kind"`
	Label           string          `json:"label"`
	ParentID        string          `json:"parent_id,omitempty"`
	Status          string          `json:"status"`
	Priority        int             `json:"priority"`
	WaitingFor      string          `json:"waiting_for,omitempty"`
	Harness         string          `json:"harness,omitempty"`
	Origin          string          `json:"origin,omitempty"`
	Role            string          `json:"role,omitempty"`
	TmuxSession     string          `json:"tmux_session,omitempty"`
	TmuxWindow      string          `json:"tmux_window,omitempty"`
	TmuxWindowIndex int             `json:"tmux_window_index"`
	TmuxTarget      string          `json:"tmux_target,omitempty"`
	PID             int             `json:"pid,omitempty"`
	Command         string          `json:"command,omitempty"`
	Cwd             string          `json:"cwd,omitempty"`
	RepoRoot        string          `json:"repo_root,omitempty"`
	WorktreeBranch  string          `json:"worktree_branch,omitempty"`
	IsWorktree      bool            `json:"is_worktree,omitempty"`
	AgentID         string          `json:"agent_id,omitempty"`
	SessionID       string          `json:"session_id,omitempty"`
	UpdatedAt       string          `json:"updated_at,omitempty"`
	ChildCount      int             `json:"child_count"`
	WaitingChildren int             `json:"waiting_children"`
	ActiveChildren  int             `json:"active_children"`
	WaitingWindows  []WaitingWindow `json:"waiting_windows,omitempty"`
}

// Edge represents a directed structural or dependency link between two nodes.
type Edge struct {
	ID         string `json:"id"`
	From       string `json:"from"`
	To         string `json:"to"`
	Kind       string `json:"kind"`
	Confidence string `json:"confidence"`
	Reason     string `json:"reason,omitempty"`
}
