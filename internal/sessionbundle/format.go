package sessionbundle

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// FormatVersion is the canonical v1 session bundle format identifier.
	FormatVersion = "yoke.session-bundle/v1"

	// Member names in fixed required archive order.
	MemberManifest        = "manifest.json"
	MemberSessionDB       = "session.db"
	MemberSpecTOML        = "spec.toml"
	MemberWorkspaceBundle = "workspace.bundle"
	MemberScrubReport     = "scrub-report.json"

	// Default streaming size caps.
	DefaultMaxTotalBytes           int64 = 256 * 1024 * 1024 // 256 MiB
	DefaultMaxSessionDBBytes       int64 = 128 * 1024 * 1024 // 128 MiB
	DefaultMaxWorkspaceBundleBytes int64 = 128 * 1024 * 1024 // 128 MiB
	DefaultMaxManifestBytes        int64 = 4 * 1024 * 1024   // 4 MiB
	DefaultMaxSpecBytes            int64 = 2 * 1024 * 1024   // 2 MiB
	DefaultMaxScrubReportBytes     int64 = 16 * 1024 * 1024  // 16 MiB
	DefaultMaxSpillInlineBytes     int64 = 512 * 1024        // 512 KiB
	DefaultMaxRowBytes             int64 = 16 * 1024 * 1024  // 16 MiB
	DefaultMaxTotalRows                  = 100_000           // max total rows across exported/imported session.db tables
	DefaultStagingTTL                    = time.Hour

	// OmittedToolOutputMarker replaces tool outputs when --omit-tool-output is set.
	OmittedToolOutputMarker = "[omitted at export]"

	// DefaultExportBundleRef is the single commit ref packed inside workspace.bundle.
	DefaultExportBundleRef = "refs/heads/yoke-export"
)

var (
	ErrUnsupportedHarness      = errors.New("unsupported harness for session export")
	ErrSessionNotSettled       = errors.New("session is active or unsettled")
	ErrInvalidCutTurn          = errors.New("invalid cut turn")
	ErrSpecContainsSecret      = errors.New("spec contains a high-confidence secret")
	ErrEnvFileRefused          = errors.New("workspace contains .env-like file")
	ErrWorkspaceContainsSecret = errors.New("workspace contains a secret")
	ErrNoTurnCheckpoint        = errors.New("no verified workspace checkpoint for requested --at-turn")
	ErrRawScanLeak             = errors.New("exported bundle failed raw-byte secret self-scan")
	ErrBundleCapExceeded       = errors.New("session bundle size cap exceeded")
	ErrHostileBundle           = errors.New("invalid or unsafe session bundle")
	ErrSpecApprovalRequired    = errors.New("bundled spec requires explicit approval or --spec override")
	ErrWorkspaceFlagRequired   = errors.New("workspace target flag (--repo or --new-repo) is required")
	ErrStagingNotFound         = errors.New("staged export not found")
	ErrStagingExpired          = errors.New("staged export expired")
)

// BundleCaps bounds archive, member, spill-inline, and SQLite row sizes.
type BundleCaps struct {
	MaxTotalBytes           int64
	MaxSessionDBBytes       int64
	MaxWorkspaceBundleBytes int64
	MaxManifestBytes        int64
	MaxSpecBytes            int64
	MaxScrubReportBytes     int64
	MaxSpillInlineBytes     int64
	MaxRowBytes             int64
	MaxTotalHistoryBytes    int64
	MaxTotalRows            int
}

// DefaultCaps returns production bundle caps.
func DefaultCaps() BundleCaps {
	return BundleCaps{
		MaxTotalBytes:           DefaultMaxTotalBytes,
		MaxSessionDBBytes:       DefaultMaxSessionDBBytes,
		MaxWorkspaceBundleBytes: DefaultMaxWorkspaceBundleBytes,
		MaxManifestBytes:        DefaultMaxManifestBytes,
		MaxSpecBytes:            DefaultMaxSpecBytes,
		MaxScrubReportBytes:     DefaultMaxScrubReportBytes,
		MaxSpillInlineBytes:     DefaultMaxSpillInlineBytes,
		MaxRowBytes:             DefaultMaxRowBytes,
		MaxTotalHistoryBytes:    DefaultMaxSessionDBBytes,
		MaxTotalRows:            DefaultMaxTotalRows,
	}
}

func (c BundleCaps) normalize() BundleCaps {
	d := DefaultCaps()
	if c.MaxTotalBytes <= 0 {
		c.MaxTotalBytes = d.MaxTotalBytes
	}
	if c.MaxSessionDBBytes <= 0 {
		c.MaxSessionDBBytes = d.MaxSessionDBBytes
	}
	if c.MaxWorkspaceBundleBytes <= 0 {
		c.MaxWorkspaceBundleBytes = d.MaxWorkspaceBundleBytes
	}
	if c.MaxManifestBytes <= 0 {
		c.MaxManifestBytes = d.MaxManifestBytes
	}
	if c.MaxSpecBytes <= 0 {
		c.MaxSpecBytes = d.MaxSpecBytes
	}
	if c.MaxScrubReportBytes <= 0 {
		c.MaxScrubReportBytes = d.MaxScrubReportBytes
	}
	if c.MaxSpillInlineBytes <= 0 {
		c.MaxSpillInlineBytes = d.MaxSpillInlineBytes
	}
	if c.MaxRowBytes <= 0 {
		c.MaxRowBytes = d.MaxRowBytes
	}
	if c.MaxTotalHistoryBytes <= 0 {
		c.MaxTotalHistoryBytes = c.MaxSessionDBBytes
	}
	if c.MaxTotalRows <= 0 {
		c.MaxTotalRows = d.MaxTotalRows
	}
	return c
}

// WorkspaceSecretHit records a secret detected inside a workspace file blob during export.
// Raw secret bytes are NEVER stored here.
type WorkspaceSecretHit struct {
	Path     string `json:"path"`
	Category string `json:"category"`
}

// WorkspaceSecretError is returned when workspace.bundle blob scanning detects one or more secrets.
type WorkspaceSecretError struct {
	Hits []WorkspaceSecretHit
}

func (e *WorkspaceSecretError) Error() string {
	var b strings.Builder
	b.WriteString(ErrWorkspaceContainsSecret.Error())
	b.WriteString(": refusing export because ")
	b.WriteString(fmt.Sprintf("%d secret hit(s) were detected in workspace files:", len(e.Hits)))
	for _, h := range e.Hits {
		b.WriteString(fmt.Sprintf("\n  - %s (%s)", h.Path, h.Category))
	}
	b.WriteString("\nRemove/rotate the secret(s), add the file to .gitignore, or export with --no-workspace.")
	return b.String()
}

func (e *WorkspaceSecretError) Unwrap() error {
	return ErrWorkspaceContainsSecret
}

// CutPoint identifies the settled turn boundary at which a session was cut.
type CutPoint struct {
	TurnSeq int    `json:"turn_seq"`
	RunID   string `json:"run_id,omitempty"`
}

// MemberDigest records SHA-256 and byte length of one archive member.
type MemberDigest struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// WorkspaceManifest records immutable git metadata for workspace.bundle.
type WorkspaceManifest struct {
	TreeOID      string `json:"tree_oid"`
	ObjectFormat string `json:"object_format"`
	BaseCommit   string `json:"base_commit,omitempty"`
	BundleRef    string `json:"bundle_ref"`
	FileCount    int    `json:"file_count"`
	TotalBytes   int64  `json:"total_bytes"`
}

// Manifest is the first member (`manifest.json`) of every `.yokesession` archive.
type Manifest struct {
	Format              string                  `json:"format"`
	YokeVersion         string                  `json:"yoke_version"`
	Harness             string                  `json:"harness"`
	Cut                 CutPoint                `json:"cut"`
	CreatedAt           string                  `json:"created_at"`
	ExporterDisplayName string                  `json:"exporter_display_name"`
	SourceSessionTitle  string                  `json:"source_session_title"`
	Model               string                  `json:"model"`
	MessageCount        int                     `json:"message_count"`
	RunCount            int                     `json:"run_count"`
	SpecPin             string                  `json:"spec_pin"`
	ScrubReportSHA256   string                  `json:"scrub_report_sha256"`
	OmitToolOutput      bool                    `json:"omit_tool_output,omitempty"`
	RolloverSummary     string                  `json:"rollover_summary,omitempty"`
	Workspace           *WorkspaceManifest      `json:"workspace,omitempty"`
	Members             map[string]MemberDigest `json:"members"`
}

// ScrubRedaction records a single redaction without ever storing raw secret bytes.
type ScrubRedaction struct {
	Member      string `json:"member"`
	Location    string `json:"location"`
	Category    string `json:"category"`
	Placeholder string `json:"placeholder"`
	Context     string `json:"context"`
}

// RiskyCarrier flags a transcript or tool output carrier that warrants human review before confirming export.
type RiskyCarrier struct {
	Member     string   `json:"member"`
	Location   string   `json:"location"`
	Reasons    []string `json:"reasons"`
	SizeBytes  int      `json:"size_bytes"`
	Redactions int      `json:"redactions"`
}

// ScrubReport is serialized as `scrub-report.json` inside every bundle.
type ScrubReport struct {
	TotalRedactions  int              `json:"total_redactions"`
	CountsByCategory map[string]int   `json:"counts_by_category"`
	Redactions       []ScrubRedaction `json:"redactions"`
	RiskyCarriers    []RiskyCarrier   `json:"risky_carriers,omitempty"`
}

// ExportPreviewSummary is returned by POST /v1/sessions/{id}/export before confirmation.
type ExportPreviewSummary struct {
	TotalRedactions          int                  `json:"total_redactions"`
	CountsByCategory         map[string]int       `json:"counts_by_category"`
	RiskyCarriers            []RiskyCarrier       `json:"risky_carriers,omitempty"`
	WorkspaceIncluded        bool                 `json:"workspace_included"`
	WorkspaceFiles           []string             `json:"workspace_files,omitempty"`
	WorkspaceFileCount       int                  `json:"workspace_file_count"`
	WorkspaceBytes           int64                `json:"workspace_bytes"`
	WorkspaceIncludeIgnored  bool                 `json:"workspace_include_ignored,omitempty"`
	WorkspaceIgnoredExcluded int                  `json:"workspace_ignored_excluded,omitempty"`
	WorkspaceIgnoredFiles    []string             `json:"workspace_ignored_files,omitempty"`
	WorkspaceSecretHits      []WorkspaceSecretHit `json:"workspace_secret_hits,omitempty"`
	OmitToolOutput           bool                 `json:"omit_tool_output,omitempty"`
}
