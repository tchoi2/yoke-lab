package sessionbundle

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/tchoi2/yoke/internal/authz"
	"github.com/tchoi2/yoke/internal/spec"
	"github.com/tchoi2/yoke/internal/store"
	sqlite "modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

// ImportRequest holds caller-supplied parameters for session import.
type ImportRequest struct {
	RepoPath          string `json:"repo,omitempty"`
	NewRepoDir        string `json:"new_repo,omitempty"`
	SpecRef           string `json:"spec,omitempty"`
	AcceptBundledSpec string `json:"accept_bundled_spec,omitempty"`
	Name              string `json:"name,omitempty"`
}

// ImportResult is returned when a `.yokesession` bundle is imported successfully.
type ImportResult struct {
	SessionID     string              `json:"session_id"`
	WorkspacePath string              `json:"workspace_path,omitempty"`
	WorkspaceRef  string              `json:"workspace_ref,omitempty"`
	SpecPin       string              `json:"spec_pin,omitempty"`
	SpecDiff      *CompiledPolicyDiff `json:"spec_diff,omitempty"`
	BundleSHA256  string              `json:"bundle_sha256"`
	Warnings      []string            `json:"warnings,omitempty"`
}

// SpecApprovalRequiredError is returned when a bundle's spec is not present locally
// and neither --spec nor --accept-bundled-spec was supplied.
type SpecApprovalRequiredError struct {
	BundledPin string
	Diff       CompiledPolicyDiff
}

func (e *SpecApprovalRequiredError) Error() string {
	return fmt.Sprintf("%s: bundled spec %s is not present locally; pass --spec <local-spec> (recommended) or review the diff below and re-run with --accept-bundled-spec=%s\n%s",
		ErrSpecApprovalRequired, e.BundledPin, e.BundledPin, e.Diff.FormatText())
}

func (e *SpecApprovalRequiredError) Unwrap() error {
	return ErrSpecApprovalRequired
}

// SessionCreator abstracts session creation, history import, and rollback on the host daemon.
type SessionCreator interface {
	CreateImportedSession(params CreateImportedSessionParams) (store.SessionMeta, error)
	ImportSessionHistory(sessionID string, h store.ImportedHistory) error
	RollbackImportedSession(sessionID string) error
}

// CreateImportedSessionParams carries strictly server-derived ownership + verified workspace metadata.
type CreateImportedSessionParams struct {
	ID             string
	Title          string
	Kind           store.SessionKind
	Cwd            string
	WorktreePath   string
	WorktreeBranch string
	Model          string
	Effort         string
	OwnerPrincipal string // ALWAYS importer.EffectiveOwner()
	Visibility     string // ALWAYS authz.VisibilityPrivate
	Origin         string // ALWAYS "import"
}

// ImportOptions configures the hostile-safe bundle importer.
type ImportOptions struct {
	DaemonStore  store.Store
	SpecIndex    *spec.Index
	Creator      SessionCreator
	WorktreesDir string
	ImportsDir   string
	TempBaseDir  string
	Caps         BundleCaps
	Now          func() time.Time
}

var (
	allowedBundleTables = map[string]bool{
		"events_seq":        true,
		"session_meta":      true,
		"session_config":    true,
		"session_lease":     true,
		"blobs":             true,
		"agents":            true,
		"config_snapshots":  true,
		"submissions":       true,
		"runs":              true,
		"steps":             true,
		"messages":          true,
		"tool_executions":   true,
		"compactions":       true,
		"trajectory_events": true,
		"sqlite_sequence":   true,
	}

	allowedBundleIndexes = map[string]bool{
		"sub_queued":                    true,
		"idx_submissions_inbox_item_id": true,
		"runs_live":                     true,
		"steps_open":                    true,
		"idx_messages_agent_id":         true,
		"idx_tools_run":                 true,
		"idx_trajectory_layer_seq":      true,
		"idx_trajectory_type_seq":       true,
	}

	reLowerHex64    = regexp.MustCompile(`^[a-f0-9]{64}$`)
	reLowerHexMin12 = regexp.MustCompile(`^[a-f0-9]{12,64}$`)
	reSlugNonAlnum  = regexp.MustCompile(`[^a-z0-9-]+`)
	reSafeAgentRole = regexp.MustCompile(`^[a-zA-Z0-9._ -]{1,64}$`)

	allowedImportMessageRoles = map[string]bool{
		"user":               true,
		"model":              true,
		"assistant":          true,
		"tool":               true,
		"compaction_summary": true,
	}

	allowedImportAgentStatuses = map[string]bool{
		"idle":      true,
		"completed": true,
		"succeeded": true,
		"failed":    true,
		"cancelled": true,
		"paused":    true,
	}
)

func newImportID() (string, error) {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return "imp_" + hex.EncodeToString(raw[:]), nil
}

func slugForImportSession(title string) string {
	s := strings.ToLower(strings.TrimSpace(title))
	s = reSlugNonAlnum.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-")
	if len(s) > 22 {
		s = s[:22]
		s = strings.TrimRight(s, "-")
	}
	if s == "" {
		s = "imported"
	}
	var raw [4]byte
	_, _ = rand.Read(raw[:])
	return fmt.Sprintf("%s-%s", s, hex.EncodeToString(raw[:]))
}

// ImportFromReader validates and imports an attacker-supplied `.yokesession` stream
// on behalf of importer (a verified human principal). On ANY validation or execution error,
// all temporary files, git refs, worktrees, and DB records are cleaned up with zero leftovers.
func ImportFromReader(ctx context.Context, r io.Reader, importer authz.Principal, opts ImportOptions, req ImportRequest) (ImportResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return ImportResult{}, err
	}
	if importer.IsAgent() {
		return ImportResult{}, fmt.Errorf("%w: agent callers cannot import sessions", authz.ErrForbidden)
	}
	owner := strings.TrimSpace(importer.EffectiveOwner())
	if owner == "" {
		return ImportResult{}, fmt.Errorf("%w: cannot determine importer owner principal", authz.ErrForbidden)
	}
	if opts.DaemonStore == nil || opts.SpecIndex == nil || opts.Creator == nil {
		return ImportResult{}, fmt.Errorf("import: daemon store, spec index, and session creator are required")
	}

	caps := opts.Caps.normalize()
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	now := nowFn().UTC()

	// 1. Create private 0700 temp extraction directory under TempBaseDir (always removed on return).
	tmpBase := strings.TrimSpace(opts.TempBaseDir)
	if tmpBase != "" {
		if err := os.MkdirAll(tmpBase, 0o700); err != nil {
			return ImportResult{}, fmt.Errorf("create import temp base dir: %w", err)
		}
		_ = os.Chmod(tmpBase, 0o700)
	}
	tmpDir, err := os.MkdirTemp(tmpBase, "yoke-import-*")
	if err != nil {
		return ImportResult{}, fmt.Errorf("create import temp dir: %w", err)
	}
	_ = os.Chmod(tmpDir, 0o700)
	defer func() { _ = os.RemoveAll(tmpDir) }()

	// 2. Stream-extract archive with strict member allowlist, fixed order, no symlinks/hardlinks/traversal,
	//    streaming size caps, and manifest SHA-256 verification.
	extracted, err := extractAndVerifyBundle(r, tmpDir, caps)
	if err != nil {
		return ImportResult{}, err
	}

	// 3. Validate bundled spec.toml against manifest.SpecPin and enforce non-silent spec adoption policy.
	specChoice, err := resolveImportSpec(extracted.specRaw, extracted.manifest.SpecPin, extracted.bundleSHA, opts.SpecIndex, req)
	if err != nil {
		return ImportResult{}, err
	}

	// 4. Open and strictly validate attacker-supplied session.db read-only with trusted_schema=OFF.
	parsedDB, err := readAndValidateBundleSessionDB(extracted.sessionDBPath, caps)
	if err != nil {
		return ImportResult{}, err
	}

	// 5. Determine session title and pre-allocate clean session ID + import ID.
	title := strings.TrimSpace(req.Name)
	if title == "" {
		title = strings.TrimSpace(extracted.manifest.SourceSessionTitle)
	}
	if title == "" {
		title = strings.TrimSpace(parsedDB.metaTitle)
	}
	if title == "" {
		title = "imported-session"
	}
	sessionID := slugForImportSession(title)
	importID, err := newImportID()
	if err != nil {
		return ImportResult{}, fmt.Errorf("generate import id: %w", err)
	}

	// 6. Validate and materialize workspace BEFORE creating any session/DB records.
	var (
		wsRes      workspaceImportResult
		wsRollback = func() {}
		warnings   []string
	)
	if extracted.workspaceBundlePath != "" {
		wsRes, wsRollback, err = importWorkspaceBundle(ctx, extracted.workspaceBundlePath, extracted.manifest.Workspace, workspaceImportOpts{
			RepoPath:     req.RepoPath,
			NewRepoDir:   req.NewRepoDir,
			WorktreesDir: opts.WorktreesDir,
			TempBaseDir:  tmpDir,
			SessionID:    sessionID,
			ImportID:     importID,
		})
		if err != nil {
			return ImportResult{}, err
		}
	} else {
		cwd, rb, cerr := prepareNoWorkspaceDir(req, opts.ImportsDir, sessionID)
		if cerr != nil {
			return ImportResult{}, cerr
		}
		wsRes.Cwd = cwd
		wsRollback = rb
		warnings = append(warnings, "bundle did not include a workspace snapshot (--no-workspace)")
	}

	committed := false
	sessionCreated := false
	persistedNewSpecHash := ""
	defer func() {
		if !committed {
			if sessionCreated {
				_ = opts.Creator.RollbackImportedSession(sessionID)
			}
			if persistedNewSpecHash != "" {
				_ = opts.DaemonStore.DeleteSpecBlob(persistedNewSpecHash)
			}
			wsRollback()
		}
	}()

	// Persist accepted bundled spec blob only after SQLite and workspace validation succeed,
	// tracking whether this import inserted a new blob so rollback leaves zero leftovers.
	if specChoice.persistBlob != nil {
		_, existingErr := opts.DaemonStore.GetSpecBlobByHash(specChoice.persistBlob.Hash)
		blobWasNew := errors.Is(existingErr, store.ErrNotFound)
		if err := opts.DaemonStore.PutSpecBlob(*specChoice.persistBlob, now); err != nil {
			return ImportResult{}, fmt.Errorf("persist accepted bundled spec: %w", err)
		}
		if blobWasNew {
			persistedNewSpecHash = specChoice.persistBlob.Hash
		}
	}

	// 7. Create session through the normal Manager.CreateSession path with importer ownership,
	//    visibility=private, origin="import".
	kind := parsedDB.metaKind
	if kind == "" || kind == store.KindBot {
		// Never auto-provision bot templates or schedules on import.
		kind = store.KindStandard
	}
	model := strings.TrimSpace(parsedDB.config.Model)
	if model == "" {
		model = strings.TrimSpace(extracted.manifest.Model)
	}
	meta, err := opts.Creator.CreateImportedSession(CreateImportedSessionParams{
		ID:             sessionID,
		Title:          title,
		Kind:           kind,
		Cwd:            wsRes.Cwd,
		WorktreePath:   wsRes.WorktreePath,
		WorktreeBranch: wsRes.WorktreeBranch,
		Model:          model,
		Effort:         parsedDB.config.Effort,
		OwnerPrincipal: owner,
		Visibility:     authz.VisibilityPrivate,
		Origin:         "import",
	})
	if err != nil {
		return ImportResult{}, fmt.Errorf("create imported session: %w", err)
	}
	sessionCreated = true

	// 8. Insert validated history via SessionStore.ImportHistory (remapping all integer IDs & seqs,
	//    append-only inserts only, never bypassing append-only triggers).
	history := parsedDB.history
	history.SessionID = meta.ID
	if err := opts.Creator.ImportSessionHistory(meta.ID, history); err != nil {
		return ImportResult{}, fmt.Errorf("import session history: %w", err)
	}

	// 9. Record spec pin on imported agent (without copying exporter's budgets or cost ledger).
	if specChoice.specPin != "" {
		if err := opts.DaemonStore.UpdateAgentSpecPin(meta.ID, specChoice.specRef, specChoice.specPin, now); err != nil {
			return ImportResult{}, fmt.Errorf("update imported agent spec pin: %w", err)
		}
	}

	// 10. Record provenance in session_imports + emit durable agent_events row (actor = importer).
	if err := opts.DaemonStore.RecordSessionImport(store.SessionImport{
		ID:                importID,
		SessionID:         meta.ID,
		BundleSHA256:      extracted.bundleSHA,
		ExporterName:      extracted.manifest.ExporterDisplayName,
		SourceTitle:       extracted.manifest.SourceSessionTitle,
		CutTurnSeq:        extracted.manifest.Cut.TurnSeq,
		CutRunID:          extracted.manifest.Cut.RunID,
		SpecPin:           specChoice.specPin,
		WorkspaceRef:      wsRes.WorkspaceRef,
		ImporterPrincipal: owner,
		ImportedAt:        now.Format(time.RFC3339Nano),
	}); err != nil {
		return ImportResult{}, fmt.Errorf("record session_imports provenance: %w", err)
	}

	evSummary := fmt.Sprintf("imported session from bundle sha256=%s (exporter=%q, cut_turn=%d, spec=%s)",
		extracted.bundleSHA[:12], extracted.manifest.ExporterDisplayName, extracted.manifest.Cut.TurnSeq, specChoice.specPin)
	if _, err := opts.DaemonStore.RecordAgentEventWithActor(meta.ID, "session.imported", evSummary, importer.String(), now); err != nil {
		return ImportResult{}, fmt.Errorf("record session.imported event: %w", err)
	}

	if extracted.manifest.OmitToolOutput {
		warnings = append(warnings, "exporter omitted tool outputs (--omit-tool-output)")
	}
	if specChoice.acceptedBundled {
		warnings = append(warnings, "adopted bundled spec "+specChoice.specPin+" (--accept-bundled-spec)")
	}

	committed = true
	return ImportResult{
		SessionID:     meta.ID,
		WorkspacePath: wsRes.Cwd,
		WorkspaceRef:  wsRes.WorkspaceRef,
		SpecPin:       specChoice.specPin,
		SpecDiff:      specChoice.diff,
		BundleSHA256:  extracted.bundleSHA,
		Warnings:      warnings,
	}, nil
}

func prepareNoWorkspaceDir(req ImportRequest, importsDir, sessionID string) (string, func(), error) {
	noop := func() {}
	if strings.TrimSpace(req.RepoPath) != "" && strings.TrimSpace(req.NewRepoDir) != "" {
		return "", noop, fmt.Errorf("specify either --repo or --new-repo, not both")
	}
	if p := strings.TrimSpace(req.RepoPath); p != "" {
		abs, err := filepath.Abs(p)
		if err != nil {
			return "", noop, err
		}
		info, err := os.Stat(abs)
		if err != nil || !info.IsDir() {
			return "", noop, fmt.Errorf("--repo %q is not an existing directory", abs)
		}
		return abs, noop, nil
	}
	if p := strings.TrimSpace(req.NewRepoDir); p != "" {
		abs, err := filepath.Abs(p)
		if err != nil {
			return "", noop, err
		}
		if err := os.MkdirAll(abs, 0o755); err != nil {
			return "", noop, err
		}
		return abs, func() { _ = os.RemoveAll(abs) }, nil
	}
	base := strings.TrimSpace(importsDir)
	if base == "" {
		base = filepath.Join(os.TempDir(), "yoke-imports")
	}
	dir := filepath.Join(base, sessionID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", noop, err
	}
	return dir, func() { _ = os.RemoveAll(dir) }, nil
}

// --- Step 1: Hostile Archive Extraction & Manifest Verification ---

type extractedBundle struct {
	bundleSHA           string
	manifest            Manifest
	sessionDBPath       string
	specRaw             []byte
	workspaceBundlePath string
	scrubReport         ScrubReport
}

func memberSizeCap(name string, caps BundleCaps) (int64, bool) {
	switch name {
	case MemberManifest:
		return caps.MaxManifestBytes, true
	case MemberSessionDB:
		return caps.MaxSessionDBBytes, true
	case MemberSpecTOML:
		return caps.MaxSpecBytes, true
	case MemberWorkspaceBundle:
		return caps.MaxWorkspaceBundleBytes, true
	case MemberScrubReport:
		return caps.MaxScrubReportBytes, true
	default:
		return 0, false
	}
}

func extractAndVerifyBundle(r io.Reader, tmpDir string, caps BundleCaps) (extractedBundle, error) {
	// Hash and cap compressed input stream while reading.
	bundleHasher := sha256.New()
	compLimit := &countingLimitReader{
		r:     io.TeeReader(r, bundleHasher),
		limit: caps.MaxTotalBytes,
	}

	gz, err := gzip.NewReader(compLimit)
	if err != nil {
		if errors.Is(err, ErrBundleCapExceeded) {
			return extractedBundle{}, err
		}
		return extractedBundle{}, fmt.Errorf("%w: invalid gzip archive: %v", ErrHostileBundle, err)
	}
	defer func() { _ = gz.Close() }()

	// Also cap decompressed stream to block gzip bombs before tar reads them.
	decompLimit := &countingLimitReader{
		r:     gz,
		limit: caps.MaxTotalBytes + 64*1024, // small tar header overhead above member sum cap
	}
	tr := tar.NewReader(decompLimit)

	seen := make(map[string]bool)
	digests := make(map[string]MemberDigest)
	paths := make(map[string]string)
	var order []string
	var totalMemberBytes int64

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if errors.Is(err, ErrBundleCapExceeded) {
				return extractedBundle{}, err
			}
			return extractedBundle{}, fmt.Errorf("%w: corrupt tar stream: %v", ErrHostileBundle, err)
		}

		// Reject anything that is not a regular file (blocks symlinks, hardlinks, devices, FIFOs, dirs).
		if hdr.Typeflag != tar.TypeReg {
			return extractedBundle{}, fmt.Errorf("%w: non-regular tar member %q (type=%d) is forbidden", ErrHostileBundle, hdr.Name, hdr.Typeflag)
		}

		// Reject path traversal, absolute paths, slashes, backslashes, NUL bytes, or unknown member names.
		name := hdr.Name
		if name == "" || strings.ContainsRune(name, 0) || strings.ContainsAny(name, `/\`) || strings.Contains(name, "..") {
			return extractedBundle{}, fmt.Errorf("%w: illegal tar member path %q", ErrHostileBundle, name)
		}
		mCap, allowed := memberSizeCap(name, caps)
		if !allowed {
			return extractedBundle{}, fmt.Errorf("%w: unexpected tar member %q", ErrHostileBundle, name)
		}
		if seen[name] {
			return extractedBundle{}, fmt.Errorf("%w: duplicate tar member %q", ErrHostileBundle, name)
		}
		seen[name] = true
		order = append(order, name)

		// Enforce strict fixed member order while streaming.
		if err := validateMemberOrderPrefix(order); err != nil {
			return extractedBundle{}, err
		}

		if hdr.Size < 0 || hdr.Size > mCap {
			return extractedBundle{}, fmt.Errorf("%w: member %q size (%d bytes) exceeds cap (%d bytes)", ErrBundleCapExceeded, name, hdr.Size, mCap)
		}
		totalMemberBytes += hdr.Size
		if totalMemberBytes > caps.MaxTotalBytes {
			return extractedBundle{}, fmt.Errorf("%w: total bundle member bytes (%d) exceeds cap (%d)", ErrBundleCapExceeded, totalMemberBytes, caps.MaxTotalBytes)
		}

		destPath := filepath.Join(tmpDir, name)
		outFile, err := os.OpenFile(destPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return extractedBundle{}, fmt.Errorf("create temp member %s: %w", name, err)
		}
		mh := sha256.New()
		n, copyErr := io.Copy(io.MultiWriter(outFile, mh), io.LimitReader(tr, mCap+1))
		closeErr := outFile.Close()
		if copyErr != nil {
			if errors.Is(copyErr, ErrBundleCapExceeded) {
				return extractedBundle{}, copyErr
			}
			return extractedBundle{}, fmt.Errorf("%w: read member %q: %v", ErrHostileBundle, name, copyErr)
		}
		if closeErr != nil {
			return extractedBundle{}, closeErr
		}
		if n > mCap {
			return extractedBundle{}, fmt.Errorf("%w: member %q exceeded cap (%d bytes) while streaming", ErrBundleCapExceeded, name, mCap)
		}
		if n != hdr.Size {
			return extractedBundle{}, fmt.Errorf("%w: member %q truncated (%d != %d)", ErrHostileBundle, name, n, hdr.Size)
		}

		digests[name] = MemberDigest{
			SHA256: hex.EncodeToString(mh.Sum(nil)),
			Size:   n,
		}
		paths[name] = destPath
	}

	// Drain any trailing gzip/input bytes up to cap so bundleSHA covers the entire uploaded file.
	if _, err := io.Copy(io.Discard, compLimit); err != nil {
		if errors.Is(err, ErrBundleCapExceeded) {
			return extractedBundle{}, err
		}
		return extractedBundle{}, fmt.Errorf("%w: read trailing archive bytes: %v", ErrHostileBundle, err)
	}

	// Verify exact fixed member order and completeness.
	if !isValidCompleteMemberOrder(order) {
		return extractedBundle{}, fmt.Errorf("%w: invalid or incomplete member sequence %v", ErrHostileBundle, order)
	}

	// Parse and validate manifest.json.
	manifestBytes, err := os.ReadFile(paths[MemberManifest])
	if err != nil {
		return extractedBundle{}, fmt.Errorf("read manifest.json: %w", err)
	}
	var manifest Manifest
	dec := json.NewDecoder(bytes.NewReader(manifestBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&manifest); err != nil {
		return extractedBundle{}, fmt.Errorf("%w: malformed manifest.json: %v", ErrHostileBundle, err)
	}
	if err := ensureJSONEOF(dec); err != nil {
		return extractedBundle{}, fmt.Errorf("%w: trailing data in manifest.json: %v", ErrHostileBundle, err)
	}
	if manifest.Format != FormatVersion {
		return extractedBundle{}, fmt.Errorf("%w: unsupported bundle format %q (want %q)", ErrHostileBundle, manifest.Format, FormatVersion)
	}
	if manifest.Harness != spec.HarnessYokeNative {
		return extractedBundle{}, fmt.Errorf("%w: unsupported bundle harness %q (want %q)", ErrHostileBundle, manifest.Harness, spec.HarnessYokeNative)
	}

	// Verify manifest.Members matches the EXACT set of other members and every SHA-256 + size matches!
	expectedMembers := len(order) - 1 // excluding manifest.json
	if len(manifest.Members) != expectedMembers {
		return extractedBundle{}, fmt.Errorf("%w: manifest declares %d members, archive contains %d", ErrHostileBundle, len(manifest.Members), expectedMembers)
	}
	for _, name := range order {
		if name == MemberManifest {
			continue
		}
		claimed, ok := manifest.Members[name]
		if !ok {
			return extractedBundle{}, fmt.Errorf("%w: member %q missing from manifest.members", ErrHostileBundle, name)
		}
		actual := digests[name]
		if strings.ToLower(strings.TrimSpace(claimed.SHA256)) != actual.SHA256 {
			return extractedBundle{}, fmt.Errorf("%w: sha256 mismatch for %q (manifest=%s actual=%s)", ErrHostileBundle, name, claimed.SHA256, actual.SHA256)
		}
		if claimed.Size != actual.Size {
			return extractedBundle{}, fmt.Errorf("%w: size mismatch for %q (manifest=%d actual=%d)", ErrHostileBundle, name, claimed.Size, actual.Size)
		}
	}
	if strings.ToLower(strings.TrimSpace(manifest.ScrubReportSHA256)) != digests[MemberScrubReport].SHA256 {
		return extractedBundle{}, fmt.Errorf("%w: manifest scrub_report_sha256 mismatch", ErrHostileBundle)
	}

	hasWsMember := seen[MemberWorkspaceBundle]
	if hasWsMember && manifest.Workspace == nil {
		return extractedBundle{}, fmt.Errorf("%w: workspace.bundle present but manifest.workspace is nil", ErrHostileBundle)
	}
	if !hasWsMember && manifest.Workspace != nil {
		return extractedBundle{}, fmt.Errorf("%w: manifest.workspace set but workspace.bundle is missing", ErrHostileBundle)
	}

	// Parse scrub-report.json to confirm well-formedness.
	reportBytes, err := os.ReadFile(paths[MemberScrubReport])
	if err != nil {
		return extractedBundle{}, err
	}
	var scrubRep ScrubReport
	if err := json.Unmarshal(reportBytes, &scrubRep); err != nil {
		return extractedBundle{}, fmt.Errorf("%w: malformed scrub-report.json: %v", ErrHostileBundle, err)
	}

	specRaw, err := os.ReadFile(paths[MemberSpecTOML])
	if err != nil {
		return extractedBundle{}, err
	}

	return extractedBundle{
		bundleSHA:           hex.EncodeToString(bundleHasher.Sum(nil)),
		manifest:            manifest,
		sessionDBPath:       paths[MemberSessionDB],
		specRaw:             specRaw,
		workspaceBundlePath: paths[MemberWorkspaceBundle],
		scrubReport:         scrubRep,
	}, nil
}

func validateMemberOrderPrefix(order []string) error {
	switch len(order) {
	case 1:
		if order[0] != MemberManifest {
			return fmt.Errorf("%w: first archive member must be %s (got %q)", ErrHostileBundle, MemberManifest, order[0])
		}
	case 2:
		if order[1] != MemberSessionDB {
			return fmt.Errorf("%w: second archive member must be %s (got %q)", ErrHostileBundle, MemberSessionDB, order[1])
		}
	case 3:
		if order[2] != MemberSpecTOML {
			return fmt.Errorf("%w: third archive member must be %s (got %q)", ErrHostileBundle, MemberSpecTOML, order[2])
		}
	case 4:
		if order[3] != MemberWorkspaceBundle && order[3] != MemberScrubReport {
			return fmt.Errorf("%w: fourth archive member must be %s or %s (got %q)", ErrHostileBundle, MemberWorkspaceBundle, MemberScrubReport, order[3])
		}
	case 5:
		if order[3] != MemberWorkspaceBundle || order[4] != MemberScrubReport {
			return fmt.Errorf("%w: unexpected fifth archive member %q", ErrHostileBundle, order[4])
		}
	default:
		return fmt.Errorf("%w: too many archive members (%d)", ErrHostileBundle, len(order))
	}
	return nil
}

func isValidCompleteMemberOrder(order []string) bool {
	if len(order) == 4 {
		return order[0] == MemberManifest && order[1] == MemberSessionDB &&
			order[2] == MemberSpecTOML && order[3] == MemberScrubReport
	}
	if len(order) == 5 {
		return order[0] == MemberManifest && order[1] == MemberSessionDB &&
			order[2] == MemberSpecTOML && order[3] == MemberWorkspaceBundle &&
			order[4] == MemberScrubReport
	}
	return false
}

type countingLimitReader struct {
	r     io.Reader
	limit int64
	read  int64
}

func (c *countingLimitReader) Read(p []byte) (int, error) {
	if c.limit > 0 && c.read >= c.limit {
		var one [1]byte
		n, err := c.r.Read(one[:])
		if n > 0 {
			return 0, fmt.Errorf("%w: stream exceeded limit (%d bytes)", ErrBundleCapExceeded, c.limit)
		}
		if err != nil {
			return 0, err
		}
		return 0, io.EOF
	}
	toRead := p
	if c.limit > 0 && int64(len(toRead)) > c.limit-c.read {
		toRead = p[:c.limit-c.read]
	}
	n, err := c.r.Read(toRead)
	c.read += int64(n)
	return n, err
}

// --- Step 2: Spec Pin Verification & Safe Adoption Policy ---

type resolvedImportSpec struct {
	specRef         string
	specPin         string
	diff            *CompiledPolicyDiff
	persistBlob     *store.SpecBlob
	acceptedBundled bool
}

func resolveImportSpec(
	rawSpec []byte,
	manifestPin string,
	bundleSHA string,
	specIndex *spec.Index,
	req ImportRequest,
) (resolvedImportSpec, error) {
	if strings.TrimSpace(req.SpecRef) != "" && strings.TrimSpace(req.AcceptBundledSpec) != "" {
		return resolvedImportSpec{}, fmt.Errorf("specify either --spec or --accept-bundled-spec=<bundled_pin>, not both")
	}

	parsedSpec, err := spec.ParseBytes(rawSpec, ".toml")
	if err != nil {
		return resolvedImportSpec{}, fmt.Errorf("%w: invalid bundled spec.toml: %v", ErrHostileBundle, err)
	}
	actualFullHash := spec.FullContentHash(rawSpec)

	// Verify manifest.SpecPin matches spec.toml name & content hash!
	pinBody := strings.TrimPrefix(strings.TrimSpace(manifestPin), "spec:")
	pinName, pinHash, hasAt := strings.Cut(pinBody, "@")
	pinName = strings.TrimSpace(pinName)
	pinHash = strings.ToLower(strings.TrimSpace(pinHash))
	if !hasAt || pinName == "" || !reLowerHexMin12.MatchString(pinHash) {
		return resolvedImportSpec{}, fmt.Errorf("%w: malformed manifest spec_pin %q", ErrHostileBundle, manifestPin)
	}
	if pinName != parsedSpec.Metadata.Name {
		return resolvedImportSpec{}, fmt.Errorf("%w: spec.toml name %q does not match manifest spec_pin %q", ErrHostileBundle, parsedSpec.Metadata.Name, manifestPin)
	}
	if !strings.HasPrefix(actualFullHash, pinHash) {
		return resolvedImportSpec{}, fmt.Errorf("%w: spec.toml content hash %s does not match manifest spec_pin %q", ErrHostileBundle, actualFullHash, manifestPin)
	}

	canonicalBundledPin := fmt.Sprintf("spec:%s@%s", parsedSpec.Metadata.Name, actualFullHash)
	bundledIndexed := spec.IndexedSpec{
		Ref:      fmt.Sprintf("spec:%s@%s", parsedSpec.Metadata.Name, actualFullHash[:12]),
		Name:     parsedSpec.Metadata.Name,
		Hash:     actualFullHash[:12],
		FullHash: actualFullHash,
		Source:   "import:" + bundleSHA,
		Spec:     parsedSpec,
	}

	// Case 1: User explicitly chose a local spec (`--spec <local>`).
	if strings.TrimSpace(req.SpecRef) != "" {
		local, err := specIndex.Resolve(req.SpecRef, false)
		if err != nil {
			return resolvedImportSpec{}, fmt.Errorf("resolve --spec %q: %w", req.SpecRef, err)
		}
		return resolvedImportSpec{
			specRef: local.Ref,
			specPin: local.CanonicalPin(),
		}, nil
	}

	// Compute compiled policy diff against importer's default ("worker") preset for review / --accept-bundled-spec.
	desc := spec.YokeNativeDescriptor()
	baselineSpec, berr := specIndex.Resolve("worker", false)
	if berr != nil {
		return resolvedImportSpec{}, fmt.Errorf("resolve importer default spec: %w", berr)
	}
	baselineCompiled, berr := spec.Compile(baselineSpec, desc, spec.BoundedOverrides{}, spec.CompileOptions{
		RuntimeIsolation: "I2",
		AgentIdle:        true,
	})
	if berr != nil {
		return resolvedImportSpec{}, fmt.Errorf("compile importer default spec: %w", berr)
	}
	bundledCompiled, berr := spec.Compile(bundledIndexed, desc, spec.BoundedOverrides{}, spec.CompileOptions{
		RuntimeIsolation: "I2",
		AgentIdle:        true,
	})
	if berr != nil {
		return resolvedImportSpec{}, fmt.Errorf("%w: bundled spec fails policy compilation: %v", ErrHostileBundle, berr)
	}
	policyDiff := DiffCompiledPolicies(baselineSpec, baselineCompiled, bundledIndexed, bundledCompiled)

	// Case 2: User explicitly passed --accept-bundled-spec=<bundled_pin> matching the reviewed pin.
	if acceptPin := strings.TrimSpace(req.AcceptBundledSpec); acceptPin != "" {
		if acceptPin != canonicalBundledPin {
			return resolvedImportSpec{}, &SpecApprovalRequiredError{
				BundledPin: canonicalBundledPin,
				Diff:       policyDiff,
			}
		}
		blob := store.SpecBlob{
			Hash:   actualFullHash,
			Name:   parsedSpec.Metadata.Name,
			Raw:    append([]byte(nil), rawSpec...),
			Source: "import:" + bundleSHA,
		}
		return resolvedImportSpec{
			specRef:         bundledIndexed.Ref,
			specPin:         canonicalBundledPin,
			diff:            &policyDiff,
			persistBlob:     &blob,
			acceptedBundled: true,
		}, nil
	}

	// Case 3: Default — match an existing LOCAL spec by exact full pin hash; NEVER silently adopt unknown specs!
	if localMatch, err := specIndex.Resolve(canonicalBundledPin, false); err == nil && localMatch.FullHash == actualFullHash {
		return resolvedImportSpec{
			specRef: localMatch.Ref,
			specPin: localMatch.CanonicalPin(),
		}, nil
	}

	return resolvedImportSpec{}, &SpecApprovalRequiredError{
		BundledPin: canonicalBundledPin,
		Diff:       policyDiff,
	}
}

// --- Step 3: Hostile SQLite Inspection & Strict Row Parsing ---

type parsedBundleDB struct {
	metaTitle string
	metaKind  store.SessionKind
	config    store.SessionConfig
	history   store.ImportedHistory
}

func readAndValidateBundleSessionDB(dbPath string, caps BundleCaps) (parsedBundleDB, error) {
	// 1. Verify SQLite3 file magic header before touching sqlite driver.
	magic, err := readFilePrefix(dbPath, 16)
	if err != nil {
		return parsedBundleDB{}, fmt.Errorf("%w: read session.db header: %v", ErrHostileBundle, err)
	}
	if string(magic) != "SQLite format 3\x00" {
		return parsedBundleDB{}, fmt.Errorf("%w: session.db is not a valid SQLite 3 database", ErrHostileBundle)
	}

	// 2. Open strictly read-only with trusted_schema=OFF, query_only=ON, and SQLITE_LIMIT_LENGTH on one pinned conn.
	ctx := context.Background()
	u := &url.URL{
		Scheme:   "file",
		Path:     dbPath,
		RawQuery: "mode=ro&_pragma=query_only(1)&_pragma=trusted_schema(0)&_pragma=busy_timeout(5000)",
	}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return parsedBundleDB{}, fmt.Errorf("%w: open session.db read-only: %v", ErrHostileBundle, err)
	}
	db.SetMaxOpenConns(1)
	defer func() { _ = db.Close() }()

	conn, err := db.Conn(ctx)
	if err != nil {
		return parsedBundleDB{}, fmt.Errorf("%w: acquire session.db conn: %v", ErrHostileBundle, err)
	}
	defer func() { _ = conn.Close() }()

	if _, err := conn.ExecContext(ctx, `PRAGMA trusted_schema = OFF;`); err != nil {
		return parsedBundleDB{}, fmt.Errorf("%w: set trusted_schema=OFF: %v", ErrHostileBundle, err)
	}
	if _, err := conn.ExecContext(ctx, `PRAGMA query_only = ON;`); err != nil {
		return parsedBundleDB{}, fmt.Errorf("%w: set query_only=ON: %v", ErrHostileBundle, err)
	}
	var trustedSchema, queryOnly int
	if err := conn.QueryRowContext(ctx, `PRAGMA trusted_schema`).Scan(&trustedSchema); err != nil || trustedSchema != 0 {
		return parsedBundleDB{}, fmt.Errorf("%w: failed to enforce trusted_schema=OFF", ErrHostileBundle)
	}
	if err := conn.QueryRowContext(ctx, `PRAGMA query_only`).Scan(&queryOnly); err != nil || queryOnly != 1 {
		return parsedBundleDB{}, fmt.Errorf("%w: failed to enforce query_only=ON", ErrHostileBundle)
	}
	limitLen := int(caps.MaxRowBytes)
	if limitLen <= 0 || int64(limitLen) > DefaultMaxRowBytes {
		limitLen = int(DefaultMaxRowBytes)
	}
	if _, err := sqlite.Limit(conn, sqlite3.SQLITE_LIMIT_LENGTH, limitLen); err != nil {
		return parsedBundleDB{}, fmt.Errorf("%w: enforce SQLITE_LIMIT_LENGTH: %v", ErrHostileBundle, err)
	}

	// 3. Inspect sqlite_master and compare every object's exact DDL against store.SessionBundleSchemaDDL().
	if err := validateBundleSQLiteSchema(ctx, conn); err != nil {
		return parsedBundleDB{}, err
	}

	// Enforce a strict cumulative byte budget (including per-row Go struct overhead) and
	// total row-count cap across all imported rows so empty-row amplification cannot OOM.
	const importedRowOverheadBytes int64 = 512
	var totalBytes int64
	var totalRows int
	budget := caps.MaxTotalHistoryBytes
	if budget <= 0 {
		budget = caps.MaxSessionDBBytes
	}
	maxRows := caps.MaxTotalRows
	if maxRows <= 0 {
		maxRows = DefaultMaxTotalRows
	}
	chargeBytes := func(n int64, where string) error {
		totalRows++
		if maxRows > 0 && totalRows > maxRows {
			return fmt.Errorf("%w: imported row count (%d) exceeded limit (%d) at %s", ErrBundleCapExceeded, totalRows, maxRows, where)
		}
		if n < 0 {
			n = 0
		}
		totalBytes += importedRowOverheadBytes + n
		if budget > 0 && totalBytes > budget {
			return fmt.Errorf("%w: cumulative imported history bytes (%d) exceeded budget (%d) at %s", ErrBundleCapExceeded, totalBytes, budget, where)
		}
		return nil
	}

	var out parsedBundleDB

	// 4. Read session_meta (only allow-listed safe fields; owner/visibility/origin/cwd/worktree ignored!).
	var kindStr string
	if err := conn.QueryRowContext(ctx, `SELECT title, kind FROM session_meta LIMIT 1`).Scan(&out.metaTitle, &kindStr); err != nil {
		return parsedBundleDB{}, fmt.Errorf("%w: read session_meta: %v", ErrHostileBundle, err)
	}
	if int64(len(out.metaTitle)) > caps.MaxRowBytes {
		return parsedBundleDB{}, fmt.Errorf("%w: session_meta.title exceeds row cap", ErrHostileBundle)
	}
	if err := chargeBytes(int64(len(out.metaTitle)+len(kindStr)), "session_meta"); err != nil {
		return parsedBundleDB{}, err
	}
	out.metaKind = store.SessionKind(kindStr)

	// 5. Read session_config — never adopt as a whole:
	//    keep only model and effort, reset path fields (memory_file, compact_prompt_path)
	//    to importer defaults, and clamp max_* fields.
	var rawCfg store.SessionConfig
	var reload int
	err = conn.QueryRowContext(ctx, `
		SELECT model, effort, compact_mode, compact_tokens, compact_percent, reload_prompt,
		       memory_file, compact_prompt_path, max_tool_rounds, provider_timeout_sec,
		       max_output_tokens, max_depth, max_agents, max_leaf_tools, updated_at
		FROM session_config WHERE singleton_id = 1`).Scan(
		&rawCfg.Model, &rawCfg.Effort, &rawCfg.CompactMode, &rawCfg.CompactTokens,
		&rawCfg.CompactPercent, &reload, &rawCfg.MemoryFile, &rawCfg.CompactPromptPath,
		&rawCfg.MaxToolRounds, &rawCfg.ProviderTimeoutSec, &rawCfg.MaxOutputTokens,
		&rawCfg.MaxDepth, &rawCfg.MaxAgents, &rawCfg.MaxLeafTools, &rawCfg.UpdatedAt,
	)
	if err != nil {
		return parsedBundleDB{}, fmt.Errorf("%w: read session_config: %v", ErrHostileBundle, err)
	}
	out.config = store.SanitizeImportedSessionConfig(rawCfg)
	cfgCopy := out.config
	out.history.Config = &cfgCopy

	// 6. Read and hash-verify blobs.
	blobSet := make(map[string]bool)
	{
		rows, err := conn.QueryContext(ctx, `SELECT sha256, mime_type, bytes, created_at FROM blobs ORDER BY rowid ASC`)
		if err != nil {
			return parsedBundleDB{}, fmt.Errorf("%w: read blobs: %v", ErrHostileBundle, err)
		}
		for rows.Next() {
			var b store.BlobRecord
			if err := rows.Scan(&b.SHA256, &b.MimeType, &b.Bytes, &b.CreatedAt); err != nil {
				_ = rows.Close()
				return parsedBundleDB{}, fmt.Errorf("%w: scan blob: %v", ErrHostileBundle, err)
			}
			if int64(len(b.Bytes)) > caps.MaxRowBytes {
				_ = rows.Close()
				return parsedBundleDB{}, fmt.Errorf("%w: blob %q exceeds per-row size cap", ErrBundleCapExceeded, b.SHA256)
			}
			if err := chargeBytes(int64(len(b.Bytes)+len(b.SHA256)+len(b.MimeType)), "blobs"); err != nil {
				_ = rows.Close()
				return parsedBundleDB{}, err
			}
			if !reLowerHex64.MatchString(b.SHA256) {
				_ = rows.Close()
				return parsedBundleDB{}, fmt.Errorf("%w: invalid blob sha256 %q", ErrHostileBundle, b.SHA256)
			}
			sum := sha256.Sum256(b.Bytes)
			if hex.EncodeToString(sum[:]) != b.SHA256 {
				_ = rows.Close()
				return parsedBundleDB{}, fmt.Errorf("%w: blob sha256 mismatch for %q", ErrHostileBundle, b.SHA256)
			}
			blobSet[b.SHA256] = true
			out.history.Blobs = append(out.history.Blobs, b)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return parsedBundleDB{}, fmt.Errorf("%w: iterate blobs: %v", ErrHostileBundle, err)
		}
		_ = rows.Close()
	}

	// 7. Read agents (allow-list status and role).
	{
		rows, err := conn.QueryContext(ctx, `
			SELECT id, COALESCE(parent_agent_id, ''), depth, role, task_prompt, status, final_result, created_at, completed_at
			FROM agents ORDER BY depth ASC, created_at ASC, id ASC`)
		if err != nil {
			return parsedBundleDB{}, fmt.Errorf("%w: read agents: %v", ErrHostileBundle, err)
		}
		for rows.Next() {
			var a store.SessionAgent
			if err := rows.Scan(&a.ID, &a.ParentAgentID, &a.Depth, &a.Role, &a.TaskPrompt, &a.Status, &a.FinalResult, &a.CreatedAt, &a.CompletedAt); err != nil {
				_ = rows.Close()
				return parsedBundleDB{}, fmt.Errorf("%w: scan agent: %v", ErrHostileBundle, err)
			}
			if a.ID == "" || a.Depth < 0 || int64(len(a.TaskPrompt)+len(a.FinalResult)) > caps.MaxRowBytes {
				_ = rows.Close()
				return parsedBundleDB{}, fmt.Errorf("%w: invalid agent row %q", ErrHostileBundle, a.ID)
			}
			if !allowedImportAgentStatuses[a.Status] {
				_ = rows.Close()
				return parsedBundleDB{}, fmt.Errorf("%w: agent %q has disallowed status %q", ErrHostileBundle, a.ID, a.Status)
			}
			if !reSafeAgentRole.MatchString(a.Role) {
				_ = rows.Close()
				return parsedBundleDB{}, fmt.Errorf("%w: agent %q has disallowed role %q", ErrHostileBundle, a.ID, a.Role)
			}
			if err := chargeBytes(int64(len(a.ID)+len(a.Role)+len(a.TaskPrompt)+len(a.FinalResult)), "agents"); err != nil {
				_ = rows.Close()
				return parsedBundleDB{}, err
			}
			out.history.Agents = append(out.history.Agents, a)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return parsedBundleDB{}, fmt.Errorf("%w: iterate agents: %v", ErrHostileBundle, err)
		}
		_ = rows.Close()
	}

	// 8. Read config_snapshots (verify system_prompt_sha256 exists in blobs; clear exporter memory_file_path).
	{
		rows, err := conn.QueryContext(ctx, `
			SELECT id, model, effort, cwd, system_prompt_sha256, memory_file_path, memory_sha256,
			       reload_prompt, compact_mode, compact_percent, compact_tokens,
			       max_tool_rounds, max_depth, max_agents, max_leaf_tools, created_at
			FROM config_snapshots ORDER BY rowid ASC`)
		if err != nil {
			return parsedBundleDB{}, fmt.Errorf("%w: read config_snapshots: %v", ErrHostileBundle, err)
		}
		for rows.Next() {
			var cs store.ConfigSnapshot
			var rel int
			if err := rows.Scan(
				&cs.ID, &cs.Model, &cs.Effort, &cs.Cwd, &cs.SystemPromptSHA256, &cs.MemoryFilePath, &cs.MemorySHA256,
				&rel, &cs.CompactMode, &cs.CompactPercent, &cs.CompactTokens,
				&cs.MaxToolRounds, &cs.MaxDepth, &cs.MaxAgents, &cs.MaxLeafTools, &cs.CreatedAt,
			); err != nil {
				_ = rows.Close()
				return parsedBundleDB{}, fmt.Errorf("%w: scan config_snapshot: %v", ErrHostileBundle, err)
			}
			if !blobSet[cs.SystemPromptSHA256] {
				_ = rows.Close()
				return parsedBundleDB{}, fmt.Errorf("%w: config_snapshot %q references missing blob %q", ErrHostileBundle, cs.ID, cs.SystemPromptSHA256)
			}
			if cs.MemorySHA256 != "" && !blobSet[cs.MemorySHA256] {
				_ = rows.Close()
				return parsedBundleDB{}, fmt.Errorf("%w: config_snapshot %q references missing memory blob %q", ErrHostileBundle, cs.ID, cs.MemorySHA256)
			}
			if err := chargeBytes(int64(len(cs.ID)+len(cs.Model)+len(cs.Cwd)+len(cs.MemoryFilePath)), "config_snapshots"); err != nil {
				_ = rows.Close()
				return parsedBundleDB{}, err
			}
			cs.MemoryFilePath = ""
			cs.ReloadPrompt = rel != 0
			out.history.ConfigSnapshots = append(out.history.ConfigSnapshots, cs)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return parsedBundleDB{}, fmt.Errorf("%w: iterate config_snapshots: %v", ErrHostileBundle, err)
		}
		_ = rows.Close()
	}

	// 9. Read runs (all MUST be settled).
	{
		rows, err := conn.QueryContext(ctx, `
			SELECT id, agent_id, config_snapshot_id, trigger_source, state, output_schema,
			       input_tokens, cached_tokens, output_tokens, cost_usd, error_message,
			       created_seq, cancel_requested_seq, settled_seq, started_at, ended_at
			FROM runs ORDER BY created_seq ASC, rowid ASC`)
		if err != nil {
			return parsedBundleDB{}, fmt.Errorf("%w: read runs: %v", ErrHostileBundle, err)
		}
		for rows.Next() {
			var r store.Run
			var st string
			var cseq, sseq sql.NullInt64
			if err := rows.Scan(
				&r.ID, &r.AgentID, &r.ConfigSnapshotID, &r.TriggerSource, &st, &r.OutputSchema,
				&r.InputTokens, &r.CachedTokens, &r.OutputTokens, &r.CostUSD, &r.ErrorMessage,
				&r.CreatedSeq, &cseq, &sseq, &r.StartedAt, &r.EndedAt,
			); err != nil {
				_ = rows.Close()
				return parsedBundleDB{}, fmt.Errorf("%w: scan run: %v", ErrHostileBundle, err)
			}
			r.State = store.RunState(st)
			if (r.State != store.RunStateSucceeded && r.State != store.RunStateFailed && r.State != store.RunStateCancelled) || !sseq.Valid {
				_ = rows.Close()
				return parsedBundleDB{}, fmt.Errorf("%w: run %q is unsettled (state=%q)", ErrHostileBundle, r.ID, r.State)
			}
			if cseq.Valid {
				v := cseq.Int64
				r.CancelRequestedSeq = &v
			}
			sv := sseq.Int64
			r.SettledSeq = &sv
			if int64(len(r.ErrorMessage)+len(r.OutputSchema)) > caps.MaxRowBytes {
				_ = rows.Close()
				return parsedBundleDB{}, fmt.Errorf("%w: run %q exceeds row cap", ErrBundleCapExceeded, r.ID)
			}
			if err := chargeBytes(int64(len(r.ID)+len(r.TriggerSource)+len(r.OutputSchema)+len(r.ErrorMessage)), "runs"); err != nil {
				_ = rows.Close()
				return parsedBundleDB{}, err
			}
			out.history.Runs = append(out.history.Runs, r)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return parsedBundleDB{}, fmt.Errorf("%w: iterate runs: %v", ErrHostileBundle, err)
		}
		_ = rows.Close()
	}

	// 10. Read steps (all MUST be settled, valid JSON detail_json).
	{
		rows, err := conn.QueryContext(ctx, `
			SELECT id, run_id, agent_id, step_index, step_kind, state, repair_policy,
			       call_id, tool_name, detail_json, input_tokens, cached_tokens, output_tokens,
			       cost_usd, error_message, created_seq, settled_seq, created_at, settled_at
			FROM steps ORDER BY id ASC`)
		if err != nil {
			return parsedBundleDB{}, fmt.Errorf("%w: read steps: %v", ErrHostileBundle, err)
		}
		for rows.Next() {
			var s store.Step
			var k, st, rp string
			var sseq sql.NullInt64
			if err := rows.Scan(
				&s.ID, &s.RunID, &s.AgentID, &s.StepIndex, &k, &st, &rp,
				&s.CallID, &s.ToolName, &s.DetailJSON, &s.InputTokens, &s.CachedTokens, &s.OutputTokens,
				&s.CostUSD, &s.ErrorMessage, &s.CreatedSeq, &sseq, &s.CreatedAt, &s.SettledAt,
			); err != nil {
				_ = rows.Close()
				return parsedBundleDB{}, fmt.Errorf("%w: scan step: %v", ErrHostileBundle, err)
			}
			if st != string(store.StepStateSettled) || !sseq.Valid {
				_ = rows.Close()
				return parsedBundleDB{}, fmt.Errorf("%w: step %d is unsettled (state=%q)", ErrHostileBundle, s.ID, st)
			}
			if int64(len(s.DetailJSON)+len(s.ErrorMessage)) > caps.MaxRowBytes {
				_ = rows.Close()
				return parsedBundleDB{}, fmt.Errorf("%w: step %d exceeds row cap", ErrBundleCapExceeded, s.ID)
			}
			if err := chargeBytes(int64(len(s.DetailJSON)+len(s.ErrorMessage)+len(s.CallID)+len(s.ToolName)), "steps"); err != nil {
				_ = rows.Close()
				return parsedBundleDB{}, err
			}
			if strings.TrimSpace(s.DetailJSON) != "" && !json.Valid([]byte(s.DetailJSON)) {
				_ = rows.Close()
				return parsedBundleDB{}, fmt.Errorf("%w: step %d has malformed detail_json", ErrHostileBundle, s.ID)
			}
			s.StepKind = store.StepKind(k)
			s.State = store.StepState(st)
			s.RepairPolicy = store.RepairPolicy(rp)
			sv := sseq.Int64
			s.SettledSeq = &sv
			out.history.Steps = append(out.history.Steps, s)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return parsedBundleDB{}, fmt.Errorf("%w: iterate steps: %v", ErrHostileBundle, err)
		}
		_ = rows.Close()
	}

	// 11. Read settled submissions only (reject any queued/running pending submissions!).
	{
		rows, err := conn.QueryContext(ctx, `
			SELECT id, agent_id, kind, delivery_mode, state, source, content, attachments,
			       consumed_run, response_summary, created_seq, settled_seq, created_at, settled_at
			FROM submissions ORDER BY id ASC`)
		if err != nil {
			return parsedBundleDB{}, fmt.Errorf("%w: read submissions: %v", ErrHostileBundle, err)
		}
		for rows.Next() {
			var sub store.Submission
			var k, dm, st, att string
			var sseq sql.NullInt64
			if err := rows.Scan(
				&sub.ID, &sub.AgentID, &k, &dm, &st, &sub.Source, &sub.Content, &att,
				&sub.ConsumedRun, &sub.ResponseSummary, &sub.CreatedSeq, &sseq, &sub.CreatedAt, &sub.SettledAt,
			); err != nil {
				_ = rows.Close()
				return parsedBundleDB{}, fmt.Errorf("%w: scan submission: %v", ErrHostileBundle, err)
			}
			if !sseq.Valid || st == string(store.SubStateQueued) || st == string(store.SubStateRunning) {
				_ = rows.Close()
				return parsedBundleDB{}, fmt.Errorf("%w: bundle contains unsettled submission %d (state=%q)", ErrHostileBundle, sub.ID, st)
			}
			if int64(len(sub.Content)+len(sub.ResponseSummary)+len(att)) > caps.MaxRowBytes {
				_ = rows.Close()
				return parsedBundleDB{}, fmt.Errorf("%w: submission %d exceeds row cap", ErrBundleCapExceeded, sub.ID)
			}
			if err := chargeBytes(int64(len(sub.Content)+len(sub.ResponseSummary)+len(att)+len(sub.Source)), "submissions"); err != nil {
				_ = rows.Close()
				return parsedBundleDB{}, err
			}
			sub.Kind = store.SubmissionKind(k)
			sub.DeliveryMode = store.DeliveryMode(dm)
			sub.State = store.SubmissionState(st)
			sv := sseq.Int64
			sub.SettledSeq = &sv
			out.history.Submissions = append(out.history.Submissions, sub)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return parsedBundleDB{}, fmt.Errorf("%w: iterate submissions: %v", ErrHostileBundle, err)
		}
		_ = rows.Close()
	}

	// 12. Read and strictly validate messages (allowlisted role + strict parts_json + per-row & total caps!).
	msgSet := make(map[int64]bool)
	{
		rows, err := conn.QueryContext(ctx, `
			SELECT id, agent_id, run_id, step_index, turn_group_id, role, parts_json, compacted_by_id, created_at
			FROM messages ORDER BY id ASC`)
		if err != nil {
			return parsedBundleDB{}, fmt.Errorf("%w: read messages: %v", ErrHostileBundle, err)
		}
		for rows.Next() {
			var m store.Message
			var pjson string
			if err := rows.Scan(&m.ID, &m.AgentID, &m.RunID, &m.StepIndex, &m.TurnGroupID, &m.Role, &pjson, &m.CompactedByID, &m.CreatedAt); err != nil {
				_ = rows.Close()
				return parsedBundleDB{}, fmt.Errorf("%w: scan message: %v", ErrHostileBundle, err)
			}
			if !allowedImportMessageRoles[m.Role] {
				_ = rows.Close()
				return parsedBundleDB{}, fmt.Errorf("%w: message %d has disallowed role %q", ErrHostileBundle, m.ID, m.Role)
			}
			if int64(len(pjson)) > caps.MaxRowBytes {
				_ = rows.Close()
				return parsedBundleDB{}, fmt.Errorf("%w: message %d parts_json exceeds row cap", ErrBundleCapExceeded, m.ID)
			}
			if err := chargeBytes(int64(len(pjson)+len(m.Role)+len(m.AgentID)), "messages"); err != nil {
				_ = rows.Close()
				return parsedBundleDB{}, err
			}
			parts, perr := validatePartsJSON(pjson, blobSet)
			if perr != nil {
				_ = rows.Close()
				return parsedBundleDB{}, fmt.Errorf("%w: message %d invalid parts_json: %v", ErrHostileBundle, m.ID, perr)
			}
			m.Parts = parts
			msgSet[m.ID] = true
			out.history.Messages = append(out.history.Messages, m)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return parsedBundleDB{}, fmt.Errorf("%w: iterate messages: %v", ErrHostileBundle, err)
		}
		_ = rows.Close()
	}

	// 13. Read compactions.
	{
		rows, err := conn.QueryContext(ctx, `
			SELECT id, agent_id, run_id, mode, up_to_message_id, summary_message_id,
			       tokens_before, tokens_after, memory_flushed, created_at
			FROM compactions ORDER BY id ASC`)
		if err != nil {
			return parsedBundleDB{}, fmt.Errorf("%w: read compactions: %v", ErrHostileBundle, err)
		}
		for rows.Next() {
			var c store.CompactionRecord
			var mf int
			if err := rows.Scan(&c.ID, &c.AgentID, &c.RunID, &c.Mode, &c.UpToMessageID, &c.SummaryMessageID, &c.TokensBefore, &c.TokensAfter, &mf, &c.CreatedAt); err != nil {
				_ = rows.Close()
				return parsedBundleDB{}, fmt.Errorf("%w: scan compaction: %v", ErrHostileBundle, err)
			}
			if !msgSet[c.UpToMessageID] || !msgSet[c.SummaryMessageID] {
				_ = rows.Close()
				return parsedBundleDB{}, fmt.Errorf("%w: compaction %d references missing message id", ErrHostileBundle, c.ID)
			}
			if err := chargeBytes(int64(len(c.AgentID)+len(c.RunID)+len(c.Mode)+64), "compactions"); err != nil {
				_ = rows.Close()
				return parsedBundleDB{}, err
			}
			c.MemoryFlushed = mf != 0
			out.history.Compactions = append(out.history.Compactions, c)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return parsedBundleDB{}, fmt.Errorf("%w: iterate compactions: %v", ErrHostileBundle, err)
		}
		_ = rows.Close()
	}

	// 14. Read tool_executions.
	{
		rows, err := conn.QueryContext(ctx, `
			SELECT call_id, run_id, agent_id, step_index, tool_name, args_json, status,
			       output_text, is_truncated, duration_ms, started_at, ended_at
			FROM tool_executions ORDER BY rowid ASC`)
		if err != nil {
			return parsedBundleDB{}, fmt.Errorf("%w: read tool_executions: %v", ErrHostileBundle, err)
		}
		for rows.Next() {
			var te store.ToolExecution
			var st string
			var tr int
			if err := rows.Scan(
				&te.CallID, &te.RunID, &te.AgentID, &te.StepIndex, &te.ToolName, &te.ArgsJSON, &st,
				&te.OutputText, &tr, &te.DurationMs, &te.StartedAt, &te.EndedAt,
			); err != nil {
				_ = rows.Close()
				return parsedBundleDB{}, fmt.Errorf("%w: scan tool_execution: %v", ErrHostileBundle, err)
			}
			if int64(len(te.ArgsJSON)+len(te.OutputText)) > caps.MaxRowBytes {
				_ = rows.Close()
				return parsedBundleDB{}, fmt.Errorf("%w: tool_execution %q exceeds row cap", ErrBundleCapExceeded, te.CallID)
			}
			if err := chargeBytes(int64(len(te.CallID)+len(te.ToolName)+len(te.ArgsJSON)+len(te.OutputText)), "tool_executions"); err != nil {
				_ = rows.Close()
				return parsedBundleDB{}, err
			}
			if strings.TrimSpace(te.ArgsJSON) != "" && !json.Valid([]byte(te.ArgsJSON)) {
				_ = rows.Close()
				return parsedBundleDB{}, fmt.Errorf("%w: tool_execution %q has malformed args_json", ErrHostileBundle, te.CallID)
			}
			te.Status = store.ToolStatus(st)
			te.IsTruncated = tr != 0
			te.SpillPath = ""
			out.history.ToolExecutions = append(out.history.ToolExecutions, te)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return parsedBundleDB{}, fmt.Errorf("%w: iterate tool_executions: %v", ErrHostileBundle, err)
		}
		_ = rows.Close()
	}

	// 15. Read trajectory_events (always marked untrusted on import).
	{
		rows, err := conn.QueryContext(ctx, `
			SELECT seq, event_id, schema_version, timestamp, layer, type, agent_id,
			       session_id, turn_seq, harness, native_ref, trusted, payload_json
			FROM trajectory_events ORDER BY seq ASC`)
		if err != nil {
			return parsedBundleDB{}, fmt.Errorf("%w: read trajectory_events: %v", ErrHostileBundle, err)
		}
		for rows.Next() {
			var ev store.TrajectoryEvent
			var layer string
			var tr int
			if err := rows.Scan(
				&ev.Seq, &ev.EventID, &ev.SchemaVersion, &ev.Timestamp, &layer, &ev.Type,
				&ev.AgentID, &ev.SessionID, &ev.TurnSeq, &ev.Harness, &ev.NativeRef,
				&tr, &ev.PayloadJSON,
			); err != nil {
				_ = rows.Close()
				return parsedBundleDB{}, fmt.Errorf("%w: scan trajectory_event: %v", ErrHostileBundle, err)
			}
			switch store.TrajectoryLayer(layer) {
			case store.LayerLifecycle, store.LayerTrajectory, store.LayerHarness:
			default:
				_ = rows.Close()
				return parsedBundleDB{}, fmt.Errorf("%w: invalid trajectory_event layer %q", ErrHostileBundle, layer)
			}
			if int64(len(ev.PayloadJSON)) > caps.MaxRowBytes {
				_ = rows.Close()
				return parsedBundleDB{}, fmt.Errorf("%w: trajectory_event %d exceeds row cap", ErrBundleCapExceeded, ev.Seq)
			}
			if err := chargeBytes(int64(len(ev.EventID)+len(ev.Type)+len(ev.NativeRef)+len(ev.PayloadJSON)), "trajectory_events"); err != nil {
				_ = rows.Close()
				return parsedBundleDB{}, err
			}
			if strings.TrimSpace(ev.PayloadJSON) != "" && !json.Valid([]byte(ev.PayloadJSON)) {
				_ = rows.Close()
				return parsedBundleDB{}, fmt.Errorf("%w: trajectory_event %d has malformed payload_json", ErrHostileBundle, ev.Seq)
			}
			ev.Layer = store.TrajectoryLayer(layer)
			ev.Trusted = false
			out.history.TrajectoryEvents = append(out.history.TrajectoryEvents, ev)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return parsedBundleDB{}, fmt.Errorf("%w: iterate trajectory_events: %v", ErrHostileBundle, err)
		}
		_ = rows.Close()
	}

	return out, nil
}

type canonicalSchemaObj struct {
	objType string
	name    string
	tblName string
	normSQL string
}

var (
	canonicalSchemaOnce sync.Once
	canonicalSchemaMap  map[string]canonicalSchemaObj
	canonicalSchemaErr  error
)

func normalizeSchemaSQL(raw string) string {
	return strings.Join(strings.Fields(strings.TrimSuffix(strings.TrimSpace(raw), ";")), " ")
}

func loadCanonicalBundleSchema() (map[string]canonicalSchemaObj, error) {
	canonicalSchemaOnce.Do(func() {
		db, err := sql.Open("sqlite", "file::memory:")
		if err != nil {
			canonicalSchemaErr = err
			return
		}
		defer func() { _ = db.Close() }()
		if _, err := db.Exec(store.SessionBundleSchemaDDL()); err != nil {
			canonicalSchemaErr = err
			return
		}
		rows, err := db.Query(`SELECT type, name, tbl_name, COALESCE(sql, '') FROM sqlite_master`)
		if err != nil {
			canonicalSchemaErr = err
			return
		}
		defer rows.Close()
		m := make(map[string]canonicalSchemaObj)
		for rows.Next() {
			var objType, name, tblName, ddl string
			if serr := rows.Scan(&objType, &name, &tblName, &ddl); serr != nil {
				canonicalSchemaErr = serr
				return
			}
			if objType == "index" && strings.HasPrefix(name, "sqlite_autoindex_") {
				continue
			}
			if objType == "table" && name == "sqlite_sequence" {
				continue
			}
			m[objType+"\x00"+name] = canonicalSchemaObj{
				objType: objType,
				name:    name,
				tblName: tblName,
				normSQL: normalizeSchemaSQL(ddl),
			}
		}
		if err := rows.Err(); err != nil {
			canonicalSchemaErr = err
			return
		}
		canonicalSchemaMap = m
	})
	return canonicalSchemaMap, canonicalSchemaErr
}

func validateBundleSQLiteSchema(ctx context.Context, conn *sql.Conn) error {
	expected, err := loadCanonicalBundleSchema()
	if err != nil {
		return fmt.Errorf("load canonical bundle schema: %w", err)
	}
	rows, err := conn.QueryContext(ctx, `SELECT type, name, tbl_name, COALESCE(sql, '') FROM sqlite_master`)
	if err != nil {
		return fmt.Errorf("%w: inspect sqlite_master: %v", ErrHostileBundle, err)
	}
	defer rows.Close()

	seenTables := make(map[string]bool)
	for rows.Next() {
		var objType, name, tblName, ddl string
		if err := rows.Scan(&objType, &name, &tblName, &ddl); err != nil {
			return fmt.Errorf("%w: scan sqlite_master: %v", ErrHostileBundle, err)
		}
		switch objType {
		case "trigger":
			return fmt.Errorf("%w: SQLite trigger %q is forbidden in imported session.db", ErrHostileBundle, name)
		case "view":
			return fmt.Errorf("%w: SQLite view %q is forbidden in imported session.db", ErrHostileBundle, name)
		case "table":
			if name == "sqlite_sequence" {
				if tblName != "sqlite_sequence" || normalizeSchemaSQL(ddl) != "CREATE TABLE sqlite_sequence(name,seq)" {
					return fmt.Errorf("%w: tampered sqlite_sequence DDL in imported session.db", ErrHostileBundle)
				}
				continue
			}
			exp, ok := expected["table\x00"+name]
			if !ok || !allowedBundleTables[name] {
				return fmt.Errorf("%w: unexpected SQLite table %q in imported session.db", ErrHostileBundle, name)
			}
			if tblName != exp.tblName || normalizeSchemaSQL(ddl) != exp.normSQL {
				return fmt.Errorf("%w: SQLite table %q DDL does not match canonical session bundle schema", ErrHostileBundle, name)
			}
			seenTables[name] = true
		case "index":
			if strings.HasPrefix(name, "sqlite_autoindex_") {
				if ddl != "" || !allowedBundleTables[tblName] {
					return fmt.Errorf("%w: invalid sqlite_autoindex %q on table %q", ErrHostileBundle, name, tblName)
				}
				continue
			}
			exp, ok := expected["index\x00"+name]
			if !ok || !allowedBundleIndexes[name] {
				return fmt.Errorf("%w: unexpected SQLite index %q in imported session.db", ErrHostileBundle, name)
			}
			if tblName != exp.tblName || normalizeSchemaSQL(ddl) != exp.normSQL {
				return fmt.Errorf("%w: SQLite index %q DDL does not match canonical session bundle schema", ErrHostileBundle, name)
			}
		default:
			return fmt.Errorf("%w: unexpected SQLite schema object type %q (%q)", ErrHostileBundle, objType, name)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("%w: iterate sqlite_master: %v", ErrHostileBundle, err)
	}
	for _, reqTbl := range []string{"session_meta", "session_config", "agents", "runs", "messages"} {
		if !seenTables[reqTbl] {
			return fmt.Errorf("%w: imported session.db missing required table %q", ErrHostileBundle, reqTbl)
		}
	}
	return nil
}

func validatePartsJSON(raw string, blobSet map[string]bool) ([]store.MessagePart, error) {
	trimmed := strings.TrimSpace(raw)
	if !utf8.ValidString(trimmed) {
		return nil, fmt.Errorf("invalid UTF-8")
	}
	if !strings.HasPrefix(trimmed, "[") {
		return nil, fmt.Errorf("parts_json must be a JSON array")
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.DisallowUnknownFields()
	var parts []store.MessagePart
	if err := dec.Decode(&parts); err != nil {
		return nil, err
	}
	if err := ensureJSONEOF(dec); err != nil {
		return nil, err
	}
	if parts == nil {
		return nil, fmt.Errorf("parts_json decoded to nil")
	}
	for i, p := range parts {
		if p.FunctionCall != nil {
			if strings.TrimSpace(p.FunctionCall.Name) == "" {
				return nil, fmt.Errorf("part %d: functionCall.name is empty", i)
			}
			if len(p.FunctionCall.Args) > 0 && !json.Valid(p.FunctionCall.Args) {
				return nil, fmt.Errorf("part %d: functionCall.args is invalid JSON", i)
			}
		}
		if p.FunctionResponse != nil {
			if strings.TrimSpace(p.FunctionResponse.Name) == "" {
				return nil, fmt.Errorf("part %d: functionResponse.name is empty", i)
			}
		}
		if p.BlobRef != nil {
			if !reLowerHex64.MatchString(p.BlobRef.SHA256) {
				return nil, fmt.Errorf("part %d: invalid blobRef.sha256 %q", i, p.BlobRef.SHA256)
			}
			if !blobSet[p.BlobRef.SHA256] {
				return nil, fmt.Errorf("part %d: blobRef %q not found in blobs table", i, p.BlobRef.SHA256)
			}
		}
	}
	return parts, nil
}

func ensureJSONEOF(dec *json.Decoder) error {
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return fmt.Errorf("unexpected trailing JSON token")
		}
		return err
	}
	return nil
}
