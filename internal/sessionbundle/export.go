package sessionbundle

import (
	"archive/tar"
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
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/tchoi2/yoke/internal/spec"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
	_ "modernc.org/sqlite"
)

// ExportRequest holds user-supplied export parameters.
type ExportRequest struct {
	AtTurn              int      `json:"at_turn,omitempty"`
	OmitToolOutput      bool     `json:"omit_tool_output,omitempty"`
	NoWorkspace         bool     `json:"no_workspace,omitempty"`
	IncludePaths        []string `json:"include_path,omitempty"`
	IncludeIgnored      bool     `json:"include_ignored,omitempty"`
	ExporterDisplayName string   `json:"exporter_display_name,omitempty"`
}

// ExportOptions configures the core session bundle exporter.
type ExportOptions struct {
	SessionID            string
	SourceDBPath         string
	WorkDir              string
	Harness              string
	SpecRaw              []byte
	SpecPin              string
	SpecPolicy           workspace.PathPolicy
	RolloverSummary      string
	YokeVersion          string
	Caps                 BundleCaps
	HostIdentity         HostIdentity
	KnownSecrets         []KnownSecret
	OutputPath           string
	TempBaseDir          string
	Now                  func() time.Time
	ResolveTurnWorkspace func(ctx context.Context, turnSeq int) (*WorkspaceCheckpoint, error)

	mut exportMutations // unexported test-only mutation controls
}

// exportMutations holds unexported test-only switches used to prove each security invariant
// has a live test that fails when disabled. Always zero in production.
type exportMutations struct {
	SkipScrubber         bool
	SkipVacuum           bool
	SkipKnownValueScrub  bool
	SkipSelfScan         bool
	PlantPreVacuumCanary string
}

// ExportResult describes a built `.yokesession` bundle.
type ExportResult struct {
	BundlePath      string
	BundleSHA256    string
	BundleSize      int64
	Manifest        Manifest
	ScrubReport     ScrubReport
	ScrubReportJSON []byte
	PreviewSummary  ExportPreviewSummary
}

// IsSupportedExportHarness reports whether harness is supported by v1 session export.
func IsSupportedExportHarness(harness string) bool {
	switch strings.ToLower(strings.TrimSpace(harness)) {
	case "", "yoke", spec.HarnessYokeNative:
		return true
	default:
		return false
	}
}

// ExportToFile builds a scrubbed, self-scanned `.yokesession` bundle at opts.OutputPath.
func ExportToFile(ctx context.Context, opts ExportOptions, req ExportRequest) (ExportResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return ExportResult{}, err
	}
	if !IsSupportedExportHarness(opts.Harness) {
		return ExportResult{}, fmt.Errorf("%w: harness %q is not supported in v1 (only yoke-native sessions are supported; claude-code and opencode store transcripts outside session.db)",
			ErrUnsupportedHarness, opts.Harness)
	}
	if strings.TrimSpace(opts.SourceDBPath) == "" {
		return ExportResult{}, fmt.Errorf("source session.db path is required")
	}
	if strings.TrimSpace(opts.OutputPath) == "" {
		return ExportResult{}, fmt.Errorf("output path is required")
	}
	if len(opts.SpecRaw) == 0 {
		return ExportResult{}, fmt.Errorf("spec.toml bytes are required for export")
	}

	caps := opts.Caps.normalize()
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	now := nowFn().UTC()

	// 1. Open source session.db strictly read-only and verify settled state.
	srcStore, err := store.OpenSessionStoreReadOnly(opts.SourceDBPath)
	if err != nil {
		return ExportResult{}, fmt.Errorf("open source session.db read-only: %w", err)
	}
	defer func() { _ = srcStore.Close() }()

	ds := srcStore.DeriveState(false)
	if ds.LiveRuns > 0 || ds.OpenSteps > 0 {
		return ExportResult{}, fmt.Errorf("%w: %d live run(s), %d open step(s); wait for the turn to settle before exporting",
			ErrSessionNotSettled, ds.LiveRuns, ds.OpenSteps)
	}

	// 2. Choose settled turn cut boundary and read allow-listed source rows up to cut,
	//    enforcing the same total row-count cap as import.
	snapshot, cut, err := readSourceUpToCut(srcStore.DB(), req.AtTurn, caps.MaxTotalRows)
	if err != nil {
		return ExportResult{}, err
	}

	// 3. Build scrubber and validate spec.toml contains no high-confidence secrets.
	scrubber := NewScrubber(ScrubberConfig{
		HostIdentity:        opts.HostIdentity,
		KnownSecrets:        opts.KnownSecrets,
		SkipKnownValueScrub: opts.mut.SkipKnownValueScrub,
		SkipAllScrub:        opts.mut.SkipScrubber,
	})
	if err := scrubber.ScanSpecRaw(opts.SpecRaw); err != nil {
		return ExportResult{}, err
	}
	if int64(len(opts.SpecRaw)) > caps.MaxSpecBytes {
		return ExportResult{}, fmt.Errorf("%w: spec.toml (%d bytes) exceeds cap (%d bytes)", ErrBundleCapExceeded, len(opts.SpecRaw), caps.MaxSpecBytes)
	}

	// Compute/verify canonical spec_pin against raw spec bytes.
	specPin := strings.TrimSpace(opts.SpecPin)
	if specPin == "" {
		sp, perr := spec.ParseBytes(opts.SpecRaw, ".toml")
		if perr != nil {
			return ExportResult{}, fmt.Errorf("parse spec.toml for export: %w", perr)
		}
		specPin = fmt.Sprintf("spec:%s@%s", sp.Metadata.Name, spec.FullContentHash(opts.SpecRaw))
	}

	// 4. Create private 0700 temp staging dir for archive members (under TempBaseDir when configured).
	tmpBase := strings.TrimSpace(opts.TempBaseDir)
	if tmpBase != "" {
		if err := os.MkdirAll(tmpBase, 0o700); err != nil {
			return ExportResult{}, fmt.Errorf("mkdir export temp base dir: %w", err)
		}
		_ = os.Chmod(tmpBase, 0o700)
	}
	tmpDir, err := os.MkdirTemp(tmpBase, "yoke-export-build-*")
	if err != nil {
		return ExportResult{}, fmt.Errorf("mkdir export temp dir: %w", err)
	}
	_ = os.Chmod(tmpDir, 0o700)
	defer func() { _ = os.RemoveAll(tmpDir) }()

	// 5. Build fresh scrubbed session.db row-by-row with secure_delete + VACUUM.
	tmpSessionDB := filepath.Join(tmpDir, MemberSessionDB)
	if err := buildFreshExportSessionDB(tmpSessionDB, snapshot, scrubber, req.OmitToolOutput, caps, opts.HostIdentity.DataDir, opts.mut); err != nil {
		return ExportResult{}, err
	}
	dbInfo, err := os.Stat(tmpSessionDB)
	if err != nil {
		return ExportResult{}, fmt.Errorf("stat fresh session.db: %w", err)
	}
	if dbInfo.Size() > caps.MaxSessionDBBytes {
		return ExportResult{}, fmt.Errorf("%w: session.db (%d bytes) exceeds cap (%d bytes)", ErrBundleCapExceeded, dbInfo.Size(), caps.MaxSessionDBBytes)
	}

	// 6. Export workspace snapshot bundle (unless --no-workspace).
	//    When --at-turn N is requested, require a verified workspace checkpoint recorded at turn N
	//    rather than silently exporting the current later worktree.
	var wsExport exportedWorkspace
	tmpWsBundle := filepath.Join(tmpDir, MemberWorkspaceBundle)
	if !req.NoWorkspace {
		workDir := strings.TrimSpace(opts.WorkDir)
		if workDir == "" {
			workDir = strings.TrimSpace(snapshot.meta.WorktreePath)
		}
		if workDir == "" {
			workDir = strings.TrimSpace(snapshot.meta.Cwd)
		}
		var cp *WorkspaceCheckpoint
		if req.AtTurn > 0 {
			if opts.ResolveTurnWorkspace == nil {
				return ExportResult{}, fmt.Errorf("%w: turn %d has no verified workspace checkpoint (use --no-workspace for transcript-only export or omit --at-turn to export the latest settled turn)", ErrNoTurnCheckpoint, req.AtTurn)
			}
			var rerr error
			cp, rerr = opts.ResolveTurnWorkspace(ctx, req.AtTurn)
			if rerr != nil {
				if errors.Is(rerr, ErrNoTurnCheckpoint) {
					return ExportResult{}, rerr
				}
				return ExportResult{}, fmt.Errorf("%w: turn %d: %v", ErrNoTurnCheckpoint, req.AtTurn, rerr)
			}
			if cp == nil || strings.TrimSpace(cp.TreeOID) == "" || strings.TrimSpace(cp.PrivateGitDir) == "" {
				return ExportResult{}, fmt.Errorf("%w: turn %d has no verified workspace checkpoint (use --no-workspace for transcript-only export or omit --at-turn to export the latest settled turn)", ErrNoTurnCheckpoint, req.AtTurn)
			}
		}
		wsExport, err = exportWorkspaceBundle(ctx, workspaceExportParams{
			WorkDir:        workDir,
			SpecPolicy:     opts.SpecPolicy,
			IncludePaths:   req.IncludePaths,
			IncludeIgnored: req.IncludeIgnored,
			Scrubber:       scrubber,
			Checkpoint:     cp,
			BundleDest:     tmpWsBundle,
			TempBaseDir:    tmpDir,
			MaxBundleBytes: caps.MaxWorkspaceBundleBytes,
			Now:            now,
		})
		if err != nil {
			return ExportResult{}, err
		}
	}

	// 7. Scrub metadata fields for manifest.
	exporterName := strings.TrimSpace(req.ExporterDisplayName)
	if exporterName == "" {
		exporterName = "exporter"
	}
	exporterName = scrubber.ScrubText(MemberManifest, "exporter_display_name", exporterName)
	sourceTitle := scrubber.ScrubText(MemberManifest, "source_session_title", snapshot.meta.Title)
	rolloverSummary := ""
	if strings.TrimSpace(opts.RolloverSummary) != "" {
		rolloverSummary = scrubber.ScrubText(MemberManifest, "rollover_summary", opts.RolloverSummary)
	}

	// 8. Finalize scrub-report.json.
	report := scrubber.Report()
	reportBytes, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return ExportResult{}, fmt.Errorf("marshal scrub-report.json: %w", err)
	}
	reportBytes = append(reportBytes, '\n')
	if int64(len(reportBytes)) > caps.MaxScrubReportBytes {
		return ExportResult{}, fmt.Errorf("%w: scrub-report.json (%d bytes) exceeds cap (%d bytes)", ErrBundleCapExceeded, len(reportBytes), caps.MaxScrubReportBytes)
	}
	tmpReportPath := filepath.Join(tmpDir, MemberScrubReport)
	if err := os.WriteFile(tmpReportPath, reportBytes, 0o600); err != nil {
		return ExportResult{}, fmt.Errorf("write temp scrub-report.json: %w", err)
	}
	tmpSpecPath := filepath.Join(tmpDir, MemberSpecTOML)
	if err := os.WriteFile(tmpSpecPath, opts.SpecRaw, 0o600); err != nil {
		return ExportResult{}, fmt.Errorf("write temp spec.toml: %w", err)
	}

	// 9. Raw-byte self-scan of every member (including session.db free pages).
	if !opts.mut.SkipSelfScan {
		rawDB, rerr := os.ReadFile(tmpSessionDB)
		if rerr != nil {
			return ExportResult{}, fmt.Errorf("read fresh session.db for self-scan: %w", rerr)
		}
		if serr := scrubber.SelfScanRawBytes(MemberSessionDB, rawDB); serr != nil {
			return ExportResult{}, serr
		}
		if serr := scrubber.SelfScanRawBytes(MemberSpecTOML, opts.SpecRaw); serr != nil {
			return ExportResult{}, serr
		}
		if serr := scrubber.SelfScanRawBytes(MemberScrubReport, reportBytes); serr != nil {
			return ExportResult{}, serr
		}
	}

	// 10. Compute member digests and assemble manifest.json.
	members := make(map[string]MemberDigest, 4)
	for _, m := range []struct {
		name string
		path string
	}{
		{MemberSessionDB, tmpSessionDB},
		{MemberSpecTOML, tmpSpecPath},
		{MemberScrubReport, tmpReportPath},
	} {
		dig, derr := hashFile(m.path)
		if derr != nil {
			return ExportResult{}, fmt.Errorf("hash %s: %w", m.name, derr)
		}
		members[m.name] = dig
	}
	if !req.NoWorkspace {
		dig, derr := hashFile(tmpWsBundle)
		if derr != nil {
			return ExportResult{}, fmt.Errorf("hash %s: %w", MemberWorkspaceBundle, derr)
		}
		members[MemberWorkspaceBundle] = dig
	}

	yokeVer := strings.TrimSpace(opts.YokeVersion)
	if yokeVer == "" {
		yokeVer = "0.6.0"
	}
	manifest := Manifest{
		Format:              FormatVersion,
		YokeVersion:         yokeVer,
		Harness:             spec.HarnessYokeNative,
		Cut:                 cut,
		CreatedAt:           now.Format(time.RFC3339Nano),
		ExporterDisplayName: exporterName,
		SourceSessionTitle:  sourceTitle,
		Model:               snapshot.config.Model,
		MessageCount:        len(snapshot.messages),
		RunCount:            len(snapshot.runs),
		SpecPin:             specPin,
		ScrubReportSHA256:   members[MemberScrubReport].SHA256,
		OmitToolOutput:      req.OmitToolOutput,
		RolloverSummary:     rolloverSummary,
		Workspace:           wsExport.Manifest,
		Members:             members,
	}
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return ExportResult{}, fmt.Errorf("marshal manifest.json: %w", err)
	}
	manifestBytes = append(manifestBytes, '\n')
	if int64(len(manifestBytes)) > caps.MaxManifestBytes {
		return ExportResult{}, fmt.Errorf("%w: manifest.json (%d bytes) exceeds cap (%d bytes)", ErrBundleCapExceeded, len(manifestBytes), caps.MaxManifestBytes)
	}
	if !opts.mut.SkipSelfScan {
		if serr := scrubber.SelfScanRawBytes(MemberManifest, manifestBytes); serr != nil {
			return ExportResult{}, serr
		}
	}
	tmpManifestPath := filepath.Join(tmpDir, MemberManifest)
	if err := os.WriteFile(tmpManifestPath, manifestBytes, 0o600); err != nil {
		return ExportResult{}, fmt.Errorf("write temp manifest.json: %w", err)
	}

	// 11. Stream fixed-order tar+gzip archive enforcing MaxTotalBytes.
	orderedMembers := []struct {
		name string
		path string
	}{
		{MemberManifest, tmpManifestPath},
		{MemberSessionDB, tmpSessionDB},
		{MemberSpecTOML, tmpSpecPath},
	}
	if !req.NoWorkspace {
		orderedMembers = append(orderedMembers, struct {
			name string
			path string
		}{MemberWorkspaceBundle, tmpWsBundle})
	}
	orderedMembers = append(orderedMembers, struct {
		name string
		path string
	}{MemberScrubReport, tmpReportPath})

	bundleSHA, bundleSize, err := writeTarGzArchive(opts.OutputPath, orderedMembers, now, caps.MaxTotalBytes)
	if err != nil {
		return ExportResult{}, err
	}

	preview := ExportPreviewSummary{
		TotalRedactions:          report.TotalRedactions,
		CountsByCategory:         report.CountsByCategory,
		RiskyCarriers:            report.RiskyCarriers,
		WorkspaceIncluded:        !req.NoWorkspace,
		WorkspaceFiles:           wsExport.Files,
		WorkspaceFileCount:       len(wsExport.Files),
		WorkspaceBytes:           wsExport.Size,
		WorkspaceIncludeIgnored:  wsExport.IncludeIgnored,
		WorkspaceIgnoredExcluded: wsExport.IgnoredExcluded,
		WorkspaceIgnoredFiles:    wsExport.IgnoredFiles,
		OmitToolOutput:           req.OmitToolOutput,
	}
	return ExportResult{
		BundlePath:      opts.OutputPath,
		BundleSHA256:    bundleSHA,
		BundleSize:      bundleSize,
		Manifest:        manifest,
		ScrubReport:     report,
		ScrubReportJSON: reportBytes,
		PreviewSummary:  preview,
	}, nil
}

type sourceCutSnapshot struct {
	meta             store.SessionMeta
	config           store.SessionConfig
	blobs            []store.BlobRecord
	agents           []store.SessionAgent
	configSnapshots  []store.ConfigSnapshot
	runs             []store.Run
	steps            []store.Step
	submissions      []store.Submission
	messages         []store.Message
	compactions      []store.CompactionRecord
	toolExecutions   []store.ToolExecution
	trajectoryEvents []store.TrajectoryEvent
}

func readSourceUpToCut(db *sql.DB, atTurn int, maxRows int) (sourceCutSnapshot, CutPoint, error) {
	if atTurn < 0 {
		return sourceCutSnapshot{}, CutPoint{}, fmt.Errorf("%w: at_turn must be >= 0 (got %d)", ErrInvalidCutTurn, atTurn)
	}
	if maxRows <= 0 {
		maxRows = DefaultMaxTotalRows
	}
	totalRows := 0
	chargeRow := func(where string) error {
		totalRows++
		if maxRows > 0 && totalRows > maxRows {
			return fmt.Errorf("%w: exported row count (%d) exceeded limit (%d) at %s", ErrBundleCapExceeded, totalRows, maxRows, where)
		}
		return nil
	}
	var out sourceCutSnapshot

	// 1. session_meta
	var kindStr string
	var pinned, unread, arch int
	err := db.QueryRow(`
		SELECT id, title, kind, parent_session_id, template, cwd, worktree_path, worktree_branch, pinned, unread, archived, created_at, updated_at
		FROM session_meta LIMIT 1`).Scan(
		&out.meta.ID, &out.meta.Title, &kindStr, &out.meta.ParentSessionID, &out.meta.Template,
		&out.meta.Cwd, &out.meta.WorktreePath, &out.meta.WorktreeBranch,
		&pinned, &unread, &arch, &out.meta.CreatedAt, &out.meta.UpdatedAt,
	)
	if err != nil {
		return sourceCutSnapshot{}, CutPoint{}, fmt.Errorf("read session_meta: %w", err)
	}
	if err := chargeRow("session_meta"); err != nil {
		return sourceCutSnapshot{}, CutPoint{}, err
	}
	out.meta.Kind = store.SessionKind(kindStr)

	// 2. session_config
	var reload int
	err = db.QueryRow(`
		SELECT model, effort, compact_mode, compact_tokens, compact_percent, reload_prompt,
		       memory_file, compact_prompt_path, max_tool_rounds, provider_timeout_sec,
		       max_output_tokens, max_depth, max_agents, max_leaf_tools, updated_at
		FROM session_config WHERE singleton_id = 1`).Scan(
		&out.config.Model, &out.config.Effort, &out.config.CompactMode, &out.config.CompactTokens,
		&out.config.CompactPercent, &reload, &out.config.MemoryFile, &out.config.CompactPromptPath,
		&out.config.MaxToolRounds, &out.config.ProviderTimeoutSec, &out.config.MaxOutputTokens,
		&out.config.MaxDepth, &out.config.MaxAgents, &out.config.MaxLeafTools, &out.config.UpdatedAt,
	)
	if err != nil {
		out.config = store.DefaultSessionConfig("")
	} else {
		out.config.ReloadPrompt = reload != 0
		out.config.Normalize()
	}

	// 3. Load all runs in sequence order and determine cut boundary from settled root runs.
	allRuns, err := readAllRuns(db)
	if err != nil {
		return sourceCutSnapshot{}, CutPoint{}, err
	}
	var settledRootRuns []store.Run
	for _, r := range allRuns {
		if r.State == store.RunStateActive || r.State == store.RunStateSettling || r.SettledSeq == nil {
			return sourceCutSnapshot{}, CutPoint{}, fmt.Errorf("%w: run %s is still %s", ErrSessionNotSettled, r.ID, r.State)
		}
		if r.AgentID == "root" {
			settledRootRuns = append(settledRootRuns, r)
		}
	}

	var cut CutPoint
	var cutSeq int64
	var cutEndedAt string
	hasCutRun := false
	if atTurn > 0 {
		if atTurn > len(settledRootRuns) {
			return sourceCutSnapshot{}, CutPoint{}, fmt.Errorf("%w: turn %d requested, but session has only %d settled turn(s)",
				ErrInvalidCutTurn, atTurn, len(settledRootRuns))
		}
		cr := settledRootRuns[atTurn-1]
		cut = CutPoint{TurnSeq: atTurn, RunID: cr.ID}
		cutSeq = *cr.SettledSeq
		cutEndedAt = cr.EndedAt
		hasCutRun = true
	} else if len(settledRootRuns) > 0 {
		cr := settledRootRuns[len(settledRootRuns)-1]
		cut = CutPoint{TurnSeq: len(settledRootRuns), RunID: cr.ID}
		cutSeq = *cr.SettledSeq
		cutEndedAt = cr.EndedAt
		hasCutRun = true
	}

	keptRunIDs := make(map[string]bool)
	keptAgentIDs := map[string]bool{"root": true}
	keptSnapIDs := make(map[string]bool)

	for _, r := range allRuns {
		if !hasCutRun {
			continue
		}
		if r.CreatedSeq <= cutSeq && r.SettledSeq != nil && *r.SettledSeq <= cutSeq {
			if err := chargeRow("runs"); err != nil {
				return sourceCutSnapshot{}, CutPoint{}, err
			}
			out.runs = append(out.runs, r)
			keptRunIDs[r.ID] = true
			keptAgentIDs[r.AgentID] = true
			keptSnapIDs[r.ConfigSnapshotID] = true
		}
	}

	// 4. Steps for kept runs.
	if steps, err := readAllSteps(db); err != nil {
		return sourceCutSnapshot{}, CutPoint{}, err
	} else {
		for _, stp := range steps {
			if keptRunIDs[stp.RunID] && stp.State == store.StepStateSettled {
				if err := chargeRow("steps"); err != nil {
					return sourceCutSnapshot{}, CutPoint{}, err
				}
				out.steps = append(out.steps, stp)
				keptAgentIDs[stp.AgentID] = true
			}
		}
	}

	// 5. Settled submissions that were actually consumed by kept runs (unrun submissions dropped!).
	if subs, err := readAllSubmissions(db); err != nil {
		return sourceCutSnapshot{}, CutPoint{}, err
	} else {
		for _, sub := range subs {
			if sub.SettledSeq != nil && sub.ConsumedRun != "" && keptRunIDs[sub.ConsumedRun] {
				if err := chargeRow("submissions"); err != nil {
					return sourceCutSnapshot{}, CutPoint{}, err
				}
				out.submissions = append(out.submissions, sub)
				keptAgentIDs[sub.AgentID] = true
			}
		}
	}

	// 6. Messages up to cut.
	allMsgs, err := readAllMessages(db)
	if err != nil {
		return sourceCutSnapshot{}, CutPoint{}, err
	}
	keptMsgIDs := make(map[int64]bool)
	for _, m := range allMsgs {
		keep := false
		if m.RunID != "" {
			keep = keptRunIDs[m.RunID]
		} else if !hasCutRun || cutEndedAt == "" || m.CreatedAt <= cutEndedAt {
			keep = true
		}
		if keep {
			if err := chargeRow("messages"); err != nil {
				return sourceCutSnapshot{}, CutPoint{}, err
			}
			out.messages = append(out.messages, m)
			keptMsgIDs[m.ID] = true
			keptAgentIDs[m.AgentID] = true
		}
	}

	// 7. Compactions whose run and referenced messages are in the cut.
	allComps, err := readAllCompactions(db)
	if err != nil {
		return sourceCutSnapshot{}, CutPoint{}, err
	}
	keptCompIDs := make(map[int64]bool)
	for _, c := range allComps {
		runOK := c.RunID == "" || keptRunIDs[c.RunID]
		if runOK && keptMsgIDs[c.UpToMessageID] && keptMsgIDs[c.SummaryMessageID] {
			if err := chargeRow("compactions"); err != nil {
				return sourceCutSnapshot{}, CutPoint{}, err
			}
			out.compactions = append(out.compactions, c)
			keptCompIDs[c.ID] = true
			keptAgentIDs[c.AgentID] = true
		}
	}
	// Clear compacted_by_id on messages that were only compacted AFTER the cut.
	for i := range out.messages {
		if out.messages[i].CompactedByID > 0 && !keptCompIDs[out.messages[i].CompactedByID] {
			out.messages[i].CompactedByID = 0
		}
	}

	// 8. Tool executions for kept runs.
	allTools, err := readAllToolExecutions(db)
	if err != nil {
		return sourceCutSnapshot{}, CutPoint{}, err
	}
	for _, te := range allTools {
		if keptRunIDs[te.RunID] {
			if err := chargeRow("tool_executions"); err != nil {
				return sourceCutSnapshot{}, CutPoint{}, err
			}
			out.toolExecutions = append(out.toolExecutions, te)
			keptAgentIDs[te.AgentID] = true
		}
	}

	// 9. Trajectory events up to cut.
	allTraj, err := readAllTrajectoryEvents(db)
	if err != nil {
		return sourceCutSnapshot{}, CutPoint{}, err
	}
	for _, ev := range allTraj {
		keep := false
		if atTurn == 0 {
			keep = true
		} else if ev.TurnSeq > 0 {
			keep = ev.TurnSeq <= cut.TurnSeq
		} else if cutEndedAt == "" || ev.Timestamp <= cutEndedAt {
			keep = true
		}
		if keep {
			if err := chargeRow("trajectory_events"); err != nil {
				return sourceCutSnapshot{}, CutPoint{}, err
			}
			out.trajectoryEvents = append(out.trajectoryEvents, ev)
		}
	}

	// 10. Agents (include parent chain for any kept sub-agent).
	allAgents, err := readAllAgents(db)
	if err != nil {
		return sourceCutSnapshot{}, CutPoint{}, err
	}
	agentByID := make(map[string]store.SessionAgent, len(allAgents))
	for _, a := range allAgents {
		agentByID[a.ID] = a
	}
	for id := range keptAgentIDs {
		cur := id
		for hop := 0; hop < 32; hop++ {
			a, ok := agentByID[cur]
			if !ok || a.ParentAgentID == "" {
				break
			}
			keptAgentIDs[a.ParentAgentID] = true
			cur = a.ParentAgentID
		}
	}
	for _, a := range allAgents {
		if keptAgentIDs[a.ID] {
			if err := chargeRow("agents"); err != nil {
				return sourceCutSnapshot{}, CutPoint{}, err
			}
			out.agents = append(out.agents, a)
		}
	}

	// 11. Config snapshots referenced by kept runs.
	allSnaps, err := readAllConfigSnapshots(db)
	if err != nil {
		return sourceCutSnapshot{}, CutPoint{}, err
	}
	referencedBlobs := make(map[string]bool)
	for _, snap := range allSnaps {
		if keptSnapIDs[snap.ID] {
			if err := chargeRow("config_snapshots"); err != nil {
				return sourceCutSnapshot{}, CutPoint{}, err
			}
			out.configSnapshots = append(out.configSnapshots, snap)
			if snap.SystemPromptSHA256 != "" {
				referencedBlobs[snap.SystemPromptSHA256] = true
			}
			if snap.MemorySHA256 != "" {
				referencedBlobs[snap.MemorySHA256] = true
			}
		}
	}
	for _, m := range out.messages {
		for _, p := range m.Parts {
			if p.BlobRef != nil && p.BlobRef.SHA256 != "" {
				referencedBlobs[p.BlobRef.SHA256] = true
			}
		}
	}

	// 12. Only referenced blobs.
	allBlobs, err := readAllBlobs(db)
	if err != nil {
		return sourceCutSnapshot{}, CutPoint{}, err
	}
	for _, b := range allBlobs {
		if referencedBlobs[b.SHA256] {
			if err := chargeRow("blobs"); err != nil {
				return sourceCutSnapshot{}, CutPoint{}, err
			}
			out.blobs = append(out.blobs, b)
		}
	}

	return out, cut, nil
}

func buildFreshExportSessionDB(
	destPath string,
	snap sourceCutSnapshot,
	scrubber *Scrubber,
	omitToolOutput bool,
	caps BundleCaps,
	allowedSpillRoot string,
	mut exportMutations,
) error {
	f, err := os.OpenFile(destPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("create fresh session.db: %w", err)
	}
	_ = f.Close()

	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(DELETE)&_pragma=synchronous(FULL)&_pragma=foreign_keys(ON)&_pragma=secure_delete(ON)&_pragma=busy_timeout(5000)", destPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return fmt.Errorf("open fresh session.db: %w", err)
	}
	db.SetMaxOpenConns(1)
	defer func() { _ = db.Close() }()

	if _, err := db.Exec(`PRAGMA secure_delete = ON;`); err != nil {
		return fmt.Errorf("enable secure_delete: %w", err)
	}
	if _, err := db.Exec(store.SessionBundleSchemaDDL()); err != nil {
		return fmt.Errorf("create bundle session schema: %w", err)
	}

	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	nextSeq := func(evType, ts string) (int64, error) {
		if ts == "" {
			ts = time.Now().UTC().Format(time.RFC3339Nano)
		}
		res, err := tx.Exec(`INSERT INTO events_seq (event_type, created_at) VALUES (?, ?)`, evType, ts)
		if err != nil {
			return 0, err
		}
		return res.LastInsertId()
	}

	// 1. session_meta (placeholders for cwd/worktree/owner/origin).
	scrubbedTitle := scrubber.ScrubText(MemberSessionDB, "session_meta.title", snap.meta.Title)
	scrubbedTemplate := scrubber.ScrubText(MemberSessionDB, "session_meta.template", snap.meta.Template)
	kind := string(snap.meta.Kind)
	if kind == "" {
		kind = string(store.KindStandard)
	}
	if _, err := tx.Exec(`
		INSERT INTO session_meta (
			id, title, kind, parent_session_id, template, cwd, worktree_path, worktree_branch,
			owner_principal, origin, pinned, unread, archived, created_at, updated_at
		) VALUES ('exported', ?, ?, '', ?, '<workspace>', '', '', 'local:exporter', 'export', 0, 0, 0, ?, ?)`,
		scrubbedTitle, kind, scrubbedTemplate, snap.meta.CreatedAt, snap.meta.UpdatedAt,
	); err != nil {
		return fmt.Errorf("insert session_meta: %w", err)
	}

	// 2. session_config
	sc := snap.config
	sc.Normalize()
	sc.MemoryFile = scrubber.ScrubText(MemberSessionDB, "session_config.memory_file", sc.MemoryFile)
	sc.CompactPromptPath = scrubber.ScrubText(MemberSessionDB, "session_config.compact_prompt_path", sc.CompactPromptPath)
	reloadInt := 0
	if sc.ReloadPrompt {
		reloadInt = 1
	}
	if _, err := tx.Exec(`
		INSERT INTO session_config (
			singleton_id, model, effort, compact_mode, compact_tokens, compact_percent,
			reload_prompt, memory_file, compact_prompt_path, max_tool_rounds,
			provider_timeout_sec, max_output_tokens, max_depth, max_agents, max_leaf_tools, updated_at
		) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		sc.Model, sc.Effort, sc.CompactMode, sc.CompactTokens, sc.CompactPercent,
		reloadInt, sc.MemoryFile, sc.CompactPromptPath, sc.MaxToolRounds,
		sc.ProviderTimeoutSec, sc.MaxOutputTokens, sc.MaxDepth, sc.MaxAgents, sc.MaxLeafTools, sc.UpdatedAt,
	); err != nil {
		return fmt.Errorf("insert session_config: %w", err)
	}

	// 3. blobs (scrub text-bearing blobs and recompute sha256).
	blobHashMap := make(map[string]string, len(snap.blobs))
	for _, b := range snap.blobs {
		data := b.Bytes
		if isTextBlobMime(b.MimeType) && utf8.Valid(data) {
			scrubbed := scrubber.ScrubText(MemberSessionDB, "blobs:"+b.SHA256[:minInt(12, len(b.SHA256))], string(data))
			data = []byte(scrubbed)
		}
		sum := sha256.Sum256(data)
		newHash := hex.EncodeToString(sum[:])
		blobHashMap[b.SHA256] = newHash
		if _, err := tx.Exec(`
			INSERT OR IGNORE INTO blobs (sha256, mime_type, bytes, created_at)
			VALUES (?, ?, ?, ?)`, newHash, b.MimeType, data, b.CreatedAt,
		); err != nil {
			return fmt.Errorf("insert blob %s: %w", newHash, err)
		}
	}

	// 4. agents
	for _, a := range snap.agents {
		var parent any
		if a.ParentAgentID != "" {
			parent = a.ParentAgentID
		}
		role := scrubber.ScrubText(MemberSessionDB, "agents:"+a.ID+":role", a.Role)
		taskPrompt := scrubber.ScrubText(MemberSessionDB, "agents:"+a.ID+":task_prompt", a.TaskPrompt)
		finalRes := scrubber.ScrubText(MemberSessionDB, "agents:"+a.ID+":final_result", a.FinalResult)
		if _, err := tx.Exec(`
			INSERT INTO agents (id, parent_agent_id, depth, role, task_prompt, status, final_result, created_at, completed_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			a.ID, parent, a.Depth, role, taskPrompt, a.Status, finalRes, a.CreatedAt, a.CompletedAt,
		); err != nil {
			return fmt.Errorf("insert agent %s: %w", a.ID, err)
		}
	}

	// 5. config_snapshots
	for _, cs := range snap.configSnapshots {
		sysHash := cs.SystemPromptSHA256
		if nh, ok := blobHashMap[sysHash]; ok {
			sysHash = nh
		}
		memHash := cs.MemorySHA256
		if memHash != "" {
			if nh, ok := blobHashMap[memHash]; ok {
				memHash = nh
			}
		}
		memPath := scrubber.ScrubText(MemberSessionDB, "config_snapshots:"+cs.ID+":memory_file_path", cs.MemoryFilePath)
		relInt := 0
		if cs.ReloadPrompt {
			relInt = 1
		}
		if _, err := tx.Exec(`
			INSERT INTO config_snapshots (
				id, model, effort, cwd, system_prompt_sha256, memory_file_path, memory_sha256,
				reload_prompt, compact_mode, compact_percent, compact_tokens,
				max_tool_rounds, max_depth, max_agents, max_leaf_tools, created_at
			) VALUES (?, ?, ?, '<workspace>', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			cs.ID, cs.Model, cs.Effort, sysHash, memPath, memHash,
			relInt, cs.CompactMode, cs.CompactPercent, cs.CompactTokens,
			cs.MaxToolRounds, cs.MaxDepth, cs.MaxAgents, cs.MaxLeafTools, cs.CreatedAt,
		); err != nil {
			return fmt.Errorf("insert config_snapshot %s: %w", cs.ID, err)
		}
	}

	// 6. runs
	for _, r := range snap.runs {
		cSeq, err := nextSeq("run_created", r.StartedAt)
		if err != nil {
			return err
		}
		var cancelSeq any
		if r.CancelRequestedSeq != nil {
			cs, err := nextSeq("run_cancel_req", r.EndedAt)
			if err != nil {
				return err
			}
			cancelSeq = cs
		}
		sSeq, err := nextSeq("run_"+string(r.State), r.EndedAt)
		if err != nil {
			return err
		}
		trig := scrubber.ScrubText(MemberSessionDB, "runs:"+r.ID+":trigger_source", r.TriggerSource)
		outSchema := scrubber.ScrubText(MemberSessionDB, "runs:"+r.ID+":output_schema", r.OutputSchema)
		errMsg := scrubber.ScrubText(MemberSessionDB, "runs:"+r.ID+":error_message", r.ErrorMessage)
		if _, err := tx.Exec(`
			INSERT INTO runs (
				id, agent_id, config_snapshot_id, trigger_source, state, output_schema,
				input_tokens, cached_tokens, output_tokens, cost_usd, error_message,
				created_seq, cancel_requested_seq, settled_seq, started_at, ended_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			r.ID, r.AgentID, r.ConfigSnapshotID, trig, string(r.State), outSchema,
			r.InputTokens, r.CachedTokens, r.OutputTokens, r.CostUSD, errMsg,
			cSeq, cancelSeq, sSeq, r.StartedAt, r.EndedAt,
		); err != nil {
			return fmt.Errorf("insert run %s: %w", r.ID, err)
		}
	}

	// 7. steps
	for _, stp := range snap.steps {
		cSeq, err := nextSeq("step_created", stp.CreatedAt)
		if err != nil {
			return err
		}
		sSeq, err := nextSeq("step_settled", stp.SettledAt)
		if err != nil {
			return err
		}
		detail := scrubber.ScrubJSONString(MemberSessionDB, fmt.Sprintf("steps:%s:%d:detail_json", stp.RunID, stp.StepIndex), stp.DetailJSON)
		errMsg := scrubber.ScrubText(MemberSessionDB, fmt.Sprintf("steps:%s:%d:error_message", stp.RunID, stp.StepIndex), stp.ErrorMessage)
		if _, err := tx.Exec(`
			INSERT INTO steps (
				run_id, agent_id, step_index, step_kind, state, repair_policy,
				call_id, tool_name, detail_json, input_tokens, cached_tokens, output_tokens,
				cost_usd, error_message, created_seq, settled_seq, created_at, settled_at
			) VALUES (?, ?, ?, ?, 'settled', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			stp.RunID, stp.AgentID, stp.StepIndex, string(stp.StepKind), string(stp.RepairPolicy),
			stp.CallID, stp.ToolName, detail, stp.InputTokens, stp.CachedTokens, stp.OutputTokens,
			stp.CostUSD, errMsg, cSeq, sSeq, stp.CreatedAt, stp.SettledAt,
		); err != nil {
			return fmt.Errorf("insert step: %w", err)
		}
	}

	// 8. settled consumed submissions (unrun submissions were already dropped).
	for _, sub := range snap.submissions {
		cSeq, err := nextSeq("sub_created", sub.CreatedAt)
		if err != nil {
			return err
		}
		sSeq, err := nextSeq("sub_"+string(sub.State), sub.SettledAt)
		if err != nil {
			return err
		}
		content := scrubber.ScrubText(MemberSessionDB, fmt.Sprintf("submissions:%d:content", sub.ID), sub.Content)
		summary := scrubber.ScrubText(MemberSessionDB, fmt.Sprintf("submissions:%d:response_summary", sub.ID), sub.ResponseSummary)
		src := scrubber.ScrubText(MemberSessionDB, fmt.Sprintf("submissions:%d:source", sub.ID), sub.Source)
		if _, err := tx.Exec(`
			INSERT INTO submissions (
				agent_id, kind, delivery_mode, state, source, content, attachments,
				consumed_run, response_summary, inbox_item_id, created_seq, settled_seq, created_at, settled_at
			) VALUES (?, ?, ?, ?, ?, ?, '[]', ?, ?, 0, ?, ?, ?, ?)`,
			sub.AgentID, string(sub.Kind), string(sub.DeliveryMode), string(sub.State),
			src, content, sub.ConsumedRun, summary, cSeq, sSeq, sub.CreatedAt, sub.SettledAt,
		); err != nil {
			return fmt.Errorf("insert submission %d: %w", sub.ID, err)
		}
	}

	// 9. messages (scrubbed parts_json, remapped blob refs and compaction links).
	msgIDMap := make(map[int64]int64, len(snap.messages))
	type msgCompRef struct {
		newID     int64
		oldCompID int64
	}
	var compRefs []msgCompRef
	for _, m := range snap.messages {
		scrubbedParts := scrubMessageParts(m, scrubber, blobHashMap, omitToolOutput)
		partsBytes, err := json.Marshal(scrubbedParts)
		if err != nil {
			return fmt.Errorf("marshal message %d parts: %w", m.ID, err)
		}
		res, err := tx.Exec(`
			INSERT INTO messages (agent_id, run_id, step_index, turn_group_id, role, parts_json, compacted_by_id, created_at)
			VALUES (?, ?, ?, ?, ?, ?, 0, ?)`,
			m.AgentID, m.RunID, m.StepIndex, m.TurnGroupID, m.Role, string(partsBytes), m.CreatedAt,
		)
		if err != nil {
			return fmt.Errorf("insert message %d: %w", m.ID, err)
		}
		newID, _ := res.LastInsertId()
		msgIDMap[m.ID] = newID
		if m.CompactedByID > 0 {
			compRefs = append(compRefs, msgCompRef{newID: newID, oldCompID: m.CompactedByID})
		}
	}

	// 10. compactions
	compIDMap := make(map[int64]int64, len(snap.compactions))
	for _, c := range snap.compactions {
		newUpTo, ok1 := msgIDMap[c.UpToMessageID]
		newSum, ok2 := msgIDMap[c.SummaryMessageID]
		if !ok1 || !ok2 {
			continue
		}
		mf := 0
		if c.MemoryFlushed {
			mf = 1
		}
		res, err := tx.Exec(`
			INSERT INTO compactions (
				agent_id, run_id, mode, up_to_message_id, summary_message_id,
				tokens_before, tokens_after, memory_flushed, created_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			c.AgentID, c.RunID, c.Mode, newUpTo, newSum, c.TokensBefore, c.TokensAfter, mf, c.CreatedAt,
		)
		if err != nil {
			return fmt.Errorf("insert compaction %d: %w", c.ID, err)
		}
		newCompID, _ := res.LastInsertId()
		compIDMap[c.ID] = newCompID
	}
	for _, cr := range compRefs {
		if nc, ok := compIDMap[cr.oldCompID]; ok {
			if _, err := tx.Exec(`UPDATE messages SET compacted_by_id = ? WHERE id = ?`, nc, cr.newID); err != nil {
				return fmt.Errorf("update message compacted_by_id: %w", err)
			}
		}
	}

	// 11. tool_executions (inline spill_path up to cap or mark truncated; honor --omit-tool-output).
	for _, te := range snap.toolExecutions {
		argsJSON := scrubber.ScrubJSONString(MemberSessionDB, "tool_executions:"+te.CallID+":args_json", te.ArgsJSON)
		outText := te.OutputText
		isTrunc := te.IsTruncated
		if omitToolOutput {
			outText = OmittedToolOutputMarker
			if te.OutputText != "" || te.SpillPath != "" {
				isTrunc = true
			}
		} else {
			if strings.TrimSpace(te.SpillPath) != "" {
				inlined, truncated := readSpillFileCapped(te.SpillPath, allowedSpillRoot, caps.MaxSpillInlineBytes)
				if inlined != "" {
					outText = inlined
					isTrunc = truncated
				} else {
					isTrunc = true
				}
			}
			outText = scrubber.ScrubText(MemberSessionDB, "tool_executions:"+te.CallID+":output_text", outText)
		}
		truncInt := 0
		if isTrunc {
			truncInt = 1
		}
		if _, err := tx.Exec(`
			INSERT INTO tool_executions (
				call_id, run_id, agent_id, step_index, tool_name, args_json, status,
				output_text, spill_path, is_truncated, duration_ms, started_at, ended_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?, ?, ?)`,
			te.CallID, te.RunID, te.AgentID, te.StepIndex, te.ToolName, argsJSON, string(te.Status),
			outText, truncInt, te.DurationMs, te.StartedAt, te.EndedAt,
		); err != nil {
			return fmt.Errorf("insert tool_execution %s: %w", te.CallID, err)
		}
	}

	// 12. trajectory_events
	for _, ev := range snap.trajectoryEvents {
		payload := scrubber.ScrubJSONString(MemberSessionDB, fmt.Sprintf("trajectory_events:%d:payload_json", ev.Seq), ev.PayloadJSON)
		nativeRef := scrubber.ScrubText(MemberSessionDB, fmt.Sprintf("trajectory_events:%d:native_ref", ev.Seq), ev.NativeRef)
		trInt := 0
		if ev.Trusted {
			trInt = 1
		}
		if _, err := tx.Exec(`
			INSERT INTO trajectory_events (
				event_id, schema_version, timestamp, layer, type, agent_id, task_id,
				session_id, turn_seq, harness, native_ref, trusted, payload_json
			) VALUES (?, ?, ?, ?, ?, ?, '', 'exported', ?, ?, ?, ?, ?)`,
			ev.EventID, ev.SchemaVersion, ev.Timestamp, string(ev.Layer), ev.Type, ev.AgentID,
			ev.TurnSeq, ev.Harness, nativeRef, trInt, payload,
		); err != nil {
			return fmt.Errorf("insert trajectory_event %s: %w", ev.EventID, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit fresh session.db: %w", err)
	}

	// Test-only mutation control hook: plant pre-scrub canary bytes into a SQLite freelist
	// page right before VACUUM so the SkipVacuum mutant proves VACUUM eradicates free pages.
	if mut.PlantPreVacuumCanary != "" {
		_, _ = db.Exec(`PRAGMA secure_delete = OFF;`)
		_, _ = db.Exec(`CREATE TABLE _tmp_pre_vacuum_canary (id INTEGER PRIMARY KEY, payload TEXT);`)
		padded := strings.Repeat(mut.PlantPreVacuumCanary+" ", 128)
		_, _ = db.Exec(`INSERT INTO _tmp_pre_vacuum_canary (payload) VALUES (?);`, padded)
		_, _ = db.Exec(`DROP TABLE _tmp_pre_vacuum_canary;`)
		_, _ = db.Exec(`PRAGMA secure_delete = ON;`)
	}

	if !mut.SkipVacuum {
		if _, err := db.Exec(`VACUUM;`); err != nil {
			return fmt.Errorf("vacuum fresh session.db: %w", err)
		}
	}
	return db.Close()
}

func scrubMessageParts(m store.Message, scrubber *Scrubber, blobHashMap map[string]string, omitToolOutput bool) []store.MessagePart {
	out := make([]store.MessagePart, len(m.Parts))
	for i, p := range m.Parts {
		loc := fmt.Sprintf("messages:id=%d:part=%d", m.ID, i)
		cp := p
		if cp.Text != "" {
			cp.Text = scrubber.ScrubText(MemberSessionDB, loc+":text", cp.Text)
		}
		if cp.ThoughtSignature != "" {
			cp.ThoughtSignature = scrubber.ScrubText(MemberSessionDB, loc+":thought_sig", cp.ThoughtSignature)
		}
		if cp.FunctionCall != nil {
			fc := *cp.FunctionCall
			if len(fc.Args) > 0 {
				scrubbedArgs := scrubber.ScrubJSONString(MemberSessionDB, loc+":functionCall.args", string(fc.Args))
				fc.Args = json.RawMessage(scrubbedArgs)
			}
			cp.FunctionCall = &fc
		}
		if cp.FunctionResponse != nil {
			fr := *cp.FunctionResponse
			if omitToolOutput {
				fr.Response = map[string]any{"output": OmittedToolOutputMarker}
			} else if fr.Response != nil {
				if v, ok := scrubber.ScrubJSONValue(MemberSessionDB, loc+":functionResponse", fr.Response).(map[string]any); ok {
					fr.Response = v
				}
			}
			cp.FunctionResponse = &fr
		}
		if cp.BlobRef != nil {
			br := *cp.BlobRef
			if nh, ok := blobHashMap[br.SHA256]; ok {
				br.SHA256 = nh
			}
			cp.BlobRef = &br
		}
		out[i] = cp
	}
	return out
}

func isTextBlobMime(mime string) bool {
	m := strings.ToLower(strings.TrimSpace(mime))
	return strings.HasPrefix(m, "text/") || m == "application/json" || m == "application/toml" || m == "application/xml"
}

func readSpillFileCapped(path, allowedRoot string, capBytes int64) (string, bool) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return "", true
	}
	if root := strings.TrimSpace(allowedRoot); root != "" {
		realRoot, rerr := filepath.EvalSymlinks(root)
		realPath, perr := filepath.EvalSymlinks(path)
		if rerr != nil || perr != nil {
			return "", true
		}
		rel, err := filepath.Rel(realRoot, realPath)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
			return "", true
		}
	}
	f, err := os.Open(path)
	if err != nil {
		return "", true
	}
	defer f.Close()
	buf, err := io.ReadAll(io.LimitReader(f, capBytes+1))
	if err != nil {
		return "", true
	}
	if int64(len(buf)) > capBytes {
		return string(buf[:capBytes]), true
	}
	return string(buf), false
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func hashFile(p string) (MemberDigest, error) {
	f, err := os.Open(p)
	if err != nil {
		return MemberDigest{}, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return MemberDigest{}, err
	}
	return MemberDigest{
		SHA256: hex.EncodeToString(h.Sum(nil)),
		Size:   n,
	}, nil
}

type limitedHashWriter struct {
	w       io.Writer
	limit   int64
	written int64
}

func (l *limitedHashWriter) Write(p []byte) (int, error) {
	if l.limit > 0 && l.written+int64(len(p)) > l.limit {
		return 0, fmt.Errorf("%w: archive exceeds max_total_bytes (%d)", ErrBundleCapExceeded, l.limit)
	}
	n, err := l.w.Write(p)
	l.written += int64(n)
	return n, err
}

func createExclusivePrivateTempFile(dir, prefix string) (*os.File, string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, "", err
	}
	for attempt := 0; attempt < 32; attempt++ {
		var rnd [12]byte
		if _, err := rand.Read(rnd[:]); err != nil {
			return nil, "", err
		}
		p := filepath.Join(dir, fmt.Sprintf(".%s-%s.tmp", prefix, hex.EncodeToString(rnd[:])))
		f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				continue
			}
			return nil, "", err
		}
		if cerr := f.Chmod(0o600); cerr != nil {
			_ = f.Close()
			_ = os.Remove(p)
			return nil, "", cerr
		}
		return f, p, nil
	}
	return nil, "", fmt.Errorf("failed to allocate exclusive temp file in %q", dir)
}

func writeTarGzArchive(destPath string, members []struct {
	name string
	path string
}, modTime time.Time, maxTotalBytes int64) (string, int64, error) {
	destDir := filepath.Dir(destPath)
	if err := os.MkdirAll(destDir, 0o700); err != nil {
		return "", 0, fmt.Errorf("mkdir output dir: %w", err)
	}
	f, tmpPath, err := createExclusivePrivateTempFile(destDir, "yokesession")
	if err != nil {
		return "", 0, fmt.Errorf("open temp bundle file: %w", err)
	}
	ok := false
	defer func() {
		if !ok {
			_ = f.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	h := sha256.New()
	mw := &limitedHashWriter{
		w:     io.MultiWriter(f, h),
		limit: maxTotalBytes,
	}
	gz := gzip.NewWriter(mw)
	tw := tar.NewWriter(gz)

	var totalUncompressed int64
	for _, m := range members {
		info, err := os.Stat(m.path)
		if err != nil {
			return "", 0, fmt.Errorf("stat member %s: %w", m.name, err)
		}
		totalUncompressed += info.Size()
		if maxTotalBytes > 0 && totalUncompressed > maxTotalBytes {
			return "", 0, fmt.Errorf("%w: total uncompressed members (%d bytes) exceeds cap (%d bytes)",
				ErrBundleCapExceeded, totalUncompressed, maxTotalBytes)
		}
		hdr := &tar.Header{
			Name:    m.name,
			Mode:    0o600,
			Size:    info.Size(),
			ModTime: modTime,
			Format:  tar.FormatPAX,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return "", 0, fmt.Errorf("write tar header %s: %w", m.name, err)
		}
		in, err := os.Open(m.path)
		if err != nil {
			return "", 0, fmt.Errorf("open member %s: %w", m.name, err)
		}
		n, cerr := io.Copy(tw, in)
		_ = in.Close()
		if cerr != nil {
			return "", 0, fmt.Errorf("stream member %s: %w", m.name, cerr)
		}
		if n != info.Size() {
			return "", 0, fmt.Errorf("short write for member %s (%d != %d)", m.name, n, info.Size())
		}
	}

	if err := tw.Close(); err != nil {
		return "", 0, fmt.Errorf("close tar: %w", err)
	}
	if err := gz.Close(); err != nil {
		return "", 0, fmt.Errorf("close gzip: %w", err)
	}
	if err := f.Sync(); err != nil {
		return "", 0, fmt.Errorf("sync bundle: %w", err)
	}
	if err := f.Close(); err != nil {
		return "", 0, fmt.Errorf("close bundle: %w", err)
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		return "", 0, fmt.Errorf("rename bundle: %w", err)
	}
	ok = true
	return hex.EncodeToString(h.Sum(nil)), mw.written, nil
}

// --- Read-only source DB helpers ---

func readAllRuns(db *sql.DB) ([]store.Run, error) {
	rows, err := db.Query(`
		SELECT id, agent_id, config_snapshot_id, trigger_source, state, output_schema,
		       input_tokens, cached_tokens, output_tokens, cost_usd, error_message,
		       created_seq, cancel_requested_seq, settled_seq, started_at, ended_at
		FROM runs
		ORDER BY created_seq ASC, rowid ASC`)
	if err != nil {
		return nil, fmt.Errorf("read runs: %w", err)
	}
	defer rows.Close()
	var out []store.Run
	for rows.Next() {
		var r store.Run
		var st string
		var cseq, sseq sql.NullInt64
		if err := rows.Scan(
			&r.ID, &r.AgentID, &r.ConfigSnapshotID, &r.TriggerSource, &st, &r.OutputSchema,
			&r.InputTokens, &r.CachedTokens, &r.OutputTokens, &r.CostUSD, &r.ErrorMessage,
			&r.CreatedSeq, &cseq, &sseq, &r.StartedAt, &r.EndedAt,
		); err != nil {
			return nil, err
		}
		r.State = store.RunState(st)
		if cseq.Valid {
			v := cseq.Int64
			r.CancelRequestedSeq = &v
		}
		if sseq.Valid {
			v := sseq.Int64
			r.SettledSeq = &v
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func readAllSteps(db *sql.DB) ([]store.Step, error) {
	rows, err := db.Query(`
		SELECT id, run_id, agent_id, step_index, step_kind, state, repair_policy,
		       call_id, tool_name, detail_json, input_tokens, cached_tokens, output_tokens,
		       cost_usd, error_message, created_seq, settled_seq, created_at, settled_at
		FROM steps
		ORDER BY id ASC`)
	if err != nil {
		return nil, fmt.Errorf("read steps: %w", err)
	}
	defer rows.Close()
	var out []store.Step
	for rows.Next() {
		var s store.Step
		var k, st, rp string
		var sseq sql.NullInt64
		if err := rows.Scan(
			&s.ID, &s.RunID, &s.AgentID, &s.StepIndex, &k, &st, &rp,
			&s.CallID, &s.ToolName, &s.DetailJSON, &s.InputTokens, &s.CachedTokens, &s.OutputTokens,
			&s.CostUSD, &s.ErrorMessage, &s.CreatedSeq, &sseq, &s.CreatedAt, &s.SettledAt,
		); err != nil {
			return nil, err
		}
		s.StepKind = store.StepKind(k)
		s.State = store.StepState(st)
		s.RepairPolicy = store.RepairPolicy(rp)
		if sseq.Valid {
			v := sseq.Int64
			s.SettledSeq = &v
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func readAllSubmissions(db *sql.DB) ([]store.Submission, error) {
	rows, err := db.Query(`
		SELECT id, agent_id, kind, delivery_mode, state, source, content, attachments,
		       consumed_run, response_summary, created_seq, settled_seq, created_at, settled_at
		FROM submissions
		ORDER BY id ASC`)
	if err != nil {
		return nil, fmt.Errorf("read submissions: %w", err)
	}
	defer rows.Close()
	var out []store.Submission
	for rows.Next() {
		var sub store.Submission
		var k, dm, st, att string
		var sseq sql.NullInt64
		if err := rows.Scan(
			&sub.ID, &sub.AgentID, &k, &dm, &st, &sub.Source, &sub.Content, &att,
			&sub.ConsumedRun, &sub.ResponseSummary, &sub.CreatedSeq, &sseq, &sub.CreatedAt, &sub.SettledAt,
		); err != nil {
			return nil, err
		}
		sub.Kind = store.SubmissionKind(k)
		sub.DeliveryMode = store.DeliveryMode(dm)
		sub.State = store.SubmissionState(st)
		_ = json.Unmarshal([]byte(att), &sub.Attachments)
		if sseq.Valid {
			v := sseq.Int64
			sub.SettledSeq = &v
		}
		out = append(out, sub)
	}
	return out, rows.Err()
}

func readAllMessages(db *sql.DB) ([]store.Message, error) {
	rows, err := db.Query(`
		SELECT id, agent_id, run_id, step_index, turn_group_id, role, parts_json, compacted_by_id, created_at
		FROM messages
		ORDER BY id ASC`)
	if err != nil {
		return nil, fmt.Errorf("read messages: %w", err)
	}
	defer rows.Close()
	var out []store.Message
	for rows.Next() {
		var m store.Message
		var pjson string
		if err := rows.Scan(&m.ID, &m.AgentID, &m.RunID, &m.StepIndex, &m.TurnGroupID, &m.Role, &pjson, &m.CompactedByID, &m.CreatedAt); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(pjson), &m.Parts); err != nil {
			return nil, fmt.Errorf("decode message %d parts_json: %w", m.ID, err)
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func readAllCompactions(db *sql.DB) ([]store.CompactionRecord, error) {
	rows, err := db.Query(`
		SELECT id, agent_id, run_id, mode, up_to_message_id, summary_message_id,
		       tokens_before, tokens_after, memory_flushed, created_at
		FROM compactions
		ORDER BY id ASC`)
	if err != nil {
		return nil, fmt.Errorf("read compactions: %w", err)
	}
	defer rows.Close()
	var out []store.CompactionRecord
	for rows.Next() {
		var c store.CompactionRecord
		var mf int
		if err := rows.Scan(
			&c.ID, &c.AgentID, &c.RunID, &c.Mode, &c.UpToMessageID, &c.SummaryMessageID,
			&c.TokensBefore, &c.TokensAfter, &mf, &c.CreatedAt,
		); err != nil {
			return nil, err
		}
		c.MemoryFlushed = mf != 0
		out = append(out, c)
	}
	return out, rows.Err()
}

func readAllToolExecutions(db *sql.DB) ([]store.ToolExecution, error) {
	rows, err := db.Query(`
		SELECT call_id, run_id, agent_id, step_index, tool_name, args_json, status,
		       output_text, spill_path, is_truncated, duration_ms, started_at, ended_at
		FROM tool_executions
		ORDER BY rowid ASC`)
	if err != nil {
		return nil, fmt.Errorf("read tool_executions: %w", err)
	}
	defer rows.Close()
	var out []store.ToolExecution
	for rows.Next() {
		var te store.ToolExecution
		var st string
		var tr int
		if err := rows.Scan(
			&te.CallID, &te.RunID, &te.AgentID, &te.StepIndex, &te.ToolName, &te.ArgsJSON, &st,
			&te.OutputText, &te.SpillPath, &tr, &te.DurationMs, &te.StartedAt, &te.EndedAt,
		); err != nil {
			return nil, err
		}
		te.Status = store.ToolStatus(st)
		te.IsTruncated = tr != 0
		out = append(out, te)
	}
	return out, rows.Err()
}

func readAllTrajectoryEvents(db *sql.DB) ([]store.TrajectoryEvent, error) {
	rows, err := db.Query(`
		SELECT seq, event_id, schema_version, timestamp, layer, type, agent_id, task_id,
		       session_id, turn_seq, harness, native_ref, trusted, payload_json
		FROM trajectory_events
		ORDER BY seq ASC`)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("read trajectory_events: %w", err)
	}
	defer rows.Close()
	var out []store.TrajectoryEvent
	for rows.Next() {
		var ev store.TrajectoryEvent
		var layer string
		var tr int
		if err := rows.Scan(
			&ev.Seq, &ev.EventID, &ev.SchemaVersion, &ev.Timestamp, &layer, &ev.Type,
			&ev.AgentID, &ev.TaskID, &ev.SessionID, &ev.TurnSeq, &ev.Harness, &ev.NativeRef,
			&tr, &ev.PayloadJSON,
		); err != nil {
			return nil, err
		}
		ev.Layer = store.TrajectoryLayer(layer)
		ev.Trusted = tr != 0
		out = append(out, ev)
	}
	return out, rows.Err()
}

func readAllAgents(db *sql.DB) ([]store.SessionAgent, error) {
	rows, err := db.Query(`
		SELECT id, COALESCE(parent_agent_id, ''), depth, role, task_prompt, status, final_result, created_at, completed_at
		FROM agents
		ORDER BY depth ASC, created_at ASC, id ASC`)
	if err != nil {
		return nil, fmt.Errorf("read agents: %w", err)
	}
	defer rows.Close()
	var out []store.SessionAgent
	for rows.Next() {
		var a store.SessionAgent
		if err := rows.Scan(&a.ID, &a.ParentAgentID, &a.Depth, &a.Role, &a.TaskPrompt, &a.Status, &a.FinalResult, &a.CreatedAt, &a.CompletedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func readAllConfigSnapshots(db *sql.DB) ([]store.ConfigSnapshot, error) {
	rows, err := db.Query(`
		SELECT id, model, effort, cwd, system_prompt_sha256, memory_file_path, memory_sha256,
		       reload_prompt, compact_mode, compact_percent, compact_tokens,
		       max_tool_rounds, max_depth, max_agents, max_leaf_tools, created_at
		FROM config_snapshots
		ORDER BY rowid ASC`)
	if err != nil {
		return nil, fmt.Errorf("read config_snapshots: %w", err)
	}
	defer rows.Close()
	var out []store.ConfigSnapshot
	for rows.Next() {
		var cs store.ConfigSnapshot
		var rel int
		if err := rows.Scan(
			&cs.ID, &cs.Model, &cs.Effort, &cs.Cwd, &cs.SystemPromptSHA256, &cs.MemoryFilePath, &cs.MemorySHA256,
			&rel, &cs.CompactMode, &cs.CompactPercent, &cs.CompactTokens,
			&cs.MaxToolRounds, &cs.MaxDepth, &cs.MaxAgents, &cs.MaxLeafTools, &cs.CreatedAt,
		); err != nil {
			return nil, err
		}
		cs.ReloadPrompt = rel != 0
		out = append(out, cs)
	}
	return out, rows.Err()
}

func readAllBlobs(db *sql.DB) ([]store.BlobRecord, error) {
	rows, err := db.Query(`SELECT sha256, mime_type, bytes, created_at FROM blobs ORDER BY rowid ASC`)
	if err != nil {
		return nil, fmt.Errorf("read blobs: %w", err)
	}
	defer rows.Close()
	var out []store.BlobRecord
	for rows.Next() {
		var b store.BlobRecord
		if err := rows.Scan(&b.SHA256, &b.MimeType, &b.Bytes, &b.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}
