package api

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/tchoi2/yoke/internal/agentproc"
	"github.com/tchoi2/yoke/internal/authz"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/sessionbundle"
	"github.com/tchoi2/yoke/internal/spec"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
)

// SetIngestTokenLister registers an in-process callback returning active C9 ingest token
// values so session export scrubs them via exact known-value matching without ever logging them.
func (s *Server) SetIngestTokenLister(fn func() []string) {
	s.exportMu.Lock()
	s.ingestTokenLister = fn
	s.exportMu.Unlock()
}

// SetExportEnvFilePath configures the daemon env file path read in-process for known-value scrubbing.
func (s *Server) SetExportEnvFilePath(path string) {
	s.exportMu.Lock()
	s.exportEnvFilePath = strings.TrimSpace(path)
	s.exportMu.Unlock()
}

// SetYokeVersion configures the version string embedded in exported bundle manifests.
func (s *Server) SetYokeVersion(ver string) {
	s.exportMu.Lock()
	s.exportVersion = strings.TrimSpace(ver)
	s.exportMu.Unlock()
}

// SetBundleCaps overrides default session bundle size caps (intended for config/tests).
func (s *Server) SetBundleCaps(caps sessionbundle.BundleCaps) {
	s.exportMu.Lock()
	s.exportCaps = caps
	s.exportMu.Unlock()
}

func (s *Server) runExportImportLifecycle() {
	if s.mgr == nil {
		return
	}
	dataDir := strings.TrimSpace(s.mgr.Config().DataDir)
	if dataDir == "" {
		return
	}
	for _, tmpRoot := range []string{
		filepath.Join(dataDir, "exports-staging", ".tmp"),
		filepath.Join(dataDir, "imports", ".tmp"),
	} {
		if entries, err := os.ReadDir(tmpRoot); err == nil {
			for _, ent := range entries {
				_ = os.RemoveAll(filepath.Join(tmpRoot, ent.Name()))
			}
		}
	}
	_ = s.ExportStagingStore()
}

// ExportStagingStore returns (initializing if needed) the server's preview-gated export
// StagingStore and ensures its background periodic expiry sweeper is running.
func (s *Server) ExportStagingStore() *sessionbundle.StagingStore {
	s.exportMu.Lock()
	defer s.exportMu.Unlock()
	if s.exportStaging == nil {
		dir := filepath.Join(s.mgr.Config().DataDir, "exports-staging")
		s.exportStaging = sessionbundle.NewStagingStore(dir, sessionbundle.DefaultStagingTTL, nil)
		s.exportStaging.StartSweeper(context.Background(), 5*time.Minute)
	}
	return s.exportStaging
}

func (s *Server) effectiveBundleCaps() sessionbundle.BundleCaps {
	s.exportMu.RLock()
	caps := s.exportCaps
	s.exportMu.RUnlock()
	d := sessionbundle.DefaultCaps()
	if caps.MaxTotalBytes <= 0 {
		caps.MaxTotalBytes = d.MaxTotalBytes
	}
	if caps.MaxSessionDBBytes <= 0 {
		caps.MaxSessionDBBytes = d.MaxSessionDBBytes
	}
	if caps.MaxWorkspaceBundleBytes <= 0 {
		caps.MaxWorkspaceBundleBytes = d.MaxWorkspaceBundleBytes
	}
	if caps.MaxManifestBytes <= 0 {
		caps.MaxManifestBytes = d.MaxManifestBytes
	}
	if caps.MaxSpecBytes <= 0 {
		caps.MaxSpecBytes = d.MaxSpecBytes
	}
	if caps.MaxScrubReportBytes <= 0 {
		caps.MaxScrubReportBytes = d.MaxScrubReportBytes
	}
	if caps.MaxSpillInlineBytes <= 0 {
		caps.MaxSpillInlineBytes = d.MaxSpillInlineBytes
	}
	if caps.MaxRowBytes <= 0 {
		caps.MaxRowBytes = d.MaxRowBytes
	}
	if caps.MaxTotalHistoryBytes <= 0 {
		caps.MaxTotalHistoryBytes = d.MaxTotalHistoryBytes
	}
	if caps.MaxTotalRows <= 0 {
		caps.MaxTotalRows = d.MaxTotalRows
	}
	return caps
}

func (s *Server) resolveExportEnvFilePath() string {
	s.exportMu.RLock()
	p := s.exportEnvFilePath
	s.exportMu.RUnlock()
	if p != "" {
		return p
	}
	if cfgEnv := strings.TrimSpace(os.Getenv("YOKE_CONFIG")); cfgEnv != "" {
		return filepath.Join(filepath.Dir(cfgEnv), "env")
	}
	if s.mgr != nil {
		cand := filepath.Join(s.mgr.Config().DataDir, "env")
		if _, err := os.Stat(cand); err == nil {
			return cand
		}
	}
	if def := strings.TrimSpace(config.DefaultEnvPath()); def != "" {
		if _, err := os.Stat(def); err == nil {
			return def
		}
	}
	return ""
}

// requireHumanStrictAuth enforces human-only, peercred-verified Unix or Bearer-authenticated TCP access.
func (s *Server) requireHumanStrictAuth(w http.ResponseWriter, r *http.Request, action string) (authz.Principal, bool) {
	peer := peerInfoForRequest(r)
	if peer.Transport == "unix" {
		if unixPeerCredUnavailable(peer) {
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error": "forbidden: Unix socket peer credentials unavailable on this host; use TCP with Authorization: Bearer",
				"code":  "peercred_unavailable",
			})
			return authz.Principal{}, false
		}
	} else {
		if !peer.AuthenticatedBearer && !s.hasValidBearerToken(r) {
			writeErr(w, http.StatusUnauthorized, fmt.Errorf("unauthorized: %s over TCP requires Authorization: Bearer", action))
			return authz.Principal{}, false
		}
	}
	p := s.principalFromRequest(r)
	if p.IsAgent() {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error": fmt.Sprintf("forbidden: agent callers cannot %s", action),
			"code":  "agent_forbidden",
		})
		return authz.Principal{}, false
	}
	if strings.TrimSpace(p.EffectiveOwner()) == "" {
		writeErr(w, http.StatusForbidden, fmt.Errorf("%w: cannot determine human owner principal", authz.ErrForbidden))
		return authz.Principal{}, false
	}
	return p, true
}

func (s *Server) handleExportSession(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireHumanStrictAuth(w, r, "export sessions")
	if !ok {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("session id is required"))
		return
	}
	ds := s.mgr.DaemonStore()
	if ds == nil {
		writeErr(w, http.StatusServiceUnavailable, fmt.Errorf("daemon store is not configured"))
		return
	}

	// Look up session and/or managed agent record in daemon.db.
	sessRow, sessErr := ds.GetSessionIndex(id)
	agt, agtErr := ds.GetAgent(id)
	if sessErr != nil && agtErr != nil {
		if errors.Is(sessErr, sql.ErrNoRows) || errors.Is(agtErr, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, fmt.Errorf("session %q not found", id))
			return
		}
		writeErr(w, http.StatusInternalServerError, sessErr)
		return
	}

	// STRICT OWNER-ONLY AUTHZ: shared_ro / shared non-owners MUST receive 403 Forbidden!
	ownerPrincipal := ""
	if sessErr == nil && strings.TrimSpace(sessRow.OwnerPrincipal) != "" {
		ownerPrincipal = strings.TrimSpace(sessRow.OwnerPrincipal)
	} else if agtErr == nil && strings.TrimSpace(agt.OwnerPrincipal) != "" {
		ownerPrincipal = strings.TrimSpace(agt.OwnerPrincipal)
	}
	if ownerPrincipal == "" || p.EffectiveOwner() != ownerPrincipal {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error": fmt.Sprintf("forbidden: principal %s is not the owner of session %q (export requires session ownership)", p.String(), id),
			"code":  "owner_required",
		})
		return
	}

	var req sessionbundle.ExportRequest
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeErr(w, http.StatusBadRequest, fmt.Errorf("decode export request: %w", err))
			return
		}
	}

	// Verify harness is yoke-native (refuse claude-code, opencode, etc. with clear error).
	harness := ""
	if agtErr == nil {
		harness = strings.TrimSpace(agt.Harness)
	}
	if !sessionbundle.IsSupportedExportHarness(harness) {
		writeErr(w, http.StatusUnprocessableEntity, fmt.Errorf("%w: session %q uses harness %q (only yoke-native sessions are supported in v1; claude-code and opencode store transcripts outside session.db)",
			sessionbundle.ErrUnsupportedHarness, id, harness))
		return
	}

	// Locate source session.db (direct Mode A path or native adapter active session path).
	cfg := s.mgr.Config()
	sourceDBPath := cfg.SessionDBPath(id)
	rolloverSummary := ""
	if agtErr == nil {
		if activeSess, found, _ := ds.GetActiveAgentSession(agt.ID); found {
			rolloverSummary = activeSess.RolloverSummary
			if _, statErr := os.Stat(sourceDBPath); statErr != nil && strings.TrimSpace(activeSess.NativeSessionID) != "" {
				alt := cfg.SessionDBPath(sanitizeNativeSessionID(activeSess.NativeSessionID))
				if _, aerr := os.Stat(alt); aerr == nil {
					sourceDBPath = alt
				}
			}
		}
	}
	if _, statErr := os.Stat(sourceDBPath); statErr != nil {
		writeErr(w, http.StatusNotFound, fmt.Errorf("session %q has no session.db to export", id))
		return
	}

	// Reject if active turn is running; checkpoint idle WAL cleanly before read-only open.
	if s.mgr.IsSessionRunning(id) {
		writeErr(w, http.StatusConflict, fmt.Errorf("%w: session %q has an active run", sessionbundle.ErrSessionNotSettled, id))
		return
	}
	if err := s.mgr.CheckpointSessionDB(id); err != nil {
		writeErr(w, http.StatusConflict, err)
		return
	}

	// Resolve workDir (prefer worktree_path, then cwd, then agent workdir).
	workDir := ""
	if sessErr == nil {
		if strings.TrimSpace(sessRow.WorktreePath) != "" {
			workDir = strings.TrimSpace(sessRow.WorktreePath)
		} else if strings.TrimSpace(sessRow.Cwd) != "" {
			workDir = strings.TrimSpace(sessRow.Cwd)
		}
	}
	if workDir == "" && agtErr == nil {
		if wd, werr := ds.GetAgentWorkDir(agt.ID); werr == nil {
			workDir = strings.TrimSpace(wd)
		}
	}

	// Resolve spec.toml bytes, spec_pin, and compiled workspace PathPolicy.
	specRaw, specPin, specPolicy, err := s.resolveExportSpec(ds, agt, agtErr == nil)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, fmt.Errorf("resolve session spec for export: %w", err))
		return
	}

	// Collect in-process known secrets (never persisted or logged).
	s.exportMu.RLock()
	tokenLister := s.ingestTokenLister
	yokeVer := s.exportVersion
	s.exportMu.RUnlock()
	var activeIngest []string
	if tokenLister != nil {
		activeIngest = tokenLister()
	}
	var activeHolds []string
	if holds, herr := ds.ListAgentHolds(); herr == nil {
		for _, h := range holds {
			if strings.TrimSpace(h.HoldID) != "" {
				activeHolds = append(activeHolds, h.HoldID)
			}
		}
	}
	s.authMu.RLock()
	srvAuthToken := s.authToken
	s.authMu.RUnlock()
	cfgForSecrets := cfg
	if cfgForSecrets.AuthToken == "" && srvAuthToken != "" {
		cfgForSecrets.AuthToken = srvAuthToken
	}
	knownSecrets := sessionbundle.CollectDaemonKnownSecrets(
		cfgForSecrets,
		s.resolveExportEnvFilePath(),
		agentproc.SnapshotTokens(),
		activeIngest,
		activeHolds,
	)

	homeDir, _ := os.UserHomeDir()
	hostName, _ := os.Hostname()

	// Stage temp export bundle and workspace scratch store strictly under <DataDir>/exports-staging/.tmp (0700).
	stagingTmpBase := filepath.Join(s.ExportStagingStore().Dir(), ".tmp")
	if err := os.MkdirAll(stagingTmpBase, 0o700); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	_ = os.Chmod(stagingTmpBase, 0o700)
	stageTmpDir, err := os.MkdirTemp(stagingTmpBase, "export-*")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	_ = os.Chmod(stageTmpDir, 0o700)
	defer func() { _ = os.RemoveAll(stageTmpDir) }()
	tmpBundlePath := filepath.Join(stageTmpDir, "bundle.yokesession")

	// Resolve verified workspace checkpoint for --at-turn N exports.
	activeSessionID := ""
	agentRetired := false
	if agtErr == nil {
		activeSessionID = strings.TrimSpace(agt.ActiveSessionID)
		agentRetired = agt.State == store.AgentStateRetired
	}
	var unlockExportWS func()
	defer func() {
		if unlockExportWS != nil {
			unlockExportWS()
		}
	}()
	resolveTurnWS := func(ctx context.Context, turnSeq int) (*sessionbundle.WorkspaceCheckpoint, error) {
		if unlockExportWS != nil {
			unlockExportWS()
			unlockExportWS = nil
		}
		cp, unlock, rerr := s.resolveExportTurnCheckpoint(ctx, ds, id, activeSessionID, agentRetired, turnSeq)
		if rerr != nil {
			if unlock != nil {
				unlock()
			}
			return nil, rerr
		}
		unlockExportWS = unlock
		return cp, nil
	}

	res, err := sessionbundle.ExportToFile(r.Context(), sessionbundle.ExportOptions{
		SessionID:       id,
		SourceDBPath:    sourceDBPath,
		WorkDir:         workDir,
		Harness:         harness,
		SpecRaw:         specRaw,
		SpecPin:         specPin,
		SpecPolicy:      specPolicy,
		RolloverSummary: rolloverSummary,
		YokeVersion:     yokeVer,
		Caps:            s.effectiveBundleCaps(),
		HostIdentity: sessionbundle.HostIdentity{
			HomeDir:  homeDir,
			DataDir:  cfg.DataDir,
			WorkDir:  workDir,
			Hostname: hostName,
		},
		KnownSecrets:         knownSecrets,
		OutputPath:           tmpBundlePath,
		TempBaseDir:          stagingTmpBase,
		ResolveTurnWorkspace: resolveTurnWS,
	}, req)
	if unlockExportWS != nil {
		unlockExportWS()
		unlockExportWS = nil
	}
	if err != nil {
		if !req.NoWorkspace && req.AtTurn == 0 && !errors.Is(err, sessionbundle.ErrNoTurnCheckpoint) {
			workDirGone := strings.TrimSpace(workDir) == ""
			if !workDirGone {
				if _, serr := os.Stat(workDir); errors.Is(serr, os.ErrNotExist) {
					workDirGone = true
				}
			}
			switch {
			case agentRetired && (errors.Is(err, workspace.ErrWorkspaceNotFound) || errors.Is(err, workspace.ErrManifestNotFound)):
				err = fmt.Errorf("%w: retired agent %q workspace is unavailable: workspace history purged on retire; use --no-workspace", sessionbundle.ErrNoTurnCheckpoint, id)
			case workDirGone:
				err = fmt.Errorf("%w: agent %q workspace is unavailable: workspace directory no longer exists on disk; use --no-workspace", sessionbundle.ErrNoTurnCheckpoint, id)
			}
		}
		writeExportErr(w, err)
		return
	}

	staged, err := s.ExportStagingStore().Stage(
		id,
		ownerPrincipal,
		res.BundlePath,
		res.BundleSHA256,
		res.BundleSize,
		res.ScrubReportJSON,
		res.Manifest.Cut,
		res.PreviewSummary,
	)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, fmt.Errorf("stage export bundle: %w", err))
		return
	}
	writeJSON(w, http.StatusOK, staged)
}

func (s *Server) handleConfirmExportSession(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireHumanStrictAuth(w, r, "confirm session export")
	if !ok {
		return
	}
	stagingID := strings.TrimSpace(r.PathValue("staging_id"))
	meta, f, cleanup, err := s.ExportStagingStore().Confirm(stagingID, p.EffectiveOwner())
	if err != nil {
		switch {
		case errors.Is(err, sessionbundle.ErrStagingExpired):
			writeErr(w, http.StatusGone, err)
		case errors.Is(err, sessionbundle.ErrStagingNotFound):
			writeErr(w, http.StatusNotFound, err)
		case strings.Contains(strings.ToLower(err.Error()), "forbidden"):
			writeErr(w, http.StatusForbidden, err)
		default:
			writeErr(w, http.StatusBadRequest, err)
		}
		return
	}
	defer cleanup()

	safeName := sanitizeDownloadFilename(meta.SessionID) + ".yokesession"
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, safeName))
	w.Header().Set("X-Yoke-Bundle-SHA256", meta.BundleSHA256)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, f)
}

func (s *Server) handleImportSession(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireHumanStrictAuth(w, r, "import sessions")
	if !ok {
		return
	}
	caps := s.effectiveBundleCaps()
	r.Body = http.MaxBytesReader(w, r.Body, caps.MaxTotalBytes+4*1024*1024)

	mr, err := r.MultipartReader()
	if err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("expected multipart/form-data upload: %w", err))
		return
	}

	cfg := s.mgr.Config()
	importTmpBase := filepath.Join(cfg.DataDir, "imports", ".tmp")
	if err := os.MkdirAll(importTmpBase, 0o700); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	_ = os.Chmod(importTmpBase, 0o700)
	tmpUpload, err := os.CreateTemp(importTmpBase, "upload-*.yokesession")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	tmpUploadPath := tmpUpload.Name()
	_ = tmpUpload.Chmod(0o600)
	defer func() {
		_ = tmpUpload.Close()
		_ = os.Remove(tmpUploadPath)
	}()

	var (
		req       sessionbundle.ImportRequest
		gotBundle bool
	)
	for {
		part, perr := mr.NextPart()
		if errors.Is(perr, io.EOF) {
			break
		}
		if perr != nil {
			var maxErr *http.MaxBytesError
			if errors.As(perr, &maxErr) {
				writeErr(w, http.StatusRequestEntityTooLarge, fmt.Errorf("%w: upload exceeds max bundle size", sessionbundle.ErrBundleCapExceeded))
				return
			}
			writeErr(w, http.StatusBadRequest, fmt.Errorf("read multipart upload: %w", perr))
			return
		}
		field := part.FormName()
		if field == "bundle" {
			if gotBundle {
				_ = part.Close()
				writeErr(w, http.StatusBadRequest, fmt.Errorf("duplicate bundle part in multipart upload"))
				return
			}
			n, cerr := io.Copy(tmpUpload, io.LimitReader(part, caps.MaxTotalBytes+1))
			_ = part.Close()
			if cerr != nil {
				var maxErr *http.MaxBytesError
				if errors.As(cerr, &maxErr) {
					writeErr(w, http.StatusRequestEntityTooLarge, fmt.Errorf("%w: upload exceeds max bundle size", sessionbundle.ErrBundleCapExceeded))
					return
				}
				writeErr(w, http.StatusBadRequest, fmt.Errorf("read bundle upload: %w", cerr))
				return
			}
			if n > caps.MaxTotalBytes {
				writeErr(w, http.StatusRequestEntityTooLarge, fmt.Errorf("%w: uploaded bundle exceeds max_total_bytes (%d)", sessionbundle.ErrBundleCapExceeded, caps.MaxTotalBytes))
				return
			}
			gotBundle = true
			continue
		}
		valBytes, rerr := io.ReadAll(io.LimitReader(part, 16*1024))
		_ = part.Close()
		if rerr != nil {
			writeErr(w, http.StatusBadRequest, fmt.Errorf("read form field %q: %w", field, rerr))
			return
		}
		val := strings.TrimSpace(string(valBytes))
		switch field {
		case "repo":
			req.RepoPath = val
		case "new_repo":
			req.NewRepoDir = val
		case "spec":
			req.SpecRef = val
		case "accept_bundled_spec":
			req.AcceptBundledSpec = val
		case "name":
			req.Name = val
		}
	}
	if !gotBundle {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("multipart form field 'bundle' is required"))
		return
	}
	if _, err := tmpUpload.Seek(0, io.SeekStart); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}

	res, err := sessionbundle.ImportFromReader(r.Context(), tmpUpload, p, sessionbundle.ImportOptions{
		DaemonStore:  s.mgr.DaemonStore(),
		SpecIndex:    s.mgr.SpecIndex(),
		Creator:      s.mgr,
		WorktreesDir: cfg.WorktreesDir(),
		ImportsDir:   filepath.Join(cfg.DataDir, "imports"),
		TempBaseDir:  importTmpBase,
		Caps:         caps,
		Now:          func() time.Time { return time.Now().UTC() },
	}, req)
	if err != nil {
		var specErr *sessionbundle.SpecApprovalRequiredError
		if errors.As(err, &specErr) {
			writeJSON(w, http.StatusConflict, map[string]any{
				"error":       specErr.Error(),
				"code":        "spec_approval_required",
				"bundled_pin": specErr.BundledPin,
				"spec_diff":   specErr.Diff,
			})
			return
		}
		writeImportErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, res)
}

func (s *Server) resolveExportSpec(ds store.Store, agt store.Agent, hasAgent bool) ([]byte, string, workspace.PathPolicy, error) {
	specIdx := s.mgr.SpecIndex()
	var resolved spec.IndexedSpec
	var found bool

	if hasAgent {
		for _, ref := range []string{strings.TrimSpace(agt.SpecPin), strings.TrimSpace(agt.SpecRef)} {
			if ref == "" {
				continue
			}
			if sp, err := specIdx.Resolve(ref, false); err == nil {
				resolved = sp
				found = true
				break
			}
		}
	}
	if !found {
		sp, err := specIdx.Resolve("worker", false)
		if err != nil {
			return nil, "", workspace.PathPolicy{}, err
		}
		resolved = sp
	}
	raw := resolved.RawBytes()
	if len(raw) == 0 && ds != nil && resolved.FullHash != "" {
		if blob, err := ds.GetSpecBlobByHash(resolved.FullHash); err == nil && len(blob.Raw) > 0 {
			raw = blob.Raw
		}
	}
	if len(raw) == 0 {
		return nil, "", workspace.PathPolicy{}, fmt.Errorf("spec %q has no raw bytes available", resolved.Ref)
	}
	pol := workspace.PathPolicy{
		RWPaths:     append([]string(nil), resolved.Spec.Execution.WorkspacePolicy.RWPaths...),
		ROPaths:     append([]string(nil), resolved.Spec.Execution.WorkspacePolicy.ROPaths...),
		DeniedPaths: append([]string(nil), resolved.Spec.Execution.WorkspacePolicy.DeniedPaths...),
	}
	return raw, resolved.CanonicalPin(), pol, nil
}

func sanitizeNativeSessionID(id string) string {
	var b strings.Builder
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "session"
	}
	return b.String()
}

func sanitizeDownloadFilename(id string) string {
	s := sanitizeNativeSessionID(id)
	if len(s) > 48 {
		s = s[:48]
	}
	return s
}

func (s *Server) resolveExportTurnCheckpoint(ctx context.Context, ds store.Store, sessionOrAgentID, activeSessionID string, agentRetired bool, turnSeq int) (*sessionbundle.WorkspaceCheckpoint, func(), error) {
	if ds == nil || turnSeq <= 0 {
		return nil, nil, fmt.Errorf("%w: turn %d", sessionbundle.ErrNoTurnCheckpoint, turnSeq)
	}
	checkpoints, err := ds.ListTurnCheckpoints(sessionOrAgentID, activeSessionID, 500)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: list turn checkpoints for %q: %v", sessionbundle.ErrNoTurnCheckpoint, sessionOrAgentID, err)
	}
	var matched *store.TurnCheckpoint
	for i := range checkpoints {
		if checkpoints[i].TurnNumber == turnSeq && strings.TrimSpace(checkpoints[i].SnapshotID) != "" && strings.TrimSpace(checkpoints[i].WorkspaceID) != "" {
			cp := checkpoints[i]
			matched = &cp
			break
		}
	}
	if matched == nil {
		return nil, nil, fmt.Errorf("%w: turn %d has no recorded workspace snapshot checkpoint (use --no-workspace for transcript-only export or omit --at-turn)", sessionbundle.ErrNoTurnCheckpoint, turnSeq)
	}
	type snapshotInspector interface {
		InspectVerifiedSnapshot(ctx context.Context, workspaceID, snapshotID string) (privateGitDir, treeOID, objectFormat, commitOID string, err error)
	}
	if s.orch != nil {
		if wsStore := s.orch.WorkspaceStore(); wsStore != nil {
			if insp, ok := wsStore.(snapshotInspector); ok {
				unlockWS := s.orch.LockLocalWorkspace(matched.WorkspaceID)
				gitDir, treeOID, objFmt, commitOID, ierr := insp.InspectVerifiedSnapshot(ctx, matched.WorkspaceID, matched.SnapshotID)
				if ierr == nil {
					return &sessionbundle.WorkspaceCheckpoint{
						TurnNumber:    matched.TurnNumber,
						SnapshotID:    matched.SnapshotID,
						WorkspaceID:   matched.WorkspaceID,
						PrivateGitDir: gitDir,
						TreeOID:       treeOID,
						ObjectFormat:  objFmt,
						BaseCommit:    commitOID,
					}, unlockWS, nil
				}
				unlockWS()
				if !agentRetired && (errors.Is(ierr, workspace.ErrWorkspaceNotFound) || errors.Is(ierr, workspace.ErrManifestNotFound) || errors.Is(ierr, workspace.ErrSnapshotNotFound)) {
					if freshAgt, aerr := ds.GetAgent(sessionOrAgentID); aerr == nil && freshAgt.State == store.AgentStateRetired {
						agentRetired = true
					}
				}
				if agentRetired && (errors.Is(ierr, workspace.ErrWorkspaceNotFound) || errors.Is(ierr, workspace.ErrManifestNotFound) || errors.Is(ierr, workspace.ErrSnapshotNotFound)) {
					return nil, nil, fmt.Errorf("%w: turn %d snapshot %q for retired agent %q is unavailable: workspace history purged on retire; use --no-workspace", sessionbundle.ErrNoTurnCheckpoint, turnSeq, matched.SnapshotID, sessionOrAgentID)
				}
				return nil, nil, fmt.Errorf("%w: turn %d snapshot %q verification failed: %v", sessionbundle.ErrNoTurnCheckpoint, turnSeq, matched.SnapshotID, ierr)
			}
		}
	}
	if agentRetired {
		return nil, nil, fmt.Errorf("%w: turn %d snapshot %q for retired agent %q is unavailable: workspace history purged on retire; use --no-workspace", sessionbundle.ErrNoTurnCheckpoint, turnSeq, matched.SnapshotID, sessionOrAgentID)
	}
	return nil, nil, fmt.Errorf("%w: workspace store unavailable to verify turn %d snapshot %q (use --no-workspace or omit --at-turn)", sessionbundle.ErrNoTurnCheckpoint, turnSeq, matched.SnapshotID)
}

func writeExportErr(w http.ResponseWriter, err error) {
	var wsSecErr *sessionbundle.WorkspaceSecretError
	if errors.As(err, &wsSecErr) {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
			"error":                 wsSecErr.Error(),
			"code":                  "workspace_secret_detected",
			"workspace_secret_hits": wsSecErr.Hits,
		})
		return
	}
	switch {
	case errors.Is(err, sessionbundle.ErrUnsupportedHarness),
		errors.Is(err, sessionbundle.ErrSpecContainsSecret),
		errors.Is(err, sessionbundle.ErrEnvFileRefused),
		errors.Is(err, sessionbundle.ErrWorkspaceContainsSecret),
		errors.Is(err, sessionbundle.ErrNoTurnCheckpoint):
		writeErr(w, http.StatusUnprocessableEntity, err)
	case errors.Is(err, sessionbundle.ErrSessionNotSettled),
		errors.Is(err, workspace.ErrPromotionRejected):
		writeErr(w, http.StatusConflict, err)
	case errors.Is(err, sessionbundle.ErrInvalidCutTurn):
		writeErr(w, http.StatusBadRequest, err)
	case errors.Is(err, sessionbundle.ErrBundleCapExceeded):
		writeErr(w, http.StatusRequestEntityTooLarge, err)
	case errors.Is(err, sessionbundle.ErrRawScanLeak):
		writeErr(w, http.StatusInternalServerError, err)
	default:
		writeErr(w, http.StatusBadRequest, err)
	}
}

func writeImportErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, authz.ErrForbidden):
		writeErr(w, http.StatusForbidden, err)
	case errors.Is(err, sessionbundle.ErrBundleCapExceeded):
		writeErr(w, http.StatusRequestEntityTooLarge, err)
	case errors.Is(err, sessionbundle.ErrSpecApprovalRequired):
		writeErr(w, http.StatusConflict, err)
	case errors.Is(err, sessionbundle.ErrWorkspaceFlagRequired),
		errors.Is(err, sessionbundle.ErrHostileBundle),
		errors.Is(err, workspace.ErrUnsafeRestore),
		errors.Is(err, workspace.ErrObjectFormatMismatch),
		errors.Is(err, spec.ErrNotFound):
		writeErr(w, http.StatusBadRequest, err)
	default:
		writeErr(w, http.StatusBadRequest, err)
	}
}

// --- Client methods for session export & import ---

// ExportSession stages a scrubbed export bundle on the daemon and returns its preview summary.
func (c *Client) ExportSession(ctx context.Context, id string, req sessionbundle.ExportRequest) (sessionbundle.StagedExportMeta, error) {
	var out sessionbundle.StagedExportMeta
	err := c.doJSON(ctx, http.MethodPost, fmt.Sprintf("/v1/sessions/%s/export", url.PathEscape(id)), req, &out)
	return out, err
}

// ConfirmExportSession confirms a staged export and streams the `.yokesession` bytes into dst.
func (c *Client) ConfirmExportSession(ctx context.Context, stagingID string, dst io.Writer) (bundleSHA string, written int64, err error) {
	req, err := c.newRequest(ctx, http.MethodPost, fmt.Sprintf("/v1/sessions/exports/%s/confirm", url.PathEscape(stagingID)), nil)
	if err != nil {
		return "", 0, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return "", 0, fmt.Errorf("connect to %s: %w (is `yoke serve` running?)", c.Target(), err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		apiErr := &APIError{StatusCode: resp.StatusCode}
		_ = json.NewDecoder(resp.Body).Decode(apiErr)
		return "", 0, apiErr
	}
	n, err := io.Copy(dst, resp.Body)
	return resp.Header.Get("X-Yoke-Bundle-SHA256"), n, err
}

// ImportSession uploads bundlePath via multipart/form-data to POST /v1/sessions/import.
func (c *Client) ImportSession(ctx context.Context, bundlePath string, req sessionbundle.ImportRequest) (sessionbundle.ImportResult, error) {
	f, err := os.Open(bundlePath)
	if err != nil {
		return sessionbundle.ImportResult{}, fmt.Errorf("open bundle %q: %w", bundlePath, err)
	}
	defer f.Close()

	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)
	go func() {
		writeField := func(k, v string) error {
			if strings.TrimSpace(v) == "" {
				return nil
			}
			return mw.WriteField(k, v)
		}
		if err := writeField("repo", req.RepoPath); err != nil {
			_ = pw.CloseWithError(err)
			return
		}
		if err := writeField("new_repo", req.NewRepoDir); err != nil {
			_ = pw.CloseWithError(err)
			return
		}
		if err := writeField("spec", req.SpecRef); err != nil {
			_ = pw.CloseWithError(err)
			return
		}
		if err := writeField("accept_bundled_spec", req.AcceptBundledSpec); err != nil {
			_ = pw.CloseWithError(err)
			return
		}
		if err := writeField("name", req.Name); err != nil {
			_ = pw.CloseWithError(err)
			return
		}
		part, err := mw.CreateFormFile("bundle", filepath.Base(bundlePath))
		if err != nil {
			_ = pw.CloseWithError(err)
			return
		}
		if _, err := io.Copy(part, f); err != nil {
			_ = pw.CloseWithError(err)
			return
		}
		if err := mw.Close(); err != nil {
			_ = pw.CloseWithError(err)
			return
		}
		_ = pw.Close()
	}()

	httpReq, err := c.newRequest(ctx, http.MethodPost, "/v1/sessions/import", pr)
	if err != nil {
		_ = pr.Close()
		return sessionbundle.ImportResult{}, err
	}
	httpReq.Header.Set("Content-Type", mw.FormDataContentType())

	resp, err := c.http.Do(httpReq)
	if err != nil {
		return sessionbundle.ImportResult{}, fmt.Errorf("connect to %s: %w (is `yoke serve` running?)", c.Target(), err)
	}
	defer resp.Body.Close()

	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 400 {
		apiErr := &APIError{StatusCode: resp.StatusCode}
		_ = json.NewDecoder(bytes.NewReader(bodyBytes)).Decode(apiErr)
		if apiErr.Message == "" {
			apiErr.Message = strings.TrimSpace(string(bodyBytes))
		}
		return sessionbundle.ImportResult{}, apiErr
	}
	var out sessionbundle.ImportResult
	if err := json.Unmarshal(bodyBytes, &out); err != nil {
		return sessionbundle.ImportResult{}, fmt.Errorf("decode import response: %w", err)
	}
	return out, nil
}
