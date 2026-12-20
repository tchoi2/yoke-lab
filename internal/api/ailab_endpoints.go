package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/tchoi2/yoke/internal/authz"
	"github.com/tchoi2/yoke/internal/store"
)

const (
	maxAttachmentBytes = 128 << 20 // 128 MiB hard streaming cap
	maxImageBlobBytes  = 25 << 20  // 25 MiB cap for SQLite blob storage
)

var safeFilenameRe = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

func sanitizeAttachmentName(name string) string {
	base := filepath.Base(strings.TrimSpace(name))
	if base == "" || base == "." || base == "/" {
		return "upload.bin"
	}
	clean := strings.Trim(safeFilenameRe.ReplaceAllString(base, "_"), "._")
	if clean == "" {
		return "upload.bin"
	}
	if len(clean) > 120 {
		ext := filepath.Ext(clean)
		clean = clean[:120-len(ext)] + ext
	}
	return clean
}

func (s *Server) attachmentsRootDir() string {
	if s.mgr != nil {
		if dir := strings.TrimSpace(s.mgr.Config().AILab.AttachmentsDir); dir != "" {
			return dir
		}
		if dd := strings.TrimSpace(s.mgr.Config().DataDir); dd != "" {
			return filepath.Join(dd, "attachments")
		}
	}
	return filepath.Join(os.TempDir(), "yoke-lab-attachments")
}

func detectAttachmentMIME(filename string, head []byte) string {
	if ext := strings.ToLower(filepath.Ext(filename)); ext != "" {
		if byExt := mime.TypeByExtension(ext); byExt != "" {
			return strings.Split(byExt, ";")[0]
		}
	}
	if len(head) > 0 {
		return strings.Split(http.DetectContentType(head), ";")[0]
	}
	return "application/octet-stream"
}

type attachmentScanResult struct {
	Allowed        bool
	StatusCode     int
	RawBody        []byte
	ParsedResponse map[string]any
}

func (s *Server) scanAttachmentLoopback(ctx context.Context, filePath, filename, sessionEgress string, allowOverride bool) (attachmentScanResult, error) {
	cfg := s.mgr.Config().AILab
	vkey := cfg.LoadVaultKey()
	if vkey == "" {
		// Accounts without a vault key (e.g. local-only guest Michael) cannot use cloud_agy anyway.
		return attachmentScanResult{Allowed: true, StatusCode: http.StatusOK}, nil
	}

	f, err := os.Open(filePath)
	if err != nil {
		return attachmentScanResult{}, err
	}
	defer f.Close()

	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)
	go func() {
		defer pw.Close()
		defer mw.Close()
		_ = mw.WriteField("session_egress", sessionEgress)
		_ = mw.WriteField("filename", filename)
		if allowOverride {
			_ = mw.WriteField("allow_scanned_override", "true")
		}
		part, perr := mw.CreateFormFile("file", filename)
		if perr != nil {
			_ = pw.CloseWithError(perr)
			return
		}
		if _, cerr := io.Copy(part, f); cerr != nil {
			_ = pw.CloseWithError(cerr)
			return
		}
	}()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.EffectiveLabToolsURL()+"/attachments/scan", pr)
	if err != nil {
		return attachmentScanResult{}, err
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("X-Lab-User-Key", vkey)
	req.Header.Set("X-Session-Egress", sessionEgress)

	client := &http.Client{Timeout: 60 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return attachmentScanResult{}, fmt.Errorf("attachment pre-stage scan unavailable: %w", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var parsed map[string]any
	_ = json.Unmarshal(body, &parsed)
	return attachmentScanResult{
		Allowed:        resp.StatusCode >= 200 && resp.StatusCode < 300,
		StatusCode:     resp.StatusCode,
		RawBody:        body,
		ParsedResponse: parsed,
	}, nil
}

// handleUploadAttachment handles POST /v1/sessions/{id}/attachments.
// Streams uploads up to 128 MiB to the per-user attachment staging directory,
// runs the loopback pre-stage cloud scan (`POST /attachments/scan`) on cloud_agy
// sessions (returning HTTP 422 and deleting the staged file if blocked), and
// stores image blobs directly in session.db for multimodal vision turns.
func (s *Server) handleUploadAttachment(w http.ResponseWriter, r *http.Request) {
	sesRow, ok := s.resolveSession(w, r, r.PathValue("id"), authz.VerbWrite)
	if !ok {
		return
	}
	sessionID := sesRow.ID
	scfg, _ := s.mgr.GetSessionConfig(sessionID)

	r.Body = http.MaxBytesReader(w, r.Body, maxAttachmentBytes+1<<20)

	var (
		srcReader     io.Reader
		rawFilename   string
		allowOverride bool
		closer        io.Closer
	)

	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.HasPrefix(ct, "multipart/form-data") {
		mr, err := r.MultipartReader()
		if err != nil {
			writeErr(w, http.StatusBadRequest, fmt.Errorf("invalid multipart upload: %w", err))
			return
		}
		for {
			part, perr := mr.NextPart()
			if perr == io.EOF {
				break
			}
			if perr != nil {
				writeErr(w, http.StatusBadRequest, fmt.Errorf("read multipart part: %w", perr))
				return
			}
			name := part.FormName()
			if name == "allow_scanned_override" {
				val, _ := io.ReadAll(io.LimitReader(part, 64))
				_ = part.Close()
				v := strings.ToLower(strings.TrimSpace(string(val)))
				allowOverride = v == "1" || v == "true" || v == "yes"
				continue
			}
			if name == "file" {
				rawFilename = part.FileName()
				srcReader = part
				closer = part
				break
			}
			_ = part.Close()
		}
		if srcReader == nil {
			writeErr(w, http.StatusBadRequest, fmt.Errorf("multipart form requires a 'file' field"))
			return
		}
	} else {
		rawFilename = r.Header.Get("X-Filename")
		allowOverride = strings.EqualFold(r.Header.Get("X-Allow-Scanned-Override"), "true")
		srcReader = r.Body
	}
	if closer != nil {
		defer closer.Close()
	}

	safeName := sanitizeAttachmentName(rawFilename)
	sessDir := filepath.Join(s.attachmentsRootDir(), sessionID)
	if err := os.MkdirAll(sessDir, 0o700); err != nil {
		writeErr(w, http.StatusInternalServerError, fmt.Errorf("prepare attachment dir: %w", err))
		return
	}
	tmpFile, err := os.CreateTemp(sessDir, ".upload-*")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, fmt.Errorf("create temp upload: %w", err))
		return
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		_ = tmpFile.Close()
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()
	_ = os.Chmod(tmpPath, 0o600)

	hasher := sha256.New()
	var headBuf bytes.Buffer
	limited := io.LimitReader(srcReader, maxAttachmentBytes+1)
	buf := make([]byte, 32*1024)
	var total int64
	for {
		n, rerr := limited.Read(buf)
		if n > 0 {
			total += int64(n)
			if total > maxAttachmentBytes {
				writeErr(w, http.StatusRequestEntityTooLarge, fmt.Errorf("attachment exceeds 128 MiB maximum size"))
				return
			}
			if headBuf.Len() < 512 {
				need := 512 - headBuf.Len()
				if n < need {
					need = n
				}
				headBuf.Write(buf[:need])
			}
			if _, werr := tmpFile.Write(buf[:n]); werr != nil {
				writeErr(w, http.StatusInternalServerError, fmt.Errorf("write attachment: %w", werr))
				return
			}
			_, _ = hasher.Write(buf[:n])
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			writeErr(w, http.StatusBadRequest, fmt.Errorf("stream attachment: %w", rerr))
			return
		}
	}
	if err := tmpFile.Close(); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	if total == 0 {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("uploaded file is empty"))
		return
	}

	shaHex := hex.EncodeToString(hasher.Sum(nil))
	mimeType := detectAttachmentMIME(safeName, headBuf.Bytes())

	// Pre-stage cloud scan: ALWAYS run before staging when session targets cloud_agy or non-local model.
	isCloudSession := strings.EqualFold(scfg.EngineClass, store.EngineClassCloudAgy) ||
		(s.mgr.Config().AILab.Enabled && !store.IsLocalModelID(scfg.Model) && scfg.EngineClass != store.EngineClassLocalOnlyAirlock)
	if isCloudSession && s.mgr.Config().AILab.Enabled {
		egress := scfg.EngineClass
		if egress == "" {
			egress = store.EngineClassCloudAgy
		}
		scanRes, serr := s.scanAttachmentLoopback(r.Context(), tmpPath, safeName, egress, allowOverride)
		if serr != nil {
			// Fail closed on cloud sessions if lab-tools scanner cannot be reached.
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{
				"status": "error",
				"code":   "cloud_scan_unavailable",
				"error":  serr.Error(),
			})
			return
		}
		if !scanRes.Allowed {
			// Blocked (HTTP 422 from lab-tools) — tmpFile is deleted by defer!
			status := scanRes.StatusCode
			if status == 0 {
				status = http.StatusUnprocessableEntity
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write(scanRes.RawBody)
			return
		}
	}

	finalName := shaHex[:16] + "_" + safeName
	finalPath := filepath.Join(sessDir, finalName)
	if err := os.Rename(tmpPath, finalPath); err != nil {
		writeErr(w, http.StatusInternalServerError, fmt.Errorf("stage attachment: %w", err))
		return
	}
	cleanupTmp = false
	_ = os.Chmod(finalPath, 0o600)

	blobSHA := ""
	if strings.HasPrefix(mimeType, "image/") && total <= maxImageBlobBytes {
		if rawImg, rerr := os.ReadFile(finalPath); rerr == nil {
			if bsha, perr := s.mgr.PutSessionBlob(sessionID, mimeType, rawImg); perr == nil {
				blobSHA = bsha
			}
		}
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"status":       "ok",
		"session_id":   sessionID,
		"sha256":       shaHex,
		"filename":     safeName,
		"mime_type":    mimeType,
		"size_bytes":   total,
		"blob_sha256":  blobSHA,
		"engine_class": scfg.EngineClass,
		"badge":        store.EngineClassBadge(scfg.EngineClass),
	})
}

// handleIngestAttachment handles POST /v1/sessions/{id}/attachments/{sha}/ingest.
// Streams a previously staged session attachment over loopback to lab-tools POST /vault/ingest
// for permanent archival into an authorized writable TrueNAS vault inbox.
func (s *Server) handleIngestAttachment(w http.ResponseWriter, r *http.Request) {
	sesRow, ok := s.resolveSession(w, r, r.PathValue("id"), authz.VerbWrite)
	if !ok {
		return
	}
	sessionID := sesRow.ID
	sha := strings.ToLower(strings.TrimSpace(r.PathValue("sha")))
	if len(sha) < 16 || strings.ContainsAny(sha, "/\\..") {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("invalid attachment sha"))
		return
	}

	var req struct {
		VaultID string `json:"vault_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	vaultID := strings.TrimSpace(req.VaultID)
	if vaultID == "" {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("vault_id is required"))
		return
	}

	cfg := s.mgr.Config().AILab
	vkey := cfg.LoadVaultKey()
	if vkey == "" {
		writeErr(w, http.StatusForbidden, fmt.Errorf("account does not have vault ingestion permissions"))
		return
	}

	sessDir := filepath.Join(s.attachmentsRootDir(), sessionID)
	entries, err := os.ReadDir(sessDir)
	if err != nil {
		writeErr(w, http.StatusNotFound, fmt.Errorf("staged attachment not found"))
		return
	}
	prefix := sha
	if len(prefix) > 16 {
		prefix = prefix[:16]
	}
	var matchPath, matchName string
	for _, ent := range entries {
		if !ent.IsDir() && strings.HasPrefix(ent.Name(), prefix+"_") {
			matchPath = filepath.Join(sessDir, ent.Name())
			matchName = strings.TrimPrefix(ent.Name(), prefix+"_")
			break
		}
	}
	if matchPath == "" {
		writeErr(w, http.StatusNotFound, fmt.Errorf("staged attachment %q not found in session", sha))
		return
	}

	f, err := os.Open(matchPath)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	defer f.Close()

	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)
	go func() {
		defer pw.Close()
		defer mw.Close()
		_ = mw.WriteField("vault_id", vaultID)
		_ = mw.WriteField("filename", matchName)
		part, perr := mw.CreateFormFile("file", matchName)
		if perr != nil {
			_ = pw.CloseWithError(perr)
			return
		}
		if _, cerr := io.Copy(part, f); cerr != nil {
			_ = pw.CloseWithError(cerr)
			return
		}
	}()

	upReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, cfg.EffectiveLabToolsURL()+"/vault/ingest", pr)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	upReq.Header.Set("Content-Type", mw.FormDataContentType())
	upReq.Header.Set("X-Lab-User-Key", vkey)

	client := &http.Client{Timeout: 120 * time.Second}
	resp, err := client.Do(upReq)
	if err != nil {
		writeErr(w, http.StatusBadGateway, fmt.Errorf("vault ingest failed: %w", err))
		return
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(body)
}

// AILabTreeNode represents a session inside the hierarchical CoS / Worker tree.
type AILabTreeNode struct {
	ID              string           `json:"id"`
	Title           string           `json:"title"`
	Kind            string           `json:"kind"`
	ParentSessionID string           `json:"parent_session_id,omitempty"`
	Depth           int              `json:"depth"`
	Model           string           `json:"model"`
	EngineClass     string           `json:"engine_class"`
	Badge           string           `json:"badge"`
	VaultIDs        []string         `json:"vault_ids,omitempty"`
	ActiveStatus    string           `json:"active_status"`
	Pinned          bool             `json:"pinned"`
	Unread          bool             `json:"unread"`
	Archived        bool             `json:"archived"`
	UpdatedAt       string           `json:"updated_at"`
	Children        []*AILabTreeNode `json:"children,omitempty"`
}

// handleAILabTree handles GET /v1/ailab/tree, returning the hierarchical session tree
// (depth 0..3) annotated with engine_class, vault_ids, and clear UI badges.
func (s *Server) handleAILabTree(w http.ResponseWriter, r *http.Request) {
	p := s.principalFromRequest(r)
	includeArchived := strings.EqualFold(r.URL.Query().Get("archived"), "true")
	rows, err := s.mgr.ListSessions(includeArchived)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}

	nodes := make(map[string]*AILabTreeNode, len(rows))
	order := make([]string, 0, len(rows))
	for _, row := range rows {
		if err := authz.Can(p, authz.VerbRead, sessionAuthzObject(row)); err != nil {
			continue
		}
		scfg, _ := s.mgr.GetSessionConfig(row.ID)
		ec := scfg.EngineClass
		if ec == "" {
			if store.IsLocalModelID(row.Model) {
				ec = store.EngineClassLocalDefault
			} else if strings.TrimSpace(row.Model) != "" {
				ec = store.EngineClassCloudAgy
			}
		}
		status := strings.TrimSpace(row.ActiveStatus)
		if status == "" {
			status = "idle"
		}
		nodes[row.ID] = &AILabTreeNode{
			ID:              row.ID,
			Title:           row.Title,
			Kind:            string(row.Kind),
			ParentSessionID: row.ParentSessionID,
			Model:           row.Model,
			EngineClass:     ec,
			Badge:           store.EngineClassBadge(ec),
			VaultIDs:        scfg.VaultIDs,
			ActiveStatus:    status,
			Pinned:          row.Pinned,
			Unread:          row.Unread,
			Archived:        row.Archived,
			UpdatedAt:       row.UpdatedAt,
		}
		order = append(order, row.ID)
	}

	var roots []*AILabTreeNode
	for _, id := range order {
		n := nodes[id]
		if n.ParentSessionID != "" {
			if parent, ok := nodes[n.ParentSessionID]; ok && parent != n {
				parent.Children = append(parent.Children, n)
				continue
			}
		}
		roots = append(roots, n)
	}

	var assignDepth func(n *AILabTreeNode, d int)
	assignDepth = func(n *AILabTreeNode, d int) {
		if d > 3 {
			d = 3
		}
		n.Depth = d
		sort.SliceStable(n.Children, func(i, j int) bool {
			if n.Children[i].Pinned != n.Children[j].Pinned {
				return n.Children[i].Pinned
			}
			return n.Children[i].UpdatedAt > n.Children[j].UpdatedAt
		})
		for _, ch := range n.Children {
			assignDepth(ch, d+1)
		}
	}
	for _, root := range roots {
		assignDepth(root, 0)
	}
	sort.SliceStable(roots, func(i, j int) bool {
		if roots[i].Pinned != roots[j].Pinned {
			return roots[i].Pinned
		}
		return roots[i].UpdatedAt > roots[j].UpdatedAt
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"roots": roots,
		"total": len(nodes),
	})
}

// handleAILabPolicy handles GET /v1/ailab/policy, returning the active user daemon's
// vault permissions, local-only lock, disabled host tools, and quota reserve floor hints.
func (s *Server) handleAILabPolicy(w http.ResponseWriter, r *http.Request) {
	cfg := s.mgr.Config().AILab
	r5h := cfg.Reserve5h
	if r5h <= 0 {
		r5h = 0.15
	}
	rwk := cfg.ReserveWeekly
	if rwk <= 0 {
		rwk = 0.075
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":            cfg.Enabled,
		"owner":              cfg.Owner,
		"local_only":         cfg.LocalOnly,
		"allowed_vaults":     store.NormalizeVaultIDs(cfg.AllowedVaults),
		"disabled_tools":     cfg.DisabledTools,
		"agy_runner_enabled": strings.TrimSpace(cfg.AgyRunnerSocket) != "" && !cfg.LocalOnly,
		"reserve_5h":         r5h,
		"reserve_weekly":     rwk,
	})
}
