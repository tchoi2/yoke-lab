package sessionbundle

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

var validStagingIDRE = regexp.MustCompile(`^exp_[a-f0-9]{24}$`)

// StagedExportMeta persists metadata for a staged export awaiting human confirmation.
type StagedExportMeta struct {
	StagingID      string               `json:"staging_id"`
	SessionID      string               `json:"session_id"`
	OwnerPrincipal string               `json:"owner_principal"`
	CreatedAt      string               `json:"created_at"`
	ExpiresAt      string               `json:"expires_at"`
	BundleSHA256   string               `json:"bundle_sha256"`
	BundleSize     int64                `json:"bundle_size"`
	Cut            CutPoint             `json:"cut"`
	ReportSummary  ExportPreviewSummary `json:"report_summary"`
}

// StagingStore manages preview-gated staged exports under `<DataDir>/exports-staging/`
// with 0700 directories, 0600 files, owner binding, and 1-hour TTL expiry.
type StagingStore struct {
	dir   string
	ttl   time.Duration
	nowFn func() time.Time
	mu    sync.Mutex

	sweepCancel context.CancelFunc
	sweepDone   chan struct{}
}

// NewStagingStore constructs a StagingStore rooted at dir (e.g. `<DataDir>/exports-staging`).
func NewStagingStore(dir string, ttl time.Duration, nowFn func() time.Time) *StagingStore {
	if ttl <= 0 {
		ttl = DefaultStagingTTL
	}
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	return &StagingStore{
		dir:   filepath.Clean(dir),
		ttl:   ttl,
		nowFn: nowFn,
	}
}

func (s *StagingStore) now() time.Time {
	if s != nil && s.nowFn != nil {
		return s.nowFn().UTC()
	}
	return time.Now().UTC()
}

// SetClock overrides the clock (intended for tests).
func (s *StagingStore) SetClock(fn func() time.Time) {
	s.mu.Lock()
	if fn == nil {
		s.nowFn = func() time.Time { return time.Now().UTC() }
	} else {
		s.nowFn = fn
	}
	s.mu.Unlock()
}

// SetTTL overrides the staging expiration TTL (intended for tests).
func (s *StagingStore) SetTTL(ttl time.Duration) {
	if ttl <= 0 {
		return
	}
	s.mu.Lock()
	s.ttl = ttl
	s.mu.Unlock()
}

// Dir returns the staging root directory path.
func (s *StagingStore) Dir() string {
	return s.dir
}

func newStagingID() (string, error) {
	var raw [12]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return "exp_" + hex.EncodeToString(raw[:]), nil
}

// Stage moves/copies a freshly built bundle and scrub-report into a private 0700
// staging subdirectory and returns its metadata for the preview response.
func (s *StagingStore) Stage(
	sessionID, ownerPrincipal string,
	bundleTmpPath string,
	bundleSHA256 string,
	bundleSize int64,
	scrubReportJSON []byte,
	cut CutPoint,
	summary ExportPreviewSummary,
) (StagedExportMeta, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.sweepExpiredLocked()

	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return StagedExportMeta{}, fmt.Errorf("mkdir exports-staging: %w", err)
	}
	_ = os.Chmod(s.dir, 0o700)

	stagingID, err := newStagingID()
	if err != nil {
		return StagedExportMeta{}, fmt.Errorf("generate staging id: %w", err)
	}
	entryDir := filepath.Join(s.dir, stagingID)
	if err := os.MkdirAll(entryDir, 0o700); err != nil {
		return StagedExportMeta{}, fmt.Errorf("mkdir staging entry: %w", err)
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.RemoveAll(entryDir)
		}
	}()

	bundleDest := filepath.Join(entryDir, "bundle.yokesession")
	if err := copyFilePrivate(bundleTmpPath, bundleDest); err != nil {
		return StagedExportMeta{}, fmt.Errorf("stage bundle: %w", err)
	}
	reportDest := filepath.Join(entryDir, MemberScrubReport)
	if err := os.WriteFile(reportDest, scrubReportJSON, 0o600); err != nil {
		return StagedExportMeta{}, fmt.Errorf("stage scrub-report: %w", err)
	}

	now := s.now()
	meta := StagedExportMeta{
		StagingID:      stagingID,
		SessionID:      sessionID,
		OwnerPrincipal: strings.TrimSpace(ownerPrincipal),
		CreatedAt:      now.Format(time.RFC3339Nano),
		ExpiresAt:      now.Add(s.ttl).Format(time.RFC3339Nano),
		BundleSHA256:   bundleSHA256,
		BundleSize:     bundleSize,
		Cut:            cut,
		ReportSummary:  summary,
	}
	metaBytes, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return StagedExportMeta{}, err
	}
	if err := os.WriteFile(filepath.Join(entryDir, "meta.json"), metaBytes, 0o600); err != nil {
		return StagedExportMeta{}, fmt.Errorf("stage meta.json: %w", err)
	}
	ok = true
	return meta, nil
}

// Confirm verifies stagingID format, TTL expiry, and caller ownerPrincipal, then opens
// the staged bundle for streaming and returns a cleanup callback that deletes the staging dir.
func (s *StagingStore) Confirm(stagingID, callerOwner string) (StagedExportMeta, *os.File, func(), error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.sweepExpiredLocked()

	sid := strings.TrimSpace(stagingID)
	if !validStagingIDRE.MatchString(sid) {
		return StagedExportMeta{}, nil, nil, fmt.Errorf("%w: invalid staging id %q", ErrStagingNotFound, stagingID)
	}
	entryDir := filepath.Join(s.dir, sid)
	metaBytes, err := os.ReadFile(filepath.Join(entryDir, "meta.json"))
	if err != nil {
		if os.IsNotExist(err) {
			return StagedExportMeta{}, nil, nil, fmt.Errorf("%w: %s", ErrStagingNotFound, sid)
		}
		return StagedExportMeta{}, nil, nil, err
	}
	var meta StagedExportMeta
	if err := json.Unmarshal(metaBytes, &meta); err != nil {
		_ = os.RemoveAll(entryDir)
		return StagedExportMeta{}, nil, nil, fmt.Errorf("%w: corrupt staging metadata", ErrStagingNotFound)
	}
	if expAt, err := time.Parse(time.RFC3339Nano, meta.ExpiresAt); err != nil || !s.now().Before(expAt) {
		_ = os.RemoveAll(entryDir)
		return StagedExportMeta{}, nil, nil, fmt.Errorf("%w: %s", ErrStagingExpired, sid)
	}
	if strings.TrimSpace(meta.OwnerPrincipal) == "" || strings.TrimSpace(callerOwner) != strings.TrimSpace(meta.OwnerPrincipal) {
		return StagedExportMeta{}, nil, nil, fmt.Errorf("forbidden: staged export %s belongs to a different owner", sid)
	}
	f, err := os.Open(filepath.Join(entryDir, "bundle.yokesession"))
	if err != nil {
		_ = os.RemoveAll(entryDir)
		return StagedExportMeta{}, nil, nil, fmt.Errorf("%w: staged bundle missing", ErrStagingNotFound)
	}
	cleanup := func() {
		_ = f.Close()
		s.mu.Lock()
		_ = os.RemoveAll(entryDir)
		s.mu.Unlock()
	}
	return meta, f, cleanup, nil
}

// StartSweeper launches a background goroutine that periodically deletes expired staging
// entries so scrubbed bundles never outlive the 1h TTL even when idle. Safe to call repeatedly.
func (s *StagingStore) StartSweeper(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 5 * time.Minute
	}
	s.mu.Lock()
	if s.sweepCancel != nil {
		s.mu.Unlock()
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	sctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	s.sweepCancel = cancel
	s.sweepDone = done
	s.mu.Unlock()

	go func() {
		defer close(done)
		s.SweepExpired()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-sctx.Done():
				return
			case <-ticker.C:
				s.SweepExpired()
			}
		}
	}()
}

// Stop stops the periodic staging sweeper goroutine (if running) and waits for it to exit.
func (s *StagingStore) Stop() {
	s.mu.Lock()
	cancel := s.sweepCancel
	done := s.sweepDone
	s.sweepCancel = nil
	s.sweepDone = nil
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
}

// SweepExpired deletes all expired staged export directories and returns how many were removed.
func (s *StagingStore) SweepExpired() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sweepExpiredLocked()
}

func (s *StagingStore) sweepExpiredLocked() int {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return 0
	}
	now := s.now()
	removed := 0
	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		// Sweep stale temp staging subdirs under .tmp independently without deleting .tmp itself.
		if ent.Name() == ".tmp" {
			tmpRoot := filepath.Join(s.dir, ".tmp")
			if subs, rerr := os.ReadDir(tmpRoot); rerr == nil {
				for _, sub := range subs {
					if info, serr := sub.Info(); serr == nil && now.Sub(info.ModTime()) >= s.ttl {
						if os.RemoveAll(filepath.Join(tmpRoot, sub.Name())) == nil {
							removed++
						}
					}
				}
			}
			continue
		}
		entryDir := filepath.Join(s.dir, ent.Name())
		metaBytes, err := os.ReadFile(filepath.Join(entryDir, "meta.json"))
		if err != nil {
			// Remove orphaned staging directory older than TTL.
			if info, serr := ent.Info(); serr == nil && now.Sub(info.ModTime()) >= s.ttl {
				if os.RemoveAll(entryDir) == nil {
					removed++
				}
			}
			continue
		}
		var meta StagedExportMeta
		if json.Unmarshal(metaBytes, &meta) != nil {
			if os.RemoveAll(entryDir) == nil {
				removed++
			}
			continue
		}
		expAt, perr := time.Parse(time.RFC3339Nano, meta.ExpiresAt)
		if perr != nil || !now.Before(expAt) {
			if os.RemoveAll(entryDir) == nil {
				removed++
			}
		}
	}
	return removed
}

func copyFilePrivate(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	return out.Close()
}
