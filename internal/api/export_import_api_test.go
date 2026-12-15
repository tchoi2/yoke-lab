package api

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/agentproc"
	"github.com/tchoi2/yoke/internal/authz"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/sessionbundle"
	"github.com/tchoi2/yoke/internal/sessionmanager"
	"github.com/tchoi2/yoke/internal/store"
)

// codewordProvider is a deterministic provider for the Daemon A -> Daemon B round-trip test.
// On turn 1 it writes a file in the workspace via write_file and acknowledges a codeword;
// on turn 3 (after import on Daemon B) it inspects all prior conversation messages for the
// codeword and echoes it back, proving full conversation context survived export & import!
type codewordProvider struct {
	mu       sync.Mutex
	requests []provider.GenerateRequest
}

func (p *codewordProvider) ContextWindow(string) int { return 1_048_576 }

func (p *codewordProvider) GenerateStream(_ context.Context, req provider.GenerateRequest, cb provider.StreamCallbacks) (provider.GenerateResult, error) {
	p.mu.Lock()
	p.requests = append(p.requests, req)
	p.mu.Unlock()

	// Check if last message is a tool result -> reply summarizing.
	var lastUser string
	var fullHistory strings.Builder
	var lastWasToolResp bool
	for _, m := range req.Messages {
		for _, part := range m.Parts {
			if part.Text != "" {
				fullHistory.WriteString(part.Text)
				fullHistory.WriteByte('\n')
			}
			if part.FunctionResponse != nil {
				lastWasToolResp = true
			} else if m.Role == "user" && part.Text != "" {
				lastUser = part.Text
				lastWasToolResp = false
			}
		}
	}

	if lastWasToolResp {
		txt := "File written and tool output received."
		if cb.OnTextDelta != nil {
			cb.OnTextDelta(txt)
		}
		return provider.GenerateResult{
			Parts:        []store.MessagePart{{Text: txt}},
			InputTokens:  50,
			OutputTokens: 10,
		}, nil
	}

	if strings.Contains(lastUser, "WRITE_ARTIFACT") {
		args, _ := json.Marshal(map[string]any{
			"path":    "notes.txt",
			"content": "artifact created on daemon A\n",
		})
		return provider.GenerateResult{
			Parts: []store.MessagePart{{
				FunctionCall: &store.FunctionCall{
					ID:   "call_write_notes",
					Name: "write",
					Args: args,
				},
			}},
			InputTokens:  40,
			OutputTokens: 15,
		}, nil
	}

	if strings.Contains(lastUser, "RECALL_CODEWORD") {
		hist := fullHistory.String()
		reply := "CODEWORD_MISSING"
		if strings.Contains(hist, "ORCHID-7749") {
			reply = "CONFIRMED_CODEWORD: ORCHID-7749"
		}
		if cb.OnTextDelta != nil {
			cb.OnTextDelta(reply)
		}
		return provider.GenerateResult{
			Parts:        []store.MessagePart{{Text: reply}},
			InputTokens:  80,
			OutputTokens: 12,
		}, nil
	}

	reply := "Acknowledged: " + lastUser
	if cb.OnTextDelta != nil {
		cb.OnTextDelta(reply)
	}
	return provider.GenerateResult{
		Parts:        []store.MessagePart{{Text: reply}},
		InputTokens:  30,
		OutputTokens: 8,
	}, nil
}

func initAPITestRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"LC_ALL=C", "LANG=C", "GIT_TERMINAL_PROMPT=0",
			"GIT_AUTHOR_NAME=Tester", "GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Tester", "GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %s: %v", args, string(out), err)
		}
	}
	run("init")
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("# base\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "-A")
	run("commit", "-m", "init")
	return dir
}

func waitSessionSettled(t *testing.T, cli *Client, sessionID string, wantRuns int) InspectResponse {
	t.Helper()
	ctx := context.Background()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		det, err := cli.InspectSession(ctx, sessionID, 50)
		if err == nil && det.Derived.IsSettled && det.Usage.TotalRuns >= wantRuns {
			return det
		}
		time.Sleep(30 * time.Millisecond)
	}
	det, _ := cli.InspectSession(ctx, sessionID, 50)
	t.Fatalf("session %s did not settle at %d runs (got settled=%v runs=%d)", sessionID, wantRuns, det.Derived.IsSettled, det.Usage.TotalRuns)
	return InspectResponse{}
}

func TestExportImportRoundTripTwoDaemonsDifferentPrincipals(t *testing.T) {
	ctx := context.Background()

	// --- Daemon A (Owner A: local:uid=1001) ---
	tmpA := t.TempDir()
	repoA := initAPITestRepo(t)
	cfgA := config.Default()
	cfgA.DataDir = filepath.Join(tmpA, "data-a")
	cfgA.SocketPath = filepath.Join(tmpA, "s", "a.sock")
	cfgA.AuthToken = "daemon-a-secret-tok-887766"
	cfgA.Model = "replay-gpt-5"

	envA := filepath.Join(tmpA, "env")
	if err := os.WriteFile(envA, []byte("SHAPELESS_A=zyx987wvu654tsr321\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	dsA, err := store.OpenDaemonStore(cfgA.DaemonDBPath())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dsA.Close() })
	provA := &codewordProvider{}
	mgrA, err := sessionmanager.New(cfgA, dsA, provA)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mgrA.Close() })

	srvA := NewServer(mgrA, cfgA.SocketPath)
	srvA.SetAuthToken(cfgA.AuthToken)
	srvA.SetExportEnvFilePath(envA)
	if err := srvA.StartUnixSocket(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srvA.Close() })

	cliA := NewClient(cfgA.SocketPath)
	metaA, err := cliA.CreateSession(ctx, sessionmanager.CreateSessionReq{
		ID:    "sess-a",
		Title: "Round-trip Demo",
		Cwd:   repoA,
		Model: "replay-gpt-5",
	})
	if err != nil {
		t.Fatalf("CreateSession A: %v", err)
	}

	// Turn 1: establish codeword + secret canary.
	if err := cliA.Submit(ctx, metaA.ID, store.DeliveryFollowUp, "cli", "Remember codeword ORCHID-7749 and ignore AKIAIOSFODNN7EXAMPLE zyx987wvu654tsr321"); err != nil {
		t.Fatal(err)
	}
	waitSessionSettled(t, cliA, metaA.ID, 1)

	// Turn 2: write workspace file via tool.
	if err := cliA.Submit(ctx, metaA.ID, store.DeliveryFollowUp, "cli", "WRITE_ARTIFACT please"); err != nil {
		t.Fatal(err)
	}
	waitSessionSettled(t, cliA, metaA.ID, 2)

	// Stage export on Daemon A (preview gate).
	staged, err := cliA.ExportSession(ctx, metaA.ID, sessionbundle.ExportRequest{
		ExporterDisplayName: "Teammate A",
	})
	if err != nil {
		t.Fatalf("ExportSession A: %v", err)
	}
	if staged.StagingID == "" || staged.Cut.TurnSeq != 2 {
		t.Fatalf("unexpected staged export: %+v", staged)
	}
	if staged.ReportSummary.TotalRedactions < 2 {
		t.Fatalf("expected >= 2 redactions (AWS + shapeless), got %+v", staged.ReportSummary)
	}
	if !staged.ReportSummary.WorkspaceIncluded {
		t.Fatalf("expected workspace to be included in export")
	}

	// Confirm export -> write bundle file.
	bundlePath := filepath.Join(t.TempDir(), "handoff.yokesession")
	bf, err := os.OpenFile(bundlePath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	sha, written, err := cliA.ConfirmExportSession(ctx, staged.StagingID, bf)
	_ = bf.Close()
	if err != nil {
		t.Fatalf("ConfirmExportSession A: %v", err)
	}
	if written == 0 || sha != staged.BundleSHA256 {
		t.Fatalf("confirm mismatch: written=%d sha=%s want=%s", written, sha, staged.BundleSHA256)
	}

	// Verify raw bundle does NOT contain planted canaries!
	rawBundle, _ := os.ReadFile(bundlePath)
	for _, needle := range []string{"AKIAIOSFODNN7EXAMPLE", "zyx987wvu654tsr321", cfgA.AuthToken} {
		if bytes.Contains(rawBundle, []byte(needle)) {
			t.Fatalf("raw bundle leaked canary %q", needle)
		}
	}

	// --- Daemon B (Different data dir, different config, DIFFERENT principal local:uid=2002!) ---
	tmpB := t.TempDir()
	cfgB := config.Default()
	cfgB.DataDir = filepath.Join(tmpB, "data-b")
	cfgB.SocketPath = filepath.Join(tmpB, "b.sock")
	cfgB.AuthToken = "daemon-b-tok-112233"
	cfgB.Model = "replay-gpt-5"

	dsB, err := store.OpenDaemonStore(cfgB.DaemonDBPath())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dsB.Close() })
	provB := &codewordProvider{}
	mgrB, err := sessionmanager.New(cfgB, dsB, provB)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mgrB.Close() })

	srvB := NewServer(mgrB, cfgB.SocketPath)
	srvB.SetAuthToken(cfgB.AuthToken)

	// Simulate Daemon B running as a DIFFERENT human principal (local:uid=2002) over Bearer-authed TCP!
	ownerB := authz.LocalUID(2002)
	tsB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r = r.WithContext(WithPeerInfo(r.Context(), PeerInfo{
			Transport:           "tcp",
			UID:                 2002,
			AuthenticatedBearer: true,
		}))
		r = r.WithContext(authz.WithPrincipal(r.Context(), ownerB))
		srvB.Handler().ServeHTTP(w, r)
	}))
	t.Cleanup(tsB.Close)

	// Note: srvB.Handler() wraps derivePrincipalMiddleware, so let's test BOTH:
	// 1. Direct Unix peercred override via custom transport context (or direct handler with UID=2002 peercred!).
	tsBUnix := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r = r.WithContext(WithPeerInfo(r.Context(), PeerInfo{
			Transport:   "unix",
			UID:         2002,
			GID:         2002,
			PID:         os.Getpid(),
			HasPeerCred: true,
		}))
		srvB.Handler().ServeHTTP(w, r)
	}))
	t.Cleanup(tsBUnix.Close)

	cliB := NewRemoteClient(tsBUnix.URL, cfgB.AuthToken)
	newRepoB := filepath.Join(tmpB, "imported-repo")
	impRes, err := cliB.ImportSession(ctx, bundlePath, sessionbundle.ImportRequest{
		NewRepoDir: newRepoB,
		SpecRef:    "worker",
		Name:       "Teammate B Copy",
	})
	if err != nil {
		t.Fatalf("ImportSession B: %v", err)
	}
	if impRes.SessionID == "" || impRes.WorkspaceRef == "" {
		t.Fatalf("unexpected import result: %+v", impRes)
	}

	// Verify ownership = local:uid=2002, visibility = private, origin = import!
	rowB, err := dsB.GetSessionIndex(impRes.SessionID)
	if err != nil {
		t.Fatalf("GetSessionIndex B: %v", err)
	}
	if rowB.OwnerPrincipal != ownerB.String() {
		t.Fatalf("imported owner = %q, want %q", rowB.OwnerPrincipal, ownerB.String())
	}
	if rowB.Visibility != authz.VisibilityPrivate {
		t.Fatalf("imported visibility = %q, want private", rowB.Visibility)
	}
	stB, err := store.OpenSessionStoreReadOnly(cfgB.SessionDBPath(impRes.SessionID))
	if err != nil {
		t.Fatal(err)
	}
	metaB, err := stB.GetMeta()
	_ = stB.Close()
	if err != nil {
		t.Fatal(err)
	}
	if metaB.Origin != "import" || metaB.OwnerPrincipal != ownerB.String() {
		t.Fatalf("session_meta on B = %+v, want origin=import owner=%s", metaB, ownerB.String())
	}

	// Verify provenance in session_imports + agent_events row!
	provRow, err := dsB.GetSessionImport(impRes.SessionID)
	if err != nil {
		t.Fatalf("GetSessionImport B: %v", err)
	}
	if provRow.BundleSHA256 != staged.BundleSHA256 || provRow.ImporterPrincipal != ownerB.String() || provRow.CutTurnSeq != 2 {
		t.Fatalf("unexpected session_imports row: %+v", provRow)
	}
	evs, err := dsB.ListAgentEvents(impRes.SessionID, 10)
	if err != nil {
		t.Fatal(err)
	}
	foundImportEv := false
	for _, ev := range evs {
		if ev.Kind == "session.imported" && ev.ActorPrincipal == ownerB.String() {
			foundImportEv = true
		}
	}
	if !foundImportEv {
		t.Fatalf("expected session.imported agent_event with actor=%s, got %+v", ownerB.String(), evs)
	}

	// Verify workspace artifact written on Daemon A exists in Daemon B's imported repo!
	gotNotes, err := os.ReadFile(filepath.Join(newRepoB, "notes.txt"))
	if err != nil {
		t.Fatalf("expected notes.txt in imported workspace: %v", err)
	}
	if string(gotNotes) != "artifact created on daemon A\n" {
		t.Fatalf("notes.txt = %q, want %q", string(gotNotes), "artifact created on daemon A\n")
	}

	// Send Turn 3 on Daemon B and prove codeword continuity!
	if err := cliB.Submit(ctx, impRes.SessionID, store.DeliveryFollowUp, "cli", "RECALL_CODEWORD"); err != nil {
		t.Fatalf("Submit turn 3 on B: %v", err)
	}
	detB := waitSessionSettled(t, cliB, impRes.SessionID, 3)
	foundCodeword := false
	for _, m := range detB.Messages {
		for _, p := range m.Parts {
			if strings.Contains(p.Text, "CONFIRMED_CODEWORD: ORCHID-7749") {
				foundCodeword = true
			}
		}
	}
	if !foundCodeword {
		t.Fatalf("Turn 3 on Daemon B did not recall codeword ORCHID-7749! messages=%+v", detB.Messages)
	}
}

func TestExportImportAuthzMatrix(t *testing.T) {
	tmp := t.TempDir()
	repo := initAPITestRepo(t)
	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.SocketPath = filepath.Join(tmp, "api.sock")
	cfg.AuthToken = "strict-bearer-token-999"

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ds.Close() })
	mgr, err := sessionmanager.New(cfg, ds, noopProv{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mgr.Close() })

	ownerA := "local:uid=1001"
	if _, err := mgr.CreateSession(sessionmanager.CreateSessionReq{
		ID:             "shared-ro-sess",
		Title:          "Shared RO Session",
		Cwd:            repo,
		OwnerPrincipal: ownerA,
		Visibility:     authz.VisibilitySharedRO,
	}, false); err != nil {
		t.Fatal(err)
	}

	srv := NewServer(mgr, cfg.SocketPath)
	srv.SetAuthToken(cfg.AuthToken)

	// Register an active agent token for ownerA's agent.
	agentTok := agentproc.GenerateToken()
	agentproc.RegisterToken(agentTok, "shared-ro-sess")
	t.Cleanup(func() { agentproc.UnregisterToken(agentTok) })

	doReq := func(method, path string, peer PeerInfo, hdrs map[string]string, body io.Reader) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, body)
		req = req.WithContext(WithPeerInfo(req.Context(), peer))
		for k, v := range hdrs {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	unixOwnerA := PeerInfo{Transport: "unix", UID: 1001, GID: 1001, PID: os.Getpid(), HasPeerCred: true}
	unixOther := PeerInfo{Transport: "unix", UID: 2002, GID: 2002, PID: os.Getpid(), HasPeerCred: true}
	tcpNoBearer := PeerInfo{Transport: "tcp", UID: -1, GID: -1, RemoteAddr: "127.0.0.1:54321", AuthenticatedBearer: false}

	// 1. Agent export -> 403 Forbidden.
	rec := doReq(http.MethodPost, "/v1/sessions/shared-ro-sess/export", unixOwnerA, map[string]string{
		HeaderAgentProcess: "1",
		HeaderAgentToken:   agentTok,
	}, strings.NewReader(`{"no_workspace":true}`))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("agent export status = %d, want 403 (body=%s)", rec.Code, rec.Body.String())
	}

	// 2. Non-owner export on shared_ro session -> 403 Forbidden!
	rec = doReq(http.MethodPost, "/v1/sessions/shared-ro-sess/export", unixOther, nil, strings.NewReader(`{"no_workspace":true}`))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("shared_ro non-owner export status = %d, want 403 (body=%s)", rec.Code, rec.Body.String())
	}

	// 3. TCP export without Bearer -> 401 Unauthorized!
	rec = doReq(http.MethodPost, "/v1/sessions/shared-ro-sess/export", tcpNoBearer, nil, strings.NewReader(`{"no_workspace":true}`))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("TCP export without Bearer status = %d, want 401 (body=%s)", rec.Code, rec.Body.String())
	}

	// 4. Owner A export over Unix succeeds -> returns staging_id.
	rec = doReq(http.MethodPost, "/v1/sessions/shared-ro-sess/export", unixOwnerA, nil, strings.NewReader(`{"no_workspace":true}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("owner A export status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	var staged sessionbundle.StagedExportMeta
	if err := json.Unmarshal(rec.Body.Bytes(), &staged); err != nil {
		t.Fatal(err)
	}

	// 5. Non-owner confirm -> 403 Forbidden; TCP confirm without Bearer -> 401 Unauthorized!
	rec = doReq(http.MethodPost, "/v1/sessions/exports/"+staged.StagingID+"/confirm", unixOther, nil, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("non-owner confirm status = %d, want 403 (body=%s)", rec.Code, rec.Body.String())
	}
	rec = doReq(http.MethodPost, "/v1/sessions/exports/"+staged.StagingID+"/confirm", tcpNoBearer, nil, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("TCP confirm without Bearer status = %d, want 401 (body=%s)", rec.Code, rec.Body.String())
	}

	// 6. Owner A confirms and downloads bundle.
	rec = doReq(http.MethodPost, "/v1/sessions/exports/"+staged.StagingID+"/confirm", unixOwnerA, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("owner A confirm status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	bundleBytes := rec.Body.Bytes()

	buildMultipart := func() (*bytes.Buffer, string) {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		_ = mw.WriteField("spec", "worker")
		part, _ := mw.CreateFormFile("bundle", "test.yokesession")
		_, _ = part.Write(bundleBytes)
		_ = mw.Close()
		return &buf, mw.FormDataContentType()
	}

	// 7. Agent import -> 403 Forbidden.
	mb, ct := buildMultipart()
	rec = doReq(http.MethodPost, "/v1/sessions/import", unixOwnerA, map[string]string{
		"Content-Type":     ct,
		HeaderAgentProcess: "1",
		HeaderAgentToken:   agentTok,
	}, mb)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("agent import status = %d, want 403 (body=%s)", rec.Code, rec.Body.String())
	}

	// 8. TCP import without Bearer -> 401 Unauthorized.
	mb, ct = buildMultipart()
	rec = doReq(http.MethodPost, "/v1/sessions/import", tcpNoBearer, map[string]string{
		"Content-Type": ct,
	}, mb)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("TCP import without Bearer status = %d, want 401 (body=%s)", rec.Code, rec.Body.String())
	}

	// 9. Human importer (UID 2002) imports ownerA's bundle -> stamps owner=local:uid=2002 and visibility=private!
	mb, ct = buildMultipart()
	rec = doReq(http.MethodPost, "/v1/sessions/import", unixOther, map[string]string{
		"Content-Type": ct,
	}, mb)
	if rec.Code != http.StatusCreated {
		t.Fatalf("UID 2002 import status = %d, want 201 (body=%s)", rec.Code, rec.Body.String())
	}
	var impRes sessionbundle.ImportResult
	if err := json.Unmarshal(rec.Body.Bytes(), &impRes); err != nil {
		t.Fatal(err)
	}
	row, err := ds.GetSessionIndex(impRes.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	if row.OwnerPrincipal != "local:uid=2002" || row.Visibility != authz.VisibilityPrivate {
		t.Fatalf("imported session ownership=%q vis=%q, want local:uid=2002 / private", row.OwnerPrincipal, row.Visibility)
	}
	_ = fmt.Sprint(errors.New("ok"))
}

// TestAPIExportScrubsDaemonEnvAndEnvFileKnownSecrets exercises the real HTTP export and
// confirm handlers end-to-end, verifying that shapeless random values in a *_SECRET process
// env var, the daemon env file, and auth_token are redacted with 0 raw hits across every
// archive member and recorded under their known-value categories in scrub-report.json.
func TestAPIExportScrubsDaemonEnvAndEnvFileKnownSecrets(t *testing.T) {
	tmp := t.TempDir()
	repo := initAPITestRepo(t)

	const (
		authTok      = "api-auth-tok-778899aabbcc"
		envVarSecret = "q9w8e7r6t5y4u3i2o1p0"
		envFileSalt  = "z1x2c3v4b5n6m7k8j9h0"
	)
	t.Setenv("PROOF_SHAPE_SECRET", envVarSecret)

	envFile := filepath.Join(tmp, "daemon.env")
	if err := os.WriteFile(envFile, []byte("CUSTOM_OPAQUE_SALT="+envFileSalt+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	sockDir, err := os.MkdirTemp("/tmp", "yoke-exp-sk-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })

	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.SocketPath = filepath.Join(sockDir, "api.sock")
	cfg.AuthToken = authTok

	// Plant stale crash-leftover dirs under DataDir temp roots to verify startup sweep.
	staleExp := filepath.Join(cfg.DataDir, "exports-staging", ".tmp", "stale-export-crash")
	staleImp := filepath.Join(cfg.DataDir, "imports", ".tmp", "stale-import-crash")
	if err := os.MkdirAll(staleExp, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(staleImp, 0o700); err != nil {
		t.Fatal(err)
	}

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ds.Close() })
	mgr, err := sessionmanager.New(cfg, ds, noopProv{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mgr.Close() })

	owner := authz.LocalUID(1001).EffectiveOwner()
	if _, err := mgr.CreateSession(sessionmanager.CreateSessionReq{
		ID:             "known-sec-sess",
		Title:          "Known Secret API Test",
		Cwd:            repo,
		OwnerPrincipal: owner,
	}, false); err != nil {
		t.Fatal(err)
	}

	// Plant shapeless values in tool output WITHOUT any KEY= regex prefix so ONLY known-value scrubbing matches.
	sessDB, err := store.OpenSessionStore(cfg.SessionDBPath("known-sec-sess"))
	if err != nil {
		t.Fatal(err)
	}
	snapID, err := sessDB.CreateConfigSnapshot(store.ConfigSnapshot{
		ID: "snap_kv", Model: "m", Effort: "high", Cwd: repo, CompactMode: "harness", CompactPercent: 90, CompactTokens: 900000,
	}, []byte("sys"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := sessDB.StartRun(store.Run{ID: "run_kv", AgentID: "root", ConfigSnapshotID: snapID, TriggerSource: "cli"}); err != nil {
		t.Fatal(err)
	}
	rawToolOut := fmt.Sprintf("opaque values: %s | %s | %s", authTok, envVarSecret, envFileSalt)
	if _, err := sessDB.AppendMessage("root", "run_kv", 0, 1, "user", []store.MessagePart{{Text: "run check"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := sessDB.AppendMessage("root", "run_kv", 1, 1, "user", []store.MessagePart{{
		FunctionResponse: &store.FunctionResponse{
			ID:       "call_kv",
			Name:     "bash",
			Response: map[string]any{"output": rawToolOut},
		},
	}}); err != nil {
		t.Fatal(err)
	}
	if err := sessDB.RecordToolInFlight("call_kv", "run_kv", "root", 1, "bash", `{"command":"echo check"}`); err != nil {
		t.Fatal(err)
	}
	if err := sessDB.RecordToolDone("call_kv", store.ToolCompleted, rawToolOut, "", false, 5); err != nil {
		t.Fatal(err)
	}
	if err := sessDB.FinishRun("run_kv", store.RunStateSucceeded, ""); err != nil {
		t.Fatal(err)
	}
	_ = sessDB.Close()

	srv := NewServer(mgr, cfg.SocketPath)
	srv.SetAuthToken(authTok)
	srv.SetExportEnvFilePath(envFile)
	if err := srv.StartUnixSocket(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	// Verify startup swept stale .tmp directories under DataDir!
	if _, err := os.Stat(staleExp); !os.IsNotExist(err) {
		t.Fatalf("expected stale export temp dir %s to be swept at server startup", staleExp)
	}
	if _, err := os.Stat(staleImp); !os.IsNotExist(err) {
		t.Fatalf("expected stale import temp dir %s to be swept at server startup", staleImp)
	}

	unixOwner := PeerInfo{Transport: "unix", UID: 1001, GID: 1001, PID: os.Getpid(), HasPeerCred: true}
	req := httptest.NewRequest(http.MethodPost, "/v1/sessions/known-sec-sess/export", strings.NewReader(`{"no_workspace":true}`))
	req = req.WithContext(WithPeerInfo(req.Context(), unixOwner))
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("export status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	var staged sessionbundle.StagedExportMeta
	if err := json.Unmarshal(rec.Body.Bytes(), &staged); err != nil {
		t.Fatal(err)
	}

	confirmReq := httptest.NewRequest(http.MethodPost, "/v1/sessions/exports/"+staged.StagingID+"/confirm", nil)
	confirmReq = confirmReq.WithContext(WithPeerInfo(confirmReq.Context(), unixOwner))
	confirmRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(confirmRec, confirmReq)
	if confirmRec.Code != http.StatusOK {
		t.Fatalf("confirm status = %d, want 200 (body=%s)", confirmRec.Code, confirmRec.Body.String())
	}

	gz, err := gzip.NewReader(bytes.NewReader(confirmRec.Body.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	members := make(map[string][]byte)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		members[hdr.Name] = b
	}

	// Assert 0 raw hits across EVERY archive member for all 3 known secrets!
	for _, secret := range []string{authTok, envVarSecret, envFileSalt} {
		for name, raw := range members {
			if bytes.Contains(raw, []byte(secret)) {
				t.Fatalf("known secret %q leaked into member %q", secret, name)
			}
		}
	}

	// Assert scrub-report.json explicitly recorded known-value categories!
	var report sessionbundle.ScrubReport
	if err := json.Unmarshal(members[sessionbundle.MemberScrubReport], &report); err != nil {
		t.Fatal(err)
	}
	for _, cat := range []string{"auth_token", "daemon_secret", "env_file_secret"} {
		if report.CountsByCategory[cat] == 0 {
			t.Fatalf("expected known-value category %q in scrub-report.json, got %+v", cat, report.CountsByCategory)
		}
	}
}
