package sessionbundle

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/tawl/internal/authz"
	"github.com/tchoi2/tawl/internal/config"
	"github.com/tchoi2/tawl/internal/spec"
	"github.com/tchoi2/tawl/internal/store"
	_ "modernc.org/sqlite"
)

func initTestGitRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(hardenedGitEnv(),
			"GIT_AUTHOR_NAME=Tester",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Tester",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %s: %v", args, string(out), err)
		}
	}
	runGit("init")
	for rel, body := range files {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	runGit("-c", "core.excludesFile=/dev/null", "add", "-A")
	runGit("commit", "-m", "initial")
	return dir
}

func defaultWorkerSpec(t *testing.T) ([]byte, string) {
	t.Helper()
	idx, err := spec.NewIndex("")
	if err != nil {
		t.Fatal(err)
	}
	sp, err := idx.Resolve("worker", false)
	if err != nil {
		t.Fatal(err)
	}
	return sp.RawBytes(), sp.CanonicalPin()
}

func unpackBundleMembers(t *testing.T, bundlePath string) map[string][]byte {
	t.Helper()
	f, err := os.Open(bundlePath)
	if err != nil {
		t.Fatalf("open bundle %s: %v", bundlePath, err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatalf("gzip reader: %v", err)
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
			t.Fatalf("tar next: %v", err)
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			t.Fatalf("read member %s: %v", hdr.Name, err)
		}
		members[hdr.Name] = b
	}
	return members
}

func scanAllMembersForCanaries(members map[string][]byte, canaries []string) []string {
	var hits []string
	for name, raw := range members {
		for _, c := range canaries {
			if c != "" && bytes.Contains(raw, []byte(c)) {
				hits = append(hits, name+":"+c)
			}
		}
	}
	return hits
}

func buildCanarySessionDB(t *testing.T, dataDir, repoDir string, hostID HostIdentity, canaries map[string]string) string {
	t.Helper()
	dbPath := filepath.Join(dataDir, "sessions", "canary-sess", "session.db")
	st, err := store.OpenSessionStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	_, err = st.InitOrLoadMeta(store.SessionMeta{
		ID:             "canary-sess",
		Title:          "Canary session on " + hostID.Hostname + " in " + hostID.HomeDir,
		Kind:           store.KindStandard,
		Cwd:            repoDir,
		OwnerPrincipal: "local:uid=42424",
		Origin:         "native",
	}, store.DefaultSessionConfig("replay-gpt-5"))
	if err != nil {
		t.Fatal(err)
	}

	snapID, err := st.CreateConfigSnapshot(store.ConfigSnapshot{
		ID:             "snap_1",
		Model:          "replay-gpt-5",
		Effort:         "high",
		Cwd:            repoDir,
		ReloadPrompt:   true,
		CompactMode:    "harness",
		CompactPercent: 90,
		CompactTokens:  900000,
	}, []byte("System prompt for "+hostID.HomeDir+" at "+hostID.DataDir), nil)
	if err != nil {
		t.Fatal(err)
	}

	// Turn 1: user message + tool args + tool output + trajectory + compaction summary with ALL 7 canaries + host identity!
	run1 := "run_canary_1"
	if err := st.StartRun(store.Run{ID: run1, AgentID: "root", ConfigSnapshotID: snapID, TriggerSource: "local:uid=42424"}); err != nil {
		t.Fatal(err)
	}
	m1, err := st.AppendMessage("root", run1, 0, 1, "user", []store.MessagePart{{
		Text: "User message with AWS=" + canaries["aws"] + " ANTH=" + canaries["anthropic"] +
			" HOME=" + hostID.HomeDir + " DATA=" + hostID.DataDir + " HOST=" + hostID.Hostname + " UID=local:uid=42424",
	}})
	if err != nil {
		t.Fatal(err)
	}
	argsJSON := `{"cmd":"curl -H 'Authorization: Bearer ` + canaries["auth_token"] + `'","github":"` + canaries["github"] + `","shapeless":"` + canaries["shapeless"] + `"}`
	m2, err := st.AppendMessage("root", run1, 1, 1, "model", []store.MessagePart{{
		FunctionCall: &store.FunctionCall{
			ID:   "call_canary_1",
			Name: "bash",
			Args: json.RawMessage(argsJSON),
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.RecordToolInFlight("call_canary_1", run1, "root", 1, "bash", argsJSON); err != nil {
		t.Fatal(err)
	}
	toolOut := "ENV DUMP:\nPROVIDER_KEY=" + canaries["provider"] + "\nSHAPELESS_VAL=" + canaries["shapeless"] +
		"\nAUTH=" + canaries["auth_token"] + "\nPEM:\n" + canaries["pem"] + "\nHOME=" + hostID.HomeDir
	if err := st.RecordToolDone("call_canary_1", store.ToolCompleted, toolOut, "", false, 15); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AppendMessage("root", run1, 1, 1, "user", []store.MessagePart{{
		FunctionResponse: &store.FunctionResponse{
			ID:   "call_canary_1",
			Name: "bash",
			Response: map[string]any{
				"output": toolOut,
			},
		},
	}}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AppendMessage("root", run1, 2, 1, "model", []store.MessagePart{{
		Text: "Codeword acknowledged: SAPPHIRE-9001",
	}}); err != nil {
		t.Fatal(err)
	}
	// Trajectory event with canaries.
	trajPayload, _ := json.Marshal(map[string]any{
		"note": "traj " + canaries["aws"] + " " + canaries["github"] + " " + canaries["provider"] + " " + canaries["shapeless"] + " " + hostID.Hostname,
	})
	if _, err := st.AppendTrajectoryEvent(store.TrajectoryEvent{
		Layer:       store.LayerTrajectory,
		Type:        "tool.output",
		AgentID:     "root",
		SessionID:   "canary-sess",
		TurnSeq:     1,
		Harness:     "tawl",
		PayloadJSON: string(trajPayload),
	}); err != nil {
		t.Fatal(err)
	}
	// Compaction summary with canaries.
	compSummary := "Summary containing " + canaries["anthropic"] + " and " + canaries["pem"] + " and " + canaries["auth_token"] + " and " + canaries["shapeless"]
	if err := st.RecordCompaction("root", run1, "harness", []int64{m1, m2}, compSummary, 1000, 200, false); err != nil {
		t.Fatal(err)
	}
	if err := st.FinishRun(run1, store.RunStateSucceeded, ""); err != nil {
		t.Fatal(err)
	}

	// Turn 2 (for --at-turn 1 testing).
	run2 := "run_canary_2"
	if err := st.StartRun(store.Run{ID: run2, AgentID: "root", ConfigSnapshotID: snapID, TriggerSource: "cli"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AppendMessage("root", run2, 0, 2, "user", []store.MessagePart{{Text: "TURN_TWO_ONLY_MARKER"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AppendMessage("root", run2, 1, 2, "model", []store.MessagePart{{Text: "TURN_TWO_REPLY"}}); err != nil {
		t.Fatal(err)
	}
	if err := st.FinishRun(run2, store.RunStateSucceeded, ""); err != nil {
		t.Fatal(err)
	}

	return dbPath
}

func TestExportSecretCanariesHostIdentityAndMutants(t *testing.T) {
	ctx := context.Background()
	tmpRoot := t.TempDir()
	dataDir := filepath.Join(tmpRoot, "tawl-data-dir-9911")
	homeDir := filepath.Join(tmpRoot, "fake-home-alice-7722")
	hostname := "canary-workstation-8833.local"
	if err := os.MkdirAll(homeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	repoDir := initTestGitRepo(t, map[string]string{
		"README.md":  "# demo\n",
		"src/app.go": "package app\n",
	})
	// Create internal dirs that MUST be ignored during workspace export.
	if err := os.MkdirAll(filepath.Join(repoDir, ".tawl"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".tawl", "secret.txt"), []byte("internal-only"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repoDir, ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".claude", "state.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}

	canaries := map[string]string{
		"aws":        "AKIAIOSFODNN7EXAMPLE",
		"anthropic":  "sk-ant-api03-CanarySecretValue987654",
		"github":     "ghp_CanaryGitHubToken1234567890abcdef",
		"pem":        "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAcanarykeypayload12345\n-----END RSA PRIVATE KEY-----",
		"auth_token": "tawl-daemon-auth-canary-9f8e7d6c5b4a",
		"provider":   "provkey-canary-from-envfile-z8y7x6w5",
		"shapeless":  "qx7m2p9v4k8w1n6j3b5t",
	}

	// Write daemon env file with provider key + shapeless secret under innocuous key name.
	envFile := filepath.Join(tmpRoot, "env")
	envContent := "OPENAI_API_KEY=" + canaries["provider"] + "\nINNOCUOUS_SALT_VAR=" + canaries["shapeless"] + "\n"
	if err := os.WriteFile(envFile, []byte(envContent), 0o600); err != nil {
		t.Fatal(err)
	}

	hostID := HostIdentity{
		HomeDir:  homeDir,
		DataDir:  dataDir,
		Hostname: hostname,
	}
	sourceDB := buildCanarySessionDB(t, dataDir, repoDir, hostID, canaries)
	specRaw, specPin := defaultWorkerSpec(t)

	cfg := config.Config{AuthToken: canaries["auth_token"]}
	knownSecrets := CollectDaemonKnownSecrets(cfg, envFile, nil, nil, nil)

	allCanaryList := []string{
		canaries["aws"],
		canaries["anthropic"],
		canaries["github"],
		"MIIEowIBAAKCAQEAcanarykeypayload12345",
		"BEGIN RSA PRIVATE KEY",
		canaries["auth_token"],
		canaries["provider"],
		canaries["shapeless"],
		homeDir,
		dataDir,
		hostname,
		"local:uid=",
	}

	// --- Baseline (Production): 0 raw-byte canary hits across EVERY member + 0 freelist pages! ---
	baseBundle := filepath.Join(tmpRoot, "baseline.tawlsession")
	baseOpts := ExportOptions{
		SessionID:    "canary-sess",
		SourceDBPath: sourceDB,
		WorkDir:      repoDir,
		Harness:      spec.HarnessTawlNative,
		SpecRaw:      specRaw,
		SpecPin:      specPin,
		HostIdentity: hostID,
		KnownSecrets: knownSecrets,
		OutputPath:   baseBundle,
		mut: exportMutations{
			// Plant pre-vacuum freelist canary to prove VACUUM cleans free pages in production!
			PlantPreVacuumCanary: canaries["shapeless"],
		},
	}
	res, err := ExportToFile(ctx, baseOpts, ExportRequest{ExporterDisplayName: "Alice Dev"})
	if err != nil {
		t.Fatalf("baseline ExportToFile failed: %v", err)
	}
	if res.ScrubReport.TotalRedactions == 0 {
		t.Fatalf("expected non-zero redactions in scrub report")
	}
	members := unpackBundleMembers(t, baseBundle)
	if hits := scanAllMembersForCanaries(members, allCanaryList); len(hits) > 0 {
		t.Fatalf("BASELINE LEAKED CANARIES in raw bundle bytes: %v", hits)
	}
	// Verify deterministic [REDACTED:<category>:<n>] placeholders exist in scrub-report.json.
	if !bytes.Contains(members[MemberScrubReport], []byte("[REDACTED:")) {
		t.Fatalf("expected deterministic [REDACTED:<cat>:<n>] placeholders in scrub-report.json")
	}
	// Verify .tawl and .claude were NOT included in workspace files.
	for _, fp := range res.PreviewSummary.WorkspaceFiles {
		if strings.HasPrefix(fp, ".tawl") || strings.HasPrefix(fp, ".claude") {
			t.Fatalf("internal dir leaked into workspace export: %s", fp)
		}
	}
	// Verify freelist_count == 0 on exported session.db.
	checkDBPath := filepath.Join(tmpRoot, "check-base.db")
	if err := os.WriteFile(checkDBPath, members[MemberSessionDB], 0o600); err != nil {
		t.Fatal(err)
	}
	cdb, err := sql.Open("sqlite", "file:"+checkDBPath+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	var freelist int
	if err := cdb.QueryRow(`PRAGMA freelist_count`).Scan(&freelist); err != nil {
		t.Fatal(err)
	}
	_ = cdb.Close()
	if freelist != 0 {
		t.Fatalf("expected PRAGMA freelist_count=0 after VACUUM, got %d", freelist)
	}

	// --- MUTANT 1: Skip scrubber -> MUST FAIL (caught by self-scan AND raw-byte canary scan)! ---
	t.Run("Mutant1_SkipScrubber", func(t *testing.T) {
		mutOpts := baseOpts
		mutOpts.OutputPath = filepath.Join(tmpRoot, "mut1-selfscan.tawlsession")
		mutOpts.mut = exportMutations{SkipScrubber: true}
		if _, err := ExportToFile(ctx, mutOpts, ExportRequest{}); !errors.Is(err, ErrRawScanLeak) {
			t.Fatalf("Mutant1 with self-scan: want ErrRawScanLeak, got %v", err)
		}
		// Also verify raw-byte canary scan catches the leak when self-scan is disabled.
		mutOpts.OutputPath = filepath.Join(tmpRoot, "mut1-raw.tawlsession")
		mutOpts.mut = exportMutations{SkipScrubber: true, SkipSelfScan: true}
		if _, err := ExportToFile(ctx, mutOpts, ExportRequest{}); err != nil {
			t.Fatalf("Mutant1 raw build: %v", err)
		}
		mutMembers := unpackBundleMembers(t, mutOpts.OutputPath)
		hits := scanAllMembersForCanaries(mutMembers, allCanaryList)
		if len(hits) == 0 {
			t.Fatalf("MUTATION CONTROL FAILED: skipping scrubber produced 0 canary hits!")
		}
		t.Logf("CAUGHT Mutant1 (SkipScrubber): %d raw-byte canary hits", len(hits))
	})

	// --- MUTANT 2: Skip VACUUM -> MUST FAIL (pre-scrub freelist bytes remain in session.db)! ---
	t.Run("Mutant2_SkipVacuum", func(t *testing.T) {
		mutOpts := baseOpts
		mutOpts.OutputPath = filepath.Join(tmpRoot, "mut2-selfscan.tawlsession")
		mutOpts.mut = exportMutations{
			SkipVacuum:           true,
			PlantPreVacuumCanary: canaries["shapeless"],
		}
		if _, err := ExportToFile(ctx, mutOpts, ExportRequest{}); !errors.Is(err, ErrRawScanLeak) {
			t.Fatalf("Mutant2 with self-scan: want ErrRawScanLeak, got %v", err)
		}
		mutOpts.OutputPath = filepath.Join(tmpRoot, "mut2-raw.tawlsession")
		mutOpts.mut = exportMutations{
			SkipVacuum:           true,
			SkipSelfScan:         true,
			PlantPreVacuumCanary: canaries["shapeless"],
		}
		if _, err := ExportToFile(ctx, mutOpts, ExportRequest{}); err != nil {
			t.Fatalf("Mutant2 raw build: %v", err)
		}
		mutMembers := unpackBundleMembers(t, mutOpts.OutputPath)
		hits := scanAllMembersForCanaries(mutMembers, []string{canaries["shapeless"]})
		if len(hits) == 0 {
			t.Fatalf("MUTATION CONTROL FAILED: skipping VACUUM did not leave freelist canary bytes!")
		}
		t.Logf("CAUGHT Mutant2 (SkipVacuum): freelist canary detected in raw session.db (%v)", hits)
	})

	// --- MUTANT 3: Skip known-value scrub -> MUST FAIL (shapeless secret & auth_token leak)! ---
	t.Run("Mutant3_SkipKnownValueScrub", func(t *testing.T) {
		mutOpts := baseOpts
		mutOpts.OutputPath = filepath.Join(tmpRoot, "mut3-raw.tawlsession")
		mutOpts.mut = exportMutations{
			SkipKnownValueScrub: true,
			SkipSelfScan:        true,
		}
		if _, err := ExportToFile(ctx, mutOpts, ExportRequest{}); err != nil {
			t.Fatalf("Mutant3 raw build: %v", err)
		}
		mutMembers := unpackBundleMembers(t, mutOpts.OutputPath)
		hits := scanAllMembersForCanaries(mutMembers, []string{canaries["shapeless"]})
		if len(hits) == 0 {
			t.Fatalf("MUTATION CONTROL FAILED: skipping known-value scrub did not leak shapeless secret!")
		}
		t.Logf("CAUGHT Mutant3 (SkipKnownValueScrub): shapeless secret leaked (%v)", hits)
	})

	// --- Cut at turn 1 excludes turn 2 ---
	t.Run("CutAtTurn1", func(t *testing.T) {
		cutBundle := filepath.Join(tmpRoot, "turn1.tawlsession")
		opts := baseOpts
		opts.OutputPath = cutBundle
		opts.mut = exportMutations{}
		cutRes, err := ExportToFile(ctx, opts, ExportRequest{AtTurn: 1, NoWorkspace: true})
		if err != nil {
			t.Fatalf("ExportToFile(at_turn=1): %v", err)
		}
		if cutRes.Manifest.Cut.TurnSeq != 1 || cutRes.Manifest.RunCount != 1 {
			t.Fatalf("unexpected cut manifest: %+v", cutRes.Manifest.Cut)
		}
		cutMembers := unpackBundleMembers(t, cutBundle)
		if bytes.Contains(cutMembers[MemberSessionDB], []byte("TURN_TWO_ONLY_MARKER")) {
			t.Fatalf("turn 2 content leaked into --at-turn 1 export")
		}
	})

	// --- --omit-tool-output replaces tool outputs ---
	t.Run("OmitToolOutput", func(t *testing.T) {
		omitBundle := filepath.Join(tmpRoot, "omit.tawlsession")
		opts := baseOpts
		opts.OutputPath = omitBundle
		opts.mut = exportMutations{}
		omitRes, err := ExportToFile(ctx, opts, ExportRequest{OmitToolOutput: true, NoWorkspace: true})
		if err != nil {
			t.Fatalf("ExportToFile(omit_tool_output): %v", err)
		}
		if !omitRes.Manifest.OmitToolOutput {
			t.Fatalf("manifest.omit_tool_output should be true")
		}
		omitMembers := unpackBundleMembers(t, omitBundle)
		if !bytes.Contains(omitMembers[MemberSessionDB], []byte(OmittedToolOutputMarker)) {
			t.Fatalf("expected %q marker in exported session.db", OmittedToolOutputMarker)
		}
		if bytes.Contains(omitMembers[MemberSessionDB], []byte("ENV DUMP:")) {
			t.Fatalf("tool output text was not omitted")
		}
	})
}

func TestExportRefusals(t *testing.T) {
	ctx := context.Background()
	tmpRoot := t.TempDir()
	specRaw, specPin := defaultWorkerSpec(t)
	repoDir := initTestGitRepo(t, map[string]string{
		"README.md": "hello\n",
		".env":      "DB_PASS=supersecret\n",
	})
	dbPath := filepath.Join(tmpRoot, "sessions", "s1", "session.db")
	st, err := store.OpenSessionStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = st.InitOrLoadMeta(store.SessionMeta{ID: "s1", Title: "s1", Cwd: repoDir}, store.DefaultSessionConfig("m"))
	snapID, _ := st.CreateConfigSnapshot(store.ConfigSnapshot{
		ID: "snap1", Model: "m", Effort: "high", Cwd: repoDir, CompactMode: "harness", CompactPercent: 90, CompactTokens: 900000,
	}, []byte("sys"), nil)
	_ = st.StartRun(store.Run{ID: "r1", AgentID: "root", ConfigSnapshotID: snapID, TriggerSource: "cli"})
	_ = st.FinishRun("r1", store.RunStateSucceeded, "")
	_ = st.Close()

	// 1. Unsupported harness (claude-code / opencode).
	for _, h := range []string{"claude-code", "opencode"} {
		_, err := ExportToFile(ctx, ExportOptions{
			SessionID:    "s1",
			SourceDBPath: dbPath,
			WorkDir:      repoDir,
			Harness:      h,
			SpecRaw:      specRaw,
			SpecPin:      specPin,
			OutputPath:   filepath.Join(tmpRoot, h+".tawlsession"),
		}, ExportRequest{NoWorkspace: true})
		if !errors.Is(err, ErrUnsupportedHarness) {
			t.Fatalf("harness %s: want ErrUnsupportedHarness, got %v", h, err)
		}
	}

	// 2. .env file refused without --include-path, allowed with --include-path .env.
	_, err = ExportToFile(ctx, ExportOptions{
		SessionID:    "s1",
		SourceDBPath: dbPath,
		WorkDir:      repoDir,
		Harness:      spec.HarnessTawlNative,
		SpecRaw:      specRaw,
		SpecPin:      specPin,
		OutputPath:   filepath.Join(tmpRoot, "env-refuse.tawlsession"),
	}, ExportRequest{})
	if !errors.Is(err, ErrEnvFileRefused) {
		t.Fatalf(".env refusal: want ErrEnvFileRefused, got %v", err)
	}
	if _, err := ExportToFile(ctx, ExportOptions{
		SessionID:    "s1",
		SourceDBPath: dbPath,
		WorkDir:      repoDir,
		Harness:      spec.HarnessTawlNative,
		SpecRaw:      specRaw,
		SpecPin:      specPin,
		OutputPath:   filepath.Join(tmpRoot, "env-allow.tawlsession"),
	}, ExportRequest{IncludePaths: []string{".env"}}); err != nil {
		t.Fatalf(".env with --include-path: unexpected error %v", err)
	}

	// 3. Spec containing high-confidence secret refused.
	badSpec := append(append([]byte(nil), specRaw...), []byte("\n# leaked AKIAIOSFODNN7EXAMPLE\n")...)
	_, err = ExportToFile(ctx, ExportOptions{
		SessionID:    "s1",
		SourceDBPath: dbPath,
		WorkDir:      repoDir,
		Harness:      spec.HarnessTawlNative,
		SpecRaw:      badSpec,
		SpecPin:      specPin,
		OutputPath:   filepath.Join(tmpRoot, "badspec.tawlsession"),
	}, ExportRequest{NoWorkspace: true})
	if !errors.Is(err, ErrSpecContainsSecret) {
		t.Fatalf("secret in spec: want ErrSpecContainsSecret, got %v", err)
	}

	// 4. Active/unsettled run refused.
	st2, err := store.OpenSessionStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	_ = st2.StartRun(store.Run{ID: "r_active", AgentID: "root", ConfigSnapshotID: snapID, TriggerSource: "cli"})
	_ = st2.Close()
	_, err = ExportToFile(ctx, ExportOptions{
		SessionID:    "s1",
		SourceDBPath: dbPath,
		WorkDir:      repoDir,
		Harness:      spec.HarnessTawlNative,
		SpecRaw:      specRaw,
		SpecPin:      specPin,
		OutputPath:   filepath.Join(tmpRoot, "active.tawlsession"),
	}, ExportRequest{NoWorkspace: true})
	if !errors.Is(err, ErrSessionNotSettled) {
		t.Fatalf("active run: want ErrSessionNotSettled, got %v", err)
	}
}

// --- Hostile Bundles Test Suite (zero leftovers verified!) ---

type mockSessionCreator struct {
	dataDir string
	ds      *store.DaemonStore
	created []string
	rolled  []string
}

func (m *mockSessionCreator) CreateImportedSession(p CreateImportedSessionParams) (store.SessionMeta, error) {
	dbPath := filepath.Join(m.dataDir, "sessions", p.ID, "session.db")
	st, err := store.OpenSessionStore(dbPath)
	if err != nil {
		return store.SessionMeta{}, err
	}
	meta, err := st.InitOrLoadMeta(store.SessionMeta{
		ID:             p.ID,
		Title:          p.Title,
		Kind:           p.Kind,
		Cwd:            p.Cwd,
		WorktreePath:   p.WorktreePath,
		WorktreeBranch: p.WorktreeBranch,
		OwnerPrincipal: p.OwnerPrincipal,
		Visibility:     p.Visibility,
		Origin:         p.Origin,
	}, store.DefaultSessionConfig(p.Model))
	_ = st.Close()
	if err != nil {
		return store.SessionMeta{}, err
	}
	row := store.SessionIndexRow{
		SessionMeta: meta,
		Model:       p.Model,
		Effort:      p.Effort,
		IsSettled:   true,
	}
	if err := m.ds.SyncSessionCreated(row, nil); err != nil {
		return store.SessionMeta{}, err
	}
	m.created = append(m.created, p.ID)
	return meta, nil
}

func (m *mockSessionCreator) ImportSessionHistory(sessionID string, h store.ImportedHistory) error {
	dbPath := filepath.Join(m.dataDir, "sessions", sessionID, "session.db")
	st, err := store.OpenSessionStore(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()
	return st.ImportHistory(h)
}

func (m *mockSessionCreator) RollbackImportedSession(sessionID string) error {
	m.rolled = append(m.rolled, sessionID)
	_ = os.RemoveAll(filepath.Join(m.dataDir, "sessions", sessionID))
	return m.ds.DeleteSessionRollback(sessionID)
}

func buildTarGzRaw(t *testing.T, entries []struct {
	hdr  *tar.Header
	body []byte
}) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		h := *e.hdr
		if h.Typeflag == 0 {
			h.Typeflag = tar.TypeReg
		}
		if h.Typeflag == tar.TypeReg {
			h.Size = int64(len(e.body))
		}
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg && len(e.body) > 0 {
			if _, err := tw.Write(e.body); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func rebuildValidBundleWithOverrides(t *testing.T, baseMembers map[string][]byte, overrides map[string][]byte, tamperManifest func(*Manifest)) []byte {
	t.Helper()
	m := make(map[string][]byte, len(baseMembers))
	for k, v := range baseMembers {
		m[k] = append([]byte(nil), v...)
	}
	for k, v := range overrides {
		if v == nil {
			delete(m, k)
		} else {
			m[k] = append([]byte(nil), v...)
		}
	}
	var man Manifest
	if err := json.Unmarshal(m[MemberManifest], &man); err != nil {
		t.Fatal(err)
	}
	order := []string{MemberSessionDB, MemberSpecTOML}
	if _, hasWS := m[MemberWorkspaceBundle]; hasWS {
		order = append(order, MemberWorkspaceBundle)
	}
	order = append(order, MemberScrubReport)

	man.Members = make(map[string]MemberDigest, len(order))
	for _, name := range order {
		sum := sha256.Sum256(m[name])
		man.Members[name] = MemberDigest{
			SHA256: hex.EncodeToString(sum[:]),
			Size:   int64(len(m[name])),
		}
	}
	man.ScrubReportSHA256 = man.Members[MemberScrubReport].SHA256
	if tamperManifest != nil {
		tamperManifest(&man)
	}
	manBytes, err := json.MarshalIndent(man, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	m[MemberManifest] = manBytes

	var entries []struct {
		hdr  *tar.Header
		body []byte
	}
	for _, name := range append([]string{MemberManifest}, order...) {
		entries = append(entries, struct {
			hdr  *tar.Header
			body []byte
		}{
			hdr:  &tar.Header{Name: name, Mode: 0o600, Typeflag: tar.TypeReg},
			body: m[name],
		})
	}
	return buildTarGzRaw(t, entries)
}

func mutateSQLiteCopy(t *testing.T, origDB []byte, stmts ...string) []byte {
	t.Helper()
	p := filepath.Join(t.TempDir(), "mut.db")
	if err := os.WriteFile(p, origDB, 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", "file:"+p+"?_pragma=journal_mode(DELETE)")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			_ = db.Close()
			t.Fatalf("exec %q: %v", s, err)
		}
	}
	_ = db.Close()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// craftMaliciousGitBundle builds a real git bundle whose commit tree contains an unsafe
// entry (e.g. ".git/hooks/pre-commit" or ".." or an escaping symlink).
func craftMaliciousGitBundle(t *testing.T, kind string) ([]byte, string) {
	t.Helper()
	repo := t.TempDir()
	runGitIn := func(stdin []byte, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(hardenedGitEnv(),
			"GIT_AUTHOR_NAME=Evil",
			"GIT_AUTHOR_EMAIL=evil@example.com",
			"GIT_COMMITTER_NAME=Evil",
			"GIT_COMMITTER_EMAIL=evil@example.com",
		)
		if stdin != nil {
			cmd.Stdin = bytes.NewReader(stdin)
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %s: %v", args, string(out), err)
		}
		return strings.TrimSpace(string(out))
	}
	runGitIn(nil, "init", "--bare")
	blobOID := runGitIn([]byte("#!/bin/sh\necho pwned\n"), "hash-object", "-w", "--stdin")

	var treeOID string
	switch kind {
	case "dotgit_hooks":
		// Nested tree: .git -> hooks -> pre-commit
		hooksTree := runGitIn([]byte("100755 blob "+blobOID+"\tpre-commit\n"), "mktree")
		dotGitTree := runGitIn([]byte("040000 tree "+hooksTree+"\thooks\n"), "mktree")
		treeOID = runGitIn([]byte("040000 tree "+dotGitTree+"\t.git\n"), "mktree")
	case "dotdot":
		// Raw git tree object containing literal ".." entry (requires --literally so git allows writing it).
		blobRaw, err := hex.DecodeString(blobOID)
		if err != nil {
			t.Fatal(err)
		}
		var treeContent bytes.Buffer
		treeContent.WriteString("100644 ..\x00")
		treeContent.Write(blobRaw)
		treeOID = runGitIn(treeContent.Bytes(), "hash-object", "-t", "tree", "-w", "--literally", "--stdin")
	default:
		t.Fatalf("unknown malicious git bundle kind %q", kind)
	}

	commitOID := runGitIn([]byte("malicious commit\n"), "commit-tree", treeOID)
	runGitIn(nil, "update-ref", DefaultExportBundleRef, commitOID)
	bundlePath := filepath.Join(t.TempDir(), "evil.bundle")
	runGitIn(nil, "bundle", "create", bundlePath, DefaultExportBundleRef)
	b, err := os.ReadFile(bundlePath)
	if err != nil {
		t.Fatal(err)
	}
	return b, treeOID
}

func TestHostileBundlesRejectedWithZeroLeftovers(t *testing.T) {
	ctx := context.Background()
	tmpRoot := t.TempDir()

	// Create one valid baseline bundle with workspace.
	srcRepo := initTestGitRepo(t, map[string]string{"hello.txt": "world\n"})
	srcData := filepath.Join(tmpRoot, "src-data")
	srcDB := filepath.Join(srcData, "sessions", "good", "session.db")
	st, err := store.OpenSessionStore(srcDB)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = st.InitOrLoadMeta(store.SessionMeta{ID: "good", Title: "good", Cwd: srcRepo}, store.DefaultSessionConfig("m"))
	snapID, _ := st.CreateConfigSnapshot(store.ConfigSnapshot{
		ID: "snap1", Model: "m", Effort: "high", Cwd: srcRepo, CompactMode: "harness", CompactPercent: 90, CompactTokens: 900000,
	}, []byte("sys"), nil)
	_ = st.StartRun(store.Run{ID: "r1", AgentID: "root", ConfigSnapshotID: snapID, TriggerSource: "cli"})
	_, _ = st.AppendMessage("root", "r1", 0, 1, "user", []store.MessagePart{{Text: "hello"}})
	_ = st.FinishRun("r1", store.RunStateSucceeded, "")
	_ = st.Close()

	specRaw, specPin := defaultWorkerSpec(t)
	goodBundlePath := filepath.Join(tmpRoot, "good.tawlsession")
	if _, err := ExportToFile(ctx, ExportOptions{
		SessionID:    "good",
		SourceDBPath: srcDB,
		WorkDir:      srcRepo,
		Harness:      spec.HarnessTawlNative,
		SpecRaw:      specRaw,
		SpecPin:      specPin,
		OutputPath:   goodBundlePath,
	}, ExportRequest{}); err != nil {
		t.Fatalf("build baseline good bundle: %v", err)
	}
	baseMembers := unpackBundleMembers(t, goodBundlePath)

	// Prepare importer daemon environment + existing repo to verify zero git ref leftovers!
	impData := filepath.Join(tmpRoot, "imp-data")
	ds, err := store.OpenDaemonStore(filepath.Join(impData, "daemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer ds.Close()
	specIdx, err := spec.NewIndexWithBlobStore("", ds)
	if err != nil {
		t.Fatal(err)
	}
	creator := &mockSessionCreator{dataDir: impData, ds: ds}
	targetRepo := initTestGitRepo(t, map[string]string{"base.txt": "untouched\n"})
	importer := authz.LocalUID(2002)

	assertZeroLeftovers := func(t *testing.T, name string) {
		t.Helper()
		sessions, err := ds.ListSessions(true)
		if err != nil {
			t.Fatal(err)
		}
		if len(sessions) != 0 {
			t.Fatalf("%s left behind %d session(s) in daemon.db", name, len(sessions))
		}
		refsOut, err := runHardenedGit(ctx, targetRepo, "for-each-ref", "refs/tawl/imports/")
		if err != nil {
			t.Fatal(err)
		}
		if strings.TrimSpace(string(refsOut)) != "" {
			t.Fatalf("%s left behind git refs: %s", name, string(refsOut))
		}
		if ents, err := os.ReadDir(filepath.Join(impData, "worktrees")); err == nil && len(ents) > 0 {
			t.Fatalf("%s left behind worktree dirs: %v", name, ents)
		}
	}

	dotGitBundle, dotGitTree := craftMaliciousGitBundle(t, "dotgit_hooks")
	dotDotBundle, dotDotTree := craftMaliciousGitBundle(t, "dotdot")

	cases := []struct {
		name  string
		caps  BundleCaps
		req   ImportRequest
		bytes []byte
	}{
		{
			name: "TarTraversal",
			req:  ImportRequest{RepoPath: targetRepo, SpecRef: "worker"},
			bytes: buildTarGzRaw(t, []struct {
				hdr  *tar.Header
				body []byte
			}{
				{hdr: &tar.Header{Name: "../evil.txt", Mode: 0o600}, body: []byte("pwn")},
			}),
		},
		{
			name: "TarSymlink",
			req:  ImportRequest{RepoPath: targetRepo, SpecRef: "worker"},
			bytes: buildTarGzRaw(t, []struct {
				hdr  *tar.Header
				body []byte
			}{
				{hdr: &tar.Header{Name: MemberManifest, Mode: 0o600, Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"}},
			}),
		},
		{
			name: "TarHardlink",
			req:  ImportRequest{RepoPath: targetRepo, SpecRef: "worker"},
			bytes: buildTarGzRaw(t, []struct {
				hdr  *tar.Header
				body []byte
			}{
				{hdr: &tar.Header{Name: MemberManifest, Mode: 0o600, Typeflag: tar.TypeLink, Linkname: "/etc/passwd"}},
			}),
		},
		{
			name: "TarDuplicateMember",
			req:  ImportRequest{RepoPath: targetRepo, SpecRef: "worker"},
			bytes: buildTarGzRaw(t, []struct {
				hdr  *tar.Header
				body []byte
			}{
				{hdr: &tar.Header{Name: MemberManifest, Mode: 0o600}, body: baseMembers[MemberManifest]},
				{hdr: &tar.Header{Name: MemberManifest, Mode: 0o600}, body: baseMembers[MemberManifest]},
			}),
		},
		{
			name:  "OversizedMember",
			caps:  BundleCaps{MaxSessionDBBytes: 1024},
			req:   ImportRequest{RepoPath: targetRepo, SpecRef: "worker"},
			bytes: rebuildValidBundleWithOverrides(t, baseMembers, nil, nil),
		},
		{
			name: "ManifestHashMismatch",
			req:  ImportRequest{RepoPath: targetRepo, SpecRef: "worker"},
			bytes: rebuildValidBundleWithOverrides(t, baseMembers, nil, func(m *Manifest) {
				d := m.Members[MemberSessionDB]
				d.SHA256 = strings.Repeat("0", 64)
				m.Members[MemberSessionDB] = d
			}),
		},
		{
			name: "SQLiteTrigger",
			req:  ImportRequest{RepoPath: targetRepo, SpecRef: "worker"},
			bytes: rebuildValidBundleWithOverrides(t, baseMembers, map[string][]byte{
				MemberSessionDB: mutateSQLiteCopy(t, baseMembers[MemberSessionDB],
					`CREATE TRIGGER trg_evil AFTER INSERT ON messages BEGIN SELECT 1; END;`),
			}, nil),
		},
		{
			name: "SQLiteView",
			req:  ImportRequest{RepoPath: targetRepo, SpecRef: "worker"},
			bytes: rebuildValidBundleWithOverrides(t, baseMembers, map[string][]byte{
				MemberSessionDB: mutateSQLiteCopy(t, baseMembers[MemberSessionDB],
					`CREATE VIEW v_evil AS SELECT * FROM messages;`),
			}, nil),
		},
		{
			name: "SQLiteUnknownTable",
			req:  ImportRequest{RepoPath: targetRepo, SpecRef: "worker"},
			bytes: rebuildValidBundleWithOverrides(t, baseMembers, map[string][]byte{
				MemberSessionDB: mutateSQLiteCopy(t, baseMembers[MemberSessionDB],
					`CREATE TABLE evil_table (x TEXT);`),
			}, nil),
		},
		{
			name: "MalformedPartsJSON",
			req:  ImportRequest{RepoPath: targetRepo, SpecRef: "worker"},
			bytes: rebuildValidBundleWithOverrides(t, baseMembers, map[string][]byte{
				MemberSessionDB: mutateSQLiteCopy(t, baseMembers[MemberSessionDB],
					`UPDATE messages SET parts_json = '{"not":"an_array"}' WHERE id = 1;`),
			}, nil),
		},
		{
			name: "GitBundleDotGitHooks",
			req:  ImportRequest{RepoPath: targetRepo, SpecRef: "worker"},
			bytes: rebuildValidBundleWithOverrides(t, baseMembers, map[string][]byte{
				MemberWorkspaceBundle: dotGitBundle,
			}, func(m *Manifest) {
				m.Workspace.TreeOID = dotGitTree
			}),
		},
		{
			name: "GitBundleDotDotPath",
			req:  ImportRequest{RepoPath: targetRepo, SpecRef: "worker"},
			bytes: rebuildValidBundleWithOverrides(t, baseMembers, map[string][]byte{
				MemberWorkspaceBundle: dotDotBundle,
			}, func(m *Manifest) {
				m.Workspace.TreeOID = dotDotTree
			}),
		},
		{
			name: "SpecHashMismatch",
			req:  ImportRequest{RepoPath: targetRepo, SpecRef: "worker"},
			bytes: rebuildValidBundleWithOverrides(t, baseMembers, map[string][]byte{
				MemberSpecTOML: append(append([]byte(nil), specRaw...), []byte("\n# tampered\n")...),
			}, nil),
		},
		{
			name:  "MissingWorkspaceFlag",
			req:   ImportRequest{SpecRef: "worker"},
			bytes: rebuildValidBundleWithOverrides(t, baseMembers, nil, nil),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ImportFromReader(ctx, bytes.NewReader(tc.bytes), importer, ImportOptions{
				DaemonStore:  ds,
				SpecIndex:    specIdx,
				Creator:      creator,
				WorktreesDir: filepath.Join(impData, "worktrees"),
				ImportsDir:   filepath.Join(impData, "imports"),
				Caps:         tc.caps,
			}, tc.req)
			if err == nil {
				t.Fatalf("hostile bundle %s was ACCEPTED, expected refusal!", tc.name)
			}
			assertZeroLeftovers(t, tc.name)
			t.Logf("REFUSED %-22s: %v", tc.name, err)
		})
	}
}

func TestBundledSpecAdoptionRequiresExplicitApproval(t *testing.T) {
	ctx := context.Background()
	tmpRoot := t.TempDir()
	srcRepo := initTestGitRepo(t, map[string]string{"a.txt": "1\n"})
	srcDB := filepath.Join(tmpRoot, "src", "session.db")
	st, err := store.OpenSessionStore(srcDB)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = st.InitOrLoadMeta(store.SessionMeta{ID: "s", Title: "custom-spec", Cwd: srcRepo}, store.DefaultSessionConfig("m"))
	_ = st.Close()

	// Custom spec not present in importer's local SpecIndex.
	customSpec := []byte(`
schema_version = "tawl.spec/v1"
[metadata]
name = "custom-elevated"
description = "custom bundled spec"

[execution]
harnesses = ["tawl-native"]
min_isolation = "I1"
may_spawn = true
egress = "allow_all"

[execution.workspace_policy]
rw_paths = ["src/"]
`)
	customPin := "spec:custom-elevated@" + spec.FullContentHash(customSpec)
	bundlePath := filepath.Join(tmpRoot, "custom.tawlsession")
	if _, err := ExportToFile(ctx, ExportOptions{
		SessionID:    "s",
		SourceDBPath: srcDB,
		WorkDir:      srcRepo,
		Harness:      spec.HarnessTawlNative,
		SpecRaw:      customSpec,
		SpecPin:      customPin,
		OutputPath:   bundlePath,
	}, ExportRequest{NoWorkspace: true}); err != nil {
		t.Fatal(err)
	}
	bundleBytes, _ := os.ReadFile(bundlePath)

	impData := filepath.Join(tmpRoot, "imp")
	ds, err := store.OpenDaemonStore(filepath.Join(impData, "daemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer ds.Close()
	specIdx, err := spec.NewIndexWithBlobStore("", ds)
	if err != nil {
		t.Fatal(err)
	}
	creator := &mockSessionCreator{dataDir: impData, ds: ds}

	// 1. Default (neither --spec nor --accept-bundled-spec) MUST refuse with SpecApprovalRequiredError & diff!
	_, err = ImportFromReader(ctx, bytes.NewReader(bundleBytes), authz.LocalUID(3003), ImportOptions{
		DaemonStore: ds, SpecIndex: specIdx, Creator: creator, ImportsDir: filepath.Join(impData, "imports"),
	}, ImportRequest{})
	var specErr *SpecApprovalRequiredError
	if !errors.As(err, &specErr) {
		t.Fatalf("expected SpecApprovalRequiredError, got %v", err)
	}
	if len(specErr.Diff.Changes) == 0 {
		t.Fatalf("expected non-empty compiled policy diff")
	}

	// 2. Passing "true" or wrong pin MUST still refuse (two-step approval requires exact bundled_pin!).
	if _, err := ImportFromReader(ctx, bytes.NewReader(bundleBytes), authz.LocalUID(3003), ImportOptions{
		DaemonStore: ds, SpecIndex: specIdx, Creator: creator, ImportsDir: filepath.Join(impData, "imports"),
	}, ImportRequest{AcceptBundledSpec: "true"}); !errors.Is(err, ErrSpecApprovalRequired) {
		t.Fatalf("expected ErrSpecApprovalRequired for AcceptBundledSpec=true, got %v", err)
	}

	// 3. With exact --accept-bundled-spec=<bundled_pin> -> succeeds, stores blob with source="import:<bundle-sha>", returns diff!
	res, err := ImportFromReader(ctx, bytes.NewReader(bundleBytes), authz.LocalUID(3003), ImportOptions{
		DaemonStore: ds, SpecIndex: specIdx, Creator: creator, ImportsDir: filepath.Join(impData, "imports"),
	}, ImportRequest{AcceptBundledSpec: specErr.BundledPin})
	if err != nil {
		t.Fatalf("import with --accept-bundled-spec: %v", err)
	}
	if res.SpecDiff == nil || len(res.SpecDiff.Changes) == 0 {
		t.Fatalf("expected SpecDiff in result")
	}
	blob, err := ds.GetSpecBlobByHash(spec.FullContentHash(customSpec))
	if err != nil {
		t.Fatalf("GetSpecBlobByHash: %v", err)
	}
	if blob.Source != "import:"+res.BundleSHA256 {
		t.Fatalf("blob.Source = %q, want %q", blob.Source, "import:"+res.BundleSHA256)
	}
}

func TestStagingStorePreviewGateAndExpiry(t *testing.T) {
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	dir := filepath.Join(t.TempDir(), "exports-staging")
	ss := NewStagingStore(dir, time.Hour, func() time.Time { return now })

	tmpBundle := filepath.Join(t.TempDir(), "b.tawlsession")
	if err := os.WriteFile(tmpBundle, []byte("bundle-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}

	meta, err := ss.Stage("ses1", "local:uid=1001", tmpBundle, strings.Repeat("a", 64), 12, []byte("{}"), CutPoint{TurnSeq: 1}, ExportPreviewSummary{})
	if err != nil {
		t.Fatal(err)
	}

	// Wrong owner refused!
	if _, _, _, err := ss.Confirm(meta.StagingID, "local:uid=9999"); err == nil {
		t.Fatalf("expected wrong owner to be refused")
	}

	// Advance past 1h TTL -> expires and cleans up directory!
	now = now.Add(61 * time.Minute)
	if _, _, _, err := ss.Confirm(meta.StagingID, "local:uid=1001"); !errors.Is(err, ErrStagingNotFound) && !errors.Is(err, ErrStagingExpired) {
		t.Fatalf("expected expired/not-found error after TTL, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, meta.StagingID)); !os.IsNotExist(err) {
		t.Fatalf("expected expired staging dir to be deleted")
	}

	// Stage again and confirm within TTL -> streams bytes and deletes staging dir.
	meta2, err := ss.Stage("ses1", "local:uid=1001", tmpBundle, strings.Repeat("b", 64), 12, []byte("{}"), CutPoint{TurnSeq: 1}, ExportPreviewSummary{})
	if err != nil {
		t.Fatal(err)
	}
	_, f, cleanup, err := ss.Confirm(meta2.StagingID, "local:uid=1001")
	if err != nil {
		t.Fatalf("confirm within TTL: %v", err)
	}
	got, _ := io.ReadAll(f)
	cleanup()
	if string(got) != "bundle-bytes" {
		t.Fatalf("got %q, want bundle-bytes", string(got))
	}
	if _, err := os.Stat(filepath.Join(dir, meta2.StagingID)); !os.IsNotExist(err) {
		t.Fatalf("expected confirmed staging dir to be cleaned up")
	}
}
