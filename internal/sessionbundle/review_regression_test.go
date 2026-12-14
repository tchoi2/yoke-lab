package sessionbundle

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/tawl/internal/authz"
	"github.com/tchoi2/tawl/internal/prompt"
	"github.com/tchoi2/tawl/internal/spec"
	"github.com/tchoi2/tawl/internal/store"
	"github.com/tchoi2/tawl/internal/workspace"
)

func pocBaseline(t *testing.T, repoFiles map[string]string) (map[string][]byte, string) {
	t.Helper()
	ctx := context.Background()
	tmpRoot := t.TempDir()
	srcRepo := initTestGitRepo(t, repoFiles)
	srcDB := filepath.Join(tmpRoot, "src", "sessions", "good", "session.db")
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
	_, _ = st.AppendTrajectoryEvent(store.TrajectoryEvent{
		Layer: store.LayerLifecycle, Type: "turn.settled", AgentID: "root", SessionID: "good", TurnSeq: 1,
		Trusted: true, PayloadJSON: `{"ok":true}`,
	})
	_ = st.Close()
	specRaw, specPin := defaultWorkerSpec(t)
	out := filepath.Join(tmpRoot, "good.tawlsession")
	if _, err := ExportToFile(ctx, ExportOptions{
		SessionID: "good", SourceDBPath: srcDB, WorkDir: srcRepo, Harness: spec.HarnessTawlNative,
		SpecRaw: specRaw, SpecPin: specPin, OutputPath: out,
	}, ExportRequest{}); err != nil {
		t.Fatalf("baseline export: %v", err)
	}
	return unpackBundleMembers(t, out), srcRepo
}

type pocImporter struct {
	ds      *store.DaemonStore
	idx     *spec.Index
	creator *mockSessionCreator
	data    string
}

func newPocImporter(t *testing.T) *pocImporter {
	t.Helper()
	data := filepath.Join(t.TempDir(), "imp")
	ds, err := store.OpenDaemonStore(filepath.Join(data, "daemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ds.Close() })
	idx, err := spec.NewIndexWithBlobStore("", ds)
	if err != nil {
		t.Fatal(err)
	}
	return &pocImporter{ds: ds, idx: idx, creator: &mockSessionCreator{dataDir: data, ds: ds}, data: data}
}

func (p *pocImporter) run(t *testing.T, b []byte, req ImportRequest) (ImportResult, error) {
	t.Helper()
	return ImportFromReader(context.Background(), bytes.NewReader(b), authz.LocalUID(2002), ImportOptions{
		DaemonStore: p.ds, SpecIndex: p.idx, Creator: p.creator,
		WorktreesDir: filepath.Join(p.data, "worktrees"), ImportsDir: filepath.Join(p.data, "imports"),
	}, req)
}

// Regression for PoC 1 (B1): hostile session_config.memory_file / compact_prompt_path
// and oversized max_* values are reset to importer defaults / clamped, and prompt assembly
// NEVER reads host files outside the workspace.
func TestRegressionB1_HostileMemoryFileAndCompactPathDefeated(t *testing.T) {
	base, _ := pocBaseline(t, map[string]string{"hello.txt": "world\n"})
	victimDir := t.TempDir()
	victim := filepath.Join(victimDir, "id_ed25519")
	const canary = "-----VICTIM-PRIVATE-KEY-CANARY-----"
	if err := os.WriteFile(victim, []byte(canary+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	evilDB := mutateSQLiteCopy(t, base[MemberSessionDB],
		fmt.Sprintf(`UPDATE session_config SET memory_file = '%s', compact_prompt_path = '%s', max_tool_rounds = 999999, max_depth = 99, max_agents = 999`, victim, victim))
	b := rebuildValidBundleWithOverrides(t, base, map[string][]byte{MemberSessionDB: evilDB}, nil)
	imp := newPocImporter(t)
	res, err := imp.run(t, b, ImportRequest{NewRepoDir: filepath.Join(t.TempDir(), "newrepo"), SpecRef: "worker"})
	if err != nil {
		t.Fatalf("import unexpectedly failed: %v", err)
	}
	st, err := store.OpenSessionStore(filepath.Join(imp.data, "sessions", res.SessionID, "session.db"))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := st.GetSessionConfig()
	_ = st.Close()
	if err != nil {
		t.Fatal(err)
	}
	def := store.DefaultSessionConfig("")
	if cfg.MemoryFile != def.MemoryFile {
		t.Fatalf("memory_file = %q, want importer default %q", cfg.MemoryFile, def.MemoryFile)
	}
	if cfg.CompactPromptPath != def.CompactPromptPath {
		t.Fatalf("compact_prompt_path = %q, want importer default %q", cfg.CompactPromptPath, def.CompactPromptPath)
	}
	if cfg.MaxToolRounds > def.MaxToolRounds || cfg.MaxDepth > def.MaxDepth || cfg.MaxAgents > def.MaxAgents {
		t.Fatalf("max_* fields were not clamped: rounds=%d depth=%d agents=%d", cfg.MaxToolRounds, cfg.MaxDepth, cfg.MaxAgents)
	}
	asm := prompt.Assemble(res.WorkspacePath, store.KindStandard, cfg.MemoryFile)
	full := asm.SystemPrompt + "\n" + asm.MemoryContent
	if strings.Contains(full, canary) {
		t.Fatalf("B1 REGRESSION: system prompt leaked victim file content!")
	}
}

// Regression for PoC 2 (S1): generated-column amplification in session.db is rejected
// strictly at schema DDL validation before any row is materialized, keeping heap bounded,
// AND total history byte budget rejects cumulative bloat on valid schemas.
func TestRegressionS1_GeneratedColumnAmplificationDefeated(t *testing.T) {
	base, _ := pocBaseline(t, map[string]string{"hello.txt": "world\n"})
	const rows = 48
	evilDB := mutateSQLiteCopy(t, base[MemberSessionDB],
		`DROP TABLE messages`,
		`CREATE TABLE messages (id INTEGER PRIMARY KEY AUTOINCREMENT, agent_id TEXT NOT NULL, run_id TEXT NOT NULL DEFAULT '', step_index INTEGER NOT NULL DEFAULT 0, turn_group_id INTEGER NOT NULL, role TEXT NOT NULL, parts_json TEXT GENERATED ALWAYS AS ('[{"text":"' || printf('%.*c', 15000000, 'A') || '"}]') VIRTUAL, compacted_by_id INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL)`,
		fmt.Sprintf(`WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x < %d) INSERT INTO messages(agent_id, run_id, turn_group_id, role, created_at) SELECT 'root','r1',1,'user','2026-01-01' FROM c`, rows),
	)
	dbPath := filepath.Join(t.TempDir(), "session.db")
	if err := os.WriteFile(dbPath, evilDB, 0o600); err != nil {
		t.Fatal(err)
	}
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	parsed, err := readAndValidateBundleSessionDB(dbPath, DefaultCaps())
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	if !errors.Is(err, ErrHostileBundle) {
		t.Fatalf("S1 REGRESSION: expected ErrHostileBundle for generated-column table, got err=%v msgs=%d", err, len(parsed.history.Messages))
	}
	if len(parsed.history.Messages) != 0 {
		t.Fatalf("S1 REGRESSION: expected 0 messages parsed, got %d", len(parsed.history.Messages))
	}
	if after.HeapInuse > before.HeapInuse+64*1024*1024 {
		t.Fatalf("S1 REGRESSION: heap grew unexpectedly from %d MiB to %d MiB", before.HeapInuse>>20, after.HeapInuse>>20)
	}

	// Also verify cumulative history byte budget on a valid canonical schema!
	goodPath := filepath.Join(t.TempDir(), "good.db")
	if err := os.WriteFile(goodPath, base[MemberSessionDB], 0o600); err != nil {
		t.Fatal(err)
	}
	tinyCaps := DefaultCaps()
	tinyCaps.MaxTotalHistoryBytes = 8
	if _, err := readAndValidateBundleSessionDB(goodPath, tinyCaps); !errors.Is(err, ErrBundleCapExceeded) {
		t.Fatalf("expected ErrBundleCapExceeded for cumulative history byte budget, got %v", err)
	}
}

// Regression for PoC 3 (S2): rejected hostile git bundle leaves ZERO objects or refs
// in the importer's --repo because unbundling & validation happen in a private quarantine repo.
func TestRegressionS2_RejectedGitBundleLeavesZeroObjectsInTargetRepo(t *testing.T) {
	base, _ := pocBaseline(t, map[string]string{"hello.txt": "world\n"})
	evil, evilTree := craftMaliciousGitBundle(t, "dotgit_hooks")
	b := rebuildValidBundleWithOverrides(t, base, map[string][]byte{MemberWorkspaceBundle: evil}, func(m *Manifest) { m.Workspace.TreeOID = evilTree })
	target := initTestGitRepo(t, map[string]string{"base.txt": "x\n"})

	beforeCount, err := exec.Command("git", "-C", target, "rev-list", "--all", "--objects").CombinedOutput()
	if err != nil {
		t.Fatal(err)
	}
	beforeObjCount, _ := exec.Command("git", "-C", target, "count-objects", "-v").CombinedOutput()

	imp := newPocImporter(t)
	_, err = imp.run(t, b, ImportRequest{RepoPath: target, SpecRef: "worker"})
	if !errors.Is(err, ErrHostileBundle) {
		t.Fatalf("expected ErrHostileBundle for dotgit_hooks bundle, got %v", err)
	}
	if out, cerr := exec.Command("git", "-C", target, "cat-file", "-t", evilTree).CombinedOutput(); cerr == nil {
		t.Fatalf("S2 REGRESSION: evil tree %s is still present in importer --repo after refusal: %s", evilTree, strings.TrimSpace(string(out)))
	}
	afterCount, _ := exec.Command("git", "-C", target, "rev-list", "--all", "--objects").CombinedOutput()
	afterObjCount, _ := exec.Command("git", "-C", target, "count-objects", "-v").CombinedOutput()
	if string(beforeCount) != string(afterCount) || string(beforeObjCount) != string(afterObjCount) {
		t.Fatalf("S2 REGRESSION: importer --repo object store changed after refusal!\nbefore:\n%s\nafter:\n%s", beforeObjCount, afterObjCount)
	}
}

// Regression for PoC 4 (B2): workspace.bundle excludes .gitignore'd files by default,
// scans EVERY exported tree blob for known secrets and high-confidence patterns,
// refuses export on any hit (reporting paths & categories), and supports previewed --include-ignored.
func TestRegressionB2_WorkspaceSecretScanAndGitIgnoreExcluded(t *testing.T) {
	ctx := context.Background()
	shapeless := "zq93-SHAPELESS-kd77"
	aws := "AKIAQWERTYUIOPASDFGH"
	repo := initTestGitRepo(t, map[string]string{"app.cfg": "token=" + shapeless + "\n", "README": "hi\n"})
	if err := os.WriteFile(filepath.Join(repo, "notes.txt"), []byte("aws "+aws+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".gitignore"), []byte("ignored.json\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "ignored.json"), []byte(`{"k":"`+shapeless+`"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	srcDB := filepath.Join(tmp, "s", "session.db")
	st, err := store.OpenSessionStore(srcDB)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = st.InitOrLoadMeta(store.SessionMeta{ID: "w", Title: "w", Cwd: repo}, store.DefaultSessionConfig("m"))
	_ = st.Close()
	specRaw, specPin := defaultWorkerSpec(t)
	out := filepath.Join(tmp, "w.tawlsession")

	// 1. Export MUST REFUSE because tracked app.cfg has known secret and untracked notes.txt has AKIA key!
	//    ignored.json is excluded by default, so hits must list app.cfg and notes.txt, NOT ignored.json.
	_, err = ExportToFile(ctx, ExportOptions{
		SessionID: "w", SourceDBPath: srcDB, WorkDir: repo, Harness: spec.HarnessTawlNative,
		SpecRaw: specRaw, SpecPin: specPin, OutputPath: out,
		KnownSecrets: []KnownSecret{{Category: "env_file", Value: shapeless}},
	}, ExportRequest{})
	var wsErr *WorkspaceSecretError
	if !errors.As(err, &wsErr) {
		t.Fatalf("B2 REGRESSION: expected WorkspaceSecretError, got %v", err)
	}
	hitPaths := make(map[string]bool)
	for _, h := range wsErr.Hits {
		hitPaths[h.Path] = true
	}
	if !hitPaths["app.cfg"] || !hitPaths["notes.txt"] {
		t.Fatalf("expected hits for app.cfg and notes.txt, got %+v", wsErr.Hits)
	}
	if hitPaths["ignored.json"] {
		t.Fatalf("ignored.json should have been excluded by default, got hits %+v", wsErr.Hits)
	}

	// 2. Clean app.cfg and notes.txt, leaving secret ONLY inside .gitignored ignored.json.
	//    Default export MUST SUCCEED and EXCLUDE ignored.json cleanly!
	if err := os.WriteFile(filepath.Join(repo, "app.cfg"), []byte("mode=safe\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "notes.txt"), []byte("clean note\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := ExportToFile(ctx, ExportOptions{
		SessionID: "w", SourceDBPath: srcDB, WorkDir: repo, Harness: spec.HarnessTawlNative,
		SpecRaw: specRaw, SpecPin: specPin, OutputPath: out,
		KnownSecrets: []KnownSecret{{Category: "env_file", Value: shapeless}},
	}, ExportRequest{})
	if err != nil {
		t.Fatalf("expected clean export with .gitignored secret excluded, got %v", err)
	}
	if res.PreviewSummary.WorkspaceIgnoredExcluded != 1 || res.PreviewSummary.WorkspaceIncludeIgnored {
		t.Fatalf("unexpected ignored preview summary: %+v", res.PreviewSummary)
	}
	for _, f := range res.PreviewSummary.WorkspaceFiles {
		if f == "ignored.json" {
			t.Fatalf("B2 REGRESSION: .gitignored file ignored.json leaked into workspace.bundle")
		}
	}

	// 3. Explicit --include-ignored while ignored.json holds the secret MUST REFUSE and report ignored.json!
	out2 := filepath.Join(tmp, "w2.tawlsession")
	_, err = ExportToFile(ctx, ExportOptions{
		SessionID: "w", SourceDBPath: srcDB, WorkDir: repo, Harness: spec.HarnessTawlNative,
		SpecRaw: specRaw, SpecPin: specPin, OutputPath: out2,
		KnownSecrets: []KnownSecret{{Category: "env_file", Value: shapeless}},
	}, ExportRequest{IncludeIgnored: true})
	var wsErr2 *WorkspaceSecretError
	if !errors.As(err, &wsErr2) {
		t.Fatalf("B2 REGRESSION: expected WorkspaceSecretError with --include-ignored, got %v", err)
	}
	foundIgnored := false
	for _, h := range wsErr2.Hits {
		if h.Path == "ignored.json" {
			foundIgnored = true
		}
	}
	if !foundIgnored {
		t.Fatalf("expected ignored.json in hits with --include-ignored, got %+v", wsErr2.Hits)
	}

	// 4. Clean ignored.json + --include-ignored -> succeeds and surfaces WorkspaceIncludeIgnored in preview!
	if err := os.WriteFile(filepath.Join(repo, "ignored.json"), []byte(`{"ok":true}`), 0o644); err != nil {
		t.Fatal(err)
	}
	res3, err := ExportToFile(ctx, ExportOptions{
		SessionID: "w", SourceDBPath: srcDB, WorkDir: repo, Harness: spec.HarnessTawlNative,
		SpecRaw: specRaw, SpecPin: specPin, OutputPath: out2,
		KnownSecrets: []KnownSecret{{Category: "env_file", Value: shapeless}},
	}, ExportRequest{IncludeIgnored: true})
	if err != nil {
		t.Fatalf("expected clean --include-ignored export to succeed: %v", err)
	}
	if !res3.PreviewSummary.WorkspaceIncludeIgnored {
		t.Fatalf("expected WorkspaceIncludeIgnored=true in preview summary")
	}
}

// Regression for PoC 5 (S5): pre-planted `<out>.tmp` with mode 0666 and open attacker fd
// is NEVER reused; final bundle has mode 0600 and attacker fd reads 0 bytes.
func TestRegressionS5_PrePlantedExportTmpIgnoredAndMode0600(t *testing.T) {
	ctx := context.Background()
	repo := initTestGitRepo(t, map[string]string{"a": "b\n"})
	tmp := t.TempDir()
	srcDB := filepath.Join(tmp, "s", "session.db")
	st, err := store.OpenSessionStore(srcDB)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = st.InitOrLoadMeta(store.SessionMeta{ID: "w", Title: "w", Cwd: repo}, store.DefaultSessionConfig("m"))
	_ = st.Close()
	specRaw, specPin := defaultWorkerSpec(t)
	out := filepath.Join(tmp, "tawl-export-stage-123.tawlsession")
	planted := out + ".tmp"
	if err := os.WriteFile(planted, nil, 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(planted, 0o666); err != nil {
		t.Fatal(err)
	}
	attackerHandle, err := os.Open(planted)
	if err != nil {
		t.Fatal(err)
	}
	defer attackerHandle.Close()

	if _, err := ExportToFile(ctx, ExportOptions{
		SessionID: "w", SourceDBPath: srcDB, WorkDir: repo, Harness: spec.HarnessTawlNative,
		SpecRaw: specRaw, SpecPin: specPin, OutputPath: out,
	}, ExportRequest{NoWorkspace: true}); err != nil {
		t.Fatalf("ExportToFile: %v", err)
	}
	fi, err := os.Stat(out)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("S5 REGRESSION: final bundle mode = %o, want 0600", fi.Mode().Perm())
	}
	n, err := attackerHandle.Seek(0, 2)
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("S5 REGRESSION: attacker pre-opened fd read %d bytes (want 0)", n)
	}
}

// Regression for S3: DiffCompiledPolicies covers instructions, skills, context_policy,
// lifecycle, max_fanout, and blocked_routing, and two-step approval requires exact bundled_pin.
func TestRegressionS3_TwoStepAcceptBundledSpecAndFullDiff(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	repo := initTestGitRepo(t, map[string]string{"a.txt": "ok\n"})
	srcDB := filepath.Join(tmp, "s", "session.db")
	st, _ := store.OpenSessionStore(srcDB)
	_, _ = st.InitOrLoadMeta(store.SessionMeta{ID: "s3", Title: "s3", Cwd: repo}, store.DefaultSessionConfig("m"))
	_ = st.Close()

	customSpec := []byte(`api_version = "fabric.tawl/v1"
kind = "AgentSpec"

[metadata]
name = "custom-s3-review"

[execution]
harnesses = ["tawl-native"]
min_isolation = "I2"
may_spawn = true
max_depth = 2

[execution.max_fanout]
active = 5
total = 20

[execution.lifecycle]
idle_warm_grace = "15m"
sleep_to_hibernate = "45m"
wake_mode = "rollover:summary"

[execution.blocked_routing]
input = "parent"
approval = "human"
auth = "human"

[execution.context_policy]
compact_at = "80%"
keep_tail = "6t"
memory_flush = true
report_cap_bytes = 4096
output_cap_shell_bytes = 32768
cache_ttl = "10m"

[payload]
instructions = "Always verify every invariant before replying."
skills = ["security-audit", "diff-check"]
permission_mode = "default"
`)
	customPin := fmt.Sprintf("spec:custom-s3-review@%s", spec.FullContentHash(customSpec))
	out := filepath.Join(tmp, "s3.tawlsession")
	if _, err := ExportToFile(ctx, ExportOptions{
		SessionID: "s3", SourceDBPath: srcDB, WorkDir: repo, Harness: spec.HarnessTawlNative,
		SpecRaw: customSpec, SpecPin: customPin, OutputPath: out,
	}, ExportRequest{NoWorkspace: true}); err != nil {
		t.Fatal(err)
	}
	bundleBytes, _ := os.ReadFile(out)
	imp := newPocImporter(t)

	_, err := imp.run(t, bundleBytes, ImportRequest{})
	var specErr *SpecApprovalRequiredError
	if !errors.As(err, &specErr) {
		t.Fatalf("expected SpecApprovalRequiredError, got %v", err)
	}
	fields := make(map[string]bool)
	for _, c := range specErr.Diff.Changes {
		fields[c.Field] = true
	}
	for _, want := range []string{
		"payload.instructions",
		"payload.skills",
		"execution.context_policy.compact_at",
		"execution.lifecycle.idle_warm_grace",
		"execution.max_fanout.active",
		"execution.blocked_routing.input",
	} {
		if !fields[want] {
			t.Fatalf("S3 REGRESSION: expected field %q in DiffCompiledPolicies, got %+v", want, specErr.Diff.Changes)
		}
	}

	// Wrong pin or "true" MUST still fail!
	for _, bad := range []string{"true", "spec:custom-s3-review@000000000000"} {
		if _, err := imp.run(t, bundleBytes, ImportRequest{AcceptBundledSpec: bad}); !errors.Is(err, ErrSpecApprovalRequired) {
			t.Fatalf("S3 REGRESSION: AcceptBundledSpec=%q should fail with ErrSpecApprovalRequired, got %v", bad, err)
		}
	}
	// Exact bundled_pin MUST succeed!
	if _, err := imp.run(t, bundleBytes, ImportRequest{AcceptBundledSpec: specErr.BundledPin}); err != nil {
		t.Fatalf("import with exact bundled_pin failed: %v", err)
	}
}

// Regression for S4: ALL imported trajectory/lifecycle events MUST have trusted = 0!
func TestRegressionS4_ImportedEventsAlwaysUntrusted(t *testing.T) {
	base, _ := pocBaseline(t, map[string]string{"hello.txt": "world\n"})
	b := rebuildValidBundleWithOverrides(t, base, nil, nil)
	imp := newPocImporter(t)
	res, err := imp.run(t, b, ImportRequest{NewRepoDir: filepath.Join(t.TempDir(), "nr"), SpecRef: "worker"})
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	st, err := store.OpenSessionStore(filepath.Join(imp.data, "sessions", res.SessionID, "session.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	events, err := st.ListTrajectoryEvents("", 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) == 0 {
		t.Fatalf("expected imported trajectory events")
	}
	for _, ev := range events {
		if ev.Trusted {
			t.Fatalf("S4 REGRESSION: imported event %q (layer=%s) has trusted=true, want false", ev.EventID, ev.Layer)
		}
	}
}

// Regression for S6: --at-turn N exports the exact tree recorded at turn N's checkpoint,
// and REFUSES when no verified checkpoint exists for turn N.
func TestRegressionS6_AtTurnExportsCheckpointTreeOrRefuses(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	repo := initTestGitRepo(t, map[string]string{"code.txt": "turn1-state\n"})

	// Build a 2-turn session.db.
	srcDB := filepath.Join(tmp, "src", "session.db")
	st, err := store.OpenSessionStore(srcDB)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = st.InitOrLoadMeta(store.SessionMeta{ID: "s6", Title: "s6", Cwd: repo}, store.DefaultSessionConfig("m"))
	snapID, _ := st.CreateConfigSnapshot(store.ConfigSnapshot{
		ID: "cs1", Model: "m", Effort: "high", Cwd: repo, CompactMode: "harness", CompactPercent: 90, CompactTokens: 900000,
	}, []byte("sys"), nil)
	_ = st.StartRun(store.Run{ID: "r1", AgentID: "root", ConfigSnapshotID: snapID, TriggerSource: "cli"})
	_, _ = st.AppendMessage("root", "r1", 0, 1, "user", []store.MessagePart{{Text: "turn 1"}})
	_ = st.FinishRun("r1", store.RunStateSucceeded, "")
	_ = st.StartRun(store.Run{ID: "r2", AgentID: "root", ConfigSnapshotID: snapID, TriggerSource: "cli"})
	_, _ = st.AppendMessage("root", "r2", 0, 2, "user", []store.MessagePart{{Text: "turn 2"}})
	_ = st.FinishRun("r2", store.RunStateSucceeded, "")
	_ = st.Close()

	// Capture real turn-1 snapshot in GitWorktreeStore BEFORE mutating worktree for turn 2!
	fence := workspace.LeaseFence{SessionKey: "s6", HolderID: "test", FenceToken: 1}
	wsStore := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		RootDir:         filepath.Join(tmp, "ws-wt"),
		PrivateStoreDir: filepath.Join(tmp, "ws-obj"),
		FenceValidator: workspace.FenceValidatorFunc(func(_ context.Context, f workspace.LeaseFence) error {
			if f != fence {
				return workspace.ErrStaleFence
			}
			return nil
		}),
	})
	defer wsStore.Close(ctx)
	mh, err := wsStore.Materialize(ctx, workspace.MaterializeReq{
		RepoPath: repo, WorktreePath: repo, AttachExisting: true,
		Policy: workspace.PathPolicy{RWPaths: []string{"."}}, Fence: fence,
	})
	if err != nil {
		t.Fatal(err)
	}
	turn1Snap, err := wsStore.Snapshot(ctx, workspace.SnapshotReq{WorkspaceID: mh.WorkspaceID, Fence: fence})
	if err != nil {
		t.Fatal(err)
	}

	// Mutate worktree to turn-2 state!
	if err := os.WriteFile(filepath.Join(repo, "code.txt"), []byte("turn2-state\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "only_turn2.txt"), []byte("later\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	specRaw, specPin := defaultWorkerSpec(t)

	// 1. Without a checkpoint resolver, --at-turn 1 with workspace MUST REFUSE with ErrNoTurnCheckpoint!
	if _, err := ExportToFile(ctx, ExportOptions{
		SessionID: "s6", SourceDBPath: srcDB, WorkDir: repo, Harness: spec.HarnessTawlNative,
		SpecRaw: specRaw, SpecPin: specPin, OutputPath: filepath.Join(tmp, "refused.tawlsession"),
	}, ExportRequest{AtTurn: 1}); !errors.Is(err, ErrNoTurnCheckpoint) {
		t.Fatalf("S6 REGRESSION: expected ErrNoTurnCheckpoint when no resolver provided, got %v", err)
	}

	// 2. With verified turn-1 checkpoint, --at-turn 1 exports the EXACT turn-1 tree!
	gitDir, treeOID, objFmt, commitOID, err := wsStore.InspectVerifiedSnapshot(ctx, mh.WorkspaceID, turn1Snap.SnapshotID)
	if err != nil {
		t.Fatal(err)
	}
	out1 := filepath.Join(tmp, "turn1.tawlsession")
	res1, err := ExportToFile(ctx, ExportOptions{
		SessionID: "s6", SourceDBPath: srcDB, WorkDir: repo, Harness: spec.HarnessTawlNative,
		SpecRaw: specRaw, SpecPin: specPin, OutputPath: out1,
		ResolveTurnWorkspace: func(_ context.Context, turnSeq int) (*WorkspaceCheckpoint, error) {
			if turnSeq != 1 {
				return nil, ErrNoTurnCheckpoint
			}
			return &WorkspaceCheckpoint{
				TurnNumber: 1, SnapshotID: turn1Snap.SnapshotID, WorkspaceID: mh.WorkspaceID,
				PrivateGitDir: gitDir, TreeOID: treeOID, ObjectFormat: objFmt, BaseCommit: commitOID,
			}, nil
		},
	}, ExportRequest{AtTurn: 1})
	if err != nil {
		t.Fatalf("ExportToFile --at-turn 1 with checkpoint: %v", err)
	}
	if res1.Manifest.Workspace == nil || res1.Manifest.Workspace.TreeOID != turn1Snap.TreeOID {
		t.Fatalf("S6 REGRESSION: exported tree %+v does not match turn-1 checkpoint %s", res1.Manifest.Workspace, turn1Snap.TreeOID)
	}
	// Import into fresh repo and verify file contents match turn 1, NOT turn 2!
	b1, _ := os.ReadFile(out1)
	imp := newPocImporter(t)
	newRepo := filepath.Join(tmp, "imp-turn1")
	if _, err := imp.run(t, b1, ImportRequest{NewRepoDir: newRepo, SpecRef: "worker"}); err != nil {
		t.Fatalf("import turn-1 bundle: %v", err)
	}
	gotCode, err := os.ReadFile(filepath.Join(newRepo, "code.txt"))
	if err != nil || string(gotCode) != "turn1-state\n" {
		t.Fatalf("S6 REGRESSION: code.txt = %q (err=%v), want turn1-state", string(gotCode), err)
	}
	if _, err := os.Stat(filepath.Join(newRepo, "only_turn2.txt")); !os.IsNotExist(err) {
		t.Fatalf("S6 REGRESSION: only_turn2.txt should NOT exist in turn-1 export")
	}
}

type failingSessionCreator struct {
	err error
}

func (f *failingSessionCreator) CreateImportedSession(CreateImportedSessionParams) (store.SessionMeta, error) {
	return store.SessionMeta{}, f.err
}
func (f *failingSessionCreator) ImportSessionHistory(string, store.ImportedHistory) error {
	return nil
}
func (f *failingSessionCreator) RollbackImportedSession(string) error {
	return nil
}

// Regressions for Nits 1, 2, 3:
// - Nit 1: persisted bundled spec blob is rolled back when a later import step fails.
// - Nit 2: periodic staging sweeper deletes expired entries in the background.
// - Nit 3: disallowed message role, agent status, and agent role are rejected on import.
func TestRegressionNits_BlobRollbackPeriodicSweepAndRoleStatusAllowlist(t *testing.T) {
	ctx := context.Background()

	// Nit 1: Rollback newly persisted bundled spec blob on downstream CreateImportedSession failure.
	t.Run("Nit1_SpecBlobRollback", func(t *testing.T) {
		tmp := t.TempDir()
		repo := initTestGitRepo(t, map[string]string{"a.txt": "ok\n"})
		srcDB := filepath.Join(tmp, "s", "session.db")
		st, _ := store.OpenSessionStore(srcDB)
		_, _ = st.InitOrLoadMeta(store.SessionMeta{ID: "n1", Title: "n1", Cwd: repo}, store.DefaultSessionConfig("m"))
		_ = st.Close()

		customSpec := []byte("api_version = \"fabric.tawl/v1\"\nkind = \"AgentSpec\"\n[metadata]\nname = \"rollback-spec\"\n[execution]\nharnesses = [\"tawl-native\"]\nmin_isolation = \"I2\"\n")
		customHash := spec.FullContentHash(customSpec)
		customPin := fmt.Sprintf("spec:rollback-spec@%s", customHash)
		out := filepath.Join(tmp, "n1.tawlsession")
		if _, err := ExportToFile(ctx, ExportOptions{
			SessionID: "n1", SourceDBPath: srcDB, WorkDir: repo, Harness: spec.HarnessTawlNative,
			SpecRaw: customSpec, SpecPin: customPin, OutputPath: out,
		}, ExportRequest{NoWorkspace: true}); err != nil {
			t.Fatal(err)
		}
		bundleBytes, _ := os.ReadFile(out)
		imp := newPocImporter(t)
		_, err := ImportFromReader(ctx, bytes.NewReader(bundleBytes), authz.LocalUID(2002), ImportOptions{
			DaemonStore: imp.ds, SpecIndex: imp.idx,
			Creator:    &failingSessionCreator{err: errors.New("boom")},
			ImportsDir: filepath.Join(imp.data, "imports"),
		}, ImportRequest{AcceptBundledSpec: customPin})
		if err == nil {
			t.Fatalf("expected import failure from failingSessionCreator")
		}
		if _, gerr := imp.ds.GetSpecBlobByHash(customHash); !errors.Is(gerr, store.ErrNotFound) {
			t.Fatalf("Nit 1 REGRESSION: bundled spec blob was NOT rolled back on failure (err=%v)", gerr)
		}
	})

	// Nit 2: Background periodic sweeper removes expired staged exports without needing Stage/Confirm.
	t.Run("Nit2_PeriodicStagingSweeper", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "exports-staging")
		baseNow := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
		curNow := baseNow
		ss := NewStagingStore(dir, time.Hour, func() time.Time { return curNow })
		tmpFile := filepath.Join(t.TempDir(), "b.tawlsession")
		_ = os.WriteFile(tmpFile, []byte("x"), 0o600)
		meta, err := ss.Stage("s1", "local:uid=1001", tmpFile, strings.Repeat("a", 64), 1, []byte("{}"), CutPoint{TurnSeq: 1}, ExportPreviewSummary{})
		if err != nil {
			t.Fatal(err)
		}
		entryDir := filepath.Join(dir, meta.StagingID)
		if _, err := os.Stat(entryDir); err != nil {
			t.Fatalf("expected staged dir to exist: %v", err)
		}
		// Advance clock past TTL and start periodic sweeper.
		ss.SetClock(func() time.Time { return baseNow.Add(2 * time.Hour) })
		ss.StartSweeper(ctx, 10*time.Millisecond)
		defer ss.Stop()

		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(entryDir); os.IsNotExist(err) {
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
		t.Fatalf("Nit 2 REGRESSION: periodic sweeper did not delete expired staging dir %s", entryDir)
	})

	// Nit 3: Disallowed messages.role, agents.status, and agents.role are rejected on import.
	t.Run("Nit3_AllowlistRoleAndStatus", func(t *testing.T) {
		base, _ := pocBaseline(t, map[string]string{"hello.txt": "world\n"})
		cases := []struct {
			name string
			sql  string
		}{
			{"disallowed_message_role", `UPDATE messages SET role = 'system_override'`},
			{"disallowed_agent_status", `UPDATE agents SET status = 'running'`},
			{"disallowed_agent_role", "UPDATE agents SET role = '../evil\nrole'"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				evilDB := mutateSQLiteCopy(t, base[MemberSessionDB], tc.sql)
				b := rebuildValidBundleWithOverrides(t, base, map[string][]byte{MemberSessionDB: evilDB}, nil)
				imp := newPocImporter(t)
				if _, err := imp.run(t, b, ImportRequest{NewRepoDir: filepath.Join(t.TempDir(), "nr"), SpecRef: "worker"}); !errors.Is(err, ErrHostileBundle) {
					t.Fatalf("Nit 3 REGRESSION (%s): expected ErrHostileBundle, got %v", tc.name, err)
				}
			})
		}
	})
}

// --- Round 2 Opus delta review regressions (SF1, SF2, SF3, N2) ---

func r2Export(t *testing.T, workDir string, req ExportRequest) (ExportResult, error) {
	t.Helper()
	tmp := t.TempDir()
	srcDB := filepath.Join(tmp, "s", "session.db")
	st, err := store.OpenSessionStore(srcDB)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = st.InitOrLoadMeta(store.SessionMeta{ID: "w", Title: "w", Cwd: workDir}, store.DefaultSessionConfig("m"))
	_ = st.Close()
	specRaw, specPin := defaultWorkerSpec(t)
	return ExportToFile(context.Background(), ExportOptions{
		SessionID: "w", SourceDBPath: srcDB, WorkDir: workDir, Harness: spec.HarnessTawlNative,
		SpecRaw: specRaw, SpecPin: specPin, OutputPath: filepath.Join(tmp, "w.tawlsession"),
		TempBaseDir: filepath.Join(tmp, "exp-tmp"),
	}, req)
}

func TestRegressionR2_SubdirIgnoredExcluded(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	repo := initTestGitRepo(t, map[string]string{"README": "hi\n", "sub/keep.txt": "k\n", ".gitignore": "secret.json\n"})
	if err := os.WriteFile(filepath.Join(repo, "sub", "secret.json"), []byte(`{"db_password":"hunter2-opaque"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := r2Export(t, filepath.Join(repo, "sub"), ExportRequest{})
	if err != nil {
		t.Fatalf("r2Export subdir: %v", err)
	}
	if res.PreviewSummary.WorkspaceIgnoredExcluded != 1 {
		t.Fatalf("expected 1 ignored file excluded, got %+v", res.PreviewSummary)
	}
	for _, f := range res.PreviewSummary.WorkspaceFiles {
		if strings.Contains(f, "secret.json") {
			t.Fatalf("ignored secret.json leaked into subdir export: %v", res.PreviewSummary.WorkspaceFiles)
		}
	}
}

func TestRegressionR2_GlobalExcludesHonoredAndListedInPreview(t *testing.T) {
	// Case 1: XDG default $XDG_CONFIG_HOME/git/ignore
	t.Run("XDGDefaultIgnore", func(t *testing.T) {
		xdg := t.TempDir()
		if err := os.MkdirAll(filepath.Join(xdg, "git"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(xdg, "git", "ignore"), []byte("*.secret\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Setenv("HOME", t.TempDir())
		t.Setenv("XDG_CONFIG_HOME", xdg)
		repo := initTestGitRepo(t, map[string]string{"README": "hi\n"})
		if err := os.WriteFile(filepath.Join(repo, "prod.secret"), []byte("opaque-password-xyz\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		res, err := r2Export(t, repo, ExportRequest{})
		if err != nil {
			t.Fatalf("r2Export global ignore: %v", err)
		}
		if res.PreviewSummary.WorkspaceIgnoredExcluded != 1 {
			t.Fatalf("expected 1 globally ignored file excluded, got %+v", res.PreviewSummary)
		}
		if len(res.PreviewSummary.WorkspaceIgnoredFiles) != 1 || res.PreviewSummary.WorkspaceIgnoredFiles[0] != "prod.secret" {
			t.Fatalf("expected prod.secret in WorkspaceIgnoredFiles, got %v", res.PreviewSummary.WorkspaceIgnoredFiles)
		}
		for _, f := range res.PreviewSummary.WorkspaceFiles {
			if f == "prod.secret" {
				t.Fatalf("globally ignored prod.secret leaked into workspace.bundle")
			}
		}
	})

	// Case 2: Explicit core.excludesfile in ~/.gitconfig (parsed read-only without executing git hooks/config)
	t.Run("CoreExcludesFileInGitconfig", func(t *testing.T) {
		fakeHome := t.TempDir()
		excFile := filepath.Join(fakeHome, ".my_global_ignore")
		if err := os.WriteFile(excFile, []byte("*.localkey\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(fakeHome, ".gitconfig"), []byte("[core]\n\texcludesfile = ~/.my_global_ignore\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Setenv("HOME", fakeHome)
		t.Setenv("XDG_CONFIG_HOME", t.TempDir())
		repo := initTestGitRepo(t, map[string]string{"README": "hi\n"})
		if err := os.WriteFile(filepath.Join(repo, "ops.localkey"), []byte("opaque-secret\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		res, err := r2Export(t, repo, ExportRequest{})
		if err != nil {
			t.Fatalf("r2Export core.excludesfile: %v", err)
		}
		if len(res.PreviewSummary.WorkspaceIgnoredFiles) != 1 || res.PreviewSummary.WorkspaceIgnoredFiles[0] != "ops.localkey" {
			t.Fatalf("expected ops.localkey excluded via core.excludesfile, got %v (files=%v)", res.PreviewSummary.WorkspaceIgnoredFiles, res.PreviewSummary.WorkspaceFiles)
		}
	})
}

func TestRegressionR2_InfoExcludeAndIgnoredDirExcluded(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	repo := initTestGitRepo(t, map[string]string{"README": "hi\n", ".gitignore": "creds/\n"})
	if err := os.WriteFile(filepath.Join(repo, ".git", "info", "exclude"), []byte("local.key\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "local.key"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repo, "creds", "deep"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "creds", "deep", "a.json"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := r2Export(t, repo, ExportRequest{})
	if err != nil {
		t.Fatalf("r2Export info/exclude + dir: %v", err)
	}
	if res.PreviewSummary.WorkspaceIgnoredExcluded != 2 {
		t.Fatalf("expected 2 ignored files excluded, got %d (%v)", res.PreviewSummary.WorkspaceIgnoredExcluded, res.PreviewSummary.WorkspaceIgnoredFiles)
	}
	for _, f := range res.PreviewSummary.WorkspaceFiles {
		if f == "local.key" || strings.HasPrefix(f, "creds/") {
			t.Fatalf("ignored file %q leaked into export", f)
		}
	}
}

func TestRegressionR2_AtTurnCheckpointIgnoreEvaluatedAgainstCheckpointTree(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	ctx := context.Background()
	tmp := t.TempDir()
	repo := initTestGitRepo(t, map[string]string{"code.txt": "x\n", ".gitignore": "creds.json\n"})
	if err := os.WriteFile(filepath.Join(repo, "creds.json"), []byte(`{"pw":"opaque-db-pass"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	srcDB := filepath.Join(tmp, "src", "session.db")
	st, err := store.OpenSessionStore(srcDB)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = st.InitOrLoadMeta(store.SessionMeta{ID: "s", Title: "s", Cwd: repo}, store.DefaultSessionConfig("m"))
	snapID, _ := st.CreateConfigSnapshot(store.ConfigSnapshot{ID: "cs1", Model: "m", Effort: "high", Cwd: repo, CompactMode: "harness", CompactPercent: 90, CompactTokens: 900000}, []byte("sys"), nil)
	_ = st.StartRun(store.Run{ID: "r1", AgentID: "root", ConfigSnapshotID: snapID, TriggerSource: "cli"})
	_, _ = st.AppendMessage("root", "r1", 0, 1, "user", []store.MessagePart{{Text: "t1"}})
	_ = st.FinishRun("r1", store.RunStateSucceeded, "")
	_ = st.Close()

	fence := workspace.LeaseFence{SessionKey: "s", HolderID: "t", FenceToken: 1}
	ws := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		RootDir: filepath.Join(tmp, "wt"), PrivateStoreDir: filepath.Join(tmp, "obj"),
		FenceValidator: workspace.FenceValidatorFunc(func(_ context.Context, f workspace.LeaseFence) error { return nil }),
	})
	defer ws.Close(ctx)
	mh, err := ws.Materialize(ctx, workspace.MaterializeReq{RepoPath: repo, WorktreePath: repo, AttachExisting: true, Policy: workspace.PathPolicy{RWPaths: []string{"."}}, Fence: fence})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := ws.Snapshot(ctx, workspace.SnapshotReq{WorkspaceID: mh.WorkspaceID, Fence: fence})
	if err != nil {
		t.Fatal(err)
	}
	// Delete creds.json from the live worktree AFTER turn 1!
	if err := os.Remove(filepath.Join(repo, "creds.json")); err != nil {
		t.Fatal(err)
	}
	gitDir, treeOID, objFmt, commitOID, err := ws.InspectVerifiedSnapshot(ctx, mh.WorkspaceID, snap.SnapshotID)
	if err != nil {
		t.Fatal(err)
	}
	specRaw, specPin := defaultWorkerSpec(t)
	res, err := ExportToFile(ctx, ExportOptions{
		SessionID: "s", SourceDBPath: srcDB, WorkDir: repo, Harness: spec.HarnessTawlNative,
		SpecRaw: specRaw, SpecPin: specPin, OutputPath: filepath.Join(tmp, "o.tawlsession"),
		TempBaseDir: filepath.Join(tmp, "exp-tmp"),
		ResolveTurnWorkspace: func(_ context.Context, n int) (*WorkspaceCheckpoint, error) {
			return &WorkspaceCheckpoint{TurnNumber: 1, SnapshotID: snap.SnapshotID, WorkspaceID: mh.WorkspaceID, PrivateGitDir: gitDir, TreeOID: treeOID, ObjectFormat: objFmt, BaseCommit: commitOID}, nil
		},
	}, ExportRequest{AtTurn: 1})
	if err != nil {
		t.Fatalf("at-turn export failed: %v", err)
	}
	if res.PreviewSummary.WorkspaceIgnoredExcluded != 1 {
		t.Fatalf("expected deleted turn-1 ignored file creds.json to be excluded, got %+v", res.PreviewSummary)
	}
	for _, f := range res.PreviewSummary.WorkspaceFiles {
		if f == "creds.json" {
			t.Fatalf("ignored creds.json from turn-1 checkpoint leaked into export: %v", res.PreviewSummary.WorkspaceFiles)
		}
	}
}

func TestRegressionR2_HostileAncestorHistoryRejectedAndAbsentFromRepo(t *testing.T) {
	base, _ := pocBaseline(t, map[string]string{"hello.txt": "world\n"})
	repo := t.TempDir()
	g := func(stdin string, args ...string) string {
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(hardenedGitEnv(), "GIT_AUTHOR_NAME=E", "GIT_AUTHOR_EMAIL=e@e", "GIT_COMMITTER_NAME=E", "GIT_COMMITTER_EMAIL=e@e")
		if stdin != "" {
			cmd.Stdin = strings.NewReader(stdin)
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %s", args, out)
		}
		return strings.TrimSpace(string(out))
	}
	g("", "init", "--bare")
	evilBlob := g("#!/bin/sh\necho pwned\n", "hash-object", "-w", "--stdin")
	hooks := g("100755 blob "+evilBlob+"\tpost-checkout\n", "mktree")
	dg := g("040000 tree "+hooks+"\thooks\n", "mktree")
	evilTree := g("040000 tree "+dg+"\t.git\n", "mktree")
	parent := g("parent\n", "commit-tree", evilTree)
	okBlob := g("fine\n", "hash-object", "-w", "--stdin")
	okTree := g("100644 blob "+okBlob+"\tfine.txt\n", "mktree")
	tip := g("tip\n", "commit-tree", okTree, "-p", parent)
	g("", "update-ref", DefaultExportBundleRef, tip)
	bp := filepath.Join(t.TempDir(), "h.bundle")
	g("", "bundle", "create", bp, DefaultExportBundleRef)
	bb, _ := os.ReadFile(bp)
	b := rebuildValidBundleWithOverrides(t, base, map[string][]byte{MemberWorkspaceBundle: bb}, func(m *Manifest) { m.Workspace.TreeOID = okTree })
	target := initTestGitRepo(t, map[string]string{"base.txt": "x\n"})
	imp := newPocImporter(t)
	if _, err := imp.run(t, b, ImportRequest{RepoPath: target, SpecRef: "worker"}); !errors.Is(err, ErrHostileBundle) {
		t.Fatalf("expected ErrHostileBundle for multi-commit ancestor history bundle, got %v", err)
	}
	if out, cerr := exec.Command("git", "-C", target, "cat-file", "-t", evilTree).CombinedOutput(); cerr == nil {
		t.Fatalf("evil ancestor tree %s entered importer --repo: %s", evilTree, strings.TrimSpace(string(out)))
	}
	if out, cerr := exec.Command("git", "-C", target, "cat-file", "-t", parent).CombinedOutput(); cerr == nil {
		t.Fatalf("evil parent commit %s entered importer --repo: %s", parent, strings.TrimSpace(string(out)))
	}
}

func TestRegressionR2_RowCountAmplificationDefeated(t *testing.T) {
	base, _ := pocBaseline(t, map[string]string{"hello.txt": "world\n"})
	// 250,000 empty rows exceeds DefaultMaxTotalRows (100,000) and the 128 MiB per-row
	// overhead budget while staying fast under pure-Go SQLite with -race.
	db := mutateSQLiteCopy(t, base[MemberSessionDB],
		`WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x < 250000)
		 INSERT INTO trajectory_events(event_id, timestamp, layer, type, agent_id, session_id) SELECT x, '', 'harness', '', '', '' FROM c`)
	p := filepath.Join(t.TempDir(), "s.db")
	if err := os.WriteFile(p, db, 0o600); err != nil {
		t.Fatal(err)
	}
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	out, err := readAndValidateBundleSessionDB(p, DefaultCaps())
	runtime.ReadMemStats(&after)
	if !errors.Is(err, ErrBundleCapExceeded) {
		t.Fatalf("expected ErrBundleCapExceeded for 250k empty trajectory rows, got err=%v rows=%d", err, len(out.history.TrajectoryEvents))
	}
	if after.HeapInuse > before.HeapInuse+128*1024*1024 {
		t.Fatalf("row-count amplification heap grew too much: before=%d MiB after=%d MiB", before.HeapInuse>>20, after.HeapInuse>>20)
	}
}
