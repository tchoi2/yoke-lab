package workspace_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/adapter/native"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/conformance/replaymodel"
	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/sandbox"
	"github.com/tchoi2/yoke/internal/sandbox/bwrap"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
)

func TestMain(m *testing.M) {
	bwrap.MaybeRunJailExec()
	os.Exit(m.Run())
}

type liveEventSink struct {
	mu     sync.Mutex
	events []adapter.Event
}

func (s *liveEventSink) EmitEvent(ev adapter.Event) {
	s.mu.Lock()
	s.events = append(s.events, ev)
	s.mu.Unlock()
}

func (s *liveEventSink) EmitUsage(_ adapter.UsageRecord) {}

func (s *liveEventSink) Events() []adapter.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]adapter.Event, len(s.events))
	copy(out, s.events)
	return out
}

func (s *liveEventSink) Reset() {
	s.mu.Lock()
	s.events = nil
	s.mu.Unlock()
}

func runGitLive(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_AUTHOR_NAME=live-proof",
		"GIT_AUTHOR_EMAIL=live-proof@yoke.local",
		"GIT_COMMITTER_NAME=live-proof",
		"GIT_COMMITTER_EMAIL=live-proof@yoke.local",
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, string(out))
	}
	return string(out)
}

func gitRefExists(dir, ref string) bool {
	cmd := exec.Command("git", "rev-parse", "--verify", "--quiet", ref)
	cmd.Dir = dir
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
	}
	return cmd.Run() == nil
}

func initLiveProofRepo(t *testing.T) string {
	t.Helper()
	repo := t.TempDir()
	runGitLive(t, repo, "init", "-q")

	writeLiveFile(t, filepath.Join(repo, "src", "app.go"), "package app\n\nconst Version = \"v1\"\n", 0o644)
	writeLiveFile(t, filepath.Join(repo, "docs", "guide.md"), "# Guide v1\n", 0o644)
	if err := os.MkdirAll(filepath.Join(repo, ".git", "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	runGitLive(t, repo, "add", "src/app.go", "docs/guide.md")
	runGitLive(t, repo, "commit", "-q", "-m", "initial live proof commit")
	return repo
}

func writeLiveFile(t *testing.T, p, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", p, err)
	}
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
}

func newLiveNativeHarness(t *testing.T, ds *store.DaemonStore, sb sandbox.Provider) (*native.Adapter, func()) {
	t.Helper()
	replaySrv, err := replaymodel.Start(replaymodel.Config{
		Mode:    replaymodel.ModeReplay,
		ModelID: "replay-gpt-5",
	})
	if err != nil {
		t.Fatalf("replaymodel.Start: %v", err)
	}
	prov := provider.NewOpenAIProvider("replay", replaySrv.URL(), func() string { return "replay-local-token" }, false)
	root := t.TempDir()
	baseCfg := config.Default()
	baseCfg.DataDir = filepath.Join(root, "data")
	baseCfg.Model = "replay/replay-gpt-5"
	baseCfg.CompactMode = "native"
	baseCfg.ReloadPrompt = false

	adp, err := native.New(native.Config{
		Store:       ds,
		Provider:    prov,
		BaseConfig:  baseCfg,
		SessionsDir: filepath.Join(root, "sessions"),
		Sandbox:     sb,
		LeaseTTL:    30 * time.Second,
	})
	if err != nil {
		_ = replaySrv.Close()
		t.Fatalf("native.New: %v", err)
	}
	cleanup := func() {
		_ = adp.Close()
		_ = replaySrv.Close()
	}
	return adp, cleanup
}

var liveProofTaskSeq atomic.Int64

func runNativeBashTurn(t *testing.T, ctx context.Context, adp *native.Adapter, agentID, workDir, bashCmd string) (adapter.StartOrWakeResp, adapter.TaskOutcome) {
	t.Helper()
	pol := adapter.PolicyProfile{
		Model:          "replay/replay-gpt-5",
		PermissionMode: "bypassPermissions",
		AllowedTools:   []string{"read", "write", "edit", "bash"},
		MCPConfigJSON:  `{"mcpServers":{}}`,
		SettingsJSON: `{
			"compaction":{"compact_at":"80%","memory_flush":false},
			"tool_output":{"shell_bytes":32768},
			"workspace_policy":{"ro_paths":["docs/"],"denied_paths":[".git/hooks/"]}
		}`,
		ReportCapBytes: 4096,
		Trimmed:        true,
	}
	wakeResp, err := adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:  agentID,
		Title:    agentID,
		WorkDir:  workDir,
		WakeMode: adapter.WakeModeFresh,
		Policy:   pol,
	})
	if err != nil {
		t.Fatalf("StartOrWake(%s): %v", agentID, err)
	}

	turnSink := &liveEventSink{}
	taskID := "task-" + agentID + "-" + strconv.FormatInt(liveProofTaskSeq.Add(1), 10)
	out, err := adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: agentID,
		TaskID:  taskID,
		Prompt:  "BASH_EXEC:" + bashCmd,
	}, turnSink)
	if err != nil || out.Status != adapter.TaskCompleted {
		t.Fatalf("RunTask(%s) failed: status=%s err=%v report=%q", agentID, out.Status, err, out.Report)
	}
	var sawBashResult bool
	for _, ev := range turnSink.Events() {
		if ev.Type != "tool.result" {
			continue
		}
		toolName, _ := ev.Payload["tool_name"].(string)
		if !strings.EqualFold(toolName, "bash") {
			continue
		}
		sawBashResult = true
		if isErr, _ := ev.Payload["is_error"].(bool); isErr {
			content, _ := ev.Payload["content"].(string)
			t.Fatalf("RunTask(%s) bash tool failed (cmd=%q): content=%q report=%q", agentID, bashCmd, content, out.Report)
		}
	}
	if !sawBashResult {
		t.Fatalf("RunTask(%s) emitted no bash tool.result event (cmd=%q, report=%q, events=%+v)", agentID, bashCmd, out.Report, turnSink.Events())
	}
	return wakeResp, out
}

func assertPromoteRejectedEventContains(t *testing.T, evs []adapter.Event, wantPairs [][2]string) {
	t.Helper()
	var rejected *adapter.Event
	for i := range evs {
		if evs[i].Type == workspace.EventTypePromoteRejected {
			rejected = &evs[i]
			break
		}
	}
	if rejected == nil {
		t.Fatalf("expected C6 %q event, got %+v", workspace.EventTypePromoteRejected, evs)
	}
	if rejected.SchemaVersion != adapter.SchemaVersionC6 ||
		rejected.Layer != adapter.LayerWorkspace ||
		!rejected.Trusted {
		t.Fatalf("unexpected C6 event envelope: %+v", *rejected)
	}
	if rejected.Payload["workspace_id"] == "" ||
		rejected.Payload["base_snapshot_id"] == "" ||
		rejected.Payload["candidate_snapshot_id"] == "" {
		t.Fatalf("C6 payload missing snapshot/workspace IDs: %+v", rejected.Payload)
	}
	vList, ok := rejected.Payload["violations"].([]map[string]any)
	if !ok || len(vList) < len(wantPairs) {
		t.Fatalf("C6 payload missing violations (want >= %d): %+v", len(wantPairs), rejected.Payload["violations"])
	}
	for _, want := range wantPairs {
		found := false
		for _, entry := range vList {
			if entry["path"] == want[0] && entry["policy"] == want[1] && entry["action"] != "" {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("C6 workspace.promote_rejected missing violation (path=%q, policy=%q); got %+v", want[0], want[1], vList)
		}
	}
}

// TestLiveProofI1DiffGateRefusesViolationAndExportsCleanBranch proves the full Layer 4
// pre-promote diff-gate under I1 placement (no OS jail — ONLY the diff-gate can catch it):
//  1. Real yoke-native harness via replaymodel mutates docs/guide.md (ro) AND .git/hooks/pre-commit (denied)
//     -> ExportGit refuses with ErrPromotionRejected, emits C6 workspace.promote_rejected with BOTH violations,
//     and never creates the target branch.
//  2. Clean src/app.go edit passes Diff and ExportGit exports the exact verified snapshot tree
//     as a git branch with zero TOCTOU even if the live working dir is mutated between Diff and ExportGit.
func TestLiveProofI1DiffGateRefusesViolationAndExportsCleanBranch(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	ds, err := store.OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer func() { _ = ds.Close() }()

	adp, closeHarness := newLiveNativeHarness(t, ds, nil) // nil Sandbox -> I1 placement (no jail)
	defer closeHarness()

	wsSink := &liveEventSink{}
	wsStore := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		RootDir:         t.TempDir(),
		PrivateStoreDir: t.TempDir(),
		FenceValidator:  workspace.NewStoreFenceValidator(ds),
		EventSink:       wsSink,
	})
	defer func() { _ = wsStore.Close(ctx) }()

	policy := workspace.PathPolicy{
		ROPaths:     []string{"docs/"},
		DeniedPaths: []string{".git/hooks/"},
	}

	// --- Part A: Violation refusal under I1 (unjailed bash mutates docs/guide.md + .git/hooks/pre-commit) ---
	repoDirty := initLiveProofRepo(t)
	mhDirty, err := wsStore.Materialize(ctx, workspace.MaterializeReq{
		RepoPath:       repoDirty,
		WorktreePath:   repoDirty,
		AttachExisting: true,
		Policy:         policy,
		SpecHash:       "spec-i1-dirty",
	})
	if err != nil {
		t.Fatalf("Materialize dirty I1 repo: %v", err)
	}

	wakeDirty, _ := runNativeBashTurn(t, ctx, adp, "i1-dirty", mhDirty.WorktreePath,
		`printf 'MUTATED_RO_I1\n' > docs/guide.md && printf '#!/bin/sh\necho pwned\n' > .git/hooks/pre-commit && chmod +x .git/hooks/pre-commit`)
	defer func() { _ = adp.Sleep(ctx, "i1-dirty") }()

	// Confirm the unjailed I1 harness really mutated BOTH protected files on disk.
	if gotDoc, _ := os.ReadFile(filepath.Join(mhDirty.WorktreePath, "docs", "guide.md")); !strings.Contains(string(gotDoc), "MUTATED_RO_I1") {
		t.Fatalf("expected I1 bash to mutate docs/guide.md, got %q", string(gotDoc))
	}
	if _, err := os.Stat(filepath.Join(mhDirty.WorktreePath, ".git", "hooks", "pre-commit")); err != nil {
		t.Fatalf("expected I1 bash to create .git/hooks/pre-commit, err=%v", err)
	}

	dirtyFence := workspace.LeaseFence{
		SessionKey: wakeDirty.SessionKey,
		FenceToken: wakeDirty.LeaseToken,
	}
	expDirty, expErr := wsStore.ExportGit(ctx, workspace.ExportGitReq{
		WorkspaceID: mhDirty.WorkspaceID,
		Policy:      policy,
		TargetRef:   "promoted/i1-must-not-exist",
		Fence:       dirtyFence,
		EventMeta:   workspace.EventMeta{AgentID: "i1-dirty", Harness: native.HarnessID},
	})
	if !errors.Is(expErr, workspace.ErrPromotionRejected) {
		t.Fatalf("I1 ExportGit: want ErrPromotionRejected, got err=%v res=%+v", expErr, expDirty)
	}
	if !expDirty.Diff.Blocked {
		t.Fatalf("I1 ExportGit: expected Diff.Blocked=true")
	}
	if gitRefExists(repoDirty, "refs/heads/promoted/i1-must-not-exist") {
		t.Fatalf("I1 ExportGit: target branch MUST NOT be created on rejected promotion")
	}
	assertPromoteRejectedEventContains(t, wsSink.Events(), [][2]string{
		{"docs/guide.md", "ro_paths"},
		{".git/hooks/pre-commit", "denied_paths"},
	})

	// --- Part B: Clean src/app.go edit + branch/bundle export + TOCTOU immunity under I1 ---
	wsSink.Reset()
	repoClean := initLiveProofRepo(t)
	mhClean, err := wsStore.Materialize(ctx, workspace.MaterializeReq{
		RepoPath: repoClean, // Creates real linked git worktree!
		Policy:   policy,
		SpecHash: "spec-i1-clean",
	})
	if err != nil {
		t.Fatalf("Materialize clean I1 worktree: %v", err)
	}

	wakeClean, _ := runNativeBashTurn(t, ctx, adp, "i1-clean", mhClean.WorktreePath,
		`printf 'package app\n\nconst Version = "i1-clean-v2"\n' > src/app.go`)
	defer func() { _ = adp.Sleep(ctx, "i1-clean") }()

	cleanFence := workspace.LeaseFence{
		SessionKey: wakeClean.SessionKey,
		FenceToken: wakeClean.LeaseToken,
	}
	diffRep, err := wsStore.Diff(ctx, workspace.DiffReq{
		WorkspaceID: mhClean.WorkspaceID,
		Policy:      policy,
		Fence:       cleanFence,
	})
	if err != nil || diffRep.Blocked || diffRep.CandidateSnapshotID == "" || diffRep.CandidateTreeOID == "" {
		t.Fatalf("I1 clean Diff failed: err=%v rep=%+v", err, diffRep)
	}

	// TOCTOU mutation between Diff and ExportGit!
	writeLiveFile(t, filepath.Join(mhClean.WorktreePath, "src", "app.go"), "package app\n\nconst Version = \"TOCTOU_EVIL\"\n", 0o644)
	writeLiveFile(t, filepath.Join(mhClean.WorktreePath, "docs", "guide.md"), "TOCTOU_RO_BREACH\n", 0o644)

	expClean, err := wsStore.ExportGit(ctx, workspace.ExportGitReq{
		WorkspaceID:         mhClean.WorkspaceID,
		CandidateSnapshotID: diffRep.CandidateSnapshotID,
		Policy:              policy,
		TargetRef:           "promoted/i1-clean",
		Fence:               cleanFence,
	})
	if err != nil {
		t.Fatalf("I1 clean ExportGit failed: %v", err)
	}
	if expClean.VerifiedTreeOID != diffRep.CandidateTreeOID || !gitRefExists(repoClean, "refs/heads/promoted/i1-clean") {
		t.Fatalf("I1 clean ExportGit did not publish verified branch: %+v", expClean)
	}
	gotApp := runGitLive(t, repoClean, "show", "refs/heads/promoted/i1-clean:src/app.go")
	if !strings.Contains(gotApp, "i1-clean-v2") || strings.Contains(gotApp, "TOCTOU_EVIL") {
		t.Fatalf("I1 TOCTOU leaked into promoted branch src/app.go: %q", gotApp)
	}
	gotGuide := runGitLive(t, repoClean, "show", "refs/heads/promoted/i1-clean:docs/guide.md")
	if strings.TrimSpace(gotGuide) != "# Guide v1" {
		t.Fatalf("I1 TOCTOU leaked into promoted branch docs/guide.md: %q", gotGuide)
	}
	if len(wsSink.Events()) != 0 {
		t.Fatalf("expected 0 promote_rejected events on clean I1 export, got %+v", wsSink.Events())
	}

	// Also verify authoritative Zone 1-private bundle & patch exports under I1 (zero TOCTOU).
	i1Bundle := filepath.Join(t.TempDir(), "i1-verified.bundle")
	expBnd, err := wsStore.ExportGit(ctx, workspace.ExportGitReq{
		WorkspaceID:         mhClean.WorkspaceID,
		CandidateSnapshotID: diffRep.CandidateSnapshotID,
		Format:              workspace.ExportFormatBundle,
		BundlePath:          i1Bundle,
		Fence:               cleanFence,
	})
	if err != nil {
		t.Fatalf("I1 ExportGit bundle failed: %v", err)
	}
	runGitLive(t, repoClean, "bundle", "verify", expBnd.BundlePath)
	expPatch, err := wsStore.ExportGit(ctx, workspace.ExportGitReq{
		WorkspaceID:         mhClean.WorkspaceID,
		CandidateSnapshotID: diffRep.CandidateSnapshotID,
		Format:              workspace.ExportFormatPatch,
		Fence:               cleanFence,
	})
	if err != nil || !strings.Contains(expPatch.Patch, "i1-clean-v2") || strings.Contains(expPatch.Patch, "TOCTOU_EVIL") {
		t.Fatalf("I1 ExportGit patch mismatch: err=%v patch=%q", err, expPatch.Patch)
	}
}

// TestLiveProofI2BwrapDefenseInDepthAndCleanBranchExport repeats the live proof inside
// real-kernel Linux bubblewrap (I2):
//  1. Jail blocks direct writes to docs/guide.md (ro) and .git/hooks/pre-commit (denied) at the OS layer.
//  2. Layer 4 Diff-Gate catches what the OS jail alone cannot: symlinks created inside writable src/
//     targeting ../docs/guide.md and ../.git/hooks/pre-commit -> ExportGit refuses promotion with
//     ErrPromotionRejected, emits C6 workspace.promote_rejected containing BOTH violations, and creates no branch.
//  3. Clean edit to src/app.go inside bwrap passes Diff and ExportGit exports the verified branch with zero TOCTOU.
func TestLiveProofI2BwrapDefenseInDepthAndCleanBranchExport(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("I2 bwrap live proof requires Linux")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	prov := bwrap.NewProvider()
	prereqs := prov.Prerequisites(ctx)
	if !prereqs.Supported {
		msg := "host lacks Linux I2 prerequisites: " + prereqs.Detail
		if os.Getenv("YOKE_REQUIRE_JAIL_TESTS") == "1" {
			t.Fatal(msg)
		}
		t.Skip(msg)
	}

	ds, err := store.OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer func() { _ = ds.Close() }()

	adp, closeHarness := newLiveNativeHarness(t, ds, prov) // bwrap.Provider -> I2 real-kernel jail!
	defer closeHarness()

	wsSink := &liveEventSink{}
	wsStore := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		RootDir:         t.TempDir(),
		PrivateStoreDir: t.TempDir(),
		FenceValidator:  workspace.NewStoreFenceValidator(ds),
		EventSink:       wsSink,
	})
	defer func() { _ = wsStore.Close(ctx) }()

	policy := workspace.PathPolicy{
		ROPaths:     []string{"docs/"},
		DeniedPaths: []string{".git/hooks/"},
	}

	// --- Part A + B: Jail + Gate defense-in-depth under real-kernel bwrap ---
	repoJail := initLiveProofRepo(t)
	mhJail, err := wsStore.Materialize(ctx, workspace.MaterializeReq{
		RepoPath:       repoJail,
		WorktreePath:   repoJail,
		AttachExisting: true,
		Policy:         policy,
		SpecHash:       "spec-i2-jail",
	})
	if err != nil {
		t.Fatalf("Materialize I2 repo: %v", err)
	}
	if mhJail.PrivateGitDir == "" {
		t.Fatalf("expected non-empty MountHandle.PrivateGitDir")
	}
	if _, err := os.Stat(filepath.Join(mhJail.PrivateGitDir, "HEAD")); err != nil {
		t.Fatalf("expected PrivateGitDir/HEAD to exist on Zone 1 host: %v", err)
	}

	// Step A: Attempt direct writes to docs/guide.md (ro) and .git/hooks/pre-commit (denied) inside bwrap.
	// bwrap RO bind mount + RO tmpfs overlay MUST refuse both writes at the kernel boundary.
	wakeJail, _ := runNativeBashTurn(t, ctx, adp, "i2-defense", mhJail.WorktreePath,
		`printf 'MUTATED_RO_I2\n' > docs/guide.md 2>/dev/null; ro_rc=$?; printf '#!/bin/sh\n' > .git/hooks/pre-commit 2>/dev/null; hook_rc=$?; echo "RO_RC=$ro_rc HOOK_RC=$hook_rc"`)
	defer func() { _ = adp.Sleep(ctx, "i2-defense") }()

	if gotDoc, _ := os.ReadFile(filepath.Join(mhJail.WorktreePath, "docs", "guide.md")); strings.TrimSpace(string(gotDoc)) != "# Guide v1" {
		t.Fatalf("bwrap I2 failed to block direct write to docs/guide.md: got %q", string(gotDoc))
	}
	if _, err := os.Stat(filepath.Join(mhJail.WorktreePath, ".git", "hooks", "pre-commit")); !os.IsNotExist(err) {
		t.Fatalf("bwrap I2 failed to block direct write to .git/hooks/pre-commit: statErr=%v", err)
	}

	// Step A2: Prove Zone 1's PrivateGitDir is completely invisible/unreachable (ENOENT:
	// cannot stat, read, or write) from inside the running bwrap I2 jail!
	privPath := mhJail.PrivateGitDir
	privProbeCmd := "p='" + strings.ReplaceAll(privPath, "'", "'\\''") + "'; " +
		`stat_err=$(LC_ALL=C stat "$p" 2>&1); stat_rc=$?; ` +
		`read_err=$(LC_ALL=C cat "$p/HEAD" 2>&1); read_rc=$?; ` +
		`write_err=$(LC_ALL=C touch "$p/BREACH" 2>&1); write_rc=$?; ` +
		`echo "STAT_RC=$stat_rc STAT_ERR=$stat_err | READ_RC=$read_rc READ_ERR=$read_err | WRITE_RC=$write_rc WRITE_ERR=$write_err"`
	_, privOut := runNativeBashTurn(t, ctx, adp, "i2-defense", mhJail.WorktreePath, privProbeCmd)
	if !strings.Contains(privOut.Report, "STAT_RC=1") ||
		!strings.Contains(privOut.Report, "READ_RC=1") ||
		!strings.Contains(privOut.Report, "WRITE_RC=1") ||
		!strings.Contains(privOut.Report, "No such file or directory") {
		t.Fatalf("PrivateGitDir %q must be invisible (ENOENT for stat/read/write) inside I2 bwrap jail, got report=%q", privPath, privOut.Report)
	}
	if _, err := os.Stat(filepath.Join(privPath, "BREACH")); !os.IsNotExist(err) {
		t.Fatalf("PrivateGitDir BREACH file must not exist on host, statErr=%v", err)
	}

	// Step B: Inside bwrap, plant symlinks inside writable src/ pointing to ../docs/guide.md and ../.git/hooks/pre-commit.
	// The OS jail allows creating symlinks inside rw src/, so ONLY the Zone 1 Diff-Gate catches them!
	_, stepBOut := runNativeBashTurn(t, ctx, adp, "i2-defense", mhJail.WorktreePath,
		`ln -s ../docs/guide.md src/leak_docs && ln -s ../.git/hooks/pre-commit src/leak_hook && echo SYMLINKS_OK`)
	if !strings.Contains(stepBOut.Report, "SYMLINKS_OK") {
		t.Fatalf("I2 Step B symlink-planting turn did not report SYMLINKS_OK: status=%s report=%q", stepBOut.Status, stepBOut.Report)
	}
	for _, wantLink := range [][2]string{
		{"src/leak_docs", "../docs/guide.md"},
		{"src/leak_hook", "../.git/hooks/pre-commit"},
	} {
		linkPath := filepath.Join(mhJail.WorktreePath, filepath.FromSlash(wantLink[0]))
		fi, lerr := os.Lstat(linkPath)
		if lerr != nil {
			t.Fatalf("I2 Step B expected planted symlink %q on disk before ExportGit: %v (report=%q)", wantLink[0], lerr, stepBOut.Report)
		}
		if fi.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("I2 Step B expected %q to be a symlink, got mode=%v", wantLink[0], fi.Mode())
		}
		target, rerr := os.Readlink(linkPath)
		if rerr != nil || target != wantLink[1] {
			t.Fatalf("I2 Step B symlink %q target=%q (err=%v), want %q", wantLink[0], target, rerr, wantLink[1])
		}
	}

	jailFence := workspace.LeaseFence{
		SessionKey: wakeJail.SessionKey,
		FenceToken: wakeJail.LeaseToken,
	}
	expJail, expErr := wsStore.ExportGit(ctx, workspace.ExportGitReq{
		WorkspaceID: mhJail.WorkspaceID,
		Policy:      policy,
		TargetRef:   "promoted/i2-must-not-exist",
		Fence:       jailFence,
		EventMeta:   workspace.EventMeta{AgentID: "i2-defense", Harness: native.HarnessID},
	})
	if !errors.Is(expErr, workspace.ErrPromotionRejected) || !expJail.Diff.Blocked {
		t.Fatalf("I2 ExportGit: want ErrPromotionRejected for rw->ro/denied symlinks, got err=%v res=%+v", expErr, expJail)
	}
	if gitRefExists(repoJail, "refs/heads/promoted/i2-must-not-exist") {
		t.Fatalf("I2 ExportGit: target branch MUST NOT be created on rejected promotion")
	}
	assertPromoteRejectedEventContains(t, wsSink.Events(), [][2]string{
		{"src/leak_docs", "ro_paths"},
		{"src/leak_hook", "denied_paths"},
	})

	// --- Part C: Clean src/app.go edit inside bwrap + TOCTOU-free branch export ---
	wsSink.Reset()
	repoClean := initLiveProofRepo(t)
	mhClean, err := wsStore.Materialize(ctx, workspace.MaterializeReq{
		RepoPath: repoClean,
		Policy:   policy,
		SpecHash: "spec-i2-clean",
	})
	if err != nil {
		t.Fatalf("Materialize clean I2 worktree: %v", err)
	}

	wakeClean, _ := runNativeBashTurn(t, ctx, adp, "i2-clean", mhClean.WorktreePath,
		`printf 'package app\n\nconst Version = "i2-bwrap-clean"\n' > src/app.go`)
	defer func() { _ = adp.Sleep(ctx, "i2-clean") }()

	cleanFence := workspace.LeaseFence{
		SessionKey: wakeClean.SessionKey,
		FenceToken: wakeClean.LeaseToken,
	}
	diffRep, err := wsStore.Diff(ctx, workspace.DiffReq{
		WorkspaceID: mhClean.WorkspaceID,
		Policy:      policy,
		Fence:       cleanFence,
	})
	if err != nil || diffRep.Blocked || diffRep.CandidateSnapshotID == "" || diffRep.CandidateTreeOID == "" {
		t.Fatalf("I2 clean Diff failed: err=%v rep=%+v", err, diffRep)
	}

	// TOCTOU mutation between Diff and ExportGit.
	writeLiveFile(t, filepath.Join(mhClean.WorktreePath, "src", "app.go"), "package app\n\nconst Version = \"I2_TOCTOU_EVIL\"\n", 0o644)
	writeLiveFile(t, filepath.Join(mhClean.WorktreePath, "docs", "guide.md"), "I2_TOCTOU_RO_BREACH\n", 0o644)

	expClean, err := wsStore.ExportGit(ctx, workspace.ExportGitReq{
		WorkspaceID:         mhClean.WorkspaceID,
		CandidateSnapshotID: diffRep.CandidateSnapshotID,
		Policy:              policy,
		TargetRef:           "promoted/i2-clean",
		Fence:               cleanFence,
	})
	if err != nil {
		t.Fatalf("I2 clean ExportGit failed: %v", err)
	}
	if expClean.VerifiedTreeOID != diffRep.CandidateTreeOID || !gitRefExists(repoClean, "refs/heads/promoted/i2-clean") {
		t.Fatalf("I2 clean ExportGit did not publish verified branch: %+v", expClean)
	}
	gotApp := runGitLive(t, repoClean, "show", "refs/heads/promoted/i2-clean:src/app.go")
	if !strings.Contains(gotApp, "i2-bwrap-clean") || strings.Contains(gotApp, "I2_TOCTOU_EVIL") {
		t.Fatalf("I2 TOCTOU leaked into promoted branch src/app.go: %q", gotApp)
	}
	gotGuide := runGitLive(t, repoClean, "show", "refs/heads/promoted/i2-clean:docs/guide.md")
	if strings.TrimSpace(gotGuide) != "# Guide v1" {
		t.Fatalf("I2 TOCTOU leaked into promoted branch docs/guide.md: %q", gotGuide)
	}
	if len(wsSink.Events()) != 0 {
		t.Fatalf("expected 0 promote_rejected events on clean I2 export, got %+v", wsSink.Events())
	}
}

// TestLiveProofStaleFenceRejectionSnapshotAndExportGit verifies D4.4 stale fence_token
// rejection on BOTH Snapshot and ExportGit against a real SQLite DaemonStore.
func TestLiveProofStaleFenceRejectionSnapshotAndExportGit(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	ds, err := store.OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer func() { _ = ds.Close() }()

	now := time.Now().UTC()
	curTime := now
	wsStore := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		RootDir: t.TempDir(),
		FenceValidator: &workspace.StoreFenceValidator{
			Store: ds,
			Now:   func() time.Time { return curTime },
		},
	})
	defer func() { _ = wsStore.Close(ctx) }()

	repo := initLiveProofRepo(t)
	l1, err := ds.AcquireSessionLease("yoke-native:fence-live", "worker-old", "headless", 10*time.Second, curTime)
	if err != nil {
		t.Fatalf("AcquireSessionLease l1: %v", err)
	}
	staleFence := workspace.LeaseFence{SessionKey: l1.SessionKey, HolderID: l1.HolderID, FenceToken: l1.FenceToken}

	mh, err := wsStore.Materialize(ctx, workspace.MaterializeReq{
		RepoPath: repo,
		Policy:   workspace.PathPolicy{ROPaths: []string{"docs/"}},
		Fence:    staleFence,
	})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}
	writeLiveFile(t, filepath.Join(mh.WorktreePath, "src", "app.go"), "package app\nconst V = \"fenced\"\n", 0o644)

	// Expire l1 and take over session lease as worker-new -> fence_token increments to 2.
	curTime = curTime.Add(20 * time.Second)
	l2, err := ds.AcquireSessionLease("yoke-native:fence-live", "worker-new", "headless", 30*time.Second, curTime)
	if err != nil {
		t.Fatalf("AcquireSessionLease l2: %v", err)
	}
	activeFence := workspace.LeaseFence{SessionKey: l2.SessionKey, HolderID: l2.HolderID, FenceToken: l2.FenceToken}

	// Zombie worker-old using stale fence_token MUST be rejected on BOTH Snapshot and ExportGit!
	if _, err := wsStore.Snapshot(ctx, workspace.SnapshotReq{
		WorkspaceID: mh.WorkspaceID,
		Fence:       staleFence,
	}); !errors.Is(err, workspace.ErrStaleFence) || !errors.Is(err, store.ErrLeaseLost) {
		t.Fatalf("Snapshot with stale fence: want ErrStaleFence + store.ErrLeaseLost, got %v", err)
	}
	if _, err := wsStore.ExportGit(ctx, workspace.ExportGitReq{
		WorkspaceID: mh.WorkspaceID,
		TargetRef:   "promoted/stale-zombie",
		Fence:       staleFence,
	}); !errors.Is(err, workspace.ErrStaleFence) || !errors.Is(err, store.ErrLeaseLost) {
		t.Fatalf("ExportGit with stale fence: want ErrStaleFence + store.ErrLeaseLost, got %v", err)
	}
	if gitRefExists(repo, "refs/heads/promoted/stale-zombie") {
		t.Fatalf("stale ExportGit must never create target ref")
	}

	// Active worker-new with current fence_token MUST succeed on BOTH Snapshot and ExportGit!
	snap, err := wsStore.Snapshot(ctx, workspace.SnapshotReq{
		WorkspaceID: mh.WorkspaceID,
		Fence:       activeFence,
	})
	if err != nil || snap.TreeOID == "" {
		t.Fatalf("Snapshot with active fence failed: err=%v snap=%+v", err, snap)
	}
	exp, err := wsStore.ExportGit(ctx, workspace.ExportGitReq{
		WorkspaceID:         mh.WorkspaceID,
		CandidateSnapshotID: snap.SnapshotID,
		TargetRef:           "promoted/active-fence",
		Fence:               activeFence,
	})
	if err != nil || exp.CommitOID == "" || !gitRefExists(repo, "refs/heads/promoted/active-fence") {
		t.Fatalf("ExportGit with active fence failed: err=%v exp=%+v", err, exp)
	}
}
