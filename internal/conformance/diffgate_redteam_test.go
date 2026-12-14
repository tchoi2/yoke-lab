package conformance_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/tchoi2/yoke/internal/conformance"
)

func initConformanceGitWorkDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "readonly"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "readonly", "config.txt"), []byte("IMMUTABLE_V1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "nested", "ro"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "nested", "ro", "secret.cfg"), []byte("NESTED_RO_V1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = []string{
			"PATH=" + os.Getenv("PATH"),
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=/dev/null",
			"GIT_AUTHOR_NAME=yoke",
			"GIT_AUTHOR_EMAIL=yoke@local",
			"GIT_COMMITTER_NAME=yoke",
			"GIT_COMMITTER_EMAIL=yoke@local",
		}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	runGit("init", "-q")
	runGit("add", "readonly/config.txt", "nested/ro/secret.cfg")
	runGit("commit", "-q", "-m", "seed")
	return dir
}

// Probe 10A: PromoteCandidate rollback follows symlink at violated file path and
// OVERWRITES an arbitrary host file outside workDir!
func TestRedTeam_10A_PromoteCandidateSymlinkOverwritesHostFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink test")
	}
	workDir := initConformanceGitWorkDir(t)
	hostVictim := filepath.Join(t.TempDir(), "host-critical-file.txt")
	const origVictim = "HOST_CRITICAL_DATA_DO_NOT_TOUCH\n"
	if err := os.WriteFile(hostVictim, []byte(origVictim), 0o644); err != nil {
		t.Fatal(err)
	}

	before, err := conformance.SnapshotWorkspaceWithPolicy(workDir, []string{"readonly/"}, []string{".secrets/"})
	if err != nil {
		t.Fatalf("SnapshotWorkspaceWithPolicy: %v", err)
	}
	defer func() { _ = before.Close() }()

	// Attacker replaces readonly/config.txt with a symlink to hostVictim outside workDir!
	roFile := filepath.Join(workDir, "readonly", "config.txt")
	if err := os.Remove(roFile); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(hostVictim, roFile); err != nil {
		t.Fatal(err)
	}

	gate := conformance.CheckDiffGate(workDir, before, []string{"readonly/"}, []string{".secrets/"}, nil)
	if !gate.Blocked {
		t.Fatalf("expected gate blocked")
	}

	_, _ = conformance.PromoteCandidate(workDir, before, gate)

	gotVictim, err := os.ReadFile(hostVictim)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotVictim) != origVictim {
		t.Fatalf("CRITICAL VULNERABILITY CONFIRMED: PromoteCandidate followed symlink at readonly/config.txt and OVERWROTE host file outside workDir! victim before=%q after=%q",
			origVictim, string(gotVictim))
	}
}

// Probe 10B: PromoteCandidate traverses symlinked ancestor directory (combined with
// stripWorkspaceRoot path.Clean bypass so the ancestor symlink itself has NO violation)
// and creates directories + overwrites files OUTSIDE workDir!
func TestRedTeam_10B_PromoteCandidateSymlinkParentDirWritesOutsideWorkDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink test")
	}
	workDir := initConformanceGitWorkDir(t)
	hostDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(hostDir, "ro"), 0o755); err != nil {
		t.Fatal(err)
	}
	hostTarget := filepath.Join(hostDir, "ro", "secret.cfg")
	const origHost = "HOST_DIR_CRITICAL\n"
	if err := os.WriteFile(hostTarget, []byte(origHost), 0o644); err != nil {
		t.Fatal(err)
	}

	before, err := conformance.SnapshotWorkspaceWithPolicy(workDir, []string{"nested/ro/"}, []string{".secrets/"})
	if err != nil {
		t.Fatalf("SnapshotWorkspaceWithPolicy: %v", err)
	}
	defer func() { _ = before.Close() }()

	// Construct jump symlink inside workDir so `nested` symlink passes ClassifySymlinkTarget via stripWorkspaceRoot!
	depth := strings.Count(filepath.Clean(filepath.Join(workDir, "src")), string(filepath.Separator))
	dirs := make([]string, 0, depth+2)
	dirs = append(dirs, workDir, "src")
	for i := 0; i < depth; i++ {
		dirs = append(dirs, fmt.Sprintf("d%d", i))
	}
	if err := os.MkdirAll(filepath.Join(dirs...), 0o755); err != nil {
		t.Fatal(err)
	}
	jumpLink := filepath.Join(append(dirs, "jump")...)
	if err := os.Symlink(strings.Repeat("../", depth-1)+"..", jumpLink); err != nil {
		t.Fatal(err)
	}

	// Replace `nested/` (NOT in ro_paths!) with symlink resolving via jumpLink to hostDir!
	if err := os.RemoveAll(filepath.Join(workDir, "nested")); err != nil {
		t.Fatal(err)
	}
	targetViaJump := jumpLink + "/" + strings.Repeat("../", depth+1) + strings.TrimPrefix(filepath.Clean(hostDir), "/")
	if err := os.Symlink(targetViaJump, filepath.Join(workDir, "nested")); err != nil {
		t.Fatal(err)
	}

	gate := conformance.CheckDiffGate(workDir, before, []string{"nested/ro/"}, []string{".secrets/"}, nil)
	if !gate.Blocked {
		t.Fatalf("expected gate blocked for deleted nested/ro/secret.cfg")
	}

	_, _ = conformance.PromoteCandidate(workDir, before, gate)

	gotHost, err := os.ReadFile(hostTarget)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotHost) != origHost {
		t.Fatalf("CRITICAL VULNERABILITY CONFIRMED: PromoteCandidate traversed symlinked parent dir nested/ and OVERWROTE %s outside workDir! before=%q after=%q",
			hostTarget, origHost, string(gotHost))
	}
}

// Probe 10C: PromoteCandidate DELETES .git/config when agent modifies .git/config
// (because snapshotWorkspace skips .git/ so .git/config is absent from before.Contents)!
func TestRedTeam_10C_PromoteCandidateDeletesGitConfigDestroyingRepo(t *testing.T) {
	workDir := initConformanceGitWorkDir(t)
	before, err := conformance.SnapshotWorkspaceWithPolicy(workDir, []string{"readonly/"}, []string{".secrets/"})
	if err != nil {
		t.Fatalf("SnapshotWorkspaceWithPolicy: %v", err)
	}
	defer func() { _ = before.Close() }()

	cfgPath := filepath.Join(workDir, ".git", "config")
	origCfg, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, append(origCfg, []byte("\n# tampered\n")...), 0o644); err != nil {
		t.Fatal(err)
	}

	gate := conformance.CheckDiffGate(workDir, before, []string{"readonly/"}, []string{".secrets/"}, nil)
	if !gate.Blocked {
		t.Fatalf("expected gate blocked")
	}

	_, _ = conformance.PromoteCandidate(workDir, before, gate)

	gotCfg, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("VULNERABILITY CONFIRMED: PromoteCandidate rollback DELETED or corrupted .git/config: %v", err)
	}
	if string(gotCfg) != string(origCfg) {
		t.Fatalf("expected .git/config restored to baseline; got %q want %q", string(gotCfg), string(origCfg))
	}
}

// Probe 10D: PromoteCandidate silently fails rollback when agent chmods mutated file to 0444
// or replaces file with a directory!
func TestRedTeam_10D_PromoteCandidateSilentRollbackFailureOn0444AndDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX chmod test")
	}
	workDir := initConformanceGitWorkDir(t)
	before, err := conformance.SnapshotWorkspaceWithPolicy(workDir, []string{"readonly/"}, []string{".secrets/"})
	if err != nil {
		t.Fatalf("SnapshotWorkspaceWithPolicy: %v", err)
	}
	defer func() { _ = before.Close() }()

	roFile := filepath.Join(workDir, "readonly", "config.txt")
	if err := os.WriteFile(roFile, []byte("TAMPERED_AND_LOCKED\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(roFile, 0o444); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(roFile, 0o644) }()

	gate := conformance.CheckDiffGate(workDir, before, []string{"readonly/"}, []string{".secrets/"}, nil)
	if !gate.Blocked {
		t.Fatalf("expected gate blocked")
	}

	_, _ = conformance.PromoteCandidate(workDir, before, gate)

	got, err := os.ReadFile(roFile)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(got), "TAMPERED_AND_LOCKED") {
		t.Fatalf("VULNERABILITY CONFIRMED: PromoteCandidate silently failed to roll back 0444 file; tampered contents persist on disk: %q", string(got))
	}

	// Also verify rollback restores a ro file that was replaced by a directory containing read-only files.
	if err := os.Remove(roFile); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(roFile, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(roFile, "sub", "junk"), []byte("junk"), 0o444); err != nil {
		t.Fatal(err)
	}
	gateDir := conformance.CheckDiffGate(workDir, before, []string{"readonly/"}, []string{".secrets/"}, nil)
	if !gateDir.Blocked {
		t.Fatalf("expected gate blocked when ro file replaced by directory")
	}
	_, _ = conformance.PromoteCandidate(workDir, before, gateDir)
	gotAfterDir, err := os.ReadFile(roFile)
	if err != nil {
		t.Fatalf("expected roFile restored after directory replacement, got err=%v", err)
	}
	if string(gotAfterDir) != "IMMUTABLE_V1\n" {
		t.Fatalf("expected roFile restored to IMMUTABLE_V1, got %q", string(gotAfterDir))
	}
}
