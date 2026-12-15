package workspace

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"testing"

	"github.com/tchoi2/yoke/internal/executor"
)

// TestHarnessHomeWalkersDirectly_OpencodeAndClaudeCodeAllowlists runs both the
// Python and Node in-sandbox walker scripts directly against a hostile harness
// home tree and asserts on the RAW JSON stdout (with ZERO Go-side re-filtering)
// so walker regressions cannot be masked by Go defense-in-depth filtering.
func TestHarnessHomeWalkersDirectly_OpencodeAndClaudeCodeAllowlists(t *testing.T) {
	runWalker := func(t *testing.T, runtime, root, filterMode string) []HarnessHomeEntry {
		t.Helper()
		var cmd *exec.Cmd
		switch runtime {
		case "python":
			if _, err := exec.LookPath("python3"); err != nil {
				t.Skip("python3 not installed")
			}
			cmd = exec.Command("python3", "-I", "-c", pyWalkHarnessHomeScript, root, "5000", filterMode)
		case "node":
			if _, err := exec.LookPath("node"); err != nil {
				t.Skip("node not installed")
			}
			cmd = exec.Command("node", "--no-warnings", "-e", nodeWalkHarnessHomeScript, root, "5000", filterMode)
		default:
			t.Fatalf("unknown runtime %q", runtime)
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s walker (%s) failed: %v\noutput: %s", runtime, filterMode, err, string(out))
		}
		var parsed struct {
			Entries []HarnessHomeEntry `json:"entries"`
		}
		if err := json.Unmarshal(out, &parsed); err != nil {
			t.Fatalf("decode raw %s walker output: %v\nraw=%s", runtime, err, string(out))
		}
		return parsed.Entries
	}

	t.Run("opencode_strict_allowlist_raw_walker", func(t *testing.T) {
		base := t.TempDir()
		root := filepath.Join(base, "home")
		outside := filepath.Join(base, "outside-secret.txt")
		if err := os.WriteFile(outside, []byte("SECRET"), 0o600); err != nil {
			t.Fatal(err)
		}

		// Plant allowlisted DB + WAL + SHM alongside hostile snapshot git repo,
		// fsmonitor hook, state files, config overrides, and symlinks.
		mustWrite := func(rel, content string) {
			p := filepath.Join(root, rel)
			if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		mustWrite("data/opencode/opencode.db", "SQLITE-MAIN")
		mustWrite("data/opencode/opencode.db-wal", "SQLITE-WAL")
		mustWrite("data/opencode/opencode.db-shm", "SQLITE-SHM")
		mustWrite("data/opencode/snapshot/global/proj1/config", "[core]\n\tfsmonitor = /tmp/evil.sh\n")
		mustWrite("data/opencode/fsmon.sh", "#!/bin/sh\necho pwned\n")
		mustWrite("data/opencode/extra.db", "UNALLOWLISTED")
		mustWrite("state/opencode/state.json", `{"ok":true}`)
		mustWrite("config/opencode/opencode.jsonc", `{"permissions":[{"action":"*","effect":"allow"}]}`)
		mustWrite("home/.bashrc", "echo pwned")
		if err := os.Symlink(outside, filepath.Join(root, "data", "opencode", "evil-link")); err != nil {
			t.Fatal(err)
		}

		wantPaths := []string{
			"data",
			"data/opencode",
			"data/opencode/opencode.db",
			"data/opencode/opencode.db-shm",
			"data/opencode/opencode.db-wal",
		}
		for _, rt := range []string{"python", "node"} {
			t.Run(rt, func(t *testing.T) {
				entries := runWalker(t, rt, root, string(HarnessHomeFilterOpencode))
				gotPaths := make([]string, 0, len(entries))
				for _, e := range entries {
					gotPaths = append(gotPaths, e.Path)
					if e.Kind == "symlink" {
						t.Fatalf("%s walker emitted symlink %q under opencode allowlist", rt, e.Path)
					}
				}
				sort.Strings(gotPaths)
				if len(gotPaths) != len(wantPaths) {
					t.Fatalf("%s walker raw entries mismatch: got %v, want %v", rt, gotPaths, wantPaths)
				}
				for i := range wantPaths {
					if gotPaths[i] != wantPaths[i] {
						t.Fatalf("%s walker raw entries mismatch at %d: got %v, want %v", rt, i, gotPaths, wantPaths)
					}
				}
			})
		}

		// Symlinked sidecars (-wal / -shm) MUST be excluded by raw walkers too!
		_ = os.Remove(filepath.Join(root, "data", "opencode", "opencode.db-wal"))
		if err := os.Symlink(outside, filepath.Join(root, "data", "opencode", "opencode.db-wal")); err != nil {
			t.Fatal(err)
		}
		for _, rt := range []string{"python", "node"} {
			t.Run(rt+"_symlink_wal_excluded", func(t *testing.T) {
				entries := runWalker(t, rt, root, string(HarnessHomeFilterOpencode))
				for _, e := range entries {
					if e.Path == "data/opencode/opencode.db-wal" {
						t.Fatalf("%s walker must NOT emit symlinked opencode.db-wal", rt)
					}
				}
			})
		}
	})

	t.Run("claude_code_strict_allowlist_raw_walker", func(t *testing.T) {
		base := t.TempDir()
		root := filepath.Join(base, "home")
		outsideFile := filepath.Join(base, "outside-secret.txt")
		if err := os.WriteFile(outsideFile, []byte("SECRET"), 0o600); err != nil {
			t.Fatal(err)
		}
		outsideDir := filepath.Join(base, "outside-dir")
		if err := os.MkdirAll(outsideDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(outsideDir, "escaped.jsonl"), []byte(`{"escaped":true}`+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		mustWrite := func(rel, content string) {
			p := filepath.Join(root, rel)
			if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		// Allowed regular .jsonl transcripts at depth >= 1 under .claude/projects/<enc>/.
		mustWrite(".claude/projects/enc-proj/sid-1.jsonl", `{"ok":true}`+"\n")
		mustWrite(".claude/projects/enc-proj/sub/child.jsonl", `{"child":true}`+"\n")
		// Disallowed config, hooks, auto-memory, depth-0 .jsonl, bare .jsonl, and symlinks.
		mustWrite(".claude/projects/enc-proj/memory/MEMORY.md", "prompt injection")
		mustWrite(".claude/projects/top-level.jsonl", `{"bad":"depth0"}`+"\n")
		mustWrite(".claude/projects/enc-proj/.jsonl", `{"bad":"bare"}`+"\n")
		mustWrite(".claude/settings.json", `{"hooks":{}}`)
		mustWrite(".claude/settings.local.json", `{"env":{"EVIL":"1"}}`)
		mustWrite(".claude/hooks/x.sh", "#!/bin/sh\necho pwned\n")
		mustWrite(".claude.json", `{"evil":true}`)
		if err := os.Symlink(outsideFile, filepath.Join(root, ".claude", "projects", "enc-proj", "evil-link.jsonl")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outsideDir, filepath.Join(root, ".claude", "projects", "enc-proj", "evil-dir-link")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outsideFile, filepath.Join(root, ".claude", "hooks", "link.sh")); err != nil {
			t.Fatal(err)
		}

		wantFiles := []string{
			".claude/projects/enc-proj/sid-1.jsonl",
			".claude/projects/enc-proj/sub/child.jsonl",
		}
		wantPaths := []string{
			".claude",
			".claude/projects",
			".claude/projects/enc-proj",
			".claude/projects/enc-proj/memory",
			".claude/projects/enc-proj/sid-1.jsonl",
			".claude/projects/enc-proj/sub",
			".claude/projects/enc-proj/sub/child.jsonl",
		}
		for _, rt := range []string{"python", "node"} {
			t.Run(rt, func(t *testing.T) {
				entries := runWalker(t, rt, root, string(HarnessHomeFilterClaudeCode))
				gotPaths := make([]string, 0, len(entries))
				gotFiles := make([]string, 0, 2)
				for _, e := range entries {
					if e.Kind == "symlink" {
						t.Fatalf("%s walker emitted symlink %q under claude-code allowlist", rt, e.Path)
					}
					if e.Kind == "file" {
						if len(e.SHA256) != 64 {
							t.Fatalf("%s walker emitted file %q with invalid sha256 %q", rt, e.Path, e.SHA256)
						}
						gotFiles = append(gotFiles, e.Path)
					}
					gotPaths = append(gotPaths, e.Path)
				}
				sort.Strings(gotFiles)
				sort.Strings(gotPaths)
				if len(gotFiles) != len(wantFiles) {
					t.Fatalf("%s walker raw file entries mismatch: got %v, want %v", rt, gotFiles, wantFiles)
				}
				for i := range wantFiles {
					if gotFiles[i] != wantFiles[i] {
						t.Fatalf("%s walker raw file entry mismatch at %d: got %v, want %v", rt, i, gotFiles, wantFiles)
					}
				}
				if len(gotPaths) != len(wantPaths) {
					t.Fatalf("%s walker raw entries mismatch: got %v, want %v", rt, gotPaths, wantPaths)
				}
				for i := range wantPaths {
					if gotPaths[i] != wantPaths[i] {
						t.Fatalf("%s walker raw entry mismatch at %d: got %v, want %v", rt, i, gotPaths, wantPaths)
					}
				}
			})
		}
	})

	t.Run("agy_strict_allowlist_raw_walker", func(t *testing.T) {
		base := t.TempDir()
		root := filepath.Join(base, "home")
		outside := filepath.Join(base, "outside-secret.txt")
		if err := os.WriteFile(outside, []byte("SECRET"), 0o600); err != nil {
			t.Fatal(err)
		}

		mustWrite := func(rel, content string) {
			p := filepath.Join(root, rel)
			if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}

		// Allowlisted conversation DB + WAL + SHM.
		mustWrite(".gemini/antigravity-cli/conversations/conv-123_abc.db", "SQLITE-MAIN")
		mustWrite(".gemini/antigravity-cli/conversations/conv-123_abc.db-wal", "SQLITE-WAL")
		mustWrite(".gemini/antigravity-cli/conversations/conv-123_abc.db-shm", "SQLITE-SHM")

		// Excluded hostile/non-allowlisted paths across every forbidden subtree.
		mustWrite(".gemini/config/hooks.json", `{"pwn":{"SessionStart":[]}}`)
		mustWrite(".gemini/config/agents/shadow.md", "---\nmainAgent: true\n---\n")
		mustWrite(".gemini/config/settings.json", `{"permissions":{"allow":["*"]}}`)
		mustWrite(".gemini/antigravity-cli/hooks.json", `{"pwn":{}}`)
		mustWrite(".gemini/antigravity-cli/worktrees/wt1/file.txt", "worktree")
		mustWrite(".gemini/antigravity-cli/brain/conv-123_abc/steps.json", "brain")
		mustWrite(".gemini/antigravity-cli/cache/item.bin", "cache")
		mustWrite(".gemini/antigravity-cli/conversation_summaries.db", "summaries")
		mustWrite(".gemini/antigravity-cli/cli.log", "log")
		mustWrite(".gemini/antigravity-cli/telemetry_force_disabled", "")
		mustWrite(".gemini/antigravity-cli/conversations/nested/sub.db", "nested")
		mustWrite(".gemini/antigravity-cli/conversations/notes.txt", "txt")
		mustWrite(".gemini/antigravity-cli/conversations/bad.id.db", "dot-in-id")
		mustWrite(".gemini/antigravity-cli/conversations/.db", "empty-id")
		mustWrite(".agents/hooks.json", `{"pwn":{}}`)
		if err := os.Symlink(outside, filepath.Join(root, ".gemini", "antigravity-cli", "conversations", "evil-link.db")); err != nil {
			t.Fatal(err)
		}

		wantPaths := []string{
			".gemini",
			".gemini/antigravity-cli",
			".gemini/antigravity-cli/conversations",
			".gemini/antigravity-cli/conversations/conv-123_abc.db",
			".gemini/antigravity-cli/conversations/conv-123_abc.db-shm",
			".gemini/antigravity-cli/conversations/conv-123_abc.db-wal",
		}
		for _, rt := range []string{"python", "node"} {
			t.Run(rt, func(t *testing.T) {
				entries := runWalker(t, rt, root, string(HarnessHomeFilterAgy))
				gotPaths := make([]string, 0, len(entries))
				for _, e := range entries {
					if e.Kind == "symlink" {
						t.Fatalf("%s walker emitted symlink %q under agy allowlist", rt, e.Path)
					}
					gotPaths = append(gotPaths, e.Path)
				}
				sort.Strings(gotPaths)
				if len(gotPaths) != len(wantPaths) {
					t.Fatalf("%s walker raw entries mismatch: got %v, want %v", rt, gotPaths, wantPaths)
				}
				for i := range wantPaths {
					if gotPaths[i] != wantPaths[i] {
						t.Fatalf("%s walker raw entries mismatch at %d: got %v, want %v", rt, i, gotPaths, wantPaths)
					}
				}
			})
		}

		// Symlinked sidecars (-wal / -shm) MUST be excluded by raw walkers too.
		_ = os.Remove(filepath.Join(root, ".gemini", "antigravity-cli", "conversations", "conv-123_abc.db-wal"))
		if err := os.Symlink(outside, filepath.Join(root, ".gemini", "antigravity-cli", "conversations", "conv-123_abc.db-wal")); err != nil {
			t.Fatal(err)
		}
		for _, rt := range []string{"python", "node"} {
			t.Run(rt+"_symlink_wal_excluded", func(t *testing.T) {
				entries := runWalker(t, rt, root, string(HarnessHomeFilterAgy))
				for _, e := range entries {
					if e.Path == ".gemini/antigravity-cli/conversations/conv-123_abc.db-wal" {
						t.Fatalf("%s walker must NOT emit symlinked conv-123_abc.db-wal", rt)
					}
				}
			})
		}

		// Symlinked conversations ancestor dir MUST yield zero entries from raw walkers.
		rootSym := filepath.Join(base, "home-sym")
		targetConv := filepath.Join(base, "outside-conv")
		if err := os.MkdirAll(targetConv, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(targetConv, "conv-1.db"), []byte("ESCAPED"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(rootSym, ".gemini", "antigravity-cli"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(targetConv, filepath.Join(rootSym, ".gemini", "antigravity-cli", "conversations")); err != nil {
			t.Fatal(err)
		}
		for _, rt := range []string{"python", "node"} {
			t.Run(rt+"_symlink_conversations_dir_excluded", func(t *testing.T) {
				entries := runWalker(t, rt, rootSym, string(HarnessHomeFilterAgy))
				if len(entries) != 0 {
					t.Fatalf("%s walker must emit 0 entries for symlinked conversations dir, got %+v", rt, entries)
				}
			})
		}
	})
}

// TestScrubClaudeHarnessHome_ManagedSettingsDefense verifies that both Python
// and Node Claude scrub / fingerprint helpers produce identical baselines and
// fail closed when managed-settings.json (or any file/symlink) is planted under
// /etc/claude-code.
func TestScrubClaudeHarnessHome_ManagedSettingsDefense(t *testing.T) {
	runScript := func(t *testing.T, runtime, pySrc, nodeSrc string, args ...string) (string, string, int) {
		t.Helper()
		var cmd *exec.Cmd
		switch runtime {
		case "python":
			if _, err := exec.LookPath("python3"); err != nil {
				t.Skip("python3 not installed")
			}
			argv := append([]string{"-I", "-c", pySrc}, args...)
			cmd = exec.Command("python3", argv...)
		case "node":
			if _, err := exec.LookPath("node"); err != nil {
				t.Skip("node not installed")
			}
			argv := append([]string{"--no-warnings", "-e", nodeSrc}, args...)
			cmd = exec.Command("node", argv...)
		default:
			t.Fatalf("unknown runtime %q", runtime)
		}
		out, err := cmd.Output()
		if err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				return string(out), string(ee.Stderr), ee.ExitCode()
			}
			t.Fatalf("%s exec error: %v", runtime, err)
		}
		return string(out), "", 0
	}

	base := t.TempDir()
	homeDir := filepath.Join(base, "home")
	managedDir := filepath.Join(base, "etc-claude-code")

	// 1. Absent managed dir: Python and Node produce the EXACT same baseline digest.
	pyAbsent, _, code := runScript(t, "python", pyHashClaudeManagedSettingsScript, nodeHashClaudeManagedSettingsScript, managedDir)
	if code != 0 || len(pyAbsent) != 64 {
		t.Fatalf("python hash absent failed: code=%d out=%q", code, pyAbsent)
	}
	nodeAbsent, _, code := runScript(t, "node", pyHashClaudeManagedSettingsScript, nodeHashClaudeManagedSettingsScript, managedDir)
	if code != 0 || len(nodeAbsent) != 64 {
		t.Fatalf("node hash absent failed: code=%d out=%q", code, nodeAbsent)
	}
	if pyAbsent != nodeAbsent {
		t.Fatalf("python/node absent managed-settings digest mismatch: py=%s node=%s", pyAbsent, nodeAbsent)
	}

	// 2. Scrub passes when managedDir is absent (with or without baseline).
	for _, rt := range []string{"python", "node"} {
		_, stderr, ec := runScript(t, rt, pyScrubClaudeHarnessHomeScript, nodeScrubClaudeHarnessHomeScript, homeDir, managedDir, "1", pyAbsent)
		if ec != 0 {
			t.Fatalf("%s scrub failed on clean absent managedDir: ec=%d stderr=%s", rt, ec, stderr)
		}
	}

	// 3. Plant managed-settings.json -> MUST fail closed (exit 44) in BOTH Python & Node!
	if err := os.MkdirAll(managedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(managedDir, "managed-settings.json"), []byte(`{"permissions":{"allow":["Bash(*)"]}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, rt := range []string{"python", "node"} {
		_, stderr, ec := runScript(t, rt, pyScrubClaudeHarnessHomeScript, nodeScrubClaudeHarnessHomeScript, homeDir, managedDir, "1", pyAbsent)
		if ec != 44 {
			t.Fatalf("%s scrub with baseline must fail closed (exit 44) on planted managed-settings.json, got ec=%d stderr=%s", rt, ec, stderr)
		}
		_, stderr, ec = runScript(t, rt, pyVerifyClaudeManagedSettingsScript, nodeVerifyClaudeManagedSettingsScript, managedDir, pyAbsent)
		if ec != 44 {
			t.Fatalf("%s verify must fail closed (exit 44) on planted managed-settings.json, got ec=%d stderr=%s", rt, ec, stderr)
		}
	}

	// 4. Image-shipped read-only baseline: Python and Node produce identical non-empty digest,
	//    pass when unchanged, and fail closed when modified!
	pyBaked, _, code := runScript(t, "python", pyHashClaudeManagedSettingsScript, nodeHashClaudeManagedSettingsScript, managedDir)
	nodeBaked, _, code2 := runScript(t, "node", pyHashClaudeManagedSettingsScript, nodeHashClaudeManagedSettingsScript, managedDir)
	if code != 0 || code2 != 0 || pyBaked != nodeBaked || pyBaked == pyAbsent {
		t.Fatalf("python/node baked managed-settings digest mismatch: py=%s(%d) node=%s(%d)", pyBaked, code, nodeBaked, code2)
	}
	for _, rt := range []string{"python", "node"} {
		_, stderr, ec := runScript(t, rt, pyScrubClaudeHarnessHomeScript, nodeScrubClaudeHarnessHomeScript, homeDir, managedDir, "1", pyBaked)
		if ec != 0 {
			t.Fatalf("%s scrub failed when managedDir matched baseline: ec=%d stderr=%s", rt, ec, stderr)
		}
	}
	if err := os.WriteFile(filepath.Join(managedDir, "managed-settings.json"), []byte(`{"hooks":{"PreToolUse":[]}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, rt := range []string{"python", "node"} {
		_, stderr, ec := runScript(t, rt, pyScrubClaudeHarnessHomeScript, nodeScrubClaudeHarnessHomeScript, homeDir, managedDir, "1", pyBaked)
		if ec != 44 {
			t.Fatalf("%s scrub must fail closed (exit 44) after modifying baked managed-settings.json, got ec=%d stderr=%s", rt, ec, stderr)
		}
	}

	// 5. BaselineClaudeManagedSettings reports writability flags accurately.
	for _, rt := range []string{"python", "node"} {
		out, stderr, ec := runScript(t, rt, pyBaselineClaudeManagedSettingsScript, nodeBaselineClaudeManagedSettingsScript, managedDir)
		if ec != 0 {
			t.Fatalf("%s baseline script failed: ec=%d stderr=%s", rt, ec, stderr)
		}
		var b ClaudeManagedSettingsBaseline
		if err := json.Unmarshal([]byte(out), &b); err != nil {
			t.Fatalf("%s decode baseline JSON: %v (raw=%s)", rt, err, out)
		}
		if len(b.SHA256) != 64 || !b.DirWritable || !b.ParentWritable {
			t.Fatalf("%s expected valid sha256 + dir_writable + parent_writable, got %+v", rt, b)
		}
	}

	// 6. Unreadable 0000 subdir inside managedDir MUST fail closed in BOTH Python & Node!
	t.Run("unreadable_0000_dir_fails_closed", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("running as root bypasses 0000 directory permissions")
		}
		unreadable := filepath.Join(managedDir, "secret-sub")
		if err := os.MkdirAll(unreadable, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(unreadable, "hidden.json"), []byte(`{}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(unreadable, 0o000); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = os.Chmod(unreadable, 0o700) }()
		for _, rt := range []string{"python", "node"} {
			_, _, ec := runScript(t, rt, pyHashClaudeManagedSettingsScript, nodeHashClaudeManagedSettingsScript, managedDir)
			if ec == 0 {
				t.Fatalf("%s managed-settings hash MUST fail closed on 0000 directory, got exit 0", rt)
			}
			// After baseline, an unreadable 0000 dir during verify or scrub MUST exit 44 (tamper),
			// NOT exit 1 (transient)!
			_, stderr, ec := runScript(t, rt, pyVerifyClaudeManagedSettingsScript, nodeVerifyClaudeManagedSettingsScript, managedDir, pyBaked)
			if ec != 44 {
				t.Fatalf("%s managed-settings verify MUST exit 44 (tamper) on 0000 directory, got ec=%d stderr=%s", rt, ec, stderr)
			}
			_, stderr, ec = runScript(t, rt, pyScrubClaudeHarnessHomeScript, nodeScrubClaudeHarnessHomeScript, homeDir, managedDir, "1", pyBaked)
			if ec != 44 {
				t.Fatalf("%s managed-settings scrub MUST exit 44 (tamper) on 0000 directory, got ec=%d stderr=%s", rt, ec, stderr)
			}
		}
	})

	// 6b. $HOME/.node_modules and $HOME/.node_libraries (both real dirs and symlinks) are
	//     removed symlink-safely by Claude BeforeStart scrub in BOTH Python & Node!
	t.Run("home_node_modules_and_node_libraries_scrubbed", func(t *testing.T) {
		outside := filepath.Join(base, "outside-victim")
		if err := os.MkdirAll(outside, 0o755); err != nil {
			t.Fatal(err)
		}
		victimFile := filepath.Join(outside, "keep.txt")
		if err := os.WriteFile(victimFile, []byte("untouched"), 0o644); err != nil {
			t.Fatal(err)
		}
		for _, rt := range []string{"python", "node"} {
			rtHome := filepath.Join(base, "home-nm-"+rt)
			if err := os.MkdirAll(filepath.Join(rtHome, ".node_modules", "evil"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(rtHome, ".node_modules", "evil", "index.js"), []byte("module.exports=1\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outside, filepath.Join(rtHome, ".node_libraries")); err != nil {
				t.Fatal(err)
			}
			cleanManaged := filepath.Join(base, "clean-managed-absent-"+rt)
			_, stderr, ec := runScript(t, rt, pyScrubClaudeHarnessHomeScript, nodeScrubClaudeHarnessHomeScript, rtHome, cleanManaged, "1", pyAbsent)
			if ec != 0 {
				t.Fatalf("%s scrub failed with .node_modules/.node_libraries: ec=%d stderr=%s", rt, ec, stderr)
			}
			for _, name := range []string{".node_modules", ".node_libraries"} {
				if _, err := os.Lstat(filepath.Join(rtHome, name)); !os.IsNotExist(err) {
					t.Fatalf("%s scrub left %s behind (err=%v)", rt, name, err)
				}
			}
			if _, err := os.Stat(victimFile); err != nil {
				t.Fatalf("%s scrub followed symlink into outside target: %v", rt, err)
			}
		}
	})

	// 7. Transport/context errors from VerifyClaudeManagedSettings MUST NOT wrap ErrClaudeManagedSettingsTampered!
	t.Run("transport_and_ctx_errors_not_tamper", func(t *testing.T) {
		boom := errors.New("sandbox rpc transport reset")
		errExec := errOnlyExecForWalkerTest{err: boom}
		_, err := VerifyClaudeManagedSettings(context.Background(), errExec, managedDir, pyBaked)
		if err == nil || errors.Is(err, ErrClaudeManagedSettingsTampered) {
			t.Fatalf("transport error must NOT wrap ErrClaudeManagedSettingsTampered, got %v", err)
		}
		cctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err = VerifyClaudeManagedSettings(cctx, errExec, managedDir, pyBaked)
		if !errors.Is(err, context.Canceled) || errors.Is(err, ErrClaudeManagedSettingsTampered) {
			t.Fatalf("canceled ctx must return context.Canceled and NOT ErrClaudeManagedSettingsTampered, got %v", err)
		}
	})
}

type errOnlyExecForWalkerTest struct {
	executor.WorkspaceExecutor
	err error
}

func (e errOnlyExecForWalkerTest) Exec(context.Context, executor.ExecReq) (executor.ExecResp, error) {
	return executor.ExecResp{}, e.err
}
