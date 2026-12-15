package workspace

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"testing"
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
		mustWrite := func(rel, content string) {
			p := filepath.Join(root, rel)
			if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		mustWrite(".claude/projects/p1/ses.jsonl", `{"ok":true}`+"\n")
		mustWrite(".claude/projects/p1/memory/MEMORY.md", "prompt injection")
		mustWrite(".claude/settings.json", `{"hooks":{}}`)
		mustWrite(".claude.json", `{"evil":true}`)

		wantPaths := []string{
			".claude",
			".claude/projects",
			".claude/projects/p1",
			".claude/projects/p1/memory",
			".claude/projects/p1/ses.jsonl",
		}
		for _, rt := range []string{"python", "node"} {
			t.Run(rt, func(t *testing.T) {
				entries := runWalker(t, rt, root, string(HarnessHomeFilterClaudeCode))
				gotPaths := make([]string, 0, len(entries))
				for _, e := range entries {
					if e.Kind == "file" && e.Path != ".claude/projects/p1/ses.jsonl" {
						t.Fatalf("%s walker emitted non-allowlisted file %q", rt, e.Path)
					}
					gotPaths = append(gotPaths, e.Path)
				}
				sort.Strings(gotPaths)
				if len(gotPaths) != len(wantPaths) {
					t.Fatalf("%s walker raw entries mismatch: got %v, want %v", rt, gotPaths, wantPaths)
				}
			})
		}
	})
}
