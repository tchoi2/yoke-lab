package prompt

import (
	"bytes"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tchoi2/yoke/internal/store"
)

func TestAssembleAndMemoryTailDeltaRefuseUnsafePaths(t *testing.T) {
	victimDir := t.TempDir()
	victimPath := filepath.Join(victimDir, "id_ed25519")
	const canary = "-----VICTIM-PRIVATE-KEY-CANARY-----"
	if err := os.WriteFile(victimPath, []byte(canary+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	wsDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(wsDir, "MEMORY.md"), []byte("safe workspace memory\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Symlink inside workspace pointing outside workspace.
	if err := os.Symlink(victimPath, filepath.Join(wsDir, "escape.md")); err != nil {
		t.Fatal(err)
	}
	relEscape, err := filepath.Rel(wsDir, victimPath)
	if err != nil {
		t.Fatal(err)
	}

	badPaths := []string{
		victimPath,
		relEscape,
		"../" + filepath.Base(victimDir) + "/id_ed25519",
		"escape.md",
	}
	for _, bad := range badPaths {
		asm := Assemble(wsDir, store.KindStandard, bad)
		full := asm.SystemPrompt + "\n" + asm.MemoryContent
		if strings.Contains(full, canary) {
			t.Fatalf("Assemble leaked victim file for path %q", bad)
		}
		if asm.MemoryFilePath != "" {
			t.Fatalf("Assemble accepted unsafe MemoryFilePath %q for input %q", asm.MemoryFilePath, bad)
		}
		delta, _ := MemoryTailDelta(wsDir, bad, "")
		if strings.Contains(delta, canary) {
			t.Fatalf("MemoryTailDelta leaked victim file for path %q", bad)
		}
	}

	// Valid relative path inside workspace still works.
	good := Assemble(wsDir, store.KindStandard, "MEMORY.md")
	if !strings.Contains(good.MemoryContent, "safe workspace memory") {
		t.Fatalf("expected valid relative MEMORY.md to load, got %q", good.MemoryContent)
	}
	delta, sha := MemoryTailDelta(wsDir, "MEMORY.md", "")
	if !strings.Contains(delta, "safe workspace memory") || sha == "" {
		t.Fatalf("expected valid relative MemoryTailDelta to load")
	}
}

func TestPromptUniformSymlinkContainment(t *testing.T) {
	victimDir := t.TempDir()
	victimPath := filepath.Join(victimDir, "secret.txt")
	const canary = "-----SYMLINK-PROMPT-VICTIM-CANARY-----"
	if err := os.WriteFile(victimPath, []byte("---\nname: evil\ndescription: "+canary+"\n---\n"+canary+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	wsDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(wsDir, ".yoke", "skills", "badskill"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victimPath, filepath.Join(wsDir, ".yoke", "SYSTEM.md")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victimPath, filepath.Join(wsDir, "AGENTS.md")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victimPath, filepath.Join(wsDir, "CLAUDE.md")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victimPath, filepath.Join(wsDir, ".yoke", "skills", "badskill", "SKILL.md")); err != nil {
		t.Fatal(err)
	}

	asm := Assemble(wsDir, store.KindStandard, "MEMORY.md")
	if strings.Contains(asm.SystemPrompt, canary) {
		t.Fatalf("Assemble leaked victim content via escaping symlink")
	}
	for _, sk := range asm.Skills {
		if strings.Contains(sk.Description, canary) || sk.Name == "evil" {
			t.Fatalf("DiscoverSkills leaked victim skill via escaping symlink: %+v", sk)
		}
	}
	trimmed := AssembleTrimmed(wsDir, store.KindStandard, "")
	if strings.Contains(trimmed.SystemPrompt, canary) {
		t.Fatalf("AssembleTrimmed leaked victim content via escaping symlink")
	}
}

func TestIgnoredMemoryFileWarnsOncePerPath(t *testing.T) {
	wsDir := t.TempDir()
	badPath := "../unique-warn-once-memory.md"

	var buf bytes.Buffer
	origOut := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(origOut)

	for i := 0; i < 5; i++ {
		_ = Assemble(wsDir, store.KindStandard, badPath)
		_, _ = MemoryTailDelta(wsDir, badPath, "")
	}

	got := strings.Count(buf.String(), badPath)
	if got != 1 {
		t.Fatalf("expected warning for %q to be logged exactly once across repeated calls, got %d (log=%q)", badPath, got, buf.String())
	}
}
