package compact

import (
	"bytes"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadCompactGuideAndFlushPromptRefuseUnsafePaths(t *testing.T) {
	victimDir := t.TempDir()
	victimPath := filepath.Join(victimDir, "secret.txt")
	const canary = "VICTIM-COMPACT-CANARY"
	if err := os.WriteFile(victimPath, []byte(canary+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	wsDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(wsDir, ".yoke"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, ".yoke", "COMPACT.md"), []byte("custom workspace guide"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victimPath, filepath.Join(wsDir, "escape.md")); err != nil {
		t.Fatal(err)
	}
	relEscape, err := filepath.Rel(wsDir, victimPath)
	if err != nil {
		t.Fatal(err)
	}

	for _, bad := range []string{victimPath, relEscape, "escape.md"} {
		guide := LoadCompactGuide(wsDir, bad)
		if strings.Contains(guide, canary) {
			t.Fatalf("LoadCompactGuide leaked victim content for %q", bad)
		}
		if guide != defaultCompactGuide {
			t.Fatalf("LoadCompactGuide(%q) should fall back to defaultCompactGuide", bad)
		}
		flush := BuildMemoryFlushPrompt(wsDir, bad, bad)
		if strings.Contains(flush, canary) || strings.Contains(flush, bad) {
			t.Fatalf("BuildMemoryFlushPrompt leaked unsafe path/content for %q: %s", bad, flush)
		}
		if !strings.Contains(flush, `"MEMORY.md"`) {
			t.Fatalf("expected unsafe memoryFile to fall back to MEMORY.md in flush prompt: %s", flush)
		}
	}

	if got := LoadCompactGuide(wsDir, ".yoke/COMPACT.md"); got != "custom workspace guide" {
		t.Fatalf("expected valid relative compact guide, got %q", got)
	}
}

func TestIgnoredCompactPromptWarnsOncePerPath(t *testing.T) {
	wsDir := t.TempDir()
	badPath := "../unique-warn-once-compact.md"

	var buf bytes.Buffer
	origOut := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(origOut)

	for i := 0; i < 5; i++ {
		_ = LoadCompactGuide(wsDir, badPath)
	}

	got := strings.Count(buf.String(), badPath)
	if got != 1 {
		t.Fatalf("expected warning for %q to be logged exactly once across repeated calls, got %d (log=%q)", badPath, got, buf.String())
	}
}
