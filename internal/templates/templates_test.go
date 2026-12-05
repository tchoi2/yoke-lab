package templates

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestChiefOfStaffTemplateOverrideAndBotProvisioning(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TAWL_HOME", tmp)

	if err := EnsureBuiltinTemplatesOnDisk(); err != nil {
		t.Fatal(err)
	}

	cosTmplDir := filepath.Join(UserTemplatesDir(), "chief-of-staff")
	for _, rel := range []string{".tawl/session.json", ".tawl/SYSTEM.md", ".tawl/COMPACT.md", "MEMORY.md", "HEARTBEAT.md", "check.sh"} {
		if _, err := os.Stat(filepath.Join(cosTmplDir, rel)); err != nil {
			t.Fatalf("expected %s in built-in template dir: %v", rel, err)
		}
	}

	// Verify verbatim 8-section MEMORY.md skeleton & zero /auto paths in SYSTEM.md
	memBytes, err := os.ReadFile(filepath.Join(cosTmplDir, "MEMORY.md"))
	if err != nil {
		t.Fatal(err)
	}
	memStr := string(memBytes)
	for _, sec := range []string{
		"# Memory",
		"## Projects / Goals",
		"## Active workers",
		"## Waiting on user",
		"## Open tasks",
		"## Watching",
		"## Reported",
		"## Decisions",
		"## Facts",
	} {
		if !strings.Contains(memStr, sec) {
			t.Fatalf("MEMORY.md missing section %q", sec)
		}
	}

	sysBytes, err := os.ReadFile(filepath.Join(cosTmplDir, ".tawl/SYSTEM.md"))
	if err != nil {
		t.Fatal(err)
	}
	sysStr := string(sysBytes)
	if strings.Contains(sysStr, "/auto/") {
		t.Fatalf("SYSTEM.md must not contain legacy /auto/ paths")
	}
	for _, want := range []string{
		"## Start of every run",
		"date -Is",
		"## Rules",
		"## Memory",
		"## Workers",
		"session_create",
		"done: ...",
		"## Stuck rules",
		"## Messages from tawl serve",
		"HEARTBEAT_OK",
	} {
		if !strings.Contains(sysStr, want) {
			t.Fatalf("SYSTEM.md missing %q", want)
		}
	}

	// Verify user directory override under $HOME/tawl/templates/chief-of-staff + custom template discovery
	if err := os.WriteFile(filepath.Join(cosTmplDir, "CUSTOM_NOTE.md"), []byte("user override active\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	customTmpl := filepath.Join(UserTemplatesDir(), "release-manager", ".tawl")
	if err := os.MkdirAll(customTmpl, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(customTmpl, "session.json"), []byte(`{
		"name": "Release Manager",
		"description": "Tracks releases and CI",
		"pinned": true,
		"reload_prompt": true,
		"memory_files": ["MEMORY.md"],
		"compact_tokens": 500000,
		"compaction_mode": "harness",
		"first_message": "Hello from Release Manager."
	}`), 0o644)

	list := ListTemplates()
	if len(list) < 2 || list[0].ID != "chief-of-staff" {
		t.Fatalf("expected chief-of-staff + release-manager templates, got %+v", list)
	}

	// Provision into bots/my-cos -> must copy override file, run git init, and create initial commit!
	botRepo := filepath.Join(UserBotsDir(), "my-cos")
	manifest, scheds, err := ProvisionBot("chief-of-staff", botRepo)
	if err != nil {
		t.Fatal(err)
	}
	if manifest.CompactTokens != 500_000 || !manifest.ReloadPrompt || manifest.CompactionMode != "harness" {
		t.Fatalf("unexpected manifest: %+v", manifest)
	}
	if manifest.FirstMessage != "Read MEMORY.md Introduce yourself briefly and ask me for the missing facts." {
		t.Fatalf("unexpected first_message: %q", manifest.FirstMessage)
	}
	if len(scheds) != 2 {
		t.Fatalf("expected 2 schedules (15m check + 2h heartbeat), got %d", len(scheds))
	}
	if _, err := os.Stat(filepath.Join(botRepo, "CUSTOM_NOTE.md")); err != nil {
		t.Fatalf("expected user template override file copied into bots/my-cos: %v", err)
	}
	logOut, err := exec.Command("git", "-C", botRepo, "log", "--oneline", "-n", "1").CombinedOutput()
	if err != nil || !strings.Contains(string(logOut), "initialize chief-of-staff bot workspace") {
		t.Fatalf("expected git init + initial commit in %s, got err=%v out=%s", botRepo, err, string(logOut))
	}
}
