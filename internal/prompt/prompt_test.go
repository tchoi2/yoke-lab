package prompt

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tchoi2/tawl/internal/store"
)

func TestAssembleAndTailDelta(t *testing.T) {
	tmp := t.TempDir()
	_ = os.WriteFile(filepath.Join(tmp, "AGENTS.md"), []byte("Rule 1: test first"), 0o600)
	sub := filepath.Join(tmp, "app")
	_ = os.MkdirAll(filepath.Join(sub, ".tawl", "skills", "demo"), 0o700)
	_ = os.WriteFile(filepath.Join(sub, ".tawl", "SYSTEM.md"), []byte("Custom CoS System Prompt"), 0o600)
	_ = os.WriteFile(filepath.Join(sub, ".tawl", "skills", "demo", "SKILL.md"), []byte("---\nname: demo\ndescription: Demo skill\n---\nFull body not in index"), 0o600)
	_ = os.WriteFile(filepath.Join(sub, "MEMORY.md"), []byte("Initial memory v1"), 0o600)

	asm := Assemble(sub, store.KindBot, "MEMORY.md")
	if !strings.Contains(asm.SystemPrompt, "Custom CoS System Prompt") {
		t.Fatal("missing SYSTEM.md override")
	}
	if !strings.Contains(asm.SystemPrompt, "Rule 1: test first") {
		t.Fatal("missing upward AGENTS.md")
	}
	if !strings.Contains(asm.SystemPrompt, "- demo (") || strings.Contains(asm.SystemPrompt, "Full body not in index") {
		t.Fatalf("lazy skill index broken: %s", asm.SystemPrompt)
	}

	// Unchanged MEMORY.md -> empty tail delta (100% cache preserved!)
	delta, h := MemoryTailDelta(sub, "MEMORY.md", asm.MemorySHA256)
	if delta != "" || h != asm.MemorySHA256 {
		t.Fatalf("expected empty delta on unchanged file, got %q", delta)
	}

	// Modified MEMORY.md -> tail delta emitted!
	_ = os.WriteFile(filepath.Join(sub, "MEMORY.md"), []byte("Updated memory v2"), 0o600)
	delta2, h2 := MemoryTailDelta(sub, "MEMORY.md", h)
	if !strings.Contains(delta2, "Updated memory v2") || h2 == h {
		t.Fatalf("expected memory_reloaded block, got %q", delta2)
	}

	// Subagents (AssembleSubagent) and KindWorker in a bot dir must NOT inherit the bot's .tawl/SYSTEM.md persona!
	_ = os.WriteFile(filepath.Join(sub, ".tawl", "session.json"), []byte(`{"name":"CoS"}`), 0o600)
	subAsm := AssembleSubagent(sub)
	if strings.Contains(subAsm.SystemPrompt, "Custom CoS System Prompt") {
		t.Fatalf("subagent must not inherit parent bot SYSTEM.md: %s", subAsm.SystemPrompt)
	}
	workerAsm := Assemble(sub, store.KindWorker, "")
	if strings.Contains(workerAsm.SystemPrompt, "Custom CoS System Prompt") {
		t.Fatalf("worker in bot dir must not inherit bot SYSTEM.md: %s", workerAsm.SystemPrompt)
	}
}
