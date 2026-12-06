package compact

import (
	"strings"
	"testing"

	"github.com/tchoi2/tawl/internal/store"
)

func TestBuildMemoryFlushPromptWithTurnsIncludesTranscript(t *testing.T) {
	turns := []store.Message{
		{Role: "user", Parts: []store.MessagePart{{Text: "Migrate cluster C7 verifier to AKS"}}},
		{Role: "model", Parts: []store.MessagePart{{Text: "Captured /var/lib/cni/results/azure-eth0 layout"}}},
	}
	prompt := BuildMemoryFlushPromptWithTurns(t.TempDir(), "MEMORY.md", turns)
	if !strings.Contains(prompt, "CONVERSATION SEGMENT ABOUT TO BE COMPACTED") {
		t.Fatalf("expected transcript header in flush prompt, got: %s", prompt)
	}
	if !strings.Contains(prompt, "Migrate cluster C7 verifier to AKS") || !strings.Contains(prompt, "azure-eth0") {
		t.Fatalf("expected conversation turns inside flush prompt, got: %s", prompt)
	}
}
