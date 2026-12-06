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

func TestRenderTranscriptBoundsOversizedHistory(t *testing.T) {
	chunk := strings.Repeat("x", 1800)
	var turns []store.Message
	for i := 0; i < 250; i++ {
		turns = append(turns, store.Message{
			Role:  "user",
			Parts: []store.MessagePart{{Text: chunk}},
		})
	}
	turns[0].Parts[0].Text = "HEAD_ANCHOR " + chunk
	turns[len(turns)-1].Parts[0].Text = chunk + " TAIL_ANCHOR"

	rendered := RenderTranscript(turns)
	if len(rendered) > MaxRenderedTranscriptBytes {
		t.Fatalf("expected rendered transcript <= %d bytes, got %d", MaxRenderedTranscriptBytes, len(rendered))
	}
	if !strings.Contains(rendered, "HEAD_ANCHOR") || !strings.Contains(rendered, "TAIL_ANCHOR") {
		t.Fatalf("expected bounded transcript to preserve both head and recent tail anchors")
	}
}
