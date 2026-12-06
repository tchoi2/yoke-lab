package compact

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/tchoi2/tawl/internal/store"
)

const defaultCompactGuide = `Summarize the conversation history so far into a crisp, high-signal technical handoff:
1. Current Goal & Overall Status
2. Key Architectural Decisions, Invariants & User Preferences
3. Files Created/Edited & Verification Results
4. Active Workers, Blockers & Immediate Next Steps`

// EffectiveThreshold returns min(contextWindow * compactPercent / 100, compactTokens).
func EffectiveThreshold(contextWindow, compactPercent, compactTokens int) int {
	pctLimit := (contextWindow * compactPercent) / 100
	if compactTokens > 0 && compactTokens < pctLimit {
		return compactTokens
	}
	return pctLimit
}

// ShouldCompact evaluates whether inputTokens reached the configured threshold.
func ShouldCompact(inputTokens, contextWindow, compactPercent, compactTokens int) bool {
	if inputTokens <= 0 {
		return false
	}
	return inputTokens >= EffectiveThreshold(contextWindow, compactPercent, compactTokens)
}

// SelectTurnAlignedCut picks older messages to summarize while keeping the most recent
// keepTurnGroups complete turn_group_id groups intact (never splitting FunctionCall/FunctionResponse pairs).
func SelectTurnAlignedCut(msgs []store.Message, keepTurnGroups int) (toCompact []store.Message, toKeep []store.Message) {
	if len(msgs) <= 4 {
		return nil, msgs
	}
	if keepTurnGroups < 1 {
		keepTurnGroups = 1
	}

	// Collect distinct non-zero turn_group_ids in order
	var groups []int64
	seen := make(map[int64]bool)
	for _, m := range msgs {
		if m.TurnGroupID > 0 && !seen[m.TurnGroupID] {
			seen[m.TurnGroupID] = true
			groups = append(groups, m.TurnGroupID)
		}
	}
	if len(groups) <= keepTurnGroups {
		return nil, msgs
	}

	keepSet := make(map[int64]bool)
	for _, g := range groups[len(groups)-keepTurnGroups:] {
		keepSet[g] = true
	}

	for _, m := range msgs {
		if m.TurnGroupID > 0 && keepSet[m.TurnGroupID] {
			toKeep = append(toKeep, m)
		} else {
			toCompact = append(toCompact, m)
		}
	}
	return toCompact, toKeep
}

func LoadCompactGuide(cwd string, customPath ...string) string {
	rel := ".tawl/COMPACT.md"
	if len(customPath) > 0 && strings.TrimSpace(customPath[0]) != "" {
		rel = strings.TrimSpace(customPath[0])
	}
	p := rel
	if !filepath.IsAbs(p) {
		p = filepath.Join(cwd, p)
	}
	if b, err := os.ReadFile(p); err == nil && strings.TrimSpace(string(b)) != "" {
		return strings.TrimSpace(string(b))
	}
	return defaultCompactGuide
}

// BuildMemoryFlushPrompt builds Stage 1 of harness compaction: flushing durable state to MEMORY.md and memory/YYYY-MM-DD.md.
func BuildMemoryFlushPrompt(cwd, memoryFile string, customPath ...string) string {
	return BuildMemoryFlushPromptWithTurns(cwd, memoryFile, nil, customPath...)
}

// BuildMemoryFlushPromptWithTurns includes the rendered conversation segment about to be
// compacted so the isolated flush sub-agent can actually inspect and persist durable state.
func BuildMemoryFlushPromptWithTurns(cwd, memoryFile string, toCompact []store.Message, customPath ...string) string {
	guide := LoadCompactGuide(cwd, customPath...)
	todayLog := filepath.Join("memory", time.Now().Format("2006-01-02")+".md")
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf(`[PRE-COMPACTION MEMORY FLUSH]
Context compaction is starting. Before older turns are summarized, persist any durable state, active workers, lessons learned, or open tasks using write/edit to %q (and append daily notes to %q if appropriate).
Guidance:
%s
When finished updating memory files (or if no file edits are needed), reply briefly confirming flush completion.`, memoryFile, todayLog, guide))
	if len(toCompact) > 0 {
		sb.WriteString("\n\n--- CONVERSATION SEGMENT ABOUT TO BE COMPACTED ---\n")
		sb.WriteString(RenderTranscript(toCompact))
	}
	return sb.String()
}

// MaxRenderedTranscriptBytes bounds the rendered compaction transcript (~64k tokens)
// so pathological thousand-turn histories cannot overflow 200k/262k provider windows in Stage 1 or Stage 2.
const MaxRenderedTranscriptBytes = 256 * 1024

// RenderTranscript formats messages with bounded tool args/results for compaction prompts.
func RenderTranscript(toCompact []store.Message) string {
	var sb strings.Builder
	for _, m := range toCompact {
		sb.WriteString(fmt.Sprintf("\n[%s]\n", strings.ToUpper(m.Role)))
		for _, p := range m.Parts {
			switch {
			case p.FunctionCall != nil:
				sb.WriteString(fmt.Sprintf("  -> tool_call %s(%s)\n", p.FunctionCall.Name, truncateStr(string(p.FunctionCall.Args), 300)))
			case p.FunctionResponse != nil:
				b := fmt.Sprintf("%v", p.FunctionResponse.Response)
				sb.WriteString(fmt.Sprintf("  <- tool_result %s: %s\n", p.FunctionResponse.Name, truncateStr(b, 500)))
			case !p.Thought && p.Text != "":
				sb.WriteString(truncateStr(p.Text, 2000) + "\n")
			}
		}
	}
	full := sb.String()
	if len(full) <= MaxRenderedTranscriptBytes {
		return full
	}
	const marker = "\n\n...[middle of transcript omitted to fit compaction window]...\n\n"
	budget := MaxRenderedTranscriptBytes - len(marker)
	head := budget / 3
	tail := budget - head
	return full[:head] + marker + full[len(full)-tail:]
}

// BuildSummaryPrompt builds Stage 2 of harness compaction over a transcript render of toCompact.
func BuildSummaryPrompt(cwd string, toCompact []store.Message, customPath ...string) string {
	guide := LoadCompactGuide(cwd, customPath...)
	var sb strings.Builder
	sb.WriteString("[COMPACTION SUMMARY REQUEST]\n")
	sb.WriteString(guide)
	sb.WriteString("\n\n--- CONVERSATION SEGMENT TO SUMMARIZE ---\n")
	sb.WriteString(RenderTranscript(toCompact))
	return sb.String()
}

func truncateStr(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "...[truncated]"
}
