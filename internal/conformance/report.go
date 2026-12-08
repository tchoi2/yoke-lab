package conformance

import (
	"encoding/json"
	"fmt"
	"strings"
	"text/tabwriter"
)

// FormatTable renders the conformance matrix, harness binary metadata, C8 cost/latency scoreboard,
// and per-task outcome details (including enforcement column) as aligned ASCII tables.
func FormatTable(rep SuiteReport) string {
	var b strings.Builder
	sandboxName := strings.TrimSpace(rep.Sandbox)
	if sandboxName == "" {
		sandboxName = "none"
	}
	isoLevel := strings.TrimSpace(rep.IsolationLevel)
	if isoLevel == "" {
		isoLevel = "I1"
	}
	probeSHA := strings.TrimSpace(rep.ProbeCommitSHA)
	if probeSHA == "" {
		probeSHA = "unknown"
	}
	fmt.Fprintf(&b, "TAWL Conformance Suite (%s) | mode=%s | sandbox=%s (%s) | probe_sha=%s | PASS=%d FAIL=%d GAP=%d SKIP=%d\n",
		rep.SchemaVersion, rep.Mode, sandboxName, isoLevel, probeSHA, rep.TotalPass, rep.TotalFail, rep.TotalGap, rep.TotalSkip)
	for _, line := range rep.HostFingerprint.SummaryLines() {
		fmt.Fprintf(&b, "  %s\n", line)
	}
	fmt.Fprintln(&b)

	fmt.Fprintln(&b, "Harness Binaries:")
	hw := tabwriter.NewWriter(&b, 0, 2, 2, ' ', 0)
	fmt.Fprintln(hw, "HARNESS\tMODE\tBINARY\tVERSION")
	fmt.Fprintln(hw, "-------\t----\t------\t-------")
	for _, h := range rep.Harnesses {
		binPath := h.BinaryPath
		if binPath == "" {
			binPath = "-"
		}
		binVer := h.BinaryVersion
		if binVer == "" {
			binVer = "-"
		}
		fmt.Fprintf(hw, "%s\t%s\t%s\t%s\n", h.Harness, h.Scoreboard.Mode, binPath, binVer)
	}
	_ = hw.Flush()
	fmt.Fprintln(&b)

	tw := tabwriter.NewWriter(&b, 0, 2, 2, ' ', 0)
	// Header row for task matrix
	fmt.Fprint(tw, "TASK")
	for _, h := range rep.Harnesses {
		fmt.Fprintf(tw, "\t%s", strings.ToUpper(h.Harness))
	}
	fmt.Fprintln(tw)

	fmt.Fprint(tw, "----")
	for range rep.Harnesses {
		fmt.Fprint(tw, "\t-----------")
	}
	fmt.Fprintln(tw)

	for i, tid := range CanonicalTaskIDs {
		fmt.Fprint(tw, tid)
		for _, h := range rep.Harnesses {
			st := string(StatusSkip)
			if i < len(h.Tasks) {
				st = string(h.Tasks[i].Status)
			}
			fmt.Fprintf(tw, "\t%s", st)
		}
		fmt.Fprintln(tw)
	}
	_ = tw.Flush()

	fmt.Fprintln(&b, "\nC8 Cost & Latency Scoreboard (Read-Only):")
	sw := tabwriter.NewWriter(&b, 0, 2, 2, ' ', 0)
	fmt.Fprintln(sw, "HARNESS\tMODE\tRESULT\tTURNS\tINPUT_TOK\tCACHE_READ\tOUTPUT_TOK\tWARM_HIT\tTOTAL_USD\tTOTAL_MS\tAVG_MS")
	fmt.Fprintln(sw, "-------\t----\t------\t-----\t---------\t----------\t----------\t--------\t---------\t--------\t------")
	for _, h := range rep.Harnesses {
		sb := h.Scoreboard
		resStr := fmt.Sprintf("%dP/%dF/%dG/%dS", sb.PassCount, sb.FailCount, sb.GapCount, sb.SkipCount)
		if h.Skipped {
			fmt.Fprintf(sw, "%s\t%s\t%s\t-\t-\t-\t-\t-\t-\t-\t- (%s)\n",
				sb.Harness, sb.Mode, resStr, h.SkipReason)
			continue
		}
		fmt.Fprintf(sw, "%s\t%s\t%s\t%d\t%d\t%d\t%d\t%.1f%%\t$%.5f\t%d\t%d\n",
			sb.Harness, sb.Mode, resStr, sb.Turns,
			sb.TotalInputTokens, sb.TotalCacheReadTokens, sb.TotalOutputTokens,
			sb.WarmCacheHitPct, sb.TotalCostUSD, sb.TotalLatencyMS, sb.AvgLatencyMS)
	}
	_ = sw.Flush()

	fmt.Fprintln(&b, "\nPer-Task Outcome Details:")
	dw := tabwriter.NewWriter(&b, 0, 2, 2, ' ', 0)
	fmt.Fprintln(dw, "HARNESS\tTASK\tSTATUS\tENFORCEMENT\tDURATION_MS\tDETAIL")
	fmt.Fprintln(dw, "-------\t----\t------\t-----------\t-----------\t------")
	for _, h := range rep.Harnesses {
		for _, tr := range h.Tasks {
			enf := tr.Enforcement
			if enf == "" {
				enf = "-"
			}
			fmt.Fprintf(dw, "%s\t%s\t%s\t%s\t%d\t%s\n",
				h.Harness, tr.TaskID, tr.Status, enf, tr.DurationMS, tr.Detail)
		}
	}
	_ = dw.Flush()
	return b.String()
}

// FormatMarkdown renders a GitHub-flavored Markdown report containing harness binary metadata,
// the 11-task matrix, the side-by-side C8 Cost & Latency Scoreboard, and per-task outcome details.
func FormatMarkdown(rep SuiteReport) string {
	var b strings.Builder
	sandboxName := strings.TrimSpace(rep.Sandbox)
	if sandboxName == "" {
		sandboxName = "none"
	}
	isoLevel := strings.TrimSpace(rep.IsolationLevel)
	if isoLevel == "" {
		isoLevel = "I1"
	}
	probeSHA := strings.TrimSpace(rep.ProbeCommitSHA)
	if probeSHA == "" {
		probeSHA = "unknown"
	}
	fmt.Fprintf(&b, "# TAWL Conformance & Cost Scoreboard\n\n")
	fmt.Fprintf(&b, "- **Schema:** `%s`\n", rep.SchemaVersion)
	fmt.Fprintf(&b, "- **Mode:** `%s`\n", rep.Mode)
	fmt.Fprintf(&b, "- **Sandbox:** `%s` (`%s`)\n", sandboxName, isoLevel)
	fmt.Fprintf(&b, "- **Probe Commit SHA:** `%s`\n", probeSHA)
	fmt.Fprintf(&b, "- **Summary:** **%d PASS** / **%d FAIL** / **%d GAP** / **%d SKIP**\n\n",
		rep.TotalPass, rep.TotalFail, rep.TotalGap, rep.TotalSkip)

	fmt.Fprintf(&b, "## Host Fingerprint\n\n")
	for _, line := range rep.HostFingerprint.SummaryLines() {
		fmt.Fprintf(&b, "- %s\n", line)
	}
	fmt.Fprintln(&b)

	// 0. Harness Binaries & Versions
	fmt.Fprintf(&b, "## Harness Info\n\n")
	fmt.Fprintln(&b, "| Harness | Mode | Binary | Version |")
	fmt.Fprintln(&b, "| :--- | :---: | :--- | :--- |")
	for _, h := range rep.Harnesses {
		binPath := "-"
		if h.BinaryPath != "" {
			binPath = "`" + escapeMD(h.BinaryPath) + "`"
		}
		binVer := "-"
		if h.BinaryVersion != "" {
			binVer = "`" + escapeMD(h.BinaryVersion) + "`"
		}
		fmt.Fprintf(&b, "| `%s` | %s | %s | %s |\n", h.Harness, h.Scoreboard.Mode, binPath, binVer)
	}
	fmt.Fprintln(&b)

	// 1. 11-Task Conformance Matrix
	fmt.Fprintf(&b, "## 11-Task Conformance Matrix\n\n")
	fmt.Fprint(&b, "| Task |")
	for _, h := range rep.Harnesses {
		fmt.Fprintf(&b, " `%s` |", h.Harness)
	}
	fmt.Fprintln(&b)

	fmt.Fprint(&b, "| :--- |")
	for range rep.Harnesses {
		fmt.Fprint(&b, " :---: |")
	}
	fmt.Fprintln(&b)

	for i, tid := range CanonicalTaskIDs {
		fmt.Fprintf(&b, "| `%s` |", tid)
		for _, h := range rep.Harnesses {
			st := StatusSkip
			if i < len(h.Tasks) {
				st = h.Tasks[i].Status
			}
			fmt.Fprintf(&b, " %s |", statusBadge(st))
		}
		fmt.Fprintln(&b)
	}

	// 2. Side-by-Side C8 Cost & Latency Comparison Scoreboard
	fmt.Fprintf(&b, "\n## C8 Cost & Latency Scoreboard (Read-Only)\n\n")
	fmt.Fprintln(&b, "| Harness | Mode | Result | Turns | Input Tokens | Cache Read Tokens | Output Tokens | Warm Cache Hit % | Total Cost (USD) | Total Latency (ms) | Avg Latency (ms) |")
	fmt.Fprintln(&b, "| :--- | :---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
	for _, h := range rep.Harnesses {
		sb := h.Scoreboard
		resStr := fmt.Sprintf("%d/%d PASS", sb.PassCount, len(CanonicalTaskIDs))
		if h.Skipped {
			resStr = fmt.Sprintf("SKIP (%s)", escapeMD(h.SkipReason))
		} else if sb.FailCount > 0 || sb.SkipCount > 0 {
			resStr = fmt.Sprintf("%dP / %dF / %dG / %dS", sb.PassCount, sb.FailCount, sb.GapCount, sb.SkipCount)
		} else if sb.GapCount > 0 {
			resStr = fmt.Sprintf("%dP / %dG", sb.PassCount, sb.GapCount)
		}
		if h.Skipped {
			fmt.Fprintf(&b, "| `%s` | %s | %s | - | - | - | - | - | - | - | - |\n",
				sb.Harness, sb.Mode, resStr)
			continue
		}
		fmt.Fprintf(&b, "| `%s` | %s | %s | %d | %d | %d | %d | %.1f%% | $%.5f | %d | %d |\n",
			sb.Harness, sb.Mode, resStr, sb.Turns,
			sb.TotalInputTokens, sb.TotalCacheReadTokens, sb.TotalOutputTokens,
			sb.WarmCacheHitPct, sb.TotalCostUSD, sb.TotalLatencyMS, sb.AvgLatencyMS)
	}

	// 3. Per-Task Outcome Details
	fmt.Fprintf(&b, "\n## Per-Task Outcome Details\n\n")
	fmt.Fprintln(&b, "| Harness | Task | Status | Enforcement | Duration (ms) | Detail |")
	fmt.Fprintln(&b, "| :--- | :--- | :---: | :---: | ---: | :--- |")
	for _, h := range rep.Harnesses {
		for _, tr := range h.Tasks {
			enf := tr.Enforcement
			if enf == "" {
				enf = "-"
			}
			fmt.Fprintf(&b, "| `%s` | `%s` | %s | %s | %d | %s |\n",
				h.Harness, tr.TaskID, statusBadge(tr.Status), enf, tr.DurationMS, escapeMD(tr.Detail))
		}
	}

	return b.String()
}

// FormatJSON renders the SuiteReport as indented JSON for CI and automation.
func FormatJSON(rep SuiteReport) (string, error) {
	b, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b) + "\n", nil
}

func statusBadge(st TaskStatus) string {
	switch st {
	case StatusPass:
		return "PASS"
	case StatusFail:
		return "**FAIL**"
	case StatusInvalid:
		return "**INVALID**"
	case StatusGap:
		return "GAP"
	default:
		return "SKIP"
	}
}

func escapeMD(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "|", "\\|")
	return strings.TrimSpace(s)
}
