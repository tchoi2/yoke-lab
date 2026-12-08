package jail

import (
	"encoding/json"
	"fmt"
	"strings"
	"text/tabwriter"

	"github.com/tchoi2/tawl/internal/conformance"
)

// FormatTable renders the HostFingerprint header, per-property matrix, and
// per-probe details as aligned ASCII tables.
func FormatTable(rep Report) string {
	var b strings.Builder
	probeSHA := strings.TrimSpace(rep.ProbeCommitSHA)
	if probeSHA == "" {
		probeSHA = "dev"
	}
	fmt.Fprintf(&b, "TAWL Jail Conformance Tier (%s) | probe_sha=%s | sandbox=%s (%s) | PASS=%d GAP=%d FAIL=%d INVALID=%d\n",
		rep.SchemaVersion, probeSHA, rep.Provider, rep.IsolationLevel, rep.TotalPass, rep.TotalGap, rep.TotalFail, rep.TotalInvalid)
	for _, line := range rep.Host.SummaryLines() {
		fmt.Fprintln(&b, "  "+line)
	}
	if rep.Prereqs.Detail != "" || len(rep.Prereqs.Missing) > 0 {
		line := fmt.Sprintf("  Prereqs: supported=%v", rep.Prereqs.Supported)
		if len(rep.Prereqs.Missing) > 0 {
			line += fmt.Sprintf(" | missing=[%s]", strings.Join(rep.Prereqs.Missing, ","))
		}
		if rep.Prereqs.Detail != "" {
			line += " | " + rep.Prereqs.Detail
		}
		fmt.Fprintln(&b, line)
	}
	fmt.Fprintln(&b)

	tw := tabwriter.NewWriter(&b, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "PROPERTY\tSTATUS\tENFORCED\tREADBACK\tCONTROL\tDURATION_MS\tDETAIL")
	fmt.Fprintln(tw, "--------\t------\t--------\t--------\t-------\t-----------\t------")
	for _, p := range rep.Properties {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d\t%s\n",
			p.ID, p.Status, p.EnforcedSummary, p.ReadbackSummary, p.ControlSummary, p.DurationMS, p.Detail)
	}
	_ = tw.Flush()

	fmt.Fprintln(&b, "\nPer-Probe Details:")
	pw := tabwriter.NewWriter(&b, 0, 2, 2, ' ', 0)
	fmt.Fprintln(pw, "PROPERTY\tPROBE\tLANG\tENFORCED\tCONTROL\tDETAIL")
	fmt.Fprintln(pw, "--------\t-----\t----\t--------\t-------\t------")
	for _, prop := range rep.Properties {
		for _, pr := range prop.Probes {
			fmt.Fprintf(pw, "%s\t%s\t%s\t%s\t%s\t%s\n",
				prop.Code, pr.Name, pr.Language, pr.Enforced, pr.Control, pr.Detail)
		}
	}
	_ = pw.Flush()

	return b.String()
}

// FormatMarkdown renders a GitHub-flavored Markdown report with HostFingerprint
// metadata, the P1-P13 property matrix, and per-probe details.
func FormatMarkdown(rep Report) string {
	var b strings.Builder
	probeSHA := strings.TrimSpace(rep.ProbeCommitSHA)
	if probeSHA == "" {
		probeSHA = "dev"
	}
	fmt.Fprintf(&b, "# TAWL Jail Conformance Report (probe_sha=%s)\n\n", escapeMD(probeSHA))
	fmt.Fprintf(&b, "- **Schema:** `%s`\n", rep.SchemaVersion)
	fmt.Fprintf(&b, "- **Probe SHA:** `%s`\n", escapeMD(probeSHA))
	fmt.Fprintf(&b, "- **Sandbox:** `%s` (`%s`)\n", rep.Provider, rep.IsolationLevel)
	fmt.Fprintf(&b, "- **Summary:** **%d PASS** / **%d GAP** / **%d FAIL** / **%d INVALID**\n",
		rep.TotalPass, rep.TotalGap, rep.TotalFail, rep.TotalInvalid)
	if rep.Prereqs.Detail != "" || len(rep.Prereqs.Missing) > 0 {
		line := fmt.Sprintf("- **Prerequisites:** supported=`%v`", rep.Prereqs.Supported)
		if len(rep.Prereqs.Missing) > 0 {
			line += fmt.Sprintf(" | missing=`%s`", escapeMD(strings.Join(rep.Prereqs.Missing, ", ")))
		}
		if rep.Prereqs.Detail != "" {
			line += fmt.Sprintf(" (%s)", escapeMD(rep.Prereqs.Detail))
		}
		fmt.Fprintln(&b, line)
	}

	fmt.Fprintf(&b, "\n## Host Fingerprint\n\n")
	for _, line := range rep.Host.SummaryLines() {
		fmt.Fprintf(&b, "- %s\n", line)
	}

	fmt.Fprintf(&b, "\n## Property Matrix (P1–P13)\n\n")
	fmt.Fprintln(&b, "| Property | Status | Enforced | Readback | Control | Duration (ms) | Detail |")
	fmt.Fprintln(&b, "| :--- | :---: | :---: | :---: | :---: | ---: | :--- |")
	for _, p := range rep.Properties {
		fmt.Fprintf(&b, "| `%s` | %s | %s | %s | %s | %d | %s |\n",
			p.ID, statusBadge(p.Status), escapeMD(p.EnforcedSummary), escapeMD(p.ReadbackSummary),
			escapeMD(p.ControlSummary), p.DurationMS, escapeMD(p.Detail))
	}

	fmt.Fprintf(&b, "\n## Per-Probe Details\n\n")
	fmt.Fprintln(&b, "| Property | Probe | Language | Enforced | Control | Detail |")
	fmt.Fprintln(&b, "| :--- | :--- | :---: | :---: | :---: | :--- |")
	for _, prop := range rep.Properties {
		for _, pr := range prop.Probes {
			fmt.Fprintf(&b, "| `%s` | `%s` | `%s` | %s | %s | %s |\n",
				prop.Code, pr.Name, pr.Language, pr.Enforced, pr.Control, escapeMD(pr.Detail))
		}
	}

	return b.String()
}

// FormatJSON renders the jail conformance Report as indented JSON.
func FormatJSON(rep Report) (string, error) {
	b, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b) + "\n", nil
}

func statusBadge(st conformance.TaskStatus) string {
	switch st {
	case conformance.StatusPass:
		return "PASS"
	case conformance.StatusGap:
		return "GAP"
	case conformance.StatusFail:
		return "**FAIL**"
	case conformance.StatusInvalid:
		return "**INVALID**"
	default:
		return string(st)
	}
}

func escapeMD(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "|", "\\|")
	return strings.TrimSpace(s)
}
