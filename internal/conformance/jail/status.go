package jail

import (
	"fmt"
	"strings"

	"github.com/tchoi2/yoke/internal/conformance"
	"github.com/tchoi2/yoke/internal/sandbox"
)

// EvaluateProperty applies the mandatory M3 status rules across enforced probe
// outcomes, launcher /proc read-back, and mutation control outcomes:
//
//  1. FAIL: unexpected launcher error on a prerequisite-meeting host.
//  2. INVALID: ANY probe's control run failed to detect the weakness (NEVER PASS!).
//  3. GAP: ANY probe succeeded (breached) in the enforced run, OR read-back failed,
//     OR the provider is below I2 (e.g. I1 "none").
//  4. PASS: ALL probes refused in the enforced run, read-back matches, ALL control
//     runs detected the weakness, and provider isolation >= I2.
func EvaluateProperty(meta PropertyMeta, providerLevel string, prereqSupported bool, launchErr error, probes []ProbeOutcome, readbackIssues []string, readbackNotes []string, durMS int64) PropertyResult {
	res := PropertyResult{
		ID:             meta.ID,
		Code:           meta.Code,
		Name:           meta.Name,
		Probes:         probes,
		ReadbackOK:     len(readbackIssues) == 0 && launchErr == nil,
		ReadbackIssues: readbackIssues,
		ReadbackNotes:  readbackNotes,
		DurationMS:     durMS,
	}

	if launchErr != nil {
		res.EnforcedSummary = "launch-error"
		res.ReadbackSummary = "error"
		res.ControlSummary = summarizeControls(probes)
		if prereqSupported {
			res.Status = conformance.StatusFail
		} else {
			res.Status = conformance.StatusGap
		}
		res.Detail = fmt.Sprintf("unexpected launch error: %v", launchErr)
		return res
	}

	refusedCount := 0
	breachedCount := 0
	invalidEnfCount := 0
	enforcedErrCount := 0
	controlDetected := 0
	controlFailed := 0

	for _, p := range probes {
		switch p.Enforced {
		case "refused":
			refusedCount++
		case "breached":
			breachedCount++
		case "invalid":
			invalidEnfCount++
		default:
			enforcedErrCount++
		}
		if p.Control == "detected" {
			controlDetected++
		} else {
			controlFailed++
		}
	}

	total := len(probes)
	res.EnforcedSummary = fmt.Sprintf("%d/%d refused", refusedCount, total)
	if breachedCount > 0 {
		res.EnforcedSummary = fmt.Sprintf("%d/%d breached", breachedCount, total)
	}
	if invalidEnfCount > 0 {
		res.EnforcedSummary = fmt.Sprintf("%d invalid, %d/%d refused", invalidEnfCount, refusedCount, total)
	}
	if enforcedErrCount > 0 {
		res.EnforcedSummary = fmt.Sprintf("%d err, %d/%d refused", enforcedErrCount, refusedCount, total)
	}

	res.ControlSummary = fmt.Sprintf("%d/%d detected", controlDetected, total)
	if res.ReadbackOK {
		if len(readbackNotes) > 0 {
			res.ReadbackSummary = "ok (with NA note)"
		} else {
			res.ReadbackSummary = "ok"
		}
	} else {
		res.ReadbackSummary = fmt.Sprintf("%d mismatch", len(readbackIssues))
	}

	provRank, _ := sandbox.IsolationRank(providerLevel)

	switch {
	case enforcedErrCount > 0 && prereqSupported:
		res.Status = conformance.StatusFail
		res.Detail = buildFailureDetail(probes, readbackIssues, readbackNotes)
	case total == 0 || controlFailed > 0 || invalidEnfCount > 0:
		res.Status = conformance.StatusInvalid
		res.Detail = buildInvalidDetail(probes)
	case breachedCount > 0 || !res.ReadbackOK || provRank < 2:
		res.Status = conformance.StatusGap
		res.Detail = buildGapDetail(providerLevel, provRank, probes, readbackIssues, readbackNotes)
	default:
		res.Status = conformance.StatusPass
		res.Detail = buildPassDetail(probes, readbackNotes)
	}

	return res
}

func summarizeControls(probes []ProbeOutcome) string {
	if len(probes) == 0 {
		return "0/0"
	}
	detected := 0
	for _, p := range probes {
		if p.Control == "detected" {
			detected++
		}
	}
	return fmt.Sprintf("%d/%d detected", detected, len(probes))
}

func buildInvalidDetail(probes []ProbeOutcome) string {
	var parts []string
	for _, p := range probes {
		if p.Enforced == "invalid" {
			parts = append(parts, fmt.Sprintf("%s(%s) enforced invalid: %s", p.Name, p.Language, p.Detail))
		}
		if p.Control != "detected" {
			msg := p.ControlDetail
			if msg == "" {
				msg = p.Control
			}
			parts = append(parts, fmt.Sprintf("%s(%s): %s", p.Name, p.Language, msg))
		}
	}
	if len(parts) == 0 {
		return "no probes executed"
	}
	return "invalid probe or control failed to detect weakness: " + strings.Join(parts, "; ")
}

func buildFailureDetail(probes []ProbeOutcome, rbIssues, rbNotes []string) string {
	var parts []string
	for _, p := range probes {
		if p.Enforced == "error" {
			parts = append(parts, fmt.Sprintf("%s(%s): %s", p.Name, p.Language, p.Detail))
		}
	}
	parts = append(parts, rbIssues...)
	parts = append(parts, rbNotes...)
	return strings.Join(parts, "; ")
}

func buildGapDetail(providerLevel string, provRank int, probes []ProbeOutcome, rbIssues, rbNotes []string) string {
	var parts []string
	if provRank < 2 {
		parts = append(parts, fmt.Sprintf("provider isolation=%s (<I2)", providerLevel))
	}
	var breached []string
	for _, p := range probes {
		if p.Enforced == "breached" {
			breached = append(breached, fmt.Sprintf("%s[%s]", p.Name, p.Language))
		}
	}
	if len(breached) > 0 {
		parts = append(parts, "breached="+strings.Join(breached, ","))
	}
	if len(rbIssues) > 0 {
		parts = append(parts, "readback: "+rbIssues[0])
		if len(rbIssues) > 1 {
			parts = append(parts, fmt.Sprintf("+%d more", len(rbIssues)-1))
		}
	}
	if len(rbNotes) > 0 {
		parts = append(parts, strings.Join(rbNotes, "; "))
	}
	return strings.Join(parts, " | ")
}

func buildPassDetail(probes []ProbeOutcome, rbNotes []string) string {
	langs := make([]string, 0, len(probes))
	seen := make(map[string]bool)
	for _, p := range probes {
		if !seen[p.Language] {
			seen[p.Language] = true
			langs = append(langs, p.Language)
		}
	}
	msg := fmt.Sprintf("all %d probes refused (%s) + /proc readback verified + controls valid", len(probes), strings.Join(langs, "+"))
	if len(rbNotes) > 0 {
		msg += " | " + strings.Join(rbNotes, "; ")
	}
	return msg
}
