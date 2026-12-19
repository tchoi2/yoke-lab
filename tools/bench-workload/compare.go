package main

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"sort"
	"strings"
)

// CompareOptions configures statistical comparison of two benchmark results files.
type CompareOptions struct {
	Alpha          float64
	MinEffect      float64
	CVNoisy        float64
	BootstrapIters int
	Seed           int64
}

// DefaultCompareOptions returns Section 6.3 defaults.
func DefaultCompareOptions() CompareOptions {
	return CompareOptions{
		Alpha:          DefaultCompareAlpha,
		MinEffect:      DefaultMinEffect,
		CVNoisy:        DefaultCVNoisyThreshold,
		BootstrapIters: DefaultBootstrapIters,
		Seed:           1234,
	}
}

// CompareRow captures the statistical comparison for one matched (repo, phase) pair.
type CompareRow struct {
	Repo         string     `json:"repo"`
	Phase        string     `json:"phase"`
	BaseCellID   string     `json:"base_cell_id"`
	CandCellID   string     `json:"cand_cell_id"`
	BaseN        int        `json:"base_n"`
	CandN        int        `json:"cand_n"`
	BaseP50MS    float64    `json:"base_p50_ms"`
	BaseP95MS    float64    `json:"base_p95_ms"`
	BaseCV       float64    `json:"base_cv"`
	CandP50MS    float64    `json:"cand_p50_ms"`
	CandP95MS    float64    `json:"cand_p95_ms"`
	CandCV       float64    `json:"cand_cv"`
	DeltaMS      float64    `json:"delta_ms"`
	DeltaPct     float64    `json:"delta_pct"`
	DeltaCI95MS  [2]float64 `json:"delta_ci95_ms"`
	RawPValue    float64    `json:"raw_p_value"`
	AdjustedPVal float64    `json:"adjusted_p_value"`
	Marker       string     `json:"marker"` // "FASTER" | "SLOWER" | "~" | "noisy"
	StatusNote   string     `json:"status_note,omitempty"`
}

// CompareReport is the structured output of bench compare.
type CompareReport struct {
	BaselineRunID   string       `json:"baseline_run_id"`
	CandidateRunID  string       `json:"candidate_run_id"`
	BaselineDriver  string       `json:"baseline_driver"`
	CandidateDriver string       `json:"candidate_driver"`
	TogglesDiff     []string     `json:"toggles_diff,omitempty"`
	CrossSession    bool         `json:"cross_session"`
	Alpha           float64      `json:"alpha"`
	MinEffect       float64      `json:"min_effect"`
	CVNoisy         float64      `json:"cv_noisy"`
	Seed            int64        `json:"seed"`
	BootstrapIters  int          `json:"bootstrap_iters"`
	Rows            []CompareRow `json:"rows"`
}

// LoadResultsFile reads and parses a yoke.bench.results/v1 JSON file.
func LoadResultsFile(path string) (*ResultsReport, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read results %q: %w", path, err)
	}
	var rep ResultsReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		return nil, fmt.Errorf("parse results %q: %w", path, err)
	}
	if rep.Schema != ResultsSchemaVersion {
		return nil, fmt.Errorf("unsupported results schema %q in %q (want %q)", rep.Schema, path, ResultsSchemaVersion)
	}
	return &rep, nil
}

type cellPairKey struct {
	repo  string
	phase string
}

// CompareResults compares matched cells between baseline and candidate reports.
// Per Section 6.4, it refuses to compare cells whose corpus SHA, trace SHA-256,
// or toolchain versions differ.
func CompareResults(base, cand *ResultsReport, opts CompareOptions) (*CompareReport, error) {
	if base == nil || cand == nil {
		return nil, fmt.Errorf("compare requires non-nil baseline and candidate reports")
	}
	if opts.Alpha <= 0 || opts.Alpha >= 1 {
		opts.Alpha = DefaultCompareAlpha
	}
	if opts.MinEffect < 0 {
		opts.MinEffect = DefaultMinEffect
	}
	if opts.BootstrapIters <= 0 {
		opts.BootstrapIters = DefaultBootstrapIters
	}
	if opts.Seed == 0 {
		opts.Seed = 1234
	}

	// Index candidate cells by (repo, phase) and by exact cell_id.
	candByID := make(map[string]CellResult, len(cand.Cells))
	candByRP := make(map[cellPairKey][]CellResult, len(cand.Cells))
	for _, c := range cand.Cells {
		candByID[c.CellID] = c
		k := cellPairKey{repo: c.Repo, phase: c.Phase}
		candByRP[k] = append(candByRP[k], c)
	}

	type matchedPair struct {
		base CellResult
		cand CellResult
	}
	var pairs []matchedPair
	seen := make(map[string]bool)
	for _, b := range base.Cells {
		var matched *CellResult
		if c, ok := candByID[b.CellID]; ok {
			matched = &c
		} else {
			k := cellPairKey{repo: b.Repo, phase: b.Phase}
			if list := candByRP[k]; len(list) == 1 {
				matched = &list[0]
			}
		}
		if matched == nil {
			continue
		}
		dedupeKey := b.CellID + "\x00" + matched.CellID
		if seen[dedupeKey] {
			continue
		}
		seen[dedupeKey] = true

		// Section 6.4 mandatory refusal on pin mismatches.
		if err := verifyComparablePins(b, *matched); err != nil {
			return nil, err
		}
		pairs = append(pairs, matchedPair{base: b, cand: *matched})
	}
	if len(pairs) == 0 {
		return nil, fmt.Errorf("no comparable cells found between baseline (%s) and candidate (%s)", base.RunID, cand.RunID)
	}

	// Deterministic phase order: sort by repo, then canonical phase order.
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].base.Repo != pairs[j].base.Repo {
			return pairs[i].base.Repo < pairs[j].base.Repo
		}
		pi, pj := phaseOrderRank(pairs[i].base.Phase), phaseOrderRank(pairs[j].base.Phase)
		if pi != pj {
			return pi < pj
		}
		return pairs[i].base.CellID < pairs[j].base.CellID
	})

	rows := make([]CompareRow, len(pairs))
	var testIndices []int
	var rawPs []float64

	for i, mp := range pairs {
		row := CompareRow{
			Repo:       mp.base.Repo,
			Phase:      mp.base.Phase,
			BaseCellID: mp.base.CellID,
			CandCellID: mp.cand.CellID,
		}
		if mp.base.Status != "ok" || mp.cand.Status != "ok" {
			row.Marker = "~"
			row.RawPValue = 1.0
			row.AdjustedPVal = 1.0
			row.StatusNote = fmt.Sprintf("baseline=%s candidate=%s", mp.base.Status, mp.cand.Status)
			rows[i] = row
			continue
		}

		bSamples := mp.base.SamplesMS.AllSamples()
		cSamples := mp.cand.SamplesMS.AllSamples()
		if len(bSamples) == 0 || len(cSamples) == 0 {
			row.Marker = "~"
			row.RawPValue = 1.0
			row.AdjustedPVal = 1.0
			row.StatusNote = "no samples"
			rows[i] = row
			continue
		}

		bSum := SummarizeSamples(bSamples, opts.Seed+int64(i*2), opts.BootstrapIters)
		cSum := SummarizeSamples(cSamples, opts.Seed+int64(i*2+1), opts.BootstrapIters)
		deltaMS := cSum.P50MS - bSum.P50MS
		var deltaPct float64
		if bSum.P50MS > 0 {
			deltaPct = (deltaMS / bSum.P50MS) * 100.0
		}
		deltaCI := BootstrapDeltaCI(bSamples, cSamples, 0.50, opts.Seed+int64(1000+i), opts.BootstrapIters)
		_, rawP := MannWhitneyU(bSamples, cSamples)

		row.BaseN = len(bSamples)
		row.CandN = len(cSamples)
		row.BaseP50MS = bSum.P50MS
		row.BaseP95MS = bSum.P95MS
		row.BaseCV = bSum.CV
		row.CandP50MS = cSum.P50MS
		row.CandP95MS = cSum.P95MS
		row.CandCV = cSum.CV
		row.DeltaMS = roundTo(deltaMS, 3)
		row.DeltaPct = roundTo(deltaPct, 2)
		row.DeltaCI95MS = [2]float64{roundTo(deltaCI[0], 3), roundTo(deltaCI[1], 3)}
		row.RawPValue = rawP

		rows[i] = row
		testIndices = append(testIndices, i)
		rawPs = append(rawPs, rawP)
	}

	// Apply Holm-Bonferroni correction across all compared ok cells in this report.
	adjPs := HolmBonferroni(rawPs)
	for k, rowIdx := range testIndices {
		rows[rowIdx].AdjustedPVal = adjPs[k]
		rows[rowIdx].Marker = ClassifyDelta(
			rows[rowIdx].BaseP50MS,
			rows[rowIdx].CandP50MS,
			rows[rowIdx].BaseCV,
			rows[rowIdx].CandCV,
			adjPs[k],
			opts.Alpha,
			opts.MinEffect,
			opts.CVNoisy,
		)
	}

	return &CompareReport{
		BaselineRunID:   base.RunID,
		CandidateRunID:  cand.RunID,
		BaselineDriver:  base.Driver.Name,
		CandidateDriver: cand.Driver.Name,
		TogglesDiff:     diffToggleSets(pairs[0].base.Toggles, pairs[0].cand.Toggles),
		CrossSession:    base.RunID != cand.RunID,
		Alpha:           opts.Alpha,
		MinEffect:       opts.MinEffect,
		CVNoisy:         opts.CVNoisy,
		Seed:            opts.Seed,
		BootstrapIters:  opts.BootstrapIters,
		Rows:            rows,
	}, nil
}

func diffToggleSets(a, b ToggleSet) []string {
	var diffs []string
	if a.Image != b.Image {
		diffs = append(diffs, fmt.Sprintf("image: %s -> %s", a.Image, b.Image))
	}
	if a.DepCache != b.DepCache {
		diffs = append(diffs, fmt.Sprintf("depcache: %s -> %s", a.DepCache, b.DepCache))
	}
	if a.Git != b.Git {
		diffs = append(diffs, fmt.Sprintf("git: %s -> %s", a.Git, b.Git))
	}
	if a.BuildCache != b.BuildCache {
		diffs = append(diffs, fmt.Sprintf("buildcache: %s -> %s", a.BuildCache, b.BuildCache))
	}
	if a.Cred != b.Cred {
		diffs = append(diffs, fmt.Sprintf("cred: %s -> %s", a.Cred, b.Cred))
	}
	if a.Size != b.Size {
		diffs = append(diffs, fmt.Sprintf("size: %s -> %s", a.Size, b.Size))
	}
	if a.Concurrency != b.Concurrency {
		diffs = append(diffs, fmt.Sprintf("concurrency: %d -> %d", a.Concurrency, b.Concurrency))
	}
	return diffs
}

func verifyComparablePins(base, cand CellResult) error {
	if base.SHA != cand.SHA {
		return fmt.Errorf("refusing to compare %s/%s: corpus SHA mismatch (baseline=%q candidate=%q)",
			base.Repo, base.Phase, base.SHA, cand.SHA)
	}
	if base.TraceSHA256 != cand.TraceSHA256 {
		return fmt.Errorf("refusing to compare %s/%s: trace digest mismatch (baseline=%q candidate=%q)",
			base.Repo, base.Phase, base.TraceSHA256, cand.TraceSHA256)
	}
	if !toolchainEqual(base.Toolchain, cand.Toolchain) {
		return fmt.Errorf("refusing to compare %s/%s: toolchain version mismatch (baseline=%v candidate=%v)",
			base.Repo, base.Phase, base.Toolchain, cand.Toolchain)
	}
	return nil
}

func toolchainEqual(a, b map[string]string) bool {
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	return reflect.DeepEqual(a, b)
}

func phaseOrderRank(phase string) int {
	switch phase {
	case "PH1":
		return 10
	case "PH2":
		return 20
	case "PH2:hot":
		return 21
	case "PH2:warm":
		return 22
	case "PH2:cold":
		return 23
	case "PH3":
		return 30
	case "PH4":
		return 40
	case "PH5":
		return 50
	case "PH6a":
		return 60
	case "PH6b":
		return 65
	case "PH7":
		return 70
	case "PH8":
		return 80
	case "PH9":
		return 90
	case "PH10":
		return 100
	default:
		return 999
	}
}

// FormatCompareMarkdown renders the Section 6.4 Markdown comparison report.
func FormatCompareMarkdown(rep *CompareReport) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "# Workload Benchmark Comparison\n\n")
	fmt.Fprintf(&sb, "- Baseline: `%s` (driver: `%s`)\n", rep.BaselineRunID, rep.BaselineDriver)
	fmt.Fprintf(&sb, "- Candidate: `%s` (driver: `%s`)\n", rep.CandidateRunID, rep.CandidateDriver)
	if len(rep.TogglesDiff) > 0 {
		fmt.Fprintf(&sb, "- Toggle delta: `%s`\n", strings.Join(rep.TogglesDiff, "`, `"))
	}
	if rep.CrossSession {
		fmt.Fprintf(&sb, "- Session mode: **cross-session** (separate runs)\n")
	} else {
		fmt.Fprintf(&sb, "- Session mode: interleaved (same run)\n")
	}
	fmt.Fprintf(&sb, "- Statistics: Mann-Whitney U + Holm-Bonferroni (alpha=%.2f), bootstrap 95%% CI (iters=%d, seed=%d), min effect=%.1f%%, noisy CV>%.2f\n\n",
		rep.Alpha, rep.BootstrapIters, rep.Seed, rep.MinEffect*100, rep.CVNoisy)

	sb.WriteString("| Repo | Phase | Base p50/p95 (ms) | Cand p50/p95 (ms) | Delta (ms) | Delta (%) | 95% CI Delta (ms) | Adj p-val | Marker |\n")
	sb.WriteString("| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |\n")
	for _, r := range rep.Rows {
		if r.StatusNote != "" {
			fmt.Fprintf(&sb, "| %s | %s | - | - | - | - | - | - | %s (%s) |\n",
				r.Repo, r.Phase, r.Marker, r.StatusNote)
			continue
		}
		fmt.Fprintf(&sb, "| %s | %s | %.1f / %.1f | %.1f / %.1f | %+.1f | %+.1f%% | [%+.1f, %+.1f] | %.4f | %s |\n",
			r.Repo,
			r.Phase,
			r.BaseP50MS, r.BaseP95MS,
			r.CandP50MS, r.CandP95MS,
			r.DeltaMS,
			r.DeltaPct,
			r.DeltaCI95MS[0], r.DeltaCI95MS[1],
			r.AdjustedPVal,
			r.Marker,
		)
	}
	return sb.String()
}
