package main

import (
	"strings"
	"testing"
)

func makeTestCell(repo, phase, sha, traceSHA string, toolchain map[string]string, samples []float64) CellResult {
	cold := samples[:1]
	warm := samples[1:]
	return CellResult{
		CellID:      repo + "/" + phase + "/toolchain/none/full/none/M",
		Repo:        repo,
		SHA:         sha,
		TraceSHA256: traceSHA,
		Toolchain:   toolchain,
		Phase:       phase,
		Toggles:     DefaultToggleSet(),
		Status:      "ok",
		SamplesMS:   SampleBuckets{Cold: cold, Warm: warm},
		Summary:     SummarizeSamples(samples, 1234, 500),
	}
}

func TestCompareResultsMarkersAndHolm(t *testing.T) {
	sha := "e94f6d0dd9a5e5738dca6bce03c4b1207ffbc0ec"
	tsha := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	tc := map[string]string{"go": "1.27.4"}

	base := &ResultsReport{
		Schema: ResultsSchemaVersion,
		RunID:  "run-base",
		Driver: DriverInfo{Name: "fake"},
		Cells: []CellResult{
			// PH3: candidate clearly faster (-40%, n=7 vs n=7 -> exact p < 0.001)
			makeTestCell("go-small-cobra", "PH3", sha, tsha, tc, []float64{500, 505, 510, 515, 520, 525, 530}),
			// PH4: candidate clearly slower (+50%)
			makeTestCell("go-small-cobra", "PH4", sha, tsha, tc, []float64{200, 202, 204, 206, 208, 210, 212}),
			// PH5: statistically separated but tiny effect (~2% < 5% minEffect -> "~")
			makeTestCell("go-small-cobra", "PH5", sha, tsha, tc, []float64{1000, 1001, 1002, 1003, 1004, 1005, 1006}),
			// PH6a: noisy CV > 0.20 -> "noisy"
			makeTestCell("go-small-cobra", "PH6a", sha, tsha, tc, []float64{100, 300, 120, 350, 90, 400, 110}),
		},
	}

	cand := &ResultsReport{
		Schema: ResultsSchemaVersion,
		RunID:  "run-cand",
		Driver: DriverInfo{Name: "bwrap"},
		Cells: []CellResult{
			makeTestCell("go-small-cobra", "PH3", sha, tsha, tc, []float64{300, 305, 310, 315, 320, 325, 330}),
			makeTestCell("go-small-cobra", "PH4", sha, tsha, tc, []float64{300, 302, 304, 306, 308, 310, 312}),
			makeTestCell("go-small-cobra", "PH5", sha, tsha, tc, []float64{980, 981, 982, 983, 984, 985, 986}),
			makeTestCell("go-small-cobra", "PH6a", sha, tsha, tc, []float64{105, 110, 112, 108, 107, 109, 111}),
		},
	}

	opts := DefaultCompareOptions()
	opts.BootstrapIters = 500
	rep, err := CompareResults(base, cand, opts)
	if err != nil {
		t.Fatalf("CompareResults: %v", err)
	}
	if !rep.CrossSession {
		t.Fatalf("expected CrossSession=true for distinct RunIDs")
	}
	if len(rep.Rows) != 4 {
		t.Fatalf("rows = %d, want 4", len(rep.Rows))
	}

	wantMarkers := map[string]string{
		"PH3":  "FASTER",
		"PH4":  "SLOWER",
		"PH5":  "~",
		"PH6a": "noisy",
	}
	for _, row := range rep.Rows {
		if want := wantMarkers[row.Phase]; row.Marker != want {
			t.Fatalf("phase %s marker = %q, want %q (rawP=%.6f adjP=%.6f deltaPct=%.2f baseCV=%.3f candCV=%.3f)",
				row.Phase, row.Marker, want, row.RawPValue, row.AdjustedPVal, row.DeltaPct, row.BaseCV, row.CandCV)
		}
		if row.AdjustedPVal < row.RawPValue {
			t.Fatalf("phase %s adjusted p-value %v < raw p-value %v", row.Phase, row.AdjustedPVal, row.RawPValue)
		}
	}

	md := FormatCompareMarkdown(rep)
	for _, sub := range []string{"cross-session", "Mann-Whitney U + Holm-Bonferroni", "FASTER", "SLOWER", "noisy"} {
		if !strings.Contains(md, sub) {
			t.Fatalf("markdown output missing %q:\n%s", sub, md)
		}
	}
}

func TestCompareResultsRefusesPinMismatches(t *testing.T) {
	sha1 := "e94f6d0dd9a5e5738dca6bce03c4b1207ffbc0ec"
	sha2 := "8003b74a10ef0d0d84fe3c408d3939d86fdeb210"
	tsha1 := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	tsha2 := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	tc1 := map[string]string{"go": "1.27.4"}
	tc2 := map[string]string{"go": "1.26.0"}

	base := &ResultsReport{
		Schema: ResultsSchemaVersion,
		RunID:  "b",
		Cells:  []CellResult{makeTestCell("go-small-cobra", "PH3", sha1, tsha1, tc1, []float64{10, 11})},
	}

	// SHA mismatch
	candSHA := &ResultsReport{
		Schema: ResultsSchemaVersion,
		RunID:  "c1",
		Cells:  []CellResult{makeTestCell("go-small-cobra", "PH3", sha2, tsha1, tc1, []float64{10, 11})},
	}
	if _, err := CompareResults(base, candSHA, DefaultCompareOptions()); err == nil || !strings.Contains(err.Error(), "corpus SHA mismatch") {
		t.Fatalf("expected corpus SHA mismatch refusal, got: %v", err)
	}

	// Trace digest mismatch
	candTrace := &ResultsReport{
		Schema: ResultsSchemaVersion,
		RunID:  "c2",
		Cells:  []CellResult{makeTestCell("go-small-cobra", "PH3", sha1, tsha2, tc1, []float64{10, 11})},
	}
	if _, err := CompareResults(base, candTrace, DefaultCompareOptions()); err == nil || !strings.Contains(err.Error(), "trace digest mismatch") {
		t.Fatalf("expected trace digest mismatch refusal, got: %v", err)
	}

	// Toolchain mismatch
	candTC := &ResultsReport{
		Schema: ResultsSchemaVersion,
		RunID:  "c3",
		Cells:  []CellResult{makeTestCell("go-small-cobra", "PH3", sha1, tsha1, tc2, []float64{10, 11})},
	}
	if _, err := CompareResults(base, candTC, DefaultCompareOptions()); err == nil || !strings.Contains(err.Error(), "toolchain version mismatch") {
		t.Fatalf("expected toolchain mismatch refusal, got: %v", err)
	}
}
