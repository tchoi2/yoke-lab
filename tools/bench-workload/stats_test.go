package main

import (
	"math"
	"testing"
)

func TestPercentileSortedNearestRank(t *testing.T) {
	if got := PercentileSorted(nil, 0.50); got != 0 {
		t.Fatalf("empty percentile = %v, want 0", got)
	}
	if got := PercentileSorted([]float64{42.5}, 0.95); got != 42.5 {
		t.Fatalf("single percentile = %v, want 42.5", got)
	}
	// 10 samples: 10..100. Nearest-rank: ceil(0.5*10)-1 = 4 -> 50; ceil(0.95*10)-1 = 9 -> 100.
	vals := []float64{10, 20, 30, 40, 50, 60, 70, 80, 90, 100}
	if got := PercentileSorted(vals, 0.50); got != 50 {
		t.Fatalf("p50 = %v, want 50", got)
	}
	if got := PercentileSorted(vals, 0.95); got != 100 {
		t.Fatalf("p95 = %v, want 100", got)
	}
	if got := PercentileSorted(vals, 0.25); got != 30 {
		t.Fatalf("p25 = %v, want 30", got)
	}
	if got := PercentileSorted(vals, 0); got != 10 {
		t.Fatalf("p0 = %v, want 10", got)
	}
	if got := PercentileSorted(vals, 1); got != 100 {
		t.Fatalf("p100 = %v, want 100", got)
	}
}

func TestMannWhitneyUExactSmallN(t *testing.T) {
	// Completely separated 4 vs 4: U = 0, exact two-sided p = 2 / C(8,4) = 2/70.
	x := []float64{1, 2, 3, 4}
	y := []float64{10, 11, 12, 13}
	u, p := MannWhitneyU(x, y)
	if u != 0 {
		t.Fatalf("U = %v, want 0", u)
	}
	wantP := 2.0 / 70.0
	if math.Abs(p-wantP) > 1e-12 {
		t.Fatalf("p = %.15f, want %.15f", p, wantP)
	}

	// Symmetry: swapping x and y gives identical U and p.
	u2, p2 := MannWhitneyU(y, x)
	if u2 != u || math.Abs(p2-p) > 1e-12 {
		t.Fatalf("symmetry violated: (%v,%v) vs (%v,%v)", u, p, u2, p2)
	}

	// Completely separated 5 vs 5: U = 0, exact two-sided p = 2 / C(10,5) = 2/252.
	a := []float64{10, 11, 12, 13, 14}
	b := []float64{50, 51, 52, 53, 54}
	u5, p5 := MannWhitneyU(a, b)
	if u5 != 0 {
		t.Fatalf("5v5 U = %v, want 0", u5)
	}
	wantP5 := 2.0 / 252.0
	if math.Abs(p5-wantP5) > 1e-12 {
		t.Fatalf("5v5 p = %.15f, want %.15f", p5, wantP5)
	}

	// Interleaved 4 vs 4: x={1,3,5,7}, y={2,4,6,8}.
	// R1 = 1+3+5+7 = 16, U1 = 16 - 10 = 6, U2 = 16 - 6 = 10 -> Umin = 6.
	// Exact two-sided p for (4,4) U<=6: 2 * (1+1+2+3+5+5+7)/70 = 48/70.
	uInt, pInt := MannWhitneyU([]float64{1, 3, 5, 7}, []float64{2, 4, 6, 8})
	if uInt != 6 {
		t.Fatalf("interleaved U = %v, want 6", uInt)
	}
	wantPInt := 48.0 / 70.0
	if math.Abs(pInt-wantPInt) > 1e-12 {
		t.Fatalf("interleaved p = %.15f, want %.15f", pInt, wantPInt)
	}
}

func TestMannWhitneyUNormalApproxAndTies(t *testing.T) {
	// Large separated samples (n1+n2 = 30 > 20 -> normal approximation).
	x := make([]float64, 15)
	y := make([]float64, 15)
	for i := 0; i < 15; i++ {
		x[i] = float64(100 + i)
		y[i] = float64(200 + i)
	}
	u, p := MannWhitneyU(x, y)
	if u != 0 {
		t.Fatalf("large separated U = %v, want 0", u)
	}
	if p <= 0 || p >= 0.0001 {
		t.Fatalf("large separated p = %g, want in (0, 1e-4)", p)
	}

	// Heavy ties, all identical -> variance = 0, must return p=1.0 without NaN.
	same := []float64{5, 5, 5, 5, 5}
	_, pSame := MannWhitneyU(same, same)
	if math.IsNaN(pSame) || pSame != 1.0 {
		t.Fatalf("all-tied p = %v, want 1.0", pSame)
	}

	// Partial ties across separated groups -> valid p in (0, 0.05).
	tx := []float64{10, 10, 11, 11, 12, 12, 13, 13}
	ty := []float64{20, 20, 21, 21, 22, 22, 23, 23}
	ut, pt := MannWhitneyU(tx, ty)
	if ut != 0 || math.IsNaN(pt) || pt >= 0.01 {
		t.Fatalf("tied separated U=%v p=%v, want U=0 p<0.01", ut, pt)
	}
}

func TestHolmBonferroni(t *testing.T) {
	if got := HolmBonferroni(nil); got != nil {
		t.Fatalf("empty Holm = %v, want nil", got)
	}

	// Textbook step-down check:
	// Input:  [0.01, 0.04, 0.03, 0.005]
	// Sorted: idx3=0.005 (*4=0.02), idx0=0.01 (*3=0.03), idx2=0.03 (*2=0.06), idx1=0.04 (*1=0.04 -> max(0.06,0.04)=0.06).
	in := []float64{0.01, 0.04, 0.03, 0.005}
	want := []float64{0.03, 0.06, 0.06, 0.02}
	got := HolmBonferroni(in)
	if len(got) != len(want) {
		t.Fatalf("len = %d, want %d", len(got), len(want))
	}
	for i := range want {
		if math.Abs(got[i]-want[i]) > 1e-12 {
			t.Fatalf("adj[%d] = %.12f, want %.12f (all=%v)", i, got[i], want[i], got)
		}
	}

	// Clamping at 1.0.
	clamped := HolmBonferroni([]float64{0.4, 0.6, 0.8})
	for i, v := range clamped {
		if v != 1.0 {
			t.Fatalf("clamped[%d] = %v, want 1.0", i, v)
		}
	}
}

func TestBootstrapCIAndSummarize(t *testing.T) {
	samples := []float64{100, 102, 104, 106, 108, 110, 112, 114, 116}
	ci1 := BootstrapPercentileCI(samples, 0.50, 42, 1000)
	ci2 := BootstrapPercentileCI(samples, 0.50, 42, 1000)
	if ci1 != ci2 {
		t.Fatalf("bootstrap CI not deterministic for fixed seed: %v vs %v", ci1, ci2)
	}
	if ci1[0] > 108 || ci1[1] < 108 {
		t.Fatalf("p50 CI %v does not bracket true median 108", ci1)
	}
	if ci1[0] < 100 || ci1[1] > 116 {
		t.Fatalf("p50 CI %v outside sample range [100, 116]", ci1)
	}

	// Delta CI: candidate strictly faster than baseline -> negative CI upper bound.
	base := []float64{200, 202, 204, 206, 208, 210}
	cand := []float64{100, 101, 102, 103, 104, 105}
	dci := BootstrapDeltaCI(base, cand, 0.50, 99, 1000)
	if dci[0] >= 0 || dci[1] >= 0 {
		t.Fatalf("delta CI for clearly faster candidate = %v, want both bounds < 0", dci)
	}

	// SummarizeSamples single-element edge case.
	s1 := SummarizeSamples([]float64{55.5}, 1234, 200)
	if s1.P50MS != 55.5 || s1.P95MS != 55.5 || s1.CV != 0 || s1.P50CI95MS != [2]float64{55.5, 55.5} {
		t.Fatalf("unexpected single-sample summary: %+v", s1)
	}
}

func TestClassifyDelta(t *testing.T) {
	cases := []struct {
		name    string
		baseP50 float64
		candP50 float64
		baseCV  float64
		candCV  float64
		adjP    float64
		want    string
	}{
		{"clearly faster", 100, 80, 0.05, 0.05, 0.01, "FASTER"},
		{"clearly slower", 100, 125, 0.05, 0.05, 0.01, "SLOWER"},
		{"significant but below 5% min effect", 100, 97, 0.02, 0.02, 0.001, "~"},
		{"large delta but not significant after Holm", 100, 70, 0.05, 0.05, 0.08, "~"},
		{"baseline noisy CV", 100, 70, 0.25, 0.05, 0.001, "noisy"},
		{"candidate noisy CV", 100, 130, 0.05, 0.30, 0.001, "noisy"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ClassifyDelta(tc.baseP50, tc.candP50, tc.baseCV, tc.candCV, tc.adjP, 0.05, 0.05, 0.20)
			if got != tc.want {
				t.Fatalf("ClassifyDelta = %q, want %q", got, tc.want)
			}
		})
	}
}
