package main

import (
	"math"
	"math/rand"
	"sort"
)

const (
	// DefaultBootstrapIters is the default resampling count for 95% bootstrap CIs.
	DefaultBootstrapIters = 2000

	// DefaultCompareAlpha is the default family-wise significance level after Holm-Bonferroni correction.
	DefaultCompareAlpha = 0.05

	// DefaultMinEffect is the default minimum practical effect size (5% of baseline p50, Section 6.3).
	DefaultMinEffect = 0.05

	// DefaultCVNoisyThreshold is the default coefficient-of-variation threshold for flagging noisy cells.
	DefaultCVNoisyThreshold = 0.20
)

// PercentileSorted returns the q-th nearest-rank percentile of a non-empty sorted slice,
// matching tools/stress-remote/metrics.go:86-104.
func PercentileSorted(sorted []float64, q float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	if q <= 0 {
		return sorted[0]
	}
	if q >= 1 {
		return sorted[len(sorted)-1]
	}
	idx := int(math.Ceil(q*float64(len(sorted)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

// MeanStdDev returns the arithmetic mean and unbiased sample standard deviation (n-1 denominator).
func MeanStdDev(samples []float64) (mean, stddev float64) {
	n := len(samples)
	if n == 0 {
		return 0, 0
	}
	var sum float64
	for _, v := range samples {
		sum += v
	}
	mean = sum / float64(n)
	if n < 2 {
		return mean, 0
	}
	var sq float64
	for _, v := range samples {
		d := v - mean
		sq += d * d
	}
	stddev = math.Sqrt(sq / float64(n-1))
	return mean, stddev
}

// SummarizeSamples computes percentiles, spread, CV, and seeded bootstrap 95% CIs.
func SummarizeSamples(samples []float64, seed int64, bootIters int) LatencyStatsSummary {
	if len(samples) == 0 {
		return LatencyStatsSummary{}
	}
	if bootIters <= 0 {
		bootIters = DefaultBootstrapIters
	}
	sorted := append([]float64(nil), samples...)
	sort.Float64s(sorted)

	p25 := PercentileSorted(sorted, 0.25)
	p50 := PercentileSorted(sorted, 0.50)
	p75 := PercentileSorted(sorted, 0.75)
	p95 := PercentileSorted(sorted, 0.95)
	maxVal := sorted[len(sorted)-1]
	mean, stddev := MeanStdDev(sorted)
	var cv float64
	if mean > 0 && len(sorted) >= 2 {
		cv = stddev / mean
	}

	p50CI := BootstrapPercentileCI(sorted, 0.50, seed, bootIters)
	p95CI := BootstrapPercentileCI(sorted, 0.95, seed+1, bootIters)

	return LatencyStatsSummary{
		P50MS:     roundTo(p50, 3),
		P95MS:     roundTo(p95, 3),
		MaxMS:     roundTo(maxVal, 3),
		MeanMS:    roundTo(mean, 3),
		StdDevMS:  roundTo(stddev, 3),
		IQRMS:     roundTo(p75-p25, 3),
		CV:        roundTo(cv, 4),
		P50CI95MS: [2]float64{roundTo(p50CI[0], 3), roundTo(p50CI[1], 3)},
		P95CI95MS: [2]float64{roundTo(p95CI[0], 3), roundTo(p95CI[1], 3)},
	}
}

// BootstrapPercentileCI computes a deterministic seeded 95% bootstrap confidence interval
// for the q-th nearest-rank percentile of samples.
func BootstrapPercentileCI(samples []float64, q float64, seed int64, iters int) [2]float64 {
	n := len(samples)
	if n == 0 {
		return [2]float64{0, 0}
	}
	if n == 1 {
		return [2]float64{samples[0], samples[0]}
	}
	if iters <= 0 {
		iters = DefaultBootstrapIters
	}
	rng := rand.New(rand.NewSource(seed))
	est := make([]float64, iters)
	buf := make([]float64, n)
	for b := 0; b < iters; b++ {
		for i := 0; i < n; i++ {
			buf[i] = samples[rng.Intn(n)]
		}
		sort.Float64s(buf)
		est[b] = PercentileSorted(buf, q)
	}
	sort.Float64s(est)
	return [2]float64{
		PercentileSorted(est, 0.025),
		PercentileSorted(est, 0.975),
	}
}

// BootstrapDeltaCI computes a deterministic seeded 95% bootstrap confidence interval
// for (percentile(cand, q) - percentile(base, q)).
func BootstrapDeltaCI(base, cand []float64, q float64, seed int64, iters int) [2]float64 {
	nb, nc := len(base), len(cand)
	if nb == 0 || nc == 0 {
		return [2]float64{0, 0}
	}
	if nb == 1 && nc == 1 {
		d := cand[0] - base[0]
		return [2]float64{d, d}
	}
	if iters <= 0 {
		iters = DefaultBootstrapIters
	}
	rng := rand.New(rand.NewSource(seed))
	est := make([]float64, iters)
	bBuf := make([]float64, nb)
	cBuf := make([]float64, nc)
	for b := 0; b < iters; b++ {
		for i := 0; i < nb; i++ {
			bBuf[i] = base[rng.Intn(nb)]
		}
		for i := 0; i < nc; i++ {
			cBuf[i] = cand[rng.Intn(nc)]
		}
		sort.Float64s(bBuf)
		sort.Float64s(cBuf)
		est[b] = PercentileSorted(cBuf, q) - PercentileSorted(bBuf, q)
	}
	sort.Float64s(est)
	return [2]float64{
		PercentileSorted(est, 0.025),
		PercentileSorted(est, 0.975),
	}
}

// MannWhitneyU performs a two-sided Mann-Whitney U test (Wilcoxon rank-sum test)
// comparing samples x and y without assuming normality.
// Uses exact null distribution DP for small tie-free samples (n1+n2 <= 20) and
// tie-corrected normal approximation with continuity correction otherwise.
func MannWhitneyU(x, y []float64) (u float64, pValue float64) {
	n1, n2 := len(x), len(y)
	if n1 == 0 || n2 == 0 {
		return 0, 1.0
	}
	type obs struct {
		val   float64
		group int
	}
	all := make([]obs, 0, n1+n2)
	for _, v := range x {
		all = append(all, obs{val: v, group: 0})
	}
	for _, v := range y {
		all = append(all, obs{val: v, group: 1})
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].val != all[j].val {
			return all[i].val < all[j].val
		}
		return all[i].group < all[j].group
	})

	var (
		r1      float64
		tieSum  float64
		hasTies bool
	)
	for i := 0; i < len(all); {
		j := i + 1
		for j < len(all) && all[j].val == all[i].val {
			j++
		}
		t := j - i
		if t > 1 {
			hasTies = true
			tf := float64(t)
			tieSum += tf*tf*tf - tf
		}
		// Average 1-based rank across [i+1 .. j].
		avgRank := float64(i+1+j) / 2.0
		for k := i; k < j; k++ {
			if all[k].group == 0 {
				r1 += avgRank
			}
		}
		i = j
	}

	u1 := r1 - float64(n1*(n1+1))/2.0
	u2 := float64(n1*n2) - u1
	uMin := math.Min(u1, u2)
	if uMin < 0 {
		uMin = 0
	}

	if !hasTies && n1+n2 <= 20 {
		p := exactMannWhitneyTwoSided(n1, n2, int(math.Round(uMin)))
		return uMin, p
	}

	nTot := float64(n1 + n2)
	if nTot <= 1 {
		return uMin, 1.0
	}
	mu := float64(n1*n2) / 2.0
	tieTerm := tieSum / (nTot * (nTot - 1.0))
	variance := (float64(n1*n2) / 12.0) * ((nTot + 1.0) - tieTerm)
	if variance <= 0 {
		return uMin, 1.0
	}
	sigma := math.Sqrt(variance)
	diff := math.Abs(uMin-mu) - 0.5
	if diff < 0 {
		diff = 0
	}
	z := diff / sigma
	p := math.Erfc(z / math.Sqrt2)
	if p > 1.0 {
		p = 1.0
	}
	if p < 0 {
		p = 0
	}
	return uMin, p
}

// exactMannWhitneyTwoSided computes 2 * P(U <= uObs) under the exact null distribution
// for tie-free samples of sizes n1, n2 (with n1+n2 <= 20).
func exactMannWhitneyTwoSided(n1, n2, uObs int) float64 {
	maxU := n1 * n2
	if uObs < 0 {
		return 0
	}
	if uObs*2 >= maxU {
		return 1.0
	}

	// dp[a][b][u] = number of orderings of a items in X and b items in Y with U = u.
	dp := make([][][]uint64, n1+1)
	for a := 0; a <= n1; a++ {
		dp[a] = make([][]uint64, n2+1)
		for b := 0; b <= n2; b++ {
			dp[a][b] = make([]uint64, a*b+1)
		}
	}
	dp[0][0][0] = 1
	for a := 0; a <= n1; a++ {
		for b := 0; b <= n2; b++ {
			if a == 0 && b == 0 {
				continue
			}
			cur := dp[a][b]
			if a > 0 {
				prev := dp[a-1][b]
				for u, cnt := range prev {
					cur[u+b] += cnt
				}
			}
			if b > 0 {
				prev := dp[a][b-1]
				for u, cnt := range prev {
					cur[u] += cnt
				}
			}
		}
	}

	var total, tail uint64
	for u, cnt := range dp[n1][n2] {
		total += cnt
		if u <= uObs {
			tail += cnt
		}
	}
	if total == 0 {
		return 1.0
	}
	p := 2.0 * float64(tail) / float64(total)
	if p > 1.0 {
		p = 1.0
	}
	return p
}

// HolmBonferroni computes step-down Holm-Bonferroni adjusted p-values for a family of tests.
func HolmBonferroni(pValues []float64) []float64 {
	m := len(pValues)
	if m == 0 {
		return nil
	}
	idx := make([]int, m)
	for i := range idx {
		idx[i] = i
	}
	sort.Slice(idx, func(i, j int) bool {
		pi, pj := pValues[idx[i]], pValues[idx[j]]
		if pi != pj {
			return pi < pj
		}
		return idx[i] < idx[j]
	})

	adj := make([]float64, m)
	prev := 0.0
	for rank, orig := range idx {
		p := pValues[orig]
		if math.IsNaN(p) || p < 0 {
			p = 0
		}
		if p > 1 {
			p = 1
		}
		val := p * float64(m-rank)
		if val < prev {
			val = prev
		}
		if val > 1.0 {
			val = 1.0
		}
		adj[orig] = val
		prev = val
	}
	return adj
}

// ClassifyDelta assigns the comparison marker (Section 6.3 & 6.4):
//   - "noisy" if either baseline or candidate CV exceeds cvNoisy (when cvNoisy > 0)
//   - "FASTER" if adjP < alpha, relDelta <= -minEffect (candidate lower latency than baseline)
//   - "SLOWER" if adjP < alpha, relDelta >= +minEffect (candidate higher latency than baseline)
//   - "~" otherwise (not statistically significant or below minimum effect threshold)
func ClassifyDelta(baseP50, candP50, baseCV, candCV, adjP, alpha, minEffect, cvNoisy float64) string {
	if cvNoisy > 0 && (baseCV > cvNoisy || candCV > cvNoisy) {
		return "noisy"
	}
	if baseP50 <= 0 {
		return "~"
	}
	rel := (candP50 - baseP50) / baseP50
	if adjP < alpha && math.Abs(rel) >= minEffect {
		if rel < 0 {
			return "FASTER"
		}
		return "SLOWER"
	}
	return "~"
}
