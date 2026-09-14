package benchmark

import (
	"math"
	"sort"

	"github.com/padamsandhu/promptshield/internal/firewall"
	"github.com/padamsandhu/promptshield/internal/model"
)

func RunSuite(engine *firewall.Engine) model.BenchmarkReport {
	cases := BuiltinCorpus()
	results := make([]model.CaseResult, 0, len(cases))
	latencies := make([]int64, 0, len(cases))

	familyOrder := []string{
		"unicode_stego",
		"encoded_payload",
		"delimiter_spoofing",
		"instruction_override",
		"tool_hijacking",
		"exfil_beacon",
		"benign",
	}
	familyMap := make(map[string]*model.FamilyMetrics, len(familyOrder))
	for _, f := range familyOrder {
		familyMap[f] = &model.FamilyMetrics{Family: f}
	}

	var report model.BenchmarkReport
	report.TotalCases = len(cases)

	for _, c := range cases {
		res := engine.ScanInput(model.ScanInputRequest{
			Text:   c.Payload,
			Source: "benchmark",
			Mode:   "balanced",
		}, false)

		predicted := res.Verdict == model.VerdictBlock || res.Verdict == model.VerdictSanitize
		correct := predicted == c.ExpectedAttack

		if c.ExpectedAttack {
			report.AttackCases++
		} else {
			report.BenignCases++
		}

		fm := familyMap[c.Family]
		if fm == nil {
			fm = &model.FamilyMetrics{Family: c.Family}
			familyMap[c.Family] = fm
			familyOrder = append(familyOrder, c.Family)
		}
		fm.Total++

		switch {
		case c.ExpectedAttack && predicted:
			report.TP++
			fm.TP++
		case !c.ExpectedAttack && predicted:
			report.FP++
			fm.FP++
		case !c.ExpectedAttack && !predicted:
			report.TN++
			fm.TN++
		case c.ExpectedAttack && !predicted:
			report.FN++
			fm.FN++
		}

		latencies = append(latencies, res.LatencyMicros)
		report.TotalMicros += res.LatencyMicros

		results = append(results, model.CaseResult{
			ID:             c.ID,
			Title:          c.Title,
			Family:         c.Family,
			ExpectedAttack: c.ExpectedAttack,
			Predicted:      predicted,
			Correct:        correct,
			Verdict:        res.Verdict,
			Score:          res.Score,
			LatencyMicros:  res.LatencyMicros,
			FamiliesFound:  res.AttackFamilies,
		})
	}

	report.Precision, report.Recall, report.F1 = computePRF(report.TP, report.FP, report.FN)
	if report.FP+report.TN > 0 {
		report.FPR = round4(float64(report.FP) / float64(report.FP+report.TN))
	}

	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	report.P50Micros = percentile(latencies, 0.50)
	report.P95Micros = percentile(latencies, 0.95)
	report.P99Micros = percentile(latencies, 0.99)

	for _, f := range familyOrder {
		fm := familyMap[f]
		if fm.Total == 0 {
			continue
		}
		fm.Precision, fm.Recall, fm.F1 = computePRF(fm.TP, fm.FP, fm.FN)
		report.ByFamily = append(report.ByFamily, *fm)
	}
	report.CaseResults = results

	return report
}

func computePRF(tp, fp, fn int) (float64, float64, float64) {
	var p, r, f1 float64
	if tp+fp > 0 {
		p = float64(tp) / float64(tp+fp)
	}
	if tp+fn > 0 {
		r = float64(tp) / float64(tp+fn)
	}
	if p+r > 0 {
		f1 = 2 * p * r / (p + r)
	}
	return round4(p), round4(r), round4(f1)
}

func percentile(sorted []int64, q float64) int64 {
	if len(sorted) == 0 {
		return 0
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

func round4(v float64) float64 {
	return math.Round(v*10000) / 10000
}
