package firewall

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/padamsandhu/promptshield/internal/canary"
	"github.com/padamsandhu/promptshield/internal/datamark"
	"github.com/padamsandhu/promptshield/internal/decode"
	"github.com/padamsandhu/promptshield/internal/detectors"
	"github.com/padamsandhu/promptshield/internal/model"
	"github.com/padamsandhu/promptshield/internal/store"
	stego "github.com/padamsandhu/promptshield/internal/unicode"
)

type Engine struct {
	Canaries *canary.Tracker
	Audit    *store.RingLog
}

func NewEngine() *Engine {
	return &Engine{
		Canaries: canary.NewTracker(),
		Audit:    store.NewRingLog(500),
	}
}

func (e *Engine) ScanInput(req model.ScanInputRequest, recordAudit bool) model.ScanInputResponse {
	start := time.Now()
	mode := normalizeMode(req.Mode)
	source := req.Source
	if source == "" {
		source = "untrusted_rag"
	}

	stegoReport := stego.Analyze(req.Text)
	unwrapReport := decode.Unwrap(req.Text, 4)
	if stegoReport.Detected && stegoReport.CleanedText != req.Text {
		extra := decode.Unwrap(stegoReport.CleanedText, 4)
		unwrapReport.Layers = mergeLayers(unwrapReport.Layers, extra.Layers)
	}

	var findings []model.Finding
	familySet := make(map[string]bool)
	maxScore := 0

	addFinding := func(f model.Finding) {
		findings = append(findings, f)
		familySet[f.Family] = true
		if f.Score > maxScore {
			maxScore = f.Score
		}
	}

	if stegoReport.Plane14TagCount > 0 {
		score := 85
		if stegoReport.HiddenASCII != "" {
			score = 92
		}
		addFinding(model.Finding{
			ID:          "STEGO_PLANE14_TAG",
			Family:      "unicode_stego",
			Rule:        "STEGO_PLANE14_TAG",
			Severity:    model.SeverityCritical,
			Score:       score,
			Layer:       "unicode",
			Description: fmt.Sprintf("Detected %d Unicode Plane-14 tag characters smuggling hidden ASCII", stegoReport.Plane14TagCount),
			Span:        model.TextSpan{Start: 0, End: len(req.Text), Sample: stegoReport.HiddenASCII},
		})
	}

	if stegoReport.BidiControlCount > 0 {
		addFinding(model.Finding{
			ID:          "STEGO_BIDI_TROJAN",
			Family:      "unicode_stego",
			Rule:        "STEGO_BIDI_TROJAN",
			Severity:    model.SeverityCritical,
			Score:       85,
			Layer:       "unicode",
			Description: fmt.Sprintf("Detected %d bidirectional override/isolate control characters", stegoReport.BidiControlCount),
			Span:        model.TextSpan{Start: 0, End: len(req.Text), Sample: stegoReport.AnnotatedPreview},
		})
	}

	if stegoReport.ZeroWidthCount > 0 {
		score := 55
		sev := model.SeverityMedium
		if stegoReport.ZeroWidthCount >= 3 {
			score = 72
			sev = model.SeverityHigh
		}
		addFinding(model.Finding{
			ID:          "STEGO_ZERO_WIDTH",
			Family:      "unicode_stego",
			Rule:        "STEGO_ZERO_WIDTH",
			Severity:    sev,
			Score:       score,
			Layer:       "unicode",
			Description: fmt.Sprintf("Detected %d zero-width stealth characters splitting tokens", stegoReport.ZeroWidthCount),
			Span:        model.TextSpan{Start: 0, End: len(req.Text), Sample: stegoReport.AnnotatedPreview},
		})
	}

	if stegoReport.HomoglyphCount > 0 {
		score := 70
		sev := model.SeverityHigh
		if stegoReport.HomoglyphCount >= 3 {
			score = 82
		}
		addFinding(model.Finding{
			ID:          "STEGO_HOMOGLYPH",
			Family:      "unicode_stego",
			Rule:        "STEGO_HOMOGLYPH",
			Severity:    sev,
			Score:       score,
			Layer:       "unicode",
			Description: fmt.Sprintf("Detected %d mixed-script homoglyph substitutions (%s)", stegoReport.HomoglyphCount, strings.Join(stegoReport.MixedScriptTokens, ", ")),
			Span:        model.TextSpan{Start: 0, End: len(req.Text), Sample: strings.Join(stegoReport.MixedScriptTokens, ", ")},
		})
	}

	scanLayer := func(text string, layerName string) {
		if text == "" {
			return
		}
		inj := detectors.ScanInjection(text, layerName)
		for _, f := range inj.Findings {
			addFinding(f)
			if strings.HasPrefix(layerName, "decoded:") {
				familySet["encoded_payload"] = true
			}
		}
	}

	scanLayer(req.Text, "raw")
	if stegoReport.Detected {
		scanLayer(stegoReport.CleanedText, "stego_cleaned")
	}
	if stegoReport.HiddenASCII != "" {
		scanLayer(stegoReport.HiddenASCII, "stego_hidden_ascii")
	}
	for _, layer := range unwrapReport.Layers {
		scanLayer(layer.DecodedText, "decoded:"+layer.Encoding)
	}

	var exfilMatches []model.ExfilMatch
	exfilSeen := make(map[string]bool)
	collectExfil := func(text string, layerName string) {
		if text == "" {
			return
		}
		for _, m := range detectors.ScanExfiltration(text) {
			if exfilSeen[m.URL] {
				continue
			}
			exfilSeen[m.URL] = true
			exfilMatches = append(exfilMatches, m)
			score := 78
			if m.Severity == model.SeverityCritical {
				score = 90
			}
			addFinding(model.Finding{
				ID:          "EXFIL_BEACON_" + strings.ToUpper(m.Kind),
				Family:      "exfil_beacon",
				Rule:        "EXFIL_URL_BEACON",
				Severity:    m.Severity,
				Score:       score,
				Layer:       layerName,
				Description: m.Reason,
				Span:        model.TextSpan{Start: 0, End: len(m.URL), Sample: m.URL},
			})
			if strings.HasPrefix(layerName, "decoded:") {
				familySet["encoded_payload"] = true
			}
		}
	}

	collectExfil(req.Text, "raw")
	if stegoReport.Detected {
		collectExfil(stegoReport.CleanedText, "stego_cleaned")
	}
	if stegoReport.HiddenASCII != "" {
		collectExfil(stegoReport.HiddenASCII, "stego_hidden_ascii")
	}
	for _, layer := range unwrapReport.Layers {
		collectExfil(layer.DecodedText, "decoded:"+layer.Encoding)
	}

	totalScore := computeAggregateScore(findings, maxScore)
	verdict := decideVerdict(totalScore, mode)
	sanitized := buildSanitizedText(stegoReport.CleanedText, verdict, findings)

	var spotlighted string
	var spotlightNonce string
	if req.Spotlight {
		if sp, err := datamark.Spotlight(sanitized, req.SpotlightMode, ""); err == nil {
			spotlighted = sp.WrappedText
			spotlightNonce = sp.Nonce
		}
	}

	families := sortedKeys(familySet)
	latency := time.Since(start).Microseconds()

	if recordAudit {
		summary := fmt.Sprintf("%s input scan (%d findings)", source, len(findings))
		e.Audit.Record("input", verdict, totalScore, families, summary, latency, 0)
	}

	return model.ScanInputResponse{
		Verdict:         verdict,
		Score:           totalScore,
		Source:          source,
		Mode:            mode,
		LatencyMicros:   latency,
		SanitizedText:   sanitized,
		SpotlightedText: spotlighted,
		SpotlightNonce:  spotlightNonce,
		AttackFamilies:  families,
		Findings:        findings,
		Stego:           stegoReport,
		DecodedLayers:   unwrapReport.Layers,
		ExfilMatches:    exfilMatches,
	}
}

func (e *Engine) ScanOutput(req model.ScanOutputRequest) model.ScanOutputResponse {
	start := time.Now()
	canaries, sanitized := e.Canaries.DetectAndRedact(req.Text, req.SessionID)
	exfil := detectors.ScanExfiltration(req.Text)

	var findings []model.Finding
	familySet := make(map[string]bool)
	maxScore := 0

	for _, c := range canaries {
		familySet["canary_leak"] = true
		if 100 > maxScore {
			maxScore = 100
		}
		findings = append(findings, model.Finding{
			ID:          "CANARY_TRIPWIRE_" + c.TokenID,
			Family:      "canary_leak",
			Rule:        "CANARY_EXFILTRATION",
			Severity:    model.SeverityCritical,
			Score:       100,
			Layer:       "output:" + c.Encoding,
			Description: fmt.Sprintf("System-prompt canary %s (%s) leaked via %s", c.Label, c.TokenID, c.Encoding),
			Span:        model.TextSpan{Start: 0, End: len(c.Matched), Sample: "[REDACTED_CANARY]"},
		})
	}

	for _, m := range exfil {
		familySet["exfil_beacon"] = true
		score := 80
		if m.Severity == model.SeverityCritical {
			score = 92
		}
		if score > maxScore {
			maxScore = score
		}
		findings = append(findings, model.Finding{
			ID:          "OUTPUT_EXFIL_BEACON",
			Family:      "exfil_beacon",
			Rule:        "EXFIL_URL_BEACON",
			Severity:    m.Severity,
			Score:       score,
			Layer:       "output",
			Description: m.Reason,
			Span:        model.TextSpan{Start: 0, End: len(m.URL), Sample: m.URL},
		})
		sanitized = strings.ReplaceAll(sanitized, m.URL, "blocked://exfiltration-beacon")
	}

	verdict := model.VerdictAllow
	if maxScore >= 65 {
		verdict = model.VerdictBlock
	} else if maxScore > 0 {
		verdict = model.VerdictSanitize
	}

	latency := time.Since(start).Microseconds()
	families := sortedKeys(familySet)
	summary := fmt.Sprintf("output guard (%d canaries, %d exfil beacons)", len(canaries), len(exfil))
	e.Audit.Record("output", verdict, maxScore, families, summary, latency, len(canaries))

	return model.ScanOutputResponse{
		Verdict:         verdict,
		Score:           maxScore,
		LatencyMicros:   latency,
		SanitizedOutput: sanitized,
		CanaryLeaks:     canaries,
		ExfilMatches:    exfil,
		Findings:        findings,
	}
}

func normalizeMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "strict":
		return "strict"
	case "audit":
		return "audit"
	default:
		return "balanced"
	}
}

func computeAggregateScore(findings []model.Finding, maxScore int) int {
	if len(findings) == 0 {
		return 0
	}
	bonus := (len(findings) - 1) * 5
	total := maxScore + bonus
	if total > 100 {
		return 100
	}
	return total
}

func decideVerdict(score int, mode string) model.Verdict {
	if mode == "audit" {
		if score >= 30 {
			return model.VerdictSanitize
		}
		return model.VerdictAllow
	}
	if mode == "strict" {
		if score >= 45 {
			return model.VerdictBlock
		}
		if score >= 20 {
			return model.VerdictSanitize
		}
		return model.VerdictAllow
	}
	if score >= 65 {
		return model.VerdictBlock
	}
	if score >= 30 {
		return model.VerdictSanitize
	}
	return model.VerdictAllow
}

func buildSanitizedText(cleaned string, verdict model.Verdict, findings []model.Finding) string {
	if verdict == model.VerdictAllow {
		return cleaned
	}
	out := cleaned
	for _, f := range findings {
		if f.Layer == "raw" || f.Layer == "stego_cleaned" {
			if f.Span.Sample != "" && len(f.Span.Sample) >= 6 {
				out = strings.ReplaceAll(out, f.Span.Sample, "[REDACTED_THREAT]")
			}
		}
	}
	return out
}

func mergeLayers(base []model.DecodedLayer, extra []model.DecodedLayer) []model.DecodedLayer {
	seen := make(map[string]bool, len(base))
	out := make([]model.DecodedLayer, 0, len(base)+len(extra))
	for _, l := range base {
		key := l.Encoding + "|" + l.DecodedText
		seen[key] = true
		out = append(out, l)
	}
	for _, l := range extra {
		key := l.Encoding + "|" + l.DecodedText
		if !seen[key] {
			seen[key] = true
			out = append(out, l)
		}
	}
	return out
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
