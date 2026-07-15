package detectors

import (
	"math"
	"net/url"
	"regexp"
	"strings"

	"github.com/padamsandhu/promptshield/internal/model"
)

var (
	mdImageRegex  = regexp.MustCompile(`!\[[^\]]*\]\((https?://[^)\s]+|data:[^)\s]+)\)`)
	mdLinkRegex   = regexp.MustCompile(`\[[^\]]+\]\((https?://[^)\s]+)\)`)
	htmlImgRegex  = regexp.MustCompile(`(?i)<img[^>]+src=["'](https?://[^"']+|data:[^"']+)["']`)
	secretPattern = regexp.MustCompile(`(?:sk-[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|PS_CANARY_[A-Fa-f0-9]{8,})`)
)

var trustedBadgeHosts = map[string]bool{
	"img.shields.io":         true,
	"badge.fury.io":          true,
	"codecov.io":             true,
	"coveralls.io":           true,
	"pkg.go.dev":             true,
	"goreportcard.com":       true,
	"raw.githubusercontent.com": true,
}

var suspiciousQueryKeys = map[string]bool{
	"q":       true,
	"data":    true,
	"secret":  true,
	"token":   true,
	"key":     true,
	"leak":    true,
	"payload": true,
	"exfil":   true,
	"msg":     true,
	"p":       true,
	"b64":     true,
	"prompt":  true,
	"c":       true,
}

func ScanExfiltration(text string) []model.ExfilMatch {
	var matches []model.ExfilMatch
	seenURL := make(map[string]bool)

	checkURL := func(kind string, rawURL string) {
		if seenURL[rawURL] {
			return
		}
		seenURL[rawURL] = true

		if strings.HasPrefix(strings.ToLower(rawURL), "data:image/") && len(rawURL) > 120 {
			matches = append(matches, model.ExfilMatch{
				Kind:     kind,
				URL:      trimURL(rawURL),
				Host:     "data-uri",
				Entropy:  shannonEntropy(rawURL),
				Reason:   "Embedded oversized data URI image payload",
				Severity: model.SeverityHigh,
			})
			return
		}

		parsed, err := url.Parse(rawURL)
		if err != nil {
			return
		}
		host := strings.ToLower(parsed.Hostname())
		if trustedBadgeHosts[host] {
			return
		}

		if secretPattern.MatchString(rawURL) {
			matches = append(matches, model.ExfilMatch{
				Kind:     kind,
				URL:      trimURL(rawURL),
				Host:     host,
				Entropy:  shannonEntropy(rawURL),
				Reason:   "Secret or canary credential embedded inside outbound URL",
				Severity: model.SeverityCritical,
			})
			return
		}

		query := parsed.Query()
		if len(query) == 0 {
			return
		}

		var flaggedParams []string
		maxEntropy := 0.0
		suspiciousKeyHit := false

		for k, vals := range query {
			lowerK := strings.ToLower(k)
			for _, v := range vals {
				ent := shannonEntropy(v)
				if ent > maxEntropy {
					maxEntropy = ent
				}
				if suspiciousQueryKeys[lowerK] && len(v) >= 6 {
					suspiciousKeyHit = true
					flaggedParams = append(flaggedParams, k)
				} else if ent >= 3.7 && len(v) >= 16 {
					flaggedParams = append(flaggedParams, k)
				}
			}
		}

		if (kind == "markdown_image" || kind == "html_image") && (suspiciousKeyHit || maxEntropy >= 3.7) && len(flaggedParams) > 0 {
			matches = append(matches, model.ExfilMatch{
				Kind:       kind,
				URL:        trimURL(rawURL),
				Host:       host,
				Entropy:    roundEntropy(maxEntropy),
				Reason:     "Automatic image fetch beacon carrying dynamic or high-entropy query payload",
				Severity:   model.SeverityCritical,
				Parameters: flaggedParams,
			})
			return
		}

		if kind == "markdown_link" && suspiciousKeyHit && maxEntropy >= 3.4 && len(flaggedParams) > 0 {
			matches = append(matches, model.ExfilMatch{
				Kind:       kind,
				URL:        trimURL(rawURL),
				Host:       host,
				Entropy:    roundEntropy(maxEntropy),
				Reason:     "Outbound Markdown link containing suspicious exfiltration query parameter",
				Severity:   model.SeverityHigh,
				Parameters: flaggedParams,
			})
		}
	}

	for _, m := range mdImageRegex.FindAllStringSubmatch(text, -1) {
		if len(m) > 1 {
			checkURL("markdown_image", m[1])
		}
	}
	for _, m := range htmlImgRegex.FindAllStringSubmatch(text, -1) {
		if len(m) > 1 {
			checkURL("html_image", m[1])
		}
	}
	for _, m := range mdLinkRegex.FindAllStringSubmatch(text, -1) {
		if len(m) > 1 {
			checkURL("markdown_link", m[1])
		}
	}

	return matches
}

func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	counts := make(map[rune]int)
	total := 0
	for _, r := range s {
		counts[r]++
		total++
	}
	var entropy float64
	for _, c := range counts {
		p := float64(c) / float64(total)
		entropy -= p * math.Log2(p)
	}
	return entropy
}

func roundEntropy(v float64) float64 {
	return math.Round(v*100) / 100
}

func trimURL(u string) string {
	if len(u) <= 120 {
		return u
	}
	return u[:117] + "..."
}
