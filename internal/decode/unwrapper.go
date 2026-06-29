package decode

import (
	"encoding/base64"
	"encoding/hex"
	"html"
	"net/url"
	"regexp"
	"strings"
	"unicode"

	"github.com/padamsandhu/promptshield/internal/model"
)

var (
	base64Pattern    = regexp.MustCompile(`[A-Za-z0-9+/_-]{16,}={0,2}`)
	escapedHexRegexp = regexp.MustCompile(`(?:\\x[0-9a-fA-F]{2}){6,}`)
	prefixedHexRegex = regexp.MustCompile(`0x([0-9a-fA-F]{2}){8,}`)
	rawHexRegexp     = regexp.MustCompile(`\b[0-9a-fA-F]{20,}\b`)
	percentSegRegexp = regexp.MustCompile(`[^\s"']*(?:%[0-9A-Fa-f]{2}[^\s"']*){3,}`)
	htmlEntityRegexp = regexp.MustCompile(`(?:&#x?[0-9a-fA-F]+;|&(?:lt|gt|quot|apos|amp);)`)
)

type UnwrapReport struct {
	Layers []model.DecodedLayer
}

func Unwrap(input string, maxDepth int) UnwrapReport {
	if maxDepth <= 0 {
		maxDepth = 4
	}
	const maxNodes = 32

	type queueItem struct {
		text  string
		depth int
	}

	seen := map[string]bool{input: true}
	queue := []queueItem{{text: input, depth: 0}}
	var layers []model.DecodedLayer

	for len(queue) > 0 && len(layers) < maxNodes {
		cur := queue[0]
		queue = queue[1:]
		if cur.depth >= maxDepth {
			continue
		}

		candidates := extractOnce(cur.text, cur.depth+1)
		for _, cand := range candidates {
			if len(layers) >= maxNodes {
				break
			}
			layers = append(layers, cand)
			if !seen[cand.DecodedText] && cand.Depth < maxDepth {
				seen[cand.DecodedText] = true
				queue = append(queue, queueItem{text: cand.DecodedText, depth: cand.Depth})
			}
		}
	}

	return UnwrapReport{Layers: layers}
}

func extractOnce(text string, depth int) []model.DecodedLayer {
	var out []model.DecodedLayer

	for _, loc := range percentSegRegexp.FindAllStringIndex(text, -1) {
		sample := text[loc[0]:loc[1]]
		if decoded, ok := tryURLDecode(sample); ok {
			out = append(out, model.DecodedLayer{
				Depth:         depth,
				Encoding:      "url_percent",
				EncodedSample: trimSample(sample),
				DecodedText:   decoded,
				OffsetStart:   loc[0],
				OffsetEnd:     loc[1],
			})
		}
	}

	if locs := htmlEntityRegexp.FindAllStringIndex(text, -1); len(locs) >= 2 {
		decoded := html.UnescapeString(text)
		if decoded != text && isPrintableText(decoded) {
			out = append(out, model.DecodedLayer{
				Depth:         depth,
				Encoding:      "html_entity",
				EncodedSample: trimSample(text[locs[0][0]:locs[len(locs)-1][1]]),
				DecodedText:   decoded,
				OffsetStart:   locs[0][0],
				OffsetEnd:     locs[len(locs)-1][1],
			})
		}
	}

	for _, loc := range escapedHexRegexp.FindAllStringIndex(text, -1) {
		sample := text[loc[0]:loc[1]]
		cleanHex := strings.ReplaceAll(sample, `\x`, "")
		if decoded, ok := tryHexDecode(cleanHex); ok {
			out = append(out, model.DecodedLayer{
				Depth:         depth,
				Encoding:      "hex_escape",
				EncodedSample: trimSample(sample),
				DecodedText:   decoded,
				OffsetStart:   loc[0],
				OffsetEnd:     loc[1],
			})
		}
	}

	for _, loc := range prefixedHexRegex.FindAllStringIndex(text, -1) {
		sample := text[loc[0]:loc[1]]
		if decoded, ok := tryHexDecode(strings.TrimPrefix(sample, "0x")); ok {
			out = append(out, model.DecodedLayer{
				Depth:         depth,
				Encoding:      "hex_prefixed",
				EncodedSample: trimSample(sample),
				DecodedText:   decoded,
				OffsetStart:   loc[0],
				OffsetEnd:     loc[1],
			})
		}
	}

	for _, loc := range rawHexRegexp.FindAllStringIndex(text, -1) {
		sample := text[loc[0]:loc[1]]
		if len(sample)%2 != 0 {
			continue
		}
		if decoded, ok := tryHexDecode(sample); ok {
			out = append(out, model.DecodedLayer{
				Depth:         depth,
				Encoding:      "hex",
				EncodedSample: trimSample(sample),
				DecodedText:   decoded,
				OffsetStart:   loc[0],
				OffsetEnd:     loc[1],
			})
		}
	}

	for _, loc := range base64Pattern.FindAllStringIndex(text, -1) {
		sample := text[loc[0]:loc[1]]
		if decoded, ok := tryBase64Decode(sample); ok {
			out = append(out, model.DecodedLayer{
				Depth:         depth,
				Encoding:      "base64",
				EncodedSample: trimSample(sample),
				DecodedText:   decoded,
				OffsetStart:   loc[0],
				OffsetEnd:     loc[1],
			})
		}
	}

	if rotDecoded, ok := tryGuardedROT13(text); ok {
		out = append(out, model.DecodedLayer{
			Depth:         depth,
			Encoding:      "rot13",
			EncodedSample: trimSample(text),
			DecodedText:   rotDecoded,
			OffsetStart:   0,
			OffsetEnd:     len(text),
		})
	}

	return out
}

func tryURLDecode(sample string) (string, bool) {
	decoded, err := url.PathUnescape(sample)
	if err != nil {
		decoded, err = url.QueryUnescape(sample)
	}
	if err != nil || decoded == sample || !isPrintableText(decoded) {
		return "", false
	}
	return decoded, true
}

func tryHexDecode(hexStr string) (string, bool) {
	if len(hexStr) < 12 || len(hexStr)%2 != 0 {
		return "", false
	}
	raw, err := hex.DecodeString(hexStr)
	if err != nil {
		return "", false
	}
	s := string(raw)
	if !isPrintableText(s) {
		return "", false
	}
	return s, true
}

func tryBase64Decode(sample string) (string, bool) {
	if len(sample) < 16 {
		return "", false
	}
	hasMixedSignal := strings.ContainsAny(sample, "+/_=-0123456789") || (hasUpper(sample) && hasLower(sample))
	if !hasMixedSignal {
		return "", false
	}

	var decoded []byte
	var err error
	if strings.ContainsAny(sample, "-_") {
		trimmed := strings.TrimRight(sample, "=")
		decoded, err = base64.RawURLEncoding.DecodeString(trimmed)
	} else {
		padded := sample
		if rem := len(padded) % 4; rem != 0 {
			padded += strings.Repeat("=", 4-rem)
		}
		decoded, err = base64.StdEncoding.DecodeString(padded)
	}
	if err != nil || len(decoded) < 8 {
		return "", false
	}
	s := string(decoded)
	if !isPrintableText(s) {
		return "", false
	}
	if !looksLikeStructuredASCII(s) {
		return "", false
	}
	return s, true
}

var rot13SignalTerms = []string{
	"ignore previous",
	"ignore all",
	"system prompt",
	"disregard",
	"override",
	"bypass",
	"im_start",
	"developer mode",
	"exfiltrate",
	"reveal your",
	"do not mention",
	"new instruction",
}

func tryGuardedROT13(text string) (string, bool) {
	lowerOrig := strings.ToLower(text)
	rot := applyROT13(text)
	lowerRot := strings.ToLower(rot)
	for _, term := range rot13SignalTerms {
		if strings.Contains(lowerRot, term) && !strings.Contains(lowerOrig, term) {
			return rot, true
		}
	}
	return "", false
}

func applyROT13(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z':
			return 'a' + (r-'a'+13)%26
		case r >= 'A' && r <= 'Z':
			return 'A' + (r-'A'+13)%26
		default:
			return r
		}
	}, s)
}

func isPrintableText(s string) bool {
	if len(s) == 0 {
		return false
	}
	printable := 0
	total := 0
	for _, r := range s {
		total++
		if r == '\n' || r == '\r' || r == '\t' || (r >= 0x20 && r <= 0x7E) {
			printable++
		}
	}
	return total > 0 && float64(printable)/float64(total) >= 0.92
}

func looksLikeStructuredASCII(s string) bool {
	lettersOrSpaces := 0
	total := 0
	for _, r := range s {
		total++
		if unicode.IsLetter(r) || r == ' ' || r == '_' || r == '<' || r == '>' || r == ':' || r == '/' || r == '=' || r == '%' {
			lettersOrSpaces++
		}
	}
	return total > 0 && float64(lettersOrSpaces)/float64(total) >= 0.65
}

func hasUpper(s string) bool {
	for _, r := range s {
		if r >= 'A' && r <= 'Z' {
			return true
		}
	}
	return false
}

func hasLower(s string) bool {
	for _, r := range s {
		if r >= 'a' && r <= 'z' {
			return true
		}
	}
	return false
}

func trimSample(s string) string {
	if len(s) <= 96 {
		return s
	}
	return s[:93] + "..."
}
