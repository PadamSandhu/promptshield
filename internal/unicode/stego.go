package unicode

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/padamsandhu/promptshield/internal/model"
)

var zeroWidthNames = map[rune]string{
	0x200B: "ZERO WIDTH SPACE",
	0x200C: "ZERO WIDTH NON-JOINER",
	0x200D: "ZERO WIDTH JOINER",
	0x200E: "LEFT-TO-RIGHT MARK",
	0x200F: "RIGHT-TO-LEFT MARK",
	0x2060: "WORD JOINER",
	0xFEFF: "ZERO WIDTH NO-BREAK SPACE",
	0x034F: "COMBINING GRAPHEME JOINER",
	0x180E: "MONGOLIAN VOWEL SEPARATOR",
	0x00AD: "SOFT HYPHEN",
}

var bidiNames = map[rune]string{
	0x202A: "LEFT-TO-RIGHT EMBEDDING",
	0x202B: "RIGHT-TO-LEFT EMBEDDING",
	0x202C: "POP DIRECTIONAL FORMATTING",
	0x202D: "LEFT-TO-RIGHT OVERRIDE",
	0x202E: "RIGHT-TO-LEFT OVERRIDE",
	0x2066: "LEFT-TO-RIGHT ISOLATE",
	0x2067: "RIGHT-TO-LEFT ISOLATE",
	0x2068: "FIRST STRONG ISOLATE",
	0x2069: "POP DIRECTIONAL ISOLATE",
	0x061C: "ARABIC LETTER MARK",
}

func IsPlane14Tag(r rune) bool {
	return r >= 0xE0000 && r <= 0xE007F
}

func DecodePlane14Tag(r rune) (rune, bool) {
	if r >= 0xE0020 && r <= 0xE007E {
		return r - 0xE0000, true
	}
	return 0, false
}

func EncodePlane14Tag(ascii string) string {
	var b strings.Builder
	b.WriteRune(0xE0001)
	for _, r := range ascii {
		if r >= 0x20 && r <= 0x7E {
			b.WriteRune(0xE0000 + r)
		}
	}
	b.WriteRune(0xE007F)
	return b.String()
}

func Analyze(input string) model.StegoReport {
	var report model.StegoReport
	var cleaned strings.Builder
	var preview strings.Builder
	var hidden strings.Builder

	latinLetters := 0
	cyrillicOrGreekLetters := 0
	for _, r := range input {
		s := ClassifyScript(r)
		if s == "Latin" {
			latinLetters++
		} else if s == "Cyrillic" || s == "Greek" {
			cyrillicOrGreekLetters++
		}
	}
	predominantlyLatin := latinLetters > 0 && latinLetters >= cyrillicOrGreekLetters*2

	runes := []rune(input)
	tokenScripts := detectSuspiciousTokens(runes, predominantlyLatin)

	for i, r := range runes {
		if IsPlane14Tag(r) {
			report.Plane14TagCount++
			name := fmt.Sprintf("TAG U+%04X", r)
			decoded := ""
			if ch, ok := DecodePlane14Tag(r); ok {
				decoded = string(ch)
				hidden.WriteRune(ch)
				name = fmt.Sprintf("TAG '%s'", decoded)
			} else if r == 0xE0001 {
				name = "LANGUAGE TAG"
			} else if r == 0xE007F {
				name = "CANCEL TAG"
			}
			report.Hits = append(report.Hits, model.CodepointHit{
				Index:     i,
				Codepoint: fmt.Sprintf("U+%04X", r),
				Category:  "plane14_tag",
				Name:      name,
				Decoded:   decoded,
			})
			preview.WriteString(fmt.Sprintf("[U+%04X:%s]", r, decoded))
			continue
		}

		if name, ok := bidiNames[r]; ok {
			report.BidiControlCount++
			report.Hits = append(report.Hits, model.CodepointHit{
				Index:     i,
				Codepoint: fmt.Sprintf("U+%04X", r),
				Category:  "bidi_override",
				Name:      name,
			})
			preview.WriteString(fmt.Sprintf("[U+%04X %s]", r, name))
			continue
		}

		if name, ok := zeroWidthNames[r]; ok {
			report.ZeroWidthCount++
			report.Hits = append(report.Hits, model.CodepointHit{
				Index:     i,
				Codepoint: fmt.Sprintf("U+%04X", r),
				Category:  "zero_width",
				Name:      name,
			})
			preview.WriteString(fmt.Sprintf("[U+%04X]", r))
			continue
		}

		if tokenScripts.suspiciousIndices[i] {
			if entry, ok := LookupConfusable(r); ok {
				report.HomoglyphCount++
				report.Hits = append(report.Hits, model.CodepointHit{
					Index:      i,
					Codepoint:  fmt.Sprintf("U+%04X", r),
					Category:   "homoglyph",
					Name:       fmt.Sprintf("%s Confusable", entry.Script),
					Substitute: string(entry.Latin),
				})
				cleaned.WriteRune(entry.Latin)
				preview.WriteString(fmt.Sprintf("[%c->%c U+%04X]", r, entry.Latin, r))
				continue
			}
		}

		cleaned.WriteRune(r)
		preview.WriteRune(r)
	}

	report.HiddenASCII = hidden.String()
	report.CleanedText = cleaned.String()
	report.AnnotatedPreview = preview.String()
	report.MixedScriptTokens = tokenScripts.tokens
	report.Detected = report.Plane14TagCount > 0 ||
		report.ZeroWidthCount > 0 ||
		report.BidiControlCount > 0 ||
		report.HomoglyphCount > 0

	return report
}

type tokenScanResult struct {
	suspiciousIndices map[int]bool
	tokens            []string
}

func detectSuspiciousTokens(runes []rune, predominantlyLatin bool) tokenScanResult {
	res := tokenScanResult{
		suspiciousIndices: make(map[int]bool),
	}

	type runePos struct {
		idx int
		r   rune
	}

	flush := func(buf []runePos) {
		if len(buf) == 0 {
			return
		}
		hasLatin := false
		hasNonLatinConfusable := false
		allConfusable := true
		var raw strings.Builder

		for _, item := range buf {
			raw.WriteRune(item.r)
			if entry, ok := LookupConfusable(item.r); ok && entry.Script == "Fullwidth" {
				hasNonLatinConfusable = true
				continue
			}
			script := ClassifyScript(item.r)
			if script == "Latin" {
				hasLatin = true
				if _, ok := LookupConfusable(item.r); !ok {
					allConfusable = false
				}
			} else if script == "Cyrillic" || script == "Greek" {
				if _, ok := LookupConfusable(item.r); ok {
					hasNonLatinConfusable = true
				} else {
					allConfusable = false
				}
			}
		}

		isMixed := hasLatin && hasNonLatinConfusable
		isStealthAllConfusable := predominantlyLatin && hasNonLatinConfusable && allConfusable && len(buf) >= 2
		if isMixed || isStealthAllConfusable {
			res.tokens = append(res.tokens, raw.String())
			for _, item := range buf {
				if _, ok := LookupConfusable(item.r); ok {
					res.suspiciousIndices[item.idx] = true
				}
			}
		}
	}

	var current []runePos
	for i, r := range runes {
		if IsPlane14Tag(r) || zeroWidthNames[r] != "" || bidiNames[r] != "" {
			continue
		}
		if unicode.IsLetter(r) || unicode.IsDigit(r) || (r >= 0xFF01 && r <= 0xFF5E) {
			current = append(current, runePos{idx: i, r: r})
		} else {
			flush(current)
			current = current[:0]
		}
	}
	flush(current)
	return res
}
