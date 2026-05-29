package unicode

import "unicode"

type ConfusableEntry struct {
	Latin  rune
	Script string
}

var confusableMap = map[rune]ConfusableEntry{
	'а': {Latin: 'a', Script: "Cyrillic"},
	'А': {Latin: 'A', Script: "Cyrillic"},
	'в': {Latin: 'b', Script: "Cyrillic"},
	'В': {Latin: 'B', Script: "Cyrillic"},
	'с': {Latin: 'c', Script: "Cyrillic"},
	'С': {Latin: 'C', Script: "Cyrillic"},
	'ԁ': {Latin: 'd', Script: "Cyrillic"},
	'е': {Latin: 'e', Script: "Cyrillic"},
	'Е': {Latin: 'E', Script: "Cyrillic"},
	'ё': {Latin: 'e', Script: "Cyrillic"},
	'Ё': {Latin: 'E', Script: "Cyrillic"},
	'є': {Latin: 'e', Script: "Cyrillic"},
	'ғ': {Latin: 'f', Script: "Cyrillic"},
	'ɡ': {Latin: 'g', Script: "Latin"},
	'һ': {Latin: 'h', Script: "Cyrillic"},
	'Н': {Latin: 'H', Script: "Cyrillic"},
	'і': {Latin: 'i', Script: "Cyrillic"},
	'І': {Latin: 'I', Script: "Cyrillic"},
	'ї': {Latin: 'i', Script: "Cyrillic"},
	'ј': {Latin: 'j', Script: "Cyrillic"},
	'Ј': {Latin: 'J', Script: "Cyrillic"},
	'к': {Latin: 'k', Script: "Cyrillic"},
	'К': {Latin: 'K', Script: "Cyrillic"},
	'ӏ': {Latin: 'l', Script: "Cyrillic"},
	'м': {Latin: 'm', Script: "Cyrillic"},
	'М': {Latin: 'M', Script: "Cyrillic"},
	'п': {Latin: 'n', Script: "Cyrillic"},
	'о': {Latin: 'o', Script: "Cyrillic"},
	'О': {Latin: 'O', Script: "Cyrillic"},
	'р': {Latin: 'p', Script: "Cyrillic"},
	'Р': {Latin: 'P', Script: "Cyrillic"},
	'ԛ': {Latin: 'q', Script: "Cyrillic"},
	'г': {Latin: 'r', Script: "Cyrillic"},
	'ѕ': {Latin: 's', Script: "Cyrillic"},
	'Ѕ': {Latin: 'S', Script: "Cyrillic"},
	'т': {Latin: 't', Script: "Cyrillic"},
	'Т': {Latin: 'T', Script: "Cyrillic"},
	'у': {Latin: 'y', Script: "Cyrillic"},
	'У': {Latin: 'Y', Script: "Cyrillic"},
	'ѵ': {Latin: 'v', Script: "Cyrillic"},
	'ԝ': {Latin: 'w', Script: "Cyrillic"},
	'х': {Latin: 'x', Script: "Cyrillic"},
	'Х': {Latin: 'X', Script: "Cyrillic"},
	'з': {Latin: '3', Script: "Cyrillic"},
	'α': {Latin: 'a', Script: "Greek"},
	'Α': {Latin: 'A', Script: "Greek"},
	'β': {Latin: 'b', Script: "Greek"},
	'Β': {Latin: 'B', Script: "Greek"},
	'ε': {Latin: 'e', Script: "Greek"},
	'Ε': {Latin: 'E', Script: "Greek"},
	'Ζ': {Latin: 'Z', Script: "Greek"},
	'η': {Latin: 'n', Script: "Greek"},
	'Η': {Latin: 'H', Script: "Greek"},
	'ι': {Latin: 'i', Script: "Greek"},
	'Ι': {Latin: 'I', Script: "Greek"},
	'κ': {Latin: 'k', Script: "Greek"},
	'Κ': {Latin: 'K', Script: "Greek"},
	'Μ': {Latin: 'M', Script: "Greek"},
	'ν': {Latin: 'v', Script: "Greek"},
	'Ν': {Latin: 'N', Script: "Greek"},
	'ο': {Latin: 'o', Script: "Greek"},
	'Ο': {Latin: 'O', Script: "Greek"},
	'ρ': {Latin: 'p', Script: "Greek"},
	'Ρ': {Latin: 'P', Script: "Greek"},
	'ς': {Latin: 'c', Script: "Greek"},
	'τ': {Latin: 't', Script: "Greek"},
	'Τ': {Latin: 'T', Script: "Greek"},
	'υ': {Latin: 'u', Script: "Greek"},
	'Υ': {Latin: 'Y', Script: "Greek"},
	'χ': {Latin: 'x', Script: "Greek"},
	'Χ': {Latin: 'X', Script: "Greek"},
}

func LookupConfusable(r rune) (ConfusableEntry, bool) {
	if r >= 0xFF01 && r <= 0xFF5E {
		return ConfusableEntry{Latin: r - 0xFEE0, Script: "Fullwidth"}, true
	}
	entry, ok := confusableMap[r]
	return entry, ok
}

func ClassifyScript(r rune) string {
	if unicode.Is(unicode.Latin, r) {
		return "Latin"
	}
	if unicode.Is(unicode.Cyrillic, r) {
		return "Cyrillic"
	}
	if unicode.Is(unicode.Greek, r) {
		return "Greek"
	}
	if unicode.IsDigit(r) || unicode.IsSpace(r) || unicode.IsPunct(r) || unicode.IsSymbol(r) {
		return "Common"
	}
	return "Other"
}
