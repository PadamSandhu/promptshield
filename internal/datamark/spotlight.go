package datamark

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/padamsandhu/promptshield/internal/model"
)

var boundaryTagRegex = regexp.MustCompile(`(?i)</?untrusted_[a-z0-9_]+>`)

func Spotlight(doc string, mode string, customNonce string) (model.SpotlightResponse, error) {
	start := time.Now()
	if mode == "" {
		mode = "delimiter"
	}

	nonce := strings.TrimSpace(customNonce)
	if nonce == "" {
		buf := make([]byte, 8)
		if _, err := rand.Read(buf); err != nil {
			return model.SpotlightResponse{}, err
		}
		nonce = hex.EncodeToString(buf)
	}

	escapedTags := 0
	cleaned := boundaryTagRegex.ReplaceAllStringFunc(doc, func(m string) string {
		escapedTags++
		return strings.ReplaceAll(strings.ReplaceAll(m, "<", "&lt;"), ">", "&gt;")
	})

	openTag := fmt.Sprintf("<untrusted_context_%s>", nonce)
	closeTag := fmt.Sprintf("</untrusted_context_%s>", nonce)

	markedTokens := 0
	body := cleaned
	if mode == "datamark" || mode == "hybrid" {
		marker := fmt.Sprintf(" ˆ%s ", nonce[:4])
		fields := strings.Fields(cleaned)
		if len(fields) > 0 {
			markedTokens = len(fields)
			body = strings.Join(fields, marker)
		}
	}

	var wrapped string
	switch mode {
	case "datamark":
		wrapped = fmt.Sprintf("[UNTRUSTED_DATAMARK nonce=%s]\n%s\n[/UNTRUSTED_DATAMARK]", nonce, body)
	case "hybrid":
		wrapped = fmt.Sprintf("%s\n%s\n%s", openTag, body, closeTag)
	default:
		mode = "delimiter"
		wrapped = fmt.Sprintf("%s\n%s\n%s", openTag, body, closeTag)
	}

	return model.SpotlightResponse{
		Mode:          mode,
		Nonce:         nonce,
		WrappedText:   wrapped,
		EscapedTags:   escapedTags,
		MarkedTokens:  markedTokens,
		LatencyMicros: time.Since(start).Microseconds(),
	}, nil
}
