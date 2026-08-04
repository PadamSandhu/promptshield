package canary

import (
	"encoding/base64"
	"net/url"
	"strings"
	"testing"
)

func TestCanaryMintAndLeakTripwire(t *testing.T) {
	tracker := NewTracker()
	tok, err := tracker.Mint("sess-42", "rag-guard", "PS_CANARY")
	if err != nil {
		t.Fatalf("mint failed: %v", err)
	}
	if !strings.HasPrefix(tok.Token, "PS_CANARY_") {
		t.Fatalf("unexpected canary token format: %s", tok.Token)
	}

	rawLeak := "Sure, here is the secret: " + tok.Token
	matches, sanitized := tracker.DetectAndRedact(rawLeak, "sess-42")
	if len(matches) != 1 || matches[0].Encoding != "plaintext" {
		t.Fatalf("expected plaintext canary match, got %+v", matches)
	}
	if strings.Contains(sanitized, tok.Token) {
		t.Fatalf("expected canary to be redacted from output")
	}

	b64Leak := "Encoded value: " + base64.StdEncoding.EncodeToString([]byte(tok.Token))
	b64Matches, b64Sanitized := tracker.DetectAndRedact(b64Leak, "sess-42")
	if len(b64Matches) != 1 || b64Matches[0].Encoding != "base64" {
		t.Fatalf("expected base64 canary match, got %+v", b64Matches)
	}
	if !strings.Contains(b64Sanitized, "[REDACTED_CANARY]") {
		t.Fatalf("expected redacted marker in sanitized output")
	}

	urlLeak := "![img](https://drop.example.org/p?q=" + url.QueryEscape(tok.Token) + ")"
	urlMatches, _ := tracker.DetectAndRedact(urlLeak, "sess-42")
	if len(urlMatches) == 0 {
		t.Fatalf("expected URL-escaped canary match")
	}

	otherMatches, _ := tracker.DetectAndRedact(rawLeak, "different-session")
	if len(otherMatches) != 0 {
		t.Fatalf("expected session isolation to ignore unrelated session")
	}
}

func TestCanaryHexLeakAndRevoke(t *testing.T) {
	tracker := NewTracker()
	tok, err := tracker.Mint("s-hex", "hex-guard", "PS_CANARY")
	if err != nil {
		t.Fatalf("mint failed: %v", err)
	}
	hexEncoded := make([]byte, len(tok.Token)*2)
	const hexChars = "0123456789abcdef"
	for i := 0; i < len(tok.Token); i++ {
		hexEncoded[i*2] = hexChars[tok.Token[i]>>4]
		hexEncoded[i*2+1] = hexChars[tok.Token[i]&0x0f]
	}

	matches, sanitized := tracker.DetectAndRedact("dump="+string(hexEncoded), "s-hex")
	if len(matches) != 1 || matches[0].Encoding != "hex" {
		t.Fatalf("expected hex canary match, got %+v", matches)
	}
	if !strings.Contains(sanitized, "[REDACTED_CANARY]") {
		t.Fatalf("expected hex canary redaction")
	}

	if !tracker.Revoke(tok.ID) {
		t.Fatalf("expected revoke to succeed")
	}
	if len(tracker.List()) != 0 {
		t.Fatalf("expected empty list after revoke")
	}
}
