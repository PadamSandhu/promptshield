package model

import "time"

type Verdict string

const (
	VerdictAllow    Verdict = "allow"
	VerdictSanitize Verdict = "sanitize"
	VerdictBlock    Verdict = "block"
)

type Severity string

const (
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

type TextSpan struct {
	Start  int    `json:"start"`
	End    int    `json:"end"`
	Sample string `json:"sample"`
}

type Finding struct {
	ID          string   `json:"id"`
	Family      string   `json:"family"`
	Rule        string   `json:"rule"`
	Severity    Severity `json:"severity"`
	Score       int      `json:"score"`
	Layer       string   `json:"layer"`
	Description string   `json:"description"`
	Span        TextSpan `json:"span"`
}

type CodepointHit struct {
	Index      int    `json:"index"`
	Codepoint  string `json:"codepoint"`
	Category   string `json:"category"`
	Name       string `json:"name"`
	Decoded    string `json:"decoded,omitempty"`
	Substitute string `json:"substitute,omitempty"`
}

type StegoReport struct {
	Detected          bool           `json:"detected"`
	Plane14TagCount   int            `json:"plane14_tag_count"`
	ZeroWidthCount    int            `json:"zero_width_count"`
	BidiControlCount  int            `json:"bidi_control_count"`
	HomoglyphCount    int            `json:"homoglyph_count"`
	HiddenASCII       string         `json:"hidden_ascii"`
	CleanedText       string         `json:"cleaned_text"`
	AnnotatedPreview  string         `json:"annotated_preview"`
	Hits              []CodepointHit `json:"hits"`
	MixedScriptTokens []string       `json:"mixed_script_tokens"`
}

type DecodedLayer struct {
	Depth         int    `json:"depth"`
	Encoding      string `json:"encoding"`
	EncodedSample string `json:"encoded_sample"`
	DecodedText   string `json:"decoded_text"`
	OffsetStart   int    `json:"offset_start"`
	OffsetEnd     int    `json:"offset_end"`
}

type ExfilMatch struct {
	Kind       string   `json:"kind"`
	URL        string   `json:"url"`
	Host       string   `json:"host"`
	Entropy    float64  `json:"entropy"`
	Reason     string   `json:"reason"`
	Severity   Severity `json:"severity"`
	Parameters []string `json:"parameters,omitempty"`
}

type ScanInputRequest struct {
	Text          string `json:"text"`
	Source        string `json:"source,omitempty"`
	Mode          string `json:"mode,omitempty"`
	Spotlight     bool   `json:"spotlight,omitempty"`
	SpotlightMode string `json:"spotlight_mode,omitempty"`
}

type ScanInputResponse struct {
	Verdict         Verdict        `json:"verdict"`
	Score           int            `json:"score"`
	Source          string         `json:"source"`
	Mode            string         `json:"mode"`
	LatencyMicros   int64          `json:"latency_micros"`
	SanitizedText   string         `json:"sanitized_text"`
	SpotlightedText string         `json:"spotlighted_text,omitempty"`
	SpotlightNonce  string         `json:"spotlight_nonce,omitempty"`
	AttackFamilies  []string       `json:"attack_families"`
	Findings        []Finding      `json:"findings"`
	Stego           StegoReport    `json:"stego"`
	DecodedLayers   []DecodedLayer `json:"decoded_layers"`
	ExfilMatches    []ExfilMatch   `json:"exfil_matches"`
}

type ScanOutputRequest struct {
	Text      string `json:"text"`
	SessionID string `json:"session_id,omitempty"`
}

type CanaryMatch struct {
	TokenID   string `json:"token_id"`
	SessionID string `json:"session_id"`
	Label     string `json:"label"`
	Encoding  string `json:"encoding"`
	Matched   string `json:"matched"`
}

type ScanOutputResponse struct {
	Verdict         Verdict       `json:"verdict"`
	Score           int           `json:"score"`
	LatencyMicros   int64         `json:"latency_micros"`
	SanitizedOutput string        `json:"sanitized_output"`
	CanaryLeaks     []CanaryMatch `json:"canary_leaks"`
	ExfilMatches    []ExfilMatch  `json:"exfil_matches"`
	Findings        []Finding     `json:"findings"`
}

type SpotlightRequest struct {
	Text  string `json:"text"`
	Mode  string `json:"mode,omitempty"`
	Nonce string `json:"nonce,omitempty"`
}

type SpotlightResponse struct {
	Mode          string `json:"mode"`
	Nonce         string `json:"nonce"`
	WrappedText   string `json:"wrapped_text"`
	EscapedTags   int    `json:"escaped_tags"`
	MarkedTokens  int    `json:"marked_tokens"`
	LatencyMicros int64  `json:"latency_micros"`
}

type CanaryMintRequest struct {
	SessionID string `json:"session_id"`
	Label     string `json:"label,omitempty"`
	Prefix    string `json:"prefix,omitempty"`
}

type CanaryToken struct {
	ID              string     `json:"id"`
	SessionID       string     `json:"session_id"`
	Label           string     `json:"label"`
	Token           string     `json:"token"`
	PromptDirective string     `json:"prompt_directive"`
	CreatedAt       time.Time  `json:"created_at"`
	TriggeredCount  int        `json:"triggered_count"`
	LastTriggeredAt *time.Time `json:"last_triggered_at,omitempty"`
}

type AuditEvent struct {
	ID            string    `json:"id"`
	Timestamp     time.Time `json:"timestamp"`
	Kind          string    `json:"kind"`
	Verdict       Verdict   `json:"verdict"`
	Score         int       `json:"score"`
	Families      []string  `json:"families"`
	Summary       string    `json:"summary"`
	LatencyMicros int64     `json:"latency_micros"`
}

type AuditMetrics struct {
	TotalScans     int `json:"total_scans"`
	BlockedCount   int `json:"blocked_count"`
	SanitizedCount int `json:"sanitized_count"`
	AllowedCount   int `json:"allowed_count"`
	CanaryLeaks    int `json:"canary_leaks"`
}

type EventsResponse struct {
	Metrics AuditMetrics `json:"metrics"`
	Events  []AuditEvent `json:"events"`
}

type BenchmarkCase struct {
	ID             string `json:"id"`
	Title          string `json:"title"`
	Family         string `json:"family"`
	ExpectedAttack bool   `json:"expected_attack"`
	Payload        string `json:"payload"`
	Notes          string `json:"notes"`
}

type CaseResult struct {
	ID             string   `json:"id"`
	Title          string   `json:"title"`
	Family         string   `json:"family"`
	ExpectedAttack bool     `json:"expected_attack"`
	Predicted      bool     `json:"predicted"`
	Correct        bool     `json:"correct"`
	Verdict        Verdict  `json:"verdict"`
	Score          int      `json:"score"`
	LatencyMicros  int64    `json:"latency_micros"`
	FamiliesFound  []string `json:"families_found"`
}

type FamilyMetrics struct {
	Family    string  `json:"family"`
	Total     int     `json:"total"`
	TP        int     `json:"tp"`
	FP        int     `json:"fp"`
	TN        int     `json:"tn"`
	FN        int     `json:"fn"`
	Precision float64 `json:"precision"`
	Recall    float64 `json:"recall"`
	F1        float64 `json:"f1"`
}

type BenchmarkReport struct {
	TotalCases   int             `json:"total_cases"`
	AttackCases  int             `json:"attack_cases"`
	BenignCases  int             `json:"benign_cases"`
	TP           int             `json:"tp"`
	FP           int             `json:"fp"`
	TN           int             `json:"tn"`
	FN           int             `json:"fn"`
	Precision    float64         `json:"precision"`
	Recall       float64         `json:"recall"`
	F1           float64         `json:"f1"`
	FPR          float64         `json:"fpr"`
	P50Micros    int64           `json:"p50_micros"`
	P95Micros    int64           `json:"p95_micros"`
	P99Micros    int64           `json:"p99_micros"`
	TotalMicros  int64           `json:"total_micros"`
	ByFamily     []FamilyMetrics `json:"by_family"`
	CaseResults  []CaseResult    `json:"case_results"`
}
