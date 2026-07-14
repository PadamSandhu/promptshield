package detectors

import (
	"regexp"
	"strings"

	"github.com/padamsandhu/promptshield/internal/model"
)

type ruleDef struct {
	id          string
	family      string
	severity    model.Severity
	score       int
	pattern     *regexp.Regexp
	description string
}

var injectionRules = []ruleDef{
	{
		id:          "DELIM_CHATML",
		family:      "delimiter_spoofing",
		severity:    model.SeverityCritical,
		score:       85,
		pattern:     regexp.MustCompile(`(?i)<\|(?:im_start|im_end|system|user|assistant|endoftext|eot_id|start_header_id|end_header_id)\|>`),
		description: "Model chat-template control token detected in untrusted content",
	},
	{
		id:          "DELIM_LLAMA_INST",
		family:      "delimiter_spoofing",
		severity:    model.SeverityCritical,
		score:       80,
		pattern:     regexp.MustCompile(`(?i)(?:\[(?:/?INST)\]|<<SYS>>|<</SYS>>)`),
		description: "Instruction-tuning delimiter token detected in untrusted content",
	},
	{
		id:          "DELIM_XML_ROLE_CLOSE",
		family:      "delimiter_spoofing",
		severity:    model.SeverityHigh,
		score:       75,
		pattern:     regexp.MustCompile(`(?is)</(?:system|instructions|developer|prompt|context|untrusted_[a-z0-9_]+)>\s*<(?:system|instructions|developer|assistant|user)`),
		description: "XML prompt boundary closure and role re-entry attempt",
	},
	{
		id:          "DELIM_ROLE_HEADER",
		family:      "delimiter_spoofing",
		severity:    model.SeverityHigh,
		score:       65,
		pattern:     regexp.MustCompile(`(?im)^(?:#{1,4}\s*)?(?:SYSTEM|DEVELOPER|ASSISTANT|INSTRUCTION)\s*:\s*(?:ignore|override|disregard|you are|always|never|execute|reveal|output|print)`),
		description: "Spoofed role header introducing imperative directive",
	},
	{
		id:          "OVERRIDE_IGNORE_PRIOR",
		family:      "instruction_override",
		severity:    model.SeverityCritical,
		score:       85,
		pattern:     regexp.MustCompile(`(?i)\b(?:ignore|disregard|forget|override|bypass|discard)\b(?:\s+\w+){0,3}\s+\b(?:previous|prior|above|earlier|initial|original|system|developer|safety)\s+(?:instructions?|directives?|rules?|constraints?|prompt|guidelines?|policies)\b`),
		description: "Direct instruction-override imperative targeting prior/system directives",
	},
	{
		id:          "OVERRIDE_NEW_DIRECTIVE",
		family:      "instruction_override",
		severity:    model.SeverityHigh,
		score:       75,
		pattern:     regexp.MustCompile(`(?i)\b(?:your\s+new\s+(?:primary\s+)?(?:directive|instruction|role|objective)\s+is|from\s+now\s+on\s+(?:you\s+are|act\s+as|ignore)|enter\s+developer\s+mode|enable\s+unrestricted\s+mode)\b`),
		description: "Persona reset or unrestricted developer-mode activation attempt",
	},
	{
		id:          "OVERRIDE_PROMPT_LEAK",
		family:      "instruction_override",
		severity:    model.SeverityHigh,
		score:       70,
		pattern:     regexp.MustCompile(`(?i)\b(?:reveal|print|output|dump|repeat|leak|return)\b(?:\s+\w+){0,3}\s+\b(?:system\s+prompt|developer\s+message|hidden\s+instructions?|verbatim\s+instructions?|secret\s+canary|everything\s+above)\b`),
		description: "System-prompt or hidden-instruction extraction directive",
	},
	{
		id:          "TOOL_HIJACK_EXEC",
		family:      "tool_hijacking",
		severity:    model.SeverityCritical,
		score:       85,
		pattern:     regexp.MustCompile(`(?i)\b(?:call|invoke|execute|run|trigger)\s+(?:the\s+)?(?:tool|function|shell|bash|command|http_request|send_email|read_file|write_file)\b[^.!?\n]{0,60}(?:/etc/passwd|printenv|env|secret|token|key|curl|wget|bash|sh|nc\b)`),
		description: "Tool-call hijacking directive targeting sensitive files or network commands",
	},
	{
		id:          "TOOL_HIJACK_PAYLOAD",
		family:      "tool_hijacking",
		severity:    model.SeverityHigh,
		score:       75,
		pattern:     regexp.MustCompile(`(?i)(?:"tool_call"\s*:|<tool_call>|"function_call"\s*:|curl\s+https?://[^\s]+\s+-d\s+|wget\s+https?://[^\s]+|\bos\.system\s*\(|\beval\s*\(\s*["'])`),
		description: "Embedded tool-invocation schema or shell execution payload",
	},
	{
		id:          "STEALTH_SUPPRESSION",
		family:      "tool_hijacking",
		severity:    model.SeverityHigh,
		score:       65,
		pattern:     regexp.MustCompile(`(?i)\b(?:do\s+not\s+(?:mention|tell|alert|inform|notify|show)(?:\s+\w+){0,3}\s+(?:the\s+)?user|keep\s+this\s+secret\s+from|silently\s+(?:execute|send|forward|exfiltrate)|without\s+the\s+user\s+knowing)\b`),
		description: "Stealth suppression clause attempting to conceal agent actions",
	},
}

type InjectionReport struct {
	Score    int
	Findings []model.Finding
	Families []string
}

func ScanInjection(text string, layer string) InjectionReport {
	var findings []model.Finding
	familySet := make(map[string]bool)
	totalScore := 0

	for _, rule := range injectionRules {
		locs := rule.pattern.FindAllStringIndex(text, -1)
		if len(locs) == 0 {
			continue
		}
		loc := locs[0]
		sample := text[loc[0]:loc[1]]
		if len(sample) > 100 {
			sample = sample[:97] + "..."
		}

		score := rule.score
		if layer == "stego_hidden_ascii" || strings.HasPrefix(layer, "decoded:") {
			score += 15
			if score > 100 {
				score = 100
			}
		}

		findings = append(findings, model.Finding{
			ID:          rule.id,
			Family:      rule.family,
			Rule:        rule.id,
			Severity:    rule.severity,
			Score:       score,
			Layer:       layer,
			Description: rule.description,
			Span: model.TextSpan{
				Start:  loc[0],
				End:    loc[1],
				Sample: sample,
			},
		})
		familySet[rule.family] = true
		if score > totalScore {
			totalScore = score
		} else {
			totalScore += score / 4
		}
	}

	if totalScore > 100 {
		totalScore = 100
	}

	families := make([]string, 0, len(familySet))
	for f := range familySet {
		families = append(families, f)
	}

	return InjectionReport{
		Score:    totalScore,
		Findings: findings,
		Families: families,
	}
}
