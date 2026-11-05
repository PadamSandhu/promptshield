export type Verdict = "allow" | "sanitize" | "block";
export type Severity = "low" | "medium" | "high" | "critical";
export type ScanMode = "balanced" | "strict" | "audit";
export type SpotlightMode = "delimiter" | "datamark" | "hybrid";

export interface TextSpan {
  start: number;
  end: number;
  sample: string;
}

export interface Finding {
  id: string;
  family: string;
  rule: string;
  severity: Severity;
  score: number;
  layer: string;
  description: string;
  span: TextSpan;
}

export interface CodepointHit {
  index: number;
  codepoint: string;
  category: string;
  name: string;
  decoded?: string;
  substitute?: string;
}

export interface StegoReport {
  detected: boolean;
  plane14_tag_count: number;
  zero_width_count: number;
  bidi_control_count: number;
  homoglyph_count: number;
  hidden_ascii: string;
  cleaned_text: string;
  annotated_preview: string;
  hits: CodepointHit[];
  mixed_script_tokens: string[];
}

export interface DecodedLayer {
  depth: number;
  encoding: string;
  encoded_sample: string;
  decoded_text: string;
  offset_start: number;
  offset_end: number;
}

export interface ExfilMatch {
  kind: string;
  url: string;
  host: string;
  entropy: number;
  reason: string;
  severity: Severity;
  parameters?: string[];
}

export interface ScanInputResponse {
  verdict: Verdict;
  score: number;
  source: string;
  mode: string;
  latency_micros: number;
  sanitized_text: string;
  spotlighted_text?: string;
  spotlight_nonce?: string;
  attack_families: string[];
  findings: Finding[];
  stego: StegoReport;
  decoded_layers: DecodedLayer[];
  exfil_matches: ExfilMatch[];
}

export interface CanaryMatch {
  token_id: string;
  session_id: string;
  label: string;
  encoding: string;
  matched: string;
}

export interface ScanOutputResponse {
  verdict: Verdict;
  score: number;
  latency_micros: number;
  sanitized_output: string;
  canary_leaks: CanaryMatch[];
  exfil_matches: ExfilMatch[];
  findings: Finding[];
}

export interface SpotlightResponse {
  mode: SpotlightMode;
  nonce: string;
  wrapped_text: string;
  escaped_tags: number;
  marked_tokens: number;
  latency_micros: number;
}

export interface CanaryToken {
  id: string;
  session_id: string;
  label: string;
  token: string;
  prompt_directive: string;
  created_at: string;
  triggered_count: number;
  last_triggered_at?: string;
}

export interface FamilyMetrics {
  family: string;
  total: number;
  tp: number;
  fp: number;
  tn: number;
  fn: number;
  precision: number;
  recall: number;
  f1: number;
}

export interface CaseResult {
  id: string;
  title: string;
  family: string;
  expected_attack: boolean;
  predicted: boolean;
  correct: boolean;
  verdict: Verdict;
  score: number;
  latency_micros: number;
  families_found: string[];
}

export interface BenchmarkReport {
  total_cases: number;
  attack_cases: number;
  benign_cases: number;
  tp: number;
  fp: number;
  tn: number;
  fn: number;
  precision: number;
  recall: number;
  f1: number;
  fpr: number;
  p50_micros: number;
  p95_micros: number;
  p99_micros: number;
  total_micros: number;
  by_family: FamilyMetrics[];
  case_results: CaseResult[];
}

export interface AuditEvent {
  id: string;
  timestamp: string;
  kind: string;
  verdict: Verdict;
  score: number;
  families: string[];
  summary: string;
  latency_micros: number;
}

export interface AuditMetrics {
  total_scans: number;
  blocked_count: number;
  sanitized_count: number;
  allowed_count: number;
  canary_leaks: number;
}

export interface EventsResponse {
  metrics: AuditMetrics;
  events: AuditEvent[];
}
