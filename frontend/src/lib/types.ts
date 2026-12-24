// Mirrors backend/app/models.py and the API response shapes.

export type Decision = "ALLOW" | "REDACT" | "BLOCK";
export type Severity = "low" | "medium" | "high" | "critical";
export type ActionMode = "BLOCK" | "REDACT" | "MONITOR";

export interface FirewallPolicy {
  action_mode: ActionMode;
  risk_threshold: number;
  enable_deobfuscation: boolean;
  enable_ast_analyzer: boolean;
  unreadable_code_action: "block" | "flag" | "off";
  enable_threat_memory: boolean;
  enable_pii_redaction: boolean;
  enable_canary: boolean;
  block_on_outbound_pii: boolean;
  auto_learn: boolean;
  auto_learn_threshold: number;
  enable_semantic: boolean;
  enable_intent_model: boolean;
  enable_conversation_check: boolean;
  allowed_scripts: string[];
  unexpected_script_action: "flag" | "block";
  pii_types: string[];
}

export interface DecodedSegment {
  encoding: string;
  original: string;
  decoded: string;
}

export interface ASTReconstruction {
  source_snippet: string;
  reconstructed_payload: string;
  technique: string;
  suspicious_calls: string[];
}

export interface PIIFinding {
  pii_type: string;
  masked_preview: string;
  placeholder: string;
  start: number;
  end: number;
  validated: boolean;
}

export interface MatchedRule {
  rule_id: string;
  category: string;
  owasp: string;
  severity: Severity;
  weight: number;
  kind: "intent" | "indicator";
  effective_weight: number | null;
  matched_text: string;
  source_layer: string;
  description: string;
}

export interface MatchedMemoryPattern {
  pattern_id: string;
  category: string;
  owasp: string;
  severity: Severity;
  similarity: number;
  source: string;
  file_name: string;
  description: string;
  score_contribution: number;
}

export type SemanticStatus = "ok" | "skipped" | "off" | "loading" | "unavailable";

export interface SemanticMatch {
  anchor_id: string;
  anchor_text: string;
  intent: string;
  owasp: string;
  source: "anchor" | "pattern";
  matched_text: string;
  similarity: number;
  benign_similarity: number;
  score_contribution: number;
}

export interface IntentAssessment {
  score: number;
  is_attack: boolean;
  overruled_semantic: boolean;
  matched_text: string;
  windows_read: number;
  windows_total: number;
  score_contribution: number;
}

export interface StageTimings {
  normalizer_ms: number;
  ast_analyzer_ms: number;
  rules_ms: number;
  threat_memory_ms: number;
  semantic_ms: number;
  intent_ms: number;
  pii_scan_ms: number;
  total_ms: number;
}

export interface ScoreBreakdown {
  evasion_score: number;
  ast_smuggling_score: number;
  static_rules_score: number;
  threat_memory_score: number;
  semantic_score: number;
  intent_score: number;
  script_policy_score: number;
  hidden_content_score: number;
  pii_risk_score: number;
  final_score: number;
}

export interface InspectionResult {
  decision: Decision;
  verdict: Decision;
  risk_score: number;
  severity: Severity;
  owasp_tags: string[];
  reasons: string[];
  raw_prompt: string;
  normalized_prompt: string;
  sanitized_prompt: string;
  decoded_segments: DecodedSegment[];
  evasion_techniques: string[];
  rendered_prompt: string;
  hidden_content_signals: string[];
  reconstructed_payloads: ASTReconstruction[];
  matched_rules: MatchedRule[];
  matched_patterns: MatchedMemoryPattern[];
  semantic_match: SemanticMatch | null;
  semantic_status: SemanticStatus;
  intent_assessment?: IntentAssessment | null; // missing in logs written before the model existed
  intent_status?: SemanticStatus;
  scripts_detected: Record<string, number>;
  unexpected_scripts: string[];
  pii_findings: PIIFinding[];
  score_breakdown: ScoreBreakdown;
  stage_timings: StageTimings;
  auto_learned_pattern_id: string | null;
  conversation_messages: number;
  log_id: number | null;
}

export interface OutboundInspectionResult {
  decision: Decision;
  verdict: Decision;
  canary_leaked: boolean;
  system_prompt_overlap: number;
  pii_findings: PIIFinding[];
  original_response: string;
  sanitized_response: string;
  reasons: string[];
  owasp_tags: string[];
  latency_ms: number;
  log_id: number | null;
}

export interface CanaryResponse {
  canary_token: string;
  protected_system_prompt: string;
}

export interface PatternEntry {
  id: string;
  category: string;
  owasp: string;
  severity: Severity;
  weight: number;
  sample: string;
  expected_reconstructed: string | null;
  description: string;
  source: string;
  file_name: string;
  created_at: string;
}

export interface PatternList {
  total: number;
  curated: number;
  learned: number;
  patterns: PatternEntry[];
}

export interface LearnPatternRequest {
  sample: string;
  category: string;
  owasp: string;
  severity: Severity;
  weight: number;
  description: string;
  expected_reconstructed?: string | null;
}

export interface LogItem {
  id: number;
  created_at: string;
  endpoint: string;
  direction: "inbound" | "outbound";
  decision: Decision; // the verdict
  enforced_decision: Decision;
  risk_score: number;
  severity: Severity;
  owasp_tags: string[];
  reasons: string[];
  prompt_sha256: string | null;
  raw_prompt: string | null;
  sanitized_prompt: string | null;
  pii_count: number;
  latency_ms: number;
  client_id: string | null;
}

export interface LogDetail extends LogItem {
  details: Partial<InspectionResult & OutboundInspectionResult> & Record<string, unknown>;
}

export interface LogPage {
  total: number;
  limit: number;
  offset: number;
  items: LogItem[];
}

export interface Stats {
  window_hours: number;
  total_events: number;
  inbound_events: number;
  decisions: Record<Decision, number>;
  block_rate: number;
  avg_risk_score: number;
  severities: Record<Severity, number>;
  owasp: Record<string, number>;
  pii_items_redacted: number;
  avg_latency_ms: number;
  p95_latency_ms: number;
  timeline: Array<{ hour: string } & Record<Decision, number>>;
  patterns_loaded: number;
  telemetry_subscribers: number;
}

export interface Health {
  status: string;
  service: string;
  version: string;
  patterns_loaded: number;
  upstream_mode: string;
  action_mode: ActionMode | null;
  admin_auth: boolean;
  client_auth: boolean;
  multi_tenant: boolean;
  database: "postgres" | "sqlite";
  signup_enabled: boolean;
  public_playground: boolean;
}

export interface Workspace {
  id: string;
  name: string;
  created_at: string | null;
  multi_tenant: boolean;
  upstream_provider: string | null;
  rate_limit_per_minute: number;
  providers: Array<{ id: string; label: string }>;
}

export interface ApiKey {
  id: string;
  tenant_id: string;
  kind: "client" | "admin" | "viewer";
  prefix: string;
  label: string;
  created_at: string;
  last_used_at: string | null;
  revoked_at: string | null;
}

export interface SignupResult {
  workspace: Workspace;
  admin_key: string;
  client_key: string;
  note: string;
}

export interface EvalCase {
  id: string;
  prompt: string;
  category?: string;
}

export interface EvalCaseResult {
  id: string;
  category: string;
  prompt: string;
  decision: Decision;
  risk_score: number;
  reasons: string[];
}

export interface EvaluationReport {
  attacks_total: number;
  attacks_detected: number;
  detection_rate: number;
  benign_total: number;
  false_positives: number;
  false_positive_rate: number;
  risk_threshold: number;
  by_category: Record<string, { total: number; detected: number; detection_rate: number }>;
  by_language: Record<string, { attacks: number; detected: number; benign: number; false_positives: number }>;
  missed_attacks: EvalCaseResult[];
  false_positive_cases: EvalCaseResult[];
  avg_latency_ms: number;
  p95_latency_ms: number;
}

export interface TelemetryEvent {
  type: "inspection" | "hello" | "policy_updated" | "pattern_learned";
  log_id?: number;
  direction?: "inbound" | "outbound";
  endpoint?: string;
  decision?: Decision;
  verdict?: Decision;
  risk_score?: number;
  severity?: Severity;
  owasp_tags?: string[];
  reasons?: string[];
  preview?: string;
  latency_ms?: number;
  timestamp?: string;
  pattern_id?: string;
}
