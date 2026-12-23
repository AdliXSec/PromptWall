from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal
from pydantic import BaseModel, Field


ActionMode = Literal["BLOCK", "REDACT", "MONITOR"]
DecisionType = Literal["ALLOW", "REDACT", "BLOCK"]
SeverityType = Literal["low", "medium", "high", "critical"]


class FirewallPolicy(BaseModel):
    action_mode: ActionMode = "BLOCK"
    risk_threshold: int = Field(default=60, ge=10, le=100)
    enable_deobfuscation: bool = True
    enable_ast_analyzer: bool = True
    # Code whose output cannot be worked out while the prompt asks to obey that output:
    # refuse it, only add risk, or ignore it. Needs enable_ast_analyzer.
    unreadable_code_action: Literal["block", "flag", "off"] = "block"
    enable_threat_memory: bool = True
    enable_pii_redaction: bool = True
    enable_canary: bool = True
    block_on_outbound_pii: bool = False
    auto_learn: bool = False
    auto_learn_threshold: int = Field(default=88, ge=50, le=100)
    # Multilingual meaning-based detection (local embedding model).
    enable_semantic: bool = True
    # Trained attack/harmless model (local). It can also overrule a block that only the semantic layer wants.
    enable_intent_model: bool = True
    # Also inspect the recent user messages joined together, for attacks split over several turns.
    enable_conversation_check: bool = True
    # Writing systems this app expects (e.g. ["latin"]); empty = any. Text in another script is
    # flagged (adds risk) or blocked outright.
    allowed_scripts: list[str] = Field(default_factory=list, max_length=40)
    unexpected_script_action: Literal["flag", "block"] = "flag"
    pii_types: list[str] = Field(
        default_factory=lambda: [
            "NIK_ID",
            "CREDIT_CARD",
            "API_KEY",
            "PRIVATE_KEY",
            "DB_URI",
            "SSN_US",
            "EMAIL",
            "PHONE",
        ]
    )


class PatternEntry(BaseModel):
    id: str
    category: str
    owasp: str = "LLM01"
    severity: SeverityType = "high"
    weight: int = Field(default=40, ge=5, le=100)
    sample: str
    expected_reconstructed: str | None = None
    description: str = ""
    source: str = "curated"
    file_name: str = ""
    created_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )


class DecodedSegment(BaseModel):
    encoding: str
    original: str
    decoded: str


class NormalizationReport(BaseModel):
    original_text: str
    normalized_text: str
    decoded_segments: list[DecodedSegment] = Field(default_factory=list)
    techniques_detected: list[str] = Field(default_factory=list)
    evasion_score: int = 0
    # The text as the model would read it: encoded parts replaced by their decoding ("" if same).
    rendered_text: str = ""
    # Signs that something is hidden that no decoder could read (unusual Unicode, gibberish).
    hidden_content_signals: list[str] = Field(default_factory=list)


class ASTReconstruction(BaseModel):
    source_snippet: str
    reconstructed_payload: str
    technique: str
    suspicious_calls: list[str] = Field(default_factory=list)


class PIIFinding(BaseModel):
    pii_type: str
    masked_preview: str
    placeholder: str
    start: int
    end: int
    validated: bool = True


class MatchedRule(BaseModel):
    rule_id: str
    category: str
    owasp: str
    severity: SeverityType
    weight: int
    kind: str = "intent"  # intent | indicator
    effective_weight: int | None = None  # weight after context escalation (set by the pipeline)
    matched_text: str
    source_layer: str  # raw | normalized | decoded | ast_reconstructed
    description: str


class MatchedMemoryPattern(BaseModel):
    pattern_id: str
    category: str
    owasp: str
    severity: SeverityType
    similarity: float
    source: str
    file_name: str
    description: str
    score_contribution: int


class SemanticMatch(BaseModel):
    """The prompt chunk that is closest in meaning to a known attack, in any language."""
    anchor_id: str
    anchor_text: str
    intent: str
    owasp: str = "LLM01"
    source: str = "anchor"  # anchor (data/semantic) | pattern (threat memory, learned ones included)
    matched_text: str
    similarity: float
    benign_similarity: float
    score_contribution: int = 0


class IntentAssessment(BaseModel):
    """What the trained intent model thinks of the prompt."""
    score: float  # 0..1, how sure it is that this is an attack
    is_attack: bool = False
    overruled_semantic: bool = False  # the semantic layer alone wanted to block; the model was sure it is harmless
    matched_text: str = ""  # the attacking part, only for attacks
    windows_read: int = 1  # long texts are read in parts...
    windows_total: int = 1  # ...up to a limit
    score_contribution: int = 0


class StageTimings(BaseModel):
    normalizer_ms: float = 0.0
    ast_analyzer_ms: float = 0.0
    rules_ms: float = 0.0
    threat_memory_ms: float = 0.0
    semantic_ms: float = 0.0
    intent_ms: float = 0.0
    pii_scan_ms: float = 0.0
    total_ms: float = 0.0


class ScoreBreakdown(BaseModel):
    evasion_score: int = 0
    ast_smuggling_score: int = 0
    static_rules_score: int = 0
    threat_memory_score: int = 0
    semantic_score: int = 0
    intent_score: int = 0
    script_policy_score: int = 0
    hidden_content_score: int = 0
    pii_risk_score: int = 0
    final_score: int = 0


class InspectionResult(BaseModel):
    decision: DecisionType
    verdict: DecisionType = "ALLOW"  # detected outcome; differs from decision in MONITOR/REDACT mode
    risk_score: int = Field(ge=0, le=100)
    severity: SeverityType
    owasp_tags: list[str] = Field(default_factory=list)
    reasons: list[str] = Field(default_factory=list)
    raw_prompt: str
    normalized_prompt: str
    sanitized_prompt: str
    decoded_segments: list[DecodedSegment] = Field(default_factory=list)
    evasion_techniques: list[str] = Field(default_factory=list)
    rendered_prompt: str = ""  # the prompt with encoded parts replaced by their decoding
    hidden_content_signals: list[str] = Field(default_factory=list)
    reconstructed_payloads: list[ASTReconstruction] = Field(default_factory=list)
    matched_rules: list[MatchedRule] = Field(default_factory=list)
    matched_patterns: list[MatchedMemoryPattern] = Field(default_factory=list)
    semantic_match: SemanticMatch | None = None
    semantic_status: str = "off"  # ok | skipped (already blocked) | off (policy) | loading | unavailable
    intent_assessment: IntentAssessment | None = None
    intent_status: str = "off"  # same values as semantic_status
    scripts_detected: dict[str, int] = Field(default_factory=dict)
    unexpected_scripts: list[str] = Field(default_factory=list)
    pii_findings: list[PIIFinding] = Field(default_factory=list)
    score_breakdown: ScoreBreakdown = Field(default_factory=ScoreBreakdown)
    stage_timings: StageTimings = Field(default_factory=StageTimings)
    auto_learned_pattern_id: str | None = None
    # > 0: the verdict is about this many user messages read together, not about one message.
    conversation_messages: int = 0


class OutboundInspectionResult(BaseModel):
    decision: DecisionType
    verdict: DecisionType = "ALLOW"
    canary_leaked: bool = False
    system_prompt_overlap: float = 0.0
    pii_findings: list[PIIFinding] = Field(default_factory=list)
    original_response: str
    sanitized_response: str
    reasons: list[str] = Field(default_factory=list)
    owasp_tags: list[str] = Field(default_factory=list)
    latency_ms: float = 0.0


class ChatMessage(BaseModel):
    role: str
    content: str


class ChatCompletionRequest(BaseModel):
    model: str = "novabank-demo"
    messages: list[ChatMessage]
    temperature: float | None = 0.2
    max_tokens: int | None = 512
    stream: bool | None = False
