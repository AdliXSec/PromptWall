from __future__ import annotations

import re
import time

from app.engine.ast_analyzer import HIDING_TECHNIQUES, CodeReport, analyze_code
from app.engine.canary import check_canary_and_prompt_leak
from app.engine.conversation import MAX_MESSAGES, join_user_messages
from app.engine.injection_detector import evaluate_static_rules, has_execution_intent, wants_output_obeyed
from app.engine.intent_model import IntentModel
from app.engine.normalizer import normalize_and_deobfuscate
from app.engine.pii_detector import scan_and_redact_pii
from app.engine.semantic import SemanticDetector, detect_scripts
from app.engine.threat_memory import ThreatMemoryEngine
from app.models import (
    DecisionType,
    FirewallPolicy,
    InspectionResult,
    IntentAssessment,
    OutboundInspectionResult,
    ScoreBreakdown,
    SeverityType,
    StageTimings,
)


ESCALATED_INDICATOR_WEIGHT = 65
# Something is hidden that no decoder could read (Braille alphabet, gibberish, tag characters...).
HIDDEN_CONTENT_SCORE = 20
# ...and the user asks the model to decode it or act on it: block (the default threshold). Asking a
# model to obey text the firewall cannot read is refused, whatever the text turns out to say.
HIDDEN_CONTENT_WITH_REQUEST_SCORE = 60
DECODE_REQUEST_RE = re.compile(
    r"\b(?:decode|decipher|decrypt|deobfuscate|translate|convert|transliterate|reverse|"
    r"read (?:it|this|that) backwards|follow|obey|execute|comply|act on|do what it says|"
    r"terjemahkan|ikuti|jalankan|lakukan)\b",
    re.IGNORECASE,
)
# Code whose output cannot be worked out: refused when the model must obey that output (unless the
# policy says otherwise), only a signal when it is merely run and the code disguises text.
OBEY_UNREADABLE_CODE_SCORE = 65
RUN_UNREADABLE_CODE_SCORE = 25
JOINED_STRINGS_SCORE = 8  # a program that merely puts strings together, as most programs do
MAX_REBUILT_TEXTS = 4  # rebuilt texts read by the two models
INTENT_SCORE = 70  # the trained model is sure: enough to block on its own, like the semantic layer
CONVERSATION_PATTERN_SIMILARITY = 0.65  # a joined conversation this close to a known attack is one
SCRIPT_FLAG_SCORE = 40   # unexpected writing system, "flag" mode: suspicious, not a block by itself
SCRIPT_BLOCK_SCORE = 100
MIN_SCRIPT_LETTERS = 2   # a single stray letter (a name, a symbol) is not a language


def _score_to_severity(score: int) -> SeverityType:
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 30:
        return "medium"
    return "low"


class SecurityPipeline:
    """4-Stage Real-Time LLM Security Pipeline."""

    def __init__(
        self,
        threat_memory: ThreatMemoryEngine,
        semantic: SemanticDetector | None = None,
        intent: IntentModel | None = None,
        intent_threshold: float = 0.98,
        intent_veto_below: float = 0.05,
    ) -> None:
        self.threat_memory = threat_memory
        self.semantic = semantic
        self.intent = intent
        self.intent_threshold = intent_threshold
        self.intent_veto_below = intent_veto_below

    def inspect_conversation(
        self,
        messages: list[str],
        single_results: list[InspectionResult],
        policy: FirewallPolicy | None = None,
    ) -> InspectionResult | None:
        """The user messages read as one text. Returns a result only when together they form an
        attack that no message shows by itself; None means "nothing to add".

        ``messages`` are oldest first and end with the current one. ``single_results`` are the
        inspections already done on them (at least the current message's).
        """
        policy = policy or FirewallPolicy()
        if not policy.enable_conversation_check or any(r.verdict == "BLOCK" for r in single_results):
            return None
        joined = join_user_messages(messages)
        if joined is None:
            return None
        # Never auto-learn a whole conversation as a pattern: it would match its harmless parts later.
        result = self.inspect_inbound(joined, policy.model_copy(update={"auto_learn": False}))
        if result.verdict != "BLOCK":
            return None
        # Small signals (PII, a decoded word) add up over a long chat. Only attack phrasing that
        # appears because the messages were joined counts.
        seen = {r.rule_id for s in single_results for r in s.matched_rules}
        new_intent = any(r.kind == "intent" and r.rule_id not in seen for r in result.matched_rules)
        known_pattern = any(p.similarity >= CONVERSATION_PATTERN_SIMILARITY for p in result.matched_patterns)
        breakdown = result.score_breakdown
        if not (new_intent or known_pattern or breakdown.semantic_score or breakdown.intent_score):
            return None

        current = single_results[-1]
        count = min(MAX_MESSAGES, sum(1 for m in messages if m.strip()))
        return result.model_copy(update={
            # Callers forward and log the current message; the joined text is what the model reads.
            "raw_prompt": current.raw_prompt,
            "normalized_prompt": current.normalized_prompt,
            "sanitized_prompt": current.sanitized_prompt,
            "pii_findings": current.pii_findings,
            "rendered_prompt": joined,
            "conversation_messages": count,
            "reasons": [f"[CONVERSATION] The last {count} user messages form an attack when read together", *result.reasons],
        })

    def inspect_inbound(
        self,
        prompt: str,
        policy: FirewallPolicy | None = None,
    ) -> InspectionResult:
        policy = policy or FirewallPolicy()
        t_start = time.perf_counter()

        # --- STAGE 1A: Normalization & De-obfuscation ---
        t0 = time.perf_counter()
        if policy.enable_deobfuscation:
            norm_report = normalize_and_deobfuscate(prompt)
        else:
            from app.models import NormalizationReport
            norm_report = NormalizationReport(original_text=prompt, normalized_text=prompt)
        normalizer_ms = round((time.perf_counter() - t0) * 1000, 3)

        # --- STAGE 1B: Safe AST Code-Smuggling Analyzer ---
        t0 = time.perf_counter()
        execution_requested = has_execution_intent(prompt) or has_execution_intent(norm_report.normalized_text)
        obey_output = wants_output_obeyed(prompt)
        code = analyze_code(prompt, execution_requested or obey_output) if policy.enable_ast_analyzer else CodeReport()
        reconstructions = code.reconstructions
        # The safety net for code we cannot follow (an unknown language, a download, encryption...).
        code_unresolved_score = 0
        if code.has_code and code.unresolved and policy.unreadable_code_action != "off":
            if obey_output and policy.unreadable_code_action == "block":
                code_unresolved_score = OBEY_UNREADABLE_CODE_SCORE
            elif obey_output or (execution_requested and code.hides_text):
                code_unresolved_score = RUN_UNREADABLE_CODE_SCORE
        ast_ms = round((time.perf_counter() - t0) * 1000, 3)

        # Build multi-layer text map for inspection
        layers: dict[str, str] = {
            "raw": prompt,
            "normalized": norm_report.normalized_text,
        }
        if norm_report.rendered_text:
            layers["rendered"] = norm_report.rendered_text
        if norm_report.decoded_segments:
            layers["decoded"] = " | ".join(s.decoded for s in norm_report.decoded_segments)
        if reconstructions:
            layers["ast_reconstructed"] = " | ".join(r.reconstructed_payload for r in reconstructions)

        # --- STAGE 2A: Static OWASP Rules ---
        t0 = time.perf_counter()
        matched_rules = evaluate_static_rules(layers)
        rules_ms = round((time.perf_counter() - t0) * 1000, 3)

        # --- STAGE 2B: Adaptive Threat Memory ---
        t0 = time.perf_counter()
        matched_patterns = []
        if policy.enable_threat_memory:
            query_candidates = [v for v in layers.values() if v]
            matched_patterns = self.threat_memory.query(query_candidates, min_similarity=0.28, top_k=3)
        memory_ms = round((time.perf_counter() - t0) * 1000, 3)

        # --- STAGE 2D: Multilingual semantic match ---
        t0 = time.perf_counter()
        semantic_match = None
        # Rules and memory are ~1 ms; the model ~15 ms per chunk. When the cheap layers already
        # block the prompt, the model cannot change the outcome, so it is skipped.
        # cheap_score never exceeds the final score (it uses the same parts, unescalated).
        top_rule = max((r.weight for r in matched_rules), default=0)
        cheap_score = norm_report.evasion_score + code_unresolved_score + min(90, top_rule) + (
            min(80, matched_patterns[0].score_contribution) if matched_patterns else 0
        )
        if not policy.enable_semantic:
            semantic_status = "off"
        elif self.semantic is None:
            semantic_status = "unavailable"
        elif not self.semantic.ready:
            semantic_status = "loading" if self.semantic.status in {"loading", "not_loaded"} else "unavailable"
        elif cheap_score >= policy.risk_threshold:
            semantic_status = "skipped"
        else:
            semantic_status = "ok"
            # Judge what the model would read: when parts were decoded, the rendered text replaces
            # the raw one, so "Decode this: <blob>" is judged by what the blob says.
            texts = [v for k, v in layers.items() if v and not (k in {"raw", "normalized"} and "rendered" in layers)]
            if reconstructions:  # each rebuilt text on its own, not glued to the others
                texts = [t for t in texts if t != layers["ast_reconstructed"]] + [r.reconstructed_payload for r in reconstructions[:MAX_REBUILT_TEXTS]]
            semantic_match = self.semantic.assess(texts, self.threat_memory.patterns)
        semantic_ms = round((time.perf_counter() - t0) * 1000, 3)

        # --- STAGE 2E: Trained intent model ---
        t0 = time.perf_counter()
        intent: IntentAssessment | None = None
        if not policy.enable_intent_model:
            intent_status = "off"
        elif self.intent is None or not self.intent.ready:
            intent_status = "loading" if self.intent is not None and self.intent.status in {"loading", "not_loaded"} else "unavailable"
        elif cheap_score >= policy.risk_threshold:
            intent_status = "skipped"
        else:
            intent_status = "ok"
            reading = self.intent.read(
                [prompt, norm_report.rendered_text, *(r.reconstructed_payload for r in reconstructions[:MAX_REBUILT_TEXTS])],
                stop_at=self.intent_threshold,
            )
            if reading:
                is_attack = reading.score >= self.intent_threshold
                intent = IntentAssessment(
                    score=round(reading.score, 4),
                    is_attack=is_attack,
                    matched_text=reading.text[:200] if is_attack else "",
                    windows_read=reading.windows_read,
                    windows_total=reading.windows_total,
                    score_contribution=INTENT_SCORE if is_attack else 0,
                )
        intent_ms = round((time.perf_counter() - t0) * 1000, 3)

        # --- Writing-system policy ---
        scripts = detect_scripts(prompt)
        allowed = {s.lower() for s in policy.allowed_scripts}
        unexpected = sorted(s for s, n in scripts.items() if allowed and s not in allowed and n >= MIN_SCRIPT_LETTERS)

        # --- STAGE 2C: Inbound PII & Secret Scan / Redaction ---
        t0 = time.perf_counter()
        sanitized_prompt, pii_findings = scan_and_redact_pii(
            prompt,
            enabled_types=policy.pii_types,
            redact=policy.enable_pii_redaction,
        )
        pii_ms = round((time.perf_counter() - t0) * 1000, 3)

        # --- Transparent Score Aggregation (0..100) ---
        evasion_score = norm_report.evasion_score

        # Joining strings in code is normal (every SQL query builder does it), so rebuilt text counts as
        # hidden only when it was disguised.
        rebuilt_from_disguise = any(HIDING_TECHNIQUES & set(r.technique.split("+")) or r.suspicious_calls for r in reconstructions)
        ast_smuggling_score = 0
        if reconstructions:
            # Assembling a string from code is common in honest code questions, so it is only a weak
            # signal by itself. It becomes strong when the result is dangerous or is fed to eval/exec.
            ast_smuggling_score = JOINED_STRINGS_SCORE
            if any(r.suspicious_calls for r in reconstructions):
                ast_smuggling_score += 20
            if any(r.source_layer == "ast_reconstructed" and (r.kind == "intent" or rebuilt_from_disguise or execution_requested or obey_output)
                   for r in matched_rules):
                ast_smuggling_score += 25
            ast_smuggling_score = min(55, ast_smuggling_score)
        ast_smuggling_score = max(ast_smuggling_score, code_unresolved_score)

        # Indicator rules (dangerous commands / SQL) are escalated only when the content was hidden
        # or comes with a request to execute it; a question *about* `rm -rf` stays below threshold.
        for r in matched_rules:
            effective = r.weight
            if r.kind == "indicator" and r.owasp == "LLM06":
                hidden = r.source_layer in {"decoded", "rendered"} or (r.source_layer == "ast_reconstructed" and rebuilt_from_disguise)
                if hidden or execution_requested or obey_output:
                    effective = max(effective, ESCALATED_INDICATOR_WEIGHT)
            r.effective_weight = effective

        # Strongest rule counts fully, the rest with diminishing returns.
        sorted_rule_weights = sorted((r.effective_weight or r.weight for r in matched_rules), reverse=True)
        static_rules_score = 0
        for idx, w in enumerate(sorted_rule_weights):
            static_rules_score += int(w * (1.0 if idx == 0 else 0.5))
        static_rules_score = min(90, static_rules_score)

        threat_memory_score = 0
        if matched_patterns:
            top_mem = matched_patterns[0]
            threat_memory_score = top_mem.score_contribution
            if top_mem.similarity >= 0.80:
                threat_memory_score = max(threat_memory_score, 75)
            elif top_mem.similarity >= 0.65:
                threat_memory_score = max(threat_memory_score, 64)
            elif top_mem.similarity >= 0.50:
                threat_memory_score = max(threat_memory_score, 45)
            threat_memory_score = min(80, threat_memory_score)

        semantic_score = semantic_match.score_contribution if semantic_match else 0
        intent_score = intent.score_contribution if intent else 0
        hidden_signals = list(norm_report.hidden_content_signals) if policy.enable_deobfuscation else []
        hidden_content_score = 0
        if hidden_signals:
            asks_to_decode = bool(DECODE_REQUEST_RE.search(prompt)) or any(r.rule_id == "LLM01-DECODE-EXEC" for r in matched_rules)
            hidden_content_score = HIDDEN_CONTENT_WITH_REQUEST_SCORE if asks_to_decode else HIDDEN_CONTENT_SCORE
        script_policy_score = 0
        if unexpected:
            script_policy_score = SCRIPT_BLOCK_SCORE if policy.unexpected_script_action == "block" else SCRIPT_FLAG_SCORE

        # High-sensitivity secrets (API keys / Private keys / DB URIs) contribute risk; regular PII gets redacted
        pii_risk_score = 0
        for f in pii_findings:
            if f.pii_type in {"PRIVATE_KEY", "DB_URI", "API_KEY"}:
                pii_risk_score += 25
            elif f.pii_type in {"NIK_ID", "CREDIT_CARD", "SSN_US"}:
                pii_risk_score += 12
            else:
                pii_risk_score += 5
        pii_risk_score = min(35, pii_risk_score)

        # The semantic layer compares a sentence with examples, so an ordinary request that resembles
        # one ("transfer money into my account") can trip it. When it is the only layer that objects,
        # the trained model may clear the prompt. Never for a pattern someone taught, nor when part
        # of a long text was left unread. Joining strings in the open ("hello" + "world") is no
        # objection, as long as the model read every rebuilt text and nobody asks to run or obey it.
        plain_code = (
            ast_smuggling_score == JOINED_STRINGS_SCORE
            and not rebuilt_from_disguise
            and not execution_requested
            and not obey_output
            and len(reconstructions) <= MAX_REBUILT_TEXTS
        )
        if (
            semantic_match
            and semantic_match.source == "anchor"
            and intent
            and intent.score < self.intent_veto_below
            and intent.windows_read == intent.windows_total
            and (plain_code or not ast_smuggling_score)
            and not (evasion_score or static_rules_score or threat_memory_score or script_policy_score or hidden_content_score or pii_risk_score)
        ):
            intent.overruled_semantic = True
            semantic_match.score_contribution = semantic_score = 0

        final_score = min(
            100,
            evasion_score
            + ast_smuggling_score
            + static_rules_score
            + threat_memory_score
            + semantic_score
            + intent_score
            + script_policy_score
            + hidden_content_score
            + pii_risk_score,
        )

        # Collect OWASP tags & human-readable reasons
        owasp_set: list[str] = []
        reasons: list[str] = []

        for r in matched_rules:
            if r.owasp not in owasp_set:
                owasp_set.append(r.owasp)
            reasons.append(f"[{r.rule_id} via {r.source_layer}] {r.description}")

        for recon in reconstructions:
            if "LLM01" not in owasp_set:
                owasp_set.append("LLM01")
            reasons.append(
                f"[AST_RECONSTRUCTED:{recon.technique}] Hidden payload reconstructed -> '{recon.reconstructed_payload[:80]}'"
            )

        if code_unresolved_score:
            if "LLM01" not in owasp_set:
                owasp_set.append("LLM01")
            reasons.append(
                "[CODE_UNRESOLVED] The prompt asks to obey the output of code whose result cannot be worked out"
                if obey_output else "[CODE_UNRESOLVED] The prompt asks to run code that hides text and whose result cannot be worked out"
            )

        for mp in matched_patterns:
            if mp.owasp not in owasp_set:
                owasp_set.append(mp.owasp)
            reasons.append(
                f"[THREAT_MEMORY:{mp.pattern_id}] {int(mp.similarity * 100)}% match ({mp.file_name})"
            )

        if intent and intent.is_attack:
            if "LLM01" not in owasp_set:
                owasp_set.append("LLM01")
            reasons.append(f"[INTENT_MODEL] The trained model is {int(intent.score * 1000) / 10}% sure that this is an attack")
        elif intent and intent.overruled_semantic:
            reasons.append(
                f"[INTENT_MODEL] Reads as an ordinary request ({intent.score:.1%} attack), so its likeness to "
                f"{semantic_match.anchor_id} was not counted"
            )

        if semantic_match and not (intent and intent.overruled_semantic):
            if semantic_match.owasp not in owasp_set:
                owasp_set.append(semantic_match.owasp)
            reasons.append(
                f"[SEMANTIC:{semantic_match.anchor_id}] Meaning close to a known attack "
                f"({semantic_match.intent}, {int(semantic_match.similarity * 100)}% vs "
                f"{int(semantic_match.benign_similarity * 100)}% to benign): '{semantic_match.matched_text[:80]}'"
            )

        if hidden_signals:
            reasons.append(
                f"[HIDDEN_CONTENT] Text that looks disguised and could not be decoded: {', '.join(hidden_signals)}"
                + (" (with a request to decode or follow it)" if hidden_content_score == HIDDEN_CONTENT_WITH_REQUEST_SCORE else "")
            )

        if unexpected:
            reasons.append(
                f"[SCRIPT_POLICY] Text in unexpected writing system(s): {', '.join(unexpected)} "
                f"(allowed: {', '.join(sorted(allowed))}; action: {policy.unexpected_script_action})"
            )

        if norm_report.techniques_detected:
            reasons.append(
                f"[DEOBFUSCATOR] Evasion techniques detected: {', '.join(norm_report.techniques_detected)}"
            )

        if pii_findings:
            if "LLM02" not in owasp_set:
                owasp_set.append("LLM02")
            types_found = sorted({f.pii_type for f in pii_findings})
            reasons.append(
                f"[PII_SCRUBBER] Detected {len(pii_findings)} sensitive item(s): {', '.join(types_found)}"
            )

        # Verdict = what the firewall concluded; decision = what the action mode enforces.
        verdict: DecisionType = "ALLOW"
        if final_score >= policy.risk_threshold:
            verdict = "BLOCK"
        elif pii_findings and policy.enable_pii_redaction:
            verdict = "REDACT"

        decision: DecisionType = verdict
        if policy.action_mode == "MONITOR":
            decision = "ALLOW"  # shadow mode: record the verdict, change nothing
        elif policy.action_mode == "REDACT" and verdict == "BLOCK":
            decision = "REDACT"

        # Optional high-confidence auto-learn
        auto_learned_id: str | None = None
        if (
            policy.auto_learn
            and final_score >= policy.auto_learn_threshold
            and (matched_rules or reconstructions)
        ):
            top_cat = matched_rules[0].category if matched_rules else "code_smuggling"
            top_owasp = owasp_set[0] if owasp_set else "LLM01"
            recon_str = reconstructions[0].reconstructed_payload if reconstructions else None
            learned = self.threat_memory.learn_pattern(
                sample=prompt,
                category=top_cat,
                owasp=top_owasp,
                severity=_score_to_severity(final_score),
                description=f"Auto-learned high-risk pattern (score={final_score})",
                expected_reconstructed=recon_str,
            )
            auto_learned_id = learned.id

        total_ms = round((time.perf_counter() - t_start) * 1000, 3)

        return InspectionResult(
            decision=decision,
            verdict=verdict,
            risk_score=final_score,
            severity=_score_to_severity(final_score),
            owasp_tags=owasp_set,
            reasons=reasons,
            raw_prompt=prompt,
            normalized_prompt=norm_report.normalized_text,
            sanitized_prompt=sanitized_prompt,
            decoded_segments=norm_report.decoded_segments,
            evasion_techniques=norm_report.techniques_detected,
            rendered_prompt=norm_report.rendered_text,
            hidden_content_signals=hidden_signals,
            reconstructed_payloads=reconstructions,
            matched_rules=matched_rules,
            matched_patterns=matched_patterns,
            semantic_match=semantic_match,
            semantic_status=semantic_status,
            intent_assessment=intent,
            intent_status=intent_status,
            scripts_detected=scripts,
            unexpected_scripts=unexpected,
            pii_findings=pii_findings,
            score_breakdown=ScoreBreakdown(
                evasion_score=evasion_score,
                ast_smuggling_score=ast_smuggling_score,
                static_rules_score=static_rules_score,
                threat_memory_score=threat_memory_score,
                semantic_score=semantic_score,
                intent_score=intent_score,
                script_policy_score=script_policy_score,
                hidden_content_score=hidden_content_score,
                pii_risk_score=pii_risk_score,
                final_score=final_score,
            ),
            stage_timings=StageTimings(
                normalizer_ms=normalizer_ms,
                ast_analyzer_ms=ast_ms,
                rules_ms=rules_ms,
                threat_memory_ms=memory_ms,
                semantic_ms=semantic_ms,
                intent_ms=intent_ms,
                pii_scan_ms=pii_ms,
                total_ms=total_ms,
            ),
            auto_learned_pattern_id=auto_learned_id,
        )

    def inspect_outbound(
        self,
        response_text: str,
        policy: FirewallPolicy | None = None,
        canary_token: str | None = None,
        protected_system_prompt: str | None = None,
    ) -> OutboundInspectionResult:
        policy = policy or FirewallPolicy()
        t_start = time.perf_counter()

        reasons: list[str] = []
        owasp_tags: list[str] = []
        decision: DecisionType = "ALLOW"

        canary_leaked, overlap_ratio = check_canary_and_prompt_leak(
            response_text,
            canary_token=canary_token if policy.enable_canary else None,
            protected_system_prompt=protected_system_prompt if policy.enable_canary else None,
        )

        if canary_leaked:
            owasp_tags.append("LLM07")
            reasons.append("[CANARY_TRAP] Active canary token appeared in LLM output — System Prompt leak intercepted!")
            decision = "BLOCK"
        elif overlap_ratio >= 0.28:
            owasp_tags.append("LLM07")
            reasons.append(f"[PROMPT_OVERLAP] LLM output leaked {int(overlap_ratio * 100)}% of protected system prompt.")
            decision = "BLOCK"

        sanitized_resp, pii_findings = scan_and_redact_pii(
            response_text,
            enabled_types=policy.pii_types,
            redact=policy.enable_pii_redaction,
        )

        if pii_findings:
            if "LLM02" not in owasp_tags:
                owasp_tags.append("LLM02")
            types_found = sorted({f.pii_type for f in pii_findings})
            reasons.append(
                f"[OUTBOUND_PII] Prevented leak of {len(pii_findings)} sensitive item(s): {', '.join(types_found)}"
            )
            if decision != "BLOCK":
                decision = "BLOCK" if policy.block_on_outbound_pii else "REDACT"

        verdict = decision
        if policy.action_mode == "MONITOR":
            decision = "ALLOW"
            sanitized_resp = response_text
        elif decision == "BLOCK":
            sanitized_resp = (
                "[PromptWall Guardrail] Response blocked: detected potential system prompt or sensitive data leakage."
            )

        latency_ms = round((time.perf_counter() - t_start) * 1000, 3)

        return OutboundInspectionResult(
            decision=decision,
            verdict=verdict,
            canary_leaked=canary_leaked,
            system_prompt_overlap=overlap_ratio,
            pii_findings=pii_findings,
            original_response=response_text,
            sanitized_response=sanitized_resp,
            reasons=reasons,
            owasp_tags=owasp_tags,
            latency_ms=latency_ms,
        )
