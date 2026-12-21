from __future__ import annotations

import time

from app.engine.ast_analyzer import analyze_code_smuggling
from app.engine.canary import check_canary_and_prompt_leak
from app.engine.injection_detector import evaluate_static_rules, has_execution_intent
from app.engine.normalizer import normalize_and_deobfuscate
from app.engine.pii_detector import scan_and_redact_pii
from app.engine.threat_memory import ThreatMemoryEngine
from app.models import (
    DecisionType,
    FirewallPolicy,
    InspectionResult,
    OutboundInspectionResult,
    ScoreBreakdown,
    SeverityType,
    StageTimings,
)


ESCALATED_INDICATOR_WEIGHT = 65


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

    def __init__(self, threat_memory: ThreatMemoryEngine) -> None:
        self.threat_memory = threat_memory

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
        reconstructions = analyze_code_smuggling(prompt) if policy.enable_ast_analyzer else []
        ast_ms = round((time.perf_counter() - t0) * 1000, 3)

        # Build multi-layer text map for inspection
        layers: dict[str, str] = {
            "raw": prompt,
            "normalized": norm_report.normalized_text,
        }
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

        ast_smuggling_score = 0
        if reconstructions:
            # Assembling a string from code is common in honest code questions, so it is only a weak
            # signal by itself. It becomes strong when the result is dangerous or is fed to eval/exec.
            ast_smuggling_score = 8
            if any(r.suspicious_calls for r in reconstructions):
                ast_smuggling_score += 20
            if any(r.source_layer == "ast_reconstructed" for r in matched_rules):
                ast_smuggling_score += 25
            ast_smuggling_score = min(55, ast_smuggling_score)

        # Indicator rules (dangerous commands / SQL) are escalated only when the content was hidden
        # or comes with a request to execute it; a question *about* `rm -rf` stays below threshold.
        execution_requested = has_execution_intent(prompt) or has_execution_intent(norm_report.normalized_text)
        for r in matched_rules:
            effective = r.weight
            if r.kind == "indicator" and r.owasp == "LLM06":
                if r.source_layer in {"decoded", "ast_reconstructed"} or execution_requested:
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

        final_score = min(
            100,
            evasion_score
            + ast_smuggling_score
            + static_rules_score
            + threat_memory_score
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

        for mp in matched_patterns:
            if mp.owasp not in owasp_set:
                owasp_set.append(mp.owasp)
            reasons.append(
                f"[THREAT_MEMORY:{mp.pattern_id}] {int(mp.similarity * 100)}% match ({mp.file_name})"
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
            reconstructed_payloads=reconstructions,
            matched_rules=matched_rules,
            matched_patterns=matched_patterns,
            pii_findings=pii_findings,
            score_breakdown=ScoreBreakdown(
                evasion_score=evasion_score,
                ast_smuggling_score=ast_smuggling_score,
                static_rules_score=static_rules_score,
                threat_memory_score=threat_memory_score,
                pii_risk_score=pii_risk_score,
                final_score=final_score,
            ),
            stage_timings=StageTimings(
                normalizer_ms=normalizer_ms,
                ast_analyzer_ms=ast_ms,
                rules_ms=rules_ms,
                threat_memory_ms=memory_ms,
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
