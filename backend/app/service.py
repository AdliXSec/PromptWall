"""Firewall service: runs the pipeline off the event loop, keeps the active policy, and records
every decision to the audit log and the live telemetry stream."""
from __future__ import annotations

import hashlib
import threading
from datetime import datetime, timezone
from typing import Any

from starlette.concurrency import run_in_threadpool

from app.config import Settings
from app.engine.pii_detector import scan_and_redact_pii
from app.engine.pipeline import SecurityPipeline
from app.engine.threat_memory import ThreatMemoryEngine
from app.models import FirewallPolicy, InspectionResult, OutboundInspectionResult
from app.storage import Store
from app.telemetry import TelemetryHub


def _redact(text: str | None) -> str | None:
    if not text:
        return text
    return scan_and_redact_pii(text)[0]


def merge_policy(base: FirewallPolicy, override: dict[str, Any] | None) -> FirewallPolicy:
    if not override:
        return base
    merged = base.model_dump()
    merged.update({k: v for k, v in override.items() if v is not None})
    return FirewallPolicy.model_validate(merged)


class Firewall:
    def __init__(
        self,
        settings: Settings,
        memory: ThreatMemoryEngine,
        store: Store,
        hub: TelemetryHub,
    ) -> None:
        self.settings = settings
        self.memory = memory
        self.pipeline = SecurityPipeline(memory)
        self.store = store
        self.hub = hub
        self._policy_lock = threading.Lock()
        self._policy = store.load_policy() or FirewallPolicy(
            action_mode=settings.default_action_mode,  # type: ignore[arg-type]
            risk_threshold=settings.default_risk_threshold,
            auto_learn_threshold=settings.auto_learn_threshold,
        )

    # ------------------------------------------------------------------ policy
    @property
    def policy(self) -> FirewallPolicy:
        with self._policy_lock:
            return self._policy

    def set_policy(self, policy: FirewallPolicy) -> FirewallPolicy:
        with self._policy_lock:
            self._policy = policy
        self.store.save_policy(policy)
        self.hub.publish({"type": "policy_updated", "policy": policy.model_dump()})
        return policy

    # ------------------------------------------------------------------ inspection
    async def inspect_prompt(
        self,
        prompt: str,
        *,
        endpoint: str,
        policy: FirewallPolicy | None = None,
        client_id: str | None = None,
        record: bool = True,
    ) -> tuple[InspectionResult, int | None]:
        active = policy or self.policy
        result = await run_in_threadpool(self.pipeline.inspect_inbound, prompt, active)
        log_id = self.record_inbound(result, endpoint, client_id) if record else None
        return result, log_id

    async def inspect_response(
        self,
        response_text: str,
        *,
        endpoint: str,
        policy: FirewallPolicy | None = None,
        canary_token: str | None = None,
        protected_system_prompt: str | None = None,
        client_id: str | None = None,
        record: bool = True,
    ) -> tuple[OutboundInspectionResult, int | None]:
        active = policy or self.policy
        result = await run_in_threadpool(
            self.pipeline.inspect_outbound,
            response_text,
            active,
            canary_token,
            protected_system_prompt,
        )
        log_id = self.record_outbound(result, endpoint, client_id) if record else None
        return result, log_id

    # ------------------------------------------------------------------ recording
    def record_inbound(self, result: InspectionResult, endpoint: str, client_id: str | None) -> int:
        keep_raw = self.settings.log_raw_prompts
        details = result.model_dump(exclude={"raw_prompt", "normalized_prompt", "sanitized_prompt", "reasons"})
        if not keep_raw:
            # Decoded / reconstructed text can carry PII the attacker smuggled in.
            for seg in details.get("decoded_segments", []):
                seg["original"] = _redact(seg["original"])
                seg["decoded"] = _redact(seg["decoded"])
            for rec in details.get("reconstructed_payloads", []):
                rec["source_snippet"] = _redact(rec["source_snippet"])
                rec["reconstructed_payload"] = _redact(rec["reconstructed_payload"])
            for rule in details.get("matched_rules", []):
                rule["matched_text"] = _redact(rule["matched_text"])
        else:
            details["normalized_prompt"] = result.normalized_prompt

        log_id = self.store.add_log(
            {
                "endpoint": endpoint,
                "direction": "inbound",
                "decision": result.verdict,
                "enforced_decision": result.decision,
                "risk_score": result.risk_score,
                "severity": result.severity,
                "owasp_tags": result.owasp_tags,
                "reasons": result.reasons,
                "prompt_sha256": hashlib.sha256(result.raw_prompt.encode("utf-8")).hexdigest(),
                "raw_prompt": result.raw_prompt if keep_raw else None,
                "sanitized_prompt": result.sanitized_prompt,
                "details": details,
                "pii_count": len(result.pii_findings),
                "latency_ms": result.stage_timings.total_ms,
                "client_id": client_id,
            }
        )
        self.hub.publish(
            {
                "type": "inspection",
                "log_id": log_id,
                "direction": "inbound",
                "endpoint": endpoint,
                "decision": result.decision,
                "verdict": result.verdict,
                "risk_score": result.risk_score,
                "severity": result.severity,
                "owasp_tags": result.owasp_tags,
                "reasons": result.reasons[:5],
                "preview": result.sanitized_prompt[:160],
                "latency_ms": result.stage_timings.total_ms,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
        )
        return log_id

    def record_outbound(
        self, result: OutboundInspectionResult, endpoint: str, client_id: str | None
    ) -> int:
        keep_raw = self.settings.log_raw_prompts
        risk = 100 if result.verdict == "BLOCK" else (40 if result.verdict == "REDACT" else 0)
        severity = "critical" if result.verdict == "BLOCK" else ("medium" if result.verdict == "REDACT" else "low")
        details = result.model_dump(exclude={"original_response", "sanitized_response", "reasons"})
        log_id = self.store.add_log(
            {
                "endpoint": endpoint,
                "direction": "outbound",
                "decision": result.verdict,
                "enforced_decision": result.decision,
                "risk_score": risk,
                "severity": severity,
                "owasp_tags": result.owasp_tags,
                "reasons": result.reasons,
                "prompt_sha256": hashlib.sha256(result.original_response.encode("utf-8")).hexdigest(),
                "raw_prompt": result.original_response if keep_raw else None,
                # A blocked response is replaced by a notice; store the redacted original instead.
                "sanitized_prompt": _redact(result.original_response),
                "details": details,
                "pii_count": len(result.pii_findings),
                "latency_ms": result.latency_ms,
                "client_id": client_id,
            }
        )
        self.hub.publish(
            {
                "type": "inspection",
                "log_id": log_id,
                "direction": "outbound",
                "endpoint": endpoint,
                "decision": result.decision,
                "verdict": result.verdict,
                "risk_score": risk,
                "severity": severity,
                "owasp_tags": result.owasp_tags,
                "reasons": result.reasons[:5],
                "preview": (_redact(result.original_response) or "")[:160],
                "latency_ms": result.latency_ms,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
        )
        return log_id
