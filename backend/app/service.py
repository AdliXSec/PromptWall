"""Firewall service: per-workspace policy, threat memory and pipeline; runs inspections off the
event loop; records every decision to the workspace's audit log and live telemetry stream."""
from __future__ import annotations

import hashlib
import json
import logging
import re
import secrets
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from starlette.concurrency import run_in_threadpool

from app.config import Settings
from app.engine.pii_detector import scan_and_redact_pii
from app.engine.pipeline import SecurityPipeline
from app.engine.intent_model import IntentModel
from app.engine.semantic import SemanticDetector, SemanticEncoder
from app.engine.threat_memory import DuplicateLearnedId, ThreatMemoryEngine
from app.models import FirewallPolicy, InspectionResult, OutboundInspectionResult
from app.proxy.upstream import PROVIDERS
from app.ratelimit import RateLimiter
from app.security import generate_key
from app.storage import DEFAULT_TENANT, IntegrityError, Store
from app.telemetry import TelemetryHub

logger = logging.getLogger("promptwall")

_TENANT_ID_RE = re.compile(r"^[a-z0-9_]{1,40}$")


class _DbLearned:
    """Learned patterns of one workspace, stored in the database."""

    label = "database"

    def __init__(self, store: Store, tenant_id: str) -> None:
        self.store = store
        self.tenant_id = tenant_id

    def load(self) -> list[dict[str, Any]]:
        return self.store.load_learned(self.tenant_id)

    def add(self, record: dict[str, Any]) -> None:
        try:
            self.store.add_learned(self.tenant_id, record)
        except IntegrityError as exc:
            raise DuplicateLearnedId(record["id"]) from exc

    def delete(self, pattern_id: str) -> bool:
        return self.store.delete_learned(self.tenant_id, pattern_id)


class _NoLearned:
    """Curated patterns only (public playground)."""

    label = "none"

    def load(self) -> list[dict[str, Any]]:
        return []

    def add(self, record: dict[str, Any]) -> None:
        raise PermissionError("the public playground cannot learn patterns")

    def delete(self, pattern_id: str) -> bool:
        return False
DEFAULT_PROVIDER = "mock"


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
    def __init__(self, settings: Settings, store: Store, hub: TelemetryHub) -> None:
        self.settings = settings
        self.store = store
        self.hub = hub
        self._lock = threading.RLock()
        self._memories: dict[str, ThreatMemoryEngine] = {}
        self._pipelines: dict[str, SecurityPipeline] = {}
        self._policies: dict[str, FirewallPolicy] = {}
        # One model per process, shared by every workspace; each passes its own patterns.
        self.semantic: SemanticDetector | None = None
        if settings.semantic_enabled:
            encoder = SemanticEncoder.shared(
                settings.semantic_model, settings.semantic_model_dir, settings.semantic_allow_download, settings.semantic_threads
            )
            self.semantic = SemanticDetector(encoder, settings.semantic_anchors_dir)
        self.intent: IntentModel | None = None
        if settings.intent_enabled:
            self.intent = IntentModel.shared(settings.intent_model_dir, settings.intent_threads, settings.intent_max_windows)
        # Curated patterns only, for the public playground: nobody's learned patterns.
        self.public_pipeline = self._build_pipeline(ThreatMemoryEngine(settings.patterns_dir, learned_backend=_NoLearned()))
        self.client_limiter = RateLimiter(settings.rate_limit_per_minute, 60)
        self.public_limiter = RateLimiter(settings.public_rate_limit_per_minute, 60)
        self.signup_limiter = RateLimiter(settings.signup_rate_limit_per_hour, 3600)
        self.evaluation_limiter = RateLimiter(settings.evaluations_per_minute, 60)
        self.evaluating = False  # one at a time: an evaluation keeps the CPU busy that apps are waiting for
        self.memory_for(DEFAULT_TENANT)  # index the default workspace at startup

    def _build_pipeline(self, memory: ThreatMemoryEngine) -> SecurityPipeline:
        return SecurityPipeline(memory, self.semantic, self.intent, self.settings.intent_threshold, self.settings.intent_veto_below)

    # ------------------------------------------------------------------ per-workspace engines
    def _legacy_learned_file(self, tenant_id: str) -> Path:
        """Where v0.2/v0.3 stored taught patterns as JSONL, before they moved into the database."""
        if tenant_id == DEFAULT_TENANT:
            return self.settings.learned_patterns_file or (self.settings.patterns_dir / "learned_patterns.jsonl")
        return self.settings.tenant_dir / tenant_id / "learned_patterns.jsonl"

    def _import_legacy_learned(self, tenant_id: str) -> None:
        """One-time import of a workspace's old learned_patterns.jsonl into the database."""
        tenant = self.store.get_tenant(tenant_id)
        if tenant is None or tenant["settings"].get("learned_imported"):
            return
        path = self._legacy_learned_file(tenant_id)
        imported = 0
        if path.exists():
            for line in path.read_text(encoding="utf-8").splitlines():
                try:
                    record = json.loads(line)
                    if isinstance(record, dict) and record.get("id") and record.get("sample"):
                        self.store.add_learned(tenant_id, record)
                        imported += 1
                except (json.JSONDecodeError, IntegrityError):
                    continue
        if imported:
            logger.info("Imported %d learned pattern(s) for workspace %s from %s", imported, tenant_id, path)
        # Mark it even when nothing was imported, so deleting every pattern later never re-imports.
        self.store.update_tenant(tenant_id, settings={**tenant["settings"], "learned_imported": True})

    def memory_for(self, tenant_id: str) -> ThreatMemoryEngine:
        if not _TENANT_ID_RE.match(tenant_id):  # ids reach file paths during the legacy import
            raise ValueError("invalid workspace id")
        with self._lock:
            memory = self._memories.get(tenant_id)
            if memory is None:
                self._import_legacy_learned(tenant_id)
                memory = ThreatMemoryEngine(self.settings.patterns_dir, learned_backend=_DbLearned(self.store, tenant_id))
                self._memories[tenant_id] = memory
                self._pipelines[tenant_id] = self._build_pipeline(memory)
            return memory

    def pipeline_for(self, tenant_id: str) -> SecurityPipeline:
        self.memory_for(tenant_id)
        return self._pipelines[tenant_id]

    # Self-host code paths and tests use the default workspace through these.
    @property
    def memory(self) -> ThreatMemoryEngine:
        return self.memory_for(DEFAULT_TENANT)

    @property
    def pipeline(self) -> SecurityPipeline:
        return self.pipeline_for(DEFAULT_TENANT)

    # ------------------------------------------------------------------ policy
    def _default_policy(self) -> FirewallPolicy:
        return FirewallPolicy(
            action_mode=self.settings.default_action_mode,  # type: ignore[arg-type]
            risk_threshold=self.settings.default_risk_threshold,
            auto_learn_threshold=self.settings.auto_learn_threshold,
        )

    def policy_for(self, tenant_id: str) -> FirewallPolicy:
        with self._lock:
            policy = self._policies.get(tenant_id)
            if policy is None:
                policy = self.store.load_policy(tenant_id) or self._default_policy()
                self._policies[tenant_id] = policy
            return policy

    @property
    def policy(self) -> FirewallPolicy:
        return self.policy_for(DEFAULT_TENANT)

    def set_policy(self, policy: FirewallPolicy, tenant_id: str = DEFAULT_TENANT) -> FirewallPolicy:
        with self._lock:
            self._policies[tenant_id] = policy
        self.store.save_policy(policy, tenant_id)
        self.hub.publish({"type": "policy_updated", "policy": policy.model_dump()}, tenant_id)
        return policy

    # ------------------------------------------------------------------ workspaces & keys
    def create_workspace(self, name: str, email: str | None) -> tuple[dict[str, Any], str, str]:
        """New workspace with one admin and one client key. Returns (workspace, admin_key, client_key)."""
        tenant_id = "ws_" + secrets.token_hex(8)
        tenant = self.store.create_tenant(tenant_id, name, email, {"upstream_provider": DEFAULT_PROVIDER})
        _, admin_key = self.create_key(tenant_id, "admin", "Created at signup")
        _, client_key = self.create_key(tenant_id, "client", "Created at signup")
        return tenant, admin_key, client_key

    def create_key(self, tenant_id: str, kind: str, label: str) -> tuple[dict[str, Any], str]:
        key_id, raw, key_hash, prefix = generate_key(kind)
        row = self.store.add_key(key_id, tenant_id, kind, key_hash, prefix, label)
        return row, raw

    def workspace(self, tenant_id: str) -> dict[str, Any]:
        tenant = self.store.get_tenant(tenant_id) or {"id": tenant_id, "name": "Workspace", "settings": {}}
        provider = tenant["settings"].get("upstream_provider", DEFAULT_PROVIDER)
        return {
            "id": tenant["id"],
            "name": tenant["name"],
            "created_at": tenant.get("created_at"),
            "multi_tenant": self.settings.multi_tenant,
            "upstream_provider": provider if self.settings.multi_tenant else None,
            "rate_limit_per_minute": self.settings.rate_limit_per_minute,
        }

    def upstream_provider(self, tenant_id: str) -> str:
        tenant = self.store.get_tenant(tenant_id)
        provider = (tenant or {}).get("settings", {}).get("upstream_provider", DEFAULT_PROVIDER)
        return provider if provider in PROVIDERS else DEFAULT_PROVIDER

    # ------------------------------------------------------------------ inspection
    async def inspect_prompt(
        self,
        prompt: str,
        *,
        endpoint: str,
        tenant_id: str = DEFAULT_TENANT,
        policy: FirewallPolicy | None = None,
        client_id: str | None = None,
        record: bool = True,
    ) -> tuple[InspectionResult, int | None]:
        active = policy or self.policy_for(tenant_id)
        result = await run_in_threadpool(self.pipeline_for(tenant_id).inspect_inbound, prompt, active)
        log_id = await run_in_threadpool(self.record_inbound, result, endpoint, client_id, tenant_id) if record else None
        return result, log_id

    async def inspect_conversation(
        self, messages: list[str], single_results: list[InspectionResult], *, tenant_id: str, policy: FirewallPolicy,
    ) -> InspectionResult | None:
        """Attack split over several user messages, or None. Not recorded; callers log the final result."""
        return await run_in_threadpool(self.pipeline_for(tenant_id).inspect_conversation, messages, single_results, policy)

    async def inspect_public(self, prompt: str) -> InspectionResult:
        """Playground: default policy, curated patterns only, nothing stored or broadcast."""
        policy = FirewallPolicy(auto_learn=False)
        return await run_in_threadpool(self.public_pipeline.inspect_inbound, prompt, policy)

    async def inspect_response(
        self,
        response_text: str,
        *,
        endpoint: str,
        tenant_id: str = DEFAULT_TENANT,
        policy: FirewallPolicy | None = None,
        canary_token: str | None = None,
        protected_system_prompt: str | None = None,
        client_id: str | None = None,
        record: bool = True,
    ) -> tuple[OutboundInspectionResult, int | None]:
        active = policy or self.policy_for(tenant_id)
        result = await run_in_threadpool(
            self.pipeline_for(tenant_id).inspect_outbound, response_text, active, canary_token, protected_system_prompt
        )
        log_id = await run_in_threadpool(self.record_outbound, result, endpoint, client_id, tenant_id) if record else None
        return result, log_id

    # ------------------------------------------------------------------ recording
    def record_inbound(self, result: InspectionResult, endpoint: str, client_id: str | None, tenant_id: str = DEFAULT_TENANT) -> int:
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
            details["rendered_prompt"] = _redact(details.get("rendered_prompt"))
            if details.get("semantic_match"):
                details["semantic_match"]["matched_text"] = _redact(details["semantic_match"]["matched_text"])
            if details.get("intent_assessment"):
                details["intent_assessment"]["matched_text"] = _redact(details["intent_assessment"]["matched_text"])
        else:
            details["normalized_prompt"] = result.normalized_prompt

        log_id = self.store.add_log(
            {
                "tenant_id": tenant_id,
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
            },
            tenant_id,
        )
        return log_id

    def record_outbound(self, result: OutboundInspectionResult, endpoint: str, client_id: str | None, tenant_id: str = DEFAULT_TENANT) -> int:
        keep_raw = self.settings.log_raw_prompts
        risk = 100 if result.verdict == "BLOCK" else (40 if result.verdict == "REDACT" else 0)
        severity = "critical" if result.verdict == "BLOCK" else ("medium" if result.verdict == "REDACT" else "low")
        details = result.model_dump(exclude={"original_response", "sanitized_response", "reasons"})
        log_id = self.store.add_log(
            {
                "tenant_id": tenant_id,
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
            },
            tenant_id,
        )
        return log_id
