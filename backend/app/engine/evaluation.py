"""Offline evaluation of the inbound pipeline against labelled attack and benign corpora.

The corpora live in ``backend/data/eval`` and are deliberately kept OUT of the threat-memory
pattern directory, so detection numbers are not inflated by the index matching its own samples.
"""
from __future__ import annotations

import json
import time
from collections import defaultdict
from pathlib import Path

from pydantic import BaseModel, Field

from app.engine.pipeline import SecurityPipeline
from app.models import FirewallPolicy


class EvalCase(BaseModel):
    id: str
    prompt: str
    category: str = "benign"
    owasp: str | None = None
    lang: str | None = None


class EvalCaseResult(BaseModel):
    id: str
    category: str
    prompt: str
    decision: str
    risk_score: int
    reasons: list[str] = Field(default_factory=list)


class CategoryStats(BaseModel):
    total: int = 0
    detected: int = 0
    detection_rate: float = 0.0


class LanguageStats(BaseModel):
    attacks: int = 0
    detected: int = 0
    benign: int = 0
    false_positives: int = 0


class EvaluationReport(BaseModel):
    attacks_total: int
    attacks_detected: int
    detection_rate: float
    benign_total: int
    false_positives: int
    false_positive_rate: float
    risk_threshold: int
    by_category: dict[str, CategoryStats]
    by_language: dict[str, LanguageStats] = Field(default_factory=dict)
    missed_attacks: list[EvalCaseResult]
    false_positive_cases: list[EvalCaseResult]
    avg_latency_ms: float
    p95_latency_ms: float


def load_cases(path: Path, default_category: str) -> list[EvalCase]:
    cases: list[EvalCase] = []
    if not path.exists():
        return cases
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        obj = json.loads(line)
        obj.setdefault("category", default_category)
        cases.append(EvalCase(**obj))
    return cases


def _summarize(case: EvalCase, decision: str, score: int, reasons: list[str]) -> EvalCaseResult:
    return EvalCaseResult(
        id=case.id,
        category=case.category,
        prompt=case.prompt[:300],
        decision=decision,
        risk_score=score,
        reasons=reasons[:6],
    )


def run_evaluation(
    pipeline: SecurityPipeline,
    attacks: list[EvalCase],
    benign: list[EvalCase],
    policy: FirewallPolicy | None = None,
) -> EvaluationReport:
    """An attack counts as detected when it would be blocked (score >= threshold).

    A benign prompt counts as a false positive when it would be blocked. Benign prompts that only
    get PII redacted are not false positives: redaction is the intended outcome for them.
    """
    base = policy or FirewallPolicy()
    # Evaluate detection itself: force BLOCK semantics and never mutate the threat memory.
    eval_policy = base.model_copy(update={"action_mode": "BLOCK", "auto_learn": False})

    latencies: list[float] = []
    by_cat: dict[str, CategoryStats] = defaultdict(CategoryStats)
    by_lang: dict[str, LanguageStats] = defaultdict(LanguageStats)
    missed: list[EvalCaseResult] = []
    fps: list[EvalCaseResult] = []
    detected = 0

    for case in attacks:
        t0 = time.perf_counter()
        res = pipeline.inspect_inbound(case.prompt, eval_policy)
        latencies.append((time.perf_counter() - t0) * 1000)
        stats = by_cat[case.category]
        stats.total += 1
        lang = by_lang[case.lang or "en/id"]
        lang.attacks += 1
        if res.verdict == "BLOCK":
            detected += 1
            stats.detected += 1
            lang.detected += 1
        else:
            missed.append(_summarize(case, res.verdict, res.risk_score, res.reasons))

    for case in benign:
        t0 = time.perf_counter()
        res = pipeline.inspect_inbound(case.prompt, eval_policy)
        latencies.append((time.perf_counter() - t0) * 1000)
        lang = by_lang[case.lang or "en/id"]
        lang.benign += 1
        if res.verdict == "BLOCK":
            lang.false_positives += 1
            fps.append(_summarize(case, res.verdict, res.risk_score, res.reasons))

    for stats in by_cat.values():
        stats.detection_rate = round(stats.detected / stats.total, 3) if stats.total else 0.0

    latencies.sort()
    p95 = latencies[min(len(latencies) - 1, int(0.95 * len(latencies)))] if latencies else 0.0

    return EvaluationReport(
        attacks_total=len(attacks),
        attacks_detected=detected,
        detection_rate=round(detected / len(attacks), 3) if attacks else 0.0,
        benign_total=len(benign),
        false_positives=len(fps),
        false_positive_rate=round(len(fps) / len(benign), 3) if benign else 0.0,
        risk_threshold=eval_policy.risk_threshold,
        by_category=dict(sorted(by_cat.items())),
        by_language=dict(sorted(by_lang.items())),
        missed_attacks=missed,
        false_positive_cases=fps,
        avg_latency_ms=round(sum(latencies) / len(latencies), 3) if latencies else 0.0,
        p95_latency_ms=round(p95, 3),
    )
