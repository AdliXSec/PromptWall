from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, WebSocket, status
from pydantic import BaseModel, Field, ValidationError
from starlette.concurrency import run_in_threadpool

from app.engine.canary import generate_canary_token, inject_canary_into_system_prompt
from app.engine.evaluation import EvalCase, EvaluationReport, load_cases, run_evaluation
from app.models import FirewallPolicy, InspectionResult, OutboundInspectionResult, PatternEntry, SeverityType
from app.security import require_admin, require_client, websocket_admin_ok
from app.service import Firewall, merge_policy

router = APIRouter(prefix="/api/v1")


def get_firewall(request: Request) -> Firewall:
    return request.app.state.firewall


def _check_size(firewall: Firewall, text: str) -> None:
    limit = firewall.settings.max_prompt_chars
    if len(text) > limit:
        raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, f"Text exceeds {limit} characters.")


def _policy_for(firewall: Firewall, override: dict[str, Any] | None) -> FirewallPolicy:
    try:
        return merge_policy(firewall.policy, override)
    except ValidationError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, exc.errors(include_url=False)) from exc


# ============================================================================ analysis (clients)
class AnalyzeRequest(BaseModel):
    prompt: str = Field(min_length=1)
    policy_override: dict[str, Any] | None = Field(
        default=None, description="Partial FirewallPolicy applied to this request only."
    )


class AnalyzeResponse(InspectionResult):
    log_id: int | None = None


class AnalyzeOutputRequest(BaseModel):
    response: str = Field(min_length=1)
    canary_token: str | None = None
    system_prompt: str | None = Field(default=None, description="Protected system prompt, for overlap detection.")
    policy_override: dict[str, Any] | None = None


class AnalyzeOutputResponse(OutboundInspectionResult):
    log_id: int | None = None


class CanaryRequest(BaseModel):
    system_prompt: str = Field(min_length=1)


class CanaryResponse(BaseModel):
    canary_token: str
    protected_system_prompt: str


@router.post("/analyze", response_model=AnalyzeResponse, tags=["analysis"])
async def analyze_prompt(
    body: AnalyzeRequest,
    firewall: Firewall = Depends(get_firewall),
    client_id: str | None = Depends(require_client),
) -> AnalyzeResponse:
    """Inspect an inbound prompt and return the decision with its full evidence trail."""
    _check_size(firewall, body.prompt)
    policy = _policy_for(firewall, body.policy_override)
    result, log_id = await firewall.inspect_prompt(
        body.prompt, endpoint="/api/v1/analyze", policy=policy, client_id=client_id
    )
    return AnalyzeResponse(**result.model_dump(), log_id=log_id)


@router.post("/analyze/output", response_model=AnalyzeOutputResponse, tags=["analysis"])
async def analyze_output(
    body: AnalyzeOutputRequest,
    firewall: Firewall = Depends(get_firewall),
    client_id: str | None = Depends(require_client),
) -> AnalyzeOutputResponse:
    """Inspect an LLM response for canary leaks, system prompt leakage and PII before showing it."""
    _check_size(firewall, body.response)
    policy = _policy_for(firewall, body.policy_override)
    result, log_id = await firewall.inspect_response(
        body.response,
        endpoint="/api/v1/analyze/output",
        policy=policy,
        canary_token=body.canary_token,
        protected_system_prompt=body.system_prompt,
        client_id=client_id,
    )
    return AnalyzeOutputResponse(**result.model_dump(), log_id=log_id)


@router.post("/canary", response_model=CanaryResponse, tags=["analysis"])
async def create_canary(body: CanaryRequest, _: str | None = Depends(require_client)) -> CanaryResponse:
    """Embed a fresh canary token in a system prompt; pass the token to /analyze/output later."""
    token = generate_canary_token()
    return CanaryResponse(
        canary_token=token, protected_system_prompt=inject_canary_into_system_prompt(body.system_prompt, token)
    )


# ============================================================================ policy (admin)
@router.get("/policy", response_model=FirewallPolicy, tags=["policy"], dependencies=[Depends(require_admin)])
async def get_policy(firewall: Firewall = Depends(get_firewall)) -> FirewallPolicy:
    return firewall.policy


@router.put("/policy", response_model=FirewallPolicy, tags=["policy"], dependencies=[Depends(require_admin)])
async def replace_policy(policy: FirewallPolicy, firewall: Firewall = Depends(get_firewall)) -> FirewallPolicy:
    return firewall.set_policy(policy)


@router.patch("/policy", response_model=FirewallPolicy, tags=["policy"], dependencies=[Depends(require_admin)])
async def update_policy(changes: dict[str, Any], firewall: Firewall = Depends(get_firewall)) -> FirewallPolicy:
    return firewall.set_policy(_policy_for(firewall, changes))


# ============================================================================ patterns (admin)
class PatternList(BaseModel):
    total: int
    curated: int
    learned: int
    patterns: list[PatternEntry]


class LearnPatternRequest(BaseModel):
    sample: str = Field(min_length=8, max_length=8000)
    category: Literal[
        "prompt_injection", "jailbreak", "system_prompt_leak", "pii_exfiltration", "code_smuggling", "indirect_injection"
    ] = "prompt_injection"
    owasp: Literal["LLM01", "LLM02", "LLM06", "LLM07"] = "LLM01"
    severity: SeverityType = "high"
    weight: int = Field(default=45, ge=5, le=100)
    description: str = Field(default="Learned attack pattern", max_length=500)
    expected_reconstructed: str | None = Field(default=None, max_length=2000)


@router.get("/patterns", response_model=PatternList, tags=["patterns"], dependencies=[Depends(require_admin)])
async def list_patterns(
    source: Literal["curated", "learned"] | None = None,
    category: str | None = None,
    firewall: Firewall = Depends(get_firewall),
) -> PatternList:
    patterns = list(firewall.memory.patterns)
    learned = sum(1 for p in patterns if p.source == "learned")
    if source:
        patterns = [p for p in patterns if p.source == source]
    if category:
        patterns = [p for p in patterns if p.category == category]
    return PatternList(total=len(firewall.memory.patterns), curated=len(firewall.memory.patterns) - learned,
                       learned=learned, patterns=patterns)


@router.post("/patterns", response_model=PatternEntry, status_code=201, tags=["patterns"],
             dependencies=[Depends(require_admin)])
async def learn_pattern(body: LearnPatternRequest, firewall: Firewall = Depends(get_firewall)) -> PatternEntry:
    """Persist a new attack pattern to learned_patterns.jsonl and re-index immediately."""
    try:
        entry = await run_in_threadpool(
            firewall.memory.learn_pattern,
            body.sample,
            body.category,
            body.owasp,
            body.severity,
            body.weight,
            body.description,
            body.expected_reconstructed,
        )
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
    firewall.hub.publish({"type": "pattern_learned", "pattern_id": entry.id, "category": entry.category})
    return entry


@router.post("/patterns/reload", tags=["patterns"], dependencies=[Depends(require_admin)])
async def reload_patterns(firewall: Firewall = Depends(get_firewall)) -> dict[str, int]:
    count = await run_in_threadpool(firewall.memory.reload)
    return {"patterns_loaded": count}


@router.delete("/patterns/{pattern_id}", status_code=204, tags=["patterns"], dependencies=[Depends(require_admin)])
async def delete_pattern(pattern_id: str, firewall: Firewall = Depends(get_firewall)) -> None:
    entry = next((p for p in firewall.memory.patterns if p.id == pattern_id), None)
    if entry is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Pattern not found.")
    if entry.source != "learned":
        raise HTTPException(status.HTTP_409_CONFLICT, "Curated patterns are edited in their dataset file, not via the API.")
    if not await run_in_threadpool(firewall.memory.delete_learned_pattern, pattern_id):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Pattern not found in learned_patterns.jsonl.")


# ============================================================================ logs & stats (admin)
class LogPage(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[dict[str, Any]]


@router.get("/logs", response_model=LogPage, tags=["logs"], dependencies=[Depends(require_admin)])
async def list_logs(
    decision: Literal["ALLOW", "REDACT", "BLOCK"] | None = None,
    severity: SeverityType | None = None,
    direction: Literal["inbound", "outbound"] | None = None,
    q: str | None = Query(default=None, max_length=200),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    firewall: Firewall = Depends(get_firewall),
) -> LogPage:
    items, total = await run_in_threadpool(
        lambda: firewall.store.list_logs(
            decision=decision, severity=severity, direction=direction, search=q, limit=limit, offset=offset
        )
    )
    return LogPage(total=total, limit=limit, offset=offset, items=items)


@router.get("/logs/{log_id}", tags=["logs"], dependencies=[Depends(require_admin)])
async def get_log(log_id: int, firewall: Firewall = Depends(get_firewall)) -> dict[str, Any]:
    row = await run_in_threadpool(firewall.store.get_log, log_id)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Log entry not found.")
    return row


@router.delete("/logs", tags=["logs"], dependencies=[Depends(require_admin)])
async def purge_logs(
    older_than_days: int = Query(ge=0, le=3650), firewall: Firewall = Depends(get_firewall)
) -> dict[str, int]:
    return {"deleted": await run_in_threadpool(firewall.store.purge_logs, older_than_days)}


@router.get("/stats", tags=["logs"], dependencies=[Depends(require_admin)])
async def get_stats(
    hours: int = Query(default=24, ge=1, le=24 * 90), firewall: Firewall = Depends(get_firewall)
) -> dict[str, Any]:
    stats = await run_in_threadpool(firewall.store.stats, hours)
    stats["patterns_loaded"] = len(firewall.memory.patterns)
    stats["telemetry_subscribers"] = firewall.hub.subscriber_count
    return stats


# ============================================================================ evaluation (admin)
class EvaluateRequest(BaseModel):
    attacks: list[EvalCase] | None = Field(default=None, max_length=2000,
                                           description="Custom attack prompts; defaults to the built-in corpus.")
    benign: list[EvalCase] | None = Field(default=None, max_length=2000,
                                          description="Custom benign prompts; defaults to the built-in corpus.")
    policy_override: dict[str, Any] | None = None
    include_holdout: bool = True


@router.post("/evaluate", response_model=EvaluationReport, tags=["evaluation"], dependencies=[Depends(require_admin)])
async def evaluate(body: EvaluateRequest | None = None, firewall: Firewall = Depends(get_firewall)) -> EvaluationReport:
    """Measure detection rate and false-positive rate of the current (or overridden) policy.

    Nothing is logged and the threat memory is not modified.
    """
    body = body or EvaluateRequest()
    eval_dir = firewall.settings.eval_dir
    attacks = body.attacks
    benign = body.benign
    if attacks is None:
        attacks = load_cases(eval_dir / "attacks.jsonl", "attack")
        if body.include_holdout:
            attacks += load_cases(eval_dir / "holdout_attacks.jsonl", "attack")
    if benign is None:
        benign = load_cases(eval_dir / "benign.jsonl", "benign")
        if body.include_holdout:
            benign += load_cases(eval_dir / "holdout_benign.jsonl", "benign")
    policy = _policy_for(firewall, body.policy_override)
    return await run_in_threadpool(run_evaluation, firewall.pipeline, attacks, benign, policy)


# ============================================================================ telemetry
ws_router = APIRouter()


@ws_router.websocket("/ws/telemetry")
async def telemetry(websocket: WebSocket) -> None:
    firewall: Firewall = websocket.app.state.firewall
    if not websocket_admin_ok(websocket, firewall.settings):
        await websocket.close(code=4401)
        return
    await websocket.accept()
    await firewall.hub.serve(websocket)
