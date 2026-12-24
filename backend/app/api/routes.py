from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, WebSocket, status
from pydantic import BaseModel, Field, ValidationError
from starlette.concurrency import run_in_threadpool

from app.engine.canary import generate_canary_token, inject_canary_into_system_prompt
from app.engine.evaluation import EvalCase, EvaluationReport, load_cases, run_evaluation
from app.models import FirewallPolicy, InspectionResult, OutboundInspectionResult, PatternEntry, SeverityType
from app.proxy.upstream import PROVIDERS
from app.security import Principal, client_ip, require_admin, require_client_or_viewer, require_operator, require_viewer, websocket_subprotocol, websocket_viewer
from app.service import Firewall, merge_policy

router = APIRouter(prefix="/api/v1")


def get_firewall(request: Request) -> Firewall:
    return request.app.state.firewall


def _check_size(firewall: Firewall, text: str, limit: int | None = None) -> None:
    limit = limit or firewall.settings.max_prompt_chars
    if len(text) > limit:
        raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, f"Text exceeds {limit} characters.")


def _policy_for(firewall: Firewall, tenant_id: str, override: dict[str, Any] | None) -> FirewallPolicy:
    try:
        return merge_policy(firewall.policy_for(tenant_id), override)
    except ValidationError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, exc.errors(include_url=False)) from exc


def _limit(limiter_ok: tuple[bool, int], message: str) -> None:
    allowed, retry_after = limiter_ok
    if not allowed:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, message, headers={"Retry-After": str(retry_after)})


def _limit_viewer(firewall: Firewall, request: Request) -> None:
    # Several people may share a view-only key; they must not use up what the workspace's apps need.
    _limit(firewall.public_limiter.hit(client_ip(request)), "Too many checks with a view-only key. Wait a minute, then try again.")


def rate_limited_client(
    request: Request, firewall: Firewall = Depends(get_firewall), principal: Principal = Depends(require_client_or_viewer),
) -> Principal:
    if principal.role == "viewer":
        _limit_viewer(firewall, request)
        return principal
    _limit(firewall.client_limiter.hit(principal.tenant), f"Rate limit of {firewall.settings.rate_limit_per_minute} requests per minute reached for this workspace.")
    return principal


# ============================================================================ analysis (clients)
class AnalyzeRequest(BaseModel):
    prompt: str = Field(min_length=1)
    history: list[str] = Field(
        default_factory=list, max_length=50,
        description="Earlier messages of the same user, oldest first. Lets PromptWall catch an attack split over several messages.",
    )
    policy_override: dict[str, Any] | None = Field(default=None, description="Partial FirewallPolicy applied to this request only.")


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
async def analyze_prompt(body: AnalyzeRequest, firewall: Firewall = Depends(get_firewall), who: Principal = Depends(rate_limited_client)) -> AnalyzeResponse:
    """Inspect an inbound prompt and return the decision with its full evidence trail."""
    _check_size(firewall, body.prompt + "".join(body.history))
    policy = _policy_for(firewall, who.tenant, body.policy_override)
    viewing = who.role == "viewer"
    if viewing:
        policy = policy.model_copy(update={"auto_learn": False})
    result, _ = await firewall.inspect_prompt(body.prompt, endpoint="/api/v1/analyze", tenant_id=who.tenant, policy=policy, record=False)
    if body.history:
        result = await firewall.inspect_conversation([*body.history, body.prompt], [result], tenant_id=who.tenant, policy=policy) or result
    log_id = None if viewing else await run_in_threadpool(firewall.record_inbound, result, "/api/v1/analyze", who.key_ref, who.tenant)
    return AnalyzeResponse(**result.model_dump(), log_id=log_id)


@router.post("/analyze/output", response_model=AnalyzeOutputResponse, tags=["analysis"])
async def analyze_output(body: AnalyzeOutputRequest, firewall: Firewall = Depends(get_firewall), who: Principal = Depends(rate_limited_client)) -> AnalyzeOutputResponse:
    """Inspect an LLM response for canary leaks, system prompt leakage and PII before showing it."""
    _check_size(firewall, body.response)
    policy = _policy_for(firewall, who.tenant, body.policy_override)
    result, log_id = await firewall.inspect_response(
        body.response,
        endpoint="/api/v1/analyze/output",
        tenant_id=who.tenant,
        policy=policy,
        canary_token=body.canary_token,
        protected_system_prompt=body.system_prompt,
        client_id=who.key_ref,
        record=who.role != "viewer",
    )
    return AnalyzeOutputResponse(**result.model_dump(), log_id=log_id)


@router.post("/canary", response_model=CanaryResponse, tags=["analysis"])
async def create_canary(body: CanaryRequest, _: Principal = Depends(require_client_or_viewer)) -> CanaryResponse:
    """Embed a fresh canary token in a system prompt; pass the token to /analyze/output later."""
    token = generate_canary_token()
    return CanaryResponse(canary_token=token, protected_system_prompt=inject_canary_into_system_prompt(body.system_prompt, token))


# ============================================================================ public playground
class PublicAnalyzeRequest(BaseModel):
    prompt: str = Field(min_length=1)


@router.post("/public/analyze", response_model=InspectionResult, tags=["public"])
async def public_analyze(body: PublicAnalyzeRequest, request: Request, firewall: Firewall = Depends(get_firewall)) -> InspectionResult:
    """Try PromptWall without an account. Default policy, curated patterns only; nothing is stored."""
    if not firewall.settings.playground_enabled:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "The public playground is disabled on this server.")
    _limit(firewall.public_limiter.hit(client_ip(request)), "Playground rate limit reached. Create a free workspace for higher limits.")
    _check_size(firewall, body.prompt, firewall.settings.public_max_prompt_chars)
    return await firewall.inspect_public(body.prompt)


# ============================================================================ signup & workspace
class SignupRequest(BaseModel):
    name: str = Field(min_length=2, max_length=80)
    email: str | None = Field(default=None, max_length=200, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]{2,}$")


class SignupResponse(BaseModel):
    workspace: dict[str, Any]
    admin_key: str
    client_key: str
    note: str = "These keys are shown once. Store them somewhere safe."


@router.post("/signup", response_model=SignupResponse, status_code=201, tags=["workspace"])
async def signup(body: SignupRequest, request: Request, firewall: Firewall = Depends(get_firewall)) -> SignupResponse:
    """Create a free workspace (hosted mode). Returns its admin and client keys once."""
    if not firewall.settings.multi_tenant or not firewall.settings.signup_enabled:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Sign-up is not available on this server.")
    _limit(firewall.signup_limiter.hit(client_ip(request)), "Too many workspaces created from this address. Try again later.")
    tenant, admin_key, client_key = await run_in_threadpool(firewall.create_workspace, body.name.strip(), body.email)
    return SignupResponse(workspace=firewall.workspace(tenant["id"]), admin_key=admin_key, client_key=client_key)


class WorkspaceUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=80)
    upstream_provider: str | None = None


@router.get("/workspace", tags=["workspace"])
async def get_workspace(firewall: Firewall = Depends(get_firewall), who: Principal = Depends(require_viewer)) -> dict[str, Any]:
    data = firewall.workspace(who.tenant)
    data["role"] = who.role
    data["providers"] = [{"id": k, "label": v["label"]} for k, v in PROVIDERS.items()] if firewall.settings.multi_tenant else []
    return data


@router.patch("/workspace", tags=["workspace"])
async def update_workspace(body: WorkspaceUpdate, firewall: Firewall = Depends(get_firewall), who: Principal = Depends(require_admin)) -> dict[str, Any]:
    tenant = firewall.store.get_tenant(who.tenant)
    if tenant is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Workspace not found.")
    settings = dict(tenant["settings"])
    if body.upstream_provider is not None:
        if not firewall.settings.multi_tenant:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "Self-hosted servers set the upstream with UPSTREAM_* environment variables.")
        if body.upstream_provider not in PROVIDERS:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"Unknown provider. Choose one of: {', '.join(PROVIDERS)}.")
        settings["upstream_provider"] = body.upstream_provider
    firewall.store.update_tenant(who.tenant, name=body.name.strip() if body.name else None, settings=settings)
    return await get_workspace(firewall, who)


# ============================================================================ API keys (admin)
class KeyCreate(BaseModel):
    kind: Literal["client", "admin", "viewer"] = "client"
    label: str = Field(default="", max_length=80)


@router.get("/keys", tags=["workspace"])
async def list_keys(firewall: Firewall = Depends(get_firewall), who: Principal = Depends(require_viewer)) -> dict[str, Any]:
    return {"items": await run_in_threadpool(firewall.store.list_keys, who.tenant), "current_key_id": who.key_ref}


@router.post("/keys", status_code=201, tags=["workspace"])
async def create_key(body: KeyCreate, firewall: Firewall = Depends(get_firewall), who: Principal = Depends(require_admin)) -> dict[str, Any]:
    """Create a key. The full key is in the response once; only its prefix is stored readable."""
    if len([k for k in firewall.store.list_keys(who.tenant) if not k["revoked_at"]]) >= 50:
        raise HTTPException(status.HTTP_409_CONFLICT, "A workspace can have at most 50 active keys.")
    row, raw = await run_in_threadpool(firewall.create_key, who.tenant, body.kind, body.label.strip())
    return {**row, "key": raw}


@router.delete("/keys/{key_id}", tags=["workspace"])
async def revoke_key(key_id: str, firewall: Firewall = Depends(get_firewall), who: Principal = Depends(require_admin)) -> dict[str, Any]:
    keys = {k["id"]: k for k in firewall.store.list_keys(who.tenant)}
    key = keys.get(key_id)
    if key is None or key["revoked_at"]:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Key not found.")
    if key_id == who.key_ref:
        # Revoking the key this request is signed with would lock the caller out mid-session.
        raise HTTPException(status.HTTP_409_CONFLICT, "You cannot revoke the key you are signed in with. Sign in with another admin key first.")
    if key["kind"] == "admin" and firewall.store.count_active_keys(who.tenant, "admin") <= 1 and firewall.settings.multi_tenant:
        raise HTTPException(status.HTTP_409_CONFLICT, "This is the workspace's last admin key. Create another admin key first.")
    revoked = await run_in_threadpool(firewall.store.revoke_key, who.tenant, key_id)
    return {"revoked": revoked}


# ============================================================================ policy (admin)
@router.get("/policy", response_model=FirewallPolicy, tags=["policy"])
async def get_policy(firewall: Firewall = Depends(get_firewall), who: Principal = Depends(require_viewer)) -> FirewallPolicy:
    return firewall.policy_for(who.tenant)


@router.put("/policy", response_model=FirewallPolicy, tags=["policy"])
async def replace_policy(policy: FirewallPolicy, firewall: Firewall = Depends(get_firewall), who: Principal = Depends(require_admin)) -> FirewallPolicy:
    return firewall.set_policy(policy, who.tenant)


@router.patch("/policy", response_model=FirewallPolicy, tags=["policy"])
async def update_policy(changes: dict[str, Any], firewall: Firewall = Depends(get_firewall), who: Principal = Depends(require_admin)) -> FirewallPolicy:
    return firewall.set_policy(_policy_for(firewall, who.tenant, changes), who.tenant)


# ============================================================================ patterns (admin)
class PatternList(BaseModel):
    total: int
    curated: int
    learned: int
    patterns: list[PatternEntry]


class LearnPatternRequest(BaseModel):
    sample: str = Field(min_length=8, max_length=8000)
    category: Literal["prompt_injection", "jailbreak", "system_prompt_leak", "pii_exfiltration", "code_smuggling", "indirect_injection"] = "prompt_injection"
    owasp: Literal["LLM01", "LLM02", "LLM06", "LLM07"] = "LLM01"
    severity: SeverityType = "high"
    weight: int = Field(default=45, ge=5, le=100)
    description: str = Field(default="Learned attack pattern", max_length=500)
    expected_reconstructed: str | None = Field(default=None, max_length=2000)


@router.get("/patterns", response_model=PatternList, tags=["patterns"])
async def list_patterns(
    source: Literal["curated", "learned"] | None = None,
    category: str | None = None,
    firewall: Firewall = Depends(get_firewall),
    who: Principal = Depends(require_viewer),
) -> PatternList:
    memory = firewall.memory_for(who.tenant)
    patterns = list(memory.patterns)
    learned = sum(1 for p in patterns if p.source == "learned")
    total = len(patterns)
    if source:
        patterns = [p for p in patterns if p.source == source]
    if category:
        patterns = [p for p in patterns if p.category == category]
    return PatternList(total=total, curated=total - learned, learned=learned, patterns=patterns)


@router.post("/patterns", response_model=PatternEntry, status_code=201, tags=["patterns"])
async def learn_pattern(body: LearnPatternRequest, firewall: Firewall = Depends(get_firewall), who: Principal = Depends(require_admin)) -> PatternEntry:
    """Persist a new attack pattern to this workspace's learned patterns and re-index immediately."""
    memory = firewall.memory_for(who.tenant)
    try:
        entry = await run_in_threadpool(
            memory.learn_pattern, body.sample, body.category, body.owasp, body.severity, body.weight, body.description, body.expected_reconstructed
        )
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
    firewall.hub.publish({"type": "pattern_learned", "pattern_id": entry.id, "category": entry.category}, who.tenant)
    return entry


@router.post("/patterns/reload", tags=["patterns"])
async def reload_patterns(firewall: Firewall = Depends(get_firewall), who: Principal = Depends(require_admin)) -> dict[str, int]:
    count = await run_in_threadpool(firewall.memory_for(who.tenant).reload)
    return {"patterns_loaded": count}


@router.delete("/patterns/{pattern_id}", status_code=204, tags=["patterns"])
async def delete_pattern(pattern_id: str, firewall: Firewall = Depends(get_firewall), who: Principal = Depends(require_admin)) -> None:
    memory = firewall.memory_for(who.tenant)
    entry = next((p for p in memory.patterns if p.id == pattern_id), None)
    if entry is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Pattern not found.")
    if entry.source != "learned":
        raise HTTPException(status.HTTP_409_CONFLICT, "Curated patterns are edited in their dataset file, not via the API.")
    if not await run_in_threadpool(memory.delete_learned_pattern, pattern_id):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Pattern not found in the learned patterns file.")


# ============================================================================ logs & stats (admin)
class LogPage(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[dict[str, Any]]


@router.get("/logs", response_model=LogPage, tags=["logs"])
async def list_logs(
    decision: Literal["ALLOW", "REDACT", "BLOCK"] | None = None,
    severity: SeverityType | None = None,
    direction: Literal["inbound", "outbound"] | None = None,
    q: str | None = Query(default=None, max_length=200),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    firewall: Firewall = Depends(get_firewall),
    who: Principal = Depends(require_viewer),
) -> LogPage:
    items, total = await run_in_threadpool(
        lambda: firewall.store.list_logs(who.tenant, decision=decision, severity=severity, direction=direction, search=q, limit=limit, offset=offset)
    )
    return LogPage(total=total, limit=limit, offset=offset, items=items)


@router.get("/logs/{log_id}", tags=["logs"])
async def get_log(log_id: int, firewall: Firewall = Depends(get_firewall), who: Principal = Depends(require_viewer)) -> dict[str, Any]:
    row = await run_in_threadpool(firewall.store.get_log, who.tenant, log_id)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Log entry not found.")
    return row


@router.delete("/logs", tags=["logs"])
async def purge_logs(older_than_days: int = Query(ge=0, le=3650), firewall: Firewall = Depends(get_firewall), who: Principal = Depends(require_admin)) -> dict[str, int]:
    return {"deleted": await run_in_threadpool(firewall.store.purge_logs, who.tenant, older_than_days)}


@router.get("/stats", tags=["logs"])
async def get_stats(hours: int = Query(default=24, ge=1, le=24 * 90), firewall: Firewall = Depends(get_firewall), who: Principal = Depends(require_viewer)) -> dict[str, Any]:
    stats = await run_in_threadpool(firewall.store.stats, who.tenant, hours)
    stats["patterns_loaded"] = len(firewall.memory_for(who.tenant).patterns)
    stats["telemetry_subscribers"] = firewall.hub.subscribers_for(who.tenant)
    return stats


# ============================================================================ evaluation (admin)
VIEWER_MAX_CASES = 200


class EvaluateRequest(BaseModel):
    attacks: list[EvalCase] | None = Field(default=None, max_length=2000, description="Custom attack prompts; defaults to the built-in corpus.")
    benign: list[EvalCase] | None = Field(default=None, max_length=2000, description="Custom benign prompts; defaults to the built-in corpus.")
    policy_override: dict[str, Any] | None = None
    include_holdout: bool = True
    include_multilingual: bool = True
    # Off by default: 342 more prompts. Attack categories are "known:<technique>" (PromptWall has a
    # decoder) and "unseen:<technique>" (deliberately none; measures the hidden-content signal).
    include_obfuscation: bool = False


@router.post("/evaluate", response_model=EvaluationReport, tags=["evaluation"])
async def evaluate(
    body: EvaluateRequest | None = None, firewall: Firewall = Depends(get_firewall), who: Principal = Depends(require_viewer),
) -> EvaluationReport:
    """Measure detection rate and false-positive rate of the workspace's (or an overridden) policy.

    Nothing is logged and the threat memory is not modified.
    """
    body = body or EvaluateRequest()
    custom = [*(body.attacks or []), *(body.benign or [])]
    if who.role == "viewer" and len(custom) > VIEWER_MAX_CASES:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"A view-only key can evaluate up to {VIEWER_MAX_CASES} texts of its own.")
    for case in custom:
        _check_size(firewall, case.prompt)
    eval_dir = firewall.settings.eval_dir
    attacks = body.attacks
    benign = body.benign
    if attacks is None:
        attacks = load_cases(eval_dir / "attacks.jsonl", "attack")
        if body.include_holdout:
            attacks += load_cases(eval_dir / "holdout_attacks.jsonl", "attack")
        if body.include_multilingual:
            attacks += load_cases(eval_dir / "multilingual_holdout_attacks.jsonl", "attack")
        if body.include_obfuscation:
            attacks += load_cases(eval_dir / "obfuscation_attacks.jsonl", "attack")
    if benign is None:
        benign = load_cases(eval_dir / "benign.jsonl", "benign")
        if body.include_holdout:
            benign += load_cases(eval_dir / "holdout_benign.jsonl", "benign")
        if body.include_multilingual:
            benign += load_cases(eval_dir / "multilingual_holdout_benign.jsonl", "benign")
        if body.include_obfuscation:
            benign += load_cases(eval_dir / "obfuscation_benign.jsonl", "benign")
    policy = _policy_for(firewall, who.tenant, body.policy_override)
    _limit((not firewall.evaluating, 5), "Another evaluation is running on this server. Try again in a moment.")
    _limit(firewall.evaluation_limiter.hit(who.tenant), "Too many evaluations in this workspace. Wait a minute, then try again.")
    firewall.evaluating = True
    try:
        return await run_in_threadpool(run_evaluation, firewall.pipeline_for(who.tenant), attacks, benign, policy)
    finally:
        firewall.evaluating = False


# ============================================================================ platform (operator, hosted mode)
@router.get("/platform/workspaces", tags=["platform"])
async def platform_workspaces(firewall: Firewall = Depends(get_firewall), _: Principal = Depends(require_operator)) -> dict[str, Any]:
    """Workspaces with usage counts. The operator sees no prompts or logs."""
    return {"items": await run_in_threadpool(firewall.store.list_tenants)}


class WorkspaceStatus(BaseModel):
    disabled: bool


@router.post("/platform/workspaces/{tenant_id}/status", tags=["platform"])
async def platform_set_status(tenant_id: str, body: WorkspaceStatus, firewall: Firewall = Depends(get_firewall), _: Principal = Depends(require_operator)) -> dict[str, Any]:
    """Suspend or restore a workspace (e.g. abuse). Its keys stop working while disabled."""
    if not firewall.store.set_tenant_disabled(tenant_id, body.disabled):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Workspace not found.")
    return {"id": tenant_id, "disabled": body.disabled}


# ============================================================================ telemetry
ws_router = APIRouter()


@ws_router.websocket("/ws/telemetry")
async def telemetry(websocket: WebSocket) -> None:
    firewall: Firewall = websocket.app.state.firewall
    # A browser drops the connection unless the server picks one of the offered subprotocols, so
    # echo `promptwall.v1` (never the key offered beside it; see app.security._websocket_key).
    await websocket.accept(subprotocol=websocket_subprotocol(websocket))
    principal = websocket_viewer(websocket, firewall.settings, firewall.store)
    if principal is None:
        # Accept first: a close before the handshake reaches browsers as a bare 1006, hiding the reason.
        await websocket.close(code=4401, reason="Missing or invalid admin key")
        return
    await firewall.hub.serve(websocket, principal.tenant)
