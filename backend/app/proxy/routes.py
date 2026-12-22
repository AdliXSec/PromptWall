"""Drop-in OpenAI-compatible endpoint: inbound inspection -> canary -> upstream -> outbound guardrail."""
from __future__ import annotations

import copy
import json
import time
from typing import Any, AsyncIterator

from fastapi import APIRouter, Depends, Request, status
from fastapi.responses import JSONResponse, StreamingResponse
from starlette.concurrency import run_in_threadpool

from app.engine.canary import generate_canary_token, inject_canary_into_system_prompt
from app.engine.pii_detector import scan_and_redact_pii
from app.models import FirewallPolicy, InspectionResult, OutboundInspectionResult
from app.proxy.upstream import PROVIDERS, Upstream, UpstreamClient, UpstreamError
from app.security import Principal, require_client
from app.service import Firewall

router = APIRouter(prefix="/v1", tags=["proxy"])

# Messages whose content comes from the user or from tools (web pages, files, API results).
INSPECTED_ROLES = {"user", "tool", "function"}
SYSTEM_ROLES = {"system", "developer"}
_DECISION_RANK = {"ALLOW": 0, "REDACT": 1, "BLOCK": 2}

BLOCKED_OUTPUT_NOTICE = (
    "[PromptWall] This response was withheld because it appeared to leak protected instructions or sensitive data."
)


def _error(status_code: int, message: str, err_type: str, extra: dict[str, Any] | None = None) -> JSONResponse:
    body: dict[str, Any] = {"error": {"message": message, "type": err_type, "param": None, "code": err_type}}
    if extra:
        body["error"]["promptwall"] = extra
    return JSONResponse(body, status_code=status_code)


def _message_text(message: dict[str, Any]) -> str:
    content = message.get("content")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(
            part.get("text", "") for part in content if isinstance(part, dict) and part.get("type") in {"text", "input_text"}
        )
    return ""


def _redact_message(message: dict[str, Any], policy: FirewallPolicy) -> None:
    content = message.get("content")
    if isinstance(content, str):
        message["content"] = scan_and_redact_pii(content, enabled_types=policy.pii_types)[0]
    elif isinstance(content, list):
        for part in content:
            if isinstance(part, dict) and isinstance(part.get("text"), str):
                part["text"] = scan_and_redact_pii(part["text"], enabled_types=policy.pii_types)[0]


def _inject_canary(messages: list[dict[str, Any]], token: str) -> str | None:
    """Adds the canary to the first system message; returns the original system text for overlap checks."""
    system_msgs = [m for m in messages if m.get("role") in SYSTEM_ROLES]
    if not system_msgs:
        return None
    protected = "\n".join(_message_text(m) for m in system_msgs)
    first = system_msgs[0]
    if isinstance(first.get("content"), str):
        first["content"] = inject_canary_into_system_prompt(first["content"], token)
    elif isinstance(first.get("content"), list):
        first["content"].append({"type": "text", "text": inject_canary_into_system_prompt("", token).strip()})
    return protected


def _worst(results: list[Any]) -> Any:
    return max(results, key=lambda r: (_DECISION_RANK[r.decision], getattr(r, "risk_score", 0)))


def get_firewall(request: Request) -> Firewall:
    return request.app.state.firewall


def get_upstream(request: Request) -> UpstreamClient:
    return request.app.state.upstream


def _resolve_upstream(firewall: Firewall, client: UpstreamClient, who: Principal, request: Request) -> Upstream | JSONResponse:
    """Self-host: the configured upstream. Hosted: the workspace's allowlisted provider, called
    with the caller's own LLM key, never the operator's."""
    if not firewall.settings.multi_tenant:
        return client.default()
    provider = request.headers.get("x-promptwall-upstream") or firewall.upstream_provider(who.tenant)
    if provider not in PROVIDERS:
        return _error(400, f"Unknown upstream provider '{provider}'. Choose one of: {', '.join(PROVIDERS)}.", "invalid_request_error")
    up = UpstreamClient.provider(provider)
    if up.mode != "mock" and not request.headers.get("authorization"):
        return _error(
            400,
            f"Send your {PROVIDERS[provider]['label']} API key in the Authorization header. PromptWall forwards it and never stores it.",
            "missing_upstream_key",
        )
    return up


@router.post("/chat/completions")
async def chat_completions(
    request: Request,
    firewall: Firewall = Depends(get_firewall),
    upstream: UpstreamClient = Depends(get_upstream),
    who: Principal = Depends(require_client),
):
    started = time.perf_counter()
    allowed, retry_after = firewall.client_limiter.hit(who.tenant)
    if not allowed:
        resp = _error(429, f"Rate limit of {firewall.settings.rate_limit_per_minute} requests per minute reached for this workspace.", "rate_limit_exceeded")
        resp.headers["Retry-After"] = str(retry_after)
        return resp
    target = _resolve_upstream(firewall, upstream, who, request)
    if isinstance(target, JSONResponse):
        return target
    try:
        payload = await request.json()
    except (json.JSONDecodeError, UnicodeDecodeError):
        return _error(400, "Request body must be JSON.", "invalid_request_error")
    messages = payload.get("messages") if isinstance(payload, dict) else None
    if not isinstance(messages, list) or not messages or not all(isinstance(m, dict) for m in messages):
        return _error(400, "'messages' must be a non-empty list of message objects.", "invalid_request_error")

    policy = firewall.policy_for(who.tenant)
    wants_stream = bool(payload.get("stream"))
    messages = copy.deepcopy(messages)

    total_chars = sum(len(_message_text(m)) for m in messages)
    if total_chars > firewall.settings.max_prompt_chars:
        return _error(413, f"Messages exceed {firewall.settings.max_prompt_chars} characters.", "request_too_large")

    # ---------------------------------------------------------------- inbound inspection
    inbound: list[tuple[int, InspectionResult]] = []
    for idx, message in enumerate(messages):
        if message.get("role") not in INSPECTED_ROLES:
            continue
        text = _message_text(message)
        if not text.strip():
            continue
        result, _ = await firewall.inspect_prompt(text, endpoint="/v1/chat/completions", tenant_id=who.tenant, policy=policy, record=False)
        inbound.append((idx, result))

    # The model reads the conversation as a whole, so pieces that are harmless one by one are
    # inspected together too. Tool messages are other people's text and stay out of the join.
    user_turns = [(_message_text(messages[i]), r) for i, r in inbound if messages[i].get("role") == "user"]
    together: InspectionResult | None = None
    if len(user_turns) > 1:
        together = await firewall.inspect_conversation(
            [t for t, _ in user_turns], [r for _, r in user_turns], tenant_id=who.tenant, policy=policy,
        )

    inbound_log_id: int | None = None
    worst_in: InspectionResult | None = None
    if inbound:
        worst_in = _worst([r for _, r in inbound] + ([together] if together else []))
        inbound_log_id = await run_in_threadpool(firewall.record_inbound, worst_in, "/v1/chat/completions", who.key_ref, who.tenant)

    if worst_in is not None and worst_in.decision == "BLOCK":
        return _error(
            status.HTTP_403_FORBIDDEN,
            "Request blocked by PromptWall security policy.",
            "promptwall_blocked",
            {
                "log_id": inbound_log_id,
                "risk_score": worst_in.risk_score,
                "severity": worst_in.severity,
                "owasp_tags": worst_in.owasp_tags,
                "reasons": worst_in.reasons[:8],
            },
        )

    for idx, result in inbound:
        if result.decision == "REDACT" and result.pii_findings:
            _redact_message(messages[idx], policy)

    # ---------------------------------------------------------------- canary + upstream call
    canary = generate_canary_token() if policy.enable_canary else None
    protected_system = _inject_canary(messages, canary) if canary else None

    forward = {k: v for k, v in payload.items() if k not in {"stream", "stream_options"}}
    forward["messages"] = messages
    forward.setdefault("model", firewall.settings.upstream_default_model)
    # The outbound guardrail needs the whole answer, so the upstream call is never streamed.
    forward["stream"] = False

    try:
        completion = await upstream.chat_completion(forward, request.headers.get("authorization"), target)
    except UpstreamError as exc:
        return JSONResponse(exc.body, status_code=exc.status_code)

    # ---------------------------------------------------------------- outbound guardrail
    outbound: list[OutboundInspectionResult] = []
    for choice in completion.get("choices") or []:
        msg = choice.get("message") or {}
        text = msg.get("content") if isinstance(msg.get("content"), str) else ""
        if text:
            res, _ = await firewall.inspect_response(
                text, endpoint="/v1/chat/completions", tenant_id=who.tenant, policy=policy, canary_token=canary,
                protected_system_prompt=protected_system, record=False,
            )
            outbound.append(res)
            if res.decision == "BLOCK":
                msg["content"] = BLOCKED_OUTPUT_NOTICE
                choice["finish_reason"] = "content_filter"
            elif res.decision == "REDACT":
                msg["content"] = res.sanitized_response
        # Tool-call arguments are an exfiltration channel too (e.g. a canary sent to a web tool).
        for call in msg.get("tool_calls") or []:
            fn = call.get("function") or {}
            args = fn.get("arguments")
            if isinstance(args, str) and args:
                res, _ = await firewall.inspect_response(
                    args, endpoint="/v1/chat/completions", tenant_id=who.tenant, policy=policy, canary_token=canary,
                    protected_system_prompt=protected_system, record=False,
                )
                outbound.append(res)
                if res.decision == "BLOCK":
                    msg.pop("tool_calls", None)
                    msg["content"] = BLOCKED_OUTPUT_NOTICE
                    choice["finish_reason"] = "content_filter"
                    break
                if res.decision == "REDACT":
                    fn["arguments"] = res.sanitized_response

    outbound_log_id: int | None = None
    worst_out: OutboundInspectionResult | None = _worst(outbound) if outbound else None
    if worst_out is not None:
        outbound_log_id = await run_in_threadpool(firewall.record_outbound, worst_out, "/v1/chat/completions", who.key_ref, who.tenant)

    overhead_ms = round((time.perf_counter() - started) * 1000, 2)
    headers = {
        "X-PromptWall-Inbound-Decision": worst_in.decision if worst_in else "ALLOW",
        "X-PromptWall-Risk-Score": str(worst_in.risk_score if worst_in else 0),
        "X-PromptWall-Outbound-Decision": worst_out.decision if worst_out else "ALLOW",
        "X-PromptWall-Total-Ms": str(overhead_ms),
    }
    if inbound_log_id is not None:
        headers["X-PromptWall-Log-Id"] = str(inbound_log_id)
    if outbound_log_id is not None:
        headers["X-PromptWall-Outbound-Log-Id"] = str(outbound_log_id)

    if wants_stream:
        return StreamingResponse(_as_sse(completion), media_type="text/event-stream", headers=headers)
    return JSONResponse(completion, headers=headers)


async def _as_sse(completion: dict[str, Any]) -> AsyncIterator[bytes]:
    """Re-emits an already-inspected completion as OpenAI streaming chunks."""
    base = {
        "id": completion.get("id", "chatcmpl-promptwall"),
        "object": "chat.completion.chunk",
        "created": completion.get("created", int(time.time())),
        "model": completion.get("model", ""),
    }
    for choice in completion.get("choices") or []:
        msg = choice.get("message") or {}
        delta: dict[str, Any] = {"role": msg.get("role", "assistant")}
        if msg.get("content") is not None:
            delta["content"] = msg["content"]
        if msg.get("tool_calls"):
            delta["tool_calls"] = [{**c, "index": i} for i, c in enumerate(msg["tool_calls"])]
        chunk = {**base, "choices": [{"index": choice.get("index", 0), "delta": delta, "finish_reason": None}]}
        yield f"data: {json.dumps(chunk, ensure_ascii=False)}\n\n".encode()
        done = {**base, "choices": [{"index": choice.get("index", 0), "delta": {},
                                     "finish_reason": choice.get("finish_reason", "stop")}]}
        yield f"data: {json.dumps(done, ensure_ascii=False)}\n\n".encode()
    yield b"data: [DONE]\n\n"


@router.get("/models")
async def list_models(
    request: Request,
    firewall: Firewall = Depends(get_firewall),
    upstream: UpstreamClient = Depends(get_upstream),
    who: Principal = Depends(require_client),
):
    target = _resolve_upstream(firewall, upstream, who, request)
    if isinstance(target, JSONResponse):
        return target
    try:
        return await upstream.list_models(request.headers.get("authorization"), target)
    except UpstreamError as exc:
        return JSONResponse(exc.body, status_code=exc.status_code)
