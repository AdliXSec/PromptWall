"""Client for the upstream OpenAI-compatible chat completions API."""
from __future__ import annotations

import time
import uuid
from typing import Any

import httpx

from app.config import Settings


class UpstreamError(Exception):
    def __init__(self, status_code: int, body: Any) -> None:
        super().__init__(f"upstream returned {status_code}")
        self.status_code = status_code
        self.body = body


def _error_body(message: str, err_type: str = "upstream_error") -> dict[str, Any]:
    return {"error": {"message": message, "type": err_type, "param": None, "code": err_type}}


class UpstreamClient:
    def __init__(self, settings: Settings, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self.settings = settings
        self.mode = settings.upstream_mode
        self._client = httpx.AsyncClient(
            base_url=settings.upstream_base_url.rstrip("/"),
            timeout=settings.upstream_timeout_seconds,
            transport=transport,
        )

    async def aclose(self) -> None:
        await self._client.aclose()

    def _headers(self, client_authorization: str | None) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        # A server-side key wins; otherwise the caller's own key is passed through (BYOK).
        if self.settings.upstream_api_key:
            headers["Authorization"] = f"Bearer {self.settings.upstream_api_key}"
        elif client_authorization:
            headers["Authorization"] = client_authorization
        return headers

    async def chat_completion(self, payload: dict[str, Any], client_authorization: str | None) -> dict[str, Any]:
        if self.mode == "mock":
            return self._mock_completion(payload)
        try:
            resp = await self._client.post("/chat/completions", json=payload, headers=self._headers(client_authorization))
        except httpx.TimeoutException as exc:
            raise UpstreamError(504, _error_body("Upstream LLM timed out.", "upstream_timeout")) from exc
        except httpx.HTTPError as exc:
            raise UpstreamError(502, _error_body(f"Could not reach upstream LLM: {exc.__class__.__name__}")) from exc
        try:
            body = resp.json()
        except ValueError:
            body = _error_body(resp.text[:500] or "Upstream returned a non-JSON response.")
        if resp.status_code >= 400:
            raise UpstreamError(resp.status_code, body)
        if not isinstance(body, dict) or "choices" not in body:
            raise UpstreamError(502, _error_body("Upstream response is not a chat completion."))
        return body

    async def list_models(self, client_authorization: str | None) -> dict[str, Any]:
        if self.mode == "mock":
            return {"object": "list", "data": [{"id": self.settings.upstream_default_model, "object": "model",
                                                 "owned_by": "promptwall-mock"}]}
        try:
            resp = await self._client.get("/models", headers=self._headers(client_authorization))
            body = resp.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise UpstreamError(502, _error_body(f"Could not list upstream models: {exc.__class__.__name__}")) from exc
        if resp.status_code >= 400:
            raise UpstreamError(resp.status_code, body)
        return body

    def _mock_completion(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Echoes what the upstream would receive, so redaction and canary injection are visible."""
        messages = payload.get("messages") or []
        last_user = next((m for m in reversed(messages) if m.get("role") == "user"), {})
        content = last_user.get("content")
        if isinstance(content, list):
            content = " ".join(p.get("text", "") for p in content if isinstance(p, dict))
        text = f"[mock upstream] Received {len(messages)} message(s). Last user message: {str(content or '')[:500]}"
        return {
            "id": f"chatcmpl-mock-{uuid.uuid4().hex[:12]}",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": payload.get("model") or self.settings.upstream_default_model,
            "choices": [{"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
        }
