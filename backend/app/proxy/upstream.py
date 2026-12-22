"""Client for the upstream OpenAI-compatible chat completions API."""
from __future__ import annotations

import time
import uuid
from dataclasses import dataclass
from typing import Any

import httpx

from app.config import Settings

# Hosted mode only lets workspaces pick from this allowlist. Letting a tenant supply any URL
# would turn the proxy into an SSRF tool against internal addresses.
PROVIDERS: dict[str, dict[str, str]] = {
    "mock": {"label": "Mock (echo, no LLM)", "base_url": ""},
    "openai": {"label": "OpenAI", "base_url": "https://api.openai.com/v1"},
    "groq": {"label": "Groq", "base_url": "https://api.groq.com/openai/v1"},
    "gemini": {"label": "Google Gemini", "base_url": "https://generativelanguage.googleapis.com/v1beta/openai"},
    "openrouter": {"label": "OpenRouter", "base_url": "https://openrouter.ai/api/v1"},
    "mistral": {"label": "Mistral", "base_url": "https://api.mistral.ai/v1"},
    "deepseek": {"label": "DeepSeek", "base_url": "https://api.deepseek.com/v1"},
    "together": {"label": "Together AI", "base_url": "https://api.together.xyz/v1"},
}


@dataclass(frozen=True)
class Upstream:
    """Where one request goes and which key it uses."""

    mode: str  # "mock" | "openai"
    base_url: str
    server_key: str | None  # the operator's key (self-host only); None = forward the caller's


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
        self._client = httpx.AsyncClient(timeout=settings.upstream_timeout_seconds, transport=transport)

    async def aclose(self) -> None:
        await self._client.aclose()

    def default(self) -> Upstream:
        """The self-host upstream from settings."""
        return Upstream(
            mode=self.settings.upstream_mode,
            base_url=self.settings.upstream_base_url.rstrip("/"),
            server_key=self.settings.upstream_api_key or None,
        )

    @staticmethod
    def provider(provider_id: str) -> Upstream:
        """A hosted-mode upstream: allowlisted URL, always the caller's own key."""
        spec = PROVIDERS[provider_id]
        return Upstream(mode="mock" if provider_id == "mock" else "openai", base_url=spec["base_url"], server_key=None)

    @staticmethod
    def _headers(upstream: Upstream, client_authorization: str | None) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if upstream.server_key:
            headers["Authorization"] = f"Bearer {upstream.server_key}"
        elif client_authorization:
            headers["Authorization"] = client_authorization
        return headers

    async def chat_completion(self, payload: dict[str, Any], client_authorization: str | None, upstream: Upstream | None = None) -> dict[str, Any]:
        up = upstream or self.default()
        if up.mode == "mock":
            return self._mock_completion(payload)
        try:
            resp = await self._client.post(f"{up.base_url}/chat/completions", json=payload, headers=self._headers(up, client_authorization))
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

    async def list_models(self, client_authorization: str | None, upstream: Upstream | None = None) -> dict[str, Any]:
        up = upstream or self.default()
        if up.mode == "mock":
            return {"object": "list", "data": [{"id": self.settings.upstream_default_model, "object": "model", "owned_by": "promptwall-mock"}]}
        try:
            resp = await self._client.get(f"{up.base_url}/models", headers=self._headers(up, client_authorization))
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
