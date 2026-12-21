"""Authentication dependencies for PromptWall's own endpoints."""
from __future__ import annotations

import hashlib
import secrets

from fastapi import Depends, Header, HTTPException, Request, WebSocket, status

from app.config import Settings


def get_settings(request: Request) -> Settings:
    return request.app.state.settings


def _matches(candidate: str | None, expected: str) -> bool:
    return bool(candidate) and secrets.compare_digest(candidate.encode(), expected.encode())


def _bearer(authorization: str | None) -> str | None:
    if authorization and authorization.lower().startswith("bearer "):
        return authorization[7:].strip()
    return None


def require_admin(
    settings: Settings = Depends(get_settings),
    x_admin_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
) -> None:
    expected = settings.admin_api_key
    if not expected:
        return  # development mode: management API is open (a warning is logged at startup)
    if _matches(x_admin_key, expected) or _matches(_bearer(authorization), expected):
        return
    raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Missing or invalid admin key (X-Admin-Key).")


def require_client(
    settings: Settings = Depends(get_settings),
    x_promptwall_key: str | None = Header(default=None),
) -> str | None:
    """Returns a short, non-reversible client id for the audit log (or None when auth is off)."""
    keys = settings.client_api_keys
    if not keys:
        return None
    for key in keys:
        if _matches(x_promptwall_key, key):
            return "key-" + hashlib.sha256(key.encode()).hexdigest()[:10]
    raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Missing or invalid client key (X-PromptWall-Key).")


def websocket_admin_ok(websocket: WebSocket, settings: Settings) -> bool:
    expected = settings.admin_api_key
    if not expected:
        return True
    # Browsers cannot set headers on WebSocket handshakes, so a query token is accepted too.
    token = websocket.query_params.get("token") or websocket.headers.get("x-admin-key")
    return _matches(token, expected)
