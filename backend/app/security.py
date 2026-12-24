"""Who is calling: resolves API keys to a workspace (tenant) and a role.

Self-host (``MULTI_TENANT=false``): one workspace, ``default``. Keys come from ADMIN_API_KEY /
CLIENT_API_KEYS, plus any keys created in the console. With no keys configured at all, the
API is open (local development).

Hosted (``MULTI_TENANT=true``): every request needs a workspace key. ADMIN_API_KEY is the
platform operator key: it manages workspaces but cannot read any workspace's data.
"""
from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import Depends, Header, HTTPException, Request, WebSocket, status

from app.config import Settings
from app.storage import DEFAULT_TENANT, Store

Role = Literal["client", "admin", "viewer", "operator"]

# A viewer key opens the whole console of one workspace, but cannot change, delete or store anything.
KEY_PREFIX = {"client": "pw_live_", "admin": "pw_admin_", "viewer": "pw_view_"}


@dataclass(frozen=True)
class Principal:
    tenant_id: str | None
    role: Role
    key_ref: str | None = None  # non-secret reference for audit logs

    @property
    def tenant(self) -> str:
        if self.tenant_id is None:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "This key has no workspace.")
        return self.tenant_id


def hash_key(raw: str) -> str:
    # Keys are 256-bit random tokens, so a fast hash is enough (no password-style stretching).
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def generate_key(kind: str) -> tuple[str, str, str, str]:
    """Returns (key_id, plaintext, sha256, display_prefix). The plaintext is shown once."""
    raw = KEY_PREFIX[kind] + secrets.token_urlsafe(32)
    return "key_" + secrets.token_hex(6), raw, hash_key(raw), raw[: len(KEY_PREFIX[kind]) + 6]


def get_settings(request: Request) -> Settings:
    return request.app.state.settings


def get_store(request: Request) -> Store:
    return request.app.state.firewall.store


def _matches(candidate: str | None, expected: str) -> bool:
    return bool(candidate) and secrets.compare_digest(candidate.encode(), expected.encode())


def _bearer(authorization: str | None) -> str | None:
    if authorization and authorization.lower().startswith("bearer "):
        return authorization[7:].strip()
    return None


def _env_ref(raw: str) -> str:
    return "env-" + hash_key(raw)[:10]


def _db_key(store: Store, raw: str | None) -> dict | None:
    if not raw:
        return None
    row = store.find_key(hash_key(raw))
    if row is None:
        return None
    if row["tenant_disabled"]:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "This workspace is disabled.")
    # Record usage at most once a minute per key to keep writes off the hot path.
    last = row.get("last_used_at")
    if not last or datetime.fromisoformat(last) < datetime.now(timezone.utc) - timedelta(minutes=1):
        store.touch_key(row["id"])
    return row


def resolve_admin(settings: Settings, store: Store, raw: str | None) -> Principal | None:
    """Admin (or operator) principal for a raw key, None when the key is missing or wrong."""
    row = _db_key(store, raw)
    if row and row["kind"] == "admin":
        if not settings.multi_tenant and row["tenant_id"] != DEFAULT_TENANT:
            return None
        return Principal(row["tenant_id"], "admin", row["id"])
    if raw and settings.admin_api_key and _matches(raw, settings.admin_api_key):
        if settings.multi_tenant:
            return Principal(None, "operator", "operator")
        return Principal(DEFAULT_TENANT, "admin", _env_ref(raw))
    return None


def _admin_open(settings: Settings, store: Store) -> bool:
    return not settings.multi_tenant and not settings.admin_api_key and store.count_active_keys(DEFAULT_TENANT, "admin") == 0


def require_admin(
    settings: Settings = Depends(get_settings),
    store: Store = Depends(get_store),
    x_admin_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
) -> Principal:
    """A workspace admin. The platform operator key is refused here: it must not read tenant data."""
    raw = x_admin_key or _bearer(authorization)
    if not raw and _admin_open(settings, store):
        return Principal(DEFAULT_TENANT, "admin", None)
    principal = resolve_admin(settings, store, raw)
    if principal is None:
        if _resolve_viewer(settings, store, raw):
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Access limited: this key is view-only, so nothing was changed. Use an admin key to make changes.")
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Missing or invalid admin key (X-Admin-Key).")
    if principal.role == "operator":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "The operator key manages workspaces; use a workspace admin key for workspace data.")
    return principal


def _resolve_viewer(settings: Settings, store: Store, raw: str | None) -> Principal | None:
    row = _db_key(store, raw)
    if row and row["kind"] == "viewer" and (settings.multi_tenant or row["tenant_id"] == DEFAULT_TENANT):
        return Principal(row["tenant_id"], "viewer", row["id"])
    return None


def require_viewer(
    settings: Settings = Depends(get_settings),
    store: Store = Depends(get_store),
    x_admin_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
) -> Principal:
    """For endpoints that only read: a view-only key, or a workspace admin."""
    viewer = _resolve_viewer(settings, store, x_admin_key or _bearer(authorization))
    return viewer or require_admin(settings, store, x_admin_key, authorization)


def require_operator(
    settings: Settings = Depends(get_settings),
    store: Store = Depends(get_store),
    x_admin_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
) -> Principal:
    if not settings.multi_tenant:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Platform endpoints exist only in hosted mode.")
    principal = resolve_admin(settings, store, x_admin_key or _bearer(authorization))
    if principal is None or principal.role != "operator":
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Missing or invalid operator key.")
    return principal


def require_client(
    settings: Settings = Depends(get_settings),
    store: Store = Depends(get_store),
    x_promptwall_key: str | None = Header(default=None),
    x_admin_key: str | None = Header(default=None),
) -> Principal:
    """An application calling the analysis API or the proxy. Admin keys are accepted too."""
    if x_promptwall_key:
        row = _db_key(store, x_promptwall_key)
        if row and row["kind"] != "viewer" and (settings.multi_tenant or row["tenant_id"] == DEFAULT_TENANT):
            return Principal(row["tenant_id"], "client", row["id"])
        if not settings.multi_tenant and any(_matches(x_promptwall_key, k) for k in settings.client_api_keys):
            return Principal(DEFAULT_TENANT, "client", _env_ref(x_promptwall_key))
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Missing or invalid client key (X-PromptWall-Key).")

    if x_admin_key:
        admin = resolve_admin(settings, store, x_admin_key)
        if admin and admin.role == "admin":
            return Principal(admin.tenant_id, "client", admin.key_ref)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Missing or invalid client key (X-PromptWall-Key).")

    client_auth_on = settings.multi_tenant or bool(settings.client_api_keys) or store.count_active_keys(DEFAULT_TENANT, "client") > 0
    if not client_auth_on:
        return Principal(DEFAULT_TENANT, "client", None)
    raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Missing or invalid client key (X-PromptWall-Key).")


def require_client_or_viewer(
    settings: Settings = Depends(get_settings),
    store: Store = Depends(get_store),
    x_promptwall_key: str | None = Header(default=None),
    x_admin_key: str | None = Header(default=None),
) -> Principal:
    """For the console's Inspector. A viewer's inspections must not be stored or learned from."""
    viewer = None if x_promptwall_key else _resolve_viewer(settings, store, x_admin_key)
    return viewer or require_client(settings, store, x_promptwall_key, x_admin_key)


WS_SUBPROTOCOL = "promptwall.v1"


def websocket_subprotocol(websocket: WebSocket) -> str | None:
    """The subprotocol to echo on accept: only ``promptwall.v1``, never the key offered beside it."""
    return WS_SUBPROTOCOL if WS_SUBPROTOCOL in websocket.scope.get("subprotocols", []) else None


def _websocket_key(websocket: WebSocket) -> str | None:
    # Browsers cannot set headers on a WebSocket handshake, so the console offers the key as a
    # second subprotocol: `Sec-WebSocket-Protocol: promptwall.v1, <key>`. That keeps it out of the
    # URL, which uvicorn and proxies log. Non-browser clients may send X-Admin-Key instead.
    offered = websocket.scope.get("subprotocols", [])
    if WS_SUBPROTOCOL in offered:
        key = next((p for p in offered if p != WS_SUBPROTOCOL), None)
        if key:
            return key
    if header := websocket.headers.get("x-admin-key"):
        return header
    # Deprecated: `?token=` from consoles before the subprotocol change. Kept for one release;
    # app.logredact masks it in the access log.
    return websocket.query_params.get("token")


def websocket_viewer(websocket: WebSocket, settings: Settings, store: Store) -> Principal | None:
    raw = _websocket_key(websocket)
    if not raw and _admin_open(settings, store):
        return Principal(DEFAULT_TENANT, "admin", None)
    try:
        principal = _resolve_viewer(settings, store, raw) or resolve_admin(settings, store, raw)
    except HTTPException:
        return None
    return principal if principal and principal.role in ("admin", "viewer") else None


def client_ip(request: Request) -> str:
    # uvicorn runs with --proxy-headers behind the console's nginx, so this is the real client.
    return request.client.host if request.client else "unknown"
