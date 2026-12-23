from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from typing import AsyncIterator

import httpx
from starlette.concurrency import run_in_threadpool
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import router as api_router
from app.api.routes import ws_router
from app.config import Settings, settings as default_settings
from app.logredact import install_log_redaction
from app.proxy.routes import router as proxy_router
from app.proxy.upstream import UpstreamClient
from app.service import Firewall
from app.storage import Store
from app.telemetry import TelemetryHub

logger = logging.getLogger("promptwall")

VERSION = "0.3.0"


def _semantic_health(firewall: Firewall) -> dict:
    if firewall.semantic is None:
        return {"status": "disabled"}
    enc = firewall.semantic.encoder
    return {"status": enc.status, "model": enc.model_name, "load_seconds": enc.load_seconds, "error": enc.error}


def _intent_health(firewall: Firewall) -> dict:
    model = firewall.intent
    if model is None:
        return {"status": "disabled"}
    return {"status": model.status, "version": model.version, "load_seconds": model.load_seconds}


def create_app(
    settings: Settings | None = None,
    upstream_transport: httpx.AsyncBaseTransport | None = None,
) -> FastAPI:
    cfg = settings or default_settings
    install_log_redaction()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        if not cfg.admin_api_key and not cfg.multi_tenant:
            logger.warning("ADMIN_API_KEY is not set: management endpoints are open. Set it outside local dev.")
        if cfg.upstream_mode == "mock":
            logger.warning("UPSTREAM_MODE=mock: /v1/chat/completions echoes requests instead of calling an LLM.")
        if cfg.multi_tenant and not cfg.admin_api_key:
            logger.warning("MULTI_TENANT without ADMIN_API_KEY: there is no operator key to manage workspaces.")
        store = Store(cfg.database_path, cfg.database_url)
        logger.info("Database: %s", store.db.description)
        app.state.settings = cfg
        app.state.firewall = Firewall(cfg, store, TelemetryHub())
        if app.state.firewall.semantic is not None:
            await run_in_threadpool(app.state.firewall.semantic.encoder.start)
            await run_in_threadpool(app.state.firewall.semantic.warm, app.state.firewall.public_pipeline.threat_memory.patterns)
        if app.state.firewall.intent is not None:
            await run_in_threadpool(app.state.firewall.intent.load)
        memory = app.state.firewall.memory
        app.state.upstream = UpstreamClient(cfg, transport=upstream_transport)
        logger.info("PromptWall ready: %d threat patterns loaded", len(memory.patterns))
        try:
            yield
        finally:
            await app.state.upstream.aclose()
            store.close()

    app = FastAPI(
        title=cfg.app_name,
        description=(
            "Real-time LLM security firewall: prompt-injection, code-smuggling and data-exfiltration "
            "detection with an OpenAI-compatible proxy and an outbound leak guardrail."
        ),
        version=VERSION,
        lifespan=lifespan,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Admin-Key", "X-PromptWall-Key"],
        expose_headers=["X-PromptWall-Inbound-Decision", "X-PromptWall-Outbound-Decision",
                        "X-PromptWall-Risk-Score", "X-PromptWall-Log-Id", "X-PromptWall-Total-Ms"],
    )

    @app.get("/health", tags=["meta"])
    async def health() -> dict:
        firewall: Firewall = app.state.firewall
        return {
            "status": "ok",
            "service": cfg.app_name,
            "version": VERSION,
            "commit": cfg.app_commit or None,
            "patterns_loaded": len(firewall.memory.patterns),
            "upstream_mode": "per-workspace" if cfg.multi_tenant else cfg.upstream_mode,
            "action_mode": None if cfg.multi_tenant else firewall.policy.action_mode,
            "admin_auth": cfg.multi_tenant or bool(cfg.admin_api_key) or firewall.store.count_active_keys("default", "admin") > 0,
            "client_auth": cfg.multi_tenant or bool(cfg.client_api_keys) or firewall.store.count_active_keys("default", "client") > 0,
            "multi_tenant": cfg.multi_tenant,
            "database": firewall.store.backend,
            "signup_enabled": cfg.multi_tenant and cfg.signup_enabled,
            "public_playground": cfg.playground_enabled,
            "semantic": _semantic_health(firewall),
            "intent_model": _intent_health(firewall),
        }

    app.include_router(api_router)
    app.include_router(ws_router)
    app.include_router(proxy_router)
    return app


app = create_app()
