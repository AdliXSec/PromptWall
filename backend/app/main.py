from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from typing import AsyncIterator

import httpx
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import router as api_router
from app.api.routes import ws_router
from app.config import Settings, settings as default_settings
from app.engine.threat_memory import ThreatMemoryEngine
from app.proxy.routes import router as proxy_router
from app.proxy.upstream import UpstreamClient
from app.service import Firewall
from app.storage import Store
from app.telemetry import TelemetryHub

logger = logging.getLogger("promptwall")

VERSION = "0.2.0"


def create_app(
    settings: Settings | None = None,
    upstream_transport: httpx.AsyncBaseTransport | None = None,
) -> FastAPI:
    cfg = settings or default_settings

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        if not cfg.admin_api_key:
            logger.warning("ADMIN_API_KEY is not set: management endpoints are open. Set it outside local dev.")
        if cfg.upstream_mode == "mock":
            logger.warning("UPSTREAM_MODE=mock: /v1/chat/completions echoes requests instead of calling an LLM.")
        store = Store(cfg.database_path)
        memory = ThreatMemoryEngine(cfg.patterns_dir)
        app.state.settings = cfg
        app.state.firewall = Firewall(cfg, memory, store, TelemetryHub())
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
            "patterns_loaded": len(firewall.memory.patterns),
            "upstream_mode": cfg.upstream_mode,
            "action_mode": firewall.policy.action_mode,
            "admin_auth": bool(cfg.admin_api_key),
            "client_auth": bool(cfg.client_api_keys),
        }

    app.include_router(api_router)
    app.include_router(ws_router)
    app.include_router(proxy_router)
    return app


app = create_app()
