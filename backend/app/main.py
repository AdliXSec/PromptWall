from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.config import settings

app = FastAPI(
    title=settings.app_name,
    description="Real-Time LLM Security Proxy, AST Code-Smuggling Analyzer & Adaptive Red-Team Lab",
    version="0.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health")
async def health_check() -> dict:
    return {
        "status": "ok",
        "service": settings.app_name,
        "patterns_dir": str(settings.patterns_dir),
        "upstream_mode": settings.upstream_mode,
    }
